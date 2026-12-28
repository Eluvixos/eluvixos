import * as fs from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import { readAgentToken as readValidatedAgentToken, resolveControllerDirs, resolveHostedEdgeCompileOptions, validateEnvPath } from '../dev-paths.js';
import * as crypto from 'node:crypto';
import * as net from 'node:net';
import { fileURLToPath } from 'node:url';
import {
  McpBlackholeRequestSchema,
  McpShapeRequestSchema,
  McpRedirectRequestSchema,
  McpDnsSinkholeRequestSchema,
  McpPcapSampleRequestSchema,
  McpProposeRuleRequestSchema,
  McpXdpFastDropRequestSchema,
  McpManageBpfTokenProfileRequestSchema,
  McpVirtControlRequestSchema,
  McpConfigureLxcBpfTokenRequestSchema,
  McpRenderK3sBpfTokenRequestSchema,
  McpNasActionRequestSchema,
  McpK3sManageRequestSchema,
  McpImportCompetitorRequestSchema,
  parseIpOrCidr,
  validateMcpTarget,
  validateRedirectTargetAllowlist,
  validateBpfTokenDelegationInput,
  validateVirtWorkloadSafety,
  validateZfsResourcePath,
  getMcpServerStatus,
  IMMUTABLE_PROTECTED_CIDRS_V4,
  IMMUTABLE_PROTECTED_CIDRS_V6,
  RFC1918_AND_ULA_CIDRS,
  cidrOverlaps,
  type McpApiKey,
  type McpGuardContext,
  type McpScope,
} from '@eluvixos/lib/mcp';
import { DesiredStateSchema, inferInterfaceRole, type BpfTokenDelegationSpec, type DesiredState } from '@eluvixos/lib/schemas';
import { importFirewallConfig, mergeFirewallConfigs, type MergeOptions } from '@eluvixos/lib/import';
import { compileNftables } from '@eluvixos/lib/compile/nft';
import { compileLxcContainer } from '@eluvixos/lib/compile/virt';
import { serializeDesiredStateToYamlFiles } from '@eluvixos/lib/yaml';
import { hasMcpScope } from './authz.js';
import { acquireMcpLockFile, desiredStateLockPath } from './lockfile.js';
export { desiredStateLockPath } from './lockfile.js';
import { assertMcpAuditWritable, recordMcpAuditEntry, queryMcpAuditEntries, scrubAuditString } from './audit.js';
import { readCanonicalConfig, writeCanonicalConfig, writeFileAtomicSync } from '../atomic-config.js';
import {
  assertSafeObservabilityDns,
  requestObservabilityPinned,
  resolveControllerObservabilityTargets,
  validateObservabilityTargetUrl,
} from '../telemetry-bridge.js';

function readAgentToken(): string {
  return readValidatedAgentToken(resolveControllerDirs()) ?? '';
}

// B2-M2: apply job ids. The daemon requires an exact job-id
// match to confirm an apply, and the propose response must return
// the id so the caller can confirm it (previously the id was
// generated server-side and never returned, so every
// applyImmediately rule auto-rolled back). A bare Date.now() id
// also collides when two applies land in the same millisecond
// against the daemon's single pending slot, so the id carries a
// random suffix.
export function newMcpApplyJobId(): string {
  return `mcp_apply_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
}

// Hunt2 S2-6: pending commit-confirm jobs are owned by the key
// that proposed them. mcp_confirm_apply used to let ANY
// apply-scoped key confirm another key's pending job. Ownership
// is in-process (a controller restart or a propose over stdio /
// confirm over HTTP loses the record and confirm fails closed —
// the commit-confirm window is short, so re-propose instead).
const mcpApplyJobOwners = new Map<string, { keyId: string; createdAtMs: number }>();

function rememberMcpApplyJobOwner(jobId: string, keyId: string): void {
  const cutoff = Date.now() - 60 * 60 * 1000;
  for (const [id, owner] of mcpApplyJobOwners.entries()) {
    if (owner.createdAtMs < cutoff) mcpApplyJobOwners.delete(id);
  }
  if (jobId) mcpApplyJobOwners.set(jobId, { keyId, createdAtMs: Date.now() });
}

// B-L3: the initialize handshake used to report a hardcoded '0.11.64',
// three releases behind the running code. Read the controller's own
// package.json at runtime instead — `../package.json` from the bundled
// dist/ output, `../../package.json` when run from src/mcp/. Returns
// 'unknown' when neither resolves; it never invents a version.
export function resolveMcpServerVersion(): string {
  try {
    const moduleDir = path.dirname(fileURLToPath(import.meta.url));
    for (const candidate of [
      path.join(moduleDir, '..', 'package.json'),
      path.join(moduleDir, '..', '..', 'package.json'),
    ]) {
      try {
        const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8')) as { version?: unknown };
        if (typeof parsed.version === 'string' && parsed.version.trim()) {
          return parsed.version.trim();
        }
      } catch {
        // Try the next candidate.
      }
    }
  } catch {
    // Fall through to 'unknown' below.
  }
  return 'unknown';
}

// B2-M4: insert a proposed rule into a DesiredState, preserving
// the established ordering (block/reject rules go before the
// first pass rule, everything else appends). Split out so the
// locked reload-mutate-persist section in propose_firewall_rule
// and its rollback path apply exactly the same mutation.
export function insertMcpRuleIntoState(targetState: DesiredState, rule: DesiredState['rules'][number]): void {
  const isBlockOrReject = rule.action === 'block' || rule.action === 'reject';
  if (isBlockOrReject) {
    const firstPassIdx = targetState.rules.findIndex((r) => r.action === 'pass');
    if (firstPassIdx !== -1) {
      targetState.rules.splice(firstPassIdx, 0, rule);
    } else {
      targetState.rules.push(rule);
    }
  } else {
    targetState.rules.push(rule);
  }
}

export async function callAxonwalldApi<T = any>(
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  pathUrl: string,
  body?: unknown,
  timeoutMs = 15000
): Promise<{ ok: boolean; status: number; data: T }> {
  const agentSocketPath = resolveControllerDirs().agentSock;
  // Hunt2 S2-12: the agent token is sent to this socket — verify
  // it is a real socket (not a symlink/regular file planted at the
  // path) owned by root or the controller UID before trusting it.
  try {
    const sockStat = fs.lstatSync(agentSocketPath);
    const controllerUid = typeof process.getuid === 'function' ? process.getuid() : 0;
    if (
      sockStat.isSymbolicLink() ||
      !sockStat.isSocket() ||
      (sockStat.uid !== 0 && sockStat.uid !== controllerUid)
    ) {
      return {
        ok: false,
        status: 503,
        data: { error: `axonwalld socket at ${agentSocketPath} failed ownership/type verification` } as unknown as T,
      };
    }
  } catch {
    return {
      ok: false,
      status: 503,
      data: { error: `axonwalld socket not available at ${agentSocketPath}` } as unknown as T,
    };
  }

  const token = readAgentToken();
  const payloadStr = body !== undefined ? JSON.stringify(body) : undefined;

  return new Promise((resolve) => {
    const req = http.request(
      {
        socketPath: agentSocketPath,
        path: pathUrl,
        method,
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { 'X-Axonwall-Agent-Token': token } : {}),
          ...(payloadStr ? { 'Content-Length': Buffer.byteLength(payloadStr) } : {}),
        },
        timeout: timeoutMs,
      },
      (res) => {
        // Hunt2 suspected: cap the daemon response size — a
        // compromised/wedged daemon socket could otherwise OOM
        // the controller with an unbounded body.
        const MAX_DAEMON_RESPONSE_BYTES = 16 * 1024 * 1024;
        const chunks: Buffer[] = [];
        let receivedBytes = 0;
        let responseTooLarge = false;
        res.on('data', (c) => {
          if (responseTooLarge) return;
          const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
          receivedBytes += buf.length;
          if (receivedBytes > MAX_DAEMON_RESPONSE_BYTES) {
            responseTooLarge = true;
            req.destroy();
            resolve({
              ok: false,
              status: 502,
              data: { error: 'axonwalld response exceeded size cap' } as unknown as T,
            });
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => {
          if (responseTooLarge) return;
          const raw = Buffer.concat(chunks).toString('utf8');
          let parsed: any = raw;
          try {
            parsed = raw ? JSON.parse(raw) : {};
          } catch {
            parsed = { raw };
          }
          const status = res.statusCode || 500;
          resolve({
            ok: status >= 200 && status < 300,
            status,
            data: parsed as T,
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy();
      resolve({
        ok: false,
        status: 504,
        data: { error: 'axonwalld request timed out' } as unknown as T,
      });
    });

    req.on('error', (err) => {
      resolve({
        ok: false,
        status: 502,
        data: { error: err.message } as unknown as T,
      });
    });

    if (payloadStr) {
      req.write(payloadStr);
    }
    req.end();
  });
}

function loadLocalDesiredState(): DesiredState | null {
  // R4-B-M1: same canonical-path rule as the HTTP controller's copy
  // in index.ts — the canonical path is dirs.stateFile
  // (<varDir>/state.json, env override wins); a stale etcDir mirror
  // must never win a state load, and a corrupt canonical fails
  // closed instead of falling back. (The write side,
  // persistDesiredStateToDisk, is round-3 B-M4's function, fixed on
  // the round-3 branch to report failure instead of silent success;
  // once that lands, read and write agree on the canonical path.)
  const dirs = resolveControllerDirs();
  return readCanonicalConfig({
    canonicalPath: dirs.stateFile,
    mirrorPaths: [path.join(dirs.etcDir, 'state.json')],
    parse: (raw) => {
      try {
        const parsed = DesiredStateSchema.safeParse(JSON.parse(raw));
        return parsed.success ? parsed.data : null;
      } catch {
        return null;
      }
    },
    label: 'state.json',
    allowSharedGroup: 'axonwall-api',
  });
}

// B-M4: returns true only when the state actually landed on disk.
// It used to swallow every write error (`catch {}`) and return void,
// so callers reported staged/saved success while disk held the old
// state — and an MCP propose could apply a rule to the kernel from the
// in-memory state while disk never recorded it. Contract: success
// requires at least one state.json copy to land (the loadable source
// of truth — loadLocalDesiredState reads /etc first, then /var/lib,
// so one surviving copy is enough for reload, which is also what
// keeps this usable in dev where /etc/eluvixos is not writable) AND
// every YAML mirror write attempted (dirs that already exist) to
// succeed. The custom-state path has a single target, so any failure
// there is a failure. Callers must fail closed on false.
function persistDesiredStateToDisk(targetState: DesiredState): boolean {
  const dirs = resolveControllerDirs();
  // Hunt2 S2-12: validated env path only (see dev-paths.ts).
  const customState =
    validateEnvPath('AXONWALL_STATE_JSON_PATH', process.env.AXONWALL_STATE_JSON_PATH, 'file') ??
    validateEnvPath('AXONWALL_STATE_FILE', process.env.AXONWALL_STATE_FILE, 'file');
  const serializedJson = JSON.stringify(targetState, null, 2);
  if (customState) {
    try {
      writeFileAtomicSync(customState, serializedJson, 0o660);
      const yamlFiles = serializeDesiredStateToYamlFiles(targetState);
      const customDir = path.dirname(customState);
      for (const [fn, content] of Object.entries(yamlFiles)) {
        writeFileAtomicSync(path.join(customDir, fn), content, 0o660);
      }
      return true;
    } catch {
      return false;
    }
  }
  try {
    writeCanonicalConfig({
      canonicalPath: dirs.stateFile,
      mirrorPaths: [path.join(dirs.persistYamlDir, 'state.json'), path.join(dirs.etcDir, 'state.json')],
      serialized: serializedJson,
      mode: 0o660,
      label: 'state.json',
    });
  } catch {
    return false;
  }
  try {
    const yamlFiles = serializeDesiredStateToYamlFiles(targetState);
    for (const dir of Array.from(new Set([dirs.etcDir, dirs.persistYamlDir]))) {
      if (fs.existsSync(dir)) {
        for (const [fn, content] of Object.entries(yamlFiles)) {
          writeFileAtomicSync(path.join(dir, fn), content, 0o660);
        }
      }
    }
  } catch {
    return false;
  }
  return true;
}

function resolveBpfTokenPresetMasks(preset: string): {
  delegateCmds: string;
  delegateProgs: string;
  delegateMaps: string;
  delegateAttachs: string;
} {
  switch (preset) {
    case 'socket-observability':
      return {
        delegateCmds: 'prog_load:map_create:map_lookup_elem:map_update_elem:btf_load:link_create',
        delegateProgs: 'socket_filter:cgroup_skb',
        delegateMaps: 'hash:array:percpu_array:ringbuf:lru_hash',
        delegateAttachs: 'cgroup_inet_ingress:cgroup_inet_egress',
      };
    case 'cgroup-microsegmentation':
      return {
        delegateCmds: 'prog_load:map_create:map_lookup_elem:map_update_elem:map_delete_elem:btf_load:link_create',
        delegateProgs: 'cgroup_skb:cgroup_sock:cgroup_sock_addr:sk_skb:sk_msg',
        delegateMaps: 'hash:array:percpu_hash:lru_hash:ringbuf:sockmap:sockhash',
        delegateAttachs: 'cgroup_inet_ingress:cgroup_inet_egress:cgroup_inet4_connect:cgroup_inet6_connect:sk_skb_stream_verdict',
      };
    case 'network-dataplane':
    default:
      return {
        delegateCmds: 'prog_load:map_create:map_lookup_elem:map_update_elem:map_delete_elem:btf_load:link_create:obj_pin',
        delegateProgs: 'xdp:sched_cls:sched_act:socket_filter:cgroup_skb',
        delegateMaps: 'hash:array:percpu_hash:percpu_array:lru_hash:lru_percpu_hash:ringbuf:lpm_trie',
        delegateAttachs: 'xdp:tcx_ingress:tcx_egress:cgroup_inet_ingress:cgroup_inet_egress',
      };
  }
}

function renderOfflineK3sBpfTokenYaml(params: {
  profileId: string;
  preset: string;
  workloadName: string;
  namespace: string;
  image: string;
  kind: 'Pod' | 'DaemonSet';
}): string {
  const masks = resolveBpfTokenPresetMasks(params.preset);
  const hostPinPath = `/run/eluvixos/bpffs-tokens/${params.profileId}`;
  const podSpec = [
    `hostUsers: false`,
    `automountServiceAccountToken: false`,
    `securityContext:`,
    `  seccompProfile:`,
    `    type: RuntimeDefault`,
    `containers:`,
    `  - name: ebpf-agent`,
    `    image: ${JSON.stringify(params.image)}`,
    `    env:`,
    `      - name: LIBBPF_BPF_TOKEN_PATH`,
    `        value: "/sys/fs/bpf"`,
    `    securityContext:`,
    `      allowPrivilegeEscalation: false`,
    `      capabilities:`,
    `        drop: ["ALL"]`,
    `        add: ["BPF", "NET_ADMIN"]`,
    `    volumeMounts:`,
    `      - name: delegated-bpffs`,
    `        mountPath: /sys/fs/bpf`,
    `volumes:`,
    `  - name: delegated-bpffs`,
    `    hostPath:`,
    `      path: ${JSON.stringify(hostPinPath)}`,
    `      type: Directory`,
  ];
  const header = [
    `# Generated by EluvixOS Linux 6.9+ BPF_TOKEN_CREATE K3s Compiler`,
    // B23: profileId/preset are JSON-stringified so a crafted value cannot break out of this YAML
    // comment (newline/control injection). Values are also allowlist-validated by the caller
    // (mcp_render_k3s_bpf_token_manifest) before any rendering happens.
    `# Profile: ${JSON.stringify(params.profileId)} (Preset: ${JSON.stringify(params.preset)})`,
    `# Delegated bpffs options: delegate_cmds=${masks.delegateCmds},delegate_progs=${masks.delegateProgs},delegate_maps=${masks.delegateMaps},delegate_attachs=${masks.delegateAttachs}`,
    `# Ring-0 Guard: kprobe/tracepoint/lsm/perf_event/tracing blocked by EluvixOS BPF-LSM`,
  ].join('\n');

  if (params.kind === 'DaemonSet') {
    const indented = podSpec.map((l) => `      ${l}`).join('\n');
    return `${header}
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: ${JSON.stringify(params.workloadName)}
  namespace: ${JSON.stringify(params.namespace)}
  labels:
    app.kubernetes.io/name: ${JSON.stringify(params.workloadName)}
    axonwall.io/bpf-token-profile: ${JSON.stringify(params.profileId)}
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: ${JSON.stringify(params.workloadName)}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ${JSON.stringify(params.workloadName)}
        axonwall.io/bpf-token-profile: ${JSON.stringify(params.profileId)}
    spec:
${indented}
`;
  }
  const indented = podSpec.map((l) => `  ${l}`).join('\n');
  return `${header}
apiVersion: v1
kind: Pod
metadata:
  name: ${JSON.stringify(params.workloadName)}
  namespace: ${JSON.stringify(params.namespace)}
  labels:
    app.kubernetes.io/name: ${JSON.stringify(params.workloadName)}
    axonwall.io/bpf-token-profile: ${JSON.stringify(params.profileId)}
spec:
${indented}
`;
}

function readTailLines(filePath: string, maxBytes = 1024 * 1024): string[] {
  if (!fs.existsSync(filePath)) return [];
  const fd = fs.openSync(filePath, 'r');
  try {
    const stat = fs.fstatSync(fd);
    if (stat.size <= 0) return [];
    const readSize = Math.min(stat.size, maxBytes);
    const startOffset = stat.size - readSize;
    const buf = Buffer.allocUnsafe(readSize);
    const bytesRead = fs.readSync(fd, buf, 0, readSize, startOffset);
    const lines = buf.subarray(0, bytesRead).toString('utf8').split('\n');
    // If we started reading mid-file, drop the likely partial first line.
    if (startOffset > 0 && lines.length > 0) {
      lines.shift();
    }
    return lines;
  } finally {
    fs.closeSync(fd);
  }
}

function suricataEvePath(): string {
  // Hunt2 S2-12: validated env path only (see dev-paths.ts).
  return (
    validateEnvPath('AXONWALL_SURICATA_EVE_PATH', process.env.AXONWALL_SURICATA_EVE_PATH, 'file', [
      '/var/log/suricata',
      '/var/log/eluvixos',
    ]) ?? '/var/log/suricata/eve.json'
  );
}

const MANAGEMENT_AND_ANTILOCKOUT_PORTS = [22, 80, 443, 2966, 3000, 9876] as const;
const PROTECTED_SYSTEM_ZFS_POOLS_BASE = ['rpool', 'bpool', 'zroot'] as const;

function isWanOrFloatingOrAnyInterface(ifaceName: string | undefined, state: DesiredState): boolean {
  const ruleIface = (ifaceName || 'any').trim().toLowerCase();
  const matchedIface = (state.interfaces ?? []).find((i) => i.name.toLowerCase() === ruleIface);
  const isWanIface = matchedIface ? inferInterfaceRole(matchedIface) === 'wan' : /^wan\d*$/i.test(ruleIface);
  return ruleIface === 'wan' || ruleIface === 'any' || ruleIface === 'floating' || isWanIface;
}

function isCidrWhollyInternal(normalizedCidr: string, family: 4 | 6, prefixLen: number): boolean {
  for (const rfc of RFC1918_AND_ULA_CIDRS) {
    const parsedRfc = parseIpOrCidr(rfc);
    if (!parsedRfc || parsedRfc.family !== family) continue;
    if (prefixLen >= parsedRfc.prefixLen && cidrOverlaps(normalizedCidr, rfc)) {
      return true;
    }
  }
  return false;
}

interface PortSpecAnalysis {
  err?: string;
  isWildcard: boolean;
  overlapsMgmt: boolean;
  coversPrivileged: boolean;
  isBroadSpan: boolean;
  totalPorts: number;
}

function analyzePortSpecForGuard(
  rawInput: string | undefined,
  state: DesiredState,
  mgmtPorts: Set<number>,
  options?: { allowZeroStartWildcard?: boolean }
): PortSpecAnalysis {
  const raw = (rawInput || '').trim();
  const lower = raw.toLowerCase();
  if (!lower || lower === 'any' || lower === '*') {
    return {
      isWildcard: true,
      overlapsMgmt: true,
      coversPrivileged: true,
      isBroadSpan: true,
      totalPorts: 65535,
    };
  }

  let tokens: string[];
  if (raw.startsWith('$')) {
    const aliasName = raw.slice(1);
    const aliasObj = (state.aliases ?? []).find((a) => a.name === aliasName && a.type === 'port');
    if (!aliasObj || !aliasObj.entries || aliasObj.entries.length === 0) {
      return {
        err: `Referenced port alias '${raw}' in destinationPort does not exist or has no entries`,
        isWildcard: false,
        overlapsMgmt: false,
        coversPrivileged: false,
        isBroadSpan: false,
        totalPorts: 0,
      };
    }
    tokens = aliasObj.entries.map((e) => e.trim());
  } else {
    tokens = raw.split(',').map((s) => s.trim());
    if (tokens.length === 0 || tokens.some((p) => p.length === 0)) {
      return {
        err: `Invalid empty destinationPort token in '${raw}'`,
        isWildcard: false,
        overlapsMgmt: false,
        coversPrivileged: false,
        isBroadSpan: false,
        totalPorts: 0,
      };
    }
  }

  let isWildcard = false;
  let overlapsMgmt = false;
  let coversPrivileged = false;
  let totalPorts = 0;

  for (const token of tokens) {
    const normalized = token.toLowerCase().replace(/\s*([-:])\s*/g, '-');
    if (normalized === 'any' || normalized === '*') {
      isWildcard = true;
      overlapsMgmt = true;
      coversPrivileged = true;
      totalPorts += 65535;
      continue;
    }
    if (/^\d+$/.test(normalized)) {
      const portNum = Number(normalized);
      if (portNum < 1 || portNum > 65535) {
        return {
          err: `Invalid destinationPort '${token}'`,
          isWildcard: false,
          overlapsMgmt: false,
          coversPrivileged: false,
          isBroadSpan: false,
          totalPorts: 0,
        };
      }
      if (mgmtPorts.has(portNum)) overlapsMgmt = true;
      if (portNum <= 1023) coversPrivileged = true;
      totalPorts += 1;
      continue;
    }
    const rangeMatch = normalized.match(/^(\d+)-(\d+)$/);
    if (rangeMatch) {
      const a = Number(rangeMatch[1]);
      const b = Number(rangeMatch[2]);
      const start = Math.min(a, b);
      const end = Math.max(a, b);
      if (options?.allowZeroStartWildcard && start === 0 && end === 65535) {
        isWildcard = true;
        overlapsMgmt = true;
        coversPrivileged = true;
        totalPorts += 65535;
        continue;
      }
      if (start < 1 || end > 65535) {
        return {
          err: `Invalid port range '${token}'`,
          isWildcard: false,
          overlapsMgmt: false,
          coversPrivileged: false,
          isBroadSpan: false,
          totalPorts: 0,
        };
      }
      if (start === 1 && end === 65535) {
        isWildcard = true;
      }
      for (const mp of mgmtPorts) {
        if (mp >= start && mp <= end) {
          overlapsMgmt = true;
          break;
        }
      }
      if (start <= 1023) coversPrivileged = true;
      totalPorts += end - start + 1;
      continue;
    }
    return {
      err: `Invalid or unresolvable destinationPort token '${token}'`,
      isWildcard: false,
      overlapsMgmt: false,
      coversPrivileged: false,
      isBroadSpan: false,
      totalPorts: 0,
    };
  }

  return {
    isWildcard,
    overlapsMgmt,
    coversPrivileged,
    isBroadSpan: totalPorts > 100,
    totalPorts,
  };
}

function validateFirewallRuleAgainstGuard(
  rule: DesiredState['rules'][number],
  state: DesiredState,
  ctx: McpGuardContext
): string | null {
  const isBlockOrReject = rule.action === 'block' || rule.action === 'reject';

  // Inverted endpoints (`ip saddr != X` / `ip daddr != X`) match virtually every host
  // except X, so on block/reject rules they exclude LAN, gateway, HA, and caller IPs.
  if (isBlockOrReject && (rule.invertSource || rule.invertDestination)) {
    return `Inverted endpoints (invertSource/invertDestination) on ${rule.action} rule act as global exclusions and are prohibited by MCP anti-lockout guard`;
  }

  const checkEndpoint = (endpointVal: string | undefined, label: 'source' | 'destination', disallowWildcard: boolean): string | null => {
    if (!endpointVal || endpointVal === 'any') {
      if (disallowWildcard) {
        return `Wildcard '${endpointVal || 'any'}' ${label} on ${rule.action} rule exceeds blast-radius policy and is prohibited via MCP`;
      }
      return null;
    }
    if (endpointVal === 'self' || endpointVal === 'wan_ip') {
      if (isBlockOrReject) {
        return `Targeting appliance endpoint '${endpointVal}' in ${label} on ${rule.action} rule is prohibited by anti-lockout guard`;
      }
      return null;
    }
    if (endpointVal === 'lan_net') {
      if (isBlockOrReject) {
        return `Targeting entire '${endpointVal}' in ${label} on ${rule.action} rule is prohibited by anti-lockout guard`;
      }
      return null;
    }
    if (endpointVal.startsWith('$')) {
      const aliasName = endpointVal.slice(1);
      const aliasObj = (state.aliases ?? []).find((a) => a.name === aliasName);
      if (!aliasObj || !aliasObj.entries || aliasObj.entries.length === 0) {
        return `Referenced alias '${endpointVal}' in ${label} does not exist or has no entries`;
      }
      for (const entry of aliasObj.entries) {
        if (isBlockOrReject) {
          const entryCheck = validateMcpTarget(entry, ctx);
          if (!entryCheck.valid) {
            return `Alias '${endpointVal}' entry '${entry}' in ${label} rejected by guard: ${entryCheck.reason}`;
          }
        }
      }
      return null;
    }
    if (isBlockOrReject) {
      const directCheck = validateMcpTarget(endpointVal, ctx);
      if (!directCheck.valid) {
        return `Rule ${label} rejected by guard: ${directCheck.reason}`;
      }
    }
    return null;
  };

  if (!isBlockOrReject) {
    const srcErr = checkEndpoint(rule.source, 'source', false);
    if (srcErr) return srcErr;
    const dstErr = checkEndpoint(rule.destination, 'destination', false);
    if (dstErr) return dstErr;

    const ruleIface = (rule.interface || 'any').trim().toLowerCase();
    const isWanOrFloatingOrAny = isWanOrFloatingOrAnyInterface(rule.interface, state);
    if (!isWanOrFloatingOrAny) {
      return null;
    }

    const mgmtPorts = new Set<number>([
      ...MANAGEMENT_AND_ANTILOCKOUT_PORTS,
      ...(ctx.antiLockoutPorts ?? []),
    ]);
    const proto = (rule.protocol || 'any').trim().toLowerCase();
    const usesPorts = proto === 'any' || proto === 'tcp' || proto === 'udp' || proto === 'tcp_udp';
    const rawPassDport = (rule.destinationPort || '').trim();

    let portInfo: PortSpecAnalysis;
    if (usesPorts || (rawPassDport !== '' && rawPassDport.toLowerCase() !== 'any')) {
      portInfo = analyzePortSpecForGuard(rule.destinationPort, state, mgmtPorts, {
        allowZeroStartWildcard: true,
      });
      if (portInfo.err) return portInfo.err;
    } else {
      portInfo = {
        isWildcard: true,
        overlapsMgmt: false,
        coversPrivileged: false,
        isBroadSpan: false,
        totalPorts: 0,
      };
    }

    const inspectPassEndpoint = (
      endpointVal: string | undefined,
      isInverted: boolean,
      label: 'source' | 'destination'
    ): { err?: string; isBroadPrefixOrWildcard: boolean; isPublicNonRfc1918: boolean; isApplianceOrLan: boolean } => {
      if (isInverted) {
        return { isBroadPrefixOrWildcard: true, isPublicNonRfc1918: true, isApplianceOrLan: true };
      }
      const trimmed = (endpointVal || '').trim();
      const lower = trimmed.toLowerCase();
      if (!lower || lower === 'any' || lower === '0.0.0.0/0' || lower === '::/0') {
        return { isBroadPrefixOrWildcard: true, isPublicNonRfc1918: true, isApplianceOrLan: label === 'destination' };
      }
      if (lower === 'self' || lower === 'wan_ip' || lower === 'lan_net') {
        return { isBroadPrefixOrWildcard: true, isPublicNonRfc1918: true, isApplianceOrLan: true };
      }

      const checkSingleEntry = (entry: string, aliasType?: string) => {
        const eLower = entry.trim().toLowerCase();
        if (!eLower || eLower === 'any' || eLower === '0.0.0.0/0' || eLower === '::/0') {
          return { isBroadPrefixOrWildcard: true, isPublicNonRfc1918: true, isApplianceOrLan: label === 'destination' };
        }
        if (eLower === 'self' || eLower === 'wan_ip' || eLower === 'lan_net') {
          return { isBroadPrefixOrWildcard: true, isPublicNonRfc1918: true, isApplianceOrLan: true };
        }
        const parsed = parseIpOrCidr(entry);
        if (!parsed) {
          if (aliasType === 'geoip' || aliasType === 'asn' || aliasType === 'urltable' || aliasType === 'fqdn') {
            return { isBroadPrefixOrWildcard: true, isPublicNonRfc1918: true, isApplianceOrLan: false };
          }
          return {
            err: `Invalid or unparseable ${label} endpoint '${entry}' on '${ruleIface}' pass rule`,
            isBroadPrefixOrWildcard: true,
            isPublicNonRfc1918: true,
            isApplianceOrLan: false,
          };
        }
        const minPrefix = parsed.family === 4 ? ctx.policyLimits.maxIpv4PrefixLen : ctx.policyLimits.maxIpv6PrefixLen;
        const broadPrefix = parsed.prefixLen < minPrefix;
        const internal = isCidrWhollyInternal(parsed.normalizedCidr, parsed.family, parsed.prefixLen);
        let hitsAppliance = false;
        for (const hostIp of [...ctx.applianceHostIps, ...ctx.gatewayAndHaIps]) {
          const clean = hostIp.split('/')[0]?.trim();
          if (clean && cidrOverlaps(parsed.normalizedCidr, clean)) {
            hitsAppliance = true;
            break;
          }
        }
        return {
          isBroadPrefixOrWildcard: broadPrefix,
          isPublicNonRfc1918: !internal,
          isApplianceOrLan: hitsAppliance,
        };
      };

      if (trimmed.startsWith('$')) {
        const aliasName = trimmed.slice(1);
        const aliasObj = (state.aliases ?? []).find((a) => a.name === aliasName);
        if (!aliasObj || !aliasObj.entries || aliasObj.entries.length === 0) {
          return {
            err: `Referenced alias '${trimmed}' in ${label} does not exist or has no entries`,
            isBroadPrefixOrWildcard: true,
            isPublicNonRfc1918: true,
            isApplianceOrLan: false,
          };
        }
        let isBroadPrefixOrWildcard = false;
        let isPublicNonRfc1918 = false;
        let isApplianceOrLan = false;
        for (const entry of aliasObj.entries) {
          const res = checkSingleEntry(entry, aliasObj.type);
          if (res.err) return res;
          if (res.isBroadPrefixOrWildcard) isBroadPrefixOrWildcard = true;
          if (res.isPublicNonRfc1918) isPublicNonRfc1918 = true;
          if (res.isApplianceOrLan) isApplianceOrLan = true;
        }
        return { isBroadPrefixOrWildcard, isPublicNonRfc1918, isApplianceOrLan };
      }

      return checkSingleEntry(trimmed);
    };

    const srcAnalysis = inspectPassEndpoint(rule.source, Boolean(rule.invertSource), 'source');
    if (srcAnalysis.err) return srcAnalysis.err;
    const dstAnalysis = inspectPassEndpoint(rule.destination, Boolean(rule.invertDestination), 'destination');
    if (dstAnalysis.err) return dstAnalysis.err;

    const sourceCoversBroadOrPublic = srcAnalysis.isBroadPrefixOrWildcard || srcAnalysis.isPublicNonRfc1918;
    const destIsRestricted = dstAnalysis.isBroadPrefixOrWildcard || dstAnalysis.isApplianceOrLan;

    if (!usesPorts) {
      if (srcAnalysis.isBroadPrefixOrWildcard && destIsRestricted) {
        return `Unscoped wildcard pass rule on '${ruleIface}' is prohibited via MCP`;
      }
      return null;
    }

    if (
      (portInfo.isWildcard || portInfo.overlapsMgmt || portInfo.coversPrivileged || portInfo.isBroadSpan) &&
      (sourceCoversBroadOrPublic || destIsRestricted)
    ) {
      return `Pass rule on '${ruleIface}' exposes management/privileged/broad ports (${rule.destinationPort || 'any'}) to broad/public source or appliance/any destination and is prohibited via MCP`;
    }

    if (srcAnalysis.isBroadPrefixOrWildcard && destIsRestricted) {
      return `Unscoped broad pass rule on '${ruleIface}' (${rule.source || 'any'} -> ${rule.destination || 'any'}) is prohibited via MCP`;
    }

    return null;
  }

  const srcErr = checkEndpoint(rule.source, 'source', true);
  if (srcErr) return srcErr;
  if (rule.destination && rule.destination !== 'any') {
    const dstErr = checkEndpoint(rule.destination, 'destination', false);
    if (dstErr) return dstErr;
  }

  const protectedTcpPorts = ctx.antiLockoutPorts ?? [2966, 22, 9876];
  const protectedUdpPorts = [53, 67, 68, 51820];
  const rawDport = (rule.destinationPort || '').trim();
  const proto = (rule.protocol || 'any').toLowerCase();
  const affectsTcp = proto === 'any' || proto === 'tcp' || proto === 'tcp_udp';
  const affectsUdp = proto === 'any' || proto === 'udp' || proto === 'tcp_udp';
  const protectedPorts = Array.from(
    new Set([
      ...(affectsTcp ? protectedTcpPorts : []),
      ...(affectsUdp ? protectedUdpPorts : []),
    ])
  );

  if ((affectsTcp || affectsUdp) && (!rawDport || rawDport === 'any')) {
    return `Wildcard/empty destinationPort on ${rule.action} rule covers protected ports (${protectedPorts.join(', ')})`;
  }
  const validatePortToken = (part: string): string | null => {
    if (/^\d+$/.test(part)) {
      const portNum = Number(part);
      if (portNum < 1 || portNum > 65535) {
        return `Invalid destinationPort '${part}'`;
      }
      if (protectedPorts.includes(portNum)) {
        return `Blocking protected port ${portNum} is prohibited`;
      }
      return null;
    }
    const rangeMatch = part.match(/^(\d+)\s*[-:]\s*(\d+)$/);
    if (rangeMatch) {
      const start = Math.min(Number(rangeMatch[1]), Number(rangeMatch[2]));
      const end = Math.max(Number(rangeMatch[1]), Number(rangeMatch[2]));
      if (start < 1 || end > 65535) {
        return `Invalid port range '${part}'`;
      }
      const hit = protectedPorts.find((p) => p >= start && p <= end);
      if (hit !== undefined) {
        return `Port range ${part} overlaps protected port ${hit}`;
      }
      return null;
    }
    return `Invalid or unresolvable destinationPort token '${part}'`;
  };
  if (rawDport && rawDport !== 'any') {
    if (rawDport.startsWith('$')) {
      const aliasName = rawDport.slice(1);
      const aliasObj = (state.aliases ?? []).find((a) => a.name === aliasName && a.type === 'port');
      if (!aliasObj || !aliasObj.entries || aliasObj.entries.length === 0) {
        return `Referenced port alias '${rawDport}' in destinationPort does not exist or has no entries`;
      }
      for (const entry of aliasObj.entries) {
        const portErr = validatePortToken(entry.trim());
        if (portErr) return portErr;
      }
    } else {
      const parts = rawDport.split(',').map((s) => s.trim());
      if (parts.length === 0 || parts.some((p) => p.length === 0)) {
        return `Invalid empty destinationPort token in '${rawDport}'`;
      }
      for (const part of parts) {
        const portErr = validatePortToken(part);
        if (portErr) return portErr;
      }
    }
  }
  return null;
}

function validateImportedNatRuleAgainstGuard(
  natRule: DesiredState['nat'][number],
  state: DesiredState,
  ctx: McpGuardContext,
  key: McpApiKey
): string | null {
  for (const [label, val] of [
    ['source', natRule.source],
    ['destination', natRule.destination],
  ] as const) {
    if (val && val.startsWith('$')) {
      const aliasName = val.slice(1);
      const aliasObj = (state.aliases ?? []).find((a) => a.name === aliasName);
      if (!aliasObj || !aliasObj.entries || aliasObj.entries.length === 0) {
        return `NAT ${label} alias '${val}' does not exist or has no entries`;
      }
    }
  }

  if (natRule.type === 'masquerade') {
    const ifaceName = (natRule.interface || '').trim().toLowerCase();
    const matchedIface = (state.interfaces ?? []).find((i) => i.name.toLowerCase() === ifaceName);
    const isWanIface = matchedIface ? inferInterfaceRole(matchedIface) === 'wan' : /^wan\d*$/i.test(ifaceName);
    if (!isWanIface) {
      return `Imported masquerade NAT rule on non-WAN interface '${natRule.interface}' is prohibited via MCP`;
    }
    if (natRule.targetIp && natRule.targetIp !== 'wan_ip') {
      const allowCheck = validateRedirectTargetAllowlist(
        natRule.targetIp,
        key.policyLimits.allowedRedirectTargets
      );
      if (!allowCheck.valid) {
        return allowCheck.reason || `Imported NAT target '${natRule.targetIp}' not in allowedRedirectTargets`;
      }
      const safety = validateMcpTarget(natRule.targetIp, ctx);
      if (!safety.valid) {
        return safety.reason || `Imported NAT target '${natRule.targetIp}' rejected by guard`;
      }
    }
    return null;
  }

  // dnat, binat, snat, nptv6
  const rawTargetIp = (natRule.targetIp || '').trim();
  if (!rawTargetIp) {
    return `Imported ${natRule.type} NAT rule is missing required targetIp`;
  }
  if (natRule.type === 'snat' && rawTargetIp === 'wan_ip') {
    // Outbound SNAT to wan_ip still requires WAN interface check
    const ifaceName = (natRule.interface || '').trim().toLowerCase();
    const matchedIface = (state.interfaces ?? []).find((i) => i.name.toLowerCase() === ifaceName);
    const isWanIface = matchedIface ? inferInterfaceRole(matchedIface) === 'wan' : /^wan\d*$/i.test(ifaceName);
    if (!isWanIface) {
      return `Imported SNAT rule to wan_ip on non-WAN interface '${natRule.interface}' is prohibited via MCP`;
    }
    return null;
  }

  const parsedTarget = parseIpOrCidr(rawTargetIp);
  if (!parsedTarget) {
    return `Imported ${natRule.type} NAT rule has invalid targetIp '${rawTargetIp}'`;
  }

  let allowTarget = parsedTarget.isSingleHost ? parsedTarget.address : rawTargetIp;
  const rawTargetPort = (natRule.targetPort || '').trim();
  if (parsedTarget.isSingleHost && rawTargetPort && /^\d+$/.test(rawTargetPort)) {
    allowTarget = parsedTarget.family === 6 ? `[${parsedTarget.address}]:${rawTargetPort}` : `${parsedTarget.address}:${rawTargetPort}`;
  }
  const allowCheck = validateRedirectTargetAllowlist(allowTarget, key.policyLimits.allowedRedirectTargets);
  if (!allowCheck.valid) {
    return allowCheck.reason || `Imported ${natRule.type} target '${allowTarget}' not in allowedRedirectTargets`;
  }
  const safety = validateMcpTarget(rawTargetIp, ctx);
  if (!safety.valid) {
    return safety.reason || `Imported ${natRule.type} target '${rawTargetIp}' rejected by guard`;
  }

  // Anti-lockout protection on inbound DNAT/BINAT rules: never hijack management/anti-lockout ports
  if (natRule.type === 'dnat' || natRule.type === 'binat') {
    const proto = (natRule.protocol || 'any').toLowerCase();
    const affectsTcp = proto === 'any' || proto === 'tcp' || proto === 'tcp_udp';
    const affectsUdp = proto === 'any' || proto === 'udp' || proto === 'tcp_udp';
    const protectedPorts = new Set<number>([
      ...(affectsTcp ? [...MANAGEMENT_AND_ANTILOCKOUT_PORTS, ...(ctx.antiLockoutPorts ?? [])] : []),
      ...(affectsUdp ? [53, 67, 68, 51820] : []),
    ]);
    if (affectsTcp || affectsUdp) {
      const portInfo = analyzePortSpecForGuard(natRule.destinationPort, state, protectedPorts, {
        allowZeroStartWildcard: true,
      });
      if (portInfo.err) return portInfo.err;
      if (portInfo.isWildcard || portInfo.overlapsMgmt) {
        return `Imported ${natRule.type} NAT rule overlaps protected management/anti-lockout port (${natRule.destinationPort || 'any'})`;
      }
    }
  }

  return null;
}

function isSafeVirtName(val: string): boolean {
  const trimmed = val.trim();
  return Boolean(trimmed) && !trimmed.includes('..') && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(trimmed);
}

// B25: per-key/per-tool in-flight cap for long-running daemon
// operations (virt backup/restore/clone/migrate, NAS cloud-sync, etcd
// snapshot ops — the 120 s calls). At most 2 concurrent runs of the
// same tool per key; further calls fail fast instead of piling up
// against the daemon. Keyed by JSON pair so a ':' inside a key id
// cannot collide two slots. Single-process only, like the rest of
// this file's in-memory state (rate-limit budgets, leases).
const MCP_LONG_RUNNING_TOOLS = new Set([
  'mcp_control_virt_workload',
  'mcp_nas_snapshot_or_scrub',
  'mcp_manage_zfs_nas',
  'mcp_manage_k3s_cluster',
]);
const MCP_MAX_CONCURRENT_PER_KEY_TOOL = 2;
const mcpToolInFlightCounts = new Map<string, number>();
function tryAcquireMcpToolSlot(keyId: string, toolName: string): boolean {
  const slotKey = JSON.stringify([keyId, toolName]);
  const current = mcpToolInFlightCounts.get(slotKey) ?? 0;
  if (current >= MCP_MAX_CONCURRENT_PER_KEY_TOOL) return false;
  mcpToolInFlightCounts.set(slotKey, current + 1);
  return true;
}
function releaseMcpToolSlot(keyId: string, toolName: string): void {
  const slotKey = JSON.stringify([keyId, toolName]);
  const current = mcpToolInFlightCounts.get(slotKey) ?? 0;
  if (current <= 1) {
    mcpToolInFlightCounts.delete(slotKey);
  } else {
    mcpToolInFlightCounts.set(slotKey, current - 1);
  }
}

function isSafeBackupArchivePath(rawPath: string): { valid: boolean; archiveName?: string; reason?: string } {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.startsWith('-') || trimmed.includes('..') || trimmed.includes('\\') || trimmed.includes('\0')) {
    return { valid: false, reason: `Unsafe backupArchivePath '${rawPath}': leading '-' and '..' traversal are prohibited` };
  }
  const base = path.posix.basename(trimmed);
  if (base.includes('..') || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*\.vma\.zst$/.test(base)) {
    return {
      valid: false,
      reason: `Invalid backupArchivePath basename '${base}': must match /^[a-zA-Z0-9][a-zA-Z0-9_.-]*\\.vma\\.zst$/`,
    };
  }
  return { valid: true, archiveName: base };
}

function collectConfiguredLiveMigrationPeers(state: DesiredState | null): Set<string> {
  const peers = new Set<string>();
  if (!state) return peers;

  const applianceOwnIps = new Set<string>();
  for (const iface of state.interfaces ?? []) {
    for (const raw of [iface.ipv4Address, iface.ipv6Address]) {
      const host = raw?.split('/')[0]?.trim();
      const p = host ? parseIpOrCidr(host) : null;
      if (p && p.isSingleHost) applianceOwnIps.add(p.address);
    }
  }

  const addCandidate = (raw?: string | null) => {
    if (!raw || typeof raw !== 'string') return;
    const hostPart = raw.trim().split('/')[0]?.trim();
    if (!hostPart) return;
    const parsed = parseIpOrCidr(hostPart);
    if (!parsed || !parsed.isSingleHost) return;
    const immList = parsed.family === 4 ? IMMUTABLE_PROTECTED_CIDRS_V4 : IMMUTABLE_PROTECTED_CIDRS_V6;
    if (immList.some((c) => cidrOverlaps(parsed.normalizedCidr, c))) return;
    if (applianceOwnIps.has(parsed.address)) return;
    peers.add(parsed.address);
  };

  addCandidate(state.ha?.peerAddress);
  addCandidate(state.ha?.peerIp);
  addCandidate(state.ha?.conntrackSync?.peerAddress);
  addCandidate(state.ha?.sqliteSync?.peerAddress);
  for (const vi of state.ha?.vrrpInstances ?? []) {
    const anyVi = vi as unknown as { peerAddress?: string; peerIp?: string; unicastPeers?: string[] };
    addCandidate(anyVi.peerAddress);
    addCandidate(anyVi.peerIp);
    if (Array.isArray(anyVi.unicastPeers)) {
      for (const up of anyVi.unicastPeers) addCandidate(up);
    }
  }

  for (const peer of state.topology?.peers ?? []) {
    if (peer.enabled === false || !peer.apiUrl) continue;
    try {
      const u = new URL(peer.apiUrl.trim());
      const host = u.hostname.replace(/^\[|\]$/g, '');
      addCandidate(host);
    } catch {
      // ignore invalid URL
    }
  }

  for (const node of state.fleet?.nodes ?? []) {
    addCandidate(node.ip);
    addCandidate(node.wireguard?.tunnelIp);
  }

  return peers;
}

function getProtectedSystemZfsPools(): Set<string> {
  const pools = new Set<string>(PROTECTED_SYSTEM_ZFS_POOLS_BASE);
  const systemMountpoints = new Set(['/', '/boot', '/var', '/var/lib', '/etc', '/usr', '/opt']);
  try {
    const mountsPath = process.env.AXONWALL_PROC_MOUNTS_PATH?.trim() || '/proc/mounts';
    if (fs.existsSync(mountsPath)) {
      const raw = fs.readFileSync(mountsPath, 'utf8');
      for (const line of raw.split('\n')) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 3 && parts[2] === 'zfs' && parts[1] && systemMountpoints.has(parts[1])) {
          const pool = parts[0]?.split('/')[0]?.trim();
          if (pool) pools.add(pool.toLowerCase());
        }
      }
    }
  } catch {
    // ignore unreadable mounts file
  }
  try {
    const cmdlinePath = process.env.AXONWALL_PROC_CMDLINE_PATH?.trim() || '/proc/cmdline';
    if (fs.existsSync(cmdlinePath)) {
      const cmdline = fs.readFileSync(cmdlinePath, 'utf8');
      for (const tok of cmdline.trim().split(/\s+/)) {
        const m = tok.match(/^(?:root=ZFS=|zfs=)([a-zA-Z0-9_.:-]+)/i);
        if (m && m[1]) {
          const pool = m[1].split('/')[0]?.trim();
          if (pool) pools.add(pool.toLowerCase());
        }
      }
    }
  } catch {
    // ignore unreadable cmdline file
  }
  return pools;
}

function extractZfsRootPool(datasetOrPool: string): string {
  const trimmed = datasetOrPool.trim();
  if (!trimmed || trimmed.startsWith('/') || trimmed.endsWith('/') || trimmed.includes('//')) {
    return '';
  }
  return trimmed.split('/')[0]?.trim().toLowerCase() ?? '';
}

function escapeLogsQlString(raw: string): string {
  return raw.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function splitLogsQlFirstPipe(query: string): { filterPart: string; pipeTail: string } {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < query.length; i++) {
    const ch = query[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '|' && !inSingle && !inDouble) {
      return {
        filterPart: query.slice(0, i).trim(),
        pipeTail: query.slice(i).trim(),
      };
    }
  }
  return { filterPart: query.trim(), pipeTail: '' };
}

function parseWindowToMinutes(raw: string): number {
  const m = raw.trim().match(/^(\d+)\s*([smhdw]?)$/i);
  if (!m) return 60;
  const n = Number(m[1]);
  if (!Number.isFinite(n) || n <= 0) return 60;
  const unit = (m[2] || 'm').toLowerCase();
  let minutes = n;
  if (unit === 's') minutes = Math.ceil(n / 60);
  else if (unit === 'h') minutes = n * 60;
  else if (unit === 'd') minutes = n * 1440;
  else if (unit === 'w') minutes = n * 10080;
  return Math.min(525600, Math.max(1, Math.floor(minutes)));
}

async function buildGuardContext(key: McpApiKey, clientIp: string): Promise<{
  ctx: McpGuardContext;
  activeLeasesCount: number;
}> {
  const applianceHostIps = new Set<string>(['192.168.1.1']);
  const gatewayAndHaIps = new Set<string>();
  const antiLockoutPorts = new Set<number>([2966, 22, 9876]);
  let activeLeasesCount = 0;

  // 1. Inspect local DesiredState
  const state = loadLocalDesiredState();
  if (state) {
    for (const p of state.system?.antiLockout?.ports ?? []) {
      antiLockoutPorts.add(p);
    }
    for (const iface of state.interfaces ?? []) {
      if (iface.ipv4Address) applianceHostIps.add(iface.ipv4Address.split('/')[0]!);
      if (iface.ipv6Address) applianceHostIps.add(iface.ipv6Address.split('/')[0]!);
      if (iface.ipv4Gateway) gatewayAndHaIps.add(iface.ipv4Gateway.split('/')[0]!);
      if (iface.ipv6Gateway) gatewayAndHaIps.add(iface.ipv6Gateway.split('/')[0]!);
    }
    for (const gw of state.gateways ?? []) {
      if (gw.gatewayIp) gatewayAndHaIps.add(gw.gatewayIp.split('/')[0]!);
    }
    if (state.ha?.peerIp) gatewayAndHaIps.add(state.ha.peerIp.split('/')[0]!);
    if (state.ha?.peerAddress) gatewayAndHaIps.add(state.ha.peerAddress.split('/')[0]!);
  }

  // 2. Query live posture & leases from axonwalld if running
  const postureRes = await callAxonwalldApi('GET', '/v1/mcp/posture');
  if (!postureRes.ok || !postureRes.data || !Array.isArray(postureRes.data.leases)) {
    // Hunt2 suspected (lease-cap race): a posture-endpoint failure
    // used to count 0 active leases, so lease-creating tools
    // sailed past maxActiveLeases whenever the daemon was wedged.
    // Fail closed: report the cap as reached. (Parallel-call
    // races within the cap remain daemon-enforced territory.)
    activeLeasesCount = key.policyLimits.maxActiveLeases;
  }
  if (postureRes.ok && postureRes.data) {
    for (const ip of postureRes.data.posture?.applianceIps ?? []) {
      applianceHostIps.add(ip);
    }
    for (const ip of postureRes.data.posture?.gatewayAndHaIps ?? []) {
      gatewayAndHaIps.add(ip);
    }
    for (const p of postureRes.data.posture?.antiLockoutPorts ?? []) {
      antiLockoutPorts.add(Number(p));
    }
    if (Array.isArray(postureRes.data.leases)) {
      activeLeasesCount = postureRes.data.leases.filter(
        (l: any) => l.createdByKeyId === key.id
      ).length;
    }
  }

  return {
    ctx: {
      applianceHostIps: Array.from(applianceHostIps),
      gatewayAndHaIps: Array.from(gatewayAndHaIps),
      callerIp: clientIp,
      antiLockoutPorts: Array.from(antiLockoutPorts),
      policyLimits: key.policyLimits,
    },
    activeLeasesCount,
  };
}

// ============================================================================
// MCP Tool & Resource Definitions
// ============================================================================

export const MCP_RESOURCES_CATALOG = [
  {
    uri: 'axonwall://system/overview',
    name: 'EluvixOS Appliance & Security Posture Overview',
    description: 'Appliance version, interfaces, protected management IPs, HA status, and active MCP key policy limits.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://telemetry/interfaces',
    name: 'Live Interface Traffic Counters',
    description: 'Real-time RX/TX bytes, packets, drops, and errors across all firewall interfaces.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://telemetry/alerts/suricata',
    name: 'Suricata IDS/IPS Threat Alerts',
    description: 'Recent Suricata EVE JSON threat alerts, anomalies, and DNS/TLS inspection events.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://telemetry/flows/top',
    name: 'Top Active Conntrack Network Flows',
    description: 'Highest-volume active kernel conntrack sessions ranked by bytes transferred.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://firewall/tactical-leases',
    name: 'Active AI / MCP Tactical Traffic Control Leases',
    description: 'All currently active TTL-bounded blackholes, tc shapers/tarpits, DNAT redirects, and DNS sinkholes.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://firewall/ruleset-summary',
    name: 'Declarative Firewall, NAT & Shaper Summary',
    description: 'Redacted summary of declarative firewall rules, NAT mappings, aliases, static routes, and QoS queues.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://topology/nastymap',
    name: 'NastyMap Network Topology & Host Inventory',
    description: 'Discovered LAN/OPT hosts, ARP neighbor table, and DHCP leases.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://audit/mcp-trail',
    name: 'Tamper-Evident MCP Audit Trail',
    description: 'Recent SHA-256 hash-chained MCP tool invocation records and chain verification status.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://ebpf/dataplane',
    name: 'Ring-0 eBPF XDP Dataplane & BPF-LSM Posture',
    description:
      'Dual-stack IPv4/IPv6 + 802.1Q/802.1ad VLAN XDP LRU flow telemetry, per-CPU XDP PASS/DROP verdicts, active TTL-bounded XDP drops, and 5-hook CO-RE BPF-LSM enforcement events.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://ebpf/bpf-tokens',
    name: 'Linux 6.9+ BPF_TOKEN_CREATE Unprivileged Delegation Registry',
    description:
      'Kernel BTF capabilities (BPF_TOKEN_CREATE, lsm/bpf_token_create, lsm/bpf_token_cmd), curated least-privilege presets, configured delegation profiles, and live /proc/self/mountinfo bpffs delegations.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://virt/workloads',
    name: 'KVM Virtual Machines, Unprivileged LXC & vnet eBPF Telemetry',
    description:
      'KVM/QEMU guests, LXC containers (including CLONE_NEWUSER + BPF_TOKEN status), VFIO/IOMMU PCI inventory, and host TAP/veth XDP/traffic counters.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://k3s/cluster',
    name: 'K3s Kubernetes Cluster, CNI & UserNS BPF_TOKEN Posture',
    description:
      'K3s HA control-plane status, nodes, OpenEBS ZFS PVCs, CNI bridge/vxlan dataplane counters, and K3s UserNS BPF_TOKEN delegation profiles.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://nas/storage-telemetry',
    name: 'OpenZFS Deep Storage, ARC/L2ARC & ZIL/SLOG Telemetry',
    description:
      'ZFS pool health, dataset utilization, /proc/spl/kstat/zfs/arcstats hit/miss ratios, ZIL/SLOG sync commit counters, per-pool ZIO queue depth, snapshots, and SMB/NFS/iSCSI status.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://security/rootkit-posture',
    name: 'Ghost-in-the-Ring Kernel & io_uring Rootkit Posture',
    description:
      'BPF-LSM (s_dev, i_ino) binary allowlist, io_uring ring auditing, hidden LKM/BPF checks, and UserNS BPF_TOKEN Ring-0 isolation verdicts.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://k3s/etcd-snapshots',
    name: 'K3s Embedded Etcd Disaster Recovery Snapshots',
    description:
      'Inventory of embedded etcd cluster snapshots stored on the appliance for single-click K3s HA control-plane recovery.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://virt/libvirt-domains',
    name: 'Libvirt XML Domain Definitions for KVM Virtual Machines',
    description:
      'Standard <domain type=\'kvm\'> Libvirt XML definitions exported for all registered KVM/QEMU virtual machines.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://observability/offload-status',
    name: 'Observability & Telemetry Offload Status',
    description:
      'Live Edge-to-Central-Analytics offload queue depths, drop counters, last push timestamps, and configured VictoriaMetrics/VictoriaLogs/ClickHouse endpoints. Requires scope: mcp:telemetry:read.',
    mimeType: 'application/json',
  },
  {
    uri: 'axonwall://observability/nodes',
    name: 'Multi-Node Analytics Node Directory',
    description:
      'All edge routers and satellites observed across ClickHouse netflow_flows and VictoriaMetrics (nodeId, nodeName, exporterIp, flow count, lastSeenMs). Requires scope: mcp:telemetry:read.',
    mimeType: 'application/json',
  },
];

export const MCP_TOOLS_CATALOG = [
  {
    name: 'mcp_query_flows',
    description:
      'Query live Linux kernel conntrack flows (/proc/net/nf_conntrack) to inspect active connections, byte volume, protocol, and NAT states. Requires scope: mcp:telemetry:read.',
    inputSchema: {
      type: 'object',
      properties: {
        srcIp: { type: 'string', description: 'Filter by source IP address' },
        dstIp: { type: 'string', description: 'Filter by destination IP address' },
        protocol: { type: 'string', enum: ['any', 'tcp', 'udp', 'icmp'], default: 'any' },
        state: { type: 'string', description: 'Optional TCP state filter (e.g. ESTABLISHED, SYN_SENT)' },
        port: { type: 'number', description: 'Filter by source or destination port (1-65535)' },
        minBytes: { type: 'number', description: 'Minimum bytes transferred' },
        limit: { type: 'number', default: 50, description: 'Max flows to return (1-500)' },
      },
    },
  },
  {
    name: 'mcp_query_threat_events',
    description:
      'Search Suricata IDS/IPS EVE threat alerts and active SOAR/MCP blocklists. Requires scope: mcp:telemetry:read.',
    inputSchema: {
      type: 'object',
      properties: {
        srcIp: { type: 'string', description: 'Filter alerts by source IP' },
        dstIp: { type: 'string', description: 'Filter alerts by destination IP' },
        signatureContains: { type: 'string', description: 'Case-insensitive substring match on alert signature' },
        limit: { type: 'number', default: 50 },
      },
    },
  },
  {
    name: 'mcp_inspect_host_context',
    description:
      'Retrieve comprehensive 360-degree forensics on a single IP: ARP/MAC neighbor entry, Kea DHCP lease hostname, active conntrack flows, Suricata IDS alerts, and active MCP tactical leases. Requires scope: mcp:telemetry:read.',
    inputSchema: {
      type: 'object',
      properties: {
        ipAddress: { type: 'string', description: 'IPv4 or IPv6 host address to inspect' },
      },
      required: ['ipAddress'],
    },
  },
  {
    name: 'mcp_capture_packet_sample',
    description:
      'Run a strictly bounded live BPF packet capture (max 100 packets, max 15s) on a firewall interface and return dissected packet headers/info. Requires scope: mcp:pcap:capture.',
    inputSchema: {
      type: 'object',
      properties: {
        interface: { type: 'string', default: 'wan', description: 'Logical or kernel interface name (wan, lan, opt1, any)' },
        srcIp: { type: 'string', description: 'Optional source host IP filter' },
        dstIp: { type: 'string', description: 'Optional destination host IP filter' },
        protocol: { type: 'string', enum: ['any', 'tcp', 'udp', 'icmp', 'icmp6', 'arp'], default: 'any' },
        port: { type: 'number', description: 'Optional L4 port filter (1-65535)' },
        maxPackets: { type: 'number', default: 25, description: 'Number of packets to capture (1-100)' },
        durationSeconds: { type: 'number', default: 5, description: 'Capture timeout in seconds (1-15)' },
      },
    },
  },
  {
    name: 'mcp_blackhole_traffic',
    description:
      'Immediately blackhole/quarantine an offending IP or CIDR at the kernel level (nftables table inet axonwall_mcp drop/reject or kernel blackhole route), optionally severing established C2 sockets via conntrack -D and broadcasting to fleet satellites. Protected appliance/gateway/caller IPs and anti-lockout ports are strictly immune. Requires scope: mcp:traffic:blackhole.',
    inputSchema: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'Target IP or CIDR (must satisfy key blast-radius prefix limit, e.g. >= /24)' },
        mode: { type: 'string', enum: ['nft_drop', 'nft_reject', 'route_blackhole'], default: 'nft_drop' },
        direction: { type: 'string', enum: ['both', 'inbound', 'outbound'], default: 'both' },
        protocol: { type: 'string', enum: ['any', 'tcp', 'udp', 'icmp'], default: 'any' },
        port: { type: 'number', description: 'Optional specific L4 destination port to block (1-65535)' },
        killActiveConnections: { type: 'boolean', default: true, description: 'Sever established conntrack sessions immediately' },
        propagateToFleet: { type: 'boolean', default: false, description: 'Broadcast block to connected fleet satellites (requires mcp:fleet:broadcast)' },
        ttlSeconds: { type: 'number', default: 3600, description: 'Mandatory self-healing lease TTL in seconds (10-604800)' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string', description: 'Detailed security justification (min 10 chars)' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string', description: 'Optional MITRE ATT&CK ID (e.g. T1071.001)' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['target', 'audit'],
    },
  },
  {
    name: 'mcp_shape_traffic',
    description:
      'Dynamically throttle bandwidth (Linux tc HTB) and/or inject artificial tarpit latency, jitter, or packet loss (tc netem) and DSCP markings for a suspicious IP or subnet (e.g. suspected data exfiltration or aggressive scanner). Requires scope: mcp:traffic:shape.',
    inputSchema: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'Target IP or CIDR to throttle/tarpit' },
        interface: { type: 'string', default: 'wan', description: 'Interface to attach shaper class on' },
        direction: { type: 'string', enum: ['both', 'egress', 'ingress'], default: 'both' },
        rateKbps: { type: 'number', description: 'Guaranteed/throttled bandwidth in kbps (min 8)' },
        ceilKbps: { type: 'number', description: 'Ceiling bandwidth in kbps' },
        latencyMs: { type: 'number', default: 0, description: 'Injected tarpit delay in ms (0-5000)' },
        jitterMs: { type: 'number', default: 0, description: 'Delay jitter in ms (0-1000)' },
        packetLossPercent: { type: 'number', default: 0, description: 'Artificial packet loss % (0-50)' },
        dscpMark: { type: 'number', description: 'Optional DSCP codepoint (0-63) to stamp on packets' },
        ttlSeconds: { type: 'number', default: 3600 },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['target', 'rateKbps', 'audit'],
    },
  },
  {
    name: 'mcp_redirect_traffic',
    description:
      'Transparently steer traffic from a specific attacker IP/CIDR toward an isolated deception honeypot (attacker-scoped DNAT in table inet axonwall_mcp) or policy-routing scrubbing gateway without affecting normal users. Target destination MUST be in the MCP key allowedRedirectTargets allowlist. Requires scope: mcp:traffic:redirect.',
    inputSchema: {
      type: 'object',
      properties: {
        source: { type: 'string', description: 'Attacker source IP or CIDR to redirect' },
        originalDstIp: { type: 'string', description: 'Optional original destination IP being targeted' },
        originalDstPort: { type: 'number', description: 'Optional original destination port (e.g. 22, 445, 3389)' },
        protocol: { type: 'string', enum: ['tcp', 'udp', 'any'], default: 'tcp' },
        redirectType: { type: 'string', enum: ['dnat_honeypot', 'policy_route'], default: 'dnat_honeypot' },
        targetDestination: {
          type: 'string',
          description: 'Honeypot IP[:port] or policy-route gateway IP (must match key allowedRedirectTargets)',
        },
        masqueradeReturn: { type: 'boolean', default: true },
        ttlSeconds: { type: 'number', default: 3600 },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['source', 'targetDestination', 'audit'],
    },
  },
  {
    name: 'mcp_sinkhole_dns',
    description:
      'Dynamically sinkhole a malicious C2 or phishing domain in Unbound DNS (local-zone override) with automatic TTL expiry. Requires scope: mcp:traffic:redirect.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Fully qualified domain name to sinkhole (e.g. c2.badactor.example)' },
        sinkholeIp: { type: 'string', default: '0.0.0.0', description: 'IP to return (0.0.0.0 or allowed honeypot IP)' },
        includeSubdomains: { type: 'boolean', default: true },
        ttlSeconds: { type: 'number', default: 3600 },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['domain', 'audit'],
    },
  },
  {
    name: 'mcp_revert_lease',
    description:
      'Immediately revert and remove a specific tactical lease (blackhole, traffic shaper, redirect, or DNS sinkhole) by its leaseId.',
    inputSchema: {
      type: 'object',
      properties: {
        leaseId: { type: 'string', description: 'The leaseId returned when the tactical action was created' },
        reason: { type: 'string', description: 'Reason for reverting the tactical lease' },
      },
      required: ['leaseId', 'reason'],
    },
  },
  {
    name: 'mcp_emergency_clear_all',
    description:
      'Emergency panic switch: immediately flush all AI/MCP tactical blackholes, tc shapers, redirects, and DNS sinkholes from the kernel.',
    inputSchema: {
      type: 'object',
      properties: {
        reason: { type: 'string', description: 'Audit reason for emergency flush' },
      },
      required: ['reason'],
    },
  },
  {
    name: 'mcp_propose_firewall_rule',
    description:
      'Stage a persistent declarative firewall rule into DesiredState, and optionally apply it with mandatory Commit-Confirm automatic rollback protection. Requires mcp:firewall:write (and mcp:firewall:apply if applyImmediately=true). When applied, the response returns the jobId: confirm it with mcp_confirm_apply before the commit-confirm window expires or the daemon auto-rolls the ruleset back.',
    inputSchema: {
      type: 'object',
      properties: {
        rule: {
          type: 'object',
          description: 'Declarative FirewallRule object (interface, direction, action, protocol, source, destination, destinationPort, description)',
        },
        applyImmediately: { type: 'boolean', default: false },
        confirmTimeoutSeconds: { type: 'number', default: 120, description: 'Commit-Confirm rollback watchdog timer (60-600s)' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['rule', 'audit'],
    },
  },
  {
    name: 'mcp_confirm_apply',
    description:
      'Confirm a firewall rule apply that was applied with Commit-Confirm protection (mcp_propose_firewall_rule with applyImmediately=true), promoting it to last-known-good so the daemon does not auto-roll it back. Pass the jobId returned by the propose call. Requires mcp:firewall:apply.',
    inputSchema: {
      type: 'object',
      properties: {
        jobId: { type: 'string', description: 'The jobId returned by mcp_propose_firewall_rule when the rule was applied' },
        reason: { type: 'string', description: 'Optional reason for confirming the apply' },
      },
      required: ['jobId'],
    },
  },
  {
    name: 'mcp_inspect_ebpf_dataplane',
    description:
      'Inspect unified Ring-0 eBPF telemetry: dual-stack IPv4/IPv6 + 802.1Q/802.1ad VLAN XDP LRU flow maps, per-CPU XDP PASS/DROP verdicts, active TTL-bounded XDP drops, 5-hook CO-RE BPF-LSM enforcement events, Linux 6.9+ BPF_TOKEN_CREATE profiles, and cross-duty Virt/K3s/NAS dataplane posture. Requires scope: mcp:ebpf:read.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'number', default: 50, description: 'Max XDP flows to return (1-200)' },
      },
    },
  },
  {
    name: 'mcp_xdp_fast_drop',
    description:
      'Program or remove a wire-speed Ring-0 XDP_DROP entry (pre-sk_buff, pre-conntrack) for an offending IPv4/IPv6 host OR CIDR subnet prefix (via BPF_MAP_TYPE_LPM_TRIE cidr_block4_map / cidr_block6_map), or configure per-source XDP TCP SYN-flood PPS rate limiting. Enforces blast-radius prefix limits and appliance/gateway/HA/caller anti-lockout immunity. Requires scope: mcp:ebpf:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['block', 'unblock', 'set_syn_limit'], default: 'block' },
        ipAddress: {
          type: 'string',
          description: 'IPv4/IPv6 host address OR CIDR subnet prefix (e.g. 198.51.100.0/24 or 2001:db8:dead::/48) to drop/unblock at NIC XDP layer',
        },
        synFloodLimitPps: {
          type: 'number',
          description: 'Per-source TCP SYN packet-per-second cap enforced in XDP ring-0 when action="set_syn_limit" (0 disables)',
        },
        ttlSeconds: { type: 'number', default: 900, description: 'Kernel monotonic TTL in seconds before auto-expiry (10-604800)' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string', description: 'Security justification (min 10 chars)' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['audit'],
    },
  },
  {
    name: 'mcp_manage_bpf_token_profile',
    description:
      'Create, update, or delete a Linux 6.9+ BPF_TOKEN_CREATE least-privilege bpffs delegation profile (delegate_cmds, delegate_progs, delegate_maps, delegate_attachs) for unprivileged user-namespace workloads. Strictly rejects Ring-0 memory/tracing programs (kprobe, tracepoint, raw_tracepoint, perf_event, tracing, lsm, struct_ops, ext, syscall) that expose bpf_probe_read_kernel(). Requires scope: mcp:ebpf:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        operation: { type: 'string', enum: ['upsert', 'delete'], default: 'upsert' },
        id: { type: 'string', description: 'Profile identifier (e.g. k3s-cilium-userns or ct-105)' },
        targetKind: { type: 'string', enum: ['lxc', 'k3s-pod', 'standalone'], default: 'standalone' },
        targetRef: { type: 'string', description: 'Target LXC CTID or K3s namespace/pod selector' },
        preset: {
          type: 'string',
          enum: ['socket-observability', 'network-dataplane', 'cgroup-microsegmentation', 'custom'],
          default: 'network-dataplane',
        },
        enabled: { type: 'boolean', default: true },
        delegateCmds: { type: 'string', description: 'Optional colon-delimited bpf_cmd bitmask (e.g. prog_load:map_create:btf_load:link_create)' },
        delegateProgs: { type: 'string', description: 'Optional colon-delimited safe networking bpf_prog_type bitmask (e.g. xdp:sched_cls:cgroup_skb)' },
        delegateMaps: { type: 'string', description: 'Optional colon-delimited bpf_map_type bitmask' },
        delegateAttachs: { type: 'string', description: 'Optional colon-delimited bpf_attach_type bitmask' },
        auditViaBpfLsm: { type: 'boolean', default: true },
        description: { type: 'string' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['id', 'audit'],
    },
  },
  {
    name: 'mcp_inspect_virt_workloads',
    description:
      'Inspect KVM/QEMU virtual machines, unprivileged LXC containers (including CLONE_NEWUSER + BPF_TOKEN status), VFIO/IOMMU PCI devices, backups, and host TAP/veth XDP dataplane stats. Requires scope: mcp:virt:read.',
    inputSchema: {
      type: 'object',
      properties: {
        includeBackups: { type: 'boolean', default: true },
        includePci: { type: 'boolean', default: true },
      },
    },
  },
  {
    name: 'mcp_control_virt_workload',
    description:
      'Execute lifecycle and enterprise hypervisor operations (start, stop, reboot, pause, resume, backup, restore, snapshot, rollback, clone, live_migrate, qga_interfaces, export_libvirt_xml) on a KVM virtual machine or LXC container. Anti-lockout guard prevents stopping or pausing Hosted Edge / transit NGFW VMs. Requires scope: mcp:virt:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        workloadType: { type: 'string', enum: ['vm', 'lxc'] },
        id: { type: 'number', description: 'VMID or CTID (100-99999)' },
        action: {
          type: 'string',
          enum: [
            'start',
            'stop',
            'reboot',
            'pause',
            'resume',
            'backup',
            'restore',
            'snapshot',
            'rollback',
            'clone',
            'live_migrate',
            'qga_interfaces',
            'export_libvirt_xml',
          ],
        },
        force: { type: 'boolean', default: false },
        storagePool: { type: 'string', description: 'Optional ZFS pool for backup/restore action' },
        snapshotName: { type: 'string', description: 'Snapshot label for snapshot or rollback actions' },
        backupArchivePath: { type: 'string', description: 'Backup archive filename (.vma.zst) for restore action' },
        newId: { type: 'number', description: 'Target VMID for clone action (100-99999)' },
        newName: { type: 'string', description: 'Target VM name for clone action' },
        linkedClone: { type: 'boolean', default: true, description: 'Use instant zero-copy ZFS linked clone (true) or independent full clone (false)' },
        targetHostIp: { type: 'string', description: 'Target peer hypervisor IP for live_migrate action' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['workloadType', 'id', 'action', 'audit'],
    },
  },
  {
    name: 'mcp_configure_lxc_bpf_token',
    description:
      'Declaratively enable, update, or disable Linux 6.9+ BPF_TOKEN_CREATE bpffs delegation + LIBBPF_BPF_TOKEN_PATH=/sys/fs/bpf on an unprivileged LXC container (CLONE_NEWUSER) in DesiredState (virt.yaml) and register its profile with axonwalld. Rejects privileged containers and Ring-0 tracing programs. Requires scopes: mcp:virt:manage AND mcp:ebpf:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        ctid: { type: 'number', description: 'Target unprivileged LXC CTID (100-99999)' },
        enabled: { type: 'boolean', description: 'Enable or disable BPF_TOKEN delegation on this container' },
        preset: {
          type: 'string',
          enum: ['socket-observability', 'network-dataplane', 'cgroup-microsegmentation', 'custom'],
          default: 'network-dataplane',
        },
        delegateCmds: { type: 'string' },
        delegateProgs: { type: 'string' },
        delegateMaps: { type: 'string' },
        delegateAttachs: { type: 'string' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['ctid', 'enabled', 'audit'],
    },
  },
  {
    name: 'mcp_inspect_k3s_cluster',
    description:
      'Inspect K3s Kubernetes HA cluster health, node inventory, OpenEBS ZFS PVCs, CNI bridge/vxlan traffic & XDP program attachments, and K3s UserNS BPF_TOKEN delegation profiles. Requires scope: mcp:k3s:read.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  {
    name: 'mcp_render_k3s_bpf_token_manifest',
    description:
      'Render a hardened Kubernetes Pod or DaemonSet YAML manifest using hostUsers: false (UserNamespacesSupport=true), LIBBPF_BPF_TOKEN_PATH=/sys/fs/bpf, RuntimeDefault seccomp, and a delegated bpffs mount for Linux 6.9+ unprivileged eBPF workloads. This creates/enables a BPF_TOKEN profile (enabled:true), so it requires scope: mcp:ebpf:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        profileId: { type: 'string', default: 'k3s-net-dataplane' },
        preset: {
          type: 'string',
          enum: ['socket-observability', 'network-dataplane', 'cgroup-microsegmentation'],
          default: 'network-dataplane',
        },
        workloadName: { type: 'string', default: 'ebpf-packet-inspector' },
        namespace: { type: 'string', default: 'default' },
        image: { type: 'string', default: 'ghcr.io/cilium/cilium:v1.16.4' },
        kind: { type: 'string', enum: ['Pod', 'DaemonSet'], default: 'Pod' },
      },
    },
  },
  {
    name: 'mcp_inspect_nas_storage',
    description:
      'Inspect OpenZFS pools, datasets, physical disk SMART/inventory, snapshots, SMB/NFS/iSCSI shares, and deep /proc/spl/kstat/zfs telemetry (ARC/L2ARC hit ratios, ZIL/SLOG sync commits, per-pool ZIO queue depth). Requires scope: mcp:nas:read.',
    inputSchema: {
      type: 'object',
      properties: {
        includeDisks: { type: 'boolean', default: true },
        includeSnapshots: { type: 'boolean', default: true },
      },
    },
  },
  {
    name: 'mcp_nas_snapshot_or_scrub',
    description:
      'Execute enterprise OpenZFS NAS operations (snapshot, rollback, delete_snapshot, scrub, trim, checkpoint, discard_checkpoint, unlock_dataset, lock_dataset, smart_test, cloud_sync) with strict ZFS identifier sanitization and SHA-256 hash-chained audit logging. Requires scope: mcp:nas:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: [
            'snapshot',
            'rollback',
            'delete_snapshot',
            'scrub',
            'trim',
            'checkpoint',
            'discard_checkpoint',
            'unlock_dataset',
            'lock_dataset',
            'smart_test',
            'cloud_sync',
          ],
        },
        target: {
          type: 'string',
          description: 'ZFS dataset (e.g. tank/vms), snapshot (dataset@label), pool (tank), block device (/dev/nvme0n1), or cloud-sync task name',
        },
        snapshotLabel: { type: 'string', description: 'Optional snapshot label (e.g. pre-upgrade)' },
        keyMaterial: { type: 'string', description: 'Optional passphrase/hex key when unlocking an AES-256-GCM ZFS dataset' },
        smartTestType: { type: 'string', enum: ['short', 'long'], default: 'short' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['action', 'target', 'audit'],
    },
  },
  {
    name: 'mcp_manage_zfs_nas',
    description:
      'Unified enterprise OpenZFS NAS/SAN lifecycle tool (paired with mcp_nas_snapshot_or_scrub) supporting snapshot, rollback, delete_snapshot, scrub, trim, checkpoint, discard_checkpoint, unlock_dataset, lock_dataset, smart_test, and cloud_sync with root-pool protection and SHA-256 hash-chained audit logging. Requires scope: mcp:nas:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: [
            'snapshot',
            'rollback',
            'delete_snapshot',
            'scrub',
            'trim',
            'checkpoint',
            'discard_checkpoint',
            'unlock_dataset',
            'lock_dataset',
            'smart_test',
            'cloud_sync',
          ],
        },
        target: {
          type: 'string',
          description: 'ZFS dataset (e.g. tank/vms), snapshot (dataset@label), pool (tank), block device (/dev/nvme0n1), or cloud-sync task name',
        },
        snapshotLabel: { type: 'string', description: 'Optional snapshot label (e.g. pre-upgrade)' },
        keyMaterial: { type: 'string', description: 'Optional passphrase/hex key when unlocking an AES-256-GCM ZFS dataset' },
        smartTestType: { type: 'string', enum: ['short', 'long'], default: 'short' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['action', 'target', 'audit'],
    },
  },
  {
    name: 'mcp_manage_k3s_cluster',
    description:
      'Manage K3s embedded etcd cluster disaster recovery snapshots (etcd_snapshot_list, etcd_snapshot_save, etcd_snapshot_restore) with strict filename sanitization and SHA-256 hash-chained audit logging. Requires scope: mcp:k3s:manage.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['etcd_snapshot_list', 'etcd_snapshot_save', 'etcd_snapshot_restore'] },
        snapshotName: { type: 'string', description: 'Snapshot name for save or restore' },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['action', 'audit'],
    },
  },
  {
    name: 'mcp_import_competitor_config',
    description:
      'Parse, audit, and optionally stage legacy configurations from OPNsense, pfSense, Proxmox VE 8.x, TrueNAS SCALE, VyOS, MikroTik RouterOS, Cisco ASA, iptables, or firewalld into unified EluvixOS DesiredState (translating firewall/NAT rules, KVM VMs, LXC containers, ZFS pools/datasets, and SMB/NFS shares). Requires scope: mcp:firewall:write.',
    inputSchema: {
      type: 'object',
      properties: {
        vendor: {
          type: 'string',
          enum: ['pfsense', 'opnsense', 'vyos', 'mikrotik', 'iptables', 'cisco', 'firewalld', 'proxmox', 'truenas'],
          description: 'Optional explicit vendor format (auto-detected when omitted)',
        },
        rawConfig: { type: 'string', description: 'Raw XML, JSON, .conf, .rsc, or CLI export text' },
        stageToDesiredState: {
          type: 'boolean',
          default: false,
          description: 'When true, merges imported objects into /etc/eluvixos/*.yaml DesiredState (dry-run preview when false)',
        },
        audit: {
          type: 'object',
          properties: {
            reason: { type: 'string' },
            incidentId: { type: 'string' },
            mitreTechniqueId: { type: 'string' },
            confidence: { type: 'number' },
          },
          required: ['reason'],
        },
      },
      required: ['rawConfig'],
    },
  },
  {
    name: 'mcp_query_metrics',
    description:
      'Execute a PromQL instant or range query against the configured VictoriaMetrics time-series backend to inspect edge/satellite CPU, memory, interface throughput, conntrack, or SD-WAN RTT/loss metrics. Requires scope: mcp:telemetry:read.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'PromQL query expression (e.g. axonwall_up or avg_over_time(axonwall_cpu_usage_percent[5m]))' },
        start: { type: 'number', description: 'Optional Unix timestamp (seconds) for range query start' },
        end: { type: 'number', description: 'Optional Unix timestamp (seconds) for range query end' },
        step: { type: 'number', default: 60, description: 'Optional range query step in seconds' },
      },
      required: ['query'],
    },
  },
  {
    name: 'mcp_query_logs',
    description:
      'Query VictoriaLogs using LogsQL across NFLOG firewall drops, journald, Suricata IDS, CrowdSec, Kea DHCP, and Unbound DNS logs. Requires scope: mcp:telemetry:read.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', default: '*', description: 'LogsQL filter string (default "*")' },
        nodeId: { type: 'string', description: 'Optional node_id filter' },
        source: { type: 'string', description: 'Optional source filter (nflog, journald, suricata, crowdsec, kea, unbound, satellite-firewall)' },
        start: { type: 'string', description: 'Optional start timestamp or relative window (e.g. 1h, 24h, ISO8601)' },
        limit: { type: 'number', default: 50, description: 'Max log entries to return (1-500)' },
      },
    },
  },
  {
    name: 'mcp_query_historical_flows',
    description:
      'Query NetFlow/IPFIX flow records stored by axonwalld (in-memory ring buffer or ClickHouse netflow_flows lake) with FQL and multi-node filtering. Requires scope: mcp:telemetry:read.',
    inputSchema: {
      type: 'object',
      properties: {
        fql: { type: 'string', description: 'Optional Flow Query Language expression' },
        nodeId: { type: 'string', description: 'Optional node_id / hostname filter' },
        window: { type: 'string', default: '1h', description: 'Time window (e.g. 15m, 1h, 24h)' },
        limit: { type: 'number', default: 100, description: 'Max flows to return (1-1000)' },
      },
    },
  },
  {
    name: 'mcp_trigger_edge_mitigation',
    description:
      'Dispatch a bounded XDP block (respecting protected management/WireGuard anti-lockout CIDRs and max TTL caps) to the local edge node or via webhook/hub policy. Requires scope: mcp:ebpf:manage or mcp:traffic:blackhole.',
    inputSchema: {
      type: 'object',
      properties: {
        targetIp: { type: 'string', description: 'IPv4/IPv6 offender address to block via XDP' },
        ttlSec: { type: 'number', default: 300, description: 'Bounded TTL in seconds (clamped by edge policy)' },
        reason: { type: 'string', description: 'Audit reason for mitigation' },
      },
      required: ['targetIp', 'reason'],
    },
  },
  {
    name: 'fleet_get_drift',
    description:
      'Read-only fleet configuration drift report comparing reported node active config digests and subsystem hashes against desired revisions, optionally filtered by organization and site. Requires scope: mcp:telemetry:read.',
    inputSchema: {
      type: 'object',
      properties: {
        orgId: { type: 'string', description: 'Optional organization ID filter (defaults to principal org or "default")' },
        siteId: { type: 'string', description: 'Optional site ID filter' },
        staleThresholdMs: { type: 'number', description: 'Optional heartbeat staleness threshold in milliseconds' },
      },
    },
  },
];

// ============================================================================
// MCP Resource & Tool Dispatcher
// ============================================================================

export interface McpExecutionEnvironment {
  key: McpApiKey;
  clientIp: string;
  // B-H1 (round 3): the broadcast callback takes the lease TTL in
  // SECONDS (not minutes — the old durationMinutes rounded a 10 s
  // lease up to a 60 s satellite block). The satellite applies the
  // same TTL as its own block expiry, so hub and fleet blocks end
  // together instead of the satellite block living forever.
  onFleetBroadcastBlock?: (ip: string, reason: string, ttlSeconds: number) => number;
  // B-H1 (round 3): unblock path for the fleet. Called when a
  // blackhole lease is reverted or all leases are flushed, so the
  // hub-side revert/clear reaches the satellites that received the
  // block. Absent over stdio (no satellite sockets in that
  // process), in which case fleet unblocking is unavailable.
  onFleetBroadcastUnblock?: (ip: string, reason: string) => number;
}

function getAllowedScopesForResourceUri(uri: string): McpScope[] {
  switch (uri) {
    // Hunt2 S2-7 (B28 residual): mcp:telemetry:read no longer
    // unlocks eBPF/virt/k3s/NAS/rootkit/libvirt-XML resources —
    // a readonly-analyst telemetry key was getting deep infra
    // recon. Each area requires its dedicated read scope.
    case 'axonwall://ebpf/dataplane':
    case 'axonwall://ebpf/bpf-tokens':
    case 'axonwall://security/rootkit-posture':
      return ['mcp:ebpf:read'];
    case 'axonwall://virt/workloads':
    case 'axonwall://virt/libvirt-domains':
      return ['mcp:virt:read'];
    case 'axonwall://k3s/cluster':
    case 'axonwall://k3s/etcd-snapshots':
      return ['mcp:k3s:read'];
    case 'axonwall://nas/storage-telemetry':
      return ['mcp:nas:read'];
    case 'axonwall://firewall/ruleset-summary':
      // B28: the full declarative ruleset used to be readable with any
      // mcp:telemetry:read key. Narrow it to the existing firewall
      // operator scopes. NOTE: mcp:firewall:read does not exist anywhere
      // in this codebase (verified by repo-wide search), so it cannot be
      // required here — no key could ever hold it and the resource would
      // deny everyone. Adding that scope belongs in @eluvixos/lib/mcp
      // plus key provisioning; until then the operator scopes are the
      // narrowest existing gate.
      return ['mcp:firewall:write', 'mcp:firewall:apply'];
    case 'axonwall://audit/mcp-trail':
      // B28: same narrowing as the ruleset summary — the audit trail
      // used to be readable with any mcp:telemetry:read key. No
      // dedicated audit scope exists in this file, so the existing
      // firewall operator scopes are the narrowest gate; entries are
      // additionally filtered to the caller's own key below.
      return ['mcp:firewall:write', 'mcp:firewall:apply'];
    case 'axonwall://observability/offload-status':
    case 'axonwall://observability/nodes':
    default:
      return ['mcp:telemetry:read'];
  }
}

export async function handleMcpReadResource(
  uri: string,
  env: McpExecutionEnvironment
): Promise<{ contents: { uri: string; mimeType: string; text: string }[] }> {
  const acceptedScopes = getAllowedScopesForResourceUri(uri);
  const matchedScope = acceptedScopes.find((s) => hasMcpScope(env.key, s));
  if (!matchedScope) {
    const scopeDesc = acceptedScopes.join(' or ');
    recordMcpAuditEntry({
      keyId: env.key.id,
      keyName: env.key.name,
      agentType: env.key.agentType,
      clientIp: env.clientIp,
      toolName: `resource:${uri}`,
      requiredScope: acceptedScopes[0]!,
      decision: 'denied',
      denialReason: `Missing required scope (${scopeDesc})`,
      paramsSummary: { uri },
    });
    throw new Error(`Authorization denied: missing required scope ${scopeDesc}`);
  }

  let payload: unknown;

  switch (uri) {
    case 'axonwall://system/overview': {
      const { ctx, activeLeasesCount } = await buildGuardContext(env.key, env.clientIp);
      const statusRes = await callAxonwalldApi('GET', '/v1/status');
      payload = {
        applianceStatus: statusRes.ok ? statusRes.data : { status: 'standalone' },
        protectedPosture: {
          applianceHostIps: ctx.applianceHostIps,
          gatewayAndHaIps: ctx.gatewayAndHaIps,
          antiLockoutPorts: ctx.antiLockoutPorts,
        },
        authenticatedPrincipal: {
          keyId: env.key.id,
          name: env.key.name,
          agentType: env.key.agentType,
          scopes: env.key.scopes,
          policyLimits: env.key.policyLimits,
          activeLeasesOwned: activeLeasesCount,
        },
      };
      break;
    }

    case 'axonwall://telemetry/interfaces': {
      const statusRes = await callAxonwalldApi('GET', '/v1/status');
      payload = {
        interfaces: statusRes.ok ? statusRes.data?.interfaces ?? [] : [],
        timestamp: new Date().toISOString(),
        // B2-M3: daemon-down must not collapse to an empty list
        // with no signal — an empty list reads as "no interfaces",
        // not "daemon unreachable".
        ...(!statusRes.ok
          ? { daemonDown: true, error: statusRes.data?.error || 'axonwalld unreachable' }
          : {}),
      };
      break;
    }

    case 'axonwall://telemetry/alerts/suricata': {
      const alerts: unknown[] = [];
      try {
        const lines = readTailLines(suricataEvePath(), 1024 * 1024);
        for (let i = lines.length - 1; i >= 0 && alerts.length < 50; i--) {
          const line = lines[i]?.trim();
          if (!line) continue;
          try {
            const ev = JSON.parse(line);
            if (ev?.event_type === 'alert') {
              alerts.push(ev);
            }
          } catch {
            // ignore
          }
        }
      } catch {
        // ignore
      }
      payload = { alerts };
      break;
    }

    case 'axonwall://telemetry/flows/top': {
      const flowsRes = await callAxonwalldApi('GET', '/v1/mcp/flows?limit=50');
      // B2-M3: daemon-down must not collapse to an empty list with
      // no signal — zero flows reads as "no traffic", not "daemon
      // unreachable". Same envelope as the tactical-write tools
      // use to deny on daemon-down.
      payload = flowsRes.ok
        ? { flows: flowsRes.data?.flows ?? [] }
        : { flows: [], daemonDown: true, error: flowsRes.data?.error || 'axonwalld unreachable' };
      break;
    }

    case 'axonwall://firewall/tactical-leases': {
      const leasesRes = await callAxonwalldApi('GET', '/v1/mcp/leases');
      // B2-M3: zero leases while axonwalld is down would tell a
      // SOAR agent no tactical lease is active, when the kernel
      // may still be enforcing blackholes/shapers from before the
      // daemon died.
      payload = leasesRes.ok
        ? { leases: leasesRes.data?.leases ?? [] }
        : { leases: [], daemonDown: true, error: leasesRes.data?.error || 'axonwalld unreachable' };
      break;
    }

    case 'axonwall://firewall/ruleset-summary': {
      const state = loadLocalDesiredState();
      payload = state
        ? {
            version: state.version,
            hostname: state.system?.hostname,
            antiLockout: state.system?.antiLockout,
            interfaces: state.interfaces,
            rulesCount: state.rules?.length ?? 0,
            rules: state.rules ?? [],
            natRules: state.nat ?? [],
            aliases: state.aliases ?? [],
            routes: state.routes ?? [],
            trafficShaper: state.trafficShaper,
          }
        : { message: 'No declarative DesiredState file found on disk' };
      break;
    }

    case 'axonwall://topology/nastymap': {
      const arpRes = await callAxonwalldApi('GET', '/v1/arp');
      const leasesRes = await callAxonwalldApi('GET', '/v1/leases');
      // B2-M3: "no hosts" must not be reported as a fact when the
      // daemon is unreachable. Each source is flagged separately.
      const daemonErrors = [
        ...(!arpRes.ok ? [`ARP table: ${arpRes.data?.error || 'axonwalld unreachable'}`] : []),
        ...(!leasesRes.ok ? [`DHCP leases: ${leasesRes.data?.error || 'axonwalld unreachable'}`] : []),
      ];
      payload = {
        arpTable: arpRes.ok ? arpRes.data : [],
        dhcpLeases: leasesRes.ok ? leasesRes.data : [],
        ...(daemonErrors.length ? { daemonDown: true, error: daemonErrors.join('; ') } : {}),
      };
      break;
    }

    case 'axonwall://audit/mcp-trail': {
      // B28: scope the trail to the caller's own key. queryMcpAuditEntries
      // has no key filter (that lives in audit.ts, out of scope for this
      // file), so filter here: a key sees only its own invocations.
      // `integrity` still describes the full hash chain, so a filtered
      // view is not mistaken for a complete one. Fail-closed consequence:
      // cross-key forensic review needs a dedicated audit scope + a
      // key-filtered query in audit.ts; until then nobody sees another
      // key's entries through this resource.
      const trail = queryMcpAuditEntries(50);
      payload = {
        entries: trail.entries.filter((e) => e.keyId === env.key.id),
        integrity: trail.integrity,
      };
      break;
    }

    case 'axonwall://ebpf/dataplane': {
      const res = await callAxonwalldApi('GET', '/v1/ebpf/overview?limit=50');
      payload = res.ok
        ? {
            dataplane: res.data?.dataplane ?? {},
            lsm: res.data?.lsm ?? {},
            bpfTokensSummary: res.data?.bpfTokens ?? {},
          }
        : {
            dataplane: null,
            lsm: null,
            daemonDown: true,
            error: res.data?.error || 'axonwalld unreachable',
          };
      break;
    }

    case 'axonwall://ebpf/bpf-tokens': {
      const res = await callAxonwalldApi('GET', '/v1/ebpf/tokens');
      payload = res.ok
        ? res.data
        : {
            capabilities: null,
            presets: [],
            profiles: [],
            activeMounts: [],
            daemonDown: true,
            error: res.data?.error || 'axonwalld unreachable',
          };
      break;
    }

    case 'axonwall://virt/workloads': {
      const [vmsRes, ctsRes, pciRes, telRes] = await Promise.all([
        callAxonwalldApi('GET', '/v1/virt/vms'),
        callAxonwalldApi('GET', '/v1/virt/containers'),
        callAxonwalldApi('GET', '/v1/virt/pci'),
        callAxonwalldApi('GET', '/v1/virt/telemetry'),
      ]);
      // B-L6: daemonDown used to be set only when ALL THREE core
      // sources failed, so a single failing source collapsed to an
      // empty list presented as fact ("no VMs"). Report partial
      // failures per source; daemonDown keeps its total-failure
      // meaning for existing consumers.
      const failedSources: string[] = [
        ...(!vmsRes.ok ? ['vms'] : []),
        ...(!ctsRes.ok ? ['containers'] : []),
        ...(!pciRes.ok ? ['pciDevices'] : []),
        ...(!telRes.ok ? ['telemetry'] : []),
      ];
      const anyDown = !vmsRes.ok && !ctsRes.ok && !telRes.ok;
      payload = {
        vms: vmsRes.ok ? vmsRes.data?.vms ?? [] : [],
        containers: ctsRes.ok ? ctsRes.data?.containers ?? [] : [],
        pciDevices: pciRes.ok ? pciRes.data?.devices ?? [] : [],
        ebpfTelemetry: telRes.ok ? telRes.data : null,
        ...(anyDown
          ? { daemonDown: true, error: vmsRes.data?.error || 'axonwalld unreachable' }
          : {}),
        ...(failedSources.length > 0 && !anyDown
          ? { partialDaemonFailure: true, failedSources, error: 'One or more virt sources failed; the empty lists below are unknown, not empty' }
          : {}),
      };
      break;
    }

    case 'axonwall://k3s/cluster': {
      const res = await callAxonwalldApi('GET', '/v1/k3s/telemetry');
      payload = res.ok
        ? res.data
        : {
            status: null,
            cniInterfaces: [],
            bpfTokenProfiles: [],
            daemonDown: true,
            error: res.data?.error || 'axonwalld unreachable',
          };
      break;
    }

    case 'axonwall://nas/storage-telemetry': {
      const [telRes, disksRes, snapsRes] = await Promise.all([
        callAxonwalldApi('GET', '/v1/nas/telemetry'),
        callAxonwalldApi('GET', '/v1/nas/disks'),
        callAxonwalldApi('GET', '/v1/nas/snapshots'),
      ]);
      // R4-B-L1: same per-source failure shape as
      // mcp_inspect_nas_storage above — a failing disks/snapshots
      // source used to collapse to an empty list with no flag.
      const failedSources: string[] = [
        ...(!disksRes.ok ? ['disks'] : []),
        ...(!snapsRes.ok ? ['snapshots'] : []),
      ];
      payload = {
        telemetry: telRes.ok ? telRes.data : null,
        disks: disksRes.ok ? disksRes.data?.disks ?? [] : [],
        snapshots: snapsRes.ok ? snapsRes.data?.snapshots ?? [] : [],
        ...(!telRes.ok
          ? { daemonDown: true, error: telRes.data?.error || 'axonwalld unreachable' }
          : {}),
        ...(failedSources.length > 0 && telRes.ok
          ? { partialDaemonFailure: true, failedSources, error: 'One or more NAS sources failed; the empty lists above are unknown, not empty' }
          : {}),
        ...(failedSources.length > 0 && !telRes.ok ? { failedSources } : {}),
      };
      break;
    }

    case 'axonwall://security/rootkit-posture': {
      const res = await callAxonwalldApi('GET', '/v1/security/rootkit/status');
      payload = res.ok
        ? res.data
        : {
            verdict: 'UNKNOWN_DAEMON_DOWN',
            daemonDown: true,
            error: res.data?.error || 'axonwalld unreachable',
          };
      break;
    }

    case 'axonwall://k3s/etcd-snapshots': {
      const res = await callAxonwalldApi('GET', '/v1/k3s/etcd-snapshots');
      payload = res.ok
        ? res.data
        : {
            snapshots: [],
            daemonDown: true,
            error: res.data?.error || 'axonwalld unreachable',
          };
      break;
    }

    case 'axonwall://virt/libvirt-domains': {
      const res = await callAxonwalldApi('GET', '/v1/virt/libvirt-xml');
      payload = res.ok
        ? res.data
        : {
            domains: [],
            daemonDown: true,
            error: res.data?.error || 'axonwalld unreachable',
          };
      break;
    }

    case 'axonwall://observability/offload-status': {
      const res = await callAxonwalldApi('GET', '/v1/observability/status');
      const targets = resolveControllerObservabilityTargets();
      payload = {
        daemonDown: !res.ok,
        status: res.ok ? res.data : null,
        endpoints: {
          victoriaMetrics: Boolean(targets.vmImportUrl),
          victoriaLogs: Boolean(targets.vlInsertUrl),
          collectorIngest: targets.collectorIngestUrl || 'unix-socket',
        },
        ...(res.ok ? {} : { error: res.data?.error || 'axonwalld unreachable' }),
      };
      break;
    }

    case 'axonwall://observability/nodes': {
      const res = await callAxonwalldApi('GET', '/v1/netflow/nodes');
      payload = res.ok
        ? res.data
        : {
            nodes: [],
            daemonDown: true,
            error: res.data?.error || 'axonwalld unreachable',
          };
      break;
    }

    default:
      throw new Error(`Unknown MCP resource URI: ${uri}`);
  }

  const resourceAudit = recordMcpAuditEntry({
    keyId: env.key.id,
    keyName: env.key.name,
    agentType: env.key.agentType,
    clientIp: env.clientIp,
    toolName: `resource:${uri}`,
    requiredScope: matchedScope,
    decision: 'allowed',
    paramsSummary: { uri },
  });
  // Hunt2 S2-9: a read that could not be audited is an error,
  // not a silent success (recorded:false used to be ignored).
  if (!resourceAudit.recorded) {
    throw new Error('Audit recording failed: resource read was not recorded in the MCP audit trail');
  }

  return {
    contents: [
      {
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(payload, null, 2),
      },
    ],
  };
}

// B29: substring match, not exact match. The old ^...$ regex only redacted a key literally named
// 'token'/'secret'/etc, so bearerToken, agentToken, clientSecret and friends were stored verbatim
// in the audit trail. 'token' covers bearerToken/agentToken, 'secret' covers clientSecret;
// bearer/credential/session/cookie/authorization are listed explicitly for clarity.
const SENSITIVE_AUDIT_KEY_RE = /(keymaterial|password|passphrase|token|secret|privatekey|authkey|apikey|mtlskey|radiussecret|ztptoken|rawconfig|bearer|credential|session|cookie|authorization|jwt|psk)/i;

const SENSITIVE_ARG_FLAG_RE = /^--(?:password|passwd|passphrase|token|secret|psk|jwt|api[-_]?key)$/i;

function redactSensitiveArgs(value: unknown, depth = 0): unknown {
  // Hunt2 S2-14: beyond the depth cap, redact instead of returning
  // the subtree verbatim; scrub value-embedded secrets in strings
  // (credential URLs, Bearer tokens, --password x, JWTs) via the
  // shared audit scrubber.
  if (depth > 8) {
    return '[REDACTED]';
  }
  if (typeof value === 'string') {
    return scrubAuditString(value);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, i) =>
      i > 0 && typeof value[i - 1] === 'string' && SENSITIVE_ARG_FLAG_RE.test(value[i - 1] as string)
        ? '[REDACTED]'
        : redactSensitiveArgs(item, depth + 1)
    );
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_AUDIT_KEY_RE.test(k)) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactSensitiveArgs(v, depth + 1);
    }
  }
  return out;
}

export async function handleMcpCallTool(
  toolName: string,
  rawArgs: Record<string, unknown> | undefined,
  env: McpExecutionEnvironment
): Promise<{ content: { type: 'text'; text: string }[]; isError?: boolean }> {
  const args = rawArgs ?? {};

  // B25: per-key/per-tool in-flight cap for long-running tools (see
  // MCP_LONG_RUNNING_TOOLS). At most 2 concurrent runs of the same tool
  // per key; further calls fail fast with a 429-style error instead of
  // piling up 120 s daemon calls. The slot is held for the whole inner
  // call and released in `finally`, so a throw cannot leak it. Enforced
  // before scope checks; the tool name is public and the key is the
  // caller's own, so this leaks nothing.
  if (MCP_LONG_RUNNING_TOOLS.has(toolName)) {
    if (!tryAcquireMcpToolSlot(env.key.id, toolName)) {
      return {
        isError: true,
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify(
              {
                success: false,
                error: `Too many concurrent '${toolName}' operations for this key (max ${MCP_MAX_CONCURRENT_PER_KEY_TOOL}); retry later`,
                code: 429,
              },
              null,
              2
            ),
          },
        ],
      };
    }
    try {
      return await handleMcpCallToolInner(toolName, args, env);
    } finally {
      releaseMcpToolSlot(env.key.id, toolName);
    }
  }
  return handleMcpCallToolInner(toolName, args, env);
}

async function handleMcpCallToolInner(
  toolName: string,
  args: Record<string, unknown>,
  env: McpExecutionEnvironment
): Promise<{ content: { type: 'text'; text: string }[]; isError?: boolean }> {

  const deny = (requiredScope: string, reason: string, auditMeta?: any) => {
    recordMcpAuditEntry({
      keyId: env.key.id,
      keyName: env.key.name,
      agentType: env.key.agentType,
      clientIp: env.clientIp,
      toolName,
      requiredScope,
      decision: 'denied',
      denialReason: reason,
      paramsSummary: redactSensitiveArgs(args) as Record<string, unknown>,
      // B29: auditMetadata is caller-supplied and used to bypass the redaction applied to args.
      auditMetadata: auditMeta === undefined ? undefined : (redactSensitiveArgs(auditMeta) as typeof auditMeta),
    });
    return {
      isError: true,
      content: [{ type: 'text' as const, text: JSON.stringify({ success: false, error: reason }, null, 2) }],
    };
  };

  const requireScope = (scope: McpScope, auditMeta?: any) => {
    if (!hasMcpScope(env.key, scope)) {
      return deny(scope, `Authorization denied: MCP key '${env.key.name}' lacks required scope '${scope}'`, auditMeta);
    }
    return null;
  };

  const requireAnyScope = (scopes: McpScope[], auditMeta?: any): { matched?: McpScope; err?: ReturnType<typeof deny> } => {
    const matched = scopes.find((s) => hasMcpScope(env.key, s));
    if (!matched) {
      return {
        err: deny(
          scopes[0]!,
          `Authorization denied: MCP key '${env.key.name}' lacks required scope (${scopes.join(' or ')})`,
          auditMeta,
        ),
      };
    }
    return { matched };
  };

  // B14: audit-before-action. Privileged/mutating tools verify that
  // the audit log is writable and its HMAC key is loadable BEFORE
  // calling the daemon or mutating disk, failing closed without
  // emitting a premature 'allowed' entry or re-calling
  // recordMcpAuditEntry() on failure.
  const requireAuditWritable = (
    requiredScope: string,
    paramsSummary: Record<string, unknown>,
    auditMeta?: any
  ): { content: { type: 'text'; text: string }[]; isError: boolean } | null => {
    try {
      assertMcpAuditWritable();
      // Hunt2 S2-9 (B14 residual): record a pre-action INTENT
      // entry, not just a writability probe — a crash/kill during
      // the daemon action used to leave no audit record at all.
      // The post-action entry remains the outcome record.
      const intent = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName: `${toolName}:intent`,
        requiredScope,
        decision: 'allowed',
        paramsSummary: redactSensitiveArgs({ _intent: true, ...paramsSummary }) as Record<string, unknown>,
        auditMetadata: auditMeta === undefined ? undefined : (redactSensitiveArgs(auditMeta) as typeof auditMeta),
      });
      if (!intent.recorded) {
        throw new Error('pre-action audit intent entry could not be recorded');
      }
      return null;
    } catch (err: any) {
      return {
        isError: true,
        content: [
          {
            type: 'text' as const,
            text: JSON.stringify(
              {
                success: false,
                error: `Audit recording failed: privileged action denied because the audit entry could not be recorded before the action (${err?.message || err})`,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  };

  // B14: a post-action audit failure is an error, not a success field.
  // Callers must never see success:true for an action the audit trail
  // has no record of; the action may already have been applied, so the
  // message says to verify state before retrying rather than implying
  // nothing happened.
  const auditFailureError = () => ({
    isError: true,
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(
          {
            success: false,
            error: `Audit recording failed for '${toolName}': the action may have been applied but was not recorded in the MCP audit trail; treat the outcome as unverified and inspect state before retrying`,
          },
          null,
          2
        ),
      },
    ],
  });

  switch (toolName) {
    case 'mcp_query_flows': {
      const scopeErr = requireScope('mcp:telemetry:read');
      if (scopeErr) return scopeErr;

      const qs = new URLSearchParams();
      if (typeof args.srcIp === 'string' && args.srcIp) qs.set('srcIp', args.srcIp);
      if (typeof args.dstIp === 'string' && args.dstIp) qs.set('dstIp', args.dstIp);
      if (typeof args.protocol === 'string' && args.protocol) qs.set('protocol', args.protocol);
      if (typeof args.state === 'string' && args.state) qs.set('state', args.state);
      if (typeof args.port === 'number') qs.set('port', String(args.port));
      if (typeof args.minBytes === 'number') qs.set('minBytes', String(args.minBytes));
      qs.set('limit', String(typeof args.limit === 'number' ? Math.min(500, Math.max(1, args.limit)) : 50));

      const res = await callAxonwalldApi('GET', `/v1/mcp/flows?${qs.toString()}`);
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:telemetry:read',
        decision: 'allowed',
        paramsSummary: redactSensitiveArgs(args) as Record<string, unknown>,
      });

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(res.ok ? res.data : { flows: [], note: res.data?.error }, null, 2),
          },
        ],
      };
    }

    case 'mcp_query_threat_events': {
      const scopeErr = requireScope('mcp:telemetry:read');
      if (scopeErr) return scopeErr;

      const limit = typeof args.limit === 'number' ? Math.min(200, Math.max(1, args.limit)) : 50;
      const srcFilter = typeof args.srcIp === 'string' ? args.srcIp.trim() : '';
      const dstFilter = typeof args.dstIp === 'string' ? args.dstIp.trim() : '';
      const sigFilter = typeof args.signatureContains === 'string' ? args.signatureContains.toLowerCase() : '';

      const matchingAlerts: any[] = [];
      try {
        const lines = readTailLines(suricataEvePath(), 1024 * 1024);
        for (let i = lines.length - 1; i >= 0 && matchingAlerts.length < limit; i--) {
          const line = lines[i]?.trim();
          if (!line) continue;
          try {
            const ev = JSON.parse(line);
            if (ev?.event_type !== 'alert') continue;
            if (srcFilter && ev.src_ip !== srcFilter) continue;
            if (dstFilter && ev.dest_ip !== dstFilter) continue;
            if (sigFilter) {
              const sig = String(ev.alert?.signature || '').toLowerCase();
              if (!sig.includes(sigFilter)) continue;
            }
            matchingAlerts.push(ev);
          } catch {
            // skip
          }
        }
      } catch {
        // skip
      }

      const leasesRes = await callAxonwalldApi('GET', '/v1/mcp/leases');
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:telemetry:read',
        decision: 'allowed',
        paramsSummary: redactSensitiveArgs(args) as Record<string, unknown>,
      });

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                suricataAlerts: matchingAlerts,
                activeMcpLeases: leasesRes.ok ? leasesRes.data?.leases ?? [] : [],
                // B2-M3: zero leases while axonwalld is down is not
                // "no leases active" — the kernel may still be
                // enforcing leases from before the daemon died.
                ...(!leasesRes.ok
                  ? { daemonDown: true, error: leasesRes.data?.error || 'axonwalld unreachable' }
                  : {}),
              },
              null,
              2
            ),
          },
        ],
      };
    }

    case 'mcp_inspect_host_context': {
      const scopeErr = requireScope('mcp:telemetry:read');
      if (scopeErr) return scopeErr;

      const ipAddress = typeof args.ipAddress === 'string' ? args.ipAddress.trim() : '';
      if (!ipAddress) {
        return deny('mcp:telemetry:read', 'ipAddress parameter is required');
      }

      const res = await callAxonwalldApi('GET', `/v1/mcp/host-context?ip=${encodeURIComponent(ipAddress)}`);
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:telemetry:read',
        decision: 'allowed',
        paramsSummary: { ipAddress },
      });

      return {
        content: [{ type: 'text', text: JSON.stringify(res.data, null, 2) }],
        isError: !res.ok,
      };
    }

    case 'mcp_capture_packet_sample': {
      const scopeErr = requireScope('mcp:pcap:capture');
      if (scopeErr) return scopeErr;

      const parsed = McpPcapSampleRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:pcap:capture', `Invalid packet capture parameters: ${parsed.error.message}`);
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:pcap:capture', { interface: parsed.data.interface, port: parsed.data.port });
      if (auditGateErr) return auditGateErr;

      const res = await callAxonwalldApi('POST', '/v1/mcp/pcap-sample', parsed.data, 20000);
      // B29: paramsSummary was stored unredacted here; redact it like every other tool.
      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:pcap:capture',
        decision: 'allowed',
        paramsSummary: redactSensitiveArgs(parsed.data) as Record<string, unknown>,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [{ type: 'text', text: JSON.stringify(res.data, null, 2) }],
        isError: !res.ok,
      };
    }

    case 'mcp_blackhole_traffic': {
      const parsed = McpBlackholeRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:traffic:blackhole', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:traffic:blackhole', req.audit);
      if (scopeErr) return scopeErr;

      if (req.propagateToFleet) {
        const fleetErr = requireScope('mcp:fleet:broadcast', req.audit);
        if (fleetErr) return fleetErr;
        // B-M3 (round 3): the stdio server runs in a different
        // process from the satellite sockets, so it has no
        // onFleetBroadcastBlock and propagation is impossible — but
        // the old code created the hub lease and returned
        // success:true with fleetPropagatedSatellites: 0, so a SOAR
        // agent believed the fleet was blocked. Deny BEFORE the
        // daemon call (no local lease is created) and say plainly
        // that the caller must use the HTTP MCP endpoint for fleet
        // propagation, or retry hub-only.
        if (!env.onFleetBroadcastBlock) {
          return deny(
            'mcp:fleet:broadcast',
            'Fleet propagation is unavailable over this transport: the stdio MCP server runs in a separate process from the satellite sockets and cannot broadcast blocks. No block was created. Reconnect over the HTTP MCP endpoint to propagate a block to the fleet, or retry with propagateToFleet: false for a hub-only block.',
            req.audit,
          );
        }
      }

      const { ctx, activeLeasesCount } = await buildGuardContext(env.key, env.clientIp);
      if (activeLeasesCount >= env.key.policyLimits.maxActiveLeases) {
        return deny(
          'mcp:traffic:blackhole',
          `Maximum active tactical leases (${env.key.policyLimits.maxActiveLeases}) reached for key '${env.key.name}'`,
          req.audit
        );
      }

      const targetCheck = validateMcpTarget(req.target, ctx, { port: req.port });
      if (!targetCheck.valid) {
        return deny('mcp:traffic:blackhole', targetCheck.reason || 'Target rejected by safety guard', req.audit);
      }

      const boundedTtl = Math.min(req.ttlSeconds, env.key.policyLimits.maxTtlSeconds);

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:traffic:blackhole', { target: targetCheck.normalizedTarget, mode: req.mode, direction: req.direction, port: req.port, ttlSeconds: boundedTtl, propagateToFleet: req.propagateToFleet }, req.audit);
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/mcp/blackhole', {
        ...req,
        target: targetCheck.normalizedTarget,
        ttlSeconds: boundedTtl,
        callerIp: env.clientIp,
        maxIpv4PrefixLen: env.key.policyLimits.maxIpv4PrefixLen,
        maxIpv6PrefixLen: env.key.policyLimits.maxIpv6PrefixLen,
        keyId: env.key.id,
        keyName: env.key.name,
      });

      if (!daemonRes.ok || !daemonRes.data?.lease?.id) {
        return deny('mcp:traffic:blackhole', daemonRes.data?.error || 'Daemon rejected blackhole request', req.audit);
      }

      const lease = daemonRes.data.lease;

      let fleetPropagatedCount = 0;
      if (req.propagateToFleet && env.onFleetBroadcastBlock && targetCheck.normalizedTarget) {
        // B-H1 (round 3): pass the bounded TTL in seconds, not
        // minutes — the satellite expires its block on the same
        // lease boundary as the hub instead of blocking forever.
        fleetPropagatedCount = env.onFleetBroadcastBlock(
          targetCheck.normalizedTarget,
          req.audit.reason,
          boundedTtl
        );
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:traffic:blackhole',
        decision: 'allowed',
        paramsSummary: {
          target: targetCheck.normalizedTarget,
          mode: req.mode,
          direction: req.direction,
          port: req.port,
          ttlSeconds: boundedTtl,
          propagateToFleet: req.propagateToFleet,
        },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        leaseId: lease.id,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                lease,
                fleetPropagatedSatellites: fleetPropagatedCount,
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    case 'mcp_shape_traffic': {
      const parsed = McpShapeRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:traffic:shape', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:traffic:shape', req.audit);
      if (scopeErr) return scopeErr;

      const { ctx, activeLeasesCount } = await buildGuardContext(env.key, env.clientIp);
      if (activeLeasesCount >= env.key.policyLimits.maxActiveLeases) {
        return deny(
          'mcp:traffic:shape',
          `Maximum active tactical leases (${env.key.policyLimits.maxActiveLeases}) reached for key '${env.key.name}'`,
          req.audit
        );
      }

      const targetCheck = validateMcpTarget(req.target, ctx);
      if (!targetCheck.valid) {
        return deny('mcp:traffic:shape', targetCheck.reason || 'Target rejected by safety guard', req.audit);
      }

      const boundedTtl = Math.min(req.ttlSeconds, env.key.policyLimits.maxTtlSeconds);

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:traffic:shape', { target: targetCheck.normalizedTarget, interface: req.interface, rateKbps: req.rateKbps, latencyMs: req.latencyMs, ttlSeconds: boundedTtl }, req.audit);
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/mcp/shape', {
        ...req,
        target: targetCheck.normalizedTarget,
        ttlSeconds: boundedTtl,
        callerIp: env.clientIp,
        maxIpv4PrefixLen: env.key.policyLimits.maxIpv4PrefixLen,
        maxIpv6PrefixLen: env.key.policyLimits.maxIpv6PrefixLen,
        keyId: env.key.id,
        keyName: env.key.name,
      });

      if (!daemonRes.ok || !daemonRes.data?.lease?.id) {
        return deny('mcp:traffic:shape', daemonRes.data?.error || 'Daemon rejected traffic shaping request', req.audit);
      }

      const lease = daemonRes.data.lease;

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:traffic:shape',
        decision: 'allowed',
        paramsSummary: {
          target: targetCheck.normalizedTarget,
          interface: req.interface,
          rateKbps: req.rateKbps,
          latencyMs: req.latencyMs,
          ttlSeconds: boundedTtl,
        },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        leaseId: lease.id,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ success: true, lease, auditEntryHash: auditEntry.entryHash }, null, 2),
          },
        ],
      };
    }

    case 'mcp_redirect_traffic': {
      const parsed = McpRedirectRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:traffic:redirect', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:traffic:redirect', req.audit);
      if (scopeErr) return scopeErr;

      const { ctx, activeLeasesCount } = await buildGuardContext(env.key, env.clientIp);
      if (activeLeasesCount >= env.key.policyLimits.maxActiveLeases) {
        return deny(
          'mcp:traffic:redirect',
          `Maximum active tactical leases (${env.key.policyLimits.maxActiveLeases}) reached for key '${env.key.name}'`,
          req.audit
        );
      }

      const sourceCheck = validateMcpTarget(req.source, ctx, { port: req.originalDstPort });
      if (!sourceCheck.valid) {
        return deny('mcp:traffic:redirect', sourceCheck.reason || 'Source rejected by safety guard', req.audit);
      }

      if (req.originalDstIp) {
        const origDstCheck = validateMcpTarget(req.originalDstIp, ctx, { port: req.originalDstPort });
        if (!origDstCheck.valid) {
          return deny('mcp:traffic:redirect', origDstCheck.reason || 'originalDstIp rejected by safety guard', req.audit);
        }
      }

      const destCheck = validateRedirectTargetAllowlist(
        req.targetDestination,
        env.key.policyLimits.allowedRedirectTargets
      );
      if (!destCheck.valid) {
        return deny('mcp:traffic:redirect', destCheck.reason || 'Redirect destination not in allowlist', req.audit);
      }
      const rawRedirectHost = (destCheck.normalizedTarget || req.targetDestination).replace(/^\[([^\]]+)\](?::\d+)?$/, '$1').replace(/:\d+$/, '');
      const redirectSafetyCheck = validateMcpTarget(rawRedirectHost, ctx);
      if (!redirectSafetyCheck.valid) {
        return deny('mcp:traffic:redirect', redirectSafetyCheck.reason || 'Redirect target rejected by safety guard', req.audit);
      }

      const boundedTtl = Math.min(req.ttlSeconds, env.key.policyLimits.maxTtlSeconds);

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:traffic:redirect', { source: sourceCheck.normalizedTarget, targetDestination: destCheck.normalizedTarget, redirectType: req.redirectType, ttlSeconds: boundedTtl }, req.audit);
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/mcp/redirect', {
        ...req,
        source: sourceCheck.normalizedTarget,
        targetDestination: destCheck.normalizedTarget,
        ttlSeconds: boundedTtl,
        callerIp: env.clientIp,
        maxIpv4PrefixLen: env.key.policyLimits.maxIpv4PrefixLen,
        maxIpv6PrefixLen: env.key.policyLimits.maxIpv6PrefixLen,
        keyId: env.key.id,
        keyName: env.key.name,
      });

      if (!daemonRes.ok || !daemonRes.data?.lease?.id) {
        return deny('mcp:traffic:redirect', daemonRes.data?.error || 'Daemon rejected redirect request', req.audit);
      }

      const lease = daemonRes.data.lease;

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:traffic:redirect',
        decision: 'allowed',
        paramsSummary: {
          source: sourceCheck.normalizedTarget,
          targetDestination: destCheck.normalizedTarget,
          redirectType: req.redirectType,
          ttlSeconds: boundedTtl,
        },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        leaseId: lease.id,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ success: true, lease, auditEntryHash: auditEntry.entryHash }, null, 2),
          },
        ],
      };
    }

    case 'mcp_sinkhole_dns': {
      const parsed = McpDnsSinkholeRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:traffic:redirect', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:traffic:redirect', req.audit);
      if (scopeErr) return scopeErr;

      const { ctx, activeLeasesCount } = await buildGuardContext(env.key, env.clientIp);
      if (activeLeasesCount >= env.key.policyLimits.maxActiveLeases) {
        return deny(
          'mcp:traffic:redirect',
          `Maximum active tactical leases (${env.key.policyLimits.maxActiveLeases}) reached for key '${env.key.name}'`,
          req.audit
        );
      }

      const normDomain = req.domain.trim().toLowerCase().replace(/\.+$/, '');
      const localState = loadLocalDesiredState();
      const sysDomain = localState?.system?.domain?.trim().toLowerCase().replace(/\.+$/, '');
      if (
        normDomain === 'localhost' ||
        normDomain.endsWith('.localhost') ||
        normDomain === 'axonwall.local' ||
        normDomain.endsWith('.axonwall.local') ||
        normDomain === 'home.arpa' ||
        normDomain.endsWith('.home.arpa') ||
        (sysDomain && (normDomain === sysDomain || normDomain.endsWith(`.${sysDomain}`)))
      ) {
        return deny('mcp:traffic:redirect', `Cannot sinkhole internal appliance domain '${req.domain}'`, req.audit);
      }

      const cleanSinkholeIp = req.sinkholeIp.trim();
      const isNullSinkhole =
        cleanSinkholeIp === '0.0.0.0' || cleanSinkholeIp === '::' || cleanSinkholeIp === '127.0.0.1';
      if (!isNullSinkhole) {
        const allowCheck = validateRedirectTargetAllowlist(
          cleanSinkholeIp,
          env.key.policyLimits.allowedRedirectTargets
        );
        if (!allowCheck.valid) {
          return deny(
            'mcp:traffic:redirect',
            allowCheck.reason || `Custom sinkholeIp '${cleanSinkholeIp}' must be in allowedRedirectTargets`,
            req.audit
          );
        }
        const targetCheck = validateMcpTarget(cleanSinkholeIp, ctx);
        if (!targetCheck.valid) {
          return deny('mcp:traffic:redirect', targetCheck.reason || 'Sinkhole IP rejected by safety guard', req.audit);
        }
      }

      const boundedTtl = Math.min(req.ttlSeconds, env.key.policyLimits.maxTtlSeconds);
      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:traffic:redirect', { domain: normDomain, sinkholeIp: cleanSinkholeIp, ttlSeconds: boundedTtl }, req.audit);
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/mcp/sinkhole-dns', {
        ...req,
        domain: normDomain,
        sinkholeIp: cleanSinkholeIp,
        ttlSeconds: boundedTtl,
        keyId: env.key.id,
        keyName: env.key.name,
      });

      if (!daemonRes.ok || !daemonRes.data?.lease?.id) {
        return deny('mcp:traffic:redirect', daemonRes.data?.error || 'Daemon rejected DNS sinkhole request', req.audit);
      }

      const lease = daemonRes.data.lease;

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:traffic:redirect',
        decision: 'allowed',
        paramsSummary: {
          domain: normDomain,
          sinkholeIp: cleanSinkholeIp,
          ttlSeconds: boundedTtl,
        },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        leaseId: lease.id,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ success: true, lease, auditEntryHash: auditEntry.entryHash }, null, 2),
          },
        ],
      };
    }

    case 'mcp_revert_lease': {
      const hasAnyRevertScope =
        hasMcpScope(env.key, 'mcp:traffic:blackhole') ||
        hasMcpScope(env.key, 'mcp:traffic:shape') ||
        hasMcpScope(env.key, 'mcp:traffic:redirect') ||
        hasMcpScope(env.key, 'mcp:ebpf:manage');
      if (!hasAnyRevertScope) {
        return deny('mcp:traffic:*', 'MCP key lacks any tactical lease write scope to revert leases');
      }

      const leaseId = typeof args.leaseId === 'string' ? args.leaseId.trim() : '';
      const reason = typeof args.reason === 'string' ? args.reason.trim() : 'Reverted via MCP';
      if (!leaseId) {
        return deny('mcp:traffic:*', 'leaseId is required');
      }

      const leasesRes = await callAxonwalldApi<{ leases?: Array<{ id?: string; kind?: string; normalizedTarget?: string; createdByKeyId?: string }> }>('GET', '/v1/mcp/leases');
      const targetLease = leasesRes.ok && Array.isArray(leasesRes.data?.leases)
        ? leasesRes.data.leases.find((l) => l.id === leaseId)
        : undefined;
      if (!leasesRes.ok) {
        return deny('mcp:traffic:*', 'Cannot verify authorization scope while daemon leases endpoint is unavailable');
      }
      if (!targetLease) {
        return deny('mcp:traffic:*', 'Cannot verify authorization scope (requested lease not found)');
      }

      const requiredForKind: McpScope | null =
        targetLease.kind === 'blackhole'
          ? 'mcp:traffic:blackhole'
          : targetLease.kind === 'shape'
            ? 'mcp:traffic:shape'
            : targetLease.kind === 'redirect' || targetLease.kind === 'dns_sinkhole'
              ? 'mcp:traffic:redirect'
              : targetLease.kind === 'xdp_drop'
                ? 'mcp:ebpf:manage'
                : null;
      if (!requiredForKind) {
        return deny(
          'mcp:traffic:*',
          `Cannot verify authorization scope: unrecognized or missing lease kind '${targetLease.kind || 'unknown'}' for lease '${leaseId}'`
        );
      }
      if (!hasMcpScope(env.key, requiredForKind)) {
        return deny(requiredForKind, `MCP key lacks required scope '${requiredForKind}' to revert ${targetLease.kind} lease '${leaseId}'`);
      }
      // Hunt2 S2-6: lease ownership. Scope-by-kind alone let any
      // blackhole-scoped key revert another key's leases. Only the
      // creating key may revert; a lease with no recorded owner
      // fails closed (use emergency clear with its scopes).
      if (!targetLease.createdByKeyId || targetLease.createdByKeyId !== env.key.id) {
        return deny(
          requiredForKind,
          `Lease '${leaseId}' was not created by this MCP key; only its owner may revert it`
        );
      }
      // Reverting a propagated blackhole also unblocks the fleet:
      // require the fleet scope up front instead of half-applying
      // (hub reverted, satellites still blocking).
      if (
        targetLease.kind === 'blackhole' &&
        targetLease.normalizedTarget &&
        env.onFleetBroadcastUnblock &&
        !hasMcpScope(env.key, 'mcp:fleet:broadcast')
      ) {
        return deny(
          'mcp:fleet:broadcast',
          `Reverting propagated blackhole lease '${leaseId}' also unblocks the fleet and requires scope 'mcp:fleet:broadcast'`
        );
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:traffic:*', { leaseId, reason });
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/mcp/revert', { leaseId });
      if (!daemonRes.ok) {
        return deny(requiredForKind, daemonRes.data?.error || `Failed to revert lease '${leaseId}'`);
      }

      // B-H1 (round 3): a reverted blackhole lease must also be
      // lifted from every satellite it was propagated to — the old
      // code only called the hub daemon, so a reverted block lived
      // on in the fleet forever. The lease's normalizedTarget is
      // the bare target the satellites blocked (TargetSummary is a
      // human sentence, not a target). When there is no fleet
      // transport (stdio) the count stays 0 and the response says
      // so; the hub lease is still reverted.
      let fleetUnblockedSatellites = 0;
      if (
        targetLease.kind === 'blackhole' &&
        targetLease.normalizedTarget &&
        env.onFleetBroadcastUnblock &&
        hasMcpScope(env.key, 'mcp:fleet:broadcast')
      ) {
        fleetUnblockedSatellites = env.onFleetBroadcastUnblock(targetLease.normalizedTarget, reason);
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: requiredForKind,
        decision: 'allowed',
        paramsSummary: { leaseId, reason, fleetUnblockedSatellites },
        leaseId,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                ...(daemonRes.data && typeof daemonRes.data === 'object' ? daemonRes.data : {}),
                fleetUnblockedSatellites,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    case 'mcp_emergency_clear_all': {
      if (!hasMcpScope(env.key, 'mcp:firewall:apply')) {
        return deny('mcp:firewall:apply', "Authorization denied: 'mcp_emergency_clear_all' requires scope 'mcp:firewall:apply'");
      }

      const reason = typeof args.reason === 'string' ? args.reason.trim() : 'Emergency flush via MCP';
      // B-H1 (round 3): snapshot the blackhole targets BEFORE the
      // flush — after it the daemon no longer lists them, and the
      // fleet unblock below needs the targets. A failed snapshot
      // does not block the flush itself, but it is logged: without
      // it the fleet blocks cannot be lifted from here.
      const leasesBeforeFlush = await callAxonwalldApi<{ leases?: Array<{ id?: string; kind?: string; normalizedTarget?: string }> }>('GET', '/v1/mcp/leases');
      if (!leasesBeforeFlush.ok) {
        console.error('[MCP] Could not list leases before emergency clear-all; fleet blackhole blocks may survive the flush');
      }
      // Hunt2 S2-6: emergency clear flushes ALL keys' leases and
      // broadcasts fleet UNBLOCK. The fleet effect requires
      // mcp:fleet:broadcast in addition to mcp:firewall:apply —
      // checked before anything is flushed, so a key without it
      // cannot half-apply the clear. When the lease snapshot
      // failed we cannot prove there is no fleet effect, so the
      // scope is required then too (fail closed).
      const hasFleetBlackholeTargets =
        !leasesBeforeFlush.ok ||
        (Array.isArray(leasesBeforeFlush.data?.leases) &&
          leasesBeforeFlush.data.leases.some((l) => l.kind === 'blackhole' && l.normalizedTarget));
      if (env.onFleetBroadcastUnblock && hasFleetBlackholeTargets && !hasMcpScope(env.key, 'mcp:fleet:broadcast')) {
        return deny(
          'mcp:fleet:broadcast',
          "Authorization denied: 'mcp_emergency_clear_all' would unblock propagated blackhole targets across the fleet and requires scope 'mcp:fleet:broadcast' in addition to 'mcp:firewall:apply'"
        );
      }
      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:firewall:apply', { reason });
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/mcp/flush', {});
      // B-H5: a daemon failure here must deny, not report success with
      // clearedCount 0 while every tactical lease is still active.
      if (!daemonRes.ok) {
        return deny(
          'mcp:firewall:apply',
          daemonRes.data?.error || 'Daemon unavailable: emergency clear-all was not applied; tactical leases are still active'
        );
      }
      // R4-B-M2: the XDP fast-drop clear-all is the second half of
      // this panic switch, and its result used to be discarded — a
      // failed clear returned success: true with the flush's
      // clearedCount while every XDP fast-drop block was still
      // enforced in the kernel. Check it like the flush; on failure
      // deny so the caller knows the clear did NOT complete.
      // (Merged with main's A-H3 XDP clear + round-3 B-H1 fleet
      // unblock below: the XDP call is now the checked one, and the
      // fleet unblock runs only after the XDP clear is confirmed,
      // so a failed clear denies before any fleet change.)
      const xdpRes = await callAxonwalldApi('DELETE', '/v1/ebpf/xdp/block', { clearAll: true });
      if (!xdpRes.ok) {
        // Hunt2 S2-9: this action partially applied (leases
        // flushed) — record a 'failed' outcome, not only the
        // 'denied' entry deny() writes.
        recordMcpAuditEntry({
          keyId: env.key.id,
          keyName: env.key.name,
          agentType: env.key.agentType,
          clientIp: env.clientIp,
          toolName,
          requiredScope: 'mcp:firewall:apply',
          decision: 'failed',
          denialReason: 'Emergency clear-all partially applied: leases flushed, XDP clear-all failed',
          paramsSummary: { reason, clearedCount: daemonRes.data?.clearedCount ?? 0 },
        });
        return deny(
          'mcp:firewall:apply',
          `Emergency clear-all partially applied: tactical leases were flushed (${daemonRes.data?.clearedCount ?? 0} cleared) but the XDP fast-drop clear-all failed (${xdpRes.data?.error || `daemon HTTP ${xdpRes.status}`}); XDP blocks placed via mcp_xdp_fast_drop may still be enforced in the kernel`
        );
      }
      // B-H1 (round 3): the flush cleared the hub leases; lift the
      // matching blocks from the fleet too, or every propagated
      // blackhole outlives the emergency clear. Only blackhole
      // leases propagate to the fleet, so only their targets are
      // unblocked. The count is reported, not assumed.
      let fleetUnblockedSatellites = 0;
      if (env.onFleetBroadcastUnblock && leasesBeforeFlush.ok && Array.isArray(leasesBeforeFlush.data?.leases)) {
        const seenTargets = new Set<string>();
        for (const lease of leasesBeforeFlush.data.leases) {
          if (lease.kind !== 'blackhole' || !lease.normalizedTarget || seenTargets.has(lease.normalizedTarget)) continue;
          seenTargets.add(lease.normalizedTarget);
          fleetUnblockedSatellites += env.onFleetBroadcastUnblock(lease.normalizedTarget, reason);
        }
      }
      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:firewall:apply',
        decision: 'allowed',
        paramsSummary: { reason },
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                clearedCount: daemonRes.data?.clearedCount ?? 0,
                xdpCleared: true,
                fleetUnblockedSatellites,
                reason,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    case 'mcp_propose_firewall_rule': {
      const parsed = McpProposeRuleRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:firewall:write', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const writeErr = requireScope('mcp:firewall:write', req.audit);
      if (writeErr) return writeErr;

      if (req.applyImmediately) {
        const applyErr = requireScope('mcp:firewall:apply', req.audit);
        if (applyErr) return applyErr;
      }

      const state = loadLocalDesiredState();
      if (!state) {
        return deny('mcp:firewall:write', 'DesiredState file (/etc/eluvixos/state.json) not found on appliance', req.audit);
      }

      const { ctx } = await buildGuardContext(env.key, env.clientIp);
      const ruleGuardErr = validateFirewallRuleAgainstGuard(req.rule, state, ctx);
      if (ruleGuardErr) {
        return deny('mcp:firewall:write', ruleGuardErr, req.audit);
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this rule
      // change, before the DesiredState lock/mutate/persist window below.
      const auditGateErr = requireAuditWritable(
        req.applyImmediately ? 'mcp:firewall:apply' : 'mcp:firewall:write',
        { ruleId: req.rule.id, action: req.rule.action, source: req.rule.source, destination: req.rule.destination },
        req.audit
      );
      if (auditGateErr) return auditGateErr;

      // B2-M4: serialize the load -> mutate -> persist window with
      // the MCP lockfile. Two concurrent proposes (or a propose
      // racing a console/TUI save) used to load the same state,
      // mutate their own stale copies, and persist last-writer-wins
      // — the loser's rule vanished from disk AND from the kernel
      // (the second apply pushed the loser's rule-less state),
      // while both calls reported success. The lock is held only
      // around the synchronous reload/mutate/persist, never across
      // the awaits (guard build above, daemon apply below), and the
      // mutation is re-applied to a freshly reloaded state inside
      // the lock so a concurrent writer's rule cannot be clobbered.
      // `state` stays the guard-phase snapshot (const, so the guard
      // closures keep their non-null narrowing); `liveState` is the
      // freshly reloaded state the apply below compiles.
      let liveState = state;
      let releaseStateLock: (() => void) | null = null;
      try {
        try {
          releaseStateLock = acquireMcpLockFile(desiredStateLockPath());
        } catch (err: any) {
          return deny('mcp:firewall:write', `Could not lock DesiredState for the rule update (${err?.message || err}); retry the propose`, req.audit);
        }
        const fresh = loadLocalDesiredState();
        if (!fresh) {
          return deny('mcp:firewall:write', 'DesiredState file (/etc/eluvixos/state.json) not found on appliance', req.audit);
        }
        insertMcpRuleIntoState(fresh, req.rule);
        // B-M4: fail closed when the rule cannot be persisted — applying
        // it to the kernel below while disk never recorded it would
        // leave kernel and disk diverged with a success report.
        // (Shared persistDesiredStateToDisk now returns boolean per
        // the B-M4 contract; main deleted the local closure.)
        if (!persistDesiredStateToDisk(fresh)) {
          return deny('mcp:firewall:write', 'Could not persist the proposed rule to disk (DesiredState write failed); nothing was staged or applied', req.audit);
        }
        liveState = fresh;
      } finally {
        releaseStateLock?.();
      }

      let applyStatus = 'staged_only';
      let applyJobId: string | undefined;
      if (req.applyImmediately) {
        const compiled = compileNftables(liveState, resolveHostedEdgeCompileOptions());
        const hashInput = JSON.stringify({
          nftScript: compiled.nftScript,
          files: [...compiled.files]
            .sort((a, b) => a.path.localeCompare(b.path))
            .map((f) => ({ path: f.path, content: f.content, fileMode: f.fileMode })),
          reloadServices: [...compiled.reloadServices].sort(),
        });
        // B2-M2: the jobId is returned in the response (below) so
        // the caller can confirm the apply with mcp_confirm_apply
        // before the commit-confirm window expires.
        applyJobId = newMcpApplyJobId();
        rememberMcpApplyJobOwner(applyJobId, env.key.id);
        const applyRes = await callAxonwalldApi('POST', '/v1/apply', {
          nftScript: compiled.nftScript,
          confirmTimeoutSeconds: req.confirmTimeoutSeconds,
          files: compiled.files,
          jobId: applyJobId,
          bundleHash: crypto.createHash('sha256').update(hashInput).digest('hex'),
          nftablesRuleset: compiled.nftScript,
          reloadServices: compiled.reloadServices,
          commitConfirmTimeoutSec: req.confirmTimeoutSeconds,
        }, Number(process.env.AXONWALL_APPLY_TIMEOUT_MS) || 120_000);
        // Lab 2026-12-15: the daemon issues its own JobID (L-17);
        // the caller must confirm with that ID, not the client one.
        if (applyRes.ok && (applyRes.data?.jobId || applyRes.data?.job_id)) {
          applyJobId = String(applyRes.data.jobId || applyRes.data.job_id);
          rememberMcpApplyJobOwner(applyJobId, env.key.id);
        }
        if (!applyRes.ok || applyRes.data?.success === false) {
          if (applyRes.status === 504) {
            // Hunt2 S2-9: partially applied (rule staged, apply
            // outcome unknown) — 'failed' outcome entry, not only
            // deny()'s 'denied'.
            recordMcpAuditEntry({
              keyId: env.key.id,
              keyName: env.key.name,
              agentType: env.key.agentType,
              clientIp: env.clientIp,
              toolName,
              requiredScope: 'mcp:firewall:apply',
              decision: 'failed',
              denialReason: 'Daemon apply timed out; staged rule left on disk, outcome unverified',
              paramsSummary: { jobId: applyJobId, ruleId: req.rule.id },
              auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
            });
            return deny(
              'mcp:firewall:apply',
              `Daemon apply timed out waiting for response (pending jobId=${applyJobId}); did NOT roll back staged rule on disk—inspect pending job before retrying`,
              req.audit,
            );
          }
          // B2-M4: roll the staged rule back out under the same
          // lock, reloaded fresh — restoring a stale snapshot here
          // would clobber a concurrent writer's rule exactly like
          // the bug above. The rule is removed by deep equality
          // (rule.id is optional), so a pre-existing identical
          // rule survives as one copy.
          const stagedRuleJson = JSON.stringify(req.rule);
          let releaseRollbackLock: (() => void) | null = null;
          try {
            try {
              releaseRollbackLock = acquireMcpLockFile(desiredStateLockPath());
            } catch {
              // Best effort: the daemon rejected the apply, so the
              // staged rule is inert in the kernel; a locked
              // rollback that cannot run is logged, not fatal.
              console.error('[MCP] Could not lock DesiredState to roll back a rejected staged rule; the staged rule remains on disk');
              releaseRollbackLock = null;
            }
            if (releaseRollbackLock) {
              const fresh = loadLocalDesiredState();
              if (fresh) {
                const idx = fresh.rules.findIndex((r) => JSON.stringify(r) === stagedRuleJson);
                if (idx !== -1) {
                  fresh.rules.splice(idx, 1);
                  persistDesiredStateToDisk(fresh);
                }
              }
            }
          } finally {
            releaseRollbackLock?.();
          }
          return deny(
            'mcp:firewall:apply',
            applyRes.data?.message || applyRes.data?.error || 'Daemon rejected ruleset apply; rolled back staged rule',
            req.audit,
          );
        }
        applyStatus = `applied_with_commit_confirm_${req.confirmTimeoutSeconds}s`;
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: req.applyImmediately ? 'mcp:firewall:apply' : 'mcp:firewall:write',
        decision: 'allowed',
        paramsSummary: {
          ruleId: req.rule.id,
          action: req.rule.action,
          source: req.rule.source,
          destination: req.rule.destination,
          applyStatus,
        },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                rule: req.rule,
                applyStatus,
                ...(applyJobId ? { jobId: applyJobId } : {}),
                commitConfirmNotice: req.applyImmediately
                  ? `Declarative state applied with ${req.confirmTimeoutSeconds}s Commit-Confirm watchdog protection. Confirm it with mcp_confirm_apply and jobId "${applyJobId}" before the window expires or the daemon auto-rolls the ruleset back.`
                  : 'Rule staged in DesiredState.',
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    case 'mcp_confirm_apply': {
      const applyErr = requireScope('mcp:firewall:apply');
      if (applyErr) return applyErr;

      const jobId = typeof args.jobId === 'string' ? args.jobId.trim() : '';
      if (!jobId) {
        return deny('mcp:firewall:apply', 'jobId is required: pass the jobId returned by mcp_propose_firewall_rule when the rule was applied');
      }
      // Hunt2 S2-6: only the key that proposed the job may confirm
      // it. Unknown jobs (proposed before a restart, or over a
      // different transport/process) fail closed.
      const jobOwner = mcpApplyJobOwners.get(jobId);
      if (!jobOwner || jobOwner.keyId !== env.key.id) {
        return deny(
          'mcp:firewall:apply',
          `Job '${jobId}' was not proposed by this MCP key (or its ownership record has expired); only the proposing key may confirm it`
        );
      }

      // B2-M2: the other half of the propose flow. The daemon
      // requires an exact job-id match to confirm, and a mismatch
      // (or no pending job) is a 200 with success:false, not an
      // HTTP error — so check the payload, not just the status.
      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:firewall:apply', { jobId });
      if (auditGateErr) return auditGateErr;

      const confirmRes = await callAxonwalldApi('POST', '/v1/confirm', { jobId, job_id: jobId });
      if (!confirmRes.ok) {
        return deny(
          'mcp:firewall:apply',
          `Daemon unreachable: could not confirm the apply; the ruleset may auto-roll back at the end of its commit-confirm window${confirmRes.data?.error ? ` (${confirmRes.data.error})` : ''}`,
        );
      }
      if (confirmRes.data?.success !== true) {
        return deny('mcp:firewall:apply', confirmRes.data?.message || `Daemon refused to confirm job ${jobId}`);
      }
      mcpApplyJobOwners.delete(jobId);

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:firewall:apply',
        decision: 'allowed',
        paramsSummary: { jobId, reason: typeof args.reason === 'string' ? args.reason : undefined },
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                jobId,
                confirmed: true,
                message: confirmRes.data?.message || 'Configuration confirmed and promoted to last-known-good.',
              },
              null,
              2
            ),
          },
        ],
      };
    }

    case 'mcp_inspect_ebpf_dataplane': {
      const { matched, err } = requireAnyScope(['mcp:ebpf:read']);
      if (err) return err;

      const limit = typeof args.limit === 'number' ? Math.min(200, Math.max(1, Math.trunc(args.limit))) : 50;
      const res = await callAxonwalldApi('GET', `/v1/ebpf/overview?limit=${limit}`);
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: matched!,
        decision: 'allowed',
        paramsSummary: { limit },
      });

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              res.ok
                ? res.data
                : {
                    dataplane: null,
                    lsm: null,
                    bpfTokens: null,
                    daemonDown: true,
                    error: res.data?.error || 'axonwalld unreachable',
                  },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_xdp_fast_drop': {
      const parsed = McpXdpFastDropRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:ebpf:manage', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:ebpf:manage', req.audit);
      if (scopeErr) return scopeErr;

      if (req.action === 'set_syn_limit') {
        const maxSynPps = req.synFloodLimitPps ?? 0;
        if (maxSynPps > 0 && maxSynPps < 20) {
          return deny('mcp:ebpf:manage', 'synFloodLimitPps must be 0 (disabled) or >= 20 PPS to prevent self-lockout', req.audit);
        }
        // B14: audit-before-action — fail closed when the audit trail cannot record this action.
        const auditGateErr = requireAuditWritable('mcp:ebpf:manage', { action: 'set_syn_limit', synFloodLimitPps: maxSynPps }, req.audit);
        if (auditGateErr) return auditGateErr;

        const daemonRes = await callAxonwalldApi('POST', '/v1/ebpf/xdp/syn-limit', { maxSynPps });
        if (!daemonRes.ok) {
          return deny('mcp:ebpf:manage', daemonRes.data?.error || 'Daemon rejected XDP SYN-flood limit update', req.audit);
        }
        const auditEntry = recordMcpAuditEntry({
          keyId: env.key.id,
          keyName: env.key.name,
          agentType: env.key.agentType,
          clientIp: env.clientIp,
          toolName,
          requiredScope: 'mcp:ebpf:manage',
          decision: 'allowed',
          paramsSummary: { action: 'set_syn_limit', synFloodLimitPps: maxSynPps },
          auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        });

        // B14: a post-action audit failure is an error, not a success field.
        if (!auditEntry.recorded) return auditFailureError();
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  success: true,
                  action: 'set_syn_limit',
                  synFloodLimitPps: maxSynPps,
                  auditEntryHash: auditEntry.entryHash,
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      if (!req.ipAddress) {
        return deny('mcp:ebpf:manage', 'ipAddress (host IP or CIDR subnet) is required for block/unblock', req.audit);
      }

      const parsedIp = parseIpOrCidr(req.ipAddress);
      if (!parsedIp) {
        return deny('mcp:ebpf:manage', `Invalid IPv4/IPv6 address or CIDR prefix '${req.ipAddress}'`, req.audit);
      }

      const targetValue = parsedIp.isSingleHost ? parsedIp.address : parsedIp.normalizedCidr;

      if (req.action === 'block') {
        const { ctx, activeLeasesCount } = await buildGuardContext(env.key, env.clientIp);
        if (activeLeasesCount >= env.key.policyLimits.maxActiveLeases) {
          return deny(
            'mcp:ebpf:manage',
            `Maximum active tactical leases (${env.key.policyLimits.maxActiveLeases}) reached for key '${env.key.name}'`,
            req.audit,
          );
        }
        const targetCheck = validateMcpTarget(targetValue, ctx);
        if (!targetCheck.valid) {
          return deny('mcp:ebpf:manage', targetCheck.reason || 'Target rejected by anti-lockout / blast-radius guard', req.audit);
        }

        const boundedTtl = Math.min(req.ttlSeconds, env.key.policyLimits.maxTtlSeconds);
        // B14: audit-before-action — fail closed when the audit trail cannot record this action.
        const auditGateErr = requireAuditWritable('mcp:ebpf:manage', { action: 'block', ipAddress: targetValue, isCidr: !parsedIp.isSingleHost, ttlSeconds: boundedTtl }, req.audit);
        if (auditGateErr) return auditGateErr;

        const daemonRes = await callAxonwalldApi('POST', '/v1/ebpf/xdp/block', {
          ip: targetCheck.normalizedTarget || targetValue,
          ttlSeconds: boundedTtl,
          reasonCode: parsedIp.isSingleHost ? 1 : 4,
          reason: req.audit.reason,
        });
        if (!daemonRes.ok) {
          return deny('mcp:ebpf:manage', daemonRes.data?.error || 'Daemon rejected XDP fast-drop block', req.audit);
        }

        const auditEntry = recordMcpAuditEntry({
          keyId: env.key.id,
          keyName: env.key.name,
          agentType: env.key.agentType,
          clientIp: env.clientIp,
          toolName,
          requiredScope: 'mcp:ebpf:manage',
          decision: 'allowed',
          paramsSummary: { action: 'block', ipAddress: targetValue, isCidr: !parsedIp.isSingleHost, ttlSeconds: boundedTtl },
          auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        });

        // B14: a post-action audit failure is an error, not a success field.
        if (!auditEntry.recorded) return auditFailureError();

        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  success: true,
                  action: 'block',
                  ipAddress: targetValue,
                  isCidr: !parsedIp.isSingleHost,
                  ttlSeconds: boundedTtl,
                  activeBlocks: daemonRes.data?.blocks ?? [],
                  auditEntryHash: auditEntry.entryHash,
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:ebpf:manage', { action: 'unblock', ipAddress: targetValue }, req.audit);
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi(
        'DELETE',
        `/v1/ebpf/xdp/block?ip=${encodeURIComponent(targetValue)}`,
      );
      if (!daemonRes.ok) {
        return deny('mcp:ebpf:manage', daemonRes.data?.error || 'Daemon rejected XDP fast-drop unblock', req.audit);
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:ebpf:manage',
        decision: 'allowed',
        paramsSummary: { action: 'unblock', ipAddress: targetValue },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                action: 'unblock',
                ipAddress: targetValue,
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_manage_bpf_token_profile': {
      const parsed = McpManageBpfTokenProfileRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:ebpf:manage', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:ebpf:manage', req.audit);
      if (scopeErr) return scopeErr;

      if (req.operation === 'upsert') {
        const maskCheck = validateBpfTokenDelegationInput(req);
        if (!maskCheck.valid) {
          return deny('mcp:ebpf:manage', maskCheck.reason || 'Rejected unsafe BPF_TOKEN delegation bitmask', req.audit);
        }

        // B14: audit-before-action — fail closed when the audit trail cannot record this action.
        const auditGateErr = requireAuditWritable('mcp:ebpf:manage', { operation: 'upsert', id: req.id, preset: req.preset, targetKind: req.targetKind }, req.audit);
        if (auditGateErr) return auditGateErr;

        const daemonRes = await callAxonwalldApi('POST', '/v1/ebpf/tokens', {
          id: req.id,
          targetKind: req.targetKind,
          targetRef: req.targetRef || '',
          preset: req.preset,
          enabled: req.enabled,
          delegateCmds: req.delegateCmds || '',
          delegateProgs: req.delegateProgs || '',
          delegateMaps: req.delegateMaps || '',
          delegateAttachs: req.delegateAttachs || '',
          auditViaBpfLsm: req.auditViaBpfLsm,
          description: req.description || '',
        });
        if (!daemonRes.ok) {
          return deny('mcp:ebpf:manage', daemonRes.data?.error || 'Daemon rejected BPF_TOKEN profile upsert', req.audit);
        }

        const auditEntry = recordMcpAuditEntry({
          keyId: env.key.id,
          keyName: env.key.name,
          agentType: env.key.agentType,
          clientIp: env.clientIp,
          toolName,
          requiredScope: 'mcp:ebpf:manage',
          decision: 'allowed',
          paramsSummary: { operation: 'upsert', id: req.id, preset: req.preset, targetKind: req.targetKind },
          auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        });

        // B14: a post-action audit failure is an error, not a success field.
        if (!auditEntry.recorded) return auditFailureError();

        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  success: true,
                  operation: 'upsert',
                  profile: daemonRes.data?.profile ?? null,
                  auditEntryHash: auditEntry.entryHash,
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      const auditGateErr = requireAuditWritable('mcp:ebpf:manage', { operation: 'delete', id: req.id }, req.audit);
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('DELETE', `/v1/ebpf/tokens?id=${encodeURIComponent(req.id)}`);
      if (!daemonRes.ok) {
        return deny('mcp:ebpf:manage', daemonRes.data?.error || `Daemon rejected BPF_TOKEN profile deletion for '${req.id}'`, req.audit);
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:ebpf:manage',
        decision: 'allowed',
        paramsSummary: { operation: 'delete', id: req.id },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                operation: 'delete',
                deletedId: req.id,
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_inspect_virt_workloads': {
      const { matched, err } = requireAnyScope(['mcp:virt:read']);
      if (err) return err;

      const includeBackups = args.includeBackups !== false;
      const includePci = args.includePci !== false;
      const [vmsRes, ctsRes, telRes, pciRes, backupsRes] = await Promise.all([
        callAxonwalldApi('GET', '/v1/virt/vms'),
        callAxonwalldApi('GET', '/v1/virt/containers'),
        callAxonwalldApi('GET', '/v1/virt/telemetry'),
        includePci ? callAxonwalldApi('GET', '/v1/virt/pci') : Promise.resolve({ ok: true, status: 200, data: { devices: [] } }),
        includeBackups ? callAxonwalldApi('GET', '/v1/virt/backups') : Promise.resolve({ ok: true, status: 200, data: { backups: [] } }),
      ]);

      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: matched!,
        decision: 'allowed',
        paramsSummary: { includeBackups, includePci },
      });

      // B-L6: as in the axonwall://virt/workloads resource above, a
      // single failing source used to collapse to an empty list with
      // no flag. Report partial failures per source; daemonDown keeps
      // its total-failure meaning.
      const daemonDown = !vmsRes.ok && !ctsRes.ok && !telRes.ok;
      const failedSources: string[] = [
        ...(!vmsRes.ok ? ['vms'] : []),
        ...(!ctsRes.ok ? ['containers'] : []),
        ...(!telRes.ok ? ['telemetry'] : []),
        ...(includePci && !pciRes.ok ? ['pciDevices'] : []),
        ...(includeBackups && !backupsRes.ok ? ['backups'] : []),
      ];
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                vms: vmsRes.ok ? vmsRes.data?.vms ?? [] : [],
                containers: ctsRes.ok ? ctsRes.data?.containers ?? [] : [],
                ebpfTelemetry: telRes.ok ? telRes.data : null,
                ...(includePci ? { pciDevices: pciRes.ok ? pciRes.data?.devices ?? [] : [] } : {}),
                ...(includeBackups ? { backups: backupsRes.ok ? backupsRes.data?.backups ?? [] : [] } : {}),
                ...(daemonDown ? { daemonDown: true, error: vmsRes.data?.error || 'axonwalld unreachable' } : {}),
                ...(failedSources.length > 0 && !daemonDown
                  ? { partialDaemonFailure: true, failedSources, error: 'One or more virt sources failed; the empty lists above are unknown, not empty' }
                  : {}),
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_control_virt_workload': {
      const parsed = McpVirtControlRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:virt:manage', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:virt:manage', req.audit);
      if (scopeErr) return scopeErr;

      if (req.snapshotName !== undefined && !isSafeVirtName(req.snapshotName)) {
        return deny('mcp:virt:manage', `Invalid snapshotName '${req.snapshotName}': leading '-' and '..' are prohibited`, req.audit);
      }
      if (req.newName !== undefined && !isSafeVirtName(req.newName)) {
        return deny('mcp:virt:manage', `Invalid newName '${req.newName}': leading '-' and '..' are prohibited`, req.audit);
      }

      const localState = loadLocalDesiredState();
      let workloadName: string | undefined;
      if (req.workloadType === 'vm') {
        workloadName = localState?.virt?.vms?.find((v) => v.vmid === req.id)?.name;
        if (!workloadName) {
          const vmsRes = await callAxonwalldApi('GET', '/v1/virt/vms');
          if (vmsRes.ok && Array.isArray(vmsRes.data?.vms)) {
            workloadName = vmsRes.data.vms.find((v: any) => Number(v.vmid) === req.id)?.name;
          }
        }
      } else {
        workloadName = localState?.virt?.containers?.find((c) => c.ctid === req.id)?.hostname;
        if (!workloadName) {
          const ctsRes = await callAxonwalldApi('GET', '/v1/virt/containers');
          if (ctsRes.ok && Array.isArray(ctsRes.data?.containers)) {
            workloadName = ctsRes.data.containers.find((c: any) => Number(c.ctid) === req.id)?.hostname;
          }
        }
      }

      // B-M5: pass the workload id ONLY for VMs — LXC containers share
      // the numeric namespace starting at 100 and are never the Hosted Edge VM.
      const safetyCheck = validateVirtWorkloadSafety(
        workloadName,
        req.action,
        localState?.hostedEdge?.enabled,
        req.workloadType === 'vm' ? req.id : undefined,
      );
      if (!safetyCheck.valid) {
        return deny('mcp:virt:manage', safetyCheck.reason || 'Virtualization action blocked by anti-lockout guard', req.audit);
      }

      let virtDispatch:
        | { kind: 'call'; method: 'GET' | 'POST'; path: string; body?: unknown; timeoutMs?: number }
        | { kind: 'container_reboot' };

      if (req.action === 'backup') {
        const poolName = req.storagePool || 'tank';
        const poolCheck = validateZfsResourcePath(poolName, false);
        if (!poolCheck.valid) {
          return deny('mcp:virt:manage', poolCheck.reason || 'Invalid backup storagePool', req.audit);
        }
        virtDispatch = {
          kind: 'call',
          method: 'POST',
          path: '/v1/virt/backups',
          body: {
            action: 'run',
            targetType: req.workloadType,
            targetId: req.id,
            pool: poolCheck.normalizedTarget,
            destType: 'local',
          },
          timeoutMs: 120_000,
        };
      } else if (req.action === 'restore') {
        if (!req.backupArchivePath) {
          return deny('mcp:virt:manage', 'backupArchivePath (.vma.zst filename) is required for restore action', req.audit);
        }
        const archiveCheck = isSafeBackupArchivePath(req.backupArchivePath);
        if (!archiveCheck.valid || !archiveCheck.archiveName) {
          return deny('mcp:virt:manage', archiveCheck.reason || 'Invalid backupArchivePath', req.audit);
        }
        const poolName = req.storagePool || 'tank';
        const poolCheck = validateZfsResourcePath(poolName, false);
        if (!poolCheck.valid) {
          return deny('mcp:virt:manage', poolCheck.reason || 'Invalid restore storagePool', req.audit);
        }
        virtDispatch = {
          kind: 'call',
          method: 'POST',
          path: '/v1/virt/backups',
          body: {
            action: 'restore',
            archiveName: archiveCheck.archiveName,
            targetType: req.workloadType,
            targetId: req.id,
            pool: poolCheck.normalizedTarget,
          },
          timeoutMs: 120_000,
        };
      } else if (req.action === 'snapshot' || req.action === 'rollback') {
        const label = req.snapshotName ? req.snapshotName.trim() : (req.action === 'snapshot' ? `mcp-${Date.now()}` : '');
        if (!label || !isSafeVirtName(label)) {
          return deny('mcp:virt:manage', 'snapshotName is required and must be a valid safe identifier for snapshot/rollback action', req.audit);
        }
        virtDispatch = {
          kind: 'call',
          method: 'POST',
          path: '/v1/virt/snapshots',
          body: {
            action: req.action === 'snapshot' ? 'create' : 'rollback',
            targetType: req.workloadType,
            targetId: req.id,
            label,
          },
        };
      } else if (req.action === 'clone') {
        if (req.workloadType !== 'vm' || !req.newId) {
          return deny('mcp:virt:manage', 'clone requires workloadType="vm" and newId (100-99999)', req.audit);
        }
        virtDispatch = {
          kind: 'call',
          method: 'POST',
          path: '/v1/virt/clone',
          body: {
            sourceVmid: req.id,
            newVmid: req.newId,
            newName: req.newName ? req.newName.trim() : '',
            linked: req.linkedClone !== false,
          },
          timeoutMs: 120_000,
        };
      } else if (req.action === 'live_migrate') {
        if (req.workloadType !== 'vm' || !req.targetHostIp) {
          return deny('mcp:virt:manage', 'live_migrate requires workloadType="vm" and targetHostIp', req.audit);
        }
        const parsedTarget = parseIpOrCidr(req.targetHostIp);
        if (!parsedTarget || !parsedTarget.isSingleHost) {
          return deny('mcp:virt:manage', `Invalid targetHostIp '${req.targetHostIp}': must be a single valid host IP`, req.audit);
        }
        const configuredPeers = collectConfiguredLiveMigrationPeers(localState);
        if (configuredPeers.size === 0 || !configuredPeers.has(parsedTarget.address)) {
          return deny(
            'mcp:virt:manage',
            `Live migration target '${parsedTarget.address}' is not a configured HA peer, topology peer, or fleet node IP in DesiredState`,
            req.audit,
          );
        }
        virtDispatch = {
          kind: 'call',
          method: 'POST',
          path: '/v1/virt/migrate',
          body: {
            vmid: req.id,
            targetPeerIp: parsedTarget.address,
          },
          timeoutMs: 120_000,
        };
      } else if (req.action === 'qga_interfaces') {
        virtDispatch = {
          kind: 'call',
          method: 'GET',
          path: `/v1/virt/qga?vmid=${encodeURIComponent(String(req.id))}`,
        };
      } else if (req.action === 'export_libvirt_xml') {
        virtDispatch = {
          kind: 'call',
          method: 'GET',
          path: `/v1/virt/libvirt-xml?vmid=${encodeURIComponent(String(req.id))}`,
        };
      } else if (req.workloadType === 'vm') {
        const vmAction = req.action === 'reboot' ? 'reset' : req.action;
        virtDispatch = {
          kind: 'call',
          method: 'POST',
          path: '/v1/virt/vms',
          body: {
            action: vmAction,
            vmid: req.id,
            force: req.force,
          },
        };
      } else {
        if (req.action === 'pause' || req.action === 'resume') {
          return deny('mcp:virt:manage', `Action '${req.action}' is only supported on KVM VMs, not LXC containers`, req.audit);
        }
        if (req.action === 'reboot') {
          virtDispatch = { kind: 'container_reboot' };
        } else {
          virtDispatch = {
            kind: 'call',
            method: 'POST',
            path: '/v1/virt/containers',
            body: {
              action: req.action,
              ctid: req.id,
              force: req.force,
            },
          };
        }
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this virt
      // operation, after all input validation and peer allowlist checks pass.
      const auditGateErr = requireAuditWritable(
        'mcp:virt:manage',
        { workloadType: req.workloadType, id: req.id, action: req.action, force: req.force },
        req.audit
      );
      if (auditGateErr) return auditGateErr;

      let daemonRes: { ok: boolean; status: number; data: any };
      if (virtDispatch.kind === 'container_reboot') {
        const stopRes = await callAxonwalldApi('POST', '/v1/virt/containers', {
          action: 'stop',
          ctid: req.id,
          force: req.force,
        });
        if (!stopRes.ok) {
          return deny('mcp:virt:manage', stopRes.data?.error || `Failed to stop LXC CT ${req.id} during reboot`, req.audit);
        }
        daemonRes = await callAxonwalldApi('POST', '/v1/virt/containers', {
          action: 'start',
          ctid: req.id,
          force: false,
        });
      } else {
        daemonRes = await callAxonwalldApi(
          virtDispatch.method,
          virtDispatch.path,
          virtDispatch.body,
          virtDispatch.timeoutMs
        );
      }

      if (!daemonRes.ok) {
        return deny(
          'mcp:virt:manage',
          daemonRes.data?.error || daemonRes.data?.raw || `Daemon failed to execute '${req.action}' on ${req.workloadType} ${req.id}`,
          req.audit,
        );
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:virt:manage',
        decision: 'allowed',
        paramsSummary: { workloadType: req.workloadType, id: req.id, action: req.action, force: req.force },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                workloadType: req.workloadType,
                id: req.id,
                action: req.action,
                result: daemonRes.data,
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_configure_lxc_bpf_token': {
      const parsed = McpConfigureLxcBpfTokenRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:virt:manage', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const virtErr = requireScope('mcp:virt:manage', req.audit);
      if (virtErr) return virtErr;
      const ebpfErr = requireScope('mcp:ebpf:manage', req.audit);
      if (ebpfErr) return ebpfErr;

      if (req.enabled) {
        const maskCheck = validateBpfTokenDelegationInput(req);
        if (!maskCheck.valid) {
          return deny('mcp:ebpf:manage', maskCheck.reason || 'Unsafe LXC BPF_TOKEN delegation bitmask', req.audit);
        }
      }

      let compiledConfig = '';
      // B-H5 (round 3, both sides): hoisted so the daemon-failure
      // branch below can restore the previous delegation. Main's
      // hadPrevBpfToken flag + the branch's typed declaration:
      // the flag distinguishes "no previous delegation" (delete the
      // key on rollback) from "previous delegation present".
      let hadPrevBpfToken = false;
      let prevBpfToken: BpfTokenDelegationSpec | undefined;
      let releaseLock: (() => void) | null = null;
      try {
        try {
          releaseLock = acquireMcpLockFile(desiredStateLockPath());
        } catch (err: any) {
          return deny('mcp:virt:manage', `Could not lock DesiredState (${err?.message || err})`, req.audit);
        }
        const fresh = loadLocalDesiredState();
        if (!fresh) {
          return deny('mcp:virt:manage', 'DesiredState file not found on appliance', req.audit);
        }
        const containers = fresh.virt?.containers ?? [];
        const ct = containers.find((c) => c.ctid === req.ctid);
        if (!ct) {
          return deny('mcp:virt:manage', `LXC container CT ${req.ctid} not found in DesiredState`, req.audit);
        }
        if (req.enabled && ct.unprivileged === false) {
          return deny(
            'mcp:ebpf:manage',
            `Linux 6.9+ BPF_TOKEN delegation requires an unprivileged LXC container (unprivileged: true with CLONE_NEWUSER), but CT ${req.ctid} ('${ct.hostname}') has unprivileged: false`,
            req.audit,
          );
        }

        // B-H5 (round 3): remember the previous delegation so a
        // failed daemon sync below can roll the DesiredState change
        // back out. The old code persisted first and reported
        // success either way, so DesiredState claimed a delegation
        // the kernel never got (enable) — or claimed it revoked
        // while the profile was still live (disable). Deep-cloned
        // (main) so later mutation of ct cannot corrupt the saved
        // copy; hadPrevBpfToken records whether one existed at all.
        if (ct.bpfToken !== undefined) {
          hadPrevBpfToken = true;
          prevBpfToken = structuredClone(ct.bpfToken);
        }

        ct.bpfToken = req.enabled
          ? {
              enabled: true,
              preset: req.preset,
              delegateCmds: req.delegateCmds,
              delegateProgs: req.delegateProgs,
              delegateMaps: req.delegateMaps,
              delegateAttachs: req.delegateAttachs,
              auditViaBpfLsm: true,
            }
          : {
              enabled: false,
              preset: req.preset,
              auditViaBpfLsm: true,
            };

        const compiled = compileLxcContainer(ct);
        compiledConfig = compiled.lxcConfig;

        // B14: audit-before-action — fail closed when the audit trail cannot record this
        // delegation change, after validation and before persisting to disk.
        const auditGateErr = requireAuditWritable(
          'mcp:ebpf:manage',
          { ctid: req.ctid, enabled: req.enabled, preset: req.preset },
          req.audit
        );
        if (auditGateErr) return auditGateErr;

        // B-M4: fail closed when the delegation cannot be persisted —
        // the daemon sync below must not run for a delegation disk
        // never recorded, and success must not be reported for it.
        if (!persistDesiredStateToDisk(fresh)) {
          return deny('mcp:virt:manage', 'Could not persist the BPF_TOKEN delegation to disk (DesiredState write failed); nothing was staged or synced', req.audit);
        }
      } finally {
        releaseLock?.();
      }

      const profileId = `ct-${req.ctid}`;
      const daemonRes = req.enabled
        ? await callAxonwalldApi('POST', '/v1/ebpf/tokens', {
            id: profileId,
            targetKind: 'lxc',
            targetRef: String(req.ctid),
            preset: req.preset,
            enabled: true,
            delegateCmds: req.delegateCmds || '',
            delegateProgs: req.delegateProgs || '',
            delegateMaps: req.delegateMaps || '',
            delegateAttachs: req.delegateAttachs || '',
            auditViaBpfLsm: true,
            description: `Unprivileged LXC CT ${req.ctid} BPF_TOKEN delegation`,
          })
        : await callAxonwalldApi('DELETE', `/v1/ebpf/tokens?id=${encodeURIComponent(profileId)}`);

      // B-H5 (round 3): the daemon sync is the point of this tool —
      // DesiredState alone grants nothing. When the daemon rejects
      // the profile (or is down), roll the DesiredState change back
      // out under the lock and deny, mirroring the sibling
      // mcp_manage_bpf_token_profile. The old code returned
      // success:true with daemonProfileSync 'staged_offline' and an
      // audit decision of 'allowed' either way.
      // Trigger is the branch's `!daemonRes.ok` (any failure),
      // NOT main's 4xx-only check: a daemon-down failure must also
      // roll back and deny, or the 'staged_offline' success report
      // survives for exactly the case the guard exists for. Restore
      // uses main's hadPrevBpfToken distinction (delete the key when
      // there was no previous delegation).
      if (!daemonRes.ok) {
        let releaseRollbackLock: (() => void) | null = null;
        try {
          try {
            releaseRollbackLock = acquireMcpLockFile(desiredStateLockPath());
          } catch {
            console.error('[MCP] Could not lock DesiredState to roll back a BPF_TOKEN delegation whose daemon sync failed; DesiredState still claims the change');
            releaseRollbackLock = null;
          }
          if (releaseRollbackLock) {
            const rollbackState = loadLocalDesiredState();
            if (rollbackState) {
              const rollbackCt = rollbackState.virt?.containers?.find((c) => c.ctid === req.ctid);
              if (rollbackCt) {
                if (hadPrevBpfToken) {
                  rollbackCt.bpfToken = prevBpfToken;
                } else {
                  delete rollbackCt.bpfToken;
                }
                persistDesiredStateToDisk(rollbackState);
              }
            }
          }
        } finally {
          releaseRollbackLock?.();
        }
        return deny(
          'mcp:ebpf:manage',
          daemonRes.data?.error ||
            `Daemon ${req.enabled ? 'rejected' : 'failed to delete'} the BPF_TOKEN profile for CT ${req.ctid}; DesiredState change rolled back`,
          req.audit,
        );
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:ebpf:manage',
        decision: 'allowed',
        paramsSummary: { ctid: req.ctid, enabled: req.enabled, preset: req.preset },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      const bpfLines = compiledConfig
        .split('\n')
        .filter((l) => l.includes('bpf') || l.includes('LIBBPF_BPF_TOKEN_PATH'));

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                ctid: req.ctid,
                enabled: req.enabled,
                preset: req.preset,
                stagedInDesiredState: true,
                // B-H5 (round 3): 'staged_offline' is gone — a failed
                // daemon sync denies above, so reaching here means
                // the profile is synced.
                daemonProfileSync: 'synced',
                compiledBpfDirectives: bpfLines,
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_inspect_k3s_cluster': {
      const { matched, err } = requireAnyScope(['mcp:k3s:read']);
      if (err) return err;

      const res = await callAxonwalldApi('GET', '/v1/k3s/telemetry');
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: matched!,
        decision: 'allowed',
        paramsSummary: {},
      });

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              res.ok
                ? res.data
                : {
                    status: null,
                    cniInterfaces: [],
                    bpfTokenProfiles: [],
                    daemonDown: true,
                    error: res.data?.error || 'axonwalld unreachable',
                  },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_render_k3s_bpf_token_manifest': {
      // B3: this tool POSTs a profile with enabled:true to the daemon, so it creates/enables a
      // BPF_TOKEN profile — a read-only scope must not unlock it. There is no read-only render
      // path in this file (the offline renderer is only a fallback for the same enabled
      // profile), so the whole tool requires mcp:ebpf:manage. Splitting out a read-only render
      // tool would need a new tool + schema and is left for the lib owner.
      const scopeErr = requireScope('mcp:ebpf:manage');
      if (scopeErr) return scopeErr;

      const parsed = McpRenderK3sBpfTokenRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:ebpf:manage', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      // B23: validate profileId/workloadName/namespace against the same strict allowlist as virt
      // names (isSafeVirtName) before the daemon call or the offline render; an unvalidated
      // profileId reaches the bpffs host path /run/eluvixos/bpffs-tokens/<profileId> and the
      // YAML header comment.
      for (const [field, value] of [
        ['profileId', req.profileId],
        ['workloadName', req.workloadName],
        ['namespace', req.namespace],
      ] as const) {
        if (typeof value !== 'string' || !isSafeVirtName(value)) {
          return deny('mcp:ebpf:manage', `Invalid ${field} '${String(value)}': must match /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/ (leading '-' and '..' prohibited)`);
        }
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this profile
      // creation. (This schema carries no req.audit, so no audit metadata is passed.)
      const auditGateErr = requireAuditWritable('mcp:ebpf:manage', { profileId: req.profileId, preset: req.preset, kind: req.kind });
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/ebpf/tokens/render-k3s', {
        profileId: req.profileId,
        profile: {
          id: req.profileId,
          targetKind: 'k3s-pod',
          preset: req.preset,
          enabled: true,
          auditViaBpfLsm: true,
        },
        workloadName: req.workloadName,
        namespace: req.namespace,
        image: req.image,
        kind: req.kind,
      });

      const manifestYaml =
        daemonRes.ok && typeof daemonRes.data?.manifestYaml === 'string'
          ? daemonRes.data.manifestYaml
          : renderOfflineK3sBpfTokenYaml(req);

      // B3: the recorded scope is the manage scope, not the matched read scope.
      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:ebpf:manage',
        decision: 'allowed',
        paramsSummary: redactSensitiveArgs(req) as Record<string, unknown>,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                profileId: req.profileId,
                preset: req.preset,
                kind: req.kind,
                manifestYaml,
                ...(daemonRes.ok ? {} : { renderedOffline: true }),
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_inspect_nas_storage': {
      const { matched, err } = requireAnyScope(['mcp:nas:read']);
      if (err) return err;

      const includeDisks = args.includeDisks !== false;
      const includeSnapshots = args.includeSnapshots !== false;
      const [telRes, disksRes, snapsRes] = await Promise.all([
        callAxonwalldApi('GET', '/v1/nas/telemetry'),
        includeDisks ? callAxonwalldApi('GET', '/v1/nas/disks') : Promise.resolve({ ok: true, status: 200, data: { disks: [] } }),
        includeSnapshots ? callAxonwalldApi('GET', '/v1/nas/snapshots') : Promise.resolve({ ok: true, status: 200, data: { snapshots: [] } }),
      ]);

      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: matched!,
        decision: 'allowed',
        paramsSummary: { includeDisks, includeSnapshots },
      });

      // R4-B-L1: a failing disks/snapshots source used to collapse
      // to an empty list with no flag (daemonDown only reflects the
      // telemetry call), so a caller read "no disks" instead of
      // "disks unknown". Report per-source failures like the
      // round-3 B-L6 fix for virt/workloads; daemonDown keeps its
      // total-failure meaning for existing consumers.
      const failedSources: string[] = [
        ...(includeDisks && !disksRes.ok ? ['disks'] : []),
        ...(includeSnapshots && !snapsRes.ok ? ['snapshots'] : []),
      ];

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                telemetry: telRes.ok ? telRes.data : null,
                ...(includeDisks ? { disks: disksRes.ok ? disksRes.data?.disks ?? [] : [] } : {}),
                ...(includeSnapshots ? { snapshots: snapsRes.ok ? snapsRes.data?.snapshots ?? [] : [] } : {}),
                ...(!telRes.ok ? { daemonDown: true, error: telRes.data?.error || 'axonwalld unreachable' } : {}),
                ...(failedSources.length > 0 && telRes.ok
                  ? { partialDaemonFailure: true, failedSources, error: 'One or more NAS sources failed; the empty lists above are unknown, not empty' }
                  : {}),
                ...(failedSources.length > 0 && !telRes.ok ? { failedSources } : {}),
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_nas_snapshot_or_scrub':
    case 'mcp_manage_zfs_nas': {
      const parsed = McpNasActionRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:nas:manage', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:nas:manage', req.audit);
      if (scopeErr) return scopeErr;

      const summaryParams: Record<string, unknown> = { action: req.action, target: req.target };
      const protectedSystemPools = getProtectedSystemZfsPools();
      let nasRequest: { method: 'POST' | 'DELETE'; path: string; body?: unknown; timeoutMs?: number };

      switch (req.action) {
        case 'snapshot': {
          const targetCheck = validateZfsResourcePath(req.target, true);
          const dsRootPool = targetCheck.valid && targetCheck.normalizedTarget ? extractZfsRootPool(targetCheck.normalizedTarget) : '';
          if (!targetCheck.valid || !dsRootPool) {
            return deny('mcp:nas:manage', targetCheck.reason || 'Invalid ZFS dataset path', req.audit);
          }
          const label = req.snapshotLabel ? req.snapshotLabel.trim() : `mcp-${Date.now()}`;
          const labelCheck = validateZfsResourcePath(label, false);
          if (!labelCheck.valid) return deny('mcp:nas:manage', labelCheck.reason || 'Invalid ZFS snapshot label', req.audit);
          summaryParams.dataset = targetCheck.normalizedTarget;
          summaryParams.label = labelCheck.normalizedTarget;
          nasRequest = {
            method: 'POST',
            path: '/v1/nas/snapshots',
            body: {
              dataset: targetCheck.normalizedTarget,
              label: labelCheck.normalizedTarget,
            },
          };
          break;
        }
        case 'rollback':
        case 'delete_snapshot': {
          const snapParts = req.target.trim().split('@');
          if (snapParts.length !== 2) {
            return deny('mcp:nas:manage', `Expected snapshot identifier in 'dataset@label' format, got '${req.target}'`, req.audit);
          }
          const dsCheck = validateZfsResourcePath(snapParts[0]!, true);
          const lblCheck = validateZfsResourcePath(snapParts[1]!, false);
          const rootPool = dsCheck.valid && dsCheck.normalizedTarget ? extractZfsRootPool(dsCheck.normalizedTarget) : '';
          if (!dsCheck.valid || !lblCheck.valid || !rootPool) {
            return deny('mcp:nas:manage', dsCheck.reason || lblCheck.reason || 'Invalid ZFS snapshot identifier', req.audit);
          }
          if (protectedSystemPools.has(rootPool)) {
            return deny(
              'mcp:nas:manage',
              `Protected system ZFS pool '${rootPool}': '${req.action}' on '${dsCheck.normalizedTarget}' is prohibited via MCP`,
              req.audit,
            );
          }
          const fullSnap = `${dsCheck.normalizedTarget}@${lblCheck.normalizedTarget}`;
          nasRequest =
            req.action === 'rollback'
              ? { method: 'POST', path: '/v1/nas/snapshots/rollback', body: { snapshot: fullSnap, destroyNewer: false } }
              : { method: 'DELETE', path: `/v1/nas/snapshots?snapshot=${encodeURIComponent(fullSnap)}` };
          break;
        }
        case 'scrub':
        case 'trim':
        case 'checkpoint':
        case 'discard_checkpoint': {
          const poolCheck = validateZfsResourcePath(req.target, false);
          if (!poolCheck.valid || !poolCheck.normalizedTarget) {
            return deny('mcp:nas:manage', poolCheck.reason || 'Invalid ZFS pool name', req.audit);
          }
          const pool = poolCheck.normalizedTarget;
          if (req.action === 'discard_checkpoint' && protectedSystemPools.has(pool.toLowerCase())) {
            return deny(
              'mcp:nas:manage',
              `Protected system ZFS pool '${pool}': 'discard_checkpoint' is prohibited via MCP`,
              req.audit,
            );
          }
          if (req.action === 'scrub') {
            nasRequest = { method: 'POST', path: '/v1/nas/scrub', body: { pool } };
          } else if (req.action === 'trim') {
            nasRequest = { method: 'POST', path: '/v1/nas/trim', body: { pool } };
          } else {
            nasRequest = {
              method: 'POST',
              path: '/v1/nas/checkpoint',
              body: {
                pool,
                discard: req.action === 'discard_checkpoint',
              },
            };
          }
          break;
        }
        case 'unlock_dataset':
        case 'lock_dataset': {
          const dsCheck = validateZfsResourcePath(req.target, true);
          const rootPool = dsCheck.valid && dsCheck.normalizedTarget ? extractZfsRootPool(dsCheck.normalizedTarget) : '';
          if (!dsCheck.valid || !rootPool) {
            return deny('mcp:nas:manage', dsCheck.reason || 'Invalid ZFS dataset name', req.audit);
          }
          if (req.action === 'lock_dataset' && protectedSystemPools.has(rootPool)) {
            return deny(
              'mcp:nas:manage',
              `Protected system ZFS pool '${rootPool}': 'lock_dataset' on '${dsCheck.normalizedTarget}' is prohibited via MCP`,
              req.audit,
            );
          }
          nasRequest = {
            method: 'POST',
            path: '/v1/nas/encryption',
            body: {
              dataset: dsCheck.normalizedTarget,
              action: req.action === 'unlock_dataset' ? 'load-key' : 'unload-key',
              keyMaterial: req.keyMaterial || '',
            },
          };
          break;
        }
        case 'smart_test': {
          if (!/^\/dev\/(sd[a-z]+|vd[a-z]+|nvme[0-9]+n[0-9]+|disk\/by-id\/[A-Za-z0-9_.-]+)$/.test(req.target.trim())) {
            return deny('mcp:nas:manage', `Disallowed SMART block device path '${req.target}'`, req.audit);
          }
          nasRequest = {
            method: 'POST',
            path: '/v1/nas/smart-test',
            body: {
              device: req.target.trim(),
              testType: req.smartTestType || 'short',
            },
          };
          break;
        }
        case 'cloud_sync': {
          const cloudTarget = req.target.trim();
          if (cloudTarget.includes('..') || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(cloudTarget)) {
            return deny('mcp:nas:manage', `Invalid cloud sync task name '${req.target}'`, req.audit);
          }
          nasRequest = {
            method: 'POST',
            path: '/v1/nas/cloudsync',
            body: {
              taskName: cloudTarget,
            },
            timeoutMs: 120_000,
          };
          break;
        }
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this NAS
      // action, after all input validation and protected-pool checks pass.
      const auditGateErr = requireAuditWritable('mcp:nas:manage', summaryParams, req.audit);
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi(
        nasRequest.method,
        nasRequest.path,
        nasRequest.body,
        nasRequest.timeoutMs
      );

      if (!daemonRes.ok) {
        return deny('mcp:nas:manage', daemonRes.data?.error || daemonRes.data?.raw || `Daemon rejected NAS action '${req.action}'`, req.audit);
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:nas:manage',
        decision: 'allowed',
        paramsSummary: summaryParams,
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                action: req.action,
                target: req.target,
                ...(daemonRes.data?.snapshot ? { snapshot: daemonRes.data.snapshot } : {}),
                ...(summaryParams.dataset && summaryParams.label && !daemonRes.data?.snapshot
                  ? { snapshot: `${summaryParams.dataset}@${summaryParams.label}` }
                  : {}),
                result: daemonRes.data,
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_manage_k3s_cluster': {
      const parsed = McpK3sManageRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:k3s:manage', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      if (req.action === 'etcd_snapshot_list') {
        const { matched, err } = requireAnyScope(['mcp:k3s:read', 'mcp:k3s:manage']);
        if (err) return err;
        const daemonRes = await callAxonwalldApi('GET', '/v1/k3s/etcd-snapshots');
        recordMcpAuditEntry({
          keyId: env.key.id,
          keyName: env.key.name,
          agentType: env.key.agentType,
          clientIp: env.clientIp,
          toolName,
          requiredScope: matched!,
          decision: 'allowed',
          paramsSummary: { action: req.action },
          auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
        });
        return {
          content: [{ type: 'text', text: JSON.stringify(daemonRes.data, null, 2) }],
          isError: !daemonRes.ok,
        };
      }

      const scopeErr = requireScope('mcp:k3s:manage', req.audit);
      if (scopeErr) return scopeErr;

      if (req.action === 'etcd_snapshot_restore' && !req.snapshotName) {
        return deny('mcp:k3s:manage', 'snapshotName is required for etcd_snapshot_restore', req.audit);
      }

      // B22: validate the etcd snapshot name with the same strict allowlist as virt snapshot
      // names (isSafeVirtName) before the daemon call; an unvalidated name is forwarded to the
      // daemon and the snapshot store.
      if (req.snapshotName && !isSafeVirtName(req.snapshotName)) {
        return deny('mcp:k3s:manage', `Invalid snapshotName '${req.snapshotName}': must match /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/ (leading '-' and '..' prohibited)`, req.audit);
      }

      // B14: audit-before-action — fail closed when the audit trail cannot record this etcd
      // snapshot operation.
      const auditGateErr = requireAuditWritable(
        'mcp:k3s:manage',
        { action: req.action, snapshotName: req.snapshotName || null },
        req.audit
      );
      if (auditGateErr) return auditGateErr;

      const daemonRes = await callAxonwalldApi('POST', '/v1/k3s/etcd-snapshots', {
        action: req.action === 'etcd_snapshot_save' ? 'save' : 'restore',
        name: req.snapshotName || '',
      }, 120_000);
      if (!daemonRes.ok) {
        return deny('mcp:k3s:manage', daemonRes.data?.error || 'Daemon rejected K3s etcd snapshot operation', req.audit);
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:k3s:manage',
        decision: 'allowed',
        paramsSummary: { action: req.action, snapshotName: req.snapshotName || null },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                action: req.action,
                result: daemonRes.data,
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_import_competitor_config': {
      const parsed = McpImportCompetitorRequestSchema.safeParse(args);
      if (!parsed.success) {
        return deny('mcp:firewall:write', `Schema validation failed: ${parsed.error.message}`);
      }
      const req = parsed.data;

      const scopeErr = requireScope('mcp:firewall:write', req.audit);
      if (scopeErr) return scopeErr;

      let report;
      try {
        report = importFirewallConfig(req.rawConfig, req.vendor);
      } catch (err: any) {
        return deny('mcp:firewall:write', `Failed to parse competitor configuration: ${err?.message || err}`, req.audit);
      }

      const summary = {
        interfacesImported: report.interfacesCount,
        vlansImported: report.vlansCount,
        aliasesImported: report.aliasesCount,
        rulesImported: report.rulesCount,
        natRulesImported: report.natRulesCount,
        vmsImported: report.vmsCount ?? 0,
        containersImported: report.containersCount ?? 0,
        poolsImported: report.zfsPoolsCount ?? 0,
        datasetsImported: report.datasetsCount ?? 0,
        sharesImported: report.sharesCount ?? 0,
      };

      let staged = false;
      if (req.stageToDesiredState) {
        const hasVirtObjects =
          (report.state.virt?.vms?.length || 0) > 0 ||
          (report.state.virt?.containers?.length || 0) > 0 ||
          (report.state.bridges?.length || 0) > 0 ||
          (report.state.virt?.securityGroups?.length || 0) > 0 ||
          (report.state.virt?.vxlanZones?.length || 0) > 0 ||
          (report.state.virt?.backupJobs?.length || 0) > 0 ||
          (report.state.virt?.isos?.length || 0) > 0 ||
          (report.state.virt?.pciDevices?.length || 0) > 0;
        const hasNasObjects =
          (report.state.nas?.pools?.length || 0) > 0 ||
          (report.state.nas?.datasets?.length || 0) > 0 ||
          (report.state.nas?.smbShares?.length || 0) > 0 ||
          (report.state.nas?.nfsExports?.length || 0) > 0 ||
          (report.state.nas?.iscsiTargets?.length || 0) > 0 ||
          (report.state.nas?.snapshotPolicies?.length || 0) > 0 ||
          (report.state.nas?.cloudSyncTasks?.length || 0) > 0 ||
          Boolean(report.state.nas?.s3?.enabled);
        const hasNatObjects = (report.state.nat?.length || 0) > 0;
        const hasNetworkInfraObjects =
          (report.state.vlans?.length || 0) > 0 ||
          (report.state.routes?.length || 0) > 0 ||
          (report.state.dns?.hostOverrides?.length || 0) > 0 ||
          (report.state.dhcp?.subnets?.length || 0) > 0;
        // Hunt2 S2-1: service/plugin sections (VPN, DDNS, ACME
        // certs, HAProxy, …) were merged unconditionally and never
        // counted here, so a firewall:write-only key could stage-
        // enable them. Count them and require the stronger
        // firewall:apply scope to stage them.
        const importedState = report.state as unknown as Record<string, { enabled?: boolean } | undefined>;
        const hasServiceSections = [
          'wireguard', 'openvpn', 'ddns', 'acme', 'haproxy', 'crowdsec',
          'hostDefense', 'observability', 'snmp', 'mailGateway',
          'cachingProxy', 'netbootPxe', 'reverseProxyWaf',
        ].some((section) => {
          const value = importedState[section];
          return Boolean(value && (value.enabled || section === 'acme' || !('enabled' in value)));
        });

        if (hasVirtObjects) {
          const vErr = requireScope('mcp:virt:manage', req.audit);
          if (vErr) return vErr;
        }
        if (hasNasObjects) {
          const nErr = requireScope('mcp:nas:manage', req.audit);
          if (nErr) return nErr;
        }
        if (hasNatObjects) {
          const natErr = requireScope('mcp:traffic:redirect', req.audit);
          if (natErr) return natErr;
        }
        if (hasNetworkInfraObjects) {
          const netErr = requireScope('mcp:firewall:apply', req.audit);
          if (netErr) return netErr;
        }
        if (hasServiceSections) {
          const svcErr = requireScope('mcp:firewall:apply', req.audit);
          if (svcErr) return svcErr;
        }

        const mergeOpts: MergeOptions = {
          includeInterfaces: false,
          includeAliases: true,
          includeRules: true,
          includeNat: hasMcpScope(env.key, 'mcp:traffic:redirect'),
          includeVirt: hasMcpScope(env.key, 'mcp:virt:manage'),
          includeNas: hasMcpScope(env.key, 'mcp:nas:manage'),
          includeDnsOverrides: hasMcpScope(env.key, 'mcp:firewall:apply'),
          includeDhcpStaticLeases: hasMcpScope(env.key, 'mcp:firewall:apply'),
          includeRoutes: hasMcpScope(env.key, 'mcp:firewall:apply'),
          includeVlans: hasMcpScope(env.key, 'mcp:firewall:apply'),
          includeServiceSections: hasMcpScope(env.key, 'mcp:firewall:apply'),
        };

        const { ctx } = await buildGuardContext(env.key, env.clientIp);

        let releaseLock: (() => void) | null = null;
        try {
          try {
            releaseLock = acquireMcpLockFile(desiredStateLockPath());
          } catch (lockErr: any) {
            return deny('mcp:firewall:write', `Could not lock DesiredState (${lockErr?.message || lockErr})`, req.audit);
          }
          const active = loadLocalDesiredState();
          const activeNatCount = active?.nat?.length ?? 0;
          const baseState = active ?? DesiredStateSchema.parse({});
          const nextState = mergeFirewallConfigs(baseState, report.state, mergeOpts);

          for (const postMergeRule of nextState.rules ?? []) {
            const ruleErr = validateFirewallRuleAgainstGuard(postMergeRule, nextState, ctx);
            if (ruleErr) {
              return deny('mcp:firewall:write', `Imported rule rejected by MCP safety guard: ${ruleErr}`, req.audit);
            }
          }

          const importedNatRules = (nextState.nat ?? []).slice(activeNatCount);
          for (const importedNat of importedNatRules) {
            const natGuardErr = validateImportedNatRuleAgainstGuard(importedNat, nextState, ctx, env.key);
            if (natGuardErr) {
              return deny('mcp:traffic:redirect', `Imported NAT rule rejected by MCP safety guard: ${natGuardErr}`, req.audit);
            }
          }

          // Preserve existing antiLockout protections so imported settings cannot disable or strip them.
          if (active?.system?.antiLockout && active.system.antiLockout.enabled !== false) {
            const prevAl = active.system.antiLockout;
            const nextAl = nextState.system?.antiLockout;
            const mergedIfaces = Array.from(
              new Set([...(prevAl.interfaces ?? [prevAl.interface || 'lan']), ...(nextAl?.interfaces ?? [])])
            ).filter(Boolean);
            const mergedPorts = Array.from(
              new Set([...(prevAl.ports ?? [22, 80, 443, 2966, 3000]), ...(nextAl?.ports ?? [])])
            );
            nextState.system = {
              ...nextState.system,
              antiLockout: {
                enabled: true,
                interface: prevAl.interface || mergedIfaces[0] || 'lan',
                interfaces: mergedIfaces,
                ports: mergedPorts,
              },
            };
          }

          const validatedState = DesiredStateSchema.safeParse(nextState);
          if (!validatedState.success) {
            return deny(
              'mcp:firewall:write',
              `Merged DesiredState failed schema validation: ${validatedState.error.message}`,
              req.audit,
            );
          }

          // B14: audit-before-action — fail closed when the audit trail cannot record this import,
          // after all scope/guard/schema validation and before any staging into DesiredState below.
          const auditGateErr = requireAuditWritable(
            'mcp:firewall:write',
            { vendor: req.vendor, stageToDesiredState: req.stageToDesiredState },
            req.audit
          );
          if (auditGateErr) return auditGateErr;

          // B-M4: fail closed when the import cannot be persisted —
          // staging must not be reported for a merge disk never recorded.
          if (!persistDesiredStateToDisk(validatedState.data)) {
            return deny('mcp:firewall:write', 'Could not persist the imported configuration to disk (DesiredState write failed); nothing was staged', req.audit);
          }
          staged = true;
        } finally {
          releaseLock?.();
        }
      } else {
        const auditGateErr = requireAuditWritable(
          'mcp:firewall:write',
          { vendor: req.vendor, stageToDesiredState: req.stageToDesiredState },
          req.audit
        );
        if (auditGateErr) return auditGateErr;
      }

      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:firewall:write',
        decision: 'allowed',
        paramsSummary: {
          vendor: report.vendor,
          stageToDesiredState: req.stageToDesiredState,
          summary,
        },
        auditMetadata: redactSensitiveArgs(req.audit) as typeof req.audit,
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                success: true,
                vendor: report.vendor,
                vendorVersion: report.version,
                stagedInDesiredState: staged,
                summary,
                warnings: report.warnings,
                reviewItemsCount: report.reviewItems?.length ?? 0,
                reviewItems: (report.reviewItems ?? []).slice(0, 25),
                auditEntryHash: auditEntry.entryHash,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    case 'mcp_query_metrics': {
      const scopeErr = requireScope('mcp:telemetry:read');
      if (scopeErr) return scopeErr;

      const promql = typeof args.query === 'string' ? args.query.trim() : '';
      if (!promql) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ success: false, error: 'Missing required parameter: query' }) }],
        };
      }
      const targets = resolveControllerObservabilityTargets();
      if (!targets.vmImportUrl) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ configured: false, error: 'VictoriaMetrics endpoint not configured' }) }],
        };
      }
      const vmBase = targets.vmImportUrl.replace(/\/api\/v1\/import\/prometheus\/?$/, '');
      const hasRange = typeof args.start === 'number' && typeof args.end === 'number';
      const qs = new URLSearchParams({ query: promql });
      if (hasRange) {
        qs.set('start', String(Math.floor(args.start as number)));
        qs.set('end', String(Math.floor(args.end as number)));
        qs.set('step', String(typeof args.step === 'number' ? Math.max(5, Math.floor(args.step)) : 60));
      }
      const endpoint = `${vmBase}/api/v1/${hasRange ? 'query_range' : 'query'}?${qs.toString()}`;
      const vmToken = targets.vmBearerToken ?? targets.bearerToken;
      // B19/B27: validate URL, fail closed on DNS error/disallowed IP, and dial the validated IP directly.
      const vmUrlCheck = validateObservabilityTargetUrl(endpoint);
      const vmDns = vmUrlCheck.ok ? await assertSafeObservabilityDns(vmUrlCheck.url) : { ok: false, addresses: [] as string[] };
      if (!vmUrlCheck.ok || !vmDns.ok) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                success: false,
                error: `Refused unsafe VictoriaMetrics endpoint: ${!vmUrlCheck.ok ? vmUrlCheck.reason : 'DNS resolution failed or resolved to a disallowed IP'}`,
              }),
            },
          ],
        };
      }
      let resultPayload: unknown;
      try {
        const res = await requestObservabilityPinned(vmUrlCheck.url, vmDns.addresses, {
          method: 'GET',
          headers: vmToken ? { Authorization: `Bearer ${vmToken}` } : undefined,
          timeoutMs: 5000,
        });
        if (res.status === 0) {
          resultPayload = { status: 'error', error: res.error || 'VictoriaMetrics unreachable' };
        } else if (!res.ok) {
          resultPayload = { status: 'error', httpStatus: res.status };
        } else {
          resultPayload = JSON.parse(res.text);
        }
      } catch (err: any) {
        resultPayload = { status: 'error', error: err?.message || 'VictoriaMetrics unreachable' };
      }
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:telemetry:read',
        decision: 'allowed',
        paramsSummary: { query: promql, hasRange },
      });
      return { content: [{ type: 'text', text: JSON.stringify(resultPayload, null, 2) }] };
    }

    case 'mcp_query_logs': {
      const scopeErr = requireScope('mcp:telemetry:read');
      if (scopeErr) return scopeErr;

      const targets = resolveControllerObservabilityTargets();
      if (!targets.vlInsertUrl) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ configured: false, entries: [], error: 'VictoriaLogs endpoint not configured' }) }],
        };
      }
      const vlBase = targets.vlInsertUrl.replace(/\/insert\/jsonline\/?$/, '');
      const prefixClauses: string[] = [];
      if (typeof args.nodeId === 'string' && args.nodeId.trim()) {
        prefixClauses.push(`node_id:"${escapeLogsQlString(args.nodeId.trim())}"`);
      }
      if (typeof args.source === 'string' && args.source.trim()) {
        prefixClauses.push(`source:"${escapeLogsQlString(args.source.trim())}"`);
      }
      const rawQuery = typeof args.query === 'string' ? args.query.trim() : '';
      let logsql: string;
      if (prefixClauses.length > 0) {
        const { filterPart, pipeTail } = splitLogsQlFirstPipe(rawQuery);
        const prefix = prefixClauses.join(' ');
        const combinedFilter =
          filterPart && filterPart !== '*' ? `${prefix} (${filterPart})` : prefix;
        logsql = pipeTail ? `${combinedFilter} ${pipeTail}` : combinedFilter;
      } else {
        logsql = rawQuery || '*';
      }
      const limit = typeof args.limit === 'number' ? Math.min(500, Math.max(1, Math.floor(args.limit))) : 50;
      const form = new URLSearchParams({ query: logsql, limit: String(limit) });
      if (typeof args.start === 'string' && args.start.trim()) form.set('start', args.start.trim());

      const vlToken = targets.vlBearerToken ?? targets.bearerToken;
      // B19/B27: validate URL, fail closed on DNS error/disallowed IP, and dial the validated IP directly.
      const vlQueryUrl = `${vlBase}/select/logsql/query`;
      const vlUrlCheck = validateObservabilityTargetUrl(vlQueryUrl);
      const vlDns = vlUrlCheck.ok ? await assertSafeObservabilityDns(vlUrlCheck.url) : { ok: false, addresses: [] as string[] };
      if (!vlUrlCheck.ok || !vlDns.ok) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                success: false,
                entries: [],
                error: `Refused unsafe VictoriaLogs endpoint: ${!vlUrlCheck.ok ? vlUrlCheck.reason : 'DNS resolution failed or resolved to a disallowed IP'}`,
              }),
            },
          ],
        };
      }
      let outPayload: unknown;
      try {
        const res = await requestObservabilityPinned(vlUrlCheck.url, vlDns.addresses, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            ...(vlToken ? { Authorization: `Bearer ${vlToken}` } : {}),
          },
          body: form.toString(),
          timeoutMs: 5000,
        });
        if (res.status === 0) {
          outPayload = { status: 'error', entries: [], error: res.error || 'VictoriaLogs unreachable' };
        } else if (!res.ok) {
          outPayload = { status: 'error', httpStatus: res.status, entries: [] };
        } else {
          const entries = res.text
            .split('\n')
            .map((l) => l.trim())
            .filter(Boolean)
            .map((l) => {
              try { return JSON.parse(l); } catch { return { _msg: l }; }
            });
          outPayload = { status: 'ok', query: logsql, count: entries.length, entries };
        }
      } catch (err: any) {
        outPayload = { status: 'error', entries: [], error: err?.message || 'VictoriaLogs unreachable' };
      }
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:telemetry:read',
        decision: 'allowed',
        paramsSummary: { query: logsql, limit },
      });
      return { content: [{ type: 'text', text: JSON.stringify(outPayload, null, 2) }] };
    }

    case 'mcp_query_historical_flows': {
      const scopeErr = requireScope('mcp:telemetry:read');
      if (scopeErr) return scopeErr;

      let fql = typeof args.fql === 'string' ? args.fql.trim() : '';
      if (typeof args.nodeId === 'string' && args.nodeId.trim()) {
        const cleanNodeId = args.nodeId.trim();
        if (/["'\r\n\0]/.test(cleanNodeId)) {
          return deny('mcp:telemetry:read', `Invalid nodeId '${cleanNodeId}': quotes and control characters are prohibited`);
        }
        const nodeTerm = `node="${cleanNodeId}"`;
        fql = fql ? `(${fql}) && (${nodeTerm})` : nodeTerm;
      }
      const limit = typeof args.limit === 'number' ? Math.min(1000, Math.max(1, Math.floor(args.limit))) : 100;
      const windowStr = typeof args.window === 'string' && args.window.trim() ? args.window.trim() : '1h';
      const rangeMinutes = parseWindowToMinutes(windowStr);
      const res = await callAxonwalldApi('POST', '/v1/netflow/query', { fql, rangeMinutes, limit });
      recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: 'mcp:telemetry:read',
        decision: 'allowed',
        paramsSummary: { fql, window: windowStr, rangeMinutes, limit },
      });
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(res.ok ? res.data : { flows: [], note: res.data?.error }, null, 2),
          },
        ],
      };
    }

    case 'mcp_trigger_edge_mitigation': {
      const { matched, err: scopeErr } = requireAnyScope(['mcp:ebpf:manage', 'mcp:traffic:blackhole']);
      if (scopeErr) return scopeErr;

      const targetIp = typeof args.targetIp === 'string' ? args.targetIp.trim() : '';
      const reason = typeof args.reason === 'string' && args.reason.trim() ? args.reason.trim() : 'MCP remote edge mitigation';
      const parsed = parseIpOrCidr(targetIp);
      if (!parsed || !parsed.isSingleHost) {
        return deny(matched!, `Invalid host targetIp: '${targetIp}'`);
      }

      const { ctx, activeLeasesCount } = await buildGuardContext(env.key, env.clientIp);
      if (activeLeasesCount >= env.key.policyLimits.maxActiveLeases) {
        return deny(
          matched!,
          `Maximum active tactical leases (${env.key.policyLimits.maxActiveLeases}) reached for key '${env.key.name}'`
        );
      }

      const targetCheck = validateMcpTarget(parsed.address, ctx);
      if (!targetCheck.valid) {
        return deny(matched!, targetCheck.reason || 'Target rejected by anti-lockout / blast-radius guard');
      }

      const policyMaxTtl = Math.max(1, Math.min(3600, env.key.policyLimits.maxTtlSeconds));
      const requestedTtl = typeof args.ttlSec === 'number' && Number.isFinite(args.ttlSec) ? Math.floor(args.ttlSec) : 300;
      const ttlSec = Math.min(policyMaxTtl, Math.max(Math.min(60, policyMaxTtl), requestedTtl));

      // B14: audit-before-action — fail closed when the audit trail cannot record this action.
      // Scope is the matched scope (mcp:ebpf:manage or mcp:traffic:blackhole), as in the
      // post-action entry below.
      const auditGateErr = requireAuditWritable(matched!, { targetIp: targetCheck.normalizedTarget || parsed.address, ttlSec, reason });
      if (auditGateErr) return auditGateErr;

      const res = await callAxonwalldApi('POST', '/v1/observability/mitigate', {
        targetIp: targetCheck.normalizedTarget || parsed.address,
        ttlSec,
        reason,
      });
      const auditEntry = recordMcpAuditEntry({
        keyId: env.key.id,
        keyName: env.key.name,
        agentType: env.key.agentType,
        clientIp: env.clientIp,
        toolName,
        requiredScope: matched!,
        decision: res.ok ? 'allowed' : 'denied',
        denialReason: res.ok ? undefined : res.data?.error || 'mitigation rejected',
        paramsSummary: { targetIp: targetCheck.normalizedTarget || parsed.address, ttlSec, reason },
      });

      // B14: a post-action audit failure is an error, not a success field.
      if (!auditEntry.recorded) return auditFailureError();
      return {
        isError: !res.ok,
        content: [{ type: 'text', text: JSON.stringify(res.data, null, 2) }],
      };
    }

    case 'fleet_get_drift': {
      const scopeErr = requireScope('mcp:telemetry:read');
      if (scopeErr) return scopeErr;
      const orgId = typeof args.orgId === 'string' && args.orgId.trim() ? args.orgId.trim() : undefined;
      const siteId = typeof args.siteId === 'string' && args.siteId.trim() ? args.siteId.trim() : undefined;
      const staleThresholdMs =
        typeof args.staleThresholdMs === 'number' && Number.isFinite(args.staleThresholdMs)
          ? Math.max(1000, args.staleThresholdMs)
          : undefined;

      const qs = new URLSearchParams();
      if (orgId) qs.set('org', orgId);
      if (siteId) qs.set('site', siteId);
      if (staleThresholdMs !== undefined) qs.set('staleThresholdMs', String(staleThresholdMs));

      const base = (process.env.AXONWALL_CONTROLLER_URL || 'https://127.0.0.1:2966').replace(/\/$/, '');
      const token = process.env.AXONWALL_FLEET_TOKEN || process.env.AXONWALL_FLEET_ADMIN_TOKEN || '';
      try {
        const resp = await fetch(`${base}/api/fleet/drift${qs.toString() ? `?${qs.toString()}` : ''}`, {
          method: 'GET',
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        const data = await resp.json();
        const auditEntry = recordMcpAuditEntry({
          keyId: env.key.id,
          keyName: env.key.name,
          agentType: env.key.agentType,
          clientIp: env.clientIp,
          toolName,
          requiredScope: 'mcp:telemetry:read',
          decision: resp.ok ? 'allowed' : 'denied',
          paramsSummary: { orgId: orgId ?? 'default', siteId: siteId ?? null },
        });
        if (!auditEntry.recorded) return auditFailureError();
        return {
          isError: !resp.ok,
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
        };
      } catch (err: any) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: JSON.stringify({ error: `Failed to query fleet drift endpoint: ${err?.message || err}` }),
            },
          ],
        };
      }
    }

    default:
      return deny('mcp:unknown', `Unknown MCP tool: '${toolName}'`);
  }
}

// ============================================================================
// JSON-RPC 2.0 MCP Protocol Message Handler
// ============================================================================

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, any>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export async function processMcpJsonRpcMessage(
  msg: JsonRpcRequest,
  env: McpExecutionEnvironment
): Promise<JsonRpcResponse | null> {
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  // Notifications (no id) do not return a response
  if (msg.id === undefined) {
    return null;
  }

  // Check Master Kill-Switch / Disable State
  const serverStatus = getMcpServerStatus();
  if (!serverStatus.enabled) {
    return {
      jsonrpc: '2.0',
      id: msg.id,
      error: {
        code: -32000,
        message: serverStatus.disabledReason || 'EluvixOS MCP server is disabled by administrator policy',
      },
    };
  }

  try {
    switch (msg.method) {
      case 'initialize':
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: '2024-11-05',
            serverInfo: {
              name: 'axonwall-firewall-mcp',
              version: resolveMcpServerVersion(),
            },
            capabilities: {
              resources: { listChanged: false },
              tools: { listChanged: false },
            },
          },
        };

      case 'ping':
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {},
        };

      case 'resources/list':
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            resources: MCP_RESOURCES_CATALOG,
          },
        };

      case 'resources/read': {
        const uri = String(msg.params?.uri || '');
        const res = await handleMcpReadResource(uri, env);
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: res,
        };
      }

      case 'tools/list':
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            tools: MCP_TOOLS_CATALOG,
          },
        };

      case 'tools/call': {
        const toolName = String(msg.params?.name || '');
        const toolArgs = (msg.params?.arguments as Record<string, unknown>) || {};
        const res = await handleMcpCallTool(toolName, toolArgs, env);
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: res,
        };
      }

      default:
        return {
          jsonrpc: '2.0',
          id: msg.id,
          error: {
            code: -32601,
            message: `Method not found: ${msg.method}`,
          },
        };
    }
  } catch (err: any) {
    return {
      jsonrpc: '2.0',
      id: msg.id,
      error: {
        code: -32000,
        message: err?.message || 'MCP server execution error',
      },
    };
  }
}
