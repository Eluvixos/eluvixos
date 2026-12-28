import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as http from 'node:http';
import * as crypto from 'node:crypto';
import * as tty from 'node:tty';
import * as zlib from 'node:zlib';
import { execFileSync, spawnSync } from 'node:child_process';
import { detectHostOSFamily, findWorkspaceRoot, readAgentToken, resolveControllerDirs, resolveHostedEdgeCompileOptions } from './dev-paths.js';
import { requestDirectUkiApi } from './uki-client.js';
import {
  AXONWALL_YAML_DOMAINS,
  AXONWALL_YAML_FILENAMES,
  buildMissingDomainFallback,
  serializeDesiredStateToYamlFiles,
  serializeDesiredStateToSingleYaml,
  validateYamlConfigFiles,
} from '@eluvixos/lib/yaml';
import { compileNftables } from '@eluvixos/lib/compile/nft';
import { checkLibvirtMigrationEligibility, HOSTED_EDGE_VMID } from '@eluvixos/lib/compile/virt';
import { synthesizeDefaultDhcpSubnet } from '@eluvixos/lib/compile/kea';
import { DesiredStateSchema, VigilanteConfigSchema, inferInterfaceRole, type DesiredState } from '@eluvixos/lib/schemas';
import {
  BUILTIN_PLUGINS,
  PLUGIN_STARTER_PACKS,
  findStarterPackById,
  getStarterPackPluginIdsWithDeps,
  resolveCapabilities,
  isPluginEnabled,
  enablePluginWithDependencies,
  disablePluginWithDependents,
  enableStarterPack,
} from '@eluvixos/lib/plugins';
import { getMcpServerStatus, saveMcpSettings, validateVirtWorkloadSafety, type SaveMcpSettingsResult } from '@eluvixos/lib/mcp';
import {
  importFirewallConfig,
  mergeFirewallConfigs,
  type FirewallVendor,
} from '@eluvixos/lib/import';
import {
  importTruenasSqliteFile,
  isSqliteFile,
} from '@eluvixos/lib/import/truenas/sqlite';
import { isValidDevice } from '@eluvixos/lib/util';
import { acquireMcpLockFile, desiredStateLockPath } from './mcp/lockfile.js';
import { reanchorLegacySha256AuditLog } from './mcp/audit.js';
import { writeCanonicalConfig, writeFileAtomicSync } from './atomic-config.js';
import {
  applyCloudInitStarterPacks,
  parseCloudInitYaml,
  parseCloudInitNetworkConfig,
  serializeYaml,
  parseStorageFromLsblk,
  buildCloudInitFromSystem,
  exportCloudInitYaml,
  generateCloudInitMetaData,
  buildNoCloudIso,
  type FullCloudInit,
  type CloudInitExportOptions,
} from '@eluvixos/lib/cloudinit';
import {
  CustomKernelBuildSpecSchema,
  auditKernelPostureAndConfig,
  compileCustomKernelArtifacts,
  resolveHardwareKconfigSymbols,
  type DetectedHardwareProfile,
  type KernelCapabilityPack,
  type LiveAuditPosture,
} from '@eluvixos/lib/kernel';

const CONTROLLER_DIRS = resolveControllerDirs();
const ETC_DIR = CONTROLLER_DIRS.etcDir;
const PERSIST_YAML_DIR = CONTROLLER_DIRS.persistYamlDir;
const STATE_JSON_PATH = CONTROLLER_DIRS.stateFile;
const GITOPS_DIR = CONTROLLER_DIRS.gitopsDir;
const AGENT_API_SOCK = CONTROLLER_DIRS.agentSock;

const cReset = '\x1b[0m';
const cBold = '\x1b[1m';
const cDim = '\x1b[2m';
const cGreen = '\x1b[32m';
const cYellow = '\x1b[33m';
const cRed = '\x1b[31m';
const cCyan = '\x1b[36m';

function readYamlConfigFiles(): Record<string, string> {
  const files: Record<string, string> = {};

  // Read fallback from /var/lib/eluvixos/etc-axonwall first, then overlay /etc/eluvixos
  for (const dir of [PERSIST_YAML_DIR, ETC_DIR]) {
    if (!fs.existsSync(dir)) continue;
    for (const filename of AXONWALL_YAML_FILENAMES) {
      const fullPath = path.join(dir, filename);
      if (fs.existsSync(fullPath)) {
        try {
          files[filename] = fs.readFileSync(fullPath, 'utf-8');
        } catch {}
      }
    }
    const singlePath = path.join(dir, 'axonwall.yaml');
    if (fs.existsSync(singlePath)) {
      try {
        files['axonwall.yaml'] = fs.readFileSync(singlePath, 'utf-8');
      } catch {}
    }
    const confDPath = path.join(dir, 'conf.d');
    if (fs.existsSync(confDPath)) {
      try {
        const entries = fs.readdirSync(confDPath).filter((f) => f.endsWith('.yaml') || f.endsWith('.yml')).sort();
        for (const entry of entries) {
          files[`conf.d/${entry}`] = fs.readFileSync(path.join(confDPath, entry), 'utf-8');
        }
      } catch {}
    }
  }

  return files;
}

function loadFallbackState(): DesiredState {
  for (const candidate of [STATE_JSON_PATH, path.join(ETC_DIR, 'state.json')]) {
    if (fs.existsSync(candidate)) {
      try {
        const raw = JSON.parse(fs.readFileSync(candidate, 'utf-8'));
        const parsed = DesiredStateSchema.safeParse(raw);
        if (parsed.success) return parsed.data;
      } catch {}
    }
  }

  let wanDev = 'eth0';
  let lanDev = 'eth1';
  let opt1Dev = '';
  let opt2Dev = '';
  let wanMode: 'dhcp' | 'static' = 'dhcp';
  let wanAddr: string | undefined;
  let wanGw: string | undefined;
  let lanMode: 'dhcp' | 'static' = 'static';
  let lanAddr = '192.168.1.1/24';
  let opt1Mode: 'dhcp' | 'static' = 'dhcp';
  let opt1Addr: string | undefined;
  let opt2Mode: 'dhcp' | 'static' = 'dhcp';
  let opt2Addr: string | undefined;
  const extraIfaces: Array<{
    name: string;
    role: 'wan' | 'lan';
    device: string;
    type: 'dhcp' | 'static';
    ipv4Address?: string;
    ipv4Gateway?: string;
    dhcpServer: boolean;
    enabled: boolean;
    mtu: number;
    description: string;
  }> = [];

  try {
    const confPath = path.join(ETC_DIR, 'interfaces.conf');
    if (fs.existsSync(confPath)) {
      wanDev = '';
      lanDev = '';
      const rawKv: Record<string, string> = {};
      for (const rawLine of fs.readFileSync(confPath, 'utf-8').split('\n')) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || !line.includes('=')) continue;
        const eqIdx = line.indexOf('=');
        const k = line.slice(0, eqIdx).trim();
        const v = line.slice(eqIdx + 1).trim();
        rawKv[k] = v;
        if (k === 'WAN_INTERFACE') wanDev = isValidDevice(v) ? v : '';
        else if (k === 'LAN_INTERFACE') lanDev = isValidDevice(v) ? v : '';
        else if (k === 'OPT1_INTERFACE') opt1Dev = isValidDevice(v) ? v : '';
        else if (k === 'OPT2_INTERFACE') opt2Dev = isValidDevice(v) ? v : '';
        else if (k === 'WAN_MODE' && (v === 'static' || v === 'dhcp')) wanMode = v;
        else if (k === 'WAN_IPV4_ADDRESS' && v) wanAddr = v;
        else if (k === 'WAN_IPV4_GATEWAY' && v) wanGw = v;
        else if (k === 'LAN_MODE' && (v === 'static' || v === 'dhcp')) lanMode = v;
        else if (k === 'LAN_IPV4_ADDRESS' && v) lanAddr = v;
        else if (k === 'OPT1_MODE' && (v === 'static' || v === 'dhcp')) opt1Mode = v;
        else if (k === 'OPT1_IPV4_ADDRESS' && v) opt1Addr = v;
        else if (k === 'OPT2_MODE' && (v === 'static' || v === 'dhcp')) opt2Mode = v;
        else if (k === 'OPT2_IPV4_ADDRESS' && v) opt2Addr = v;
      }

      const seenNames = new Set(['wan', 'lan', 'opt1', 'opt2']);
      for (const [k, v] of Object.entries(rawKv)) {
        if (k.startsWith('IFACE_') && k.endsWith('_DEVICE') && isValidDevice(v)) {
          const keyCore = k.slice('IFACE_'.length, -'_DEVICE'.length);
          const name = (rawKv[`IFACE_${keyCore}_NAME`] || keyCore).trim().toLowerCase();
          if (!name || seenNames.has(name)) continue;
          seenNames.add(name);
          const roleRaw = (rawKv[`IFACE_${keyCore}_ROLE`] || '').toLowerCase();
          const role: 'wan' | 'lan' = roleRaw === 'wan' || name.startsWith('wan') ? 'wan' : 'lan';
          const modeRaw = (rawKv[`IFACE_${keyCore}_MODE`] || '').toLowerCase();
          const type: 'dhcp' | 'static' = modeRaw === 'static' ? 'static' : 'dhcp';
          const ipv4Address = rawKv[`IFACE_${keyCore}_IPV4_ADDRESS`] || undefined;
          const ipv4Gateway = rawKv[`IFACE_${keyCore}_IPV4_GATEWAY`] || undefined;
          const dhcpServer = role === 'lan' && type === 'static' && rawKv[`IFACE_${keyCore}_DHCP_SERVER`] === 'true';
          extraIfaces.push({
            name,
            role,
            device: v,
            type,
            ipv4Address,
            ipv4Gateway,
            dhcpServer,
            enabled: true,
            mtu: 1500,
            description: `${name.toUpperCase()} ${role === 'wan' ? 'WAN Uplink' : 'LAN Network'}`,
          });
        }
      }
    }
  } catch {}

  const interfacesList = [
    {
      name: 'wan',
      role: 'wan' as const,
      device: wanDev || 'none',
      type: wanMode,
      ipv4Address: wanMode === 'static' ? wanAddr : undefined,
      ipv4Gateway: wanMode === 'static' ? wanGw : undefined,
      dhcpServer: false,
      enabled: Boolean(wanDev),
      mtu: 1500,
      description: 'WAN Uplink',
    },
    {
      name: 'lan',
      role: 'lan' as const,
      device: lanDev || 'none',
      type: lanMode,
      ipv4Address: lanMode === 'static' ? lanAddr : undefined,
      dhcpServer: Boolean(lanDev) && lanMode === 'static',
      enabled: Boolean(lanDev),
      mtu: 1500,
      description: 'LAN Network',
    },
    ...(opt1Dev
      ? [
          {
            name: 'opt1',
            role: 'lan' as const,
            device: opt1Dev,
            type: opt1Mode,
            ipv4Address: opt1Mode === 'static' ? opt1Addr : undefined,
            dhcpServer: false,
            enabled: true,
            mtu: 1500,
            description: 'OPT1 Network',
          },
        ]
      : []),
    ...(opt2Dev
      ? [
          {
            name: 'opt2',
            role: 'lan' as const,
            device: opt2Dev,
            type: opt2Mode,
            ipv4Address: opt2Mode === 'static' ? opt2Addr : undefined,
            dhcpServer: false,
            enabled: true,
            mtu: 1500,
            description: 'OPT2 Network',
          },
        ]
      : []),
    ...extraIfaces,
  ];

  const antiLockoutIfaces = interfacesList
    .filter((i) => inferInterfaceRole(i) === 'lan' && i.enabled)
    .map((i) => i.name);
  if (antiLockoutIfaces.length === 0) antiLockoutIfaces.push('lan');

  let isMinimal = fs.existsSync(path.join(ETC_DIR, '.minimal-edition'));
  if (!isMinimal) {
    try {
      const edPath = path.join(ETC_DIR, 'edition');
      if (fs.existsSync(edPath)) {
        isMinimal = fs.readFileSync(edPath, 'utf-8').trim() === 'minimal';
      }
    } catch {}
  }

  return DesiredStateSchema.parse({
    version: 1,
    ...(isMinimal
      ? {
          capabilities: {
            firewallEnabled: false,
            nasEnabled: false,
            k3sEnabled: false,
            virtEnabled: false,
            vigilanteEnabled: false,
          },
          plugins: [
            { id: 'core-firewall', enabled: false },
            { id: 'core-nas', enabled: false },
            { id: 'core-k3s', enabled: false },
            { id: 'core-virt', enabled: false },
            { id: 'core-vigilante', enabled: false },
            { id: 'cli-workstation', enabled: false },
            { id: 'host-malware-rootkit', enabled: false },
            { id: 'coroot-ebpf-apm', enabled: false },
          ],
          dhcp: { enabled: false, subnets: [] },
          dns: { enabled: false, listenPort: 53, dnssec: true, dotEnabled: false, dotUpstreams: [], hostOverrides: [] },
        }
      : {}),
    system: {
      hostname: isMinimal ? 'axonwall-minimal' : 'axonwall',
      domain: 'home.arpa',
      timezone: 'UTC',
      dnsServers: ['1.1.1.1', '9.9.9.9'],
      antiLockout: {
        enabled: true,
        interface: antiLockoutIfaces[0] || 'lan',
        interfaces: antiLockoutIfaces,
        ports: [22, 80, 443, 2966, 3000],
      },
    },
    interfaces: interfacesList,
    rules: isMinimal
      ? []
      : [
          {
            id: '00000000-0000-4000-8000-000000000001',
            action: 'pass',
            direction: 'in',
            interface: 'lan',
            quick: true,
            protocol: 'any',
            source: 'any',
            sourcePort: '',
            destination: 'any',
            destinationPort: '',
            log: false,
            enabled: true,
            description: 'Default Allow LAN to Any',
            sortOrder: 100,
          },
        ],
  });
}

function systemAccountExists(db: 'passwd' | 'group', name: string): boolean {
  try {
    return spawnSync('getent', [db, name], { stdio: 'ignore' }).status === 0;
  } catch {
    return false;
  }
}

function fixSharedConfigOwnership(): void {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    try {
      execFileSync(
        'chgrp',
        ['-R', 'axonwall-api', ETC_DIR, PERSIST_YAML_DIR, STATE_JSON_PATH],
        { stdio: 'ignore' }
      );
    } catch {}
    // B20: preserve service-split ownership after recursive chgrp:
    // admin.env -> axonwall:axonwall 0600 (when axonwall exists, else root:root 0600)
    // controller.env -> root:axonwall-controller 0640 (fallback root:axonwall-api, else root:root)
    const hasAxonwallUserGroup =
      systemAccountExists('passwd', 'axonwall') && systemAccountExists('group', 'axonwall');
    const controllerGroup = systemAccountExists('group', 'axonwall-controller')
      ? 'axonwall-controller'
      : systemAccountExists('group', 'axonwall-api')
        ? 'axonwall-api'
        : 'root';
    const adminOwner = hasAxonwallUserGroup ? 'axonwall:axonwall' : 'root:root';
    const controllerOwner = `root:${controllerGroup}`;

    for (const cred of [
      path.join(ETC_DIR, 'admin.env'),
      path.join(PERSIST_YAML_DIR, 'admin.env'),
    ]) {
      try {
        if (fs.existsSync(cred)) {
          execFileSync('chown', [adminOwner, cred], { stdio: 'ignore' });
          fs.chmodSync(cred, 0o600);
        }
      } catch {}
    }
    for (const cred of [
      path.join(ETC_DIR, 'controller.env'),
      path.join(PERSIST_YAML_DIR, 'controller.env'),
    ]) {
      try {
        if (fs.existsSync(cred)) {
          execFileSync('chown', [controllerOwner, cred], { stdio: 'ignore' });
          fs.chmodSync(cred, 0o640);
        }
      } catch {}
    }
    try {
      if (fs.existsSync(GITOPS_DIR)) {
        execFileSync('chown', ['-R', 'axonwall:axonwall-api', GITOPS_DIR], { stdio: 'ignore' });
        execFileSync('chmod', ['-R', 'g+rwX', GITOPS_DIR], { stdio: 'ignore' });
      }
    } catch {}
  }
}

function ensureInitializedYamlFiles(): void {
  const files = readYamlConfigFiles();
  if ('axonwall.yaml' in files) return;

  const missingDomains = AXONWALL_YAML_FILENAMES.filter((f) => !(f in files));
  if (missingDomains.length === 0) return;

  const fallback = loadFallbackState();
  const serialized = serializeDesiredStateToYamlFiles(fallback);
  for (const dir of [ETC_DIR, PERSIST_YAML_DIR]) {
    try {
      fs.mkdirSync(path.join(dir, 'conf.d'), { recursive: true, mode: 0o775 });
      for (const filename of missingDomains) {
        const p = path.join(dir, filename);
        if (fs.existsSync(p)) continue;
        fs.writeFileSync(p, serialized[filename], { mode: 0o660 });
        try { fs.chmodSync(p, 0o660); } catch {}
      }
    } catch {}
  }
  fixSharedConfigOwnership();
}

// axonwalld requires a per-install token on every agent API call.
// The daemon provisions it at /etc/eluvixos/agent.token (0640
// root:axonwall); AXONWALL_AGENT_TOKEN overrides for dev setups.
function getAgentToken(): string | undefined {
  return readAgentToken(CONTROLLER_DIRS);
}

function sendAgentSocketRequest<T>(
  reqPath: string,
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  body?: unknown,
  timeoutMs = 15000,
): Promise<T> {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(AGENT_API_SOCK)) {
      reject(new Error(`Socket not found at ${AGENT_API_SOCK}`));
      return;
    }
    const payload = body ? JSON.stringify(body) : undefined;
    const req = http.request(
      {
        socketPath: AGENT_API_SOCK,
        path: reqPath,
        method,
        timeout: timeoutMs,
        headers: {
          ...(payload
            ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
            : {}),
          ...(getAgentToken() ? { 'X-Axonwall-Agent-Token': getAgentToken() } : {}),
        },
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(JSON.parse(data) as T);
            } catch (err) {
              reject(err);
            }
          } else {
            let errMsg = data || `HTTP ${res.statusCode}`;
            try {
              const parsed = JSON.parse(data);
              if (parsed?.error || parsed?.message) {
                errMsg = String(parsed.error || parsed.message);
              }
            } catch {}
            reject(new Error(errMsg));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`Daemon socket request timed out after ${Math.round(timeoutMs / 1000)}s`));
    });
    if (payload) req.write(payload);
    req.end();
  });
}

function sendAgentSocketBuffer(
  reqPath: string,
  method: 'GET' | 'POST' = 'GET',
  timeoutMs = 30000,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(AGENT_API_SOCK)) {
      reject(new Error(`Socket not found at ${AGENT_API_SOCK}`));
      return;
    }
    const req = http.request(
      {
        socketPath: AGENT_API_SOCK,
        path: reqPath,
        method,
        timeout: timeoutMs,
        headers: {
          ...(getAgentToken() ? { 'X-Axonwall-Agent-Token': getAgentToken() } : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
            resolve(buf);
          } else {
            let errMsg = buf.toString('utf8') || `HTTP ${res.statusCode}`;
            try {
              const parsed = JSON.parse(errMsg);
              if (parsed?.error || parsed?.message) {
                errMsg = String(parsed.error || parsed.message);
              }
            } catch {}
            reject(new Error(errMsg));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`Daemon socket request timed out after ${Math.round(timeoutMs / 1000)}s`));
    });
    req.end();
  });
}

function commitToGitOps(state: DesiredState, message: string): string | null {
  try {
    fs.mkdirSync(GITOPS_DIR, { recursive: true, mode: 0o775 });
    const gitBaseArgs = ['-c', `safe.directory=${GITOPS_DIR}`];
    if (!fs.existsSync(path.join(GITOPS_DIR, '.git'))) {
      execFileSync('git', [...gitBaseArgs, 'init'], { cwd: GITOPS_DIR, stdio: 'ignore' });
      execFileSync('git', [...gitBaseArgs, 'config', 'user.name', 'EluvixOS CLI'], { cwd: GITOPS_DIR, stdio: 'ignore' });
      execFileSync('git', [...gitBaseArgs, 'config', 'user.email', 'cli@axonwall.local'], { cwd: GITOPS_DIR, stdio: 'ignore' });
      execFileSync('git', [...gitBaseArgs, 'config', 'core.sharedRepository', 'group'], { cwd: GITOPS_DIR, stdio: 'ignore' });
    }
    fs.writeFileSync(path.join(GITOPS_DIR, 'state.json'), JSON.stringify(state, null, 2), { encoding: 'utf-8', mode: 0o660 });
    const yamlFiles = serializeDesiredStateToYamlFiles(state);
    for (const [filename, content] of Object.entries(yamlFiles)) {
      fs.writeFileSync(path.join(GITOPS_DIR, filename), content, { encoding: 'utf-8', mode: 0o660 });
    }
    execFileSync('git', [...gitBaseArgs, 'add', 'state.json', ...AXONWALL_YAML_FILENAMES], { cwd: GITOPS_DIR, stdio: 'ignore' });
    const status = execFileSync('git', [...gitBaseArgs, 'status', '--porcelain'], { cwd: GITOPS_DIR }).toString().trim();
    if (status.length > 0) {
      execFileSync('git', [...gitBaseArgs, 'commit', '-m', message], { cwd: GITOPS_DIR, stdio: 'ignore' });
    }
    fixSharedConfigOwnership();
    return execFileSync('git', [...gitBaseArgs, 'rev-parse', '--short', 'HEAD'], { cwd: GITOPS_DIR }).toString().trim();
  } catch {
    return null;
  }
}

async function cmdStatus() {
  ensureInitializedYamlFiles();
  console.log(`${cCyan}${cBold}=== EluvixOS YAML Configuration Status (/etc/eluvixos/) ===${cReset}\n`);

  for (const filename of AXONWALL_YAML_FILENAMES) {
    const etcPath = path.join(ETC_DIR, filename);
    const persistPath = path.join(PERSIST_YAML_DIR, filename);
    const activePath = fs.existsSync(etcPath) ? etcPath : fs.existsSync(persistPath) ? persistPath : null;
    if (activePath) {
      const stat = fs.statSync(activePath);
      console.log(
        `  ${cGreen}●${cReset} ${cBold}/etc/eluvixos/${filename.padEnd(18)}${cReset} ${stat.size
          .toString()
          .padStart(5)} B   modified ${stat.mtime.toISOString()}`
      );
    } else {
      console.log(`  ${cYellow}○${cReset} /etc/eluvixos/${filename.padEnd(18)} ${cDim}(using defaults)${cReset}`);
    }
  }

  const files = readYamlConfigFiles();
  const confDKeys = Object.keys(files).filter((k) => k.startsWith('conf.d/'));
  if (confDKeys.length > 0) {
    console.log(`\n  ${cCyan}conf.d Overrides (${confDKeys.length}):${cReset} ${confDKeys.join(', ')}`);
  }

  const hasMissingDomain =
    !('axonwall.yaml' in files) && AXONWALL_YAML_FILENAMES.some((f) => !(f in files));
  const missingFallback = hasMissingDomain
    ? buildMissingDomainFallback(files, loadFallbackState())
    : undefined;
  const validation = validateYamlConfigFiles(files, missingFallback);
  console.log(
    `\n  ${cBold}Schema Validation:${cReset} ${
      validation.valid ? `${cGreen}VALID (Zod schema verified)${cReset}` : `${cRed}INVALID (${validation.errors.length} errors)${cReset}`
    }`
  );

  try {
    const status = await sendAgentSocketRequest<any>('/v1/status', 'GET');
    const nodeId = status.nodeId || status.node_id || 'axonwalld';
    const bundleHash = status.activeBundleHash || status.active_bundle_hash;
    console.log(`  ${cBold}Privileged Daemon:${cReset} ${cGreen}ONLINE${cReset} (${nodeId}, v${status.version || '0.5.2'})`);
    console.log(`  ${cBold}Active Bundle:${cReset}     ${bundleHash ? String(bundleHash).slice(0, 12) : 'none'}`);
    if (status.pendingConfirm ?? status.pending_confirm) {
      const deadlineUnix = Number(status.confirmDeadlineUnix ?? status.confirm_deadline_unix ?? 0);
      const remaining =
        typeof status.secondsUntilRollback === 'number'
          ? status.secondsUntilRollback
          : deadlineUnix > 0
            ? Math.max(0, Math.ceil(deadlineUnix - Date.now() / 1000))
            : 0;
      console.log(
        `  ${cRed}${cBold}Commit-Confirm:${cReset}    ${cRed}PENDING (Auto-rollback in ${remaining}s)${cReset} — run '${cCyan}axonwallctl confirm${cReset}' to confirm or '${cYellow}axonwallctl rollback${cReset}' to revert`
      );
    }
  } catch {
    console.log(`  ${cBold}Privileged Daemon:${cReset} ${cYellow}OFFLINE / STANDALONE MODE${cReset}`);
  }
}

function reconcileInterfacesFromConf(state: DesiredState): void {
  try {
    const confPath = fs.existsSync(path.join(PERSIST_YAML_DIR, 'interfaces.conf'))
      ? path.join(PERSIST_YAML_DIR, 'interfaces.conf')
      : path.join(ETC_DIR, 'interfaces.conf');
    if (!fs.existsSync(confPath)) return;

    // If interfaces.yaml was edited more recently than interfaces.conf (e.g. via vim /etc/eluvixos/interfaces.yaml),
    // treat interfaces.yaml as authoritative so deleted interfaces are not resurrected from a stale interfaces.conf.
    const confMtimeMs = fs.statSync(confPath).mtimeMs;
    for (const yamlPath of [path.join(ETC_DIR, 'interfaces.yaml'), path.join(PERSIST_YAML_DIR, 'interfaces.yaml')]) {
      if (fs.existsSync(yamlPath)) {
        const yamlMtimeMs = fs.statSync(yamlPath).mtimeMs;
        if (yamlMtimeMs > confMtimeMs + 2000 && state.interfaces.length > 0) {
          return;
        }
      }
    }

    const rawKv: Record<string, string> = {};
    for (const rawLine of fs.readFileSync(confPath, 'utf-8').split('\n')) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || !line.includes('=')) continue;
      const eqIdx = line.indexOf('=');
      rawKv[line.slice(0, eqIdx).trim()] = line.slice(eqIdx + 1).trim();
    }
    if (!('AXONWALL_INTERFACES' in rawKv)) return;
    const activeNames = (rawKv.AXONWALL_INTERFACES || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    for (const name of activeNames) {
      const keyPrefix = `IFACE_${name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      const dev = (rawKv[`${keyPrefix}_DEVICE`] || '').trim();
      if (!isValidDevice(dev)) continue;
      const roleRaw = (rawKv[`${keyPrefix}_ROLE`] || '').toLowerCase();
      const role: 'wan' | 'lan' | 'wan-delegated' =
        roleRaw === 'wan-delegated'
          ? 'wan-delegated'
          : roleRaw === 'wan' || name.startsWith('wan')
            ? 'wan'
            : 'lan';
      const modeRaw = (rawKv[`${keyPrefix}_MODE`] || '').toLowerCase();
      const type: 'dhcp' | 'static' = modeRaw === 'static' ? 'static' : 'dhcp';
      const ipv4Address = rawKv[`${keyPrefix}_IPV4_ADDRESS`] || undefined;
      const ipv4Gateway = rawKv[`${keyPrefix}_IPV4_GATEWAY`] || undefined;
      const dhcpServer = role === 'lan' && type === 'static' && rawKv[`${keyPrefix}_DHCP_SERVER`] === 'true';

      const existingIdx = state.interfaces.findIndex((i) => i.name.toLowerCase() === name);
      const devUsedElsewhere = state.interfaces.some(
        (i, idx) => idx !== existingIdx && i.enabled && i.device === dev
      );
      if (devUsedElsewhere) continue;

      if (existingIdx < 0) {
        state.interfaces.push({
          name,
          role,
          device: dev,
          type,
          enabled: true,
          dhcpServer,
          ipv4Address: type === 'static' ? ipv4Address : undefined,
          ipv4Gateway: type === 'static' ? ipv4Gateway : undefined,
          mtu: 1500,
          description: `${name.toUpperCase()} ${role === 'wan' ? 'WAN Uplink' : dhcpServer ? 'LAN (Authoritative DHCP)' : 'LAN (Joined Network)'}`,
        });
      }
      if (role === 'lan' && state.system?.antiLockout?.interfaces && !state.system.antiLockout.interfaces.includes(name)) {
        state.system.antiLockout.interfaces.push(name);
      }
    }
  } catch {}

  // Ensure any enabled static LAN interface with dhcpServer: true has a matching subnet in state.dhcp.subnets
  try {
    if (state.dhcp?.enabled !== false) {
      if (!state.dhcp) {
        state.dhcp = { enabled: true, subnets: [] };
      }
      for (const iface of state.interfaces || []) {
        if (!iface.enabled || !isValidDevice(iface.device)) continue;
        if (inferInterfaceRole(iface) === 'wan') continue;
        if (iface.type !== 'static' || iface.dhcpServer !== true || !iface.ipv4Address) continue;
        const hasSubnet = (state.dhcp.subnets || []).some((s) => s.interface === iface.name);
        if (!hasSubnet) {
          const synth = synthesizeDefaultDhcpSubnet(iface);
          if (synth) {
            state.dhcp.subnets.push(synth);
          }
        }
      }
    }
  } catch {}
}

function cmdValidate(silent = false): DesiredState {
  ensureInitializedYamlFiles();
  const files = readYamlConfigFiles();
  const hasMissingDomain =
    !('axonwall.yaml' in files) && AXONWALL_YAML_FILENAMES.some((f) => !(f in files));
  const missingFallback = hasMissingDomain
    ? buildMissingDomainFallback(files, loadFallbackState())
    : undefined;
  const result = validateYamlConfigFiles(files, missingFallback);

  if (!result.valid || !result.state) {
    console.error(`${cRed}${cBold}[✗] Validation failed for /etc/eluvixos/*.yaml:${cReset}`);
    for (const err of result.errors) {
      console.error(`  - ${cYellow}${err.file}${cReset}${err.path ? ` (${err.path})` : ''}: ${err.message}`);
    }
    process.exit(1);
  }

  if (result.warnings && result.warnings.length > 0 && !silent) {
    console.warn(`${cYellow}${cBold}[!] Configuration warnings (unknown keys will be ignored):${cReset}`);
    for (const warn of result.warnings) {
      console.warn(`  - ${cYellow}${warn.file}${cReset}${warn.path ? ` (${warn.path})` : ''}: ${warn.message}`);
    }
  }

  reconcileInterfacesFromConf(result.state);

  if (!silent) {
    console.log(`${cGreen}${cBold}[✓] All /etc/eluvixos/*.yaml files passed schema and syntax validation.${cReset}`);
    console.log(
      `    Interfaces: ${result.state.interfaces.length} | Firewall Rules: ${result.state.rules.length} | NAT Rules: ${
        result.state.nat?.length || 0
      } | DHCP Pools: ${result.state.dhcp?.subnets?.length || 0}`
    );
  }
  return result.state;
}

function cmdDiff() {
  const state = cmdValidate();
  const { nftScript } = compileNftables(state, resolveHostedEdgeCompileOptions(CONTROLLER_DIRS));

  if (fs.existsSync(path.join(GITOPS_DIR, '.git'))) {
    let tmpDir = '';
    try {
      const yamlFiles = serializeDesiredStateToYamlFiles(state);
      tmpDir = fs.mkdtempSync('/tmp/axonwall-diff-');
      let hasDiff = false;
      for (const [filename, content] of Object.entries(yamlFiles)) {
        const committedPath = path.join(GITOPS_DIR, filename);
        const candidatePath = path.join(tmpDir, filename);
        fs.writeFileSync(candidatePath, content, 'utf-8');
        if (fs.existsSync(committedPath)) {
          const res = spawnSync(
            'diff',
            ['-u', '--label', `committed/${filename}`, '--label', `/etc/eluvixos/${filename}`, committedPath, candidatePath],
            { encoding: 'utf-8' }
          );
          if (res.stdout && res.stdout.trim()) {
            hasDiff = true;
            console.log(res.stdout);
          }
        } else {
          // B2-L3: a file with no committed counterpart used to be
          // skipped entirely, so an untracked config file reported
          // as "no differences" while GitOps was missing a whole
          // file. Report it as added instead.
          hasDiff = true;
          const res = spawnSync(
            'diff',
            ['-u', '--label', `committed/${filename} (no committed version)`, '--label', `/etc/eluvixos/${filename}`, '/dev/null', candidatePath],
            { encoding: 'utf-8' }
          );
          if (res.stdout && res.stdout.trim()) {
            console.log(res.stdout);
          } else {
            console.log(`${cYellow}[!] ${filename} exists in /etc/eluvixos but has no committed version in GitOps.${cReset}`);
          }
        }
      }
      if (!hasDiff) {
        console.log(`${cGreen}[✓] No uncommitted differences between /etc/eluvixos/*.yaml and active GitOps HEAD.${cReset}`);
      }
    } catch {} finally {
      if (tmpDir) {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
      }
    }
  }

  console.log(`\n${cCyan}${cBold}--- Compiled nftables Ruleset Preview (first 35 lines) ---${cReset}`);
  console.log(nftScript.split('\n').slice(0, 35).join('\n'));
}

// B2-M5: snapshot/restore for the on-disk config cmdApply
// overwrites. The snapshot maps every path cmdApply writes (YAML
// files and state.json in both dirs, plus the cloud-init override
// it deletes) to its previous contents, or null when the path did
// not exist, so a daemon rejection can put disk back exactly as it
// was.
type CliConfigSnapshot = Map<string, Buffer | null>;

function snapshotCliConfigFiles(yamlFiles: Record<string, string>): CliConfigSnapshot {
  const snap: CliConfigSnapshot = new Map();
  const paths: string[] = [];
  for (const dir of [ETC_DIR, PERSIST_YAML_DIR]) {
    for (const filename of Object.keys(yamlFiles)) paths.push(path.join(dir, filename));
    paths.push(path.join(dir, 'conf.d', '99-cloudinit.yaml'));
  }
  for (const jsonTarget of [STATE_JSON_PATH, path.join(PERSIST_YAML_DIR, 'state.json'), path.join(ETC_DIR, 'state.json')]) {
    paths.push(jsonTarget);
  }
  for (const p of paths) {
    try {
      snap.set(p, fs.existsSync(p) ? fs.readFileSync(p) : null);
    } catch {
      snap.set(p, null);
    }
  }
  return snap;
}

function restoreCliConfigSnapshot(snap: CliConfigSnapshot): void {
  for (const [p, content] of snap.entries()) {
    try {
      if (content === null) {
        fs.rmSync(p, { force: true });
      } else {
        fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o775 });
        fs.writeFileSync(p, content, { mode: 0o660 });
      }
    } catch {}
  }
}

// B2-M4 follow-up: the B2-M5 restore is itself a full-state disk
// write, so it takes the same lock — a restore that lands while an
// MCP propose (or a TUI save) is persisting would clobber that
// writer's rule exactly like the original race. Returns false when
// the lock could not be acquired, in which case the caller must
// NOT claim the restore happened.
function restoreCliConfigSnapshotLocked(snap: CliConfigSnapshot): boolean {
  let release: (() => void) | null = null;
  try {
    try {
      release = acquireMcpLockFile(desiredStateLockPath());
    } catch {
      return false;
    }
    restoreCliConfigSnapshot(snap);
    return true;
  } finally {
    release?.();
  }
}

async function cmdApply(autoConfirm = true, opts?: { skipPreflight?: boolean }) {
  // B2-M4 follow-up: a CLI apply used to read YAML, serialize, and
  // persist with no lock at all, so an MCP propose_firewall_rule
  // landing anywhere in that window lost its rule to this apply's
  // full-state write (and vice versa) — the "propose races a
  // console/TUI save" trigger. The whole read -> mutate -> persist
  // window now holds the SAME lockfile the MCP propose path uses
  // (acquireMcpLockFile/desiredStateLockPath), so the two processes
  // serialize instead of interleaving. The lock is released before
  // the daemon apply below: the apply is a network round-trip that
  // can outlast the lockfile's stale threshold, and holding the
  // lock across it would let a concurrent writer break it as stale
  // and re-admit the race. A concurrent MCP propose that lands
  // after our release reloads fresh state, so it builds on top of
  // this apply instead of clobbering it. On lock-acquire failure
  // the apply fails closed (exit 1, nothing written) instead of
  // proceeding unlocked. Note cmdValidate() calls process.exit(1)
  // on invalid YAML; process.exit skips the finally below, so a
  // failed validation leaves the lockfile behind — but its pid is
  // dead, and the next acquirer's dead-pid check breaks it
  // immediately, so nothing waits on it.
  let releaseStateLock: (() => void) | null = null;
  try {
    releaseStateLock = acquireMcpLockFile(desiredStateLockPath());
  } catch (err: any) {
    console.error(`${cRed}[✗] Could not lock DesiredState for apply (${err?.message || err}); another save or MCP propose is in progress. Nothing was written — retry the apply.${cReset}`);
    process.exit(1);
  }
  let state: DesiredState;
  let yamlFiles: Record<string, string>;
  let diskSnapshot: CliConfigSnapshot;
  let serializedJson: string;
  try {
    state = cmdValidate();

    // Detect false -> true transition for hostedEdge.enabled and run preflight before writing/applying
    if (state.hostedEdge?.enabled && !opts?.skipPreflight && fs.existsSync(AGENT_API_SOCK)) {
      const wasEnabled = isHostedEdgeEnabledInLkg();
      if (!wasEnabled) {
        console.log(`${cCyan}${cBold}[*] Detected Hosted Edge UKI cutover (enabled: false → true); running preflight...${cReset}`);
        const pf = await runEdgePreflight(state);
        if (!pf.ok) {
          console.error(`${cRed}${cBold}[✗] Hosted Edge UKI preflight failed; aborting apply (fix issues above or pass --skip-preflight to override).${cReset}`);
          process.exit(1);
        }
      }
    }

    // B2-M5: snapshot the on-disk config before overwriting it, so a
    // daemon rejection can restore the previous version instead of
    // leaving the rejected config on disk as if it were current
    // (disk, GitOps, and kernel would then disagree). A daemon
    // outage is different: the disk-only sync below deliberately
    // keeps the new files, and only an explicit rejection restores.
    yamlFiles = serializeDesiredStateToYamlFiles(state);
    diskSnapshot = snapshotCliConfigFiles(yamlFiles);

    // Persist normalized YAML files + state.json
    serializedJson = JSON.stringify(state, null, 2);

    // R4-B-M1: state.json has ONE canonical path (STATE_JSON_PATH,
    // <varDir>/state.json). It is written first, atomically, and a
    // failed canonical write fails the apply closed (exit 1, nothing
    // applied) instead of silently continuing with a stale disk
    // state. Mirrors (persistYamlDir, etcDir) are written best-effort
    // after it; a failed mirror write is logged loudly.
    // (process.exit skips the finally below, as with a failed
    // validation — the lockfile is left behind with a dead pid and
    // the next acquirer breaks it immediately.)
    try {
      writeCanonicalConfig({
        canonicalPath: STATE_JSON_PATH,
        mirrorPaths: [path.join(PERSIST_YAML_DIR, 'state.json'), path.join(ETC_DIR, 'state.json')],
        serialized: serializedJson,
        mode: 0o660,
        label: 'state.json',
      });
    } catch (err: any) {
      console.error(`${cRed}[✗] Could not persist DesiredState to ${STATE_JSON_PATH} (${err?.message || err}); nothing was applied — fix the state path and retry the apply.${cReset}`);
      process.exit(1);
    }

    // Persist normalized YAML files (mirrors of the apply payload:
    // the daemon apply below carries these files, so a failed disk
    // write does not block the apply — but it must be visible, not
    // a silent catch {}).
    for (const dir of [ETC_DIR, PERSIST_YAML_DIR]) {
      try {
        fs.mkdirSync(path.join(dir, 'conf.d'), { recursive: true, mode: 0o775 });
        for (const [filename, content] of Object.entries(yamlFiles)) {
          const target = path.join(dir, filename);
          try {
            writeFileAtomicSync(target, content, 0o660);
          } catch (writeErr: any) {
            console.warn(`${cYellow}[!] Warning: could not write ${target} (${writeErr?.message || writeErr}); the daemon apply still carries this file, but the on-disk copy is stale.${cReset}`);
          }
        }
        const ciOverride = path.join(dir, 'conf.d', '99-cloudinit.yaml');
        if (fs.existsSync(ciOverride)) {
          fs.rmSync(ciOverride, { force: true });
        }
      } catch (dirErr: any) {
        console.warn(`${cYellow}[!] Warning: could not persist YAML files to ${dir} (${dirErr?.message || dirErr}); the daemon apply still carries them, but the on-disk copies are stale.${cReset}`);
      }
    }
    fixSharedConfigOwnership();
  } finally {
    releaseStateLock?.();
  }

  // Compile artifacts via compileNftables(state)
  const { nftScript, files, reloadServices } = compileNftables(
    state,
    resolveHostedEdgeCompileOptions(CONTROLLER_DIRS),
  );
  const hashInput = JSON.stringify({
    nftScript,
    files: [...files]
      .sort((a, b) => a.path.localeCompare(b.path))
      .map((f) => ({ path: f.path, content: f.content, fileMode: f.fileMode })),
    reloadServices: [...reloadServices].sort(),
  });
  const bundleHash = crypto.createHash('sha256').update(hashInput).digest('hex');
  // B-L1: a bare Date.now() jobId collides when two applies land in
  // the same millisecond against the daemon's single pending slot
  // (the MCP side already carries a random suffix for this reason).
  const jobId = `cli-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;

  const filesPayload = [
    ...files.map((f) => ({
      path: f.path,
      content: f.content,
      fileMode: f.fileMode ?? 0o600,
    })),
    ...Object.entries(yamlFiles).map(([filename, content]) => ({
      path: `/etc/eluvixos/${filename}`,
      content,
      fileMode: 0o660,
    })),
    { path: '/etc/eluvixos/state.json', content: serializedJson, fileMode: 0o660 },
  ];

  // B-M4: apply and confirm used to share one try/catch whose handler
  // printed "daemon socket offline" for ANY error — including a confirm
  // failure after a successful apply, when the daemon was online and
  // the bundle was sitting in its 120s commit-confirm window — and
  // execution then fell through to a GitOps commit recording the
  // revision as applied while the daemon was about to roll it back.
  // The phases are now separated: GitOps is committed only after a
  // confirmed apply, and a confirm failure is a pending-rollback
  // warning that exits non-zero, never an "offline" message.
  let confirmed = false;
  // Lab 2026-12-15: the daemon issues its own JobID (L-17) and
  // ignores the client-supplied one; auto-confirm must use the
  // server-issued ID from the apply response, or Confirm fails
  // with a mismatch and the bundle auto-rolls back.
  let serverJobId = jobId;
  try {
    const resp = await sendAgentSocketRequest<{ success: boolean; message: string; jobId?: string; job_id?: string }>(
      '/v1/apply',
      'POST',
      {
        jobId,
        bundleHash,
        nftScript,
        files: filesPayload,
        reloadServices,
        confirmTimeoutSeconds: 120,
      },
      Number(process.env.AXONWALL_APPLY_TIMEOUT_MS) || 120_000,
    );

    if (!resp.success) {
      // B2-M4 follow-up: the restore is a full-state disk write, so
      // it takes the same lock; a restore that cannot take the lock
      // must not claim to have restored anything.
      const restored = restoreCliConfigSnapshotLocked(diskSnapshot);
      console.error(`${cRed}[✗] Daemon rejected bundle: ${resp.message}${cReset}`);
      if (restored) {
        console.error(`${cYellow}[!] Restored the previous on-disk configuration; the rejected bundle was not kept.${cReset}`);
      } else {
        console.error(`${cYellow}[!] Could NOT restore the previous on-disk configuration — the DesiredState lock is held by another save or MCP propose. The rejected bundle is still on disk; check /etc/eluvixos/*.yaml before retrying.${cReset}`);
      }
      process.exit(1);
    }
    if (resp.jobId || resp.job_id) {
      serverJobId = String(resp.jobId || resp.job_id);
    }
  } catch (err: any) {
    // B2-M6: the old catch printed "daemon socket offline" for ANY
    // apply error — including a timeout, when the bundle may have
    // landed on the daemon and be sitting in its commit-confirm
    // window. Distinguish: a timeout is status-unknown (the disk
    // sync still stands, but say so); a missing socket is the
    // disk-only sync; anything else is a generic failure, not an
    // offline message.
    const msg = err?.message || 'standalone';
    if (/timed out/i.test(msg)) {
      console.log(
        `${cYellow}[!] Apply status unknown — the daemon did not answer in time (${msg}). The new config is on disk; the bundle may still be pending on the daemon. Check the daemon's pending job before retrying; not recorded in GitOps.${cReset}`
      );
      return;
    } else if (/Socket not found/i.test(msg)) {
      console.log(
        `${cYellow}[!] Synchronized /etc/eluvixos/*.yaml and state.json on disk only (daemon socket offline: ${msg}). Not recorded in GitOps: nothing was applied.${cReset}`
      );
      return;
    } else {
      const restored = restoreCliConfigSnapshotLocked(diskSnapshot);
      console.error(
        `${cRed}[✗] Apply failed: ${msg}. ${restored ? 'Previous on-disk configuration restored.' : 'Failed to restore previous on-disk configuration (check DesiredState lock).'} Nothing was recorded in GitOps.${cReset}`
      );
      process.exit(1);
    }
  }

  if (autoConfirm) {
    try {
      const confirmResp = await sendAgentSocketRequest<{ success?: boolean; message?: string }>('/v1/confirm', 'POST', {
        jobId: serverJobId,
        job_id: serverJobId,
      });
      if (confirmResp && confirmResp.success === false) {
        throw new Error(confirmResp.message || `Daemon refused to confirm job ${serverJobId}`);
      }
      confirmed = true;
    } catch (err: any) {
      console.error(
        `${cRed}[!] Confirm failed (${err?.message || 'confirm request failed'}) after a successful apply: the bundle is pending auto-rollback on the daemon. NOT recorded in GitOps. Re-apply or confirm before the window expires; do not treat this as a daemon-offline disk sync.${cReset}`
      );
      process.exit(1);
    }
    console.log(`${cGreen}${cBold}[✓] Applied /etc/eluvixos/*.yaml to kernel nftables and system daemons (hash: ${bundleHash.slice(0, 12)}).${cReset}`);
  } else {
    console.log(`${cYellow}${cBold}[!] Applied with Commit-Confirm (120s timeout). Run 'axonwallctl confirm' to confirm or 'axonwallctl rollback' to revert. Not recorded in GitOps until confirmed.${cReset}`);
  }

  if (confirmed) {
    const commitHash = commitToGitOps(state, `CLI apply via axonwallctl (${bundleHash.slice(0, 8)})`);
    if (commitHash) {
      console.log(`${cGreen}[✓] Committed configuration revision ${commitHash} to GitOps repository.${cReset}`);
    } else {
      // B2-L5: a failed GitOps commit used to be silent here, so
      // GitOps HEAD silently stopped tracking the live config after
      // a confirmed apply. Say so explicitly.
      console.warn(`${cYellow}[!] Applied configuration was NOT recorded in GitOps: the GitOps commit failed (repo corrupt, unwritable, or git missing). Live config and GitOps HEAD have diverged.${cReset}`);
    }
  }
}

async function cmdEdit(domainArg?: string, extraArgs: string[] = []) {
  if (extraArgs.includes('--nvim') || extraArgs.includes('--super') || process.env.AXONWALL_SUPER_EDITOR === '1') {
    await cmdConfig(domainArg);
    return;
  }
  ensureInitializedYamlFiles();
  const domainNames = AXONWALL_YAML_DOMAINS.map((d) => d.filename.replace(/\.ya?ml$/, ''));
  const domain = (domainArg || 'firewall').replace(/\.ya?ml$/i, '').toLowerCase();
  if (!domainNames.includes(domain as any)) {
    console.error(
      `${cRed}Unknown configuration section '${domainArg}'. Valid sections: ${domainNames.join(', ')}${cReset}`
    );
    process.exit(1);
  }

  const targetPath = path.join(ETC_DIR, `${domain}.yaml`);
  if (!fs.existsSync(targetPath)) {
    const state = loadFallbackState();
    const serialized = serializeDesiredStateToYamlFiles(state) as Record<string, string>;
    fs.mkdirSync(ETC_DIR, { recursive: true, mode: 0o775 });
    fs.writeFileSync(targetPath, serialized[`${domain}.yaml`] || '', { mode: 0o660 });
    try { fs.chmodSync(targetPath, 0o660); } catch {}
    fixSharedConfigOwnership();
  }

  const editor = process.env.EDITOR || process.env.VISUAL || 'vi';
  const res = spawnSync(editor, [targetPath], { stdio: 'inherit' });
  if (res.status !== 0) {
    process.exit(res.status || 1);
  }

  console.log(`\n${cCyan}Validating modified /etc/eluvixos/${domain}.yaml...${cReset}`);
  await cmdApply(true);
}

function resolveExplicitNonRootDevPath(relPath: string): string | null {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    return null;
  }
  const explicitDev =
    process.env.AXONWALL_DEV === '1' ||
    process.env.AXONWALL_DEV_MODE === '1' ||
    Boolean(process.env.AXONWALL_DEV_DIR);
  if (!explicitDev) {
    return null;
  }
  const wsRoot = findWorkspaceRoot();
  if (!wsRoot) {
    return null;
  }
  return path.resolve(wsRoot, relPath);
}

// B4: init.lua is executed by nvim as root (--clean -u). Only trust a
// regular file that is not a symlink, is owned by the expected uid
// (root when running as root, the invoking user otherwise), and is not
// group/world-writable or world-accessible (0600/0640). There is no
// root-owned hash manifest for init.lua in this repo (follow-up: add
// one and verify the hash here), so ownership + mode is the check; a
// group member cannot forge it because they cannot create a
// root-owned file, even though /etc/eluvixos itself is group-writable.
function assertSafeInitLua(initLua: string, isRoot: boolean): void {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(initLua);
  } catch {
    throw new Error(`Neovim init.lua not found or unreadable: ${initLua}`);
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing Neovim init.lua that is a symbolic link: ${initLua}`);
  }
  if (!st.isFile()) {
    throw new Error(`Refusing Neovim init.lua that is not a regular file: ${initLua}`);
  }
  const expectedUid = isRoot ? 0 : typeof process.getuid === 'function' ? process.getuid() : 0;
  if (st.uid !== expectedUid) {
    throw new Error(`Refusing Neovim init.lua owned by uid ${st.uid}, expected uid ${expectedUid}: ${initLua}`);
  }
  if ((st.mode & 0o022) !== 0 || (st.mode & 0o007) !== 0) {
    throw new Error(`Refusing Neovim init.lua with unsafe permissions (must be 0600/0640, root-owned): ${initLua}`);
  }
}

async function cmdConfig(domainArg?: string) {
  ensureInitializedYamlFiles();
  const domain = (domainArg || 'firewall').replace(/\.ya?ml$/i, '').toLowerCase();
  // B4: never honour an env override for init.lua when running as
  // root — the override would let any caller of the root CLI point
  // nvim at an arbitrary Lua file. Refuse loudly instead of silently
  // ignoring it, so a stale env var cannot surprise the operator.
  const isRoot = typeof process.geteuid === 'function'
    ? process.geteuid() === 0
    : typeof process.getuid === 'function'
      ? process.getuid() === 0
      : false;
  if (isRoot && (process.env.AXONWALL_NVIM_INIT || '').trim()) {
    console.error(`${cRed}Refusing to run Neovim Super Configurator as root with AXONWALL_NVIM_INIT set: unset it to use /etc/eluvixos/nvim/init.lua${cReset}`);
    process.exit(1);
  }
  const devInitLua = resolveExplicitNonRootDevPath('packaging/iso/config/includes.chroot/etc/eluvixos/nvim/init.lua');
  const initLocations = [
    ...(isRoot ? [] : [process.env.AXONWALL_NVIM_INIT || '']),
    '/etc/eluvixos/nvim/init.lua',
    devInitLua || '',
  ].filter(Boolean);

  const initLua = initLocations.find((p) => fs.existsSync(p));
  if (!initLua) {
    console.error(`${cRed}Neovim Super Configurator init.lua not found at /etc/eluvixos/nvim/init.lua${cReset}`);
    process.exit(1);
  }

  // B4: verify ownership/mode before nvim executes the file as root.
  try {
    assertSafeInitLua(initLua, isRoot);
  } catch (err: any) {
    console.error(`${cRed}${err?.message || err}${cReset}`);
    process.exit(1);
  }

  const res = spawnSync('nvim', ['--clean', '-u', initLua], {
    stdio: 'inherit',
    env: {
      ...process.env,
      AXONWALL_NVIM_DOMAIN: domain,
      AXONWALL_CONFIG_DIR: ETC_DIR,
    },
  });
  if (res.status !== 0) {
    process.exit(res.status || 1);
  }
}

function cmdDumpJson() {
  ensureInitializedYamlFiles();
  const state = cmdValidate(true);
  process.stdout.write(JSON.stringify(state, null, 2) + '\n');
}

function cmdSaveJson(fileArg?: string) {
  let raw = '';
  try {
    if (fileArg && fileArg !== '-') {
      raw = fs.readFileSync(fileArg, 'utf-8');
    } else {
      raw = fs.readFileSync(0, 'utf-8');
    }
  } catch (err: any) {
    process.stdout.write(JSON.stringify({ ok: false, errors: [`Failed to read JSON input: ${err?.message || err}`] }) + '\n');
    process.exit(1);
  }

  let parsedJson: any;
  try {
    parsedJson = JSON.parse(raw);
  } catch (err: any) {
    process.stdout.write(JSON.stringify({ ok: false, errors: [`Invalid JSON syntax: ${err?.message || err}`] }) + '\n');
    process.exit(1);
  }

  // Normalize empty Lua tables (`[]`) back to `{}` for record/object fields
  if (parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)) {
    const objectKeys = [
      'capabilities',
      'system',
      'trafficShaper',
      'frr',
      'dhcp',
      'dns',
      'wireguard',
      'rosenpass',
      'ipsec',
      'openvpn',
      'headscale',
      'captivePortal',
      'suricata',
      'crowdsec',
      'geoip',
      'ha',
      'nas',
      'k3s',
      'virt',
      'vigilante',
      'vow',
      'hostedEdge',
      'hostDefense',
      'eluvix',
      'sso',
      'fleet',
      'zeroTrust',
      'aiCopilot',
      'observability',
      'haproxy',
      'freeradius',
      'snmp',
      'ups',
      'acme',
      'netbox',
      'librenms',
      'topology',
      'netflow',
    ];
    for (const k of objectKeys) {
      if (Array.isArray(parsedJson[k]) && parsedJson[k].length === 0) {
        parsedJson[k] = {};
      }
    }
  }

  const validation = DesiredStateSchema.safeParse(parsedJson);
  if (!validation.success) {
    const errors = validation.error.issues.map((i) => `${i.path.join('.') || 'root'}: ${i.message}`);
    process.stdout.write(JSON.stringify({ ok: false, errors }) + '\n');
    process.exit(1);
  }

  const state = validation.data;
  const serialized = serializeDesiredStateToYamlFiles(state);
  const serializedJson = JSON.stringify(state, null, 2);
  const explicitEtcOnly =
    Boolean(process.env.AXONWALL_ETC_DIR || process.env.AXONWALL_CONFIG_DIR) &&
    !process.env.AXONWALL_STATE_DIR &&
    !process.env.AXONWALL_STATE_FILE &&
    !process.env.AXONWALL_STATE_JSON_PATH;
  const canonicalJsonTarget = explicitEtcOnly ? path.join(ETC_DIR, 'state.json') : STATE_JSON_PATH;
  const mirrorJsonTargets = explicitEtcOnly
    ? []
    : [path.join(PERSIST_YAML_DIR, 'state.json'), path.join(ETC_DIR, 'state.json')];
  const yamlDirs = explicitEtcOnly ? [ETC_DIR] : Array.from(new Set([ETC_DIR, PERSIST_YAML_DIR]));
  let releaseLock: (() => void) | null = null;
  try {
    releaseLock = acquireMcpLockFile(desiredStateLockPath());
    writeCanonicalConfig({
      canonicalPath: canonicalJsonTarget,
      mirrorPaths: mirrorJsonTargets,
      serialized: serializedJson,
      mode: 0o660,
      label: 'state.json',
    });
    for (const dir of yamlDirs) {
      fs.mkdirSync(path.join(dir, 'conf.d'), { recursive: true, mode: 0o775 });
      for (const [fn, content] of Object.entries(serialized)) {
        const fp = path.join(dir, fn);
        writeFileAtomicSync(fp, content, 0o660);
      }
      const ciOverride = path.join(dir, 'conf.d', '99-cloudinit.yaml');
      if (fs.existsSync(ciOverride)) {
        fs.rmSync(ciOverride, { force: true });
      }
    }
    fixSharedConfigOwnership();
  } catch (err: any) {
    process.stdout.write(JSON.stringify({ ok: false, error: err?.message || String(err) }) + '\n');
    process.exit(1);
  } finally {
    try { releaseLock?.(); } catch {}
  }

  process.stdout.write(
    JSON.stringify({
      ok: true,
      rulesCount: state.rules.length,
      interfacesCount: state.interfaces.length,
    }) + '\n'
  );
}

function cmdExport() {
  const state = cmdValidate();
  process.stdout.write(serializeDesiredStateToSingleYaml(state));
}

async function cmdConfirm() {
  console.log(`${cCyan}Confirming pending ruleset and configuration commit...${cReset}`);
  try {
    // C10/C11-downstream: never send the literal 'confirm' as a job
    // id. The daemon now requires an exact job-id match, so a
    // placeholder would be rejected — and before that fix it
    // wildcard-confirmed whatever bundle happened to be pending.
    // If no pending job id can be determined, fail here instead of
    // calling the daemon with a guess.
    let pendingJobId: string | null = null;
    try {
      const status = await sendAgentSocketRequest<any>('/v1/status', 'GET');
      if (status?.pending_job_id || status?.pendingJobId) {
        pendingJobId = String(status.pending_job_id || status.pendingJobId);
      }
    } catch {}
    if (!pendingJobId) {
      console.error(`${cRed}[✗] No pending ruleset job id could be determined; refusing to confirm without one.${cReset}`);
      process.exit(1);
    }
    const resp = await sendAgentSocketRequest<{ success: boolean; message: string }>('/v1/confirm', 'POST', {
      jobId: pendingJobId,
      job_id: pendingJobId,
    });
    if (resp.success) {
      console.log(`${cGreen}${cBold}[✓] Active ruleset and configuration successfully confirmed. Auto-rollback disarmed.${cReset}`);
      try {
        const state = cmdValidate(true);
        const commitHash = commitToGitOps(state, `CLI confirm via axonwallctl (${pendingJobId})`);
        if (commitHash) {
          console.log(`${cGreen}[✓] Committed configuration revision ${commitHash} to GitOps repository.${cReset}`);
        } else {
          // B2-L5: see cmdApply — a failed GitOps commit after a
          // confirmed apply/confirm must not pass silently.
          console.warn(`${cYellow}[!] Confirmed configuration was NOT recorded in GitOps: the GitOps commit failed (repo corrupt, unwritable, or git missing). Live config and GitOps HEAD have diverged.${cReset}`);
        }
      } catch (err: any) {
        console.warn(`${cYellow}[!] Confirmed configuration was NOT recorded in GitOps: ${err?.message || err}${cReset}`);
      }
    } else {
      console.warn(`${cYellow}[!] Daemon response: ${resp.message}${cReset}`);
      process.exit(1);
    }
  } catch (err: any) {
    console.error(`${cRed}[✗] Failed to confirm ruleset: ${err?.message || err}${cReset}`);
    process.exit(1);
  }
}

async function cmdRollback() {
  console.log(`${cYellow}Rolling back to last-known-good ruleset and configuration...${cReset}`);
  try {
    const resp = await sendAgentSocketRequest<{ success: boolean; message: string }>('/v1/rollback', 'POST', {});
    if (resp.success) {
      console.log(`${cGreen}${cBold}[✓] Rolled back to last-known-good ruleset and restored /etc/eluvixos/*.yaml.${cReset}`);
    } else {
      // B2-L4: a refused rollback used to fall through to exit 0, so
      // a scripted caller believed the rollback had happened.
      // Match cmdConfirm: fail loudly.
      console.warn(`${cYellow}[!] Daemon response: ${resp.message}${cReset}`);
      process.exit(1);
    }
  } catch (err: any) {
    console.error(`${cRed}[✗] Failed to trigger rollback: ${err?.message || err}${cReset}`);
    process.exit(1);
  }
}

// B21: operator-chosen output paths must never follow a symlink.
// lstat-then-write still races, so the open itself refuses symlinks:
// a pre-existing path is opened O_NOFOLLOW (ELOOP on a symlink) and a
// new path is created O_CREAT|O_EXCL|O_NOFOLLOW, so no symlink can be
// swapped in between the check and the write. Same intent as the
// harvester export lstat refusal, hardened to an atomic open.
function writeFileNoFollow(filePath: string, data: string | Buffer, mode: number): void {
  const resolved = path.resolve(filePath);
  let exists = false;
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`Refusing to write to non-regular file: ${resolved}`);
    }
    exists = true;
  } catch (err: any) {
    if (err?.code === 'ENOENT') {
      exists = false;
    } else {
      throw err;
    }
  }
  const flags = exists
    ? fs.constants.O_WRONLY | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW
    : fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(resolved, flags, mode);
  try {
    if (typeof data === 'string') {
      fs.writeSync(fd, data, null, 'utf-8');
    } else {
      fs.writeSync(fd, data);
    }
    try { fs.fchmodSync(fd, mode); } catch {}
  } finally {
    fs.closeSync(fd);
  }
}

async function cmdCloudInitExport(userArgs: string[]) {
  let outputFile: string | undefined;
  let isoFile: string | undefined;
  let redactSecrets = true;
  let templateMode = false;
  let includeStorage = true;
  let includeUsers = true;
  let includePackages = true;
  let hostnameOverride: string | undefined;

  for (let i = 0; i < userArgs.length; i++) {
    const arg = userArgs[i]!;
    if ((arg === '-o' || arg === '--output') && userArgs[i + 1]) {
      outputFile = userArgs[++i];
    } else if (arg.startsWith('--output=')) {
      outputFile = arg.slice('--output='.length);
    } else if (arg === '--iso' && userArgs[i + 1]) {
      isoFile = userArgs[++i];
    } else if (arg.startsWith('--iso=')) {
      isoFile = arg.slice('--iso='.length);
    } else if (arg === '--hostname' && userArgs[i + 1]) {
      hostnameOverride = userArgs[++i];
    } else if (arg.startsWith('--hostname=')) {
      hostnameOverride = arg.slice('--hostname='.length);
    } else if (arg === '--redact') {
      redactSecrets = true;
    } else if (arg === '--no-redact' || arg === '--include-secrets') {
      redactSecrets = false;
    } else if (arg === '--template') {
      templateMode = true;
    } else if (arg === '--no-storage') {
      includeStorage = false;
    } else if (arg === '--no-users') {
      includeUsers = false;
    } else if (arg === '--no-packages') {
      includePackages = false;
    }
  }

  const desiredState = cmdValidate(true);
  const hostname = os.hostname() || desiredState.system?.hostname || 'axonwall-fw';
  let timezone = desiredState.system?.timezone || 'UTC';
  try {
    if (fs.existsSync('/etc/timezone')) {
      const tz = fs.readFileSync('/etc/timezone', 'utf8').trim();
      if (tz) timezone = tz;
    }
  } catch {}

  let lsblkRaw = '{}';
  try {
    lsblkRaw = execFileSync(
      'lsblk',
      ['-J', '-b', '-o', 'NAME,SIZE,TYPE,FSTYPE,LABEL,MOUNTPOINT,PKNAME'],
      { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] }
    );
  } catch {}

  const zfsPools: Array<{
    name: string;
    datasets?: Array<{ name: string; mountpoint?: string; compression?: string }>;
  }> = [];
  try {
    const zpoolOut = execFileSync('zpool', ['list', '-H', '-o', 'name'], {
      encoding: 'utf8',
      timeout: 2000,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (zpoolOut) {
      for (const poolName of zpoolOut.split('\n').map((s) => s.trim()).filter(Boolean)) {
        const datasets: Array<{ name: string; mountpoint?: string; compression?: string }> = [];
        try {
          const zfsOut = execFileSync(
            'zfs',
            ['list', '-H', '-r', '-o', 'name,mountpoint,compression', poolName],
            { encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'] }
          ).trim();
          for (const line of zfsOut.split('\n')) {
            const [dsName, mp, comp] = line.split('\t').map((s) => s.trim());
            if (dsName && dsName !== poolName && dsName.startsWith(`${poolName}/`)) {
              datasets.push({
                name: dsName.slice(poolName.length + 1),
                mountpoint: mp && mp !== 'none' && mp !== '-' ? mp : undefined,
                compression: comp || 'lz4',
              });
            }
          }
        } catch {}
        zfsPools.push({ name: poolName, datasets });
      }
    }
  } catch {}

  const storage = parseStorageFromLsblk(lsblkRaw, { zfsPools });

  let adminUsername = 'admin';
  let adminPassword: string | undefined;
  for (const envPath of [path.join(ETC_DIR, 'admin.env'), path.join(PERSIST_YAML_DIR, 'admin.env')]) {
    try {
      if (fs.existsSync(envPath)) {
        const raw = fs.readFileSync(envPath, 'utf8');
        for (const line of raw.split('\n')) {
          const [k, ...vParts] = line.trim().split('=');
          const v = vParts.join('=').trim();
          if (k === 'LOCAL_ADMIN_USER' && v) adminUsername = v;
          if (k === 'LOCAL_ADMIN_PASSWORD' && v) adminPassword = v;
        }
        break;
      }
    } catch {}
  }

  let ztpEnabled = false;
  let controllerUrl: string | undefined;
  let enrollmentToken: string | undefined;
  try {
    const ctrlEnvPath = path.join(ETC_DIR, 'controller.env');
    if (fs.existsSync(ctrlEnvPath)) {
      const raw = fs.readFileSync(ctrlEnvPath, 'utf8');
      for (const line of raw.split('\n')) {
        const [k, ...vParts] = line.trim().split('=');
        const v = vParts.join('=').trim();
        if (k === 'AXONWALL_CONTROLLER_URL' && v) controllerUrl = v;
        if (k === 'AXONWALL_ZTP_TOKEN' && v) enrollmentToken = v;
      }
      if (
        controllerUrl &&
        !controllerUrl.includes('127.0.0.1') &&
        !controllerUrl.includes('localhost')
      ) {
        ztpEnabled = true;
      }
    }
  } catch {}

  const osUsersMap = new Map<
    string,
    {
      name: string;
      gecos?: string;
      sudo?: string;
      shell?: string;
      lockPasswd?: boolean;
      sshAuthorizedKeys: string[];
    }
  >();

  try {
    const daemonUsers = await sendAgentSocketRequest<{ users: any[] }>('/v1/system/users', 'GET');
    if (daemonUsers && Array.isArray(daemonUsers.users)) {
      for (const u of daemonUsers.users) {
        if (u.isSystem) continue;
        const isPriv =
          u.applianceRole === 'admin' ||
          (Array.isArray(u.groups) && (u.groups.includes('sudo') || u.groups.includes('wheel')));
        osUsersMap.set(u.username, {
          name: u.username,
          gecos: u.comment || `${u.username} (${u.applianceRole || 'operator'})`,
          sudo: isPriv ? 'ALL=(ALL) NOPASSWD:ALL' : undefined,
          shell: u.shell || '/usr/bin/zsh',
          lockPasswd: Boolean(u.passwordLocked),
          sshAuthorizedKeys: Array.isArray(u.sshKeys) ? u.sshKeys : [],
        });
      }
    }
  } catch {}

  try {
    if (fs.existsSync('/home')) {
      for (const dirName of fs.readdirSync('/home')) {
        const akPath = path.join('/home', dirName, '.ssh', 'authorized_keys');
        let keys: string[] = [];
        try {
          if (fs.existsSync(akPath)) {
            keys = fs
              .readFileSync(akPath, 'utf8')
              .split('\n')
              .map((l) => l.trim())
              .filter((l) => l && !l.startsWith('#'));
          }
        } catch {}
        const existing = osUsersMap.get(dirName);
        if (existing) {
          existing.sshAuthorizedKeys = Array.from(new Set([...existing.sshAuthorizedKeys, ...keys]));
        } else if (/^[a-z_][a-z0-9_-]{0,31}$/.test(dirName)) {
          osUsersMap.set(dirName, {
            name: dirName,
            gecos: `${dirName} User`,
            sudo: dirName === 'admin' ? 'ALL=(ALL) NOPASSWD:ALL' : undefined,
            shell: '/usr/bin/zsh',
            sshAuthorizedKeys: keys,
          });
        }
      }
    }
  } catch {}

  const options: CloudInitExportOptions = {
    redactSecrets,
    templateMode,
    includeStorage,
    includeUsers,
    includePackages,
    hostnameOverride,
  };

  const hostData = {
    desiredState,
    hostname,
    timezone,
    storage,
    adminUsername,
    adminPassword,
    ztp: ztpEnabled ? { enabled: true, controllerUrl, enrollmentToken } : { enabled: false },
    osUsers: Array.from(osUsersMap.values()),
  };

  const fullConfig = buildCloudInitFromSystem(hostData, options);
  const yamlText = exportCloudInitYaml(hostData, options);
  const metaData = generateCloudInitMetaData(undefined, fullConfig.hostname);

  if (outputFile) {
    fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
    writeFileNoFollow(outputFile, yamlText, 0o600);
    console.error(`${cGreen}[✓] Exported #cloud-config YAML (${yamlText.length} bytes) to ${outputFile}${cReset}`);
  }

  if (isoFile) {
    const isoBytes = buildNoCloudIso(yamlText, metaData);
    fs.mkdirSync(path.dirname(path.resolve(isoFile)), { recursive: true });
    writeFileNoFollow(isoFile, Buffer.from(isoBytes), 0o600);
    console.error(
      `${cGreen}[✓] Generated bootable NoCloud seed ISO (label='cidata', ${isoBytes.byteLength} bytes) at ${isoFile}${cReset}`
    );
  }

  if (!outputFile && !isoFile) {
    process.stdout.write(yamlText);
  }
}

async function cmdCloudInit(userArgs: string[]) {
  if (userArgs[0]?.toLowerCase() === 'export') {
    await cmdCloudInitExport(userArgs.slice(1));
    return;
  }

  let explicitFile: string | undefined;
  // B15: no auto-apply by default — applying a seed compiles and
  // applies configuration (and injects root SSH keys / admin
  // credentials, below), so it must be explicit via --apply.
  let autoApply = false;

  for (const arg of userArgs) {
    if (arg === '--no-apply') {
      autoApply = false;
    } else if (arg === '--apply') {
      autoApply = true;
    } else if (!arg.startsWith('-') && !explicitFile) {
      explicitFile = arg;
    }
  }

  // 1. Locate candidate cloud-init user-data file
  const candidatePaths = Array.from(
    new Set([
      explicitFile,
      process.env.CLOUD_INIT_USER_DATA,
      '/var/lib/cloud/instance/user-data.txt',
      '/var/lib/cloud/seed/nocloud-net/user-data',
      '/var/lib/cloud/seed/nocloud/user-data',
      path.join(ETC_DIR, 'cloud-config.yaml'),
      '/etc/eluvixos/cloud-config.yaml',
    ].filter(Boolean) as string[]),
  );

  let resolvedPath = '';
  for (const p of candidatePaths) {
    if (fs.existsSync(p)) {
      resolvedPath = p;
      break;
    }
  }

  if (!resolvedPath) {
    console.log(`${cYellow}[EluvixOS Cloud-Init] No cloud-init user-data detected in standard locations.${cReset}`);
    return;
  }

  console.log(`${cCyan}${cBold}[EluvixOS Cloud-Init] Found cloud-config at ${resolvedPath}${cReset}`);

  const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  const isDryRun = userArgs.includes('--dry-run');

  // B15: validate provenance (lstatSync + O_NOFOLLOW + fstatSync ownership/mode)
  // BEFORE reading file contents so symlinks, non-regular files, or untrusted
  // seeds are never opened or parsed.
  let seedStat: fs.Stats | null = null;
  try {
    seedStat = fs.lstatSync(resolvedPath);
  } catch {
    seedStat = null;
  }
  if (!seedStat || seedStat.isSymbolicLink() || !seedStat.isFile()) {
    console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: not a regular file${cReset}`);
    process.exit(1);
  }
  const expectedSeedUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  if (seedStat.uid !== expectedSeedUid) {
    console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: owned by uid ${seedStat.uid}, expected uid ${expectedSeedUid}${cReset}`);
    process.exit(1);
  }
  if ((seedStat.mode & 0o022) !== 0 || (seedStat.mode & 0o007) !== 0) {
    console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: must not be group/world-writable or world-accessible (0600/0640)${cReset}`);
    process.exit(1);
  }

  let rawContent: string;
  try {
    const fd = fs.openSync(resolvedPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    try {
      const fdStat = fs.fstatSync(fd);
      if (!fdStat.isFile()) {
        console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: not a regular file${cReset}`);
        process.exit(1);
      }
      if (fdStat.uid !== expectedSeedUid) {
        console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: owned by uid ${fdStat.uid}, expected uid ${expectedSeedUid}${cReset}`);
        process.exit(1);
      }
      if ((fdStat.mode & 0o022) !== 0 || (fdStat.mode & 0o007) !== 0) {
        console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: must not be group/world-writable or world-accessible (0600/0640)${cReset}`);
        process.exit(1);
      }
      rawContent = fs.readFileSync(fd, 'utf-8');
    } finally {
      fs.closeSync(fd);
    }
  } catch (err: any) {
    console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: ${err?.message || err}${cReset}`);
    process.exit(1);
  }

  let cloudConfig: FullCloudInit;
  try {
    cloudConfig = parseCloudInitYaml(rawContent);
  } catch (err: any) {
    console.error(`${cRed}[✗] Failed to parse cloud-config YAML: ${err.message}${cReset}`);
    process.exit(1);
  }

  const seedHash = crypto.createHash('sha256').update(rawContent, 'utf-8').digest('hex');
  const appliedSeedsPath = path.join(ETC_DIR, '.cloudinit-applied-seeds');
  // B15: one-time seed — refuse to re-apply an already-consumed seed.
  // Dry runs are read-only and are not blocked by the marker.
  if (!isDryRun && fs.existsSync(appliedSeedsPath)) {
    let appliedHashes: string[] = [];
    try {
      appliedHashes = fs.readFileSync(appliedSeedsPath, 'utf-8').split('\n').map((s) => s.trim()).filter(Boolean);
    } catch {
      console.error(`${cRed}Refusing cloud-init seed at ${resolvedPath}: cannot read applied-seeds marker ${appliedSeedsPath}, so replay cannot be ruled out${cReset}`);
      process.exit(1);
    }
    if (appliedHashes.includes(seedHash)) {
      console.error(`${cRed}Refusing to re-apply cloud-init seed ${resolvedPath}: this seed (sha256 ${seedHash.slice(0, 12)}...) was already applied. Remove its hash from ${appliedSeedsPath} to re-apply.${cReset}`);
      process.exit(1);
    }
  }

  // 2. Reconcile hostname
  if (cloudConfig.hostname) {
    console.log(`[+] Setting system hostname to: ${cloudConfig.hostname}`);
    if (!isDryRun && isRoot) {
      try {
        execFileSync('hostnamectl', ['--no-ask-password', 'set-hostname', '--', cloudConfig.hostname], {
          stdio: 'ignore',
          timeout: 2000,
        });
      } catch {
        try {
          fs.writeFileSync('/etc/hostname', cloudConfig.hostname.trim() + '\n', 'utf-8');
        } catch {}
      }
    }
  }

  // 3. Reconcile SSH keys from top-level ssh_authorized_keys and privileged users (root, admin, or sudoers)
  const allKeys: string[] = [];
  const openSshRegex = /^(ssh-(rsa|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+[A-Za-z0-9+/=]+(\s+[^\r\n]*)?$/;

  if (Array.isArray(cloudConfig.ssh_authorized_keys)) {
    for (const k of cloudConfig.ssh_authorized_keys) {
      const trimmed = k.trim();
      if (trimmed && openSshRegex.test(trimmed)) {
        allKeys.push(trimmed);
      }
    }
  }
  if (cloudConfig.users && cloudConfig.users.length > 0) {
    for (const u of cloudConfig.users) {
      const isPrivileged = u.name === 'root' || u.name === 'admin' || (u.sudo && u.sudo.includes('ALL'));
      if (isPrivileged && u.ssh_authorized_keys && u.ssh_authorized_keys.length > 0) {
        for (const k of u.ssh_authorized_keys) {
          const trimmed = k.trim();
          if (trimmed && openSshRegex.test(trimmed)) {
            allKeys.push(trimmed);
          }
        }
      }
    }
  }
  if (allKeys.length > 0) {
    console.log(`[+] Found ${allKeys.length} validated administrative SSH public key(s) in cloud-config.`);
    if (!isDryRun && isRoot) {
      try {
        const sshDir = '/root/.ssh';
        const authKeysPath = path.join(sshDir, 'authorized_keys');
        fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
        try { fs.chmodSync(sshDir, 0o700); } catch {}
        let existingKeys = '';
        if (fs.existsSync(authKeysPath)) {
          existingKeys = fs.readFileSync(authKeysPath, 'utf-8');
        }
        const newKeys = allKeys.filter((k) => !existingKeys.includes(k));
        if (newKeys.length > 0) {
          fs.appendFileSync(authKeysPath, '\n' + newKeys.join('\n') + '\n', { mode: 0o600 });
          console.log(`[+] Injected ${newKeys.length} SSH public key(s) into /root/.ssh/authorized_keys.`);
        }
        try { fs.chmodSync(authKeysPath, 0o600); } catch {}
      } catch (err: any) {
        console.warn(`[!] Unable to write SSH keys: ${err.message}`);
      }
    }
  }

  // 4. Reconcile EluvixOS specific configuration and standard Cloud-Init credentials / network-config
  const axon = cloudConfig.axonwall;
  const rawAdminUser = axon?.auth?.admin_username || cloudConfig.user || 'admin';
  let rawAdminPass = axon?.auth?.admin_password;
  if (!rawAdminPass || rawAdminPass === 'CHANGE_ME_ON_DEPLOY') {
    rawAdminPass = cloudConfig.password;
  }
  if (!rawAdminPass || rawAdminPass === 'CHANGE_ME_ON_DEPLOY') {
    rawAdminPass = cloudConfig.users?.find((u) => u.plain_text_passwd)?.plain_text_passwd;
  }
  if (rawAdminPass === 'CHANGE_ME_ON_DEPLOY') {
    rawAdminPass = undefined;
  }

  if (rawAdminPass) {
    console.log(`[+] Administrator credentials configured for user '${rawAdminUser}'.`);
    if (!isDryRun) {
      try {
        let finalAdminPass = rawAdminPass;
        if (!rawAdminPass.startsWith('scrypt$') && !/^\$(1|5|6|y|2a|2b|2y)\$/.test(rawAdminPass)) {
          const salt = crypto.randomBytes(16).toString('hex');
          const hash = crypto.scryptSync(rawAdminPass, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
          finalAdminPass = `scrypt$${salt}$${hash}`;
        }
        if (!/^[a-z_][a-z0-9_-]{0,31}$/i.test(rawAdminUser)) {
          throw new Error(`Invalid administrator username: ${rawAdminUser}`);
        }
        const cleanAdminPass = finalAdminPass.replace(/[\r\n]/g, '');
        fs.mkdirSync(ETC_DIR, { recursive: true, mode: 0o775 });
        // B20: admin.env holds a scrypt password hash — root-only
        // (0600 root:root, restored by fixSharedConfigOwnership).
        // Chosen over 0640 because in this file admin.env is read
        // only by the root CLI; if the daemon/API reads it as a
        // non-root group member, restore 0640 root:axonwall-api.
        const adminEnvPath = path.join(ETC_DIR, 'admin.env');
        const envContent = `LOCAL_ADMIN_USER=${rawAdminUser}\nLOCAL_ADMIN_PASSWORD=${cleanAdminPass}\n`;
        fs.writeFileSync(adminEnvPath, envContent, { mode: 0o600 });
        try { fs.chmodSync(adminEnvPath, 0o600); } catch {}

        const nowIso = new Date().toISOString();
        try {
          fs.writeFileSync(path.join(ETC_DIR, '.password_changed'), `${nowIso}\n`, { mode: 0o644 });
        } catch {}

        // Mirror to persistent etc-axonwall/admin.env for A/B slot survival
        try {
          const persistDir = PERSIST_YAML_DIR;
          fs.mkdirSync(persistDir, { recursive: true, mode: 0o775 });
          fs.writeFileSync(path.join(persistDir, 'admin.env'), envContent, { mode: 0o600 });
          fs.chmodSync(path.join(persistDir, 'admin.env'), 0o600);
          fs.writeFileSync(path.join(CONTROLLER_DIRS.varDir, '.password_changed'), `${nowIso}\n`, { mode: 0o644 });
        } catch {}
        fixSharedConfigOwnership();
      } catch (err: any) {
        console.warn(`[!] Unable to write admin.env: ${err.message}`);
      }
    }
  }

  if (axon?.auth?.ztp?.enabled) {
    console.log(`[+] Zero-Touch Provisioning (ZTP) enabled via ${axon.auth.ztp.controller_url || '<default-controller>'}.`);
    if (!isDryRun) {
      try {
        fs.mkdirSync(ETC_DIR, { recursive: true, mode: 0o775 });
        const ctrlEnvPath = path.join(ETC_DIR, 'controller.env');
        const tokenVal = (
          axon.auth.ztp.enrollment_token && axon.auth.ztp.enrollment_token !== 'CHANGE_ME_ON_DEPLOY'
            ? axon.auth.ztp.enrollment_token
            : ''
        ).replace(/[\r\n]/g, '');
        const cleanControllerUrl = (axon.auth.ztp.controller_url || '').replace(/[\r\n]/g, '');
        const existingLines = fs.existsSync(ctrlEnvPath)
          ? fs
              .readFileSync(ctrlEnvPath, 'utf8')
              .split(/\r?\n/)
              .filter(
                (line) =>
                  line.trim() !== '' &&
                  !/^AXONWALL_ZTP_TOKEN=/.test(line) &&
                  !/^AXONWALL_CONTROLLER_URL=/.test(line)
              )
          : [];
        const content = `${[
          ...existingLines,
          `AXONWALL_ZTP_TOKEN=${tokenVal}`,
          `AXONWALL_CONTROLLER_URL=${cleanControllerUrl}`,
        ].join('\n')}\n`;
        fs.writeFileSync(ctrlEnvPath, content, { mode: 0o640 });
        try { fs.chmodSync(ctrlEnvPath, 0o640); } catch {}
        try {
          const persistDir = PERSIST_YAML_DIR;
          fs.mkdirSync(persistDir, { recursive: true, mode: 0o775 });
          fs.writeFileSync(path.join(persistDir, 'controller.env'), content, { mode: 0o640 });
          fs.chmodSync(path.join(persistDir, 'controller.env'), 0o640);
        } catch {}
        fixSharedConfigOwnership();
      } catch (err: any) {
        console.warn(`[!] Unable to write controller.env: ${err.message}`);
      }
    }
  }

  // 4b. Desired State & Cloud-Init network-config reconciliation
  const mergedDesiredState: Record<string, any> = axon?.desired_state
    ? structuredClone(axon.desired_state)
    : {};

  if (cloudConfig.hostname || cloudConfig.timezone) {
    mergedDesiredState.system = { ...(mergedDesiredState.system || {}) };
    if (cloudConfig.hostname && !mergedDesiredState.system.hostname) {
      mergedDesiredState.system.hostname = cloudConfig.hostname;
    }
    if (cloudConfig.timezone && !mergedDesiredState.system.timezone) {
      mergedDesiredState.system.timezone = cloudConfig.timezone;
    }
  }

  // Check for companion network-config file (e.g. from Proxmox VE Cloud-Init or NoCloud seed)
  const netConfigCandidates = [
    path.join(path.dirname(resolvedPath), 'network-config'),
    '/var/lib/cloud/seed/nocloud-net/network-config',
    '/var/lib/cloud/seed/nocloud/network-config',
    '/var/lib/partman/network-config',
  ];
  for (const ncPath of netConfigCandidates) {
    if (fs.existsSync(ncPath)) {
      try {
        const netRaw = fs.readFileSync(ncPath, 'utf-8');
        let physicalNics: string[] = [];
        try {
          if (fs.existsSync('/sys/class/net')) {
            physicalNics = fs
              .readdirSync('/sys/class/net')
              .filter(
                (n) =>
                  !/^(lo|wg.*|tailscale.*|tun.*|tap.*|sit.*|ip6tnl.*|gre.*|gretap.*|erspan.*|ip_vti.*|ip6_vti.*|ip6gre.*|docker.*|veth.*|br-.*|virbr.*|dummy.*|bond.*|pimreg)$/.test(
                    n
                  )
              );
          }
        } catch {}
        const parsedNet = parseCloudInitNetworkConfig(netRaw, physicalNics);
        if (parsedNet) {
          console.log(`[+] Found Cloud-Init network-config at ${ncPath} (${parsedNet.interfaces.length} interface(s)).`);
          // Bughunt 2026-12-21 F-04/F-07: surface import warnings (e.g. WAN
          // guessed positionally, skipped nameservers) so the operator
          // confirms the roles before the import is applied.
          for (const w of parsedNet.warnings ?? []) {
            console.log(`[!] Cloud-Init network-config warning: ${w}`);
          }
          if (!Array.isArray(mergedDesiredState.interfaces) || mergedDesiredState.interfaces.length === 0) {
            if (parsedNet.interfaces.length > 0) {
              mergedDesiredState.interfaces = parsedNet.interfaces;
            }
          }
          if (parsedNet.dnsServers.length > 0 || parsedNet.searchDomain) {
            mergedDesiredState.system = { ...(mergedDesiredState.system || {}) };
            if (parsedNet.dnsServers.length > 0 && !mergedDesiredState.system.dnsServers) {
              mergedDesiredState.system.dnsServers = parsedNet.dnsServers;
            }
            if (parsedNet.searchDomain && !mergedDesiredState.system.domain) {
              mergedDesiredState.system.domain = parsedNet.searchDomain;
            }
          }
        }
      } catch {}
      break;
    }
  }

  // Reconcile axonwall.starter_packs declarations onto mergedDesiredState & starter-packs.seed
  const requestedPacks = Array.isArray(cloudConfig.axonwall?.starter_packs)
    ? cloudConfig.axonwall.starter_packs
    : [];
  const validStarterPacks: string[] = [];
  for (const rawPack of requestedPacks) {
    const trimmed = String(rawPack || '').trim();
    if (!trimmed) continue;
    if (findStarterPackById(trimmed)) {
      if (!validStarterPacks.includes(trimmed)) validStarterPacks.push(trimmed);
    } else {
      console.warn(`[!] Ignoring unknown cloud-init starter pack '${trimmed}'.`);
    }
  }
  if (validStarterPacks.length > 0) {
    console.log(`[+] Staging cloud-init starter packs: ${validStarterPacks.join(', ')}`);
    const baseState = DesiredStateSchema.parse(mergedDesiredState);
    const withPacks = applyCloudInitStarterPacks(baseState, validStarterPacks);
    for (const key of Object.keys(withPacks) as Array<keyof typeof withPacks>) {
      if (JSON.stringify(withPacks[key]) !== JSON.stringify(baseState[key])) {
        mergedDesiredState[key] = withPacks[key];
      }
    }
    if (!isDryRun) {
      const seedContent = validStarterPacks.join('\n') + '\n';
      for (const baseDir of [ETC_DIR, PERSIST_YAML_DIR]) {
        try {
          fs.mkdirSync(baseDir, { recursive: true, mode: 0o775 });
          const seedPath = path.join(baseDir, 'starter-packs.seed');
          fs.writeFileSync(seedPath, seedContent, { mode: 0o660 });
          try { fs.chmodSync(seedPath, 0o660); } catch {}
        } catch {}
      }
      fixSharedConfigOwnership();
    }
  }

  if (Object.keys(mergedDesiredState).length > 0) {
    console.log(`[+] Staging declarative desired_state from cloud-config into /etc/eluvixos/conf.d/99-cloudinit.yaml...`);
    if (!isDryRun) {
      try {
        const yamlPayload = serializeYaml(mergedDesiredState);
        for (const baseDir of [ETC_DIR, PERSIST_YAML_DIR]) {
          const confD = path.join(baseDir, 'conf.d');
          fs.mkdirSync(confD, { recursive: true, mode: 0o775 });
          const cloudInitYamlPath = path.join(confD, '99-cloudinit.yaml');
          fs.writeFileSync(cloudInitYamlPath, yamlPayload, { mode: 0o660 });
          try { fs.chmodSync(cloudInitYamlPath, 0o660); } catch {}
        }
        fixSharedConfigOwnership();
      } catch (err: any) {
        console.warn(`[!] Unable to write 99-cloudinit.yaml: ${err.message}`);
      }
    }
  }

  // 5. Secure cloud-init seed files so secrets are not world-readable
  if (!isDryRun && isRoot) {
    try {
      for (const p of [
        '/var/lib/cloud/seed/nocloud-net/user-data',
        '/var/lib/cloud/seed/nocloud/user-data',
        '/var/lib/partman/cloud-config.yaml',
      ]) {
        if (fs.existsSync(p)) {
          fs.chmodSync(p, 0o600);
        }
      }
    } catch {}
  }

  // 6. Expand data partition if growpart is available (QCOW2 / Cloud Image auto-grow)
  if (!isDryRun && isRoot) {
    try {
      const res = spawnSync('which', ['growpart'], { stdio: 'pipe' });
      if (res.status === 0) {
        const findmnt = spawnSync('findmnt', ['-n', '-o', 'SOURCE,FSTYPE', '/var/lib/eluvixos'], { encoding: 'utf-8' });
        const [dev, mntFstype] = (findmnt.stdout?.trim() || '').split(/\s+/);
        if (dev && dev.startsWith('/dev/') && mntFstype !== 'zfs') {
          const diskRes = spawnSync('lsblk', ['-no', 'PKNAME', dev], { encoding: 'utf-8' });
          const disk = diskRes.stdout?.trim();
          const partMatch = dev.match(/(?:p)?(\d+)$/);
          if (disk && partMatch) {
            const partNum = partMatch[1]!;
            console.log(`[+] Attempting dynamic partition resize of /dev/${disk} partition ${partNum}...`);
            spawnSync('growpart', [`/dev/${disk}`, partNum], { stdio: 'inherit' });
            const fstype = mntFstype || spawnSync('lsblk', ['-no', 'FSTYPE', dev], { encoding: 'utf-8' }).stdout?.trim() || '';
            if (fstype === 'xfs') {
              spawnSync('xfs_growfs', ['/var/lib/eluvixos'], { stdio: 'inherit' });
            } else if (fstype.startsWith('ext')) {
              spawnSync('resize2fs', [dev], { stdio: 'inherit' });
            }
          }
        }
      }
    } catch {}
  }

  // 6. Apply if requested
  if (autoApply && !isDryRun) {
    console.log(`\n${cCyan}Compiling and applying configuration from cloud-init...${cReset}`);
    await cmdApply(true);
  } else if (isDryRun) {
    console.log(`\n${cGreen}[✓] Cloud-init dry-run completed successfully. All schemas and parameters validated.${cReset}`);
  } else {
    console.log(`${cYellow}Cloud-init reconciled but NOT applied (no --apply given). Re-run with --apply to compile and apply.${cReset}`);
  }

  // B15: record this seed as consumed only when actually applied
  // (--apply and not --dry-run), so previewing without --apply never
  // locks out the real --apply run.
  if (autoApply && !isDryRun) {
    try {
      fs.mkdirSync(ETC_DIR, { recursive: true, mode: 0o775 });
      fs.appendFileSync(appliedSeedsPath, `${seedHash}\n`, { mode: 0o600 });
      try { fs.chmodSync(appliedSeedsPath, 0o600); } catch {}
    } catch (err: any) {
      console.warn(`${cYellow}[!] Could not record applied cloud-init seed hash: ${err?.message || err}. The seed may be re-applied on the next run.${cReset}`);
    }
  }
}

const CORE_ROLE_PLUGIN_IDS = new Set(['core-firewall', 'core-nas', 'core-k3s', 'core-virt', 'core-vigilante']);

async function setCoreRolePlugin(pluginId: string, enable: boolean) {
  let releaseLock: (() => void) | null = null;
  let nextCaps: ReturnType<typeof resolveCapabilities>;
  try {
    releaseLock = acquireMcpLockFile(desiredStateLockPath());
    const state = cmdValidate(true);
    const currentCaps = resolveCapabilities(state);
    nextCaps = {
      firewallEnabled: pluginId === 'core-firewall' ? enable : currentCaps.firewallEnabled,
      nasEnabled: pluginId === 'core-nas' ? enable : currentCaps.nasEnabled,
      k3sEnabled: pluginId === 'core-k3s' ? enable : currentCaps.k3sEnabled,
      virtEnabled: pluginId === 'core-virt' ? enable : currentCaps.virtEnabled,
      vigilanteEnabled: pluginId === 'core-vigilante' ? enable : currentCaps.vigilanteEnabled,
    };
    state.capabilities = nextCaps;

    if (Array.isArray(state.plugins)) {
      const idx = state.plugins.findIndex((p) => p.id === pluginId);
      if (idx >= 0) {
        state.plugins[idx] = { ...state.plugins[idx]!, enabled: enable };
      }
    }

    if (pluginId === 'core-nas') {
      state.nas = state.nas || {
        enabled: enable,
        workgroup: 'WORKGROUP',
        serverString: 'EluvixOS Enterprise ZFS NAS',
        pools: [],
        datasets: [],
        snapshotPolicies: [],
        smbShares: [],
        nfsExports: [],
        iscsiTargets: [],
      };
      state.nas.enabled = enable;
    } else if (pluginId === 'core-k3s') {
      state.k3s = state.k3s || {
        enabled: enable,
        clusterCidr: '10.42.0.0/16',
        serviceCidr: '10.43.0.0/16',
        nodeIpInterface: 'lan',
        flannelBackend: 'wireguard-native',
        disableTraefik: false,
        autoJoinHaPeer: true,
        enableUserNamespaces: false,
        bpfTokenProfiles: [],
        openEbs: {
          enabled: true,
          zfsLocalPvEnabled: true,
          zfsLocalPvPool: 'tank',
          replicatedStorageEnabled: true,
          defaultReplicaCount: 2,
          replicatedBackingPool: 'tank/openebs-replicated',
        },
        workloads: [],
      };
      state.k3s.enabled = enable;
      if (!enable) {
        const depRes = disablePluginWithDependents('core-k3s', state);
        Object.assign(state, depRes.state);
        if (depRes.autoDisabledDependents.length > 0) {
          console.log(
            `${cYellow}[!] Auto-disabled dependent plugins requiring core-k3s: ${depRes.autoDisabledDependents.join(', ')}${cReset}`
          );
        }
      }
    } else if (pluginId === 'core-virt') {
      state.virt = state.virt || {
        enabled: enable,
        defaultPool: 'tank',
        isoPool: 'tank',
        vms: [],
        containers: [],
        isos: [],
        pciDevices: [],
        backupJobs: [],
        vxlanZones: [],
      };
      state.virt.enabled = enable;
    } else if (pluginId === 'core-vigilante') {
      if (enable) {
        const depRes = enablePluginWithDependencies('core-vigilante', state);
        Object.assign(state, depRes.state);
        if (depRes.autoEnabledDependencies.length > 0) {
          console.log(
            `${cCyan}[+] Auto-enabled required dependency plugins for core-vigilante: ${depRes.autoEnabledDependencies.join(', ')}${cReset}`
          );
        }
      } else {
        const depRes = disablePluginWithDependents('core-vigilante', state);
        Object.assign(state, depRes.state);
      }
    }

    persistDesiredStateAtomic(state);
  } finally {
    try { releaseLock?.(); } catch {}
  }

  console.log(
    `[+] ${enable ? 'Enabling' : 'Disabling'} core role '${pluginId}' (capabilities: firewall=${nextCaps.firewallEnabled}, nas=${nextCaps.nasEnabled}, k3s=${nextCaps.k3sEnabled}, virt=${nextCaps.virtEnabled}, vigilante=${nextCaps.vigilanteEnabled})...`
  );
  await cmdApply(true);
}

function persistDesiredStateAtomic(state: DesiredState): void {
  const yamlFiles = serializeDesiredStateToYamlFiles(state);
  for (const dir of [ETC_DIR, PERSIST_YAML_DIR]) {
    try {
      fs.mkdirSync(path.join(dir, 'conf.d'), { recursive: true, mode: 0o775 });
      for (const [filename, content] of Object.entries(yamlFiles)) {
        writeFileAtomicSync(path.join(dir, filename), content, 0o660);
      }
      const ciOverride = path.join(dir, 'conf.d', '99-cloudinit.yaml');
      if (fs.existsSync(ciOverride)) {
        fs.rmSync(ciOverride, { force: true });
      }
    } catch {}
  }
  writeCanonicalConfig({
    canonicalPath: STATE_JSON_PATH,
    mirrorPaths: [path.join(PERSIST_YAML_DIR, 'state.json'), path.join(ETC_DIR, 'state.json')],
    serialized: JSON.stringify(state, null, 2),
    mode: 0o660,
    label: 'state.json',
  });
}

async function setExtensionPlugin(pluginId: string, enable: boolean) {
  const manifest = BUILTIN_PLUGINS.find((p) => p.id === pluginId && p.category !== 'core_role');
  if (!manifest) {
    console.error(
      `${cRed}Unknown plugin '${pluginId}'. Valid plugins: ${BUILTIN_PLUGINS.map((p) => p.id).join(', ')}${cReset}`
    );
    process.exit(1);
  }

  let releaseLock: (() => void) | null = null;
  let state: DesiredState;
  try {
    releaseLock = acquireMcpLockFile(desiredStateLockPath());
    state = cmdValidate(true);

    if (enable) {
      const depRes = enablePluginWithDependencies(pluginId, state);
      Object.assign(state, depRes.state);
      if (depRes.autoEnabledDependencies.length > 0) {
        console.log(
          `${cCyan}[+] Auto-enabled required plugin dependency: ${depRes.autoEnabledDependencies.join(', ')}${cReset}`
        );
      }
    } else {
      const depRes = disablePluginWithDependents(pluginId, state);
      Object.assign(state, depRes.state);
      if (depRes.autoDisabledDependents.length > 0) {
        console.log(
          `${cYellow}[!] Auto-disabled dependent plugin(s): ${depRes.autoDisabledDependents.join(', ')}${cReset}`
        );
      }
    }

    persistDesiredStateAtomic(state);
  } finally {
    try { releaseLock?.(); } catch {}
  }

  console.log(`[+] ${enable ? 'Enabling' : 'Disabling'} extension plugin '${pluginId}' (${manifest.name})...`);

  try {
    const resp = await sendAgentSocketRequest<{ success?: boolean; message?: string; error?: string }>(
      '/v1/system/plugins/action',
      'POST',
      {
        pluginId,
        action: enable ? 'enable' : 'disable',
      }
    );
    if (resp && resp.success === false) {
      console.error(
        `${cRed}[✗] Daemon plugin ${enable ? 'enable' : 'disable'} failed for '${pluginId}': ${resp.message || resp.error || 'unknown error'}${cReset}`
      );
      process.exit(1);
    }
  } catch (err: any) {
    const msg = String(err?.message || err);
    if (/Socket not found|ENOENT|ECONNREFUSED/i.test(msg)) {
      // Daemon may be offline in test/chroot environments
    } else {
      console.error(
        `${cRed}[✗] Daemon plugin ${enable ? 'enable' : 'disable'} request failed for '${pluginId}': ${msg}${cReset}`
      );
      process.exit(1);
    }
  }

  await cmdApply(true);
}

async function cmdPlugin(args: string[]) {
  const subcmd = (args[0] || 'list').toLowerCase();
  const pluginId = args[1];

  switch (subcmd) {
    case 'list':
    case 'ls': {
      const state = cmdValidate(true);
      const caps = resolveCapabilities(state);
      const coreRoles = BUILTIN_PLUGINS.filter((p) => p.category === 'core_role');

      console.log(`\n${cCyan}${cBold}=== EluvixOS Core Appliance Roles (/etc/eluvixos/system.yaml) ===${cReset}\n`);
      console.log(
        `  ${cBold}${'ID'.padEnd(28)} ${'NAME'.padEnd(46)} ${'STATUS'.padEnd(16)} SYSTEMD UNITS${cReset}`
      );
      console.log(`  ${'-'.repeat(105)}`);
      for (const role of coreRoles) {
        const enabled =
          role.id === 'core-firewall'
            ? caps.firewallEnabled
            : role.id === 'core-nas'
              ? caps.nasEnabled
              : role.id === 'core-k3s'
                ? caps.k3sEnabled
                : role.id === 'core-virt'
                  ? caps.virtEnabled
                  : caps.vigilanteEnabled;
        const statusStr = enabled ? `${cGreen}ENABLED${cReset}` : `${cDim}DISABLED${cReset}`;
        const unitsList = (role.systemdUnits || []).join(' ');
        console.log(
          `  ${role.id.padEnd(28)} ${role.name.padEnd(46)} ${statusStr.padEnd(25)} ${cDim}${unitsList}${cReset}`
        );
      }

      try {
        const res = await sendAgentSocketRequest<{ plugins: any[]; osFamily: string }>('/v1/system/plugins', 'GET');
        console.log(`\n${cCyan}${cBold}=== EluvixOS Extension Plugins (${res.osFamily.toUpperCase()} Host) ===${cReset}\n`);
        console.log(
          `  ${cBold}${'ID'.padEnd(28)} ${'NAME'.padEnd(46)} ${'STATE'.padEnd(14)} ${'INSTALL'.padEnd(14)} PACKAGES${cReset}`
        );
        console.log(`  ${'-'.repeat(115)}`);
        for (const p of res.plugins) {
          const enabled = isPluginEnabled(p.id, state);
          const stateStr = enabled ? `${cGreen}ENABLED${cReset}` : `${cDim}DISABLED${cReset}`;
          let installStr = `${cDim}Available${cReset}`;
          if (p.bundled) {
            installStr = `${cGreen}Bundled (OS)${cReset}`;
          } else if (p.installed) {
            installStr = `${cCyan}Installed${cReset}`;
          }
          const pkgList = (p.packages || []).join(' ');
          console.log(
            `  ${p.id.padEnd(28)} ${p.name.padEnd(46)} ${stateStr.padEnd(23)} ${installStr.padEnd(23)} ${cDim}${pkgList}${cReset}`
          );
        }
        console.log('');
      } catch (err: any) {
        const extPlugins = BUILTIN_PLUGINS.filter((p) => p.category !== 'core_role');
        console.log(`\n${cCyan}${cBold}=== EluvixOS Extension Plugins (/etc/eluvixos/system.yaml) ===${cReset}\n`);
        for (const p of extPlugins) {
          const enabled = isPluginEnabled(p.id, state);
          const stateStr = enabled ? `${cGreen}ENABLED${cReset}` : `${cDim}DISABLED${cReset}`;
          console.log(`  ${p.id.padEnd(28)} ${p.name.padEnd(46)} ${stateStr}`);
        }
        console.log('');
      }
      break;
    }
    case 'enable': {
      if (!pluginId) {
        console.error(`${cRed}Usage: axonwallctl plugin enable <plugin-id>${cReset}`);
        process.exit(1);
      }
      if (CORE_ROLE_PLUGIN_IDS.has(pluginId)) {
        await setCoreRolePlugin(pluginId, true);
      } else {
        await setExtensionPlugin(pluginId, true);
      }
      break;
    }
    case 'disable': {
      if (!pluginId) {
        console.error(`${cRed}Usage: axonwallctl plugin disable <plugin-id>${cReset}`);
        process.exit(1);
      }
      if (CORE_ROLE_PLUGIN_IDS.has(pluginId)) {
        await setCoreRolePlugin(pluginId, false);
      } else {
        await setExtensionPlugin(pluginId, false);
      }
      break;
    }
    case 'install':
    case 'add': {
      if (!pluginId) {
        console.error(`${cRed}Usage: axonwallctl plugin install <plugin-id>${cReset}`);
        process.exit(1);
      }
      if (CORE_ROLE_PLUGIN_IDS.has(pluginId)) {
        console.log(`[+] Installing core role plugin '${pluginId}' via daemon...`);
        try {
          const res = await sendAgentSocketRequest<{ success: boolean; message: string; output?: string }>(
            '/v1/system/plugins/action',
            'POST',
            { pluginId, action: 'install' },
            300000
          );
          if (!res.success) {
            console.error(`${cRed}[!] ${res.message}${cReset}`);
            if (res.output) console.error(res.output);
            process.exit(1);
          }
          console.log(`${cGreen}[✓] ${res.message}${cReset}`);
        } catch (err: any) {
          console.error(`${cRed}Failed to install core role plugin:${cReset}`, err?.message || err);
          process.exit(1);
        }
        await setCoreRolePlugin(pluginId, true);
        break;
      }
      console.log(`[+] Installing plugin '${pluginId}'...`);
      try {
        const res = await sendAgentSocketRequest<{ success: boolean; message: string; output?: string }>(
          '/v1/system/plugins/action',
          'POST',
          { pluginId, action: 'install' },
          300000
        );
        if (res.success) {
          console.log(`${cGreen}[✓] ${res.message}${cReset}`);
        } else {
          console.error(`${cRed}[!] ${res.message}${cReset}`);
          if (res.output) console.error(res.output);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}Failed to install plugin:${cReset}`, err?.message || err);
        process.exit(1);
      }
      break;
    }
    case 'remove':
    case 'uninstall':
    case 'del': {
      if (!pluginId) {
        console.error(`${cRed}Usage: axonwallctl plugin remove <plugin-id>${cReset}`);
        process.exit(1);
      }
      if (CORE_ROLE_PLUGIN_IDS.has(pluginId)) {
        await setCoreRolePlugin(pluginId, false);
        break;
      }
      console.log(`[+] Removing plugin '${pluginId}'...`);
      try {
        const res = await sendAgentSocketRequest<{ success: boolean; message: string; output?: string }>(
          '/v1/system/plugins/action',
          'POST',
          { pluginId, action: 'uninstall' },
          300000
        );
        if (res.success) {
          console.log(`${cGreen}[✓] ${res.message}${cReset}`);
          let syncApply = false;
          let autoDisabledDependents: string[] = [];
          let releaseLock: (() => void) | null = null;
          try {
            releaseLock = acquireMcpLockFile(desiredStateLockPath());
            const state = cmdValidate(true);
            if (isPluginEnabled(pluginId, state)) {
              const depRes = disablePluginWithDependents(pluginId, state);
              persistDesiredStateAtomic(depRes.state);
              autoDisabledDependents = depRes.autoDisabledDependents;
              syncApply = true;
            }
          } finally {
            try { releaseLock?.(); } catch {}
          }
          if (syncApply) {
            await cmdApply(true);
            const depNote =
              autoDisabledDependents.length > 0
                ? ` (also disabled dependents: ${autoDisabledDependents.join(', ')})`
                : '';
            console.log(`${cGreen}[✓] Disabled '${pluginId}' in DesiredState${depNote}.${cReset}`);
          }
        } else {
          console.error(`${cRed}[!] ${res.message}${cReset}`);
          if (res.output) console.error(res.output);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}Failed to remove plugin:${cReset}`, err?.message || err);
        process.exit(1);
      }
      break;
    }
    case 'reconfigure':
    case 're-sync':
    case 'sync': {
      if (!pluginId) {
        console.error(`${cRed}Usage: axonwallctl plugin re-sync <plugin-id>${cReset}`);
        process.exit(1);
      }
      console.log(`[+] Re-syncing configuration for plugin '${pluginId}'...`);
      try {
        const res = await sendAgentSocketRequest<{ success: boolean; message: string }>(
          '/v1/system/plugins/action',
          'POST',
          { pluginId, action: 'reconfigure' },
          300000
        );
        if (res.success) {
          console.log(`${cGreen}[✓] ${res.message}${cReset}`);
        } else {
          console.error(`${cRed}[!] ${res.message}${cReset}`);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}Failed to re-sync plugin:${cReset}`, err?.message || err);
        process.exit(1);
      }
      break;
    }
    case 'pack':
    case 'packs': {
      const packAction = (args[1] || 'list').toLowerCase();
      const packArgs = args.slice(2);
      const offlineConfigOnly = packArgs.includes('--offline-config-only');
      const packId = packArgs.find((a) => !a.startsWith('-'));
      if (packAction === 'list' || packAction === 'ls') {
        console.log(`\n${cCyan}${cBold}=== EluvixOS Curated Starter Packs ===${cReset}\n`);
        for (const pack of PLUGIN_STARTER_PACKS) {
          console.log(`  ${cBold}${pack.id.padEnd(24)}${cReset} ${pack.name}`);
          console.log(`    ${cCyan}${pack.tagline}${cReset}`);
          console.log(`    Plugins: ${pack.pluginIds.join(', ')}\n`);
        }
        break;
      }
      if (packAction === 'install' || packAction === 'enable' || packAction === 'add') {
        const pack = packId ? findStarterPackById(packId) : undefined;
        if (!pack) {
          console.error(
            `${cRed}Usage: axonwallctl plugin pack install <pack-id> [--offline-config-only]${cReset}\nAvailable packs: ${PLUGIN_STARTER_PACKS.map((p) => p.id).join(', ')}`
          );
          process.exit(1);
        }
        const orderedPluginIds = getStarterPackPluginIdsWithDeps(pack.id);
        console.log(`[+] Installing Starter Pack '${pack.id}' (${pack.name}: ${orderedPluginIds.join(', ')})...`);
        for (const pid of orderedPluginIds) {
          const manifest = BUILTIN_PLUGINS.find((p) => p.id === pid);
          const hasPkgs = Boolean(
            manifest?.packages &&
              ((manifest.packages.debian && manifest.packages.debian.length > 0) ||
                (manifest.packages.alpine && manifest.packages.alpine.length > 0) ||
                (manifest.packages.arch && manifest.packages.arch.length > 0))
          );
          if (!hasPkgs && pid !== 'docs-portal' && pid !== 'headscale') continue;
          try {
            const res = await sendAgentSocketRequest<{ success: boolean; message: string; output?: string }>(
              '/v1/system/plugins/action',
              'POST',
              { pluginId: pid, action: 'install' },
              300000
            );
            if (!res.success) {
              console.error(`${cRed}[!] Failed installing '${pid}': ${res.message}${cReset}`);
              if (res.output) console.error(res.output);
              process.exit(1);
            }
            console.log(`${cGreen}[✓] Installed '${pid}': ${res.message}${cReset}`);
          } catch (err: any) {
            if (offlineConfigOnly) {
              console.log(
                `${cYellow}[!] Daemon offline (--offline-config-only); skipping package install for '${pid}' (${err?.message || err})${cReset}`
              );
            } else {
              console.error(
                `${cRed}[!] Cannot install OS packages for '${pid}': axonwalld is unreachable (${err?.message || err}). Start axonwalld or pass --offline-config-only to stage config without installing packages.${cReset}`
              );
              process.exit(1);
            }
          }
        }

        let releaseLock: (() => void) | null = null;
        let haDeferredReason: string | undefined;
        try {
          releaseLock = acquireMcpLockFile(desiredStateLockPath());
          const state = cmdValidate(true);
          const res = enableStarterPack(pack.id, state);
          haDeferredReason = res.haDeferredReason;
          persistDesiredStateAtomic(res.state);
        } finally {
          try { releaseLock?.(); } catch {}
        }
        await cmdApply(true);
        console.log(`${cGreen}[✓] Starter Pack '${pack.id}' enabled (${orderedPluginIds.join(', ')}).${cReset}`);
        if (haDeferredReason) {
          console.log(`${cYellow}[i] ${haDeferredReason}${cReset}`);
        }
        break;
      }
      console.error(`${cRed}Usage: axonwallctl plugin pack <list|install <pack-id> [--offline-config-only]>${cReset}`);
      process.exit(1);
    }
    case 'cache-status':
    case 'cache': {
      const cacheRoot = (process.env.AXONWALL_PLUGIN_CACHE_DIR || '/var/lib/eluvixos/plugin-cache').trim();
      console.log(`\n${cCyan}${cBold}=== EluvixOS Offline Plugin Cache (${cacheRoot}) ===${cReset}\n`);

      let anyTampered = false;
      for (const osFam of ['debian', 'alpine'] as const) {
        const osDir = path.join(cacheRoot, osFam);
        const ext = osFam === 'alpine' ? '.apk' : '.deb';
        if (!fs.existsSync(osDir) || !fs.statSync(osDir).isDirectory()) {
          console.log(`  ${osFam.padEnd(8)} : ${cDim}NOT PRESENT${cReset} (${osDir})`);
          continue;
        }

        const entries = fs.readdirSync(osDir);
        const archiveFiles = entries.filter((f) => f.endsWith(ext)).sort();
        const manifestPath = path.join(osDir, 'manifest.json');
        // R5-A-H1: a manifest-less cache is NOT pack-ready and NOT
        // verified. The old code defaulted verifiedFiles to every
        // archive on disk with badge "NO MANIFEST" and exit 0, while
        // the daemon now refuses to install from such a cache at
        // all — cache-status must say so (exit 1) instead of
        // reporting the unverified archives as verified.
        let manifestBadge = `${cRed}NOT VERIFIED${cReset} (no manifest.json — run packaging/generate-plugin-cache-manifest.sh)`;
        let verifiedFiles: string[] = [];
        if (!fs.existsSync(manifestPath)) {
          anyTampered = true;
        }

        if (fs.existsSync(manifestPath)) {
          try {
            const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
              version?: string;
              generatedAt?: string;
              files?: Array<{ filename: string; sha256: string }>;
            };
            if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
              anyTampered = true;
              manifestBadge = `${cRed}TAMPERED${cReset} (empty manifest.files)`;
              verifiedFiles = [];
            } else {
              let mismatches = 0;
              const validList: string[] = [];
              for (const entry of manifest.files) {
                const name = entry?.filename || '';
                const expectedSha = typeof entry?.sha256 === 'string' ? entry.sha256.trim().toLowerCase() : '';
                if (!name || path.basename(name) !== name || name.includes('..') || !/^[0-9a-f]{64}$/.test(expectedSha)) {
                  mismatches++;
                  continue;
                }
                const target = path.join(osDir, name);
                let st: fs.Stats | null = null;
                try {
                  st = fs.lstatSync(target);
                } catch {
                  st = null;
                }
                if (!st || !st.isFile()) {
                  mismatches++;
                  continue;
                }
                const got = crypto.createHash('sha256').update(fs.readFileSync(target)).digest('hex');
                if (got !== expectedSha) {
                  mismatches++;
                  continue;
                }
                if (name.endsWith(ext)) validList.push(name);
              }
              if (mismatches === 0) {
                manifestBadge = `${cGreen}VERIFIED${cReset} (v${manifest.version || 'unknown'}, ${manifest.files.length} manifest entries)`;
                verifiedFiles = validList;
              } else {
                anyTampered = true;
                manifestBadge = `${cRed}TAMPERED${cReset} (${mismatches} mismatch/missing entry)`;
                verifiedFiles = [];
              }
            }
          } catch (err: any) {
            anyTampered = true;
            manifestBadge = `${cRed}TAMPERED${cReset} (invalid manifest.json: ${err?.message || err})`;
            verifiedFiles = [];
          }
        }

        const matchesOfflineArchive = (pkg: string, fname: string): boolean => {
          if (osFam === 'debian') {
            return fname.startsWith(`${pkg}_`) && fname.endsWith('.deb');
          }
          const prefix = `${pkg}-`;
          if (!fname.startsWith(prefix) || !fname.endsWith('.apk')) return false;
          const rest = fname.slice(prefix.length);
          return rest.length > 0 && rest[0]! >= '0' && rest[0]! <= '9';
        };

        const satisfiedPacks: string[] = [];
        const partialPacks: string[] = [];
        for (const pack of PLUGIN_STARTER_PACKS) {
          const reqPkgs = new Set<string>();
          for (const pid of getStarterPackPluginIdsWithDeps(pack.id)) {
            const manifest = BUILTIN_PLUGINS.find((p) => p.id === pid);
            for (const pkg of manifest?.packages?.[osFam] ?? []) {
              reqPkgs.add(pkg);
            }
          }
          if (reqPkgs.size === 0) {
            satisfiedPacks.push(pack.id);
            continue;
          }
          let missingCount = 0;
          for (const pkg of reqPkgs) {
            if (!verifiedFiles.some((f) => matchesOfflineArchive(pkg, f))) {
              missingCount++;
            }
          }
          if (missingCount === 0) satisfiedPacks.push(pack.id);
          else if (missingCount < reqPkgs.size) partialPacks.push(`${pack.id} (-${missingCount})`);
        }

        console.log(`  ${osFam.padEnd(8)} : ${manifestBadge} | ${archiveFiles.length} ${ext} archives on disk`);
        console.log(
          `    Starter Packs ready : ${
            satisfiedPacks.length > 0 ? `${cGreen}${satisfiedPacks.join(', ')}${cReset}` : `${cDim}none${cReset}`
          }${partialPacks.length > 0 ? ` | Partial: ${cYellow}${partialPacks.join(', ')}${cReset}` : ''}`
        );
      }
      console.log('');
      if (anyTampered) {
        process.exit(1);
      }
      break;
    }
    default:
      console.error(`${cRed}Unknown plugin subcommand: ${subcmd}${cReset}`);
      console.log(`Usage: axonwallctl plugin <list|enable|disable|install|remove|re-sync|pack|cache-status> [plugin-id]`);
      process.exit(1);
  }
}

async function cmdZbm(args: string[]) {
  const subcmd = (args[0] || 'list').toLowerCase();

  switch (subcmd) {
    case 'list':
    case 'ls':
    case 'status': {
      try {
        const res = await sendAgentSocketRequest<any>('/v1/system/partitions', 'GET');
        const mode = res?.installMode || 'zbm';
        const modeLabel =
          mode === 'zbm'
            ? 'ZFSBootMenu Root-on-ZFS'
            : mode === 'btrfs'
              ? 'Btrfs + Snapper Root'
              : mode === 'rolling'
                ? 'Rolling Standard Linux'
                : 'Dual-Root A/B Partition';
        console.log(`\n${cCyan}${cBold}=== EluvixOS Boot Environment & Partition Status (${modeLabel}) ===${cReset}\n`);
        console.log(
          `  ${cBold}Install Mode:${cReset}   ${mode.toUpperCase()}   ${cBold}Active Root:${cReset} ${res?.activeRootDevice || res?.activeDataset || res?.activeSlot || 'root'}`
        );
        if (res?.zbmPoolName || res?.zbmPool) {
          console.log(
            `  ${cBold}ZFS Root Pool:${cReset}  ${res.zbmPoolName || res.zbmPool} (${res?.zbmPoolHealth || 'ONLINE'})`
          );
        }
        const bes: any[] = Array.isArray(res?.bootEnvironments) ? res.bootEnvironments : [];
        const snaps: any[] = Array.isArray(res?.zbmSnapshots)
          ? res.zbmSnapshots
          : bes.flatMap((be) =>
              Array.isArray(be.snapshotDetails)
                ? be.snapshotDetails
                : Array.isArray(be.snapshots)
                  ? be.snapshots.map((s: string) => ({
                      fullName: `${be.dataset}@${s}`,
                      name: s,
                      beName: be.name,
                    }))
                  : []
            );

        if (bes.length > 0) {
          console.log(`\n${cCyan}${cBold}  ZFS Boot Environments (${bes.length}):${cReset}`);
          console.log(
            `  ${cBold}${'NAME'.padEnd(28)} ${'DATASET'.padEnd(36)} ${'ACTIVE'.padEnd(10)} ${'NEXT BOOT'.padEnd(12)} ${'USED'.padEnd(10)} CREATED${cReset}`
          );
          console.log(`  ${'-'.repeat(112)}`);
          for (const be of bes) {
            const isNow = Boolean(be.activeNow ?? be.active);
            const isNext = Boolean(be.activeNext ?? be.bootfs);
            const activeStr = isNow ? `${cGreen}ACTIVE${cReset}` : `${cDim}STANDBY${cReset}`;
            const bootStr = isNext ? `${cCyan}NEXT-BOOT${cReset}` : `${cDim}-${cReset}`;
            console.log(
              `  ${String(be.name || '').padEnd(28)} ${String(be.dataset || '').padEnd(36)} ${activeStr.padEnd(19)} ${bootStr.padEnd(21)} ${String(be.usedSize || be.used || '-').padEnd(10)} ${cDim}${be.createdAt || be.creation || '-'}${cReset}`
            );
          }
        }

        if (snaps.length > 0) {
          console.log(`\n${cCyan}${cBold}  ZFS Root Snapshots (${snaps.length}):${cReset}`);
          console.log(
            `  ${cBold}${'SNAPSHOT'.padEnd(54)} ${'BOOT ENV'.padEnd(22)} ${'USED'.padEnd(10)} CREATED${cReset}`
          );
          console.log(`  ${'-'.repeat(104)}`);
          for (const snap of snaps) {
            console.log(
              `  ${String(snap.fullName || snap.name || '').padEnd(54)} ${String(snap.beName || '-').padEnd(22)} ${String(snap.usedSize || snap.used || '-').padEnd(10)} ${cDim}${snap.createdAt || snap.creation || '-'}${cReset}`
            );
          }
        }
        console.log('');
      } catch (err: any) {
        console.error(`${cRed}[✗] Failed to query ZFS Boot Environments: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    case 'snapshot':
    case 'snap':
    case 'create-snapshot': {
      let label = '';
      let beName: string | undefined;
      let newBeName: string | undefined;
      for (let i = 1; i < args.length; i++) {
        const a = args[i]!;
        if ((a === '--be' || a === '-b') && args[i + 1]) {
          beName = args[++i];
        } else if ((a === '--clone' || a === '-c') && args[i + 1]) {
          newBeName = args[++i];
        } else if ((a === '--label' || a === '-l') && args[i + 1]) {
          label = args[++i]!;
        } else if (!a.startsWith('-') && !label) {
          label = a;
        }
      }
      console.log(
        `[+] Creating ZFS Boot Environment snapshot${label ? ` (${label})` : ''}${newBeName ? ` + cloning '${newBeName}'` : ''}...`
      );
      try {
        const res = await sendAgentSocketRequest<{
          success: boolean;
          message: string;
          snapshot?: string;
          clonedBe?: string;
        }>('/v1/system/zbm', 'POST', {
          action: 'snapshot',
          beName,
          label: label || undefined,
          newBeName,
        });
        if (res.success) {
          console.log(`${cGreen}${cBold}[✓] ${res.message}${cReset}`);
        } else {
          console.error(`${cRed}[✗] ${res.message}${cReset}`);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}[✗] Snapshot creation failed: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    case 'clone': {
      const snapshot = args[1];
      const newBeName = args[2];
      if (!snapshot || !newBeName) {
        console.error(`${cRed}Usage: axonwallctl zbm clone <snapshot> <new-be-name>${cReset}`);
        process.exit(1);
      }
      console.log(`[+] Cloning snapshot '${snapshot}' into new Boot Environment '${newBeName}'...`);
      try {
        const res = await sendAgentSocketRequest<{ success: boolean; message: string }>('/v1/system/zbm', 'POST', {
          action: 'clone',
          snapshot,
          newBeName,
        });
        if (res.success) {
          console.log(`${cGreen}${cBold}[✓] ${res.message}${cReset}`);
        } else {
          console.error(`${cRed}[✗] ${res.message}${cReset}`);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}[✗] Clone failed: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    case 'activate':
    case 'boot': {
      const beName = args[1];
      if (!beName) {
        console.error(`${cRed}Usage: axonwallctl zbm activate <be-name>${cReset}`);
        process.exit(1);
      }
      console.log(`[+] Activating Boot Environment '${beName}' for next boot...`);
      try {
        const res = await sendAgentSocketRequest<{ success: boolean; message: string }>('/v1/system/zbm', 'POST', {
          action: 'activate',
          beName,
        });
        if (res.success) {
          console.log(`${cGreen}${cBold}[✓] ${res.message}${cReset}`);
        } else {
          console.error(`${cRed}[✗] ${res.message}${cReset}`);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}[✗] Failed to activate Boot Environment: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    case 'delete':
    case 'destroy':
    case 'rm': {
      const beName = args[1];
      if (!beName) {
        console.error(`${cRed}Usage: axonwallctl zbm delete <be-name>${cReset}`);
        process.exit(1);
      }
      console.log(`[+] Deleting Boot Environment '${beName}'...`);
      try {
        const res = await sendAgentSocketRequest<{ success: boolean; message: string }>('/v1/system/zbm', 'POST', {
          action: 'delete',
          beName,
        });
        if (res.success) {
          console.log(`${cGreen}${cBold}[✓] ${res.message}${cReset}`);
        } else {
          console.error(`${cRed}[✗] ${res.message}${cReset}`);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}[✗] Failed to delete Boot Environment: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    case 'delete-snapshot':
    case 'destroy-snapshot':
    case 'rm-snap': {
      const snapshot = args[1];
      if (!snapshot) {
        console.error(`${cRed}Usage: axonwallctl zbm delete-snapshot <snapshot>${cReset}`);
        process.exit(1);
      }
      console.log(`[+] Deleting ZFS snapshot '${snapshot}'...`);
      try {
        const res = await sendAgentSocketRequest<{ success: boolean; message: string }>('/v1/system/zbm', 'POST', {
          action: 'delete-snapshot',
          snapshot,
        });
        if (res.success) {
          console.log(`${cGreen}${cBold}[✓] ${res.message}${cReset}`);
        } else {
          console.error(`${cRed}[✗] ${res.message}${cReset}`);
          process.exit(1);
        }
      } catch (err: any) {
        console.error(`${cRed}[✗] Failed to delete snapshot: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    default:
      console.error(`${cRed}Unknown zbm subcommand: ${subcmd}${cReset}`);
      console.log(
        `Usage: axonwallctl zbm <list|snapshot [label] [--be <be>] [--clone <newBe>]|clone <snap> <newBe>|activate <be>|delete <be>|delete-snapshot <snap>>`
      );
      process.exit(1);
  }
}

// R4-B-M4: axonwallctl used to invoke the updater with no
// --version whenever --version was not given (bare `update`,
// `update --slot B`, `update --apt --slot B`, `update --image`),
// leaving the updater's empty-version arm reachable — the exact
// hole the round-3 D-L1 fix deliberately left open because this
// caller passed no version. The CLI now ALWAYS passes a version,
// mirroring the daemon's own convention in
// watchdog.ApplyFirmwareUpdate (empty version defaults to the
// installed version, then --version is always passed).
//
// Resolution order: explicit --version, then the daemon's
// /v1/status version, then /etc/eluvixos/version. When none of
// those yields a version, the update fails closed with
// "--version is required" instead of invoking the updater
// version-less.
//
// Design choice (documented): pass the CURRENT installed version,
// not the --resync-standby flag the round-3 SUMMARY floated. The
// flag does not exist in the updater (adding it is updater-script
// work, batch B5's area); passing an unimplemented flag would be
// silently ignored or rejected, while the installed version makes
// the updater's behavior deterministic and fail-closed in every
// mode (ZBM refuses a same-version re-update loudly via its E11
// guard; A/B re-stages the standby from the current release under
// its E1 completeness gate; rolling re-runs its apt step and
// re-stamps the version). A bare `update --apt` (no --slot, no
// --version, no --image) still returns after the package upgrade
// without touching the updater at all — apt-only means apt-only;
// the report's "apt-only falls through to the version-less call"
// holds only when combined with --slot/--image, which are now
// covered by resolution below.
function resolveUpdateTargetVersion(
  explicitVersion?: string,
  statusVersion?: string,
  fileVersion?: string
): string {
  const clean = (v: string | undefined): string => {
    if (!v) return '';
    const stripped = v.trim().replace(/^v/, '');
    if (!stripped) return '';
    // Same charset the daemon enforces before invoking the updater.
    if (!/^[0-9A-Za-z._-]+$/.test(stripped)) return '';
    return stripped;
  };
  const resolved = clean(explicitVersion) || clean(statusVersion) || clean(fileVersion);
  if (!resolved) {
    throw new Error(
      'No update version could be resolved: pass --version <ver>, or make the installed version discoverable (daemon /v1/status or /etc/eluvixos/version). Refusing to invoke the updater with no version.'
    );
  }
  return resolved;
}

function resolveInstalledVersionFromFile(): string {
  for (const candidate of Array.from(new Set([path.join(ETC_DIR, 'version'), '/etc/eluvixos/version']))) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const firstLine = fs.readFileSync(candidate, 'utf8').split('\n')[0]!.trim();
      if (firstLine) return firstLine;
    } catch {}
  }
  return '';
}

async function readDaemonVersion(): Promise<string> {
  try {
    const status = await sendAgentSocketRequest<any>('/v1/status', 'GET', undefined, 5000);
    const v = typeof status?.version === 'string' ? status.version.trim() : '';
    return v;
  } catch {
    return '';
  }
}

async function cmdUpdate(args: string[]) {
  let targetVersion = '';
  let targetSlot: 'A' | 'B' | undefined;
  let requestedPkgMgr: 'auto' | 'apt' | 'pacman' | 'apk' | null = null;
  let wantsImage = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if ((arg === '--version' || arg === '-v') && args[i + 1]) {
      targetVersion = args[++i]!;
    } else if (arg.startsWith('--version=')) {
      targetVersion = arg.slice('--version='.length);
    } else if ((arg === '--slot' || arg === '-s') && args[i + 1]) {
      const s = args[++i]!.toUpperCase();
      if (s === 'A' || s === 'B') targetSlot = s;
    } else if (arg === '--image') {
      wantsImage = true;
    } else if (arg === '--pkg-upgrade') {
      requestedPkgMgr = 'auto';
    } else if (arg === '--pacman') {
      requestedPkgMgr = 'pacman';
    } else if (arg === '--apk') {
      requestedPkgMgr = 'apk';
    } else if (arg === '--apt' || arg === '--apt-upgrade') {
      requestedPkgMgr = 'apt';
    }
  }

  let installMode: 'zbm' | 'btrfs' | 'ab' | 'rolling' = 'ab';
  for (const modePath of [path.join(ETC_DIR, 'install-mode'), path.join(CONTROLLER_DIRS.varDir, 'install-mode')]) {
    try {
      if (fs.existsSync(modePath)) {
        const raw = fs.readFileSync(modePath, 'utf8').toLowerCase();
        if (raw.includes('zbm') || raw.includes('zfs')) {
          installMode = 'zbm';
          break;
        }
        if (raw.includes('btrfs') || raw.includes('snapper')) {
          installMode = 'btrfs';
          break;
        }
        if (raw.includes('rolling')) {
          installMode = 'rolling';
          break;
        }
      }
    } catch {}
  }
  if (installMode === 'ab') {
    try {
      if (fs.existsSync('/proc/mounts')) {
        const mounts = fs.readFileSync('/proc/mounts', 'utf8');
        if (mounts.includes(' / zfs ')) {
          installMode = 'zbm';
        } else if (mounts.includes(' / btrfs ')) {
          installMode = 'btrfs';
        }
      }
    } catch {}
  }

  if (installMode === 'zbm') {
    console.log(`${cCyan}${cBold}=== EluvixOS ZFSBootMenu Root-on-ZFS System Updater ===${cReset}`);
  } else if (installMode === 'btrfs') {
    console.log(`${cCyan}${cBold}=== EluvixOS Btrfs + Snapper System Updater ===${cReset}`);
  } else if (installMode === 'rolling') {
    console.log(`${cCyan}${cBold}=== EluvixOS Rolling Standard Linux Updater ===${cReset}`);
  } else {
    console.log(`${cCyan}${cBold}=== EluvixOS Dual-Root A/B Firmware Updater ===${cReset}`);
  }

  if (requestedPkgMgr) {
    const family = detectHostOSFamily();
    const pkgMgr =
      requestedPkgMgr === 'auto'
        ? family === 'arch'
          ? 'pacman'
          : family === 'alpine'
            ? 'apk'
            : 'apt'
        : requestedPkgMgr;
    if (pkgMgr === 'pacman') {
      console.log(`[+] Running Arch Linux package upgrade (pacman -Syu --noconfirm)...`);
      const res = spawnSync('pacman', ['-Syu', '--noconfirm'], { stdio: 'inherit' });
      if (res.status !== 0) process.exit(res.status || 1);
    } else if (pkgMgr === 'apk') {
      console.log(`[+] Running Alpine Linux package upgrade (apk upgrade)...`);
      const res = spawnSync('apk', ['upgrade'], { stdio: 'inherit' });
      if (res.status !== 0) process.exit(res.status || 1);
    } else {
      console.log(`[+] Running Debian APT package upgrade (apt-get update && apt-get dist-upgrade -y)...`);
      const updateRes = spawnSync('apt-get', ['update', '-y'], {
        stdio: 'inherit',
        env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive' },
      });
      if (updateRes.status !== 0) process.exit(updateRes.status || 1);
      const upgradeRes = spawnSync(
        'apt-get',
        ['-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'dist-upgrade', '-y'],
        {
          stdio: 'inherit',
          env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive' },
        }
      );
      if (upgradeRes.status !== 0) process.exit(upgradeRes.status || 1);
    }
    if (!wantsImage && !targetVersion && !targetSlot) {
      return;
    }
  }

  const updaterPaths = ['/usr/local/bin/axonwall-update', '/usr/sbin/axonwall-update'];
  // R4-B-M4: resolve the version BEFORE any updater invocation and
  // fail closed when it cannot be resolved — the updater is never
  // called without --version from this CLI again. The daemon and
  // the version file are consulted only when no explicit --version
  // was given, so an explicit version never stalls on a down daemon.
  let resolvedVersion: string;
  try {
    resolvedVersion = targetVersion
      ? resolveUpdateTargetVersion(targetVersion)
      : resolveUpdateTargetVersion(
          undefined,
          (await readDaemonVersion()) || undefined,
          resolveInstalledVersionFromFile() || undefined
        );
  } catch (err: any) {
    console.error(`${cRed}[✗] ${err?.message || err}${cReset}`);
    process.exit(1);
  }
  for (const up of updaterPaths) {
    if (fs.existsSync(up)) {
      const cliArgs: string[] = [];
      if (installMode === 'zbm') {
        cliArgs.push('--zbm');
      } else if (installMode === 'btrfs') {
        cliArgs.push('--btrfs');
      } else if (installMode === 'rolling') {
        cliArgs.push('--rolling');
      } else if (targetSlot) {
        cliArgs.push('--slot', targetSlot);
      }
      cliArgs.push('--version', resolvedVersion);
      const res = spawnSync(up, cliArgs, { stdio: 'inherit' });
      if (res.status !== 0) {
        process.exit(res.status || 1);
      }
      return;
    }
  }

  // Fallback to daemon API
  try {
    const resp = await sendAgentSocketRequest<{ success: boolean; message: string }>(
      '/v1/system/update',
      'POST',
      {
        slot: targetSlot || 'B',
        version: resolvedVersion,
      },
      300000
    );
    if (resp.success) {
      console.log(`${cGreen}[✓] ${resp.message}${cReset}`);
    } else {
      console.error(`${cRed}[✗] ${resp.message}${cReset}`);
      process.exit(1);
    }
  } catch (err: any) {
    console.error(`${cRed}[✗] System update failed: ${err?.message || err}${cReset}`);
    process.exit(1);
  }
}

/**
 * R4-B-M1: persist the MCP master-switch settings through the
 * canonical path (atomic write + re-read verification in the lib).
 * Returns the lib result: ok:false when the canonical write failed
 * or the change did not land on re-read — callers MUST check it and
 * must not print success. Mirrors are best-effort after the
 * canonical write; failures are logged loudly by the lib.
 */
function persistMcpSettings(enabled: boolean, reason?: string): SaveMcpSettingsResult {
  const settingsObj = {
    enabled,
    ...(enabled
      ? {}
      : {
          disabledReason: reason || 'Disabled via axonwallctl',
          disabledAt: new Date().toISOString(),
          disabledBy: 'axonwallctl',
        }),
  };
  return saveMcpSettings(settingsObj);
}

async function cmdMcp(args: string[]) {
  const subcmd = (args[0] || 'status').toLowerCase();
  switch (subcmd) {
    case 'status': {
      try {
        const localStatus = getMcpServerStatus();
        let leases: any[] = [];
        try {
          const leaseRes = await sendAgentSocketRequest<any>('/v1/mcp/leases', 'GET');
          if (Array.isArray(leaseRes?.leases)) {
            leases = leaseRes.leases;
          }
        } catch {
          // Daemon may be offline in standalone mode
        }
        console.log(`\n${cCyan}${cBold}=== EluvixOS MCP Server Status ===${cReset}\n`);
        console.log(
          `  Master Switch : ${localStatus.enabled ? `${cGreen}ENABLED${cReset}` : `${cRed}DISABLED${cReset}`} ${localStatus.disabledReason ? `(${localStatus.disabledReason})` : ''}`
        );
        console.log(`  Active Leases : ${leases.length}`);
        for (const l of leases) {
          console.log(
            `    - [${l.id}] ${l.createdByKeyName || l.clientName || l.kind || 'tactical-lease'} (${l.targetSummary || l.transport || 'kernel'}) expires ${l.expiresAt}`
          );
        }
        console.log('');
      } catch (err: any) {
        console.error(`${cRed}Failed to fetch MCP status:${cReset}`, err?.message || err);
        process.exit(1);
      }
      break;
    }
    case 'enable': {
      console.log(`[+] Enabling EluvixOS MCP Server...`);
      const saved = persistMcpSettings(true);
      if (!saved.ok) {
        console.error(`${cRed}[✗] MCP Master Switch was NOT enabled: ${saved.error}${cReset}`);
        process.exit(1);
      }
      const status = getMcpServerStatus();
      console.log(
        `${cGreen}[✓] MCP Master Switch is now ${status.enabled ? 'ENABLED' : 'DISABLED'}.${cReset}`
      );
      break;
    }
    case 'disable': {
      console.log(`[+] Disabling EluvixOS MCP Server and revoking active leases...`);
      // R4-B-M1: the flush/XDP failures used to be swallowed (the
      // XDP call had a bare .catch(() => {})), so the operator was
      // told the disable landed while leases were still enforced.
      // Surface them; the settings write below is the fail-closed
      // gate — if it does not land, exit 1 instead of printing
      // success.
      try {
        const flushRes = await sendAgentSocketRequest<any>('/v1/mcp/flush', 'POST', {});
        if (flushRes?.success === false) {
          console.warn(`${cYellow}[!] Warning: daemon flush reported failure (${flushRes?.message || flushRes?.error || 'unknown'}); tactical leases may still be active.${cReset}`);
        }
      } catch (err: any) {
        console.warn(`${cYellow}[!] Warning: Could not flush active kernel MCP leases on daemon (${err?.message || 'offline'}).${cReset}`);
      }
      try {
        const xdpRes = await sendAgentSocketRequest<any>('/v1/ebpf/xdp/block', 'DELETE', { clearAll: true });
        if (xdpRes?.success === false) {
          console.warn(`${cYellow}[!] Warning: XDP fast-drop clear-all reported failure (${xdpRes?.message || xdpRes?.error || 'unknown'}); XDP blocks may still be enforced.${cReset}`);
        }
      } catch (err: any) {
        console.warn(`${cYellow}[!] Warning: Could not clear XDP fast-drop blocks on daemon (${err?.message || 'offline'}).${cReset}`);
      }
      const saved = persistMcpSettings(false, 'Disabled via axonwallctl');
      if (!saved.ok) {
        console.error(`${cRed}[✗] MCP Master Switch was NOT disabled: ${saved.error}${cReset}`);
        process.exit(1);
      }
      const status = getMcpServerStatus();
      console.log(
        `${cGreen}[✓] MCP Master Switch is now ${status.enabled ? 'ENABLED' : 'DISABLED'}.${cReset}`
      );
      break;
    }
    case 'flush': {
      console.log(`[+] Flushing all active MCP session leases...`);
      try {
        await sendAgentSocketRequest<any>('/v1/mcp/flush', 'POST', {});
        console.log(`${cGreen}[✓] All MCP leases revoked.${cReset}`);
      } catch (err: any) {
        console.error(`${cRed}[✗] Failed to flush MCP leases: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    case 'reanchor-audit': {
      console.log(`[+] Re-anchoring legacy unkeyed-SHA-256 MCP audit log to HMAC-SHA256...`);
      try {
        const res = reanchorLegacySha256AuditLog(args[1]);
        if (!res.reanchored) {
          console.log(`${cYellow}[i]${cReset} ${res.reason || 'Nothing to re-anchor.'} (${res.auditPath})`);
          break;
        }
        console.log(`${cGreen}[✓] Re-anchored ${res.legacyEntryCount} legacy entries.${cReset}`);
        console.log(`    Archived legacy log : ${res.archivedTo}`);
        console.log(`    Legacy chain valid  : ${res.legacyChainValid ? 'yes' : 'no (broken links detected offline)'}`);
        console.log(`    Legacy head hash    : ${res.legacyHeadHash}`);
        console.log(`    New checkpoint hash : ${res.checkpointEntryHash}`);
      } catch (err: any) {
        console.error(`${cRed}[✗] Failed to re-anchor MCP audit log: ${err?.message || err}${cReset}`);
        process.exit(1);
      }
      break;
    }
    default:
      console.error(`${cRed}Unknown mcp subcommand: ${subcmd}${cReset}`);
      console.log(`Usage: axonwallctl mcp <status|enable|disable|flush|reanchor-audit>`);
      process.exit(1);
  }
}

function parseBoolFlag(val: string | boolean | undefined): boolean {
  if (typeof val === 'boolean') return val;
  if (typeof val !== 'string') return false;
  const norm = val.trim().toLowerCase();
  return norm !== '' && norm !== 'false' && norm !== '0' && norm !== 'no' && norm !== 'off';
}

function parseCliArgs(args: string[], valueFlags: string[] = []): { positionals: string[]; flags: Record<string, string | boolean> } {
  const valueSet = new Set(valueFlags);
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith('--')) {
      const eqIdx = a.indexOf('=');
      if (eqIdx !== -1) {
        const key = a.slice(2, eqIdx);
        const val = a.slice(eqIdx + 1);
        if (!valueSet.has(key) && /^(true|false|0|1)$/i.test(val.trim())) {
          flags[key] = parseBoolFlag(val);
        } else {
          flags[key] = val;
        }
      } else {
        const key = a.slice(2);
        if (valueSet.has(key) && i + 1 < args.length) {
          flags[key] = args[++i]!;
        } else {
          flags[key] = true;
        }
      }
    } else if (a.startsWith('-') && a.length === 2 && valueSet.has(a.slice(1)) && i + 1 < args.length) {
      flags[a.slice(1)] = args[++i]!;
    } else {
      positionals.push(a);
    }
  }
  return { positionals, flags };
}

async function cmdNetFlow(args: string[]) {
  const { positionals, flags } = parseCliArgs(args, ['range', 'group', 'format', 'fql', 'scope', 'limit', 'minutes']);
  const sub = (positionals[0] || 'status').toLowerCase();
  const asJson = Boolean(flags.json);

  switch (sub) {
    case 'report': {
      const rangeRaw = String(flags.range || '7d').replace(/d$/i, '');
      const rangeDays = Math.max(1, Number(rangeRaw) || 7);
      const groupBy = String(flags.group || 'interface');
      const format = String(flags.format || (asJson ? 'json' : 'markdown'));
      const rep = await sendAgentSocketRequest<any>(
        `/v1/netflow/reports?rangeDays=${rangeDays}&groupBy=${encodeURIComponent(groupBy)}&format=${encodeURIComponent(format)}`,
        'GET',
      );
      if (asJson || format === 'json') {
        console.log(JSON.stringify(rep, null, 2));
      } else {
        console.log(rep?.rendered || JSON.stringify(rep, null, 2));
      }
      return;
    }

    case 'fleet-query':
    case 'query': {
      const fql = positionals.slice(1).join(' ') || String(flags.fql || '');
      const scope = sub === 'fleet-query' ? 'fleet' : String(flags.scope || 'local');
      const limit = Number(flags.limit) || 50;
      const res = await sendAgentSocketRequest<any>('/v1/netflow/query', 'POST', {
        rangeMinutes: Number(flags.minutes) || 60,
        fql,
        scope,
        limit,
        biflow: Boolean(flags.biflow),
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    default: {
      const st = await sendAgentSocketRequest<any>('/v1/netflow/status', 'GET');
      console.log(JSON.stringify(st, null, 2));
    }
  }
}

async function cmdEbpf(args: string[]) {
  const { positionals, flags } = parseCliArgs(args);
  const sub = (positionals[0] || 'overview').toLowerCase();
  const asJson = Boolean(flags.json);

  switch (sub) {
    case 'overview':
    case 'status': {
      const overview = await sendAgentSocketRequest<any>('/v1/ebpf/overview?limit=25', 'GET');
      if (asJson) {
        console.log(JSON.stringify(overview, null, 2));
        return;
      }
      const dp = overview?.dataplane || {};
      const stats = dp?.stats || {};
      const lsm = overview?.lsm || {};
      const tok = overview?.bpfTokens || {};
      const caps = tok?.capabilities || {};
      console.log(`${cCyan}${cBold}EluvixOS Ring-0 eBPF Dataplane, BPF-LSM & Linux 6.9+ BPF_TOKEN Posture${cReset}`);
      console.log(`  Kernel Release:     ${cBold}${caps.kernelRelease || os.release()}${cReset}`);
      console.log(
        `  BPF_TOKEN_CREATE:   ${
          caps.supportsBpfTokenCreate ? `${cGreen}${cBold}SUPPORTED${cReset}` : `${cYellow}UNAVAILABLE (< 6.9)${cReset}`
        } (lsm/bpf_token_create: ${Boolean(caps.supportsLsmBpfTokenCreate)}, lsm/bpf_token_cmd: ${Boolean(caps.supportsLsmBpfTokenCmd)})`,
      );
      console.log(
        `  XDP Attached Devs:  ${
          Array.isArray(dp.attachedIfaces) && dp.attachedIfaces.length > 0 ? dp.attachedIfaces.join(', ') : '(standalone/unattached)'
        }`,
      );
      console.log(
        `  XDP Verdicts:       RX=${stats.rxPackets ?? 0} pkts | PASS=${stats.xdpPass ?? 0} | DROP=${stats.xdpDrop ?? 0} | IPv4=${stats.ipv4Packets ?? 0} | IPv6=${stats.ipv6Packets ?? 0} | VLAN=${stats.vlanPackets ?? 0}`,
      );
      console.log(
        `  BPF-LSM Guard:      ${lsm.attached ? `${cGreen}ENFORCING${cReset}` : `${cYellow}UNATTACHED${cReset}`} (hooks: ${(lsm.attachedHooks || []).join(', ') || 'none'})`,
      );
      console.log(
        `  BPF_TOKEN Profiles: ${(tok.profiles || []).length} configured | ${(tok.activeMounts || []).length} delegated bpffs mounts active`,
      );
      if (overview?.nas?.arc) {
        const arc = overview.nas.arc;
        const zil = overview.nas.zil || {};
        console.log(
          `  OpenZFS ARC/ZIL:    ARC Hit Ratio=${Number(arc.hitRatioPercent ?? 0).toFixed(2)}% | Size=${Math.round((arc.sizeBytes ?? 0) / (1024 * 1024))} MiB | ZIL Commits=${zil.zilCommitCount ?? 0}`,
        );
      }
      return;
    }

    case 'tokens': {
      const tok = await sendAgentSocketRequest<any>('/v1/ebpf/tokens', 'GET');
      console.log(JSON.stringify(tok, null, 2));
      return;
    }

    case 'xdp-blocks':
    case 'blocks': {
      const blocks = await sendAgentSocketRequest<any>('/v1/ebpf/xdp/block', 'GET');
      console.log(JSON.stringify(blocks, null, 2));
      return;
    }

    case 'xdp-drop': {
      const ip = positionals[1];
      const ttl = positionals[2] ? Number(positionals[2]) : 900;
      const reason = positionals.slice(3).join(' ') || 'CLI XDP fast-drop via axonwallctl';
      if (!ip) {
        console.error(`${cRed}Usage: axonwallctl ebpf xdp-drop <ip> [ttlSeconds] [reason]${cReset}`);
        process.exit(1);
      }
      const res = await sendAgentSocketRequest<any>('/v1/ebpf/xdp/block', 'POST', {
        ip,
        ttlSeconds: ttl,
        reasonCode: 1,
        reason,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    case 'xdp-unblock': {
      const ip = positionals[1];
      if (!ip) {
        console.error(`${cRed}Usage: axonwallctl ebpf xdp-unblock <ip|cidr>${cReset}`);
        process.exit(1);
      }
      const res = await sendAgentSocketRequest<any>(`/v1/ebpf/xdp/block?ip=${encodeURIComponent(ip)}`, 'DELETE');
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    case 'syn-limit': {
      const pps = positionals[1] !== undefined ? Number(positionals[1]) : NaN;
      if (Number.isNaN(pps) || pps < 0) {
        const current = await sendAgentSocketRequest<any>('/v1/ebpf/xdp/syn-limit', 'GET');
        console.log(JSON.stringify(current, null, 2));
        return;
      }
      const res = await sendAgentSocketRequest<any>('/v1/ebpf/xdp/syn-limit', 'POST', { maxSynPps: pps });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    case 'render-k3s': {
      const preset = positionals[1] || 'network-dataplane';
      const workloadName = positionals[2] || 'ebpf-packet-inspector';
      const kind = flags.daemonset ? 'DaemonSet' : 'Pod';
      const res = await sendAgentSocketRequest<{ success: boolean; manifestYaml?: string; error?: string }>(
        '/v1/ebpf/tokens/render-k3s',
        'POST',
        {
          profileId: `k3s-${preset}`,
          profile: {
            id: `k3s-${preset}`,
            targetKind: 'k3s-pod',
            preset,
            enabled: true,
            auditViaBpfLsm: true,
          },
          workloadName,
          namespace: 'default',
          image: 'ghcr.io/cilium/cilium:v1.16.4',
          kind,
        },
      );
      if (res.manifestYaml) {
        process.stdout.write(res.manifestYaml);
      } else {
        console.error(`${cRed}Failed to render K3s BPF_TOKEN manifest: ${res.error || 'unknown error'}${cReset}`);
        process.exit(1);
      }
      return;
    }

    default:
      console.log(
        `Usage: axonwallctl ebpf <overview|tokens|xdp-blocks|xdp-drop <ip|cidr> [ttl]|xdp-unblock <ip|cidr>|syn-limit [pps]|render-k3s [preset] [name] [--daemonset]> [--json]`,
      );
      process.exit(1);
  }
}

async function cmdHarvester(args: string[]) {
  const { positionals, flags } = parseCliArgs(args, ['limit', 'tier', 'review']);
  const sub = (positionals[0] || 'status').toLowerCase();
  const asJson = Boolean(flags.json);

  switch (sub) {
    case 'status': {
      const snap = await sendAgentSocketRequest<any>('/v1/security/threat-harvester/status', 'GET');
      if (asJson) {
        console.log(JSON.stringify(snap, null, 2));
        return;
      }
      const cfg = snap?.config || {};
      const stats = snap?.stats || {};
      console.log(`${cCyan}${cBold}EluvixOS Blackbox: Extreme eBPF Threat-LLM Harvester${cReset}`);
      console.log(
        `  Opt-In State:       ${cfg.enabled ? `${cGreen}${cBold}ENABLED${cReset}` : `${cYellow}DISABLED${cReset}`} (mode=${cfg.captureMode || 'adaptive'})`,
      );
      console.log(
        `  Ring-0 eBPF Hooks:  ${snap?.bpfAttached ? `${cGreen}ATTACHED${cReset}` : `${cYellow}DETACHED${cReset}`} (${(snap?.activeHooks || []).join(', ') || 'none'})`,
      );
      console.log(
        `  Watched Ifaces:     ${(snap?.attachedInterfaces || []).join(', ') || '(none)'}`,
      );
      console.log(
        `  Capture Counters:   pkts=${stats.packetsSeen ?? 0} | tier0=${stats.tier0Events ?? 0} | tier1=${stats.tier1PayloadEvents ?? 0} | darkPorts=${stats.darkPortHits ?? 0} | memfd=${stats.memfdAlerts ?? 0} | drops=${stats.ringbufDrops ?? 0}`,
      );
      console.log(
        `  Episode Corpus:     total=${stats.totalEpisodes ?? 0} (gold=${stats.goldEpisodes ?? 0}, silver=${stats.silverEpisodes ?? 0}, benign=${stats.benignEpisodes ?? 0}, pinned=${stats.pinnedEpisodes ?? 0}, pending=${stats.pendingReview ?? 0})`,
      );
      console.log(
        `  Redaction & Spool:  redactedSecrets=${stats.redactedSecrets ?? 0} | spool=${Math.round((stats.spoolUsedBytes ?? 0) / (1024 * 1024))} MiB / ${cfg.maxSpoolGb ?? 10} GiB (${stats.zfsBacked ? 'OpenZFS zstd dataset' : 'local spool'})${stats.backpressureTripped ? ` ${cRed}[BACKPRESSURE TRIPPED]${cReset}` : ''}`,
      );
      if (snap?.bpfLoadError) {
        console.log(`  eBPF Load Notice:   ${cYellow}${snap.bpfLoadError}${cReset}`);
      }
      return;
    }

    case 'episodes': {
      const qs = new URLSearchParams();
      qs.set('limit', typeof flags.limit === 'string' ? flags.limit : '25');
      if (typeof flags.tier === 'string') qs.set('tier', flags.tier);
      if (typeof flags.review === 'string') qs.set('reviewStatus', flags.review);

      const data = await sendAgentSocketRequest<any>(`/v1/security/threat-harvester/episodes?${qs.toString()}`, 'GET');
      if (asJson) {
        console.log(JSON.stringify(data, null, 2));
        return;
      }
      const episodes: any[] = data?.episodes || [];
      console.log(`${cCyan}${cBold}Captured Causal Threat Episodes (${episodes.length} / ${data?.total ?? episodes.length})${cReset}`);
      if (episodes.length === 0) {
        console.log('  (no episodes recorded yet; run `axonwallctl harvester simulate honeypot_rce_memfd` to seed one)');
        return;
      }
      for (const ep of episodes) {
        const tierColor =
          ep.labelTier === 'gold_malicious'
            ? cRed
            : ep.labelTier === 'silver_malicious'
              ? cYellow
              : cGreen;
        console.log(
          `  ${cBold}${ep.id}${cReset} | ${tierColor}${ep.labelTier}${cReset} (${ep.reviewStatus}${ep.pinned ? ', PINNED' : ''}) | ${ep.srcIp}:${ep.srcPort} -> ${ep.dstIp}:${ep.dstPort} (${ep.protoName}) | score=${Number(ep.verdictScore ?? 0).toFixed(2)} | mitre=${(ep.mitreAttack || []).join(',') || '-'}${ep.memfdExec ? ' [MEMFD]' : ''}`,
        );
      }
      return;
    }

    case 'simulate': {
      const scenario = positionals[1] || 'honeypot_rce_memfd';
      const validScenarios = [
        'honeypot_rce_memfd',
        'dns_c2_exfil',
        'credential_stuffing_redacted',
        'benign_k3s_egress',
      ];
      if (!validScenarios.includes(scenario)) {
        console.error(`${cRed}Invalid scenario "${scenario}". Choose one of: ${validScenarios.join(', ')}${cReset}`);
        process.exit(1);
      }
      const res = await sendAgentSocketRequest<any>('/v1/security/threat-harvester/simulate', 'POST', { scenario });
      if (asJson) {
        console.log(JSON.stringify(res, null, 2));
        return;
      }
      console.log(`${cGreen}✓ Synthesized threat episode ${res?.episode?.id || ''} (${scenario})${cReset}`);
      if (res?.episode?.labelTier) {
        console.log(`  Label Tier: ${res.episode.labelTier} | MITRE: ${(res.episode.mitreAttack || []).join(', ') || 'none'} | Redactions: ${res.episode.redactionCount ?? 0}`);
      }
      return;
    }

    case 'export': {
      const raw = Boolean(flags.raw);
      const outPath = positionals[1] || 'axonwall-threat-corpus.tar.zst';
      try {
        const st = fs.lstatSync(outPath);
        if (st.isSymbolicLink() || !st.isFile()) {
          console.error(`${cRed}Refusing to write harvester export to non-regular file or symbolic link: ${outPath}${cReset}`);
          process.exit(1);
        }
      } catch (err: any) {
        if (err?.code !== 'ENOENT') {
          console.error(`${cRed}Cannot inspect harvester export target ${outPath}: ${err?.message || err}${cReset}`);
          process.exit(1);
        }
      }
      const bundle = await sendAgentSocketBuffer(
        `/v1/security/threat-harvester/export?anonymize=${raw ? 'false' : 'true'}`,
        'GET',
        60000,
      );
      writeFileNoFollow(outPath, bundle, 0o600);
      console.log(
        `${cGreen}✓ Exported ${bundle.byteLength} bytes (${raw ? 'raw un-anonymized' : 'Crypto-PAn + HMAC anonymized'}) to ${outPath}${cReset}`,
      );
      return;
    }

    case 'ship': {
      const res = await sendAgentSocketRequest<any>('/v1/security/threat-harvester/ship', 'POST', {}, 60000);
      if (asJson) {
        console.log(JSON.stringify(res, null, 2));
        return;
      }
      console.log(`${cGreen}✓ Shipped threat corpus to S3/Vault key: ${res?.objectKey || '(uploaded)'}${cReset}`);
      return;
    }

    default:
      console.log(
        `Usage: axonwallctl harvester <status|episodes [--limit=N] [--tier=T] [--review=S]|simulate [honeypot_rce_memfd|dns_c2_exfil|credential_stuffing_redacted|benign_k3s_egress]|export [out.tar.zst] [--raw]|ship> [--json]`,
      );
      process.exit(1);
  }
}

// B6 (mirrors SEC-L11 in axonwall-mcp.ts, which rejects --token on the
// command line): a ZFS passphrase must never appear in argv (visible
// in /proc, ps and shell history). Unlock reads it from stdin/TTY with
// echo disabled via --key-stdin; any command-line passphrase is
// refused in cmdNas below. The passphrase is read one line at a time
// (Enter submits on a TTY; first line wins on a pipe) and is length
// capped; echo is restored even on failure. Note: a JS string cannot
// be reliably zeroed after use, so the daemon side must also avoid
// logging the keyMaterial it receives.
function readPassphraseFromStdinTty(): string {
  const MAX_PASSPHRASE_BYTES = 4096;
  // Use tty.isatty(0) instead of accessing process.stdin, which puts fd 0
  // into O_NONBLOCK mode and causes fs.readSync(0, ...) to fail with EAGAIN.
  const isTty = tty.isatty(0);
  let inputFd = 0;
  let openedTtyFd: number | null = null;
  let echoDisabled = false;
  if (isTty) {
    try {
      openedTtyFd = fs.openSync('/dev/tty', 'r');
      inputFd = openedTtyFd;
    } catch {
      inputFd = 0;
    }
    // Disable echo on the controlling TTY so the passphrase is not
    // displayed. Fail closed if stty cannot do it.
    const res = spawnSync('stty', ['-echo'], { stdio: [inputFd, 'inherit', 'inherit'] });
    if (res.status !== 0 || res.error) {
      if (openedTtyFd !== null) {
        try { fs.closeSync(openedTtyFd); } catch {}
      }
      throw new Error('Could not disable TTY echo (stty -echo failed); refusing to read passphrase with echo enabled');
    }
    echoDisabled = true;
    try { fs.writeSync(2, 'ZFS passphrase: '); } catch {}
  }
  const sleepView = new Int32Array(new SharedArrayBuffer(4));
  try {
    const bytes: number[] = [];
    const buf = Buffer.alloc(1);
    for (;;) {
      let n: number;
      try {
        n = fs.readSync(inputFd, buf, 0, 1, null); // null position: read from the current offset
      } catch (err: any) {
        if (err?.code === 'EAGAIN' || err?.code === 'EINTR') {
          Atomics.wait(sleepView, 0, 0, 10);
          continue;
        }
        break;
      }
      if (n === 0) break;
      const b = buf[0]!;
      if (b === 0x0a) break;
      if (b === 0x0d) continue;
      bytes.push(b);
      if (bytes.length > MAX_PASSPHRASE_BYTES) {
        throw new Error('Passphrase exceeds maximum length');
      }
    }
    return Buffer.from(bytes).toString('utf-8');
  } finally {
    if (echoDisabled) {
      try { spawnSync('stty', ['echo'], { stdio: [inputFd, 'inherit', 'inherit'] }); } catch {}
      try { fs.writeSync(2, '\n'); } catch {}
    }
    if (openedTtyFd !== null) {
      try { fs.closeSync(openedTtyFd); } catch {}
    }
  }
}

async function cmdNas(args: string[]) {
  const { positionals, flags } = parseCliArgs(args);
  const sub = (positionals[0] || 'pools').toLowerCase();
  switch (sub) {
    case 'pools':
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/nas/pools', 'GET'), null, 2));
      return;
    case 'disks':
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/nas/disks', 'GET'), null, 2));
      return;
    case 'snapshots':
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/nas/snapshots', 'GET'), null, 2));
      return;
    case 'snapshot': {
      const dataset = positionals[1];
      const label = positionals[2] || '';
      if (!dataset) {
        console.error(`${cRed}Usage: axonwallctl nas snapshot <dataset> [label]${cReset}`);
        process.exit(1);
      }
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/nas/snapshots', 'POST', { dataset, label }), null, 2));
      return;
    }
    case 'rollback': {
      const snapshot = positionals[1];
      if (!snapshot) {
        console.error(`${cRed}Usage: axonwallctl nas rollback <dataset@label> [--destroy-newer]${cReset}`);
        process.exit(1);
      }
      console.log(
        JSON.stringify(
          await sendAgentSocketRequest<any>('/v1/nas/snapshots/rollback', 'POST', {
            snapshot,
            destroyNewer: Boolean(flags['destroy-newer']),
          }),
          null,
          2,
        ),
      );
      return;
    }
    case 'scrub':
    case 'trim': {
      const pool = positionals[1];
      if (!pool) {
        console.error(`${cRed}Usage: axonwallctl nas ${sub} <pool>${cReset}`);
        process.exit(1);
      }
      console.log(JSON.stringify(await sendAgentSocketRequest<any>(`/v1/nas/${sub}`, 'POST', { pool }), null, 2));
      return;
    }
    case 'checkpoint': {
      const pool = positionals[1];
      if (!pool) {
        console.error(`${cRed}Usage: axonwallctl nas checkpoint <pool> [--discard]${cReset}`);
        process.exit(1);
      }
      console.log(
        JSON.stringify(
          await sendAgentSocketRequest<any>('/v1/nas/checkpoint', 'POST', {
            pool,
            discard: Boolean(flags.discard),
          }),
          null,
          2,
        ),
      );
      return;
    }
    case 'unlock':
    case 'lock': {
      const dataset = positionals[1];
      // B6: reject any passphrase on the command line — positional,
      // --key, --passphrase or --key-material — mirroring the --token
      // rejection in axonwall-mcp.ts (SEC-L11).
      if (positionals[2] !== undefined || flags.key !== undefined || flags.passphrase !== undefined || flags['key-material'] !== undefined) {
        console.error(`${cRed}Refusing to accept a ZFS passphrase on the command line (visible in /proc, ps and shell history). Use: axonwallctl nas unlock <dataset> --key-stdin${cReset}`);
        process.exit(1);
      }
      if (!dataset) {
        console.error(`${cRed}Usage: axonwallctl nas ${sub} <dataset>${sub === 'unlock' ? ' [--key-stdin]' : ''}${cReset}`);
        process.exit(1);
      }
      let keyMaterial = '';
      if (sub === 'unlock') {
        if (!flags['key-stdin']) {
          console.error(`${cRed}Refusing to unlock without --key-stdin: supply the passphrase on stdin (TTY echo disabled) instead of the command line.${cReset}`);
          process.exit(1);
        }
        try {
          keyMaterial = readPassphraseFromStdinTty();
        } catch (err: any) {
          console.error(`${cRed}Failed to read passphrase: ${err?.message || err}${cReset}`);
          process.exit(1);
        }
        if (!keyMaterial) {
          console.error(`${cRed}No passphrase supplied on stdin.${cReset}`);
          process.exit(1);
        }
      }
      console.log(
        JSON.stringify(
          await sendAgentSocketRequest<any>('/v1/nas/encryption', 'POST', {
            dataset,
            action: sub === 'unlock' ? 'load-key' : 'unload-key',
            keyMaterial,
          }),
          null,
          2,
        ),
      );
      return;
    }
    case 'smart': {
      const device = positionals[1];
      const testType = positionals[2] || 'short';
      if (!device) {
        console.error(`${cRed}Usage: axonwallctl nas smart </dev/sdX|/dev/nvmeXnY> [short|long]${cReset}`);
        process.exit(1);
      }
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/nas/smart-test', 'POST', { device, testType }), null, 2));
      return;
    }
    case 'cloudsync': {
      const taskName = positionals[1];
      if (!taskName) {
        console.error(`${cRed}Usage: axonwallctl nas cloudsync <taskName>${cReset}`);
        process.exit(1);
      }
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/nas/cloudsync', 'POST', { taskName }, 120_000), null, 2));
      return;
    }
    default:
      console.log(
        `Usage: axonwallctl nas <pools|disks|snapshots|snapshot <ds> [label]|rollback <snap>|scrub <pool>|trim <pool>|checkpoint <pool> [--discard]|unlock <ds> [--key-stdin]|lock <ds>|smart <dev> [short|long]|cloudsync <task>>`,
      );
      process.exit(1);
  }
}

async function enforceVirtAntiLockout(
  targetId: number,
  actionLabel: string,
  safetyAction: 'stop' | 'pause' | 'reboot' | 'rollback' | 'restore' | 'live_migrate',
  force: boolean,
  workloadType: 'vm' | 'lxc' = 'vm',
): Promise<void> {
  let workloadName: string | undefined;
  try {
    if (workloadType === 'vm') {
      const vmsRes = await sendAgentSocketRequest<any>('/v1/virt/vms', 'GET');
      workloadName = Array.isArray(vmsRes?.vms)
        ? vmsRes.vms.find((v: any) => Number(v.vmid) === targetId)?.name
        : undefined;
    } else {
      const ctsRes = await sendAgentSocketRequest<any>('/v1/virt/containers', 'GET');
      workloadName = Array.isArray(ctsRes?.containers)
        ? ctsRes.containers.find((c: any) => Number(c.ctid) === targetId)?.hostname ||
          ctsRes.containers.find((c: any) => Number(c.ctid) === targetId)?.name
        : undefined;
    }
  } catch {
    // Name unresolvable: validateVirtWorkloadSafety fails closed on unresolvable names.
  }
  let hostedEdgeEnabled: boolean | undefined;
  try {
    for (const candidate of [STATE_JSON_PATH, path.join(ETC_DIR, 'state.json')]) {
      if (fs.existsSync(candidate)) {
        const parsed = DesiredStateSchema.safeParse(JSON.parse(fs.readFileSync(candidate, 'utf8')));
        if (parsed.success) {
          hostedEdgeEnabled = parsed.data.hostedEdge?.enabled;
          break;
        }
      }
    }
  } catch {
    // Best effort: name-pattern guard still applies.
  }
  const safetyCheck = validateVirtWorkloadSafety(
    workloadName,
    safetyAction,
    hostedEdgeEnabled,
    workloadType === 'vm' ? targetId : undefined,
  );
  if (!safetyCheck.valid && !force) {
    console.error(`${cRed}[✗] ${safetyCheck.reason || 'Virtualization action blocked by anti-lockout guard'}${cReset}`);
    console.error(`${cYellow}Re-run with --force if you really mean to ${actionLabel} ${workloadType.toUpperCase()} #${targetId}.${cReset}`);
    process.exit(1);
  }
  if (!safetyCheck.valid && force) {
    console.error(`${cYellow}[!] Overriding anti-lockout guard with --force: ${safetyCheck.reason || ''}${cReset}`);
  }
}

async function cmdVirt(args: string[]) {
  const { positionals, flags } = parseCliArgs(args);
  const sub = (positionals[0] || 'list').toLowerCase();
  switch (sub) {
    case 'list': {
      const [vms, cts] = await Promise.all([
        sendAgentSocketRequest<any>('/v1/virt/vms', 'GET'),
        sendAgentSocketRequest<any>('/v1/virt/containers', 'GET'),
      ]);
      console.log(JSON.stringify({ vms: vms?.vms || [], containers: cts?.containers || [] }, null, 2));
      return;
    }
    case 'start':
    case 'stop':
    case 'reset':
    case 'pause':
    case 'resume': {
      const vmid = Number(positionals[1]);
      if (!vmid) {
        console.error(`${cRed}Usage: axonwallctl virt ${sub} <vmid> [--force]${cReset}`);
        process.exit(1);
      }
      const guardedVirtMap: Record<string, 'stop' | 'pause' | 'reboot' | 'rollback' | 'restore' | 'live_migrate'> = {
        stop: 'stop',
        pause: 'pause',
        reset: 'reboot',
        rollback: 'rollback',
        restore: 'restore',
        migrate: 'live_migrate',
      };
      const safetyAction = guardedVirtMap[sub];
      const force = parseBoolFlag(flags.force);
      if (safetyAction) {
        await enforceVirtAntiLockout(vmid, sub, safetyAction, force, 'vm');
      }
      console.log(
        JSON.stringify(
          await sendAgentSocketRequest<any>('/v1/virt/vms', 'POST', {
            action: sub,
            vmid,
            force,
          }),
          null,
          2,
        ),
      );
      return;
    }
    case 'clone': {
      const sourceVmid = Number(positionals[1]);
      const newVmid = Number(positionals[2]);
      const newName = positionals[3] || '';
      if (!sourceVmid || !newVmid) {
        console.error(`${cRed}Usage: axonwallctl virt clone <sourceVmid> <newVmid> [newName] [--full]${cReset}`);
        process.exit(1);
      }
      console.log(
        JSON.stringify(
          await sendAgentSocketRequest<any>('/v1/virt/clone', 'POST', {
            sourceVmid,
            newVmid,
            newName,
            linked: !Boolean(flags.full),
          }, 120_000),
          null,
          2,
        ),
      );
      return;
    }
    case 'snapshot':
    case 'rollback': {
      const rawType = (positionals[1] || '').toLowerCase();
      if (rawType !== 'vm' && rawType !== 'lxc') {
        console.error(`${cRed}Usage: axonwallctl virt ${sub} <vm|lxc> <id> <label> [--force]${cReset}`);
        process.exit(1);
      }
      const targetType = rawType;
      const targetId = Number(positionals[2]);
      const label = positionals[3] || '';
      if (!targetId || (sub === 'rollback' && !label)) {
        console.error(`${cRed}Usage: axonwallctl virt ${sub} <vm|lxc> <id> <label> [--force]${cReset}`);
        process.exit(1);
      }
      const force = parseBoolFlag(flags.force);
      if (sub === 'rollback') {
        await enforceVirtAntiLockout(targetId, 'rollback', 'rollback', force, targetType);
      }
      console.log(
        JSON.stringify(
          await sendAgentSocketRequest<any>('/v1/virt/snapshots', 'POST', {
            action: sub === 'snapshot' ? 'create' : 'rollback',
            targetType,
            targetId,
            label,
            force,
          }),
          null,
          2,
        ),
      );
      return;
    }
    case 'migrate': {
      const vmid = Number(positionals[1]);
      const targetPeerIp = positionals[2] || '';
      if (!vmid || !targetPeerIp) {
        console.error(`${cRed}Usage: axonwallctl virt migrate <vmid> <targetPeerIp> [--force]${cReset}`);
        process.exit(1);
      }
      const force = parseBoolFlag(flags.force);
      await enforceVirtAntiLockout(vmid, 'migrate', 'live_migrate', force, 'vm');
      console.log(
        JSON.stringify(await sendAgentSocketRequest<any>('/v1/virt/migrate', 'POST', { vmid, targetPeerIp, force }, 120_000), null, 2),
      );
      return;
    }
    case 'migrate-runtime': {
      const vmid = Number(positionals[1]);
      const toRaw = String(flags.to || positionals[2] || '').toLowerCase();
      if (!vmid || (toRaw !== 'libvirt' && toRaw !== 'native')) {
        console.error(
          `${cRed}Usage: axonwallctl virt migrate-runtime <vmid> --to <libvirt|native> [--dry-run] [--no-restart]${cReset}`,
        );
        process.exit(1);
      }
      const targetRuntime = toRaw as 'libvirt' | 'native';
      const dryRun = parseBoolFlag(flags['dry-run']);
      const restart = !parseBoolFlag(flags['no-restart']);
      const state = cmdValidate(true);
      const isHostedEdge = vmid === HOSTED_EDGE_VMID && Boolean(state.hostedEdge?.enabled);
      const vm = (state.virt?.vms ?? []).find((v) => v.vmid === vmid);
      if (!vm && !isHostedEdge) {
        console.error(`${cRed}VM ${vmid} not found in /etc/eluvixos/virt.yaml.${cReset}`);
        process.exit(1);
      }

      const eligibility = vm
        ? checkLibvirtMigrationEligibility(vm, {
            targetRuntime,
            libvirtPluginEnabled: isPluginEnabled('libvirt', state),
          })
        : {
            eligible: targetRuntime === 'native' || isPluginEnabled('libvirt', state),
            blockers:
              targetRuntime === 'libvirt' && !isPluginEnabled('libvirt', state)
                ? ["Extension plugin 'libvirt' is not enabled."]
                : [],
            warnings: [
              'Migrating Hosted Edge VM 100 will briefly restart the edge gateway; ensure out-of-band or cellular access is available.',
            ],
          };
      if (dryRun) {
        console.log(
          JSON.stringify(
            {
              dryRun: true,
              vmid,
              from: vm ? vm.runtime || 'native' : state.hostedEdge?.runtime || 'native',
              to: targetRuntime,
              ...eligibility,
            },
            null,
            2,
          ),
        );
        if (!eligibility.eligible) process.exit(1);
        return;
      }
      if (!eligibility.eligible) {
        console.error(`${cRed}Migration blocked: ${eligibility.blockers.join('; ')}${cReset}`);
        process.exit(1);
      }

      const daemonRes = await sendAgentSocketRequest<any>(
        '/v1/virt/migrate-runtime',
        'POST',
        { vmid, targetRuntime, restart },
        120_000,
      );

      let releaseLock: (() => void) | null = null;
      try {
        releaseLock = acquireMcpLockFile(desiredStateLockPath());
        const latest = cmdValidate(true);
        if (isHostedEdge && latest.hostedEdge) {
          latest.hostedEdge = { ...latest.hostedEdge, runtime: targetRuntime };
          persistDesiredStateAtomic(latest);
        } else if (latest.virt?.vms) {
          latest.virt.vms = latest.virt.vms.map((v) =>
            v.vmid === vmid ? { ...v, runtime: targetRuntime } : v,
          );
          persistDesiredStateAtomic(latest);
        }
      } finally {
        try {
          releaseLock?.();
        } catch {}
      }

      console.log(JSON.stringify(daemonRes, null, 2));
      return;
    }
    case 'qga': {
      const vmid = Number(positionals[1]);
      if (!vmid) {
        console.error(`${cRed}Usage: axonwallctl virt qga <vmid>${cReset}`);
        process.exit(1);
      }
      console.log(JSON.stringify(await sendAgentSocketRequest<any>(`/v1/virt/qga?vmid=${vmid}`, 'GET'), null, 2));
      return;
    }
    case 'libvirt-xml': {
      const vmid = Number(positionals[1] || '0');
      const url = vmid > 0 ? `/v1/virt/libvirt-xml?vmid=${vmid}` : '/v1/virt/libvirt-xml';
      const res = await sendAgentSocketRequest<any>(url, 'GET');
      if (typeof res?.libvirtXml === 'string') {
        process.stdout.write(res.libvirtXml);
      } else {
        console.log(JSON.stringify(res, null, 2));
      }
      return;
    }
    case 'backups':
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/virt/backups', 'GET'), null, 2));
      return;
    case 'restore': {
      const archiveName = positionals[1] || '';
      const rawType = (positionals[2] || '').toLowerCase();
      const targetId = Number(positionals[3]);
      if (!archiveName || (rawType !== 'vm' && rawType !== 'lxc') || !targetId) {
        console.error(`${cRed}Usage: axonwallctl virt restore <archive.vma.zst> <vm|lxc> <id> [--force]${cReset}`);
        process.exit(1);
      }
      const targetType = rawType;
      const force = parseBoolFlag(flags.force);
      await enforceVirtAntiLockout(targetId, 'restore', 'restore', force, targetType);
      console.log(
        JSON.stringify(
          await sendAgentSocketRequest<any>('/v1/virt/backups', 'POST', {
            action: 'restore',
            archiveName,
            targetType,
            targetId,
            force,
          }, 120_000),
          null,
          2,
        ),
      );
      return;
    }
    default:
      console.log(
        `Usage: axonwallctl virt <list|start <vmid>|stop <vmid>|clone <src> <dst> [name] [--full]|snapshot <vm|lxc> <id> [label]|rollback <vm|lxc> <id> <label>|migrate <vmid> <peerIp>|qga <vmid>|libvirt-xml [vmid]|backups|restore <archive> <vm|lxc> <id>>`,
      );
      process.exit(1);
  }
}

async function cmdK3s(args: string[]) {
  const sub = (args[0] || 'status').toLowerCase();
  switch (sub) {
    case 'status':
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/k3s/status', 'GET'), null, 2));
      return;
    case 'etcd-snapshots':
      console.log(JSON.stringify(await sendAgentSocketRequest<any>('/v1/k3s/etcd-snapshots', 'GET'), null, 2));
      return;
    case 'etcd-save': {
      const name = args[1] || '';
      console.log(
        JSON.stringify(await sendAgentSocketRequest<any>('/v1/k3s/etcd-snapshots', 'POST', { action: 'save', name }, 120_000), null, 2),
      );
      return;
    }
    case 'etcd-restore': {
      const name = args[1] || '';
      if (!name) {
        console.error(`${cRed}Usage: axonwallctl k3s etcd-restore <snapshotName>${cReset}`);
        process.exit(1);
      }
      console.log(
        JSON.stringify(await sendAgentSocketRequest<any>('/v1/k3s/etcd-snapshots', 'POST', { action: 'restore', name }, 120_000), null, 2),
      );
      return;
    }
    case 'pair': {
      const { flags } = parseCliArgs(args.slice(1), ['preset', 'ttl']);
      const preset = typeof flags.preset === 'string' ? flags.preset.trim() : 'worker-storage';
      if (!['worker-storage', 'worker-compute', 'ha-server'].includes(preset)) {
        console.error(`${cRed}Invalid --preset '${preset}'. Expected: worker-storage | worker-compute | ha-server${cReset}`);
        process.exit(1);
      }
      let ttlSeconds = 600;
      if (typeof flags.ttl === 'string') {
        const parsed = Number.parseInt(flags.ttl, 10);
        if (!Number.isFinite(parsed) || parsed <= 0) {
          console.error(`${cRed}Invalid --ttl '${flags.ttl}'. Expected positive integer seconds (300..1800).${cReset}`);
          process.exit(1);
        }
        ttlSeconds = parsed;
      }
      const jsonOut = Boolean(flags.json);
      const watch = Boolean(flags.watch);
      const body: Record<string, unknown> = {
        preset,
        ttlSeconds,
        allowRemoteSource: Boolean(flags['allow-remote']),
        propagateAdminSshKeys: !Boolean(flags['no-ssh-keys']),
        configureRegistryMirror: !Boolean(flags['no-registry-mirror']),
        requestedBy: process.env.USER || 'axonwallctl',
      };

      const created = await sendAgentSocketRequest<{ success?: boolean; session: any }>(
        '/v1/k3s/pair/sessions',
        'POST',
        body,
      );
      const session = created?.session ?? created;
      if (jsonOut && !watch) {
        console.log(JSON.stringify(session, null, 2));
        return;
      }
      if (!jsonOut) {
        console.log(`${cBold}${cCyan}K3s 6-Digit Node Pairing Session Created${cReset}`);
        console.log(`  Session ID : ${session.id}`);
        console.log(`  Code       : ${cBold}${cGreen}${session.code}${cReset}`);
        console.log(`  Preset     : ${session.preset} (role: ${session.role})`);
        console.log(`  Expires At : ${session.expiresAt} (${session.ttlRemainingSeconds}s)`);
        console.log(`  Server URL : ${session.serverUrl}`);
        if (session.tlsSas) {
          console.log(`  TLS SAS    : ${cYellow}${session.tlsSas}${cReset}`);
        }
        if (Array.isArray(session.tlsFingerprints) && session.tlsFingerprints.length > 0) {
          console.log(`  TLS SHA256 : ${session.tlsFingerprints[0]}`);
        }
        console.log(`  Labels     : ${(session.nodeLabels || []).join(', ') || '(none)'}`);
        console.log(`  Revoke     : axonwallctl k3s pair-revoke ${session.id}`);
      } else {
        console.log(JSON.stringify(session));
      }

      if (watch) {
        let lastStatus = String(session.status || 'pending');
        const terminal = new Set(['joined', 'burned', 'revoked', 'expired']);
        while (!terminal.has(lastStatus)) {
          await new Promise((r) => setTimeout(r, 2000));
          const res = await sendAgentSocketRequest<{ session: any }>(
            `/v1/k3s/pair/sessions?id=${encodeURIComponent(String(session.id))}`,
            'GET',
          );
          const cur = res?.session;
          if (!cur) break;
          if (cur.status !== lastStatus) {
            lastStatus = String(cur.status);
            if (jsonOut) {
              console.log(JSON.stringify(cur));
            } else {
              const extra =
                cur.joinedNodeName
                  ? ` (node: ${cur.joinedNodeName})`
                  : cur.redeemedByIp
                    ? ` (from ${cur.redeemedByHostname || 'node'} @ ${cur.redeemedByIp})`
                    : '';
              console.log(`${cDim}[${new Date().toISOString()}]${cReset} status -> ${cBold}${lastStatus}${cReset}${extra}`);
            }
          }
        }
      }
      return;
    }
    case 'pair-revoke':
    case 'revoke': {
      const { positionals, flags } = parseCliArgs(args.slice(1));
      const id = positionals[0] || '';
      if (!id) {
        console.error(`${cRed}Usage: axonwallctl k3s pair-revoke <sessionId> [--json]${cReset}`);
        process.exit(1);
      }
      const res = await sendAgentSocketRequest<{ success?: boolean; session: any }>(
        `/v1/k3s/pair/sessions?id=${encodeURIComponent(id)}`,
        'DELETE',
      );
      if (flags.json) {
        console.log(JSON.stringify(res?.session ?? res, null, 2));
      } else {
        const s = res?.session ?? res;
        console.log(`${cGreen}Revoked pairing session ${s.id} (status: ${s.status})${cReset}`);
      }
      return;
    }
    case 'pair-list': {
      const { flags } = parseCliArgs(args.slice(1));
      const res = await sendAgentSocketRequest<{ sessions: any[] }>('/v1/k3s/pair/sessions', 'GET');
      if (flags.json) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        const list = res?.sessions || [];
        if (list.length === 0) {
          console.log('No K3s pairing sessions.');
          return;
        }
        for (const s of list) {
          console.log(`${s.id}  ${s.status}  preset=${s.preset}  ttl=${s.ttlRemainingSeconds}s  node=${s.joinedNodeName || s.redeemedByIp || '-'}`);
        }
      }
      return;
    }
    default:
      console.log(
        `Usage: axonwallctl k3s <status|etcd-snapshots|etcd-save [name]|etcd-restore <name>|pair [--preset <worker-storage|worker-compute|ha-server>] [--ttl <sec>] [--allow-remote] [--no-ssh-keys] [--no-registry-mirror] [--watch] [--json]|pair-revoke <id>|pair-list>`,
      );
      process.exit(1);
  }
}

async function cmdImport(args: string[]) {
  const { positionals, flags } = parseCliArgs(args, ['vendor', 'from', 'format']);
  const filePath = positionals[0];
  if (!filePath || !fs.existsSync(filePath)) {
    console.error(
      `${cRed}Usage: eluvixctl import <config-file> [--vendor|--from <proxmox|truenas|opnsense|pfsense|vyos|mikrotik|cisco|iptables|firewalld>] [--dry-run] [--format json] [--stage] [--apply]${cReset}`,
    );
    process.exit(1);
  }
  const forcedVendor = (typeof flags.from === 'string'
    ? flags.from
    : typeof flags.vendor === 'string'
      ? flags.vendor
      : undefined) as FirewallVendor | undefined;
  const format = typeof flags.format === 'string' ? flags.format.toLowerCase() : 'text';
  const doDryRun = Boolean(flags['dry-run']);
  const doApply = Boolean(flags.apply);
  if (doDryRun && doApply) {
    console.error(`${cRed}Error: --dry-run cannot be combined with --apply.${cReset}`);
    process.exit(1);
  }
  const doStage = !doDryRun && (Boolean(flags.stage) || doApply);

  const lowerFile = filePath.toLowerCase();
  const isTruenasArchive =
    lowerFile.endsWith('.tar') || lowerFile.endsWith('.tar.gz') || lowerFile.endsWith('.tgz');
  const report =
    forcedVendor === 'truenas' && (isTruenasArchive || isSqliteFile(filePath))
      ? importTruenasSqliteFile(filePath)
      : importFirewallConfig(fs.readFileSync(filePath, 'utf8'), forcedVendor);

  if (format === 'json' && !doStage) {
    console.log(
      JSON.stringify(
        {
          success: report.success,
          vendor: report.vendor,
          version: report.version,
          sourceFormat: report.sourceFormat,
          dryRun: true,
          interfacesCount: report.interfacesCount,
          vlansCount: report.vlansCount,
          aliasesCount: report.aliasesCount,
          rulesCount: report.rulesCount,
          natRulesCount: report.natRulesCount,
          dhcpSubnetsCount: report.dhcpSubnetsCount,
          dnsOverridesCount: report.dnsOverridesCount,
          routesCount: report.routesCount,
          vmsCount: report.vmsCount ?? 0,
          containersCount: report.containersCount ?? 0,
          zfsPoolsCount: report.zfsPoolsCount ?? 0,
          datasetsCount: report.datasetsCount ?? 0,
          sharesCount: report.sharesCount ?? 0,
          warnings: report.warnings,
          reviewItems: report.reviewItems ?? [],
          desiredState: report.state,
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(`${cCyan}${cBold}=== EluvixOS Competitor Configuration Import (${report.vendor.toUpperCase()}) ===${cReset}`);
  console.log(
    `  Interfaces: ${report.interfacesCount} | VLANs: ${report.vlansCount} | Aliases: ${report.aliasesCount} | Rules: ${report.rulesCount} | NAT: ${report.natRulesCount}`,
  );
  console.log(
    `  KVM VMs:    ${report.vmsCount ?? 0} | LXC Containers: ${report.containersCount ?? 0} | ZFS Pools: ${report.zfsPoolsCount ?? 0} | Datasets: ${report.datasetsCount ?? 0} | Shares: ${report.sharesCount ?? 0}`,
  );
  if (report.warnings.length > 0) {
    console.log(`  ${cYellow}Warnings (${report.warnings.length}):${cReset}`);
    for (const w of report.warnings.slice(0, 8)) {
      console.log(`    - ${w}`);
    }
  }
  if ((report.reviewItems?.length ?? 0) > 0) {
    console.log(`  ${cCyan}Review Items:${cReset} ${report.reviewItems!.length}`);
  }

  if (doStage) {
    let releaseLock: (() => void) | null = null;
    // B-M4: the stage used to swallow every write error (`catch {}`)
    // and print the staged-success line unconditionally, after which
    // --apply compiled the PREVIOUS on-disk state as if it were the
    // import. Track whether anything actually landed; a stage that
    // lands nowhere fails (exit 1) and never applies.
    let stagedOk = false;
    const stageFailures: string[] = [];
    try {
      releaseLock = acquireMcpLockFile(desiredStateLockPath());
      const active = cmdValidate(true);
      const merged = mergeFirewallConfigs(active, report.state);
      const yamlFiles = serializeDesiredStateToYamlFiles(merged);
      const serializedJson = JSON.stringify(merged, null, 2);
      for (const dir of [ETC_DIR, PERSIST_YAML_DIR]) {
        try {
          fs.mkdirSync(path.join(dir, 'conf.d'), { recursive: true, mode: 0o775 });
          for (const [fn, content] of Object.entries(yamlFiles)) {
            fs.writeFileSync(path.join(dir, fn), content, { mode: 0o660 });
          }
          fs.writeFileSync(path.join(dir, 'state.json'), serializedJson, { mode: 0o660 });
          stagedOk = true;
        } catch {
          stageFailures.push(dir);
        }
      }
      try {
        fs.writeFileSync(STATE_JSON_PATH, serializedJson, { mode: 0o660 });
        stagedOk = true;
      } catch {
        stageFailures.push(STATE_JSON_PATH);
      }
      fixSharedConfigOwnership();
      if (!stagedOk) {
        console.error(`${cRed}[✗] Failed to stage imported ${report.vendor} configuration to disk (${stageFailures.join(', ')}); nothing was staged and --apply will not run.${cReset}`);
      } else {
        if (stageFailures.length > 0) {
          console.log(`${cYellow}[!] Staged imported configuration, but ${stageFailures.length} target(s) failed to write (${stageFailures.join(', ')}); the staged copy may be incomplete.${cReset}`);
        }
        console.log(`${cGreen}[✓] Staged imported ${report.vendor} configuration into /etc/eluvixos/*.yaml.${cReset}`);
      }
    } finally {
      releaseLock?.();
    }
    if (!stagedOk) {
      process.exit(1);
    }
    if (doApply) {
      await cmdApply(true);
    }
  } else {
    console.log(`\n${cDim}Dry-run complete. Re-run with --stage to write to /etc/eluvixos/*.yaml or --apply to compile and apply live.${cReset}`);
  }
}

async function cmdKubeconfig(args: string[]) {
  const devScriptPath = resolveExplicitNonRootDevPath('scripts/update-kubeconfig.sh');
  const scriptCandidates = [
    '/usr/local/bin/axonwall-kubeconfig',
    '/opt/eluvixos/scripts/update-kubeconfig.sh',
    devScriptPath || '',
  ].filter(Boolean);
  const scriptPath = scriptCandidates.find((p) => fs.existsSync(p));
  if (scriptPath) {
    const res = spawnSync(scriptPath, args, { stdio: 'inherit' });
    process.exit(res.status ?? 0);
  }
  console.error(`${cRed}Error: axonwall-kubeconfig script not found on system.${cReset}`);
  process.exit(1);
}

function cmdCompletion(args: string[]) {
  const shell = (args[0] || 'zsh').toLowerCase();
  const pluginIds = BUILTIN_PLUGINS.map((p) => p.id).join(' ');
  const sections = AXONWALL_YAML_DOMAINS.map((d) => d.filename.replace(/\.ya?ml$/, '')).join(' ');

  if (shell === 'zsh') {
    const omzPlugin = '/usr/share/oh-my-zsh/plugins/axonwall/axonwall.plugin.zsh';
    if (fs.existsSync(omzPlugin)) {
      console.log(fs.readFileSync(omzPlugin, 'utf8'));
      return;
    }
    console.log(`#compdef axonwallctl ctl
_axonwallctl() {
  local -a commands
  commands=(
    'status:Show status of /etc/eluvixos/*.yaml files and daemon connectivity'
    'validate:Validate all /etc/eluvixos/*.yaml files against Zod schemas'
    'diff:Show uncommitted YAML changes and preview compiled nftables ruleset'
    'apply:Compile and apply /etc/eluvixos/*.yaml'
    'confirm:Confirm pending configuration commit and disarm auto-rollback'
    'rollback:Abort pending commit and revert to last-known-good configuration'
    'reload:Reload all services and Web GUI state from /etc/eluvixos/*.yaml'
    'zbm:Manage ZFSBootMenu Boot Environments and arbitrary ZFS root snapshots'
    'be:Alias for zbm — manage ZFS Boot Environments'
    'update:Update EluvixOS packages in-place or flash standby A/B slot'
    'plugin:Manage core appliance roles and extension plugins'
    'ebpf:Inspect Ring-0 XDP dataplane, BPF-LSM guard, and Linux 6.9+ BPF_TOKEN delegations'
    'mcp:Manage EluvixOS MCP server master switch and leases'
    'cloudinit:Reconcile or export cloud-init (#cloud-config) user-data'
    'edit:Open /etc/eluvixos/<section>.yaml in \$EDITOR, validate, and apply'
    'export:Output complete unified configuration as a single YAML document'
    'completion:Generate shell completion script (zsh, bash)'
    'help:Display help information'
  )
  _describe -t commands 'axonwallctl command' commands
}
compdef _axonwallctl axonwallctl ctl`);
  } else if (shell === 'bash') {
    console.log(`# bash completion for axonwallctl
_axonwallctl_completions() {
  local cur prev words cword
  cur="\${COMP_WORDS[COMP_CWORD]}"
  prev="\${COMP_WORDS[COMP_CWORD-1]}"
  case "\${prev}" in
    axonwallctl|ctl)
      COMPREPLY=( $(compgen -W "status validate diff apply confirm rollback reload zbm be update plugin ebpf mcp cloudinit edit export completion help" -- "\${cur}") )
      return 0
      ;;
    ebpf)
      COMPREPLY=( $(compgen -W "overview tokens xdp-blocks xdp-drop xdp-unblock render-k3s" -- "\${cur}") )
      return 0
      ;;
    edit)
      COMPREPLY=( $(compgen -W "${sections}" -- "\${cur}") )
      return 0
      ;;
    zbm|be|bootenv)
      COMPREPLY=( $(compgen -W "list snapshot clone activate delete delete-snapshot" -- "\${cur}") )
      return 0
      ;;
    plugin|plugins)
      COMPREPLY=( $(compgen -W "list enable disable install remove re-sync pack" -- "\${cur}") )
      return 0
      ;;
    pack|packs)
      COMPREPLY=( $(compgen -W "list install" -- "\${cur}") )
      return 0
      ;;
    enable|disable|install|remove|re-sync)
      COMPREPLY=( $(compgen -W "${pluginIds}" -- "\${cur}") )
      return 0
      ;;
    mcp)
      COMPREPLY=( $(compgen -W "status enable disable flush" -- "\${cur}") )
      return 0
      ;;
  esac
}
complete -F _axonwallctl_completions axonwallctl ctl`);
  } else {
    console.error(`${cRed}Unsupported shell '${shell}'. Supported shells: zsh, bash${cReset}`);
    process.exit(1);
  }
}

function parseKernelConfigLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of raw.split('\n')) {
    const line = rawLine.trim();
    if (line.startsWith('# CONFIG_') && line.endsWith(' is not set')) {
      const sym = line.slice(2, line.length - ' is not set'.length).trim();
      out[sym] = 'n';
    } else if (line.startsWith('CONFIG_')) {
      const eq = line.indexOf('=');
      if (eq > 0) {
        out[line.slice(0, eq)] = line.slice(eq + 1).replace(/^"|"$/g, '');
      }
    }
  }
  return out;
}

function collectLocalKernelStudioFallback(): {
  hardware: DetectedHardwareProfile;
  runningConfig: Record<string, string>;
  configSource: string;
  posture?: LiveAuditPosture;
} {
  const release = os.release();
  const rawArch = os.arch() === 'x64' ? 'amd64' : os.arch();
  const cpuRaw = fs.existsSync('/proc/cpuinfo') ? fs.readFileSync('/proc/cpuinfo', 'utf-8') : '';
  let cpuVendor = 'Unknown';
  let cpuModel = os.cpus()[0]?.model || 'Unknown CPU';
  let cpuFlags: string[] = [];
  for (const line of cpuRaw.split('\n')) {
    const idx = line.indexOf(':');
    if (idx < 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k === 'vendor_id' && cpuVendor === 'Unknown') cpuVendor = v;
    if ((k === 'model name' || k === 'Model') && v) cpuModel = v;
    if ((k === 'flags' || k === 'Features') && cpuFlags.length === 0) cpuFlags = v.split(/\s+/).filter(Boolean);
  }
  const flagSet = new Set(cpuFlags);
  const suggestedMarch: DetectedHardwareProfile['suggestedMarch'] =
    rawArch === 'arm64'
      ? 'armv8-a'
      : flagSet.has('avx512f') && flagSet.has('avx512bw')
        ? 'x86-64-v4'
        : flagSet.has('avx2') && flagSet.has('bmi1') && flagSet.has('bmi2')
          ? 'x86-64-v3'
          : flagSet.has('sse4_2')
            ? 'x86-64-v2'
            : 'x86-64';

  const loadedModules: DetectedHardwareProfile['loadedModules'] = [];
  if (fs.existsSync('/proc/modules')) {
    for (const line of fs.readFileSync('/proc/modules', 'utf-8').split('\n')) {
      const fields = line.trim().split(/\s+/);
      if (fields.length < 3 || !fields[0]) continue;
      loadedModules.push({
        name: fields[0],
        sizeBytes: Number(fields[1]) || 0,
        refCount: Number(fields[2]) || 0,
        usedBy: fields[3] && fields[3] !== '-' ? fields[3].split(',').filter(Boolean) : [],
      });
    }
  }

  const pciDevices: DetectedHardwareProfile['pciDevices'] = [];
  if (fs.existsSync('/sys/bus/pci/devices')) {
    for (const bdf of fs.readdirSync('/sys/bus/pci/devices').sort()) {
      const devDir = path.join('/sys/bus/pci/devices', bdf);
      const readTrim = (f: string) => {
        try {
          return fs.readFileSync(path.join(devDir, f), 'utf-8').trim().replace(/^0x/, '');
        } catch {
          return '';
        }
      };
      let driver = 'none';
      try {
        driver = path.basename(fs.readlinkSync(path.join(devDir, 'driver')));
      } catch {}
      pciDevices.push({
        bdf,
        vendorId: readTrim('vendor'),
        deviceId: readTrim('device'),
        deviceClass: readTrim('class'),
        deviceName: `PCI [${readTrim('vendor')}:${readTrim('device')}]`,
        driver,
      });
    }
  }

  let runningConfig: Record<string, string> = {};
  let configSource = '';
  const bootCfg = `/boot/config-${release}`;
  if (fs.existsSync(bootCfg)) {
    try {
      runningConfig = parseKernelConfigLines(fs.readFileSync(bootCfg, 'utf-8'));
      configSource = bootCfg;
    } catch {}
  } else if (fs.existsSync('/proc/config.gz')) {
    try {
      const gunzipped = zlib.gunzipSync(fs.readFileSync('/proc/config.gz')).toString('utf-8');
      runningConfig = parseKernelConfigLines(gunzipped);
      configSource = '/proc/config.gz';
    } catch {}
  }

  const iommuGroups = fs.existsSync('/sys/kernel/iommu_groups') ? fs.readdirSync('/sys/kernel/iommu_groups').length : 0;
  const tpmDevices = fs.existsSync('/sys/class/tpm') ? fs.readdirSync('/sys/class/tpm') : [];

  return {
    hardware: {
      hostname: os.hostname(),
      kernelRelease: release,
      arch: rawArch,
      cpuVendor,
      cpuModel,
      cpuCores: os.cpus().length,
      cpuFlags,
      suggestedMarch,
      efiBooted: fs.existsSync('/sys/firmware/efi'),
      secureBootEnabled: false,
      iommuActive: iommuGroups > 0,
      iommuGroupsCount: iommuGroups,
      tpmDevices,
      watchdogDrivers: [],
      pciDevices,
      storageControllers: [],
      networkInterfaces: [],
      loadedModules,
      hostAvailableModules: 0,
    },
    runningConfig,
    configSource,
  };
}

async function fetchKernelStudioForCli() {
  try {
    return await sendAgentSocketRequest<{
      hardware: DetectedHardwareProfile;
      runningConfig: Record<string, string>;
      configSource: string;
      posture?: {
        lockdownMode?: string;
        activeLsms?: string[];
        unprivilegedBpfDisabled?: string;
        bpfJitHarden?: string;
        userNsCloneAllowed?: boolean;
      };
    }>('/v1/system/kernel/studio', 'GET');
  } catch {
    return collectLocalKernelStudioFallback();
  }
}

async function cmdKernel(subArgs: string[]) {
  const { positionals, flags } = parseCliArgs(subArgs, ['mode', 'capabilities', 'lockdown', 'march', 'out']);
  const sub = (positionals[0] || 'detect').toLowerCase();
  const asJson = Boolean(flags.json);

  const studio = await fetchKernelStudioForCli();
  const resolved = resolveHardwareKconfigSymbols(studio.hardware);

  if (sub === 'detect') {
    if (asJson) {
      console.log(JSON.stringify({ hardware: studio.hardware, resolvedSymbols: resolved }, null, 2));
      return;
    }
    console.log(`${cCyan}${cBold}EluvixOS Hardware & Kernel Module Detection${cReset}`);
    console.log(`  Hostname       : ${studio.hardware.hostname}`);
    console.log(`  Running Kernel : ${studio.hardware.kernelRelease} (${studio.hardware.arch})`);
    console.log(`  CPU            : ${studio.hardware.cpuModel} (${studio.hardware.cpuCores} cores, suggested --march ${studio.hardware.suggestedMarch})`);
    console.log(`  Firmware/TPM   : EFI=${studio.hardware.efiBooted ? 'yes' : 'no'} SecureBoot=${studio.hardware.secureBootEnabled ? 'yes' : 'no'} IOMMU=${studio.hardware.iommuActive ? `yes (${studio.hardware.iommuGroupsCount} groups)` : 'no'} TPM=${studio.hardware.tpmDevices.join(',') || 'none'}`);
    console.log(`  Loaded Modules : ${studio.hardware.loadedModules.length} active (host /lib/modules count: ${studio.hardware.hostAvailableModules || 'unknown'})`);
    console.log(`  Mapped Drivers : ${resolved.retainedDrivers.length} driver bundles -> ${Object.keys(resolved.symbols).length} CONFIG_* symbols`);
    for (const d of resolved.retainedDrivers.slice(0, 20)) {
      console.log(`    - [${d.category}] ${d.driver}: ${d.symbols.join(', ')}`);
    }
    return;
  }

  if (sub === 'audit') {
    const report = auditKernelPostureAndConfig(studio.runningConfig || {}, studio.posture, studio.configSource);
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    const color = report.score >= 85 ? cGreen : report.score >= 60 ? cYellow : cRed;
    console.log(`${cCyan}${cBold}EluvixOS Running Kernel Hardening Audit${cReset}`);
    console.log(`  Score  : ${color}${report.score}/100${cReset} (${report.passedCount} PASS, ${report.warnCount} WARN, ${report.failCount} FAIL)`);
    console.log(`  Source : ${report.configSource || 'unavailable (/proc/config.gz and /boot/config-* unreadable)'}`);
    for (const chk of report.checks) {
      const badge = chk.status === 'PASS' ? `${cGreen}[PASS]${cReset}` : chk.status === 'WARN' ? `${cYellow}[WARN]${cReset}` : `${cRed}[FAIL]${cReset}`;
      console.log(`  ${badge} ${chk.label} (${chk.symbol}): actual=${chk.actual} | expected=${chk.expected}`);
    }
    return;
  }

  if (sub === 'config') {
    const getArg = (flag: string): string | undefined => {
      const val = flags[flag.replace(/^--/, '')];
      return typeof val === 'string' ? val : undefined;
    };
    const mode = (getArg('--mode') || 'stripped') as 'universal' | 'stripped';
    const capsRaw = getArg('--capabilities');
    const capabilities = (capsRaw ? capsRaw.split(',').map((s) => s.trim()).filter(Boolean) : ['k3s', 'zfs', 'nftables', 'ebpf', 'kvm', 'ipsec']) as KernelCapabilityPack[];
    const lockdownTier = (getArg('--lockdown') || 'integrity') as 'integrity' | 'confidentiality';
    const marchTarget = (getArg('--march') || studio.hardware.suggestedMarch) as DetectedHardwareProfile['suggestedMarch'];
    const outFile = getArg('--out');

    const spec = CustomKernelBuildSpecSchema.parse({
      mode,
      capabilities,
      lockdownTier,
      marchTarget,
    });
    const compiled = compileCustomKernelArtifacts(spec, studio.hardware);
    if (outFile) {
      // B21: --out is operator-chosen; never follow a symlink there.
      writeFileNoFollow(outFile, compiled.kconfigFragment, 0o644);
      console.log(`${cGreen}Wrote custom kernel Kconfig fragment to ${outFile}${cReset}`);
      console.log(`Reproducible build command:\n  ${compiled.cliCommand}`);
      return;
    }
    if (asJson) {
      console.log(JSON.stringify(compiled, null, 2));
      return;
    }
    console.log(compiled.kconfigFragment);
    return;
  }

  console.error(`${cRed}Unknown kernel subcommand '${sub}'. Expected: detect | audit | config${cReset}`);
  process.exit(1);
}

async function cmdKexecStatus() {
  const st = await sendAgentSocketRequest<{
    supported: boolean;
    loaded: boolean;
    signedOnly: boolean;
    lockdownMode: string;
    installMode: string;
    activeRoot: string;
  }>('/v1/system/kexec/status', 'GET', undefined, 5000);
  console.log(`${cCyan}${cBold}EluvixOS kexec_file_load Status${cReset}`);
  console.log(`  Supported     : ${st.supported ? `${cGreen}yes${cReset}` : `${cYellow}no${cReset}`}`);
  console.log(`  Image Loaded  : ${st.loaded ? `${cGreen}yes${cReset}` : 'no'}`);
  console.log(`  Signed Only   : ${st.signedOnly ? `${cGreen}enforced (CONFIG_KEXEC_SIG_FORCE=y)${cReset}` : 'optional / unforced'}`);
  console.log(`  Lockdown LSM  : ${st.lockdownMode || 'unknown'}`);
  console.log(`  Install Mode  : ${st.installMode || 'unknown'} (${st.activeRoot || '-'})`);
}

async function cmdReboot(args: string[]) {
  let mode: 'auto' | 'kexec' | 'cold' = 'auto';
  let slot: 'A' | 'B' | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if ((arg === '--mode' || arg === '-m') && args[i + 1]) {
      const m = args[++i]!.toLowerCase();
      if (m !== 'auto' && m !== 'kexec' && m !== 'cold') {
        console.error(`${cRed}Invalid --mode '${m}' (expected auto | kexec | cold)${cReset}`);
        process.exit(1);
      }
      mode = m;
    } else if (arg.startsWith('--mode=')) {
      const m = arg.slice('--mode='.length).toLowerCase();
      if (m !== 'auto' && m !== 'kexec' && m !== 'cold') {
        console.error(`${cRed}Invalid --mode '${m}' (expected auto | kexec | cold)${cReset}`);
        process.exit(1);
      }
      mode = m;
    } else if ((arg === '--slot' || arg === '-s') && args[i + 1]) {
      const s = args[++i]!.toUpperCase();
      if (s !== 'A' && s !== 'B') {
        console.error(`${cRed}Invalid --slot '${s}' (expected A | B)${cReset}`);
        process.exit(1);
      }
      slot = s;
    } else if (arg.startsWith('--slot=')) {
      const s = arg.slice('--slot='.length).toUpperCase();
      if (s !== 'A' && s !== 'B') {
        console.error(`${cRed}Invalid --slot '${s}' (expected A | B)${cReset}`);
        process.exit(1);
      }
      slot = s;
    } else {
      console.error(`${cRed}Usage: axonwallctl reboot [--mode auto|kexec|cold] [--slot A|B]${cReset}`);
      process.exit(1);
    }
  }

  const res = await sendAgentSocketRequest<{
    success: boolean;
    message: string;
    mode?: string;
    kernel?: string;
    target?: string;
  }>(
    '/v1/system/power',
    'POST',
    { action: 'reboot', mode, ...(slot ? { slot } : {}) },
    30000
  );
  if (res.success) {
    console.log(`${cGreen}${cBold}[✓] ${res.message}${cReset}`);
  } else {
    console.error(`${cRed}[✗] ${res.message || 'Reboot failed'}${cReset}`);
    process.exit(1);
  }
}

function stripCidrPrefix(addr?: string): string {
  if (!addr) return '';
  return addr.trim().split('/')[0]!.trim();
}

function isHostedEdgeEnabledInLkg(): boolean {
  const candidates = [
    path.join(CONTROLLER_DIRS.varDir, 'lkg-config', 'virt.yaml'),
    '/var/lib/eluvixos/lkg-config/virt.yaml',
    STATE_JSON_PATH,
  ];
  for (const p of candidates) {
    try {
      if (!fs.existsSync(p)) continue;
      const raw = fs.readFileSync(p, 'utf8');
      if (p.endsWith('.json')) {
        const obj = JSON.parse(raw);
        return Boolean(obj?.hostedEdge?.enabled);
      }
      if (/^hostedEdge:\s*$/m.test(raw)) {
        const match = raw.match(/^hostedEdge:\s*\n((?:[ \t]+.*\n?)*)/m);
        if (match && /^\s+enabled:\s*true\b/m.test(match[1] || '')) {
          return true;
        }
      }
      return false;
    } catch {}
  }
  return false;
}

function detectWanPermanentMac(dev: string): string {
  try {
    const out = execFileSync('ethtool', ['-P', dev], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
    });
    const m = out.match(/Permanent address:\s*([0-9a-fA-F:]{17})/);
    if (m && m[1] && m[1] !== '00:00:00:00:00:00') {
      return m[1].toLowerCase();
    }
  } catch {}
  try {
    const addr = fs.readFileSync(`/sys/class/net/${dev}/address`, 'utf8').trim().toLowerCase();
    if (/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(addr)) return addr;
  } catch {}
  return '';
}

function readJsonArraySafe(filePath: string): string[] {
  try {
    if (!fs.existsSync(filePath)) return [];
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (Array.isArray(parsed)) return parsed.map(String);
    if (Array.isArray(parsed?.enabled)) return parsed.enabled.map(String);
    if (Array.isArray(parsed?.disabled)) return parsed.disabled.map(String);
    if (Array.isArray(parsed?.plugins)) return parsed.plugins.map(String);
  } catch {}
  return [];
}

async function runEdgePreflight(
  state: DesiredState,
  opts?: { quiet?: boolean }
): Promise<{ ok: boolean; errors: string[]; warnings: string[] }> {
  const errors: string[] = [];
  const warnings: string[] = [];
  const logOk = (msg: string) => {
    if (!opts?.quiet) console.log(`  ${cGreen}[✓]${cReset} ${msg}`);
  };
  const logWarn = (msg: string) => {
    warnings.push(msg);
    if (!opts?.quiet) console.warn(`  ${cYellow}[!]${cReset} ${msg}`);
  };
  const logErr = (msg: string) => {
    errors.push(msg);
    if (!opts?.quiet) console.error(`  ${cRed}[✗]${cReset} ${msg}`);
  };

  const he = state.hostedEdge;
  if (!he) {
    logErr('hostedEdge block is missing from /etc/eluvixos/virt.yaml (run `axonwallctl edge init`).');
    return { ok: false, errors, warnings };
  }

  // 1. Required plugins
  const runtime = he.runtime || 'native';
  const requiredPlugins = [
    ...(runtime === 'libvirt' ? ['libvirt'] : []),
    'high-availability',
    'fleet-controller',
    'core-virt',
  ];
  const statePlugins = new Set<string>(
    Array.isArray((state as any).plugins?.enabled) ? (state as any).plugins.enabled.map(String) : []
  );
  for (const p of readJsonArraySafe(path.join(ETC_DIR, 'plugins.json'))) {
    statePlugins.add(p);
  }
  const disabledPlugins = new Set<string>(readJsonArraySafe(path.join(ETC_DIR, 'plugins-disabled.json')));

  for (const pid of requiredPlugins) {
    if (disabledPlugins.has(pid)) {
      logErr(`Required plugin '${pid}' is disabled in ${path.join(ETC_DIR, 'plugins-disabled.json')}. Run: axonwallctl plugin enable ${pid}`);
    } else if (!statePlugins.has(pid)) {
      logWarn(`Required plugin '${pid}' is not explicitly listed in enabled plugins / plugins.json.`);
    } else {
      logOk(`Plugin '${pid}' enabled.`);
    }
  }

  // 2. Hypervisor readiness (libvirt)
  if (runtime === 'libvirt') {
    try {
      const uri = execFileSync('virsh', ['uri'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 5000,
      }).trim();
      logOk(`libvirt reachable (${uri}).`);
    } catch (err: any) {
      logErr(`libvirt is not reachable via 'virsh uri' (${err?.message || err}). Ensure libvirt plugin & libvirtd are running.`);
    }
  }

  // 3. UKI image & ZTP token artifacts
  const ukiCandidates = [
    '/var/lib/eluvixos/edge-uki/axonwall-edge.efi',
    '/var/lib/eluvixos/edge/axonwall-edge.efi',
    '/boot/efi/EFI/Axonwall/axonwall-edge.efi',
  ];
  const foundUki = ukiCandidates.find((p) => fs.existsSync(p));
  if (foundUki) {
    logOk(`Edge UKI artifact found: ${foundUki}`);
  } else {
    logErr(`Edge UKI image not found (checked: ${ukiCandidates.join(', ')}).`);
  }

  const tokenCandidates = [path.join(ETC_DIR, 'ztp.token'), path.join(ETC_DIR, 'fleet-admin.token')];
  const foundToken = tokenCandidates.find((p) => {
    try {
      return fs.existsSync(p) && fs.readFileSync(p, 'utf8').trim().length > 0;
    } catch {
      return false;
    }
  });
  if (foundToken) {
    logOk(`Enrollment token present: ${foundToken}`);
  } else {
    logErr(`No non-empty enrollment token found (checked: ${tokenCandidates.join(', ')}).`);
  }

  // 4. Hub TLS certificate SAN check
  const hostIp = stripCidrPrefix(he.lan?.hostAddress);
  const hostName = state.system?.hostname || '';
  const hubCertPath = path.join(ETC_DIR, 'certs', 'hub.crt');
  if (fs.existsSync(hubCertPath)) {
    try {
      const certText = execFileSync('openssl', ['x509', '-in', hubCertPath, '-noout', '-text'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 5000,
      });
      if (hostIp && !certText.includes(`IP Address:${hostIp}`)) {
        logErr(`hub.crt is missing SAN 'IP Address:${hostIp}'. Run: axonwall-rotate-hub-cert`);
      } else if (hostIp) {
        logOk(`hub.crt contains SAN IP Address:${hostIp}.`);
      }
      if (hostName && !certText.includes(`DNS:${hostName}`)) {
        logErr(`hub.crt is missing SAN 'DNS:${hostName}'. Run: axonwall-rotate-hub-cert`);
      } else if (hostName) {
        logOk(`hub.crt contains SAN DNS:${hostName}.`);
      }
    } catch (err: any) {
      logErr(`Failed to inspect ${hubCertPath}: ${err?.message || err}`);
    }
  } else {
    logWarn(`Hub certificate ${hubCertPath} not found yet (run axonwall-rotate-hub-cert after installing certs).`);
  }

  // 5. Network schema consistency
  const edgeIp = stripCidrPrefix(he.lan?.edgeAddress);
  const lanIf = state.interfaces.find((i) => i.role === 'lan' || i.name === 'lan');
  if (!lanIf) {
    logErr('interfaces.yaml is missing a LAN interface entry.');
  } else {
    const lanGw = stripCidrPrefix(lanIf.ipv4Gateway);
    const lanAddr = stripCidrPrefix(lanIf.ipv4Address);
    if (edgeIp && lanGw !== edgeIp) {
      logErr(`LAN ipv4Gateway '${lanGw || '(unset)'}' does not match hostedEdge.lan.edgeAddress '${edgeIp}'.`);
    } else if (edgeIp) {
      logOk(`LAN ipv4Gateway matches edgeAddress (${edgeIp}).`);
    }
    if (hostIp && lanAddr !== hostIp) {
      logErr(`LAN ipv4Address '${lanAddr || '(unset)'}' does not match hostedEdge.lan.hostAddress '${hostIp}'.`);
    } else if (hostIp) {
      logOk(`LAN ipv4Address matches hostAddress (${hostIp}).`);
    }
  }

  const conflictingBridges = (state.bridges || []).filter((b) => b.name === 'br-wan' || b.name === 'br-lan');
  if (conflictingBridges.length > 0) {
    logErr(`Manual bridge override(s) conflict with Hosted Edge managed bridges: ${conflictingBridges.map((b) => b.name).join(', ')}.`);
  } else {
    logOk('No conflicting manual br-wan/br-lan bridge overrides.');
  }

  if (state.ha?.enabled && state.ha.nodeRole && state.ha.nodeRole !== 'master') {
    logErr(`ha.nodeRole is '${state.ha.nodeRole}'; on a Hosted Edge host it MUST remain 'master' so OpenLDAP/identity and config writes are not blocked.`);
  } else {
    logOk(`ha.nodeRole is '${state.ha?.nodeRole || 'master'}'.`);
  }

  // 6. LKG safety net
  const lkgIfPath = path.join(CONTROLLER_DIRS.varDir, 'lkg-config', 'interfaces.yaml');
  if (fs.existsSync(lkgIfPath) || fs.existsSync('/var/lib/eluvixos/lkg-config/interfaces.yaml')) {
    logOk('Last-Known-Good (lkg-config/interfaces.yaml) rollback snapshot exists.');
  } else {
    logWarn('No lkg-config/interfaces.yaml found yet (first-ever apply; automatic rollback snapshot will be created on confirm).');
  }

  // 7. ISP single-MAC-per-port advisory
  const wanDev = he.wan?.hostDevice;
  if (wanDev) {
    const permMac = detectWanPermanentMac(wanDev);
    const configuredMac = (he.wan?.macAddress || '').toLowerCase();
    if (!permMac) {
      logWarn(`Could not determine permanent MAC for WAN interface '${wanDev}' (ethtool -P unavailable).`);
    } else if (!configuredMac || configuredMac !== permMac) {
      logWarn(
        `hostedEdge.wan.macAddress (${configuredMac || 'unset'}) differs from '${wanDev}' permanent MAC (${permMac}). If your ISP binds 1 MAC per port, pass --clone-wan-mac to 'axonwallctl edge init'.`
      );
    } else {
      logOk(`hostedEdge.wan.macAddress clones '${wanDev}' permanent MAC (${permMac}).`);
    }
  }

  return { ok: errors.length === 0, errors, warnings };
}

function deriveLanIpsFromCidr(cidr: string): { edgeCidr: string; hostCidr: string; poolStart: string; poolEnd: string } {
  const [ipPart, prefixPart] = cidr.split('/');
  const prefix = Number(prefixPart || 24);
  const octets = (ipPart || '10.0.0.0').split('.').map((n) => Number(n));
  if (octets.length !== 4 || octets.some((o) => Number.isNaN(o) || o < 0 || o > 255) || Number.isNaN(prefix) || prefix < 8 || prefix > 30) {
    throw new Error(`Invalid --lan-cidr value: ${cidr}`);
  }
  const base = `${octets[0]}.${octets[1]}.${octets[2]}`;
  return {
    edgeCidr: `${base}.1/${prefix}`,
    hostCidr: `${base}.2/${prefix}`,
    poolStart: `${base}.100`,
    poolEnd: `${base}.250`,
  };
}

async function cmdFleet(args: string[]): Promise<void> {
  const sub = (args[0] || 'drift').toLowerCase();
  const getFlag = (flag: string): string | undefined => {
    const idx = args.indexOf(flag);
    if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
    const eq = args.find((a) => a.startsWith(`${flag}=`));
    return eq ? eq.slice(flag.length + 1) : undefined;
  };
  const base = (getFlag('--url') || process.env.AXONWALL_CONTROLLER_URL || 'https://127.0.0.1:2966').replace(/\/$/, '');
  const token = process.env.AXONWALL_FLEET_TOKEN || process.env.AXONWALL_FLEET_ADMIN_TOKEN || '';
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };

  if (sub === 'drift') {
    const orgId = getFlag('--org') || getFlag('--orgId');
    const siteId = getFlag('--site') || getFlag('--siteId');
    const format = (getFlag('--format') || 'table').toLowerCase();
    const qs = new URLSearchParams();
    if (orgId) qs.set('org', orgId);
    if (siteId) qs.set('site', siteId);
    const url = `${base}/api/fleet/drift${qs.toString() ? `?${qs.toString()}` : ''}`;
    const res = await fetch(url, { method: 'GET', headers });
    const data: any = await res.json();
    if (!res.ok) {
      console.error(JSON.stringify(data, null, 2));
      process.exit(1);
    }
    if (format === 'json') {
      console.log(JSON.stringify(data, null, 2));
      return;
    }
    const nodes: any[] = Array.isArray(data.nodes) ? data.nodes : [];
    console.log(
      `Fleet Drift Report (org=${data.orgId}${data.siteId ? `, site=${data.siteId}` : ''}) — total=${data.summary?.total ?? 0} inSync=${data.summary?.inSync ?? 0} drifted=${data.summary?.drifted ?? 0} stale=${data.summary?.staleHeartbeat ?? 0} rollingOut=${data.summary?.rollingOut ?? 0}`
    );
    if (nodes.length === 0) {
      console.log('No nodes found in scope.');
      return;
    }
    console.log('NODE\tORG\tSITE\tRING\tSTATUS\tDESIRED_REV\tACTIVE_REV\tDIFF');
    for (const n of nodes) {
      console.log(
        `${n.nodeId}\t${n.orgId}\t${n.siteId}\t${n.ring}\t${n.status}\t${n.desiredRevision ?? '-'}\t${n.activeRevision ?? '-'}\t${(n.diffSummary || []).join('; ') || '-'}`
      );
    }
    return;
  }

  if (sub === 'rollout') {
    const action = (args[1] || 'list').toLowerCase();
    const orgId = getFlag('--org') || getFlag('--orgId');
    const siteId = getFlag('--site') || getFlag('--siteId');
    if (action === 'list') {
      const qs = new URLSearchParams();
      if (orgId) qs.set('org', orgId);
      if (siteId) qs.set('site', siteId);
      const res = await fetch(`${base}/api/fleet/rollouts${qs.toString() ? `?${qs.toString()}` : ''}`, { method: 'GET', headers });
      const data: any = await res.json();
      console.log(JSON.stringify(data, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (action === 'status') {
      const id = args[2];
      if (!id) {
        console.error(`${cRed}Usage: eluvixctl fleet rollout status <rolloutId>${cReset}`);
        process.exit(1);
      }
      const res = await fetch(`${base}/api/fleet/rollouts/${encodeURIComponent(id)}`, { method: 'GET', headers });
      const data: any = await res.json();
      console.log(JSON.stringify(data, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (action === 'pause' || action === 'rollback') {
      const id = args[2];
      if (!id) {
        console.error(`${cRed}Usage: eluvixctl fleet rollout ${action} <rolloutId> [--reason <text>]${cReset}`);
        process.exit(1);
      }
      const reason = getFlag('--reason');
      const res = await fetch(`${base}/api/fleet/rollouts/${encodeURIComponent(id)}/${action}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(reason ? { reason } : {}),
      });
      const data: any = await res.json();
      console.log(JSON.stringify(data, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (action === 'create') {
      const file = getFlag('--file');
      const body = file ? JSON.parse(fs.readFileSync(file, 'utf-8')) : {
        orgId,
        siteId,
        targetRevision: Number(getFlag('--revision') || 0),
        targetDigest: getFlag('--digest') || '',
        rings: {
          canary: (getFlag('--canary') || '').split(',').map((s) => s.trim()).filter(Boolean),
          pilot: (getFlag('--pilot') || '').split(',').map((s) => s.trim()).filter(Boolean),
          fleet: (getFlag('--fleet') || '').split(',').map((s) => s.trim()).filter(Boolean),
        },
        autoRun: !args.includes('--no-run'),
      };
      const res = await fetch(`${base}/api/fleet/rollouts`, { method: 'POST', headers, body: JSON.stringify(body) });
      const data: any = await res.json();
      console.log(JSON.stringify(data, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    console.error(`${cRed}Usage: eluvixctl fleet rollout <list|create|status <id>|pause <id>|rollback <id>>${cReset}`);
    process.exit(1);
  }

  console.error(`${cRed}Usage: eluvixctl fleet <drift [--org <id>] [--site <id>] [--format json|table]|rollout <list|create|status|pause|rollback>>${cReset}`);
  process.exit(1);
}

async function cmdUki(args: string[]): Promise<void> {
  const sub = (args[0] || 'status').toLowerCase();
  const getFlag = (flag: string): string | undefined => {
    const idx = args.indexOf(flag);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
  };
  if (sub === 'vault') {
    const action = (args[1] || 'status').toLowerCase();
    const satId = getFlag('--satellite');
    if (!satId) {
      console.error(`${cRed}Usage: eluvixctl uki vault <status|policy|push|pull|witness> --satellite <id> [--file <path>] [--tier <tier>] [--id <objId>] [--out <path>]${cReset}`);
      process.exit(1);
    }
    const adminToken = process.env.AXONWALL_FLEET_ADMIN_TOKEN || '';
    const hdrs: Record<string, string> = { 'Content-Type': 'application/json', ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}) };
    const base = 'https://127.0.0.1:2966';
    const post = async (m: string, p: string, b?: unknown) => {
      const r = await fetch(`${base}${p}`, { method: m, headers: hdrs, ...(b !== undefined ? { body: JSON.stringify(b) } : {}) });
      const j = await r.json();
      console.log(JSON.stringify(j, null, 2));
      if (!r.ok) process.exit(1);
    };
    if (action === 'status') {
      await post('GET', `/api/v1/fleet/edge-vault?satelliteId=${encodeURIComponent(satId)}`);
    } else if (action === 'policy') {
      const fp = getFlag('--file');
      const policy = fp ? JSON.parse(fs.readFileSync(fp, 'utf-8')) : {};
      await post('PUT', '/api/v1/fleet/edge-vault/policy', { satelliteId: satId, policy });
    } else if (action === 'push') {
      const fp = getFlag('--file');
      const dataBase64 = fp ? fs.readFileSync(fp).toString('base64') : undefined;
      await post('POST', '/api/v1/fleet/edge-vault/push', {
        satelliteId: satId,
        tier: getFlag('--tier') || 'control-plane',
        id: getFlag('--id'),
        ...(dataBase64 ? { dataBase64 } : { kind: 'control-plane-state' }),
      });
    } else if (action === 'pull') {
      const id = getFlag('--id');
      if (!id) throw new Error('--id is required for uki vault pull');
      const r = await fetch(`${base}/api/v1/fleet/edge-vault/pull`, {
        method: 'POST', headers: hdrs, body: JSON.stringify({ satelliteId: satId, id }),
      });
      const j: any = await r.json();
      if (!r.ok) { console.error(JSON.stringify(j, null, 2)); process.exit(1); }
      const outPath = getFlag('--out');
      if (outPath && j.dataBase64) fs.writeFileSync(outPath, Buffer.from(j.dataBase64, 'base64'), { mode: 0o600 });
      console.log(JSON.stringify({ success: true, manifest: j.manifest, sizeBytes: j.sizeBytes, out: outPath || null }, null, 2));
    } else if (action === 'witness') {
      await post('POST', '/api/v1/fleet/edge-vault/witness', {
        satelliteId: satId,
        expectedEpoch: Number(getFlag('--expected-epoch') || 0),
        epoch: Number(getFlag('--epoch') || 1),
        holder: getFlag('--holder') || 'eluvixos-hub',
      });
    } else {
      console.error(`${cRed}Unknown uki vault action '${action}'${cReset}`);
      process.exit(1);
    }
    return;
  }
  const directUrl = getFlag('--url');
  const satelliteId = getFlag('--satellite');
  const token = getFlag('--token') || process.env.AXONWALL_API_TOKEN;
  const filePath = getFlag('--file');

  const routeMap: Record<string, { method: 'GET' | 'POST' | 'PUT'; path: string }> = {
    status: { method: 'GET', path: '/api/v1/status' },
    manifest: { method: 'GET', path: '/api/v1/manifest' },
    config: { method: 'GET', path: '/api/v1/config' },
    compile: { method: 'POST', path: '/api/v1/config/compile' },
    apply: { method: 'PUT', path: '/api/v1/config' },
    confirm: { method: 'POST', path: '/api/v1/config/confirm' },
    rollback: { method: 'POST', path: '/api/v1/config/rollback' },
    companions: { method: 'GET', path: '/api/v1/companions' },
    diagnose: { method: 'GET', path: '/api/v1/diagnostics' },
    openapi: { method: 'GET', path: '/openapi.json' },
  };
  const route = routeMap[sub];
  if (!route) {
    console.error(`${cRed}Unknown uki subcommand '${sub}'. Expected: ${Object.keys(routeMap).join(' | ')}${cReset}`);
    process.exit(1);
  }
  let body: unknown;
  if (filePath) {
    body = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  }
  if (directUrl) {
    const dirs = resolveControllerDirs();
    const caPath = dirs.caPath;
    if (!fs.existsSync(caPath)) {
      throw new Error(`Fleet CA certificate missing at ${caPath}; refusing direct UKI mTLS request`);
    }
    const res = await requestDirectUkiApi({
      targetUrl: directUrl,
      method: route.method,
      path: route.path,
      body,
      caCertPath: caPath,
      clientCertPath: path.join(dirs.etcDir, 'certs', 'hub.crt'),
      clientKeyPath: path.join(dirs.etcDir, 'certs', 'hub.key'),
      bearerToken: token,
    });
    console.log(JSON.stringify({ status: res.status, body: res.body }, null, 2));
    if (res.status >= 400) process.exit(1);
    return;
  }
  if (satelliteId) {
    const adminToken = process.env.AXONWALL_FLEET_ADMIN_TOKEN || token || '';
    const res = await requestDirectUkiApi({
      targetUrl: process.env.AXONWALL_HUB_URL || 'https://127.0.0.1:2966',
      method: 'POST',
      path: '/api/v1/fleet/uki-api',
      caCertPath: resolveControllerDirs().caPath,
      bearerToken: adminToken,
      body: { satelliteId, method: route.method, path: route.path, ...(body !== undefined ? { body } : {}) },
    });
    console.log(JSON.stringify(res.body, null, 2));
    if (res.status >= 400) process.exit(1);
    return;
  }
  console.error(`${cRed}Must specify --url https://<ip>:8443 or --satellite <id>${cReset}`);
  process.exit(1);
}

async function cmdEdge(args: string[]) {
  const sub = (args[0] || 'preflight').toLowerCase();

  if (sub === 'preflight' || sub === 'check') {
    const state = cmdValidate(false);
    console.log(`\n${cCyan}${cBold}=== Hosted Edge UKI Preflight Checks ===${cReset}\n`);
    const res = await runEdgePreflight(state);
    console.log('');
    if (!res.ok) {
      console.error(`${cRed}${cBold}[✗] Preflight failed with ${res.errors.length} error(s) and ${res.warnings.length} warning(s).${cReset}`);
      process.exit(1);
    }
    console.log(`${cGreen}${cBold}[✓] Preflight passed (${res.warnings.length} warning(s)).${cReset}`);
    return;
  }

  if (sub === 'init') {
    const getFlag = (name: string): string | undefined => {
      const idx = args.indexOf(name);
      if (idx !== -1 && args[idx + 1] && !args[idx + 1]!.startsWith('--')) return args[idx + 1];
      const eq = args.find((a) => a.startsWith(`${name}=`));
      return eq ? eq.slice(name.length + 1) : undefined;
    };
    const dryRun = args.includes('--dry-run');
    const cloneWanMac = args.includes('--clone-wan-mac');

    const state = cmdValidate(true);
    const hostname = getFlag('--hostname') || state.system?.hostname || 'axonwall';
    const edgeHostname = getFlag('--edge-hostname') || `${hostname}-edge`;
    const wanDev = getFlag('--wan') || state.hostedEdge?.wan?.hostDevice || 'eth0';
    const lanDev = getFlag('--lan') || state.hostedEdge?.lan?.hostDevices?.[0] || 'eth1';
    const runtimeRaw = (getFlag('--runtime') || 'libvirt').toLowerCase();
    if (runtimeRaw !== 'libvirt' && runtimeRaw !== 'native') {
      console.error(`${cRed}[✗] Invalid --runtime '${runtimeRaw}'; expected 'libvirt' or 'native'.${cReset}`);
      process.exit(1);
    }
    const lanCidr = getFlag('--lan-cidr') || '10.0.0.0/24';
    const derived = deriveLanIpsFromCidr(lanCidr);
    const edgeCidr = getFlag('--edge-ip') || derived.edgeCidr;
    const hostCidr = getFlag('--host-ip') || derived.hostCidr;
    const edgeIp = stripCidrPrefix(edgeCidr);
    const hostIp = stripCidrPrefix(hostCidr);
    const domain = getFlag('--domain');
    const timezone = getFlag('--timezone');

    let macAddress = state.hostedEdge?.wan?.macAddress;
    if (cloneWanMac) {
      const permMac = detectWanPermanentMac(wanDev);
      if (!permMac) {
        console.error(`${cRed}[✗] --clone-wan-mac requested but could not read permanent MAC of '${wanDev}'.${cReset}`);
        process.exit(1);
      }
      macAddress = permMac;
    }

    const updated = structuredClone(state) as DesiredState;
    if (updated.system) {
      updated.system.hostname = hostname;
      if (domain) updated.system.domain = domain;
      if (timezone) updated.system.timezone = timezone;
    }
    updated.hostedEdge = {
      ...(updated.hostedEdge || {}),
      enabled: true,
      runtime: runtimeRaw,
      hostname: edgeHostname,
      placement: 'hosted',
      ukiSlot: updated.hostedEdge?.ukiSlot || 'A',
      skuProfile: updated.hostedEdge?.skuProfile || 'sku-vm-virtio',
      vcpus: updated.hostedEdge?.vcpus || 2,
      memoryMiB: updated.hostedEdge?.memoryMiB || 256,
      wan: {
        ...(updated.hostedEdge?.wan || {}),
        hostDevice: wanDev,
        bridgeName: 'br-wan',
        attachMode: 'bridge',
        ...(macAddress ? { macAddress } : {}),
        ipv4Mode: 'dhcp',
        ipv6Mode: updated.hostedEdge?.wan?.ipv6Mode || 'auto',
        ipv6RequestPrefix: updated.hostedEdge?.wan?.ipv6RequestPrefix || 56,
      },
      lan: {
        ...(updated.hostedEdge?.lan || {}),
        bridgeName: 'br-lan',
        hostDevices: [lanDev],
        edgeAddress: edgeCidr,
        hostAddress: hostCidr,
        ipv6Mode: updated.hostedEdge?.lan?.ipv6Mode || 'delegated',
      },
      ha: updated.hostedEdge?.ha || {
        enabled: true,
        role: 'active',
        syncVlanId: 4001,
        wanTransitVlanId: 4000,
      },
      portForwards: updated.hostedEdge?.portForwards || [],
      ipv6Allow: updated.hostedEdge?.ipv6Allow || [],
      routes: updated.hostedEdge?.routes || [],
    };

    const existingLanIdx = updated.interfaces.findIndex((i) => i.role === 'lan' || i.name === 'lan');
    const nextLanIf = {
      ...(existingLanIdx !== -1 ? updated.interfaces[existingLanIdx] : {}),
      name: 'lan',
      device: lanDev,
      role: 'lan' as const,
      type: 'static' as const,
      ipv4Address: hostCidr,
      ipv4Gateway: edgeIp,
      dhcpServer: false,
      enabled: true,
      mtu: 1500,
    };
    if (existingLanIdx !== -1) {
      updated.interfaces[existingLanIdx] = nextLanIf as any;
    } else {
      updated.interfaces.push(nextLanIf as any);
    }

    updated.ha = {
      ...(updated.ha || {}),
      enabled: true,
      nodeRole: 'master',
      peerAddress: '',
    } as any;

    const validated = DesiredStateSchema.parse(updated);
    const yamlFiles = serializeDesiredStateToYamlFiles(validated);

    if (dryRun) {
      console.log(`${cCyan}${cBold}=== Hosted Edge UKI Init (--dry-run) ===${cReset}\n`);
      for (const f of ['system.yaml', 'interfaces.yaml', 'virt.yaml', 'ha.yaml']) {
        if (yamlFiles[f as keyof typeof yamlFiles]) {
          console.log(`--- ${f} ---\n${yamlFiles[f as keyof typeof yamlFiles]}\n`);
        }
      }
      return;
    }

    const releaseLock = acquireMcpLockFile(desiredStateLockPath());
    try {
      persistDesiredStateAtomic(validated);
    } finally {
      try { releaseLock(); } catch {}
    }

    console.log(`${cGreen}${cBold}[✓] Hosted Edge UKI configuration initialized:${cReset}`);
    console.log(`    Host: ${hostname} (${hostCidr})  |  Edge UKI: ${edgeHostname} (${edgeCidr})`);
    console.log(`    WAN: ${wanDev}${macAddress ? ` (MAC ${macAddress})` : ''}  |  LAN: ${lanDev}  |  Runtime: ${runtimeRaw}`);
    console.log(`\nNext steps:`);
    console.log(`  1. axonwall-rotate-hub-cert   (ensure hub.crt has SAN IP:${hostIp})`);
    console.log(`  2. axonwallctl edge preflight`);
    console.log(`  3. axonwallctl apply`);
    return;
  }

  console.error(`${cRed}Unknown edge subcommand: ${sub}${cReset}`);
  console.error(`Usage: axonwallctl edge <init|preflight> [options]`);
  process.exit(1);
}

function showHelp() {
  console.log(`${cCyan}${cBold}axonwallctl — EluvixOS Declarative YAML CLI (/etc/eluvixos/*.yaml)${cReset}

${cBold}USAGE:${cReset}
  axonwallctl <command> [arguments]

${cBold}COMMANDS:${cReset}
  status              Show status of /etc/eluvixos/*.yaml files, validation state, and daemon connectivity
  validate            Validate all /etc/eluvixos/*.yaml and /etc/eluvixos/conf.d/*.yaml files against Zod schemas
  diff                Show uncommitted YAML changes and preview compiled Linux nftables ruleset
  apply [--no-confirm] Compile and apply /etc/eluvixos/*.yaml (auto-confirms unless --no-confirm)
  confirm             Confirm the currently pending configuration commit and disarm auto-rollback
  rollback            Immediately abort pending commit and revert to last-known-good configuration
  reload              Alias for 'apply' — reload all services and Web GUI state from /etc/eluvixos/*.yaml
  zbm <cmd> [args]    Manage ZFSBootMenu Boot Environments & Snapshots (list, snapshot, clone, activate, delete, delete-snapshot)
  reboot [options]    Reboot appliance (--mode auto|kexec|cold, --slot A|B) using signed kexec_file_load when available
  kexec-status        Show kernel kexec_file_load capability, lockdown posture, and staged image status
  update [options]    Update EluvixOS packages in-place (ZBM / Rolling) or flash standby slot (A/B mode)
                      Options: [--pkg-upgrade|--apt|--pacman|--apk] [--version <ver>] [--slot <A|B>]
                      (--version defaults to the installed version; the updater is always invoked with an explicit --version)
  kernel <cmd> [args] Detect hardware/modules, audit running kernel KSPP posture, or export stripped .config (detect, audit, config)
  plugin <cmd> [id]   Manage core roles, plugins & packs (list, enable, disable, install, remove, re-sync, pack)
  ebpf <cmd> [args]      Inspect Ring-0 XDP dataplane, LPM CIDR blocks, SYN-flood PPS & Linux 6.9+ BPF_TOKEN delegation
  harvester <cmd> [args] Manage Blackbox eBPF Threat-LLM Harvester (status, episodes, simulate, export, ship)
  nas <cmd> [args]    Manage OpenZFS pools, Special VDEVs, snapshots, rollback, scrub, TRIM, checkpoints, AES-256-GCM keys & SMART
  virt <cmd> [args]   Manage KVM VMs, LXC containers, ZFS clones, snapshots, QGA IPs, live migration & Libvirt XML export
  edge <cmd> [args]   Initialize or preflight-check Hosted Edge UKI cutover (init, preflight)
  uki <cmd> [args]    Interact with standalone or tunneled Axonwall UKI API v1 (status, manifest, config, compile, apply, confirm, rollback, companions, diagnose, openapi)
  k3s <cmd> [args]    Inspect K3s HA cluster, manage etcd snapshots & 6-digit node pairing (status, pair, pair-revoke, pair-list)
  import <file>       Import & audit OPNsense, pfSense, Proxmox VE 8.x, TrueNAS SCALE, VyOS, MikroTik, Cisco, iptables or firewalld configs
  kubeconfig [args]   Synchronize K3s cluster credentials into ~/.kube/config (local or remote)
  mcp <cmd>           Manage MCP server (status, enable, disable, flush, reanchor-audit) — disabled by default
  cloudinit [path] [--apply]  Reconcile cloud-init (#cloud-config) user-data into /etc/eluvixos config and state (no auto-apply by default; --apply to apply)
  cloudinit export    Export running appliance into #cloud-config YAML or bootable NoCloud cidata.iso
                      Options: [-o <file.yaml>] [--iso <cidata.iso>] [--template] [--no-redact] [--hostname <name>]
  config [section]    Launch the Neovim Super Configurator (form-driven Lua TUI with full Vim field motions)
  edit [section]      Open /etc/eluvixos/<section>.yaml in \$EDITOR (or pass --nvim for Super Configurator)
  export              Output the complete unified configuration as a single YAML document to stdout
  completion [shell]  Output shell completion script for zsh or bash

${cBold}SECTIONS (/etc/eluvixos/<section>.yaml):${cReset}
  ${AXONWALL_YAML_DOMAINS.map((d) => d.filename.replace(/\.ya?ml$/, '')).join(', ')}
`);
}

function unescapeMountInfoPath(raw: string): string {
  return raw
    .replaceAll('\\040', ' ')
    .replaceAll('\\011', '\t')
    .replaceAll('\\012', '\n')
    .replaceAll('\\134', '\\');
}

function detectSeparateMountpoint(
  targetPath: string,
  mountInfoFile: string
): { mounted: boolean; detail?: string } {
  const resolvedTarget = path.resolve(targetPath);
  try {
    if (mountInfoFile && fs.existsSync(mountInfoFile)) {
      const lines = fs.readFileSync(mountInfoFile, 'utf8').split('\n');
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const sepIdx = trimmed.indexOf(' - ');
        const left = (sepIdx >= 0 ? trimmed.slice(0, sepIdx) : trimmed).split(/\s+/);
        if (left.length < 5) continue;
        const mountPoint = path.resolve(unescapeMountInfoPath(left[4]));
        if (mountPoint === resolvedTarget) {
          const right = sepIdx >= 0 ? trimmed.slice(sepIdx + 3).split(/\s+/) : [];
          const fstype = right[0] || 'filesystem';
          const source = right[1] ? unescapeMountInfoPath(right[1]) : '';
          return {
            mounted: true,
            detail: `${fstype}${source ? ` (${source})` : ''} is mounted on ${resolvedTarget}`,
          };
        }
      }
    }
  } catch {}
  try {
    if (fs.existsSync(resolvedTarget)) {
      const st = fs.lstatSync(resolvedTarget);
      if (!st.isSymbolicLink()) {
        const parentSt = fs.lstatSync(path.dirname(resolvedTarget));
        if (st.dev !== parentSt.dev) {
          return {
            mounted: true,
            detail: `separate filesystem device (dev=${st.dev}) is mounted on ${resolvedTarget}`,
          };
        }
      }
    }
  } catch {}
  return { mounted: false };
}

function cmdMigrateFromAxonwall(args: string[]): void {
  const dryRun = args.includes('--dry-run');
  const readFlag = (name: string, fallback: string): string => {
    const prefix = `--${name}=`;
    const found = args.find((a) => a.startsWith(prefix));
    return found ? found.slice(prefix.length) : fallback;
  };
  const mountInfoFile = readFlag('mountinfo-file', '/proc/self/mountinfo');

  const pairs: Array<{ label: string; src: string; dst: string; rewriteManaged: boolean }> = [
    {
      label: 'config',
      src: path.resolve(readFlag('src-etc', '/etc/axonwall')),
      dst: path.resolve(readFlag('dst-etc', '/etc/eluvixos')),
      rewriteManaged: true,
    },
    {
      label: 'state',
      src: path.resolve(readFlag('src-var', '/var/lib/axonwall')),
      dst: path.resolve(readFlag('dst-var', '/var/lib/eluvixos')),
      rewriteManaged: false,
    },
  ];

  const rewriteLegacyPaths = (raw: string): string =>
    raw
      .replaceAll('/etc/axonwall/', '/etc/eluvixos/')
      .replaceAll('/var/lib/axonwall/', '/var/lib/eluvixos/')
      .replaceAll('/run/axonwall/', '/run/eluvixos/')
      .replaceAll('/run/eluvixosd/', '/run/eluvixos/');

  const rewriteFileAtomically = (filePath: string): void => {
    if (!fs.existsSync(filePath)) return;
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    const mode = st.mode & 0o777;
    const orig = fs.readFileSync(filePath, 'utf8');
    const next = rewriteLegacyPaths(orig);
    if (next === orig) return;
    const tmpPath = path.join(
      path.dirname(filePath),
      `.${path.basename(filePath)}.mig-${process.pid}`
    );
    fs.writeFileSync(tmpPath, next, { mode });
    fs.chmodSync(tmpPath, mode);
    fs.renameSync(tmpPath, filePath);
  };

  const rewriteDir = (dir: string) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        rewriteDir(full);
      } else if (entry.isFile() && /\.(json|ya?ml|cfg|conf|env)$/i.test(entry.name)) {
        rewriteFileAtomically(full);
      }
    }
  };

  // Pre-flight fail-closed check across ALL actionable pairs before mutating anything:
  // copying an active ZFS dataset mountpoint (e.g. zroot/data/axonwall on /var/lib/axonwall)
  // onto /var/lib/eluvixos spills state onto the root Boot Environment and fails on renameSync(EBUSY).
  for (const pair of pairs) {
    if (!fs.existsSync(pair.src)) continue;
    if (fs.lstatSync(pair.src).isSymbolicLink()) continue;
    if (fs.existsSync(pair.dst)) continue;
    const mnt = detectSeparateMountpoint(pair.src, mountInfoFile);
    if (mnt.mounted) {
      throw new Error(
        `Refusing to migrate ${pair.label} (${pair.src} -> ${pair.dst}): ${mnt.detail}. ` +
          `Copying and renaming an active mountpoint spills state onto the root Boot Environment and fails with EBUSY. ` +
          `Use scripts/migrate-axonwall-to-eluvixos.sh to bind-mount and re-point the dataset cleanly.`
      );
    }
  }

  for (const pair of pairs) {
    if (!fs.existsSync(pair.src)) {
      console.log(`[skip] ${pair.label}: ${pair.src} does not exist`);
      continue;
    }
    const stat = fs.lstatSync(pair.src);
    if (stat.isSymbolicLink()) {
      console.log(`[skip] ${pair.label}: ${pair.src} is already a symlink -> ${fs.readlinkSync(pair.src)}`);
      continue;
    }
    if (fs.existsSync(pair.dst)) {
      console.log(`[skip] ${pair.label}: destination ${pair.dst} already exists`);
      continue;
    }
    if (dryRun) {
      console.log(`[dry-run] Would migrate ${pair.label}: ${pair.src} -> ${pair.dst} (preserving modes & symlinking ${pair.src} -> ${pair.dst})`);
      continue;
    }
    fs.cpSync(pair.src, pair.dst, { recursive: true, preserveTimestamps: true, verbatimSymlinks: true });
    if (pair.rewriteManaged) {
      rewriteDir(path.join(pair.dst, 'managed'));
      for (const topFile of ['haproxy.cfg', 'axonwall.env', 'controller.env']) {
        rewriteFileAtomically(path.join(pair.dst, topFile));
      }
    }
    const backup = `${pair.src}.pre-eluvixos`;
    fs.renameSync(pair.src, backup);
    fs.symlinkSync(pair.dst, pair.src);
    console.log(`[migrated] ${pair.label}: ${pair.src} -> ${pair.dst} (backup at ${backup}, compatibility symlink created)`);
  }
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = (args[0] || 'status').toLowerCase();

  switch (cmd) {
    case 'status':
      await cmdStatus();
      break;
    case 'validate':
    case 'check':
      cmdValidate();
      break;
    case 'diff':
      cmdDiff();
      break;
    case 'apply':
    case 'reload': {
      const noConfirm = args.includes('--no-confirm');
      const skipPreflight = args.includes('--skip-preflight');
      await cmdApply(!noConfirm, { skipPreflight });
      break;
    }
    case 'confirm':
      await cmdConfirm();
      break;
    case 'rollback':
      await cmdRollback();
      break;
    case 'zbm':
    case 'be':
    case 'bootenv':
      await cmdZbm(args.slice(1));
      break;
    case 'reboot':
      await cmdReboot(args.slice(1));
      break;
    case 'kexec-status':
      await cmdKexecStatus();
      break;
    case 'update':
    case 'upgrade':
      await cmdUpdate(args.slice(1));
      break;
    case 'kernel':
      await cmdKernel(args.slice(1));
      break;
    case 'plugin':
    case 'plugins':
      await cmdPlugin(args.slice(1));
      break;
    case 'ebpf':
    case 'bpf':
      await cmdEbpf(args.slice(1));
      break;
    case 'harvester':
    case 'threat-harvester':
    case 'blackbox':
      await cmdHarvester(args.slice(1));
      break;
    case 'netflow':
      await cmdNetFlow(args.slice(1));
      break;
    case 'nas':
    case 'zfs':
      await cmdNas(args.slice(1));
      break;
    case 'virt':
    case 'vm':
      await cmdVirt(args.slice(1));
      break;
    case 'edge':
      await cmdEdge(args.slice(1));
      break;
    case 'fleet':
      await cmdFleet(args.slice(1));
      break;
    case 'uki':
      await cmdUki(args.slice(1));
      break;
    case 'k3s':
      await cmdK3s(args.slice(1));
      break;
    case 'import':
    case 'migrate-config':
      await cmdImport(args.slice(1));
      break;
    case 'kubeconfig':
    case 'k8s-config':
    case 'k3s-config':
      await cmdKubeconfig(args.slice(1));
      break;
    case 'mcp':
      await cmdMcp(args.slice(1));
      break;
    case 'cloudinit':
    case 'cloud-init':
      await cmdCloudInit(args.slice(1));
      break;
    case 'config':
    case 'nvim':
    case 'super':
      await cmdConfig(args[1]);
      break;
    case 'dump-json':
      cmdDumpJson();
      break;
    case 'save-json':
      cmdSaveJson(args[1]);
      break;
    case 'edit': {
      const domainArg = args.slice(1).find((a) => !a.startsWith('-'));
      await cmdEdit(domainArg, args.slice(1));
      break;
    }
    case 'export':
      cmdExport();
      break;
    case 'completion':
      cmdCompletion(args.slice(1));
      break;
    case 'migrate-from-axonwall':
      cmdMigrateFromAxonwall(args.slice(1));
      break;
    case '-h':
    case '--help':
    case 'help':
      showHelp();
      break;
    default:
      console.error(`${cRed}Unknown command: ${cmd}${cReset}\n`);
      showHelp();
      process.exit(1);
  }
}

main().catch((err) => {
  console.error(`${cRed}Error:${cReset}`, err?.message || err);
  process.exit(1);
});
