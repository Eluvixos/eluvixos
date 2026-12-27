import {
  type DesiredState,
  type FirewallRule,
  type NatRule,
  type Alias,
  type Interface,
  type MdnsReflectorConfig,
  type UpnpConfig,
  type HaProxyFrontend,
  ThreatHarvesterConfigSchema,
  isWellKnownKnockSequence,
  normalizeAntiLockoutInterfaces,
  inferInterfaceRole,
  isValidFirewallEndpoint,
  isValidPortSpec,
} from '../../schemas/index.js';
import { sanitizeIdentifier, isValidDevice, isValidIPv4, isValidIPv6, isValidCIDR, isValidMAC, isValidPortRange } from '../../util/index.js';
import { isPluginEnabled, resolveCapabilities } from '../../plugins/index.js';
// Batch 0: the nft compiler no longer imports plugin compilers directly.
// Every plugin compiler is reached through the hook registry
// (./plugin-hooks.js), which is the single composition root; the core
// firewall/DHCP/DNS/VPN compilers below are not plugins and stay direct.
import {
  collectHookFail2banContributions,
  collectHookRecordDeclarations,
  getFreeIpaExposedPorts,
  getNftPluginHook,
  resolveWafSslCertStem,
  sanitizeHaProxyHostname,
  type CompileFile,
  type NftHookContext,
  type VirtBundleContribution,
} from './plugin-hooks.js';
import type { CompiledIpsec } from '../ipsec/index.js';
import { compileGeoIp, COUNTRY_CIDR_TABLE } from '../geoip/index.js';
import { compileNas } from '../nas/index.js';
import { compileK3s } from '../k3s/index.js';
import { haEffectiveRole, haPrimaryPeerAddress } from '../ha/topology.js';
import { compileKeaDhcp4 } from '../kea/index.js';
import { compileUnbound, type UnboundConvergedRecord } from '../unbound/index.js';
import { compileWireGuard, compileWireGuardInstance } from '../wireguard/index.js';
import { compileAcmeManagedConfig } from '../acme/index.js';
import { compileTrafficShaper } from '../tc/index.js';

function getEnabledExtraWireGuardInstances(state: DesiredState) {
  const seen = new Set<string>(['wg0']);
  const out = [];
  for (const inst of state.wireguard?.additionalInstances ?? []) {
    if (!inst.enabled || !/^wg[0-9]{1,2}$/.test(inst.name) || seen.has(inst.name)) continue;
    seen.add(inst.name);
    out.push(inst);
  }
  return out;
}

function appendHostedEdgeBridgeForwardRules(lines: string[], state: DesiredState): void {
  const seen = new Set<string>();
  if (state.hostedEdge?.enabled) {
    const rawWanBridge = (state.hostedEdge.wan?.bridgeName || 'br-wan').trim();
    const wanBridge = isValidDevice(rawWanBridge) ? rawWanBridge : 'br-wan';
    const rawLanBridge = (state.hostedEdge.lan?.bridgeName || 'br-lan').trim();
    const lanBridge = isValidDevice(rawLanBridge) ? rawLanBridge : 'br-lan';
    lines.push(`    iifname "${wanBridge}" oifname "${wanBridge}" accept comment "hosted-edge-wan-bridge-l2"`);
    lines.push(`    iifname "${lanBridge}" oifname "${lanBridge}" accept comment "hosted-edge-lan-bridge-l2"`);
    seen.add(wanBridge);
    seen.add(lanBridge);
  }
  for (const br of state.bridges ?? []) {
    const brName = (br.name || '').trim();
    if (!brName || !isValidDevice(brName) || seen.has(brName)) continue;
    lines.push(`    iifname "${brName}" oifname "${brName}" accept comment "bridge-l2-forward"`);
    seen.add(brName);
  }
}

// Docker bridges (docker0 + per-network br-<id>) are created by Docker
// outside Axonwall's desired state (e.g. a Kasm workspace agent), so the
// compiler cannot enumerate them; match by name pattern like cni0/flannel*
// for K3s. The br-* pattern must never swallow Axonwall-managed bridges
// (hosted-edge br-wan/br-lan, configured bridges, explicit interfaces),
// whose traffic has to stay under firewall policy -- hence the exclusion
// set.
// Hunt #2 S5-1: these accepts used to be unconditional, in both host and
// firewall mode, placed before the per-interface dispatcher -- any
// docker0/br-* device (any container network, anything that can create a
// br-* interface) got full host input and unrestricted forwarding,
// bypassing every user rule. They are now emitted ONLY when the operator
// explicitly opts in via containerBridgeTrust.enabled (default OFF).
// Container egress then needs explicit rules (or the opt-in, accepting
// the old Kasm bring-up behaviour knowingly).
function dockerBridgeExclusions(state: DesiredState): string[] {
  const excluded = new Set<string>(['br-wan', 'br-lan']);
  const addIfBridge = (name: string | undefined) => {
    const dev = (name || '').trim();
    if (dev.startsWith('br-') && isValidDevice(dev)) excluded.add(dev);
  };
  addIfBridge(state.hostedEdge?.wan?.bridgeName);
  addIfBridge(state.hostedEdge?.lan?.bridgeName);
  for (const br of state.bridges ?? []) addIfBridge(br.name);
  for (const iface of state.interfaces ?? []) addIfBridge(iface.device);
  return [...excluded].sort();
}

function dockerBridgeAcceptRule(state: DesiredState, dir: 'iifname' | 'oifname', comment: string): string[] {
  if (state.containerBridgeTrust?.enabled !== true) return [];
  const excluded = dockerBridgeExclusions(state)
    .map((dev) => `"${dev}"`)
    .join(', ');
  return [
    `    ${dir} "docker0" accept comment "${comment}"`,
    `    ${dir} "br-*" ${dir} != { ${excluded} } accept comment "${comment}"`,
  ];
}

// Hunt #2 S5-3: quick/schedule semantics. The simulator evaluates rules
// in sortOrder, remembers the last match, and stops at the first matching
// quick rule -- so the verdict is: first matching quick rule if any, else
// the LAST matching non-quick rule. nft chains are first-match terminal,
// which is equivalent if we emit quick rules first (original order) and
// non-quick rules after them in REVERSE order (first emitted match = last
// in original order). Direction subsets preserve this ordering.
export function compareRulesForQuickSemantics(a: FirewallRule, b: FirewallRule): number {
  const aQuick = a.quick !== false;
  const bQuick = b.quick !== false;
  if (aQuick !== bQuick) return aQuick ? -1 : 1;
  return aQuick ? a.sortOrder - b.sortOrder : b.sortOrder - a.sortOrder;
}

function appendDockerBridgeForwardRules(lines: string[], state: DesiredState): void {
  lines.push(...dockerBridgeAcceptRule(state, 'iifname', 'docker-bridge-forward'));
  lines.push(...dockerBridgeAcceptRule(state, 'oifname', 'docker-bridge-forward'));
}

function dockerBridgeInputRules(state: DesiredState): string[] {
  return dockerBridgeAcceptRule(state, 'iifname', 'docker-bridge-input');
}

export interface CompileResult {
  nftScript: string;
  files: CompileFile[];
  reloadServices: string[];
  warnings: string[];
}

interface ResolvedHeadscaleWanInvite {
  enabled: boolean;
  bindPort: number;
  hostname: string;
  certName: string;
  autoWindow: boolean;
  requirePin: boolean;
  exposeHeadscaleControl: boolean;
  rawAllowedCidrsCount: number;
  allowedV4: string[];
  allowedV6: string[];
  knockEnabled: boolean;
  knockProtocol: 'tcp' | 'udp';
  knockSequence: number[];
  knockStepTimeoutSec: number;
  knockOpenDurationSec: number;
}

function resolveHeadscaleWanInviteSettings(
  state: DesiredState,
  warnings: string[],
): ResolvedHeadscaleWanInvite {
  const hs = state.headscale;
  const wan = hs?.wanInvite;
  const enabled = Boolean(hs?.enabled && wan?.enabled);

  const rawPort = wan?.bindPort ?? 8443;
  const bindPort = Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : 8443;
  if (enabled && bindPort !== rawPort) {
    warnings.push(`Invalid Headscale WAN invite bindPort '${rawPort}'; defaulted to 8443.`);
  }

  const hostname = sanitizeHaProxyHostname(wan?.hostname);
  if (enabled && !hostname) {
    warnings.push(
      'Headscale WAN invite listener is enabled without a public hostname; SNI/Host strict pinning will not be enforced until a hostname is set.',
    );
  }

  const certName = (wan?.certName || 'hub').trim().replace(/[^a-zA-Z0-9_-]/g, '_') || 'hub';
  const autoWindow = wan?.autoWindow !== false;
  const requirePin = Boolean(wan?.requirePin);
  const exposeHeadscaleControl = Boolean(wan?.exposeHeadscaleControl);

  const rawCidrs = (wan?.allowedCidrs ?? []).map((c) => c.trim()).filter(Boolean);
  const allowedV4: string[] = [];
  const allowedV6: string[] = [];
  for (const entry of rawCidrs) {
    if (isValidIPv4(entry) || (isValidCIDR(entry) && !entry.includes(':'))) {
      allowedV4.push(entry);
    } else if (isValidIPv6(entry) || (isValidCIDR(entry) && entry.includes(':'))) {
      allowedV6.push(entry);
    } else if (enabled) {
      warnings.push(`Ignored invalid Headscale WAN invite allowedCidr entry '${entry}'.`);
    }
  }

  const rawKnock = wan?.portKnocking;
  let knockEnabled = Boolean(enabled && rawKnock?.enabled);
  const knockProtocol: 'tcp' | 'udp' = rawKnock?.protocol === 'tcp' ? 'tcp' : 'udp';
  // R5-D-M1: no fallback sequence. A missing/empty sequence disables
  // knocking with a warning instead of substituting the publicly-known
  // default; an explicit sequence equal to that default compiles but warns.
  const candidateSeq = (rawKnock?.sequence ?? []).filter(
    (p) => Number.isInteger(p) && p >= 1024 && p <= 65535,
  );
  const distinctSeq = new Set(candidateSeq);

  if (knockEnabled) {
    if (candidateSeq.length < 2 || candidateSeq.length > 5 || distinctSeq.size !== candidateSeq.length) {
      warnings.push(
        'Headscale WAN invite port knocking requires 2 to 5 distinct ports in 1024-65535; knocking rules disabled until corrected.',
      );
      knockEnabled = false;
    } else if (distinctSeq.has(bindPort)) {
      warnings.push(
        `Headscale WAN invite knock sequence cannot include the HTTPS invite port (${bindPort}); knocking rules disabled.`,
      );
      knockEnabled = false;
    } else if (isWellKnownKnockSequence(candidateSeq)) {
      warnings.push(
        'Headscale WAN invite port-knock sequence is the publicly-known default (41821, 52913, 38477); anyone who has read the repository knows it. Generate a new random sequence before relying on knocking.',
      );
    }
  }

  const rawStep = rawKnock?.stepTimeoutSec ?? 15;
  const knockStepTimeoutSec = Number.isInteger(rawStep) ? Math.min(60, Math.max(3, rawStep)) : 15;
  const rawOpen = rawKnock?.openDurationSec ?? 900;
  const knockOpenDurationSec = Number.isInteger(rawOpen) ? Math.min(86400, Math.max(60, rawOpen)) : 900;

  if (enabled && exposeHeadscaleControl && autoWindow) {
    warnings.push(
      'Headscale WAN invite co-hosts control plane endpoints while autoWindow is enabled: closing the invite window also closes WAN control-plane access on that port.',
    );
  }

  return {
    enabled,
    bindPort,
    hostname,
    certName,
    autoWindow,
    requirePin,
    exposeHeadscaleControl,
    rawAllowedCidrsCount: rawCidrs.length,
    allowedV4,
    allowedV6,
    knockEnabled,
    knockProtocol,
    knockSequence: candidateSeq,
    knockStepTimeoutSec,
    knockOpenDurationSec,
  };
}

function buildHeadscaleWanInviteNft(
  cfg: ResolvedHeadscaleWanInvite,
  wanDevicesSet: string[],
  lanDevicesSet: string[],
): { setLines: string[]; chainLines: string[]; inputJumpLines: string[] } {
  if (!cfg.enabled) {
    return { setLines: [], chainLines: [], inputJumpLines: [] };
  }

  const setLines: string[] = [];
  const chainLines: string[] = [];
  const inputJumpLines: string[] = [];

  setLines.push('  # Headscale WAN Invite Access sets');
  if (cfg.autoWindow) {
    setLines.push('  set headscale_wan_window_ports {');
    setLines.push('    type inet_service;');
    setLines.push('    flags timeout;');
    setLines.push('  }');
  }
  if (cfg.allowedV4.length > 0) {
    setLines.push('  set headscale_wan_allowed_v4 {');
    setLines.push('    type ipv4_addr;');
    setLines.push('    flags interval;');
    setLines.push('    auto-merge;');
    setLines.push(`    elements = { ${cfg.allowedV4.join(', ')} };`);
    setLines.push('  }');
  }
  if (cfg.allowedV6.length > 0) {
    setLines.push('  set headscale_wan_allowed_v6 {');
    setLines.push('    type ipv6_addr;');
    setLines.push('    flags interval;');
    setLines.push('    auto-merge;');
    setLines.push(`    elements = { ${cfg.allowedV6.join(', ')} };`);
    setLines.push('  }');
  }
  if (cfg.knockEnabled) {
    const seqLen = cfg.knockSequence.length;
    for (let stage = 1; stage < seqLen; stage += 1) {
      setLines.push(`  set headscale_knock_s${stage}_v4 {`);
      setLines.push('    type ipv4_addr;');
      setLines.push('    size 1024;');
      setLines.push('    flags dynamic, timeout;');
      setLines.push(`    timeout ${cfg.knockStepTimeoutSec}s;`);
      setLines.push('  }');
      setLines.push(`  set headscale_knock_s${stage}_v6 {`);
      setLines.push('    type ipv6_addr;');
      setLines.push('    size 1024;');
      setLines.push('    flags dynamic, timeout;');
      setLines.push(`    timeout ${cfg.knockStepTimeoutSec}s;`);
      setLines.push('  }');
    }
    setLines.push('  set headscale_knock_allow_v4 {');
    setLines.push('    type ipv4_addr;');
    setLines.push('    size 1024;');
    setLines.push('    flags dynamic, timeout;');
    setLines.push(`    timeout ${cfg.knockOpenDurationSec}s;`);
    setLines.push('  }');
    setLines.push('  set headscale_knock_allow_v6 {');
    setLines.push('    type ipv6_addr;');
    setLines.push('    size 1024;');
    setLines.push('    flags dynamic, timeout;');
    setLines.push(`    timeout ${cfg.knockOpenDurationSec}s;`);
    setLines.push('  }');
  }
  setLines.push('');

  chainLines.push('  chain headscale_wan_invite {');
  if (cfg.rawAllowedCidrsCount > 0) {
    if (cfg.allowedV4.length === 0 && cfg.allowedV6.length === 0) {
      // Fail closed when operator configured CIDRs but all were invalid.
      chainLines.push('    return');
    } else {
      if (cfg.allowedV4.length > 0) {
        chainLines.push('    ip saddr != @headscale_wan_allowed_v4 return');
      } else {
        chainLines.push('    meta nfproto ipv4 return');
      }
      if (cfg.allowedV6.length > 0) {
        chainLines.push('    ip6 saddr != @headscale_wan_allowed_v6 return');
      } else {
        chainLines.push('    meta nfproto ipv6 return');
      }
    }
  }

  if (cfg.knockEnabled) {
    const seqLen = cfg.knockSequence.length;
    const matchPort = (port: number): string =>
      cfg.knockProtocol === 'tcp'
        ? `tcp flags & (fin|syn|rst|ack) == syn tcp dport ${port}`
        : `udp dport ${port}`;
    const dropKnockPort = (port: number): string =>
      cfg.knockProtocol === 'tcp' ? `tcp dport ${port}` : `udp dport ${port}`;

    // Evaluate knock stages in reverse order so one packet cannot advance multiple stages.
    // Separate rate-limited dynamic set updates from unconditional port drops so floods above 10/s still drop.
    for (let idx = seqLen - 1; idx >= 0; idx -= 1) {
      const port = cfg.knockSequence[idx]!;
      const pMatch = matchPort(port);
      const pDrop = dropKnockPort(port);
      if (idx === seqLen - 1) {
        chainLines.push(
          `    ip saddr @headscale_knock_s${idx}_v4 ${pMatch} meter headscale_knock_rl_unlock_v4 size 1024 { ip saddr limit rate 10/second } update @headscale_knock_allow_v4 { ip saddr timeout ${cfg.knockOpenDurationSec}s } comment "headscale-knock-unlock-v4"`,
        );
        chainLines.push(
          `    ip6 saddr @headscale_knock_s${idx}_v6 ${pMatch} meter headscale_knock_rl_unlock_v6 size 1024 { ip6 saddr limit rate 10/second } update @headscale_knock_allow_v6 { ip6 saddr timeout ${cfg.knockOpenDurationSec}s } comment "headscale-knock-unlock-v6"`,
        );
        chainLines.push(`    ${pDrop} drop comment "headscale-knock-unlock-drop"`);
      } else if (idx > 0) {
        const nextStage = idx + 1;
        chainLines.push(
          `    ip saddr @headscale_knock_s${idx}_v4 ${pMatch} meter headscale_knock_rl_s${nextStage}_v4 size 1024 { ip saddr limit rate 10/second } update @headscale_knock_s${nextStage}_v4 { ip saddr timeout ${cfg.knockStepTimeoutSec}s } comment "headscale-knock-s${nextStage}-v4"`,
        );
        chainLines.push(
          `    ip6 saddr @headscale_knock_s${idx}_v6 ${pMatch} meter headscale_knock_rl_s${nextStage}_v6 size 1024 { ip6 saddr limit rate 10/second } update @headscale_knock_s${nextStage}_v6 { ip6 saddr timeout ${cfg.knockStepTimeoutSec}s } comment "headscale-knock-s${nextStage}-v6"`,
        );
        chainLines.push(`    ${pDrop} drop comment "headscale-knock-s${nextStage}-drop"`);
      } else {
        // R5-D-L5: the per-source meters below are per-IP, so spoofed
        // sources each get their own 10/s budget and can jointly fill the
        // 1024-entry stage sets, evicting legitimate knockers. A global
        // cap on first-knock packets (20/s across all sources) bounds new
        // stage-1 entries to ~300 per 15s step timeout — below the set
        // size — so a flood cannot fill the sets. Legitimate knocking is
        // a handful of packets per second at most; this is a DoS guard,
        // not a bypass fix.
        chainLines.push(
          `    meta nfproto ipv4 ${pMatch} limit rate over 20/second drop comment "headscale-knock-s1-global-rate-v4"`,
        );
        chainLines.push(
          `    meta nfproto ipv6 ${pMatch} limit rate over 20/second drop comment "headscale-knock-s1-global-rate-v6"`,
        );
        chainLines.push(
          `    meta nfproto ipv4 ${pMatch} meter headscale_knock_rl_s1_v4 size 1024 { ip saddr limit rate 10/second } update @headscale_knock_s1_v4 { ip saddr timeout ${cfg.knockStepTimeoutSec}s } comment "headscale-knock-s1-v4"`,
        );
        chainLines.push(
          `    meta nfproto ipv6 ${pMatch} meter headscale_knock_rl_s1_v6 size 1024 { ip6 saddr limit rate 10/second } update @headscale_knock_s1_v6 { ip6 saddr timeout ${cfg.knockStepTimeoutSec}s } comment "headscale-knock-s1-v6"`,
        );
        chainLines.push(`    ${pDrop} drop comment "headscale-knock-s1-drop"`);
      }
    }
  }

  const portExpr = cfg.autoWindow ? '@headscale_wan_window_ports' : `${cfg.bindPort}`;
  if (cfg.knockEnabled) {
    chainLines.push(
      `    ip saddr @headscale_knock_allow_v4 tcp dport ${portExpr} accept comment "headscale-wan-invite-knock-v4"`,
    );
    chainLines.push(
      `    ip6 saddr @headscale_knock_allow_v6 tcp dport ${portExpr} accept comment "headscale-wan-invite-knock-v6"`,
    );
  } else {
    chainLines.push(`    tcp dport ${portExpr} accept comment "headscale-wan-invite"`);
  }
  chainLines.push('  }');
  chainLines.push('');

  if (lanDevicesSet.length > 0) {
    const lanExpr = lanDevicesSet.length === 1 ? lanDevicesSet[0]! : `{ ${lanDevicesSet.join(', ')} }`;
    inputJumpLines.push(`    iifname ${lanExpr} tcp dport ${cfg.bindPort} accept comment "headscale-wan-invite-lan"`);
  }
  if (wanDevicesSet.length > 0) {
    const wanExpr = wanDevicesSet.length === 1 ? wanDevicesSet[0]! : `{ ${wanDevicesSet.join(', ')} }`;
    inputJumpLines.push(`    iifname ${wanExpr} jump headscale_wan_invite`);
  } else {
    inputJumpLines.push('    jump headscale_wan_invite');
  }

  return { setLines, chainLines, inputJumpLines };
}

function buildNasAndK3sInputRules(
  state: DesiredState,
  ifDeviceMap: Map<string, string>,
  nasEnabled: boolean,
  k3sEnabled: boolean,
  firewallEnabled = true,
): string[] {
  const hostRules: string[] = [];
  // In Host Mode (core-firewall disabled), there is no WAN perimeter: all enabled host interfaces
  // (including eth0 on 1-NIC nodes) are trusted cluster/storage interfaces.
  const trustedDevs = state.interfaces
    .filter((i) => i.enabled && (!firewallEnabled || inferInterfaceRole(i) !== 'wan') && isValidDevice(i.device))
    .map((i) => `"${i.device}"`);

  if (state.ha?.enabled && state.ha.syncInterface) {
    const syncDev = ifDeviceMap.get(state.ha.syncInterface) || state.ha.syncInterface;
    if (isValidDevice(syncDev)) {
      if (!trustedDevs.includes(`"${syncDev}"`)) {
        trustedDevs.push(`"${syncDev}"`);
      }
      // Open the port the unified HA sync server actually listens on
      // (sqliteSync.listenPort, default 9876 — state, DB, ZFS and K3s-token
      // endpoints all share it). The previous hardcoded { 8443, 9443 } pair
      // matched no listener in the tree and left the real sync port closed
      // under the compiled input-drop policy (audit S-04).
      const configuredPort = state.ha.sqliteSync?.listenPort;
      const syncPort =
        typeof configuredPort === 'number' && Number.isInteger(configuredPort) && configuredPort >= 1 && configuredPort <= 65535
          ? configuredPort
          : 9876;
      const configuredCtPort = state.ha.conntrackSync?.port;
      const conntrackPort =
        typeof configuredCtPort === 'number' && Number.isInteger(configuredCtPort) && configuredCtPort >= 1 && configuredCtPort <= 65535
          ? configuredCtPort
          : 3780;
      const ctRawIf = state.ha.conntrackSync?.interface || state.ha.syncInterface;
      const ctDev = ctRawIf ? ifDeviceMap.get(ctRawIf) || ctRawIf : syncDev;
      hostRules.push(`    iifname "${syncDev}" tcp dport ${syncPort} accept comment "ha-state-and-zfs-sync"`);
      hostRules.push(`    iifname "${syncDev}" tcp dport 636 accept comment "ha-openldap-ldaps-syncrepl"`);
      hostRules.push(`    iifname "${syncDev}" udp dport 123 accept comment "ha-chrony-ntp-sync"`);
      hostRules.push(`    iifname "${syncDev}" udp dport ${conntrackPort} accept comment "ha-conntrackd-sync"`);
      hostRules.push(`    iifname "${syncDev}" ip protocol igmp accept comment "ha-igmp"`);
      if (isValidDevice(ctDev) && ctDev !== syncDev) {
        hostRules.push(`    iifname "${ctDev}" udp dport ${conntrackPort} accept comment "ha-conntrackd-sync"`);
        hostRules.push(`    iifname "${ctDev}" ip protocol igmp accept comment "ha-igmp"`);
      }
    }
  }

  if (state.ha?.enabled) {
    const vrrpDevs = new Set<string>();
    if (state.ha.syncInterface) {
      const syncDev = ifDeviceMap.get(state.ha.syncInterface) || state.ha.syncInterface;
      if (isValidDevice(syncDev)) {
        vrrpDevs.add(syncDev);
      }
    }
    for (const vi of state.ha.vrrpInstances ?? []) {
      const rawIf = vi.interface || state.ha.syncInterface;
      if (!rawIf) continue;
      const vrrpDev = ifDeviceMap.get(rawIf) || rawIf;
      if (isValidDevice(vrrpDev)) {
        vrrpDevs.add(vrrpDev);
      }
    }
    for (const dev of vrrpDevs) {
      hostRules.push(`    iifname "${dev}" ip protocol 112 accept comment "ha-vrrp"`);
    }
  }

  if (firewallEnabled && trustedDevs.length === 0) {
    return hostRules;
  }
  const devSet = trustedDevs.length > 0 ? `iifname { ${trustedDevs.join(', ')} } ` : '';

  if (nasEnabled) {
    hostRules.push('    # NAS Plugin (core-nas): SMB, NFSv4, iSCSI, and S3 Service Ports');
    hostRules.push(`    ${devSet}tcp dport { 139, 445 } accept comment "nas-smb"`);
    if (state.nas?.wsddEnabled !== false && (state.nas?.smbShares?.length ?? 0) > 0) {
      hostRules.push(`    ${devSet}udp dport 3702 accept comment "nas-wsdd-discovery"`);
      hostRules.push(`    ${devSet}tcp dport 5357 accept comment "nas-wsdd-http"`);
    }
    hostRules.push(`    ${devSet}meta l4proto { tcp, udp } th dport { 111, 2049 } accept comment "nas-nfsv4"`);
    hostRules.push(`    ${devSet}tcp dport 3260 accept comment "nas-iscsi"`);
    if (state.nas?.s3?.enabled) {
      const s3Port =
        Number.isInteger(state.nas.s3.listenPort) && state.nas.s3.listenPort >= 1 && state.nas.s3.listenPort <= 65535
          ? state.nas.s3.listenPort
          : 9000;
      const s3Console =
        Number.isInteger(state.nas.s3.consolePort) && state.nas.s3.consolePort >= 1 && state.nas.s3.consolePort <= 65535
          ? state.nas.s3.consolePort
          : 9001;
      hostRules.push(`    ${devSet}tcp dport { ${s3Port}, ${s3Console} } accept comment "nas-s3-minio"`);
    }
  }

  if (k3sEnabled) {
    hostRules.push('    # Kubernetes Plugin (core-k3s): K3s Control Plane & OpenEBS Distributed Storage');
    hostRules.push(`    ${devSet}tcp dport { 6443, 10250, 2379, 2380, 10124, 9500 } accept comment "k3s-and-openebs-tcp"`);
    hostRules.push(`    ${devSet}tcp dport { 636, 8444 } accept comment "lan-k3s-openldap-ldaps-and-headscale"`);
    hostRules.push(`    ${devSet}udp dport { 8472, 51820, 51821 } accept comment "k3s-flannel-mesh"`);
    hostRules.push('    iifname "cni0" accept comment "k3s-cni0"');
    hostRules.push('    iifname "flannel*" accept comment "k3s-flannel"');
    if (state.k3s?.cniPlugin === 'cilium-ebpf') {
      hostRules.push(`    ${devSet}tcp dport { 4240, 4244, 4245 } accept comment "k3s-cilium-health-hubble"`);
      hostRules.push(`    ${devSet}udp dport { 8472, 6081 } accept comment "k3s-cilium-overlay"`);
      hostRules.push('    iifname "cilium*" accept comment "k3s-cilium-host"');
      hostRules.push('    iifname "lxc*" accept comment "k3s-cilium-pod"');
    }
  }

  return hostRules;
}

function synthesizeConvergedDnsRecords(state: DesiredState): UnboundConvergedRecord[] {
  const records: UnboundConvergedRecord[] = [];
  const baseDomain = (state.system?.domain || 'axonwall.local').replace(/^\.+|\.+$/g, '');

  const dhcpMacToIp = new Map<string, string>();
  for (const sub of state.dhcp?.subnets ?? []) {
    for (const m of sub.staticMappings ?? []) {
      if (m.mac && m.ip) {
        dhcpMacToIp.set(m.mac.toLowerCase(), m.ip);
      }
    }
  }

  if (state.dns?.autoRegisterVirtHosts !== false && state.virt) {
    for (const vm of state.virt.vms ?? []) {
      if (!vm.enabled) continue;
      const ipCfg = vm.cloudInit?.ipConfig || '';
      const m = ipCfg.match(/(?:^|,|ip=)([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?:\/\d+)?/);
      const staticIp =
        (m && m[1] ? m[1] : '') ||
        (vm.nics ?? []).map((n) => (n.mac ? dhcpMacToIp.get(n.mac.toLowerCase()) : undefined)).find(Boolean) ||
        '';
      if (staticIp && isValidIPv4(staticIp)) {
        const cleanHost = vm.name.replace(/[^a-zA-Z0-9-]/g, '-').toLowerCase();
        if (cleanHost) {
          records.push({
            fqdn: `${cleanHost}.${baseDomain}`,
            ip: staticIp,
            comment: `kvm-vm-${vm.vmid}`,
          });
        }
      }
    }
    for (const ct of state.virt.containers ?? []) {
      if (!ct.enabled) continue;
      const staticIp =
        (ct.nics ?? [])
          .map((n) => {
            if (n.mac && dhcpMacToIp.has(n.mac.toLowerCase())) {
              return dhcpMacToIp.get(n.mac.toLowerCase());
            }
            const maybeIp = (n.vnet || '').split('/')[0]?.trim();
            return maybeIp && isValidIPv4(maybeIp) ? maybeIp : undefined;
          })
          .find(Boolean) || '';
      const rawHost = (ct.hostname || '').replace(/[^a-zA-Z0-9-]/g, '-').toLowerCase();
      if (staticIp && rawHost) {
        records.push({
          fqdn: `${rawHost}.${baseDomain}`,
          ip: staticIp,
          comment: `lxc-ct-${ct.ctid}`,
        });
      }
    }
  }

  if (state.dns?.autoRegisterK3sIngresses !== false && state.k3s?.workloads?.length) {
    const lanIface =
      state.interfaces.find((i) => i.enabled && i.name === 'lan' && i.ipv4Address) ||
      state.interfaces.find((i) => i.enabled && inferInterfaceRole(i) === 'lan' && i.ipv4Address);
    const vipIp = state.virtualIps?.[0]?.ip?.split('/')[0]?.trim();
    const targetIp = vipIp || lanIface?.ipv4Address?.split('/')[0]?.trim();
    if (targetIp) {
      for (const wl of state.k3s.workloads) {
        if (!wl.enabled || !wl.ingressHostname) continue;
        const cleanFqdn = wl.ingressHostname.trim().replace(/\.$/, '');
        if (cleanFqdn) {
          records.push({
            fqdn: cleanFqdn,
            ip: targetIp,
            comment: `k3s-ingress-${wl.name}`,
          });
        }
      }
    }
  }

  return records;
}

function compileAvahiReflectorConf(cfg: MdnsReflectorConfig, ifDeviceMap: Map<string, string>): string {
  const devs = (cfg.interfaces ?? [])
    .map((n) => ifDeviceMap.get(n) || n)
    .filter(isValidDevice);
  const lines = [
    '# Axonwall mDNS / Bonjour Reflector (/etc/avahi/avahi-daemon.conf)',
    '[server]',
    `use-ipv4=yes`,
    `use-ipv6=${cfg.enableIpv6 !== false ? 'yes' : 'no'}`,
    ...(devs.length > 0 ? [`allow-interfaces=${devs.join(',')}`] : []),
    'ratelimit-interval-usec=1000000',
    'ratelimit-burst=1000',
    '',
    '[reflector]',
    `enable-reflector=${cfg.enabled ? 'yes' : 'no'}`,
    'reflect-ipv=no',
    '',
    '[publish]',
    'disable-publishing=yes',
    '',
  ];
  return lines.join('\n');
}

function compileMiniupnpdConf(cfg: UpnpConfig, ifDeviceMap: Map<string, string>): string {
  const extDev = ifDeviceMap.get(cfg.externalInterface || 'wan') || cfg.externalInterface || 'eth0';
  const intDevs = (cfg.internalInterfaces ?? ['lan'])
    .map((n) => ifDeviceMap.get(n) || n)
    .filter(isValidDevice);
  const lines = [
    '# Axonwall UPnP IGD & NAT-PMP/PCP (/etc/miniupnpd/miniupnpd.conf)',
    `ext_ifname=${isValidDevice(extDev) ? extDev : 'eth0'}`,
    ...intDevs.map((d) => `listening_ip=${d}`),
    `enable_natpmp=${cfg.enableNatPmp !== false ? 'yes' : 'no'}`,
    `enable_upnp=${cfg.enableUpnp !== false ? 'yes' : 'no'}`,
    `secure_mode=${cfg.secureMode !== false ? 'yes' : 'no'}`,
    'system_uptime=yes',
    'clean_ruleset_interval=600',
    ...(cfg.stunHost ? [`ext_perform_stun=yes`, `ext_stun_host=${cfg.stunHost.replace(/[^a-zA-Z0-9_.-]/g, '')}`] : []),
    'upnp_table_name=axonwall',
    'upnp_nat_table_name=axonwall',
    'upnp_forward_chain=upnp_forward',
    'upnp_nat_chain=upnp_prerouting',
    'upnp_nat_postrouting_chain=upnp_postrouting',
  ];
  for (const acl of cfg.acls ?? []) {
    const safePorts = acl.externalPorts.replace(/[^0-9-]/g, '');
    const safeIntPorts = (acl.internalPorts || '1024-65535').replace(/[^0-9-]/g, '');
    const safeSub = acl.internalCidr.replace(/[^0-9a-fA-F:./]/g, '');
    const safeAction = acl.action === 'deny' ? 'deny' : 'allow';
    if (safePorts && safeIntPorts && isValidPortRange(safePorts) && isValidPortRange(safeIntPorts) && isValidCIDR(safeSub)) {
      lines.push(`${safeAction} ${safePorts} ${safeSub} ${safeIntPorts}`);
    }
  }
  lines.push('deny 0-65535 0.0.0.0/0 0-65535', '');
  return lines.join('\n');
}

export interface CompileNftablesOptions {
  hostedEdgeZtpToken?: string;
  hostedEdgeCaCertPem?: string;
}

export function compileNftables(state: DesiredState, opts?: CompileNftablesOptions): CompileResult {
  const lines: string[] = [];
  const warnings: string[] = [];
  const files: CompileFile[] = [];
  const reloadServices: string[] = [];

  const capabilities = resolveCapabilities(state);

  // Batch 0: plugin contributions flow through the hook registry. The
  // helpers below are the only two call shapes; each hook owns its
  // enabled-gating and returns empty contributions when disabled.
  const emitHookFiles = (pluginId: string, ctx?: NftHookContext): void => {
    const out = getNftPluginHook(pluginId)?.compileFiles?.(state, ctx);
    if (!out) return;
    files.push(...out.files);
    if (out.reloadServices) reloadServices.push(...out.reloadServices);
    if (out.warnings) warnings.push(...out.warnings);
  };
  const nftRulesFor = (pluginId: string, ctx?: NftHookContext): string[] =>
    getNftPluginHook(pluginId)?.compileNftRules?.(state, ctx)?.rules ?? [];

  // Helper to map interfaces to system devices and roles early for service compilers
  const ifDeviceMap = new Map<string, string>();
  const ifRoleMap = new Map<string, 'wan' | 'lan'>();
  for (const iface of state.interfaces) {
    ifDeviceMap.set(iface.name, iface.device);
    ifRoleMap.set(iface.name, inferInterfaceRole(iface));
  }
  const isWanInterfaceName = (ifaceName: string): boolean => {
    const mapped = ifRoleMap.get(ifaceName);
    if (mapped) return mapped === 'wan';
    return inferInterfaceRole({ name: ifaceName }) === 'wan';
  };

  // Emit core-firewall runtime state so axonwalld can stop NGFW-only daemons in Host Mode
  files.push({
    path: '/etc/eluvixos/managed/firewall_config.json',
    content: JSON.stringify(
      {
        enabled: capabilities.firewallEnabled,
      },
      null,
      2,
    ),
    fileMode: 0o600,
  });

  // Emit NAS and K3s runtime bundles whenever state is compiled
  if (state.nas || capabilities.nasEnabled) {
    const nasCompiled = compileNas(state.nas);
    files.push({
      path: '/etc/eluvixos/managed/nas_config.json',
      content: JSON.stringify(
        {
          enabled: capabilities.nasEnabled,
          pools: state.nas?.pools ?? [],
          datasets: state.nas?.datasets ?? [],
          snapshotPolicies: state.nas?.snapshotPolicies ?? [],
          cloudSyncTasks: state.nas?.cloudSyncTasks ?? [],
          smartSchedule: state.nas?.smartSchedule,
          s3: state.nas?.s3,
          wsddEnabled: state.nas?.wsddEnabled !== false,
          smbConf: nasCompiled.smbConf,
          nfsExports: nasCompiled.nfsExports,
          iscsiConf: nasCompiled.iscsiConf,
          lioSaveconfigJson: nasCompiled.lioSaveconfigJson,
          s3EnvConf: nasCompiled.s3EnvConf,
          cloudSyncCommands: nasCompiled.cloudSyncCommands,
        },
        null,
        2,
      ),
      fileMode: 0o600,
    });
    if (capabilities.nasEnabled && (state.nas?.iscsiTargets?.length ?? 0) > 0) {
      files.push({
        path: '/etc/rtslib-fb-target/saveconfig.json',
        content: nasCompiled.lioSaveconfigJson,
        fileMode: 0o600,
      });
    }
    if (capabilities.nasEnabled && state.nas?.s3?.enabled && nasCompiled.s3EnvConf) {
      files.push({
        path: '/etc/default/minio',
        content: nasCompiled.s3EnvConf,
        fileMode: 0o600,
      });
    }
  }

  if (state.k3s || capabilities.k3sEnabled) {
    const k3sCompiled = compileK3s(state);
    const effectiveRole = haEffectiveRole(state.ha);
    const effectivePeer = haPrimaryPeerAddress(state.ha);
    const effectiveSecret =
      state.ha?.sqliteSync?.authToken ||
      state.ha?.vrrpInstances?.[0]?.authPassword ||
      '';
    files.push({
      path: '/etc/eluvixos/managed/k3s_config.json',
      content: JSON.stringify(
        {
          enabled: capabilities.k3sEnabled,
          haEnabled: Boolean(state.ha?.enabled),
          role: effectiveRole,
          haRole: effectiveRole,
          peerIp: effectivePeer,
          haPeerAddress: effectivePeer,
          syncPort: state.ha?.sqliteSync?.listenPort ?? state.ha?.peerPort ?? 9876,
          authToken: effectiveSecret,
          haSharedSecret: effectiveSecret,
          autoJoinHaPeer: state.k3s?.autoJoinHaPeer !== false,
          cniPlugin: state.k3s?.cniPlugin || 'flannel',
          haTopology: state.k3s?.haTopology || 'embedded-etcd',
          etcdSnapshots: state.k3s?.etcdSnapshots,
          zfsLocalPvPool:
            state.k3s?.openEbs?.zfsLocalPvPool ||
            (state.k3s?.profile === 'barebones-storage' ? 'tank/k8s' : 'tank'),
          replicatedPool: state.k3s?.openEbs?.replicatedBackingPool || 'tank/openebs-replicated',
          k3sConfigYaml: k3sCompiled.k3sConfigYaml,
          openEbsManifestYaml: k3sCompiled.openEbsManifestYaml,
          workloadsManifestYaml: k3sCompiled.workloadsManifestYaml,
          ciliumManifestYaml: k3sCompiled.ciliumManifestYaml,
          serviceLbManifestYaml: k3sCompiled.serviceLbManifestYaml,
        },
        null,
        2,
      ),
      fileMode: 0o600,
    });
    const haproxyOwnsWebPorts =
      Boolean(state.haproxy?.enabled) &&
      (state.haproxy?.frontends ?? []).some((f) => f.bindPort === 80 || f.bindPort === 443);
    if (capabilities.k3sEnabled && !state.k3s?.disableTraefik && haproxyOwnsWebPorts) {
      files.push({
        path: '/var/lib/rancher/k3s/server/manifests/axonwall-traefik-config.yaml',
        content: [
          '# Managed by Axonwall: switch K3s Traefik to ClusterIP so HAProxy owns host :80/:443',
          'apiVersion: helm.cattle.io/v1',
          'kind: HelmChartConfig',
          'metadata:',
          '  name: traefik',
          '  namespace: kube-system',
          'spec:',
          '  valuesContent: |-',
          '    service:',
          '      type: ClusterIP',
          '',
        ].join('\n'),
        fileMode: 0o644,
      });
    }
  }

  // Emit KVM / LXC Hypervisor (core-virt) runtime configuration. The
  // Hosted Edge VM 100 compiles only with an explicit ZTP token; the
  // missing-token warning stays here (core orchestration over opts).
  const virtHookCtx: NftHookContext = {
    warnings,
    options: {
      hostedEdgeZtpToken: opts?.hostedEdgeZtpToken,
      hostedEdgeCaCertPem: opts?.hostedEdgeCaCertPem,
    },
  };
  if (state.hostedEdge?.enabled) {
    const ztpToken = opts?.hostedEdgeZtpToken?.trim() || state.hostedEdge.ztpToken?.trim() || '';
    if (!ztpToken) {
      warnings.push(
        'hostedEdge.enabled is true but no ZTP token was provided (set AXONWALL_ZTP_TOKEN or hostedEdge.ztpToken); skipped compiling Hosted Edge VM 100 and its WAN/LAN bridges.',
      );
    }
  }
  const virtCompiled = getNftPluginHook<VirtBundleContribution | undefined>(
    'core-virt',
  )?.compileBundle?.(state, virtHookCtx);
  const virtCompiledBundle = virtCompiled?.bundle;
  const compiledHostedEdge = virtCompiled?.hostedEdge;
  emitHookFiles('core-virt', virtHookCtx);

  // Compile IPsec & Traffic Shaper early so XFRM/TC commands are included in netdev reconciliation
  const ipsecCompiled = getNftPluginHook<CompiledIpsec | undefined>(
    'ipsec-strongswan',
  )?.compileBundle?.(state);
  const tcCompiled = state.trafficShaper?.enabled
    ? compileTrafficShaper(state.trafficShaper, state.interfaces)
    : undefined;

  const lxcPluginEnabled = isPluginEnabled('lxc', state);
  const effectiveBridges = [...(state.bridges ?? [])];
  if (compiledHostedEdge) {
    for (const edgeBridge of [compiledHostedEdge.wanBridge, compiledHostedEdge.lanBridge]) {
      if (!effectiveBridges.some((b) => b.name === edgeBridge.name)) {
        effectiveBridges.push(edgeBridge);
      }
    }
  }
  if (lxcPluginEnabled) {
    files.push({
      path: '/etc/default/lxc-net',
      content: '# Managed by Axonwall LXC Plugin (Kea DHCPv4 owns lxcbr0)\nUSE_LXC_BRIDGE="false"\n',
      fileMode: 0o644,
    });
    const hasExplicitLxcbr0 = state.interfaces.some((i) => i.enabled && i.device === 'lxcbr0');
    if (!hasExplicitLxcbr0 && !effectiveBridges.some((b) => b.name === 'lxcbr0')) {
      effectiveBridges.push({
        name: 'lxcbr0',
        members: [],
        vlanFiltering: false,
        stp: false,
        ipv4Address: '10.0.3.1/24',
        description: 'Axonwall Kea-Backed LXC Container Bridge',
      });
    }
  }

  if (
    (state.vlans?.length ?? 0) > 0 ||
    (state.bonds?.length ?? 0) > 0 ||
    effectiveBridges.length > 0 ||
    (state.virtualIps?.length ?? 0) > 0 ||
    (state.vrfs?.length ?? 0) > 0 ||
    (state.routes?.length ?? 0) > 0 ||
    Boolean(tcCompiled) ||
    Boolean(ipsecCompiled?.xfrmSetupCommands.length) ||
    Boolean(virtCompiledBundle?.vxlanCommands.length)
  ) {
    files.push({
      path: '/etc/eluvixos/managed/netdev_config.json',
      content: JSON.stringify(
        {
          vlans: state.vlans ?? [],
          bonds: state.bonds ?? [],
          bridges: effectiveBridges,
          virtualIps: state.virtualIps ?? [],
          vrfs: state.vrfs ?? [],
          routes: state.routes ?? [],
          tcCommands: tcCompiled?.commands ?? [],
          xfrmCommands: ipsecCompiled?.xfrmSetupCommands ?? [],
          vxlanCommands: virtCompiledBundle?.vxlanCommands ?? [],
        },
        null,
        2,
      ),
      fileMode: 0o600,
    });
  }

  // Emit High Availability runtime configuration
  emitHookFiles('high-availability');

  // Emit SD-WAN Gateway & probe configuration (only when core-firewall is enabled)
  if (
    capabilities.firewallEnabled &&
    ((state.gateways && state.gateways.length > 0) || (state.gatewayGroups && state.gatewayGroups.length > 0))
  ) {
    files.push({
      path: '/etc/eluvixos/managed/sdwan_config.json',
      content: JSON.stringify(
        {
          enabled: true,
          gateways: state.gateways || [],
          gatewayGroups: state.gatewayGroups || [],
        },
        null,
        2,
      ),
      fileMode: 0o600,
    });
  }

  // Emit Zero Trust Identity-Aware Proxy (IAP) configuration
  if (state.zeroTrust) {
    files.push({
      path: '/etc/eluvixos/managed/zero_trust_apps.json',
      content: JSON.stringify(state.zeroTrust, null, 2),
      fileMode: 0o600,
    });
  }

  // Emit Vigilante threat defense configuration and K3s manifests
  emitHookFiles('core-vigilante');

  // Emit Vigilant Octo Waffle (VOW) K3s GitOps & App Platform configuration
  emitHookFiles('vigilant-octo-waffle');

  // Emit NetBox DCIM & IPAM K3s deployment bundle and Unbound overrides when configured/enabled
  emitHookFiles('netbox');

  // Emit LibreNMS SNMP/LLDP monitoring bundle and Unbound overrides when configured/enabled
  emitHookFiles('librenms');

  // Emit Topology Studio configuration (including peer endpoints & WAN-excluded lldpd config)
  emitHookFiles('topology-studio');

  // Emit NetFlow / IPFIX / sFlow Collector & Analytics Studio configuration
  emitHookFiles('netflow-collector');

  // Emit unified Edge Observability & Telemetry Offload configuration
  emitHookFiles('observability');

  // Emit High-Level Monitoring, Synthetic Probing & Alerting plugins
  emitHookFiles('gatus-ntfy');
  emitHookFiles('alert-stack');
  emitHookFiles('glitchtip');
  emitHookFiles('beaver-log-ingest');

  // Emit Axonwall Blackbox (ebpf-threat-harvester) configuration when opted-in
  const threatHarvesterPlugin = state.plugins?.find((p) => p.id === 'ebpf-threat-harvester');
  if (state.threatHarvester || threatHarvesterPlugin?.enabled) {
    const parsedHarvester = ThreatHarvesterConfigSchema.parse({
      ...(state.threatHarvester ?? {}),
      enabled: state.threatHarvester?.enabled ?? Boolean(threatHarvesterPlugin?.enabled),
    });
    files.push({
      path: '/etc/eluvixos/managed/threat_harvester_config.json',
      content: JSON.stringify(parsedHarvester, null, 2),
      fileMode: 0o600,
    });
  }

  // Emit Kea DHCPv4 + DHCPv6 + radvd configurations only when core-firewall is enabled
  const logKeaLeases = Boolean(
    state.dhcp?.logLeases ||
      (state.observability?.offload?.enabled &&
        state.observability?.offload?.logs?.enabled !== false &&
        state.observability?.offload?.logs?.keaDhcp?.enabled !== false),
  );
  // dns-authority (slices 1.5-1.6): record declarations are collected
  // across hooks first so the BIND hook renders other plugins'
  // records; the same shape drives Kea D2 qualifying suffix and
  // Unbound forwarding below.
  const dnsAuthorityActive = Boolean(
    isPluginEnabled('dns-authority', state) &&
      state.dnsAuthority?.enabled &&
      state.dnsAuthority.backend !== 'freeipa',
  );
  const dnsAuthorityZones = dnsAuthorityActive
    ? (state.dnsAuthority?.zones ?? []).map((z) => z.name.trim().toLowerCase().replace(/\.$/, ''))
    : [];
  const dnsAuthorityDynamicSuffix =
    dnsAuthorityActive && state.dnsAuthority?.dynamicSubdomain && dnsAuthorityZones.length > 0
      ? `${state.dnsAuthority.dynamicSubdomain}.${dnsAuthorityZones[0]}`
      : undefined;

  if (capabilities.firewallEnabled && state.dhcp) {
    const lxcEnabled = isPluginEnabled('lxc', state);
    const kea = compileKeaDhcp4(state.dhcp, state.interfaces, {
      logLeases: logKeaLeases,
      lxcEnabled,
      ...(dnsAuthorityDynamicSuffix
        ? { ddns: { qualifyingSuffix: dnsAuthorityDynamicSuffix } }
        : {}),
    });
    files.push({
      path: '/etc/kea/kea-dhcp4.conf',
      content: kea.keaDhcp4Config,
      fileMode: 0o644,
    });
    // Bughunt 2026-12-21 F6: surface Kea compile warnings (subnets
    // dropped by pool/reservation validation).
    warnings.push(...(kea.warnings ?? []));
    reloadServices.push('kea-dhcp4-server');
    if (kea.keaDhcp6Config) {
      files.push({
        path: '/etc/kea/kea-dhcp6.conf',
        content: kea.keaDhcp6Config,
        fileMode: 0o644,
      });
      reloadServices.push('kea-dhcp6-server');
    }
    if (kea.radvdConfig) {
      files.push({
        path: '/etc/radvd.conf',
        content: kea.radvdConfig,
        fileMode: 0o644,
      });
      reloadServices.push('radvd');
    }
  }

  // Emit Unbound DNS Resolver configuration (with Converged KVM/LXC/K3s Auto-DNS)
  const logUnboundQueries = Boolean(
    state.dns?.logQueries ||
      (state.observability?.offload?.enabled &&
        state.observability?.offload?.logs?.enabled !== false &&
        state.observability?.offload?.logs?.unboundDns?.enabled),
  );
  if (capabilities.firewallEnabled && state.dns?.enabled) {
    const convergedRecords = synthesizeConvergedDnsRecords(state);
    // Hunt #2 S5-13: only non-WAN interface subnets may query the
    // resolver, and it binds only to loopback + non-WAN addresses.
    // (Previously every interface subnet -- WAN included -- was allowed
    // and Unbound bound all interfaces with all-private-space access.)
    const allowedSubnets: string[] = [];
    const bindAddresses: string[] = ['127.0.0.1', '::1'];
    for (const iface of state.interfaces) {
      if (!iface.enabled) continue;
      if (inferInterfaceRole(iface) === 'wan') continue;
      if (iface.ipv4Address && iface.ipv4Address.includes('/')) {
        const lanCidr = ipv4ToNetworkCidr(iface.ipv4Address);
        if (lanCidr) allowedSubnets.push(lanCidr);
        bindAddresses.push(iface.ipv4Address.split('/')[0]!.trim());
      }
      if (iface.ipv6Address && iface.ipv6Address.includes('/')) {
        allowedSubnets.push(iface.ipv6Address.trim());
        bindAddresses.push(iface.ipv6Address.split('/')[0]!.trim());
      }
    }
    const unbound = compileUnbound(state.dns, state.headscale, convergedRecords, {
      logQueries: logUnboundQueries,
      allowedSubnets,
      bindAddresses,
      ...(dnsAuthorityActive
        ? {
            authorityZones: [
              ...dnsAuthorityZones,
              ...(state.dnsAuthority?.reverseZones ?? []),
            ],
            authorityPort: state.dnsAuthority?.listenPort ?? 5354,
          }
        : {}),
    });
    files.push({
      path: '/etc/unbound/unbound.conf.d/axonwall.conf',
      content: unbound.unboundConfig,
      fileMode: 0o644,
    });
    // Bughunt 2026-12-21 F5: surface Unbound compile warnings (e.g.
    // forward-zone omitted because every upstream was invalid).
    warnings.push(...(unbound.warnings ?? []));
    reloadServices.push('unbound');
  }

  // Emit FRRouting (FRR) configuration (only when core-firewall is enabled),
  // automatically integrating K3s Bare-Metal ServiceLB BGP pools when BGP is active.
  emitHookFiles('frr-routing');
  emitHookFiles('bgp-looking-glass');

  // Emit strongSwan IKEv2 IPsec configuration when enabled
  emitHookFiles('ipsec-strongswan');

  // Emit OpenVPN 2.6 DCO server configurations & Client-Specific Overrides when enabled
  emitHookFiles('openvpn');

  // Emit Phase B extension plugin configurations when enabled
  emitHookFiles('mail-gateway');
  if (dnsAuthorityActive) {
    const collected = collectHookRecordDeclarations(state);
    if (collected.warnings) warnings.push(...collected.warnings);
    emitHookFiles('dns-authority', { recordDeclarations: collected.declarations });
  }
  emitHookFiles('caching-proxy');
  emitHookFiles('netboot-pxe');
  emitHookFiles('reverse-proxy-waf');
  emitHookFiles('decknexus');
  emitHookFiles('freeipa');
  emitHookFiles('enterprise-mail');

  // Emit mDNS Reflector, UPnP IGD, and DDNS configurations when enabled
  if (capabilities.firewallEnabled && state.mdnsReflector?.enabled) {
    files.push({
      path: '/etc/avahi/avahi-daemon.conf',
      content: compileAvahiReflectorConf(state.mdnsReflector, ifDeviceMap),
      fileMode: 0o644,
    });
    reloadServices.push('avahi-daemon');
  }
  if (capabilities.firewallEnabled && state.upnp?.enabled) {
    files.push({
      path: '/etc/miniupnpd/miniupnpd.conf',
      content: compileMiniupnpdConf(state.upnp, ifDeviceMap),
      fileMode: 0o644,
    });
    reloadServices.push('miniupnpd');
  }
  if (capabilities.firewallEnabled && state.ddns?.enabled) {
    files.push({
      path: '/etc/eluvixos/managed/ddns_config.json',
      content: JSON.stringify(state.ddns, null, 2),
      fileMode: 0o600,
    });
  }

  // Emit WireGuard configuration (including Rosenpass Fail-Closed PostUp seed when enabled)
  const extraWgInstances = getEnabledExtraWireGuardInstances(state);
  const serverWgInstances = extraWgInstances.filter((inst) => inst.role !== 'client');
  const clientWgInstances = extraWgInstances.filter((inst) => inst.role === 'client');
  const effectiveRosenpass = isPluginEnabled('rosenpass', state) ? state.rosenpass : undefined;
  if (state.wireguard?.enabled) {
    const wgCompiled = compileWireGuard(state.wireguard, effectiveRosenpass);
    files.push({
      path: '/etc/wireguard/wg0.conf',
      content: wgCompiled.wgConfig,
      fileMode: 0o600,
    });
    reloadServices.push('wg-quick@wg0');
  }
  for (const inst of extraWgInstances) {
    // Klaxon 2026-12-20: an enabled additionalInstance whose key lives
    // outside desired state (externally managed wg1/wg2, wireguard
    // itself disabled) threw "no valid PrivateKey" and failed the
    // whole apply, blocking unrelated plugin enables. Skip emitting
    // that instance's wg-quick file (live tunnel untouched, nft rules
    // below still apply) and surface a warning instead. The primary
    // wg0 server above stays fail-closed: enabling it is an explicit
    // operator action that must produce a valid config or error.
    let instCompiled;
    try {
      instCompiled = compileWireGuardInstance(inst, effectiveRosenpass);
    } catch (err) {
      warnings.push(
        `WireGuard instance ${inst.name} skipped: ${err instanceof Error ? err.message : String(err)} ` +
          `No /etc/wireguard/${inst.name}.conf was emitted; any live ${inst.name} tunnel is left untouched.`,
      );
      continue;
    }
    files.push({
      path: `/etc/wireguard/${inst.name}.conf`,
      content: instCompiled.wgConfig,
      fileMode: 0o600,
    });
    reloadServices.push(`wg-quick@${inst.name}`);
  }

  // Emit Rosenpass Post-Quantum Hybrid Dual-KEM configuration
  emitHookFiles('rosenpass');

  // Resolve Headscale WAN Invite settings and verify HAProxy injectability BEFORE emitting
  // headscale_wan_config.json or nftables WAN invite rules so collisions never open an unproxied port.
  const wanInviteCfg = resolveHeadscaleWanInviteSettings(state, warnings);
  const k3sHaproxyWorkloads = (state.k3s?.workloads ?? []).filter(
    (w) => w.enabled && (w.exposeViaHaproxy || Boolean(w.ingressHostname)) && w.port > 0,
  );
  const haproxyPluginEnabled = isPluginEnabled('haproxy', state) && Boolean(state.haproxy?.enabled);
  const haproxyOpenPorts = new Set<number>();
  if (haproxyPluginEnabled || k3sHaproxyWorkloads.length > 0 || wanInviteCfg.enabled) {
    const baseHaproxy = state.haproxy ?? {
      enabled: true,
      mode: 'http' as const,
      frontends: [],
      backends: [],
    };
    const mergedFrontends: HaProxyFrontend[] = baseHaproxy.frontends.map((fe) => ({
      ...fe,
      hostRules: [...(fe.hostRules ?? [])],
    }));
    const mergedBackends = [...baseHaproxy.backends];
    const convergedHostRules: Array<{ hostname: string; backend: string }> = [];

    for (const wl of k3sHaproxyWorkloads) {
      const beName = `k3s_${wl.name.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
      if (!mergedBackends.some((b) => b.name === beName)) {
        mergedBackends.push({
          name: beName,
          mode: baseHaproxy.mode,
          balance: 'roundrobin',
          servers: [{ name: 'local_k3s', address: '127.0.0.1', port: wl.port, check: true }],
        });
      }
      if (wl.exposeViaHaproxy) {
        const feName = `fe_${beName}`;
        if (!mergedFrontends.some((f) => f.name === feName || f.bindPort === wl.port)) {
          mergedFrontends.push({
            name: feName,
            bindPort: wl.port,
            ssl: false,
            defaultBackend: beName,
            hostRules: [],
          });
        }
      }
      if (wl.ingressHostname) {
        convergedHostRules.push({ hostname: wl.ingressHostname.trim(), backend: beName });
      }
    }

    if (convergedHostRules.length > 0 && baseHaproxy.mode === 'http') {
      const existingTlsFe = mergedFrontends.find((f) => f.bindPort === 8443 || (f.ssl && f.bindPort === 443));
      if (existingTlsFe) {
        for (const hr of convergedHostRules) {
          if (!existingTlsFe.hostRules?.some((r) => r.hostname === hr.hostname)) {
            existingTlsFe.hostRules = [...(existingTlsFe.hostRules ?? []), hr];
          }
        }
      } else {
        mergedFrontends.push({
          name: 'fe_converged_tls',
          bindPort: 8443,
          ssl: true,
          certName: 'haproxy-default',
          defaultBackend: convergedHostRules[0]!.backend,
          hostRules: convergedHostRules,
        });
      }
    }

    if (wanInviteCfg.enabled) {
      if (baseHaproxy.mode !== 'http') {
        warnings.push(
          `HAProxy global mode is '${baseHaproxy.mode}'; Headscale WAN invite path allowlisting requires 'http' mode. Skipped fe_headscale_wan_invite injection.`,
        );
        wanInviteCfg.enabled = false;
        wanInviteCfg.knockEnabled = false;
      } else {
        const collidingFe = mergedFrontends.find((f) => f.bindPort === wanInviteCfg.bindPort);
        if (collidingFe) {
          warnings.push(
            `Port ${wanInviteCfg.bindPort} is already in use by HAProxy frontend '${collidingFe.name}'; choose a different WAN invite bindPort such as 8444 or 9443.`,
          );
          wanInviteCfg.enabled = false;
          wanInviteCfg.knockEnabled = false;
        } else {
          if (!mergedBackends.some((b) => b.name === 'be_axonwall_invite_ui')) {
            mergedBackends.push({
              name: 'be_axonwall_invite_ui',
              mode: 'http',
              balance: 'roundrobin',
              servers: [{ name: 'local_ui', address: '127.0.0.1', port: 3000, check: true }],
            });
          }
          const pathRules: NonNullable<HaProxyFrontend['pathRules']> = [
            { matchType: 'beg', path: '/invite/', methods: ['GET', 'HEAD'], backend: 'be_axonwall_invite_ui' },
            { matchType: 'beg', path: '/_next/static/', methods: ['GET', 'HEAD'], backend: 'be_axonwall_invite_ui' },
            { matchType: 'exact', path: '/favicon.ico', methods: ['GET', 'HEAD'], backend: 'be_axonwall_invite_ui' },
            { matchType: 'exact', path: '/logo.svg', methods: ['GET', 'HEAD'], backend: 'be_axonwall_invite_ui' },
            { matchType: 'exact', path: '/logo-icon.svg', methods: ['GET', 'HEAD'], backend: 'be_axonwall_invite_ui' },
            {
              matchType: 'exact',
              path: '/api/v1/vpn/mesh/invites/preview',
              methods: ['POST'],
              backend: 'be_axonwall_invite_ui',
            },
            {
              matchType: 'exact',
              path: '/api/v1/vpn/mesh/invites/redeem',
              methods: ['POST'],
              backend: 'be_axonwall_invite_ui',
            },
          ];
          if (wanInviteCfg.exposeHeadscaleControl) {
            if (!mergedBackends.some((b) => b.name === 'be_headscale_control')) {
              mergedBackends.push({
                name: 'be_headscale_control',
                mode: 'http',
                balance: 'roundrobin',
                healthCheckPath: '/health',
                servers: [{ name: 'local_headscale', address: '127.0.0.1', port: 8080, check: true }],
              });
            }
            pathRules.push(
              { matchType: 'exact', path: '/ts2021', methods: ['GET', 'POST'], backend: 'be_headscale_control' },
              { matchType: 'exact', path: '/key', methods: ['GET'], backend: 'be_headscale_control' },
              { matchType: 'beg', path: '/noise', methods: ['GET', 'POST'], backend: 'be_headscale_control' },
              { matchType: 'beg', path: '/machine/', methods: ['GET', 'POST'], backend: 'be_headscale_control' },
              { matchType: 'beg', path: '/register/', methods: ['GET', 'POST'], backend: 'be_headscale_control' },
              { matchType: 'beg', path: '/derp', methods: ['GET', 'POST'], backend: 'be_headscale_control' },
              { matchType: 'exact', path: '/bootstrap-dns', methods: ['GET'], backend: 'be_headscale_control' },
            );
          }
          mergedFrontends.push({
            name: 'fe_headscale_wan_invite',
            bindPort: wanInviteCfg.bindPort,
            ssl: true,
            certName: wanInviteCfg.certName,
            defaultBackend: 'be_axonwall_invite_ui',
            strictHost: wanInviteCfg.hostname || undefined,
            pathRules,
            silentDropUnmatched: true,
            sanitizeProxyHeaders: true,
          });
        }
      }
    }

    // Inject ACME HTTP-01 challenge backend on HTTP (:80) frontends when ACME HTTP-01 certs are configured
    const hasHttp01Certs = Boolean(
      state.acme?.enabled && (state.acme.certificates ?? []).some((c) => c.challengeType === 'http-01'),
    );
    if (hasHttp01Certs && baseHaproxy.mode === 'http') {
      const backendModeByName = new Map(mergedBackends.map((b) => [b.name, b.mode]));
      const http01Port = state.acme?.http01ListenPort ?? 43580;
      const acmeBackendName = 'be_axonwall_acme_http01';
      let injectedAnyFrontend = false;
      for (const fe of mergedFrontends) {
        if (fe.bindPort !== 80 || fe.ssl) continue;
        if (backendModeByName.get(fe.defaultBackend) === 'tcp') continue;
        const hasChallengeRule = (fe.pathRules ?? []).some((pr) =>
          pr.path.includes('/.well-known/acme-challenge'),
        );
        if (!hasChallengeRule) {
          fe.pathRules = [
            {
              matchType: 'beg',
              path: '/.well-known/acme-challenge/',
              methods: ['GET', 'HEAD'],
              backend: acmeBackendName,
            },
            ...(fe.pathRules ?? []),
          ];
          injectedAnyFrontend = true;
        }
      }
      if (injectedAnyFrontend && !mergedBackends.some((b) => b.name === acmeBackendName)) {
        mergedBackends.push({
          name: acmeBackendName,
          mode: 'http',
          balance: 'roundrobin',
          servers: [{ name: 'local_acme', address: '127.0.0.1', port: http01Port, check: false }],
        });
      }
    }

    if (haproxyPluginEnabled || k3sHaproxyWorkloads.length > 0 || wanInviteCfg.enabled) {
      for (const fe of mergedFrontends) {
        if (fe.name === 'fe_headscale_wan_invite') continue;
        if (Number.isInteger(fe.bindPort) && fe.bindPort >= 1 && fe.bindPort <= 65535) {
          haproxyOpenPorts.add(fe.bindPort);
        }
      }
      for (const p of getFreeIpaExposedPorts(state)) {
        if (Number.isInteger(p) && p >= 1 && p <= 65535) {
          haproxyOpenPorts.add(p);
        }
      }
      emitHookFiles('haproxy', {
        haproxyConfig: {
          ...baseHaproxy,
          enabled: true,
          frontends: mergedFrontends,
          backends: mergedBackends,
        },
      });
    }
  }

  // Always emit native ACME & TLS certificate state for axonwalld
  const extraSslCertNames = new Set<string>();
  if (wanInviteCfg.enabled && wanInviteCfg.certName) {
    extraSslCertNames.add(wanInviteCfg.certName);
  }
  if (haproxyPluginEnabled || k3sHaproxyWorkloads.length > 0 || wanInviteCfg.enabled) {
    for (const wl of k3sHaproxyWorkloads) {
      if (wl.ingressHostname) {
        extraSslCertNames.add('haproxy-default');
      }
    }
    const baseFrontends = state.haproxy?.frontends ?? [];
    for (const fe of baseFrontends) {
      if (!fe.ssl) continue;
      const feCerts = [fe.certName, ...(fe.certNames ?? [])].filter((c): c is string => Boolean(c && c.trim()));
      if (feCerts.length === 0) {
        extraSslCertNames.add('haproxy-default');
      } else {
        for (const c of feCerts) extraSslCertNames.add(c);
      }
    }
    if (k3sHaproxyWorkloads.some((w) => w.enabled && Boolean(w.ingressHostname))) {
      // Also inspect whether existing TLS frontends already supplied a cert
      if (baseFrontends.some((f) => f.bindPort === 8443 || (f.ssl && f.bindPort === 443))) {
        // existing TLS frontend cert(s) already added above
      } else {
        extraSslCertNames.add('haproxy-default');
      }
    }
  }
  if (isPluginEnabled('reverse-proxy-waf', state) && state.reverseProxyWaf?.enabled) {
    for (const up of state.reverseProxyWaf.upstreams ?? []) {
      if (up.ssl) {
        extraSslCertNames.add(resolveWafSslCertStem(up.certName));
      }
    }
  }
  const acmeManaged = compileAcmeManagedConfig(
    state,
    Array.from(extraSslCertNames),
  );
  files.push({
    path: '/etc/eluvixos/managed/acme_config.json',
    content: JSON.stringify(acmeManaged, null, 2),
    fileMode: 0o600,
  });

  // Always emit Headscale WAN Invite Access configuration so axonwalld tracks effective state on enable, disable, collision, and rollback
  files.push({
    path: '/etc/eluvixos/managed/headscale_wan_config.json',
    content: JSON.stringify(
      {
        enabled: wanInviteCfg.enabled,
        bindPort: wanInviteCfg.bindPort,
        hostname: wanInviteCfg.hostname,
        autoWindow: wanInviteCfg.autoWindow,
        requirePin: wanInviteCfg.requirePin,
        portKnockingEnabled: wanInviteCfg.knockEnabled,
        knockProtocol: wanInviteCfg.knockProtocol,
        knockSequence: wanInviteCfg.knockSequence,
        knockStepTimeoutSec: wanInviteCfg.knockStepTimeoutSec,
        knockOpenDurationSec: wanInviteCfg.knockOpenDurationSec,
      },
      null,
      2,
    ),
    fileMode: 0o600,
  });

  // Emit FreeRADIUS clients configuration when enabled
  emitHookFiles('freeradius');

  // Emit Net-SNMP snmpd configuration when enabled
  emitHookFiles('snmp');

  // Emit Network UPS Tools (NUT) configuration when enabled
  emitHookFiles('nut-ups');

  // Emit Eluvix Three-Pillar Sovereign AI configuration when enabled
  emitHookFiles('eluvix');

  const crowdsecEnabled = isPluginEnabled('crowdsec-bouncer', state) && Boolean(state.crowdsec?.enabled);
  const crowdsecNft = getNftPluginHook('crowdsec-bouncer')?.compileNftRules?.(state) ?? {
    sets: [],
    rules: [],
  };
  emitHookFiles('crowdsec-bouncer');

  // Emit Fail2ban configuration (collecting jail/filter contributions from all enabled plugin hooks)
  const fail2banContributions = collectHookFail2banContributions(state);
  emitHookFiles('fail2ban', { fail2banContributions });

  const explicitEnabledDevices = new Set(state.interfaces.filter((i) => i.enabled).map((i) => i.device));
  const openvpnEnabled = isPluginEnabled('openvpn', state) && Boolean(state.openvpn?.enabled);
  const openvpnDevsSet = Array.from(
    new Set([
      '"ovpn*"',
      ...(openvpnEnabled
        ? (state.openvpn?.servers ?? [])
            .filter((s) => s.enabled && isValidDevice(s.devName))
            .map((s) => `"${s.devName}"`)
        : []),
    ]),
  );
  const openvpnDevExpr = openvpnDevsSet.length === 1 ? openvpnDevsSet[0]! : `{ ${openvpnDevsSet.join(', ')} }`;

  const wanInterfaces = state.interfaces.filter(
    (i) => i.enabled && inferInterfaceRole(i) === 'wan' && isValidDevice(i.device),
  );
  const wanDevicesSet = Array.from(new Set(wanInterfaces.map((i) => `"${i.device}"`)));
  const lanInterfacesForWanGate = state.interfaces.filter(
    (i) => i.enabled && inferInterfaceRole(i) !== 'wan' && isValidDevice(i.device),
  );
  const lanDevicesSetForWanGate = Array.from(new Set(lanInterfacesForWanGate.map((i) => `"${i.device}"`)));
  const wanInviteNft = buildHeadscaleWanInviteNft(wanInviteCfg, wanDevicesSet, lanDevicesSetForWanGate);

  // When core-firewall plugin is disabled, emit a clean Host-Mode Appliance Ruleset
  if (!capabilities.firewallEnabled) {
    lines.push('#!/usr/sbin/nft -f');
    lines.push('# Axonwall Host-Mode Appliance Ruleset (core-firewall plugin disabled)');
    lines.push(`# Active Roles: NAS=${capabilities.nasEnabled} | K3s=${capabilities.k3sEnabled} | Virt=${capabilities.virtEnabled}`);
    lines.push(`# Version: ${state.version} | Generated: ${new Date().toISOString()}`);
    lines.push('');
    lines.push('table inet axonwall {}');
    lines.push('flush table inet axonwall');
    lines.push('table inet axonwall {');
    if (crowdsecEnabled) {
      lines.push('  # CrowdSec integration');
      lines.push(crowdsecNft.sets.map((l) => '  ' + l).join('\n'));
      lines.push('');
    }
    if (wanInviteNft.setLines.length > 0) {
      lines.push(...wanInviteNft.setLines);
    }
    if (wanInviteNft.chainLines.length > 0) {
      lines.push(...wanInviteNft.chainLines);
    }
    lines.push('  chain input {');
    lines.push('    type filter hook input priority filter; policy drop;');
    lines.push('    ct state established,related accept');
    lines.push('    ct state invalid drop');
    lines.push('    iif "lo" accept');
    lines.push('    icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept');
    lines.push('    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6-input"');
  lines.push('    ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "rfc4890-ndp-hoplimit-255"');

    if (state.system.antiLockout?.enabled && (state.system.antiLockout.ports?.length ?? 0) > 0) {
      const ifaceList = normalizeAntiLockoutInterfaces(state.system.antiLockout);
      const validPorts = Array.from(
        new Set(state.system.antiLockout.ports.filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)),
      );
      if (validPorts.length > 0) {
        const ports = validPorts.join(', ');
        const seenDevs = new Set<string>();

        // In Host Mode (core-firewall disabled), there is no untrusted WAN router perimeter:
        // allow anti-lockout on configured anti-lockout interfaces AND all enabled host interfaces
        // so 1-NIC nodes (where eth0 is named 'wan') are never locked out of SSH/Web Console.
        const hostCandidates = [
          ...ifaceList,
          ...state.interfaces.filter((i) => i.enabled).map((i) => i.name),
        ];
        for (const ifaceName of hostCandidates) {
          const dev = ifDeviceMap.get(ifaceName) || ifaceName;
          if (isValidDevice(dev) && !seenDevs.has(dev)) {
            seenDevs.add(dev);
            const comment = ifaceName === 'lan' ? 'anti-lockout' : `anti-lockout-${ifaceName}`;
            lines.push(`    iifname "${dev}" tcp dport { ${ports} } accept comment "${comment}"`);
          }
        }
      }
    }

    if (crowdsecEnabled) {
      for (const csLine of crowdsecNft.rules) {
        lines.push(`    ${csLine} comment "crowdsec-drop"`);
      }
    }

    lines.push(...buildNasAndK3sInputRules(state, ifDeviceMap, capabilities.nasEnabled, capabilities.k3sEnabled, false));
    lines.push(...dockerBridgeInputRules(state));

    // WireGuard listener & tunnel input in Host Mode
    if (state.wireguard?.enabled) {
      lines.push(`    udp dport ${state.wireguard.listenPort} accept comment "wireguard-service"`);
      lines.push('    iifname "wg0" accept comment "wireguard-tunnel-input"');
    }
    for (const inst of serverWgInstances) {
      lines.push(`    udp dport ${inst.listenPort} accept comment "wireguard-service-${inst.name}"`);
      lines.push(`    iifname "${inst.name}" accept comment "wireguard-tunnel-input-${inst.name}"`);
    }
    for (const inst of clientWgInstances) {
      if (inst.listenPort) {
        lines.push(`    udp dport ${inst.listenPort} accept comment "wireguard-service-${inst.name}"`);
      }
    }

    // Rosenpass Post-Quantum Dual-KEM listener in Host Mode
    lines.push(...nftRulesFor('rosenpass').map((r) => `    ${r}`));

    // Headscale / Tailscale mesh in Host Mode
    if (state.headscale?.enabled) {
      lines.push('    udp dport 41641 accept comment "headscale-mesh"');
      lines.push('    iifname "tailscale0" accept comment "tailscale-mesh-input"');
      if (wanInviteNft.inputJumpLines.length > 0) {
        lines.push(...wanInviteNft.inputJumpLines);
      }
    }

    // Hypervisor (core-virt) and LXC container bridge input in Host Mode
    if (capabilities.virtEnabled) {
      lines.push('    iifname "vmbr*" accept comment "virt-bridge-input"');
    }
    if (lxcPluginEnabled && !explicitEnabledDevices.has('lxcbr0')) {
      lines.push('    iifname "lxcbr0" accept comment "lxc-bridge-input"');
    }

    // NetFlow / IPFIX / sFlow collector listeners & Prometheus scrape in Host Mode
    lines.push(...nftRulesFor('netflow-collector').map((r) => `    ${r}`));
    lines.push(...nftRulesFor('observability').map((r) => `    ${r}`));
    const hostTrustedIfs = state.interfaces
      .filter((i) => i.enabled && isValidDevice(i.device) && i.name !== 'wan')
      .map((i) => i.device);
    const hostLanExpr =
      hostTrustedIfs.length === 0
        ? undefined
        : hostTrustedIfs.length === 1
          ? hostTrustedIfs[0]!
          : `{ ${hostTrustedIfs.join(', ')} }`;
    if (hostLanExpr || (state.beaver?.ingest?.allowedSources?.length ?? 0) > 0) {
      lines.push(
        ...nftRulesFor('beaver-log-ingest', { lanExpr: hostLanExpr })
          .filter((r) => !r.includes('__no_lan__'))
          .map((r) => `    ${r}`),
      );
    }

    lines.push('  }');
    lines.push('');
    lines.push('  chain forward {');
    lines.push('    type filter hook forward priority filter; policy drop;');
    lines.push('    ct state established,related accept');
    lines.push('    ct state invalid drop');
    if (crowdsecEnabled) {
      for (const csLine of crowdsecNft.rules) {
        lines.push(`    ${csLine} comment "crowdsec-drop"`);
      }
    }
    if (capabilities.k3sEnabled) {
      lines.push('    iifname "cni0" accept comment "k3s-pod-forward"');
      lines.push('    oifname "cni0" accept comment "k3s-pod-forward"');
      lines.push('    iifname "flannel*" accept comment "k3s-flannel-forward"');
      lines.push('    oifname "flannel*" accept comment "k3s-flannel-forward"');
    }
    appendDockerBridgeForwardRules(lines, state);
    if (capabilities.virtEnabled) {
      lines.push('    iifname "vmbr*" accept comment "virt-bridge-forward"');
      lines.push('    oifname "vmbr*" accept comment "virt-bridge-forward"');
    }
    if (lxcPluginEnabled && !explicitEnabledDevices.has('lxcbr0')) {
      lines.push('    iifname "lxcbr0" accept comment "lxc-bridge-forward"');
      lines.push('    oifname "lxcbr0" accept comment "lxc-bridge-forward"');
    }
    appendHostedEdgeBridgeForwardRules(lines, state);
    if (state.wireguard?.enabled) {
      lines.push('    iifname "wg0" accept comment "wireguard-forward"');
      lines.push('    oifname "wg0" accept comment "wireguard-forward"');
    }
    for (const inst of serverWgInstances) {
      lines.push(`    iifname "${inst.name}" accept comment "wireguard-forward-${inst.name}"`);
      lines.push(`    oifname "${inst.name}" accept comment "wireguard-forward-${inst.name}"`);
    }
    for (const inst of clientWgInstances) {
      lines.push(`    oifname "${inst.name}" accept comment "wireguard-client-egress-${inst.name}"`);
    }
    if (openvpnEnabled) {
      lines.push(`    iifname ${openvpnDevExpr} accept comment "openvpn-dco-forward"`);
      lines.push(`    oifname ${openvpnDevExpr} accept comment "openvpn-dco-forward"`);
    }
    if (state.headscale?.enabled) {
      lines.push('    iifname "tailscale0" accept comment "tailscale-forward"');
      lines.push('    oifname "tailscale0" accept comment "tailscale-forward"');
    }
    lines.push('  }');
    lines.push('');
    lines.push('  chain output {');
    lines.push('    type filter hook output priority filter; policy accept;');
    lines.push('  }');
    if (lxcPluginEnabled) {
      lines.push('');
      lines.push('  chain postrouting {');
      lines.push('    type nat hook postrouting priority srcnat; policy accept;');
      lines.push('    ip saddr 10.0.3.0/24 oifname != "lxcbr0" masquerade comment "lxcbr0-hostmode-nat"');
      lines.push('  }');
    }
    lines.push('}');
    lines.push('');

    return {
      nftScript: lines.join('\n'),
      files,
      reloadServices,
      warnings,
    };
  }

  const suricataNft = getNftPluginHook('suricata-ids')?.compileNftRules?.(state, {
    ifDeviceMap,
  }) ?? { sets: [], rules: [] };
  const geoipCompiled = compileGeoIp(state.geoip);
  // S5-9 remainder: surface GeoIP coverage warnings (e.g. IPv6 in
  // block mode) in CompileResult.warnings.
  if (geoipCompiled.warnings) warnings.push(...geoipCompiled.warnings);

  const hostedEdgeWanBridge =
    state.hostedEdge?.enabled && isValidDevice(state.hostedEdge.wan?.bridgeName || 'br-wan')
      ? state.hostedEdge.wan?.bridgeName || 'br-wan'
      : null;
  const hostedEdgeLanBridge =
    state.hostedEdge?.enabled && isValidDevice(state.hostedEdge.lan?.bridgeName || 'br-lan')
      ? state.hostedEdge.lan?.bridgeName || 'br-lan'
      : null;

  // Compile Captive Portal redirection rules when enabled (mapping zone interface names -> OS device names)
  const captiveNft = getNftPluginHook('captive-portal')?.compileNftRules?.(state, {
    ifDeviceMap,
    warnings,
  }) ?? { sets: [], rules: [] };
  const captiveNftRules = captiveNft.rules;
  const captiveAllowPorts = captiveNft.allowPorts ?? [];

  emitHookFiles('suricata-ids');

  lines.push('#!/usr/sbin/nft -f');
  lines.push('# Axonwall Auto-Generated nftables configuration');
  lines.push(`# Version: ${state.version} | Generated: ${new Date().toISOString()}`);
  lines.push('');

  // 1. Table definition (isolated namespace, never flushes other tables)
  lines.push('table inet axonwall {}');
  lines.push('flush table inet axonwall');
  lines.push('table inet axonwall {');

  // 2. Named sets for Aliases & Dynamic Quarantine
  lines.push('  # Dynamic quarantine sets');
  lines.push('  set blocked_ips {');
  lines.push('    type ipv4_addr;');
  lines.push('    flags interval;');
  lines.push('  }');
  lines.push('  set blocked_ips6 {');
  lines.push('    type ipv6_addr;');
  lines.push('    flags interval;');
  lines.push('  }');
  lines.push('  set blocked_macs {');
  lines.push('    type ether_addr;');
  lines.push('  }');
  lines.push('');

  if (wanInviteNft.setLines.length > 0) {
    lines.push(...wanInviteNft.setLines);
  }

  if (crowdsecEnabled) {
    lines.push('  # CrowdSec integration');
    lines.push(crowdsecNft.sets.map((l) => '  ' + l).join('\n'));
    lines.push('');
  }

  if (state.geoip?.enabled && geoipCompiled.nftSetDefinitions.length > 0) {
    lines.push('  # GeoIP Location-based Sets');
    lines.push(...geoipCompiled.nftSetDefinitions);
    lines.push('');
  }

  const decknexusNft = getNftPluginHook('decknexus')?.compileNftRules?.(state) ?? {
    sets: [],
    rules: [],
  };
  if (decknexusNft.sets.length > 0) {
    lines.push('  # DeckNexus Port-Knock Stealth Sets');
    lines.push(decknexusNft.sets.map((l) => '  ' + l).join('\n'));
    lines.push('');
  }

  const emittedSets = new Map<string, { setType: string; isV6: boolean; hasDualV6?: boolean }>();
  const emittedServiceSetElements = new Map<string, string[]>();

  if (state.aliases.length > 0) {
    lines.push('  # Aliases & Dynamic Sets');
    for (const alias of state.aliases) {
      if (!alias.enabled || alias.entries.length === 0) {
        // Hunt #2 S5-8: a disabled/empty alias silently dropped every
        // referencing rule (a dropped block fails open). Warn loudly.
        const referenced = state.rules.some(
          (r) =>
            r.enabled &&
            (r.source === `$${alias.name}` ||
              r.destination === `$${alias.name}` ||
              r.sourcePort === `$${alias.name}` ||
              r.destinationPort === `$${alias.name}`),
        );
        if (referenced) {
          warnings.push(
            `Alias '${alias.name}' is ${alias.enabled ? 'empty' : 'disabled'} but referenced by enabled rules; those rules were dropped.`,
          );
        }
        continue;
      }
      const setName = `set_${sanitizeIdentifier(alias.name)}`;
      // Hunt #2 S5-7: sanitized-name collision (Foo/foo) must not emit a
      // duplicate set definition or shadow the first alias's elements.
      if (emittedSets.has(setName) || emittedSets.has(`${setName}_v6`)) {
        warnings.push(
          `Alias '${alias.name}' collides with an earlier alias after sanitization ('${setName}'); skipped. Rename one alias.`,
        );
        continue;
      }

      // Expand geoip country codes before validating set elements
      const rawExpanded: string[] = [];
      for (const rawEntry of alias.entries) {
        const trimmed = rawEntry.trim();
        if (!trimmed) continue;
        if (alias.type === 'geoip' && COUNTRY_CIDR_TABLE[trimmed.toUpperCase()]) {
          rawExpanded.push(...COUNTRY_CIDR_TABLE[trimmed.toUpperCase()]);
        } else {
          rawExpanded.push(trimmed);
        }
      }

      // Hunt #2 S5-8: fqdn/urltable/asn aliases are not resolved by the
      // nft compiler; entries that are not literal IPs vanish. Warn
      // instead of silently producing an empty/partial set.
      if (alias.type === 'fqdn' || alias.type === 'urltable' || alias.type === 'asn') {
        const literal = rawExpanded.filter(
          (e) => isValidIPv4(e) || isValidIPv6(e) || isValidCIDR(e),
        );
        if (literal.length < rawExpanded.length) {
          warnings.push(
            `Alias '${alias.name}' (${alias.type}): ${rawExpanded.length - literal.length} entr${rawExpanded.length - literal.length === 1 ? 'y is' : 'ies are'} not literal IPs and cannot be resolved by the nft compiler; only ${literal.length} literal entr${literal.length === 1 ? 'y was' : 'ies were'} emitted. Resolve the alias to IPs before compiling.`,
          );
        }
      }
      if (alias.type === 'geoip') {
        const unknown = rawExpanded.filter(
          (e) => !COUNTRY_CIDR_TABLE[e.toUpperCase()] && !isValidIPv4(e) && !isValidCIDR(e),
        );
        if (unknown.length > 0) {
          warnings.push(
            `Alias '${alias.name}' (geoip): unknown country code(s) ${unknown.join(', ')} produced no prefixes.`,
          );
        }
      }

      const emitSetBlock = (targetSetName: string, setType: string, entries: string[]) => {
        const deduped = Array.from(new Set(entries));
        const elements = deduped.join(', ');
        lines.push(`  set ${targetSetName} {`);
        lines.push(`    type ${setType};`);
        if (
          alias.type === 'network' ||
          alias.type === 'host' ||
          alias.type === 'port' ||
          alias.type === 'urltable' ||
          alias.type === 'geoip' ||
          alias.type === 'asn'
        ) {
          lines.push('    flags interval;');
          lines.push('    auto-merge;');
        }
        lines.push(`    elements = { ${elements} };`);
        lines.push('  }');
      };

      if (alias.type === 'port') {
        const validPorts = Array.from(new Set(rawExpanded.filter((e) => isValidPortRange(e))));
        if (validPorts.length < new Set(rawExpanded).size) {
          warnings.push(`Alias '${alias.name}' (port): invalid port entries were dropped (${validPorts.length}/${new Set(rawExpanded).size} kept).`);
        }
        if (validPorts.length === 0) continue;
        emitSetBlock(setName, 'inet_service', validPorts);
        emittedSets.set(setName, { setType: 'inet_service', isV6: false });
        emittedServiceSetElements.set(setName, validPorts);
      } else if (alias.type === 'mac') {
        const validMacs = Array.from(
          new Set(rawExpanded.filter((e) => isValidMAC(e)).map((e) => e.replace(/-/g, ':').toLowerCase())),
        );
        if (validMacs.length < new Set(rawExpanded).size) {
          warnings.push(`Alias '${alias.name}' (mac): invalid MAC entries were dropped (${validMacs.length}/${new Set(rawExpanded).size} kept).`);
        }
        if (validMacs.length === 0) continue;
        emitSetBlock(setName, 'ether_addr', validMacs);
        emittedSets.set(setName, { setType: 'ether_addr', isV6: false });
      } else {
        const v4Entries = Array.from(
          new Set(rawExpanded.filter((e) => !e.includes(':') && (isValidIPv4(e) || isValidCIDR(e)))),
        );
        const v6Entries = Array.from(
          new Set(rawExpanded.filter((e) => e.includes(':') && (isValidIPv6(e) || isValidCIDR(e)))),
        );
        if (
          alias.type !== 'fqdn' && alias.type !== 'urltable' && alias.type !== 'asn' && alias.type !== 'geoip' &&
          v4Entries.length + v6Entries.length < new Set(rawExpanded).size
        ) {
          warnings.push(
            `Alias '${alias.name}' (${alias.type}): invalid entries were dropped (${v4Entries.length + v6Entries.length}/${new Set(rawExpanded).size} kept).`,
          );
        }
        if (v4Entries.length === 0 && v6Entries.length === 0) {
          warnings.push(`Alias '${alias.name}' (${alias.type}) produced no valid entries; referencing rules were dropped.`);
        }
        if (v4Entries.length > 0 && v6Entries.length > 0) {
          emitSetBlock(setName, 'ipv4_addr', v4Entries);
          emitSetBlock(`${setName}_v6`, 'ipv6_addr', v6Entries);
          emittedSets.set(setName, { setType: 'ipv4_addr', isV6: false, hasDualV6: true });
          emittedSets.set(`${setName}_v6`, { setType: 'ipv6_addr', isV6: true });
        } else if (v6Entries.length > 0) {
          emitSetBlock(setName, 'ipv6_addr', v6Entries);
          emittedSets.set(setName, { setType: 'ipv6_addr', isV6: true });
        } else if (v4Entries.length > 0) {
          emitSetBlock(setName, 'ipv4_addr', v4Entries);
          emittedSets.set(setName, { setType: 'ipv4_addr', isV6: false });
        }
      }
    }
    lines.push('');
  }

  // 3. Flowtable for hardware/software fastpath offloading
  // Exclude bridge devices (which may not exist in the kernel yet during `nft -c -f`
  // pre-validation before netdev reconciliation) and `wan-delegated` L2 bridge ports.
  const bridgeDeviceNames = new Set<string>(
    [
      ...(state.bridges || []).map((b) => b.name),
      state.hostedEdge?.wan?.bridgeName,
      state.hostedEdge?.lan?.bridgeName,
    ].filter((n): n is string => Boolean(n && n.trim())),
  );
  const nonFastpathPrefixes = ['br-', 'vmbr', 'vxlan', 'cni', 'flannel', 'cilium', 'virbr', 'ovs', 'tap', 'veth', 'wg', 'tailscale'];
  const enabledDevices = Array.from(
    new Set(
      state.interfaces
        .filter(
          (i) =>
            i.enabled &&
            isValidDevice(i.device) &&
            i.role !== 'wan-delegated' &&
            !nonFastpathPrefixes.some((pfx) => i.device.startsWith(pfx)) &&
            !bridgeDeviceNames.has(i.device),
        )
        .map((i) => `"${i.device}"`),
    ),
  );

  if (state.system.flowtableOffload && enabledDevices.length > 0) {
    lines.push('  # Flowtable Fastpath');
    lines.push('  flowtable ft_fastpath {');
    lines.push('    hook ingress priority filter;');
    lines.push(`    devices = { ${enabledDevices.join(', ')} };`);
    lines.push('  }');
    lines.push('');
  }

  // Optional UPnP isolated anchor chains (miniupnpd writes only to these subchains)
  if (state.upnp?.enabled) {
    lines.push('  chain upnp_prerouting {}');
    lines.push('  chain upnp_forward {}');
    lines.push('  chain upnp_postrouting {}');
    lines.push('');
  }

  // Helper to resolve WAN IPv4 and LAN interfaces/CIDRs for Hairpin NAT & BINAT
  const resolveWanIpv4 = (preferredIfaceName?: string): string => {
    const candidate =
      (preferredIfaceName
        ? state.interfaces.find((i) => i.enabled && i.name === preferredIfaceName && i.ipv4Address)
        : undefined) ||
      state.interfaces.find((i) => i.enabled && inferInterfaceRole(i) === 'wan' && i.ipv4Address) ||
      state.interfaces.find((i) => inferInterfaceRole(i) === 'wan' && i.ipv4Address);
    const ip = candidate?.ipv4Address?.split('/')[0]?.trim() || '';
    return isValidIPv4(ip) ? ip : '';
  };
  const lanInterfaces = state.interfaces.filter(
    (i) => i.enabled && inferInterfaceRole(i) !== 'wan' && isValidDevice(i.device),
  );
  const lanDevicesSet = Array.from(new Set(lanInterfaces.map((i) => `"${i.device}"`)));

  const isDualStackAlias = (endpoint?: string): boolean => {
    if (!endpoint || !endpoint.startsWith('$')) return false;
    const setName = `set_${sanitizeIdentifier(endpoint.slice(1))}`;
    return Boolean(emittedSets.get(setName)?.hasDualV6);
  };

  // 4. Chains definition
  const sortedNat = [...state.nat].sort((a, b) => (a.sortOrder ?? 0) - (b.sortOrder ?? 0));
  const hairpinPostroutingLines: string[] = [];

  // Prerouting (DNAT, 1:1 BINAT, NPTv6, Hairpin NAT Reflection)
  lines.push('  chain prerouting {');
  lines.push('    type nat hook prerouting priority dstnat - 10; policy accept;');
  if (hostedEdgeWanBridge) {
    lines.push(`    iifname "${hostedEdgeWanBridge}" accept comment "hosted-edge-wan-bridge-l2-bypass"`);
  }
  if (hostedEdgeLanBridge && capabilities.firewallEnabled && state.dns?.enabled) {
    const dnsPort = Number.isInteger(state.dns.listenPort) ? state.dns.listenPort : 53;
    const optDnsDevs = Array.from(
      new Set(
        lanInterfaces
          .filter((i) => i.device !== hostedEdgeLanBridge && i.device !== hostedEdgeWanBridge)
          .map((i) => `"${i.device}"`),
      ),
    );
    const lanBridgeIfaceForDns = state.interfaces.find(
      (i) => i.enabled && i.device === hostedEdgeLanBridge,
    );
    const hostedEdgeGwIps = Array.from(
      new Set(
        [
          state.hostedEdge?.lan?.edgeAddress,
          state.hostedEdge?.lan?.edgeMgmtAddress,
          lanBridgeIfaceForDns?.ipv4Gateway,
        ]
          .map((raw) => (raw || '').split('/')[0]?.trim() || '')
          .filter((ip) => isValidIPv4(ip)),
      ),
    );
    if (optDnsDevs.length > 0 && hostedEdgeGwIps.length > 0) {
      const optDnsExpr = optDnsDevs.length === 1 ? optDnsDevs[0]! : `{ ${optDnsDevs.join(', ')} }`;
      const gwIpExpr = hostedEdgeGwIps.length === 1 ? hostedEdgeGwIps[0]! : `{ ${hostedEdgeGwIps.join(', ')} }`;
      lines.push(
        `    iifname ${optDnsExpr} ip daddr ${gwIpExpr} meta l4proto { tcp, udp } th dport 53 redirect to :${dnsPort} comment "hosted-edge-opt-dns-redirect"`,
      );
    }
  }

  const tlsDecryption = state.tlsDecryption?.enabled ? state.tlsDecryption : state.suricata?.tlsDecryption;
  if (tlsDecryption?.enabled && isPluginEnabled('tls-decryption', state)) {
    if (!tlsDecryption.caCertificateId) {
      warnings.push(
        'TLS decryption is enabled without a CA certificate (caCertificateId); skipping tcp/443 transparent redirect to prevent blackholing HTTPS traffic.',
      );
    } else {
      const tlsConfig = tlsDecryption;
      lines.push(`    # TLS Decryption Interception`);
      for (const iface of state.interfaces) {
        if (
          iface.enabled &&
          inferInterfaceRole(iface) !== 'wan' &&
          isValidDevice(iface.device) &&
          iface.device !== hostedEdgeLanBridge
        ) {
          const dev = iface.device;
          lines.push(
            `    iifname "${dev}" fib daddr type != local tcp dport 443 redirect to :${tlsConfig.transparentProxyPort} comment "tls-decryption-intercept"`,
          );
        }
      }
    }
  }

  if (isPluginEnabled('caching-proxy', state) && state.cachingProxy?.enabled && state.cachingProxy?.transparent) {
    const proxyPort = Number.isInteger(state.cachingProxy.listenPort) ? state.cachingProxy.listenPort : 3128;
    const squidDevs = Array.from(
      new Set(
        state.interfaces
          .filter(
            (i) =>
              i.enabled &&
              inferInterfaceRole(i) !== 'wan' &&
              isValidDevice(i.device) &&
              i.device !== hostedEdgeLanBridge,
          )
          .map((i) => `"${i.device}"`),
      ),
    );
    if (squidDevs.length > 0) {
      const squidExpr = squidDevs.length === 1 ? squidDevs[0]! : `{ ${squidDevs.join(', ')} }`;
      lines.push(
        `    iifname ${squidExpr} fib daddr type != local tcp dport 80 redirect to :${proxyPort} comment "caching-proxy-squid-intercept"`,
      );
    }
  }

  if (captiveNftRules.length > 0) {
    lines.push('    # Captive Portal HTTP/HTTPS Interception');
    for (const cRule of captiveNftRules) {
      lines.push(`    ${cRule}`);
    }
  }

  for (const nat of sortedNat) {
    if (!nat.enabled || !nat.targetIp) continue;
    if (/[;\r\n#{}'"]/.test(nat.targetIp)) continue;
    const ifaceDev = ifDeviceMap.get(nat.interface) || nat.interface;
    if (!isValidDevice(ifaceDev)) continue;

    if (nat.type === 'nptv6') {
      const srcHasV6 = Boolean(nat.source && nat.source !== 'any' && nat.source.includes(':'));
      const dstHasV6 = Boolean(nat.destination && nat.destination !== 'any' && nat.destination.includes(':'));
      const intPrefix = srcHasV6 ? nat.source.trim() : nat.targetIp.trim();
      const extPrefix = srcHasV6 ? nat.targetIp.trim() : dstHasV6 ? nat.destination.trim() : '';
      if (
        intPrefix &&
        extPrefix &&
        isValidCIDR(intPrefix) &&
        isValidCIDR(extPrefix) &&
        !/[;\r\n#{}'"]/.test(intPrefix) &&
        !/[;\r\n#{}'"]/.test(extPrefix)
      ) {
        lines.push(`    iifname "${ifaceDev}" ip6 daddr ${extPrefix} dnat ip6 prefix to ${intPrefix} comment "nptv6-inbound"`);
      }
      continue;
    }

    if (nat.type === 'binat') {
      const extIp =
        nat.destination === 'wan_ip'
          ? resolveWanIpv4(nat.interface)
          : (nat.destination || '').trim();
      const intIp = nat.targetIp.trim();
      if (!extIp || extIp === 'any' || /[;\r\n#{}'"]/.test(extIp)) continue;
      const isV6 = intIp.includes(':') || extIp.includes(':');
      if (isV6 ? !(isValidIPv6(extIp) && isValidIPv6(intIp)) : !(isValidIPv4(extIp) && isValidIPv4(intIp))) continue;
      const family = isV6 ? 'ip6' : 'ip';
      lines.push(`    iifname "${ifaceDev}" ${family} daddr ${extIp} dnat ${family} to ${intIp} comment "binat-inbound"`);
      continue;
    }

    if (nat.type !== 'dnat') continue;
    if (!isValidIPv4(nat.targetIp) && !isValidIPv6(nat.targetIp)) continue;
    if (nat.sourcePort && nat.sourcePort !== 'any' && !isValidPortSpec(nat.sourcePort)) continue;
    if (nat.destinationPort && nat.destinationPort !== 'any' && !isValidPortSpec(nat.destinationPort)) continue;
    if (
      nat.targetPort &&
      nat.targetPort !== 'any' &&
      (nat.targetPort.includes(',') || nat.targetPort.startsWith('$') || !isValidPortRange(nat.targetPort))
    ) {
      continue;
    }
    if (nat.sourcePort?.startsWith('$') && emittedSets.get(`set_${sanitizeIdentifier(nat.sourcePort.slice(1))}`)?.setType !== 'inet_service') continue;
    if (nat.destinationPort?.startsWith('$') && emittedSets.get(`set_${sanitizeIdentifier(nat.destinationPort.slice(1))}`)?.setType !== 'inet_service') continue;

    const isV6 = nat.targetIp.includes(':');
    const addrClauses: string[] = [];
    if (nat.source && nat.source !== 'any') {
      const srcClause = resolveEndpointClause(
        nat.source,
        'saddr',
        state.interfaces,
        state.aliases,
        emittedSets,
        false,
        isV6 && isDualStackAlias(nat.source),
      );
      if (srcClause === null) continue;
      if (srcClause) addrClauses.push(srcClause);
    }
    if (nat.destination && nat.destination !== 'any' && nat.destination !== 'wan_ip') {
      const dstClause = resolveEndpointClause(
        nat.destination,
        'daddr',
        state.interfaces,
        state.aliases,
        emittedSets,
        false,
        isV6 && isDualStackAlias(nat.destination),
      );
      if (dstClause === null) continue;
      if (dstClause) addrClauses.push(dstClause);
    }
    const hasIp4Clause = addrClauses.some((c) => c.startsWith('ip '));
    const hasIp6Clause = addrClauses.some((c) => c.startsWith('ip6 '));
    if ((isV6 && hasIp4Clause) || (!isV6 && hasIp6Clause)) continue;

    const hasDport = Boolean(nat.destinationPort && nat.destinationPort !== 'any');
    const hasSport = Boolean(nat.sourcePort && nat.sourcePort !== 'any');
    let protoMatch = '';
    if (nat.protocol === 'any' || nat.protocol === 'tcp_udp') {
      const portClauses: string[] = [];
      if (hasSport) portClauses.push(`th sport ${formatPort(nat.sourcePort)}`);
      if (hasDport) portClauses.push(`th dport ${formatPort(nat.destinationPort)}`);
      protoMatch = portClauses.length > 0
        ? `meta l4proto { tcp, udp } ${portClauses.join(' ')}`
        : 'meta l4proto { tcp, udp }';
    } else if (nat.protocol === 'tcp' || nat.protocol === 'udp') {
      const portClauses: string[] = [];
      if (hasSport) portClauses.push(`${nat.protocol} sport ${formatPort(nat.sourcePort)}`);
      if (hasDport) portClauses.push(`${nat.protocol} dport ${formatPort(nat.destinationPort)}`);
      protoMatch = portClauses.length > 0
        ? portClauses.join(' ')
        : `meta l4proto ${nat.protocol}`;
    } else {
      protoMatch = `meta l4proto ${nat.protocol}`;
    }
    const hasTargetPort = Boolean(nat.targetPort && nat.targetPort !== 'any');
    const family = isV6 ? 'ip6' : 'ip';
    const formattedIp = isV6 && hasTargetPort ? `[${nat.targetIp}]` : nat.targetIp;
    const dnatTarget = hasTargetPort ? `${formattedIp}:${nat.targetPort}` : formattedIp;
    const prefixMatch = [`iifname "${ifaceDev}"`, ...addrClauses, protoMatch].filter(Boolean).join(' ');
    lines.push(`    ${prefixMatch} dnat ${family} to ${dnatTarget}`);

    // Hairpin NAT Reflection for internal LAN clients hitting external WAN IP / VIP
    if (nat.natReflection && !isV6 && lanDevicesSet.length > 0 && isValidIPv4(nat.targetIp)) {
      const extIp =
        !nat.destination || nat.destination === 'wan_ip' || nat.destination === 'any'
          ? resolveWanIpv4(nat.interface)
          : isValidIPv4(nat.destination)
            ? nat.destination
            : '';
      if (extIp) {
        const lanIifExpr = lanDevicesSet.length === 1 ? lanDevicesSet[0]! : `{ ${lanDevicesSet.join(', ')} }`;
        lines.push(
          `    iifname ${lanIifExpr} ip daddr ${extIp} ${protoMatch} dnat ip to ${dnatTarget} comment "nat-reflection-dnat"`,
        );
        for (const lanIf of lanInterfaces) {
          if (!lanIf.ipv4Address) continue;
          const lanCidr = ipv4ToNetworkCidr(lanIf.ipv4Address);
          if (!lanCidr) continue;
          hairpinPostroutingLines.push(
            `    oifname "${lanIf.device}" ip saddr ${lanCidr} ip daddr ${nat.targetIp} masquerade comment "nat-reflection-snat"`,
          );
        }
      }
    }
  }
  if (state.upnp?.enabled) {
    lines.push('    jump upnp_prerouting');
  }
  lines.push('  }');
  lines.push('');

  if (wanInviteNft.chainLines.length > 0) {
    lines.push(...wanInviteNft.chainLines);
  }

  // Input chain (traffic to the firewall host itself)
  lines.push('  chain input {');
  lines.push('    type filter hook input priority filter; policy drop;');
  lines.push('    ct state established,related accept');
  lines.push('    ct state invalid drop');
  lines.push('    iif "lo" accept');
  lines.push('    icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept');
  lines.push('    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6-input"');
  lines.push('    ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "rfc4890-ndp-hoplimit-255"');

  // Anti-Lockout Rule (Evaluated BEFORE dynamic AI/SOAR blocklists so management access can never be locked out)
  if (state.system.antiLockout?.enabled && (state.system.antiLockout.ports?.length ?? 0) > 0) {
    const ifaceList = normalizeAntiLockoutInterfaces(state.system.antiLockout);
    const validPorts = Array.from(
      new Set(state.system.antiLockout.ports.filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)),
    );
    if (validPorts.length > 0) {
      const ports = validPorts.join(', ');
      const seenDevs = new Set<string>();
      for (const ifaceName of ifaceList) {
        if (!isWanInterfaceName(ifaceName)) {
          const dev = ifDeviceMap.get(ifaceName) || ifaceName;
          if (isValidDevice(dev) && !seenDevs.has(dev)) {
            seenDevs.add(dev);
            lines.push(`    # Anti-Lockout: Allow management access from ${ifaceName}`);
            const comment = ifaceName === 'lan' ? 'anti-lockout' : `anti-lockout-${ifaceName}`;
            lines.push(`    iifname "${dev}" tcp dport { ${ports} } accept comment "${comment}"`);
          }
        } else {
          warnings.push("Anti-Lockout interface was set to 'wan'; suppressed generation on WAN for appliance security.");
        }
      }
    }
  }

  if (crowdsecEnabled) {
    for (const csLine of crowdsecNft.rules) {
      lines.push(`    ${csLine} comment "crowdsec-drop"`);
    }
  }
  if (state.geoip?.enabled && geoipCompiled.inputRules.length > 0) {
    for (const rule of geoipCompiled.inputRules) {
      lines.push(`    ${rule}`);
    }
  }
  lines.push('    ip saddr @blocked_ips drop comment "ai-micro-segmentation"');
  lines.push('    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"');
  lines.push('    ether saddr @blocked_macs drop comment "ai-micro-segmentation"');

  // NAS & K3s Core Role Listeners (when enabled alongside Firewall)
  lines.push(...buildNasAndK3sInputRules(state, ifDeviceMap, capabilities.nasEnabled, capabilities.k3sEnabled));
  lines.push(...dockerBridgeInputRules(state));

  // Captive Portal local web listener allow rules (for redirected HTTP/HTTPS guest traffic)
  const seenCaptiveAllows = new Set<string>();
  for (const cp of captiveAllowPorts) {
    const key = `${cp.dev}:${cp.port}`;
    if (seenCaptiveAllows.has(key)) continue;
    seenCaptiveAllows.add(key);
    lines.push(`    iifname "${cp.dev}" tcp dport ${cp.port} accept comment "captive-${cp.safeZoneName}-portal"`);
  }

  // DHCPv4/v6 server, mDNS reflector, UPnP IGD, IPsec IKEv2, and OpenVPN DCO listeners
  if (state.dhcp && state.dhcp.enabled !== false) {
    const dhcp4Devices = Array.from(
      new Set(
        state.interfaces
          .filter(
            (i) =>
              i.enabled &&
              inferInterfaceRole(i) !== 'wan' &&
              isValidDevice(i.device) &&
              i.type === 'static' &&
              Boolean(i.ipv4Address) &&
              (i.dhcpServer === true ||
                (state.dhcp?.subnets ?? []).some(
                  (s) =>
                    s.enabled &&
                    (s.interface === i.name || s.interface === i.device) &&
                    i.dhcpServer !== false,
                )),
          )
          .map((i) => `"${i.device}"`),
      ),
    );
    if (dhcp4Devices.length > 0) {
      const dhcp4Expr = dhcp4Devices.length === 1 ? dhcp4Devices[0]! : `{ ${dhcp4Devices.join(', ')} }`;
      lines.push(`    iifname ${dhcp4Expr} udp sport 68 udp dport 67 accept comment "kea-dhcp4-server"`);
    }
    if (lxcPluginEnabled && !explicitEnabledDevices.has('lxcbr0')) {
      lines.push('    iifname "lxcbr0" udp dport 67 accept comment "kea-dhcp4-lxcbr0"');
    }
  }
  if (lxcPluginEnabled && state.dns?.enabled && !explicitEnabledDevices.has('lxcbr0')) {
    const dnsPort = Number.isInteger(state.dns.listenPort) ? state.dns.listenPort : 53;
    lines.push(`    iifname "lxcbr0" meta l4proto { tcp, udp } th dport ${dnsPort} accept comment "lxcbr0-dns"`);
  }
  if ((state.dhcp?.dhcp6Enabled || (state.dhcp?.subnets6?.length ?? 0) > 0) && lanDevicesSet.length > 0) {
    const lanExpr = lanDevicesSet.length === 1 ? lanDevicesSet[0]! : `{ ${lanDevicesSet.join(', ')} }`;
    lines.push(`    iifname ${lanExpr} udp dport 547 accept comment "kea-dhcp6-server"`);
  }
  if (state.mdnsReflector?.enabled && lanDevicesSet.length > 0) {
    const lanExpr = lanDevicesSet.length === 1 ? lanDevicesSet[0]! : `{ ${lanDevicesSet.join(', ')} }`;
    lines.push(`    iifname ${lanExpr} udp dport 5353 accept comment "mdns-avahi-reflector"`);
  }
  if (state.upnp?.enabled && lanDevicesSet.length > 0) {
    const lanExpr = lanDevicesSet.length === 1 ? lanDevicesSet[0]! : `{ ${lanDevicesSet.join(', ')} }`;
    lines.push(`    iifname ${lanExpr} udp dport { 1900, 5351 } accept comment "upnp-natpmp-discovery"`);
  }
  const ipsecEnabled = isPluginEnabled('ipsec-strongswan', state) && Boolean(state.ipsec?.enabled);
  const resolvedDnsPort = Number.isInteger(state.dns?.listenPort) ? state.dns!.listenPort : 53;
  if (ipsecEnabled) {
    lines.push('    udp dport { 500, 4500 } accept comment "ipsec-ikev2"');
    lines.push('    meta l4proto esp accept comment "ipsec-esp"');
    if (state.dns?.enabled) {
      lines.push(`    iifname "xfrm*" meta l4proto { tcp, udp } th dport ${resolvedDnsPort} accept comment "ipsec-xfrm-dns"`);
    }
  }
  if (openvpnEnabled && state.openvpn) {
    for (const srv of state.openvpn.servers ?? []) {
      if (!srv.enabled) continue;
      lines.push(`    ${srv.protocol} dport ${srv.port} accept comment "openvpn-${sanitizeIdentifier(srv.name)}"`);
    }
    if (state.dns?.enabled) {
      lines.push(`    iifname ${openvpnDevExpr} meta l4proto { tcp, udp } th dport ${resolvedDnsPort} accept comment "openvpn-dns"`);
    }
  }
  if (isPluginEnabled('identity-aware-proxy', state) && state.zeroTrust?.enabled) {
    lines.push('    tcp dport { 80, 443 } accept comment "zero-trust-iap"');
  }
  if (haproxyOpenPorts.size > 0) {
    const sortedPorts = Array.from(haproxyOpenPorts).sort((a, b) => a - b);
    const portExpr = sortedPorts.length === 1 ? String(sortedPorts[0]) : `{ ${sortedPorts.join(', ')} }`;
    lines.push(`    tcp dport ${portExpr} ct state new accept comment "haproxy-frontends"`);
  }
  if (isPluginEnabled('frr-routing', state) && state.frr?.enabled) {
    if (state.frr.bgp?.enabled) {
      const bgpPeers4 = new Set<string>();
      const bgpPeers6 = new Set<string>();
      for (const n of state.frr.bgp.neighbors ?? []) {
        const ip = n.peerIp.trim();
        if (isValidIPv4(ip)) bgpPeers4.add(ip);
        else if (isValidIPv6(ip)) bgpPeers6.add(ip);
      }
      if (bgpPeers4.size > 0) {
        const list4 = Array.from(bgpPeers4);
        const expr4 = list4.length === 1 ? list4[0]! : `{ ${list4.join(', ')} }`;
        lines.push(`    ip saddr ${expr4} tcp dport 179 accept comment "frr-bgp"`);
      }
      if (bgpPeers6.size > 0) {
        const list6 = Array.from(bgpPeers6);
        const expr6 = list6.length === 1 ? list6[0]! : `{ ${list6.join(', ')} }`;
        lines.push(`    ip6 saddr ${expr6} tcp dport 179 accept comment "frr-bgp6"`);
      }
      // Hunt #2 S5-6: no valid neighbors => BGP listener stays closed.
      // The old fallback opened tcp/179 to the world.
      if (bgpPeers4.size === 0 && bgpPeers6.size === 0) {
        warnings.push(
          'FRR BGP is enabled but has no valid neighbor IPs; tcp/179 was NOT opened (fail-closed). Configure a neighbor to peer.',
        );
      }
      // BFD is scoped to the configured neighbor addresses, not anyone.
      if ((state.frr.bgp.neighbors ?? []).some((n) => n.bfd)) {
        if (bgpPeers4.size > 0) {
          const list4 = Array.from(bgpPeers4);
          const expr4 = list4.length === 1 ? list4[0]! : `{ ${list4.join(', ')} }`;
          lines.push(`    ip saddr ${expr4} udp dport { 3784, 4784 } accept comment "frr-bfd"`);
        }
        if (bgpPeers6.size > 0) {
          const list6 = Array.from(bgpPeers6);
          const expr6 = list6.length === 1 ? list6[0]! : `{ ${list6.join(', ')} }`;
          lines.push(`    ip6 saddr ${expr6} udp dport { 3784, 4784 } accept comment "frr-bfd6"`);
        }
      }
    }
    if (state.frr.ospf?.enabled) {
      // OSPF is link-local multicast/unicast on configured interfaces
      // only; never accept protocol 89 from anywhere (WAN included).
      const ospfDevs = Array.from(
        new Set(
          (state.frr.ospf.areas ?? [])
            .flatMap((a) => a.interfaces ?? [])
            .map((name) => ifDeviceMap.get(name) || name)
            .filter((dev) => isValidDevice(dev)),
        ),
      );
      if (ospfDevs.length > 0) {
        const expr = ospfDevs.length === 1 ? `"${ospfDevs[0]}"` : `{ ${ospfDevs.map((d) => `"${d}"`).join(', ')} }`;
        lines.push(`    iifname ${expr} meta l4proto 89 accept comment "frr-ospf"`);
      } else {
        warnings.push(
          'FRR OSPF is enabled but no area interfaces are configured; protocol 89 was NOT opened (fail-closed).',
        );
      }
    }
  }
  if (isPluginEnabled('mail-gateway', state) && state.mailGateway?.enabled) {
    // Zone-scoped mail listeners (slice 3.1): SMTP is the MX
    // surface (WAN+LAN, unscoped as before); submission/SMTPS are
    // authenticated-client surfaces and are LAN-scoped only --
    // remote submitters arrive via VPN/LAN, never raw WAN. With no
    // LAN devices the submission ports stay closed (fail-closed).
    const smtpPort = Number.isInteger(state.mailGateway.smtpPort) ? state.mailGateway.smtpPort : 25;
    lines.push(`    tcp dport ${smtpPort} accept comment "mail-gateway-smtp"`);
    const submissionPorts: number[] = [];
    if (state.mailGateway.submissionEnabled) {
      submissionPorts.push(
        Number.isInteger(state.mailGateway.submissionPort) ? state.mailGateway.submissionPort : 587,
      );
    }
    if (state.mailGateway.smtpsEnabled) {
      submissionPorts.push(
        Number.isInteger(state.mailGateway.smtpsPort) ? state.mailGateway.smtpsPort : 465,
      );
    }
    const uniqueSubmissionPorts = Array.from(new Set(submissionPorts)).filter(
      (port) => port !== smtpPort,
    );
    if (uniqueSubmissionPorts.length > 0 && lanDevicesSet.length > 0) {
      const lanExpr = lanDevicesSet.length === 1 ? lanDevicesSet[0]! : `{ ${lanDevicesSet.join(', ')} }`;
      const portExpr =
        uniqueSubmissionPorts.length === 1
          ? String(uniqueSubmissionPorts[0])
          : `{ ${uniqueSubmissionPorts.join(', ')} }`;
      lines.push(
        `    iifname ${lanExpr} tcp dport ${portExpr} accept comment "mail-gateway-submission"`,
      );
    }
  }
  if (isPluginEnabled('caching-proxy', state) && state.cachingProxy?.enabled && lanDevicesSet.length > 0) {
    const lanExpr = lanDevicesSet.length === 1 ? lanDevicesSet[0]! : `{ ${lanDevicesSet.join(', ')} }`;
    const proxyPort = Number.isInteger(state.cachingProxy.listenPort) ? state.cachingProxy.listenPort : 3128;
    lines.push(`    iifname ${lanExpr} tcp dport ${proxyPort} accept comment "caching-proxy-squid"`);
  }
  if (isPluginEnabled('netboot-pxe', state) && state.netbootPxe?.enabled && lanDevicesSet.length > 0) {
    const pxeIfaceName = state.netbootPxe.listenInterface || 'lan';
    const mappedPxeDev = ifDeviceMap.get(pxeIfaceName);
    const pxeDevs =
      mappedPxeDev && isValidDevice(mappedPxeDev)
        ? [`"${mappedPxeDev}"`]
        : pxeIfaceName === 'lan'
          ? lanDevicesSet
          : [];
    if (pxeDevs.length > 0) {
      const pxeExpr = pxeDevs.length === 1 ? pxeDevs[0]! : `{ ${pxeDevs.join(', ')} }`;
      const tftpPort = Number.isInteger(state.netbootPxe.tftpPort) ? state.netbootPxe.tftpPort : 69;
      lines.push(`    iifname ${pxeExpr} udp dport ${tftpPort} accept comment "netboot-pxe-tftp"`);
    }
  }
  if (isPluginEnabled('reverse-proxy-waf', state) && state.reverseProxyWaf?.enabled) {
    const wafPorts = Array.from(
      new Set((state.reverseProxyWaf.upstreams ?? []).map((u) => u.listenPort).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)),
    );
    if (wafPorts.length > 0) {
      lines.push(`    tcp dport { ${wafPorts.join(', ')} } accept comment "reverse-proxy-waf"`);
    }
  }
  const bgpLookingGlassRules = getNftPluginHook('bgp-looking-glass')?.compileNftRules?.(state)?.rules ?? [];
  for (const lgRule of bgpLookingGlassRules) {
    lines.push(`    ${lgRule}`);
  }
  for (const dnRule of decknexusNft.rules) {
    lines.push(`    ${dnRule}`);
  }

  const isFloating = (ifaceName: string) => ifaceName === 'any' || ifaceName === 'floating';
  const extraWgNames = new Set(extraWgInstances.map((inst) => inst.name));
  const hasExplicitWg0Interface = explicitEnabledDevices.has('wg0');
  const unboundExtraWgInstances = extraWgInstances.filter((inst) => !explicitEnabledDevices.has(inst.name));
  const unboundServerWgInstances = unboundExtraWgInstances.filter((inst) => inst.role !== 'client');
  const wgExplicitRules = state.rules.filter(
    (r) => r.enabled && (r.interface === 'wg0' || r.interface === 'wireguard' || extraWgNames.has(r.interface)),
  );
  const wgSharedExplicitRules = state.rules.filter(
    (r) => r.enabled && (r.interface === 'wg0' || r.interface === 'wireguard'),
  );
  const hasSharedWgInboundRules = wgSharedExplicitRules.some((r) => r.direction !== 'out');
  const hasExplicitWgInboundRules = wgExplicitRules.some((r) => r.direction !== 'out');
  const hasSharedWgOutboundRules =
    wgSharedExplicitRules.some((r) => r.direction === 'out') ||
    (hasSharedWgInboundRules && state.rules.some((r) => r.enabled && r.direction === 'out' && isFloating(r.interface)));
  const hasExplicitWgOutboundRules =
    wgExplicitRules.some((r) => r.direction === 'out') ||
    (hasExplicitWgInboundRules && state.rules.some((r) => r.enabled && r.direction === 'out' && isFloating(r.interface)));

  const hasExplicitTs0Interface = explicitEnabledDevices.has('tailscale0');
  const tsExplicitRules = state.rules.filter(
    (r) => r.enabled && (r.interface === 'tailscale0' || r.interface === 'tailscale'),
  );
  const hasExplicitTsInboundRules = tsExplicitRules.some((r) => r.direction !== 'out');
  const hasExplicitTsOutboundRules =
    tsExplicitRules.some((r) => r.direction === 'out') ||
    (hasExplicitTsInboundRules && state.rules.some((r) => r.enabled && r.direction === 'out' && isFloating(r.interface)));

  const nflogOptions: RuleFormatOptions = {
    warnings,
    nflogEnabled: Boolean(
      state.observability?.offload?.enabled &&
      state.observability?.offload?.logs?.enabled !== false &&
      state.observability?.offload?.logs?.nflog?.enabled !== false,
    ),
    nflogGroup: state.observability?.offload?.logs?.nflog?.group ?? 0,
    nflogRateLimitPerSec: state.observability?.offload?.logs?.nflog?.rateLimitPerSec ?? 50,
  };

  // WireGuard listener (& tunnel input when server wg* has no explicit interface or inbound rules)
  if (state.wireguard?.enabled) {
    lines.push(`    udp dport ${state.wireguard.listenPort} accept comment "wireguard-service"`);
    if (!hasExplicitWg0Interface && !hasSharedWgInboundRules) {
      lines.push('    iifname "wg0" accept comment "wireguard-tunnel-input"');
    }
  }
  for (const inst of extraWgInstances) {
    lines.push(`    udp dport ${inst.listenPort} accept comment "wireguard-service-${inst.name}"`);
    if (inst.role !== 'client' && !explicitEnabledDevices.has(inst.name) && !hasExplicitWgInboundRules) {
      lines.push(`    iifname "${inst.name}" accept comment "wireguard-tunnel-input-${inst.name}"`);
    }
  }

  // Rosenpass Post-Quantum Dual-KEM listener
  lines.push(...nftRulesFor('rosenpass').map((r) => `    ${r}`));

  // Headscale listener (WireGuard hole punching) & WAN Invite Gate & Tailscale default input fallback
  if (state.headscale?.enabled) {
    lines.push(`    udp dport 41641 accept comment "headscale-mesh"`);
    if (wanInviteNft.inputJumpLines.length > 0) {
      lines.push(...wanInviteNft.inputJumpLines);
    }
    if (!hasExplicitTs0Interface && !hasExplicitTsInboundRules) {
      lines.push('    iifname "tailscale0" accept comment "tailscale-mesh-input"');
    }
  }

  // NetFlow / IPFIX / sFlow collector listeners & Prometheus scrape on trusted LAN/WireGuard interfaces
  const trustedTelemetryDevices = Array.from(
    new Set([
      ...lanDevicesSet,
      ...(state.wireguard?.enabled ? ['"wg0"'] : []),
      ...serverWgInstances.map((inst) => `"${inst.name}"`),
    ]),
  );
  const nfLanExpr =
    trustedTelemetryDevices.length === 0
      ? undefined
      : trustedTelemetryDevices.length === 1
        ? trustedTelemetryDevices[0]!
        : `{ ${trustedTelemetryDevices.join(', ')} }`;
  if (nfLanExpr || (state.netflow?.listeners ?? []).some((l) => l.enabled && l.transport === 'tls')) {
    lines.push(
      ...nftRulesFor('netflow-collector', { lanExpr: nfLanExpr || '__no_lan__' })
        .filter((r) => !r.includes('__no_lan__'))
        .map((r) => `    ${r}`),
    );
  }
  lines.push(...nftRulesFor('observability', { lanExpr: nfLanExpr }).map((r) => `    ${r}`));
  lines.push(...nftRulesFor('snmp', { lanExpr: nfLanExpr }).map((r) => `    ${r}`));
  if (nfLanExpr || (state.beaver?.ingest?.allowedSources?.length ?? 0) > 0) {
    lines.push(
      ...nftRulesFor('beaver-log-ingest', { lanExpr: nfLanExpr })
        .filter((r) => !r.includes('__no_lan__'))
        .map((r) => `    ${r}`),
    );
  }

  // Interface dispatcher for input
  for (const iface of state.interfaces) {
    if (!iface.enabled || !isValidDevice(iface.device)) continue;
    const dev = iface.device;
    const safeChainName = sanitizeIdentifier(iface.name);
    lines.push(`    iifname "${dev}" jump input_${safeChainName}`);
  }
  if (state.wireguard?.enabled && !hasExplicitWg0Interface && hasSharedWgInboundRules) {
    lines.push(`    iifname "wg0" jump input_wireguard`);
  }
  for (const inst of unboundExtraWgInstances) {
    const instInRules = state.rules.some((r) => r.enabled && r.interface === inst.name && r.direction !== 'out');
    if (instInRules) {
      lines.push(`    iifname "${inst.name}" jump input_${inst.name}`);
    } else if (inst.role !== 'client' && hasSharedWgInboundRules) {
      lines.push(`    iifname "${inst.name}" jump input_wireguard`);
    }
  }
  if (state.headscale?.enabled && !hasExplicitTs0Interface && hasExplicitTsInboundRules) {
    lines.push(`    iifname "tailscale0" jump input_tailscale`);
  }
  lines.push('  }');
  lines.push('');

  // Collect per-VNIC Hypervisor Security Group bindings
  const virtSecGroups = state.virt?.securityGroups ?? [];
  const virtSgMap = new Map<string, (typeof virtSecGroups)[number]>();
  for (const sg of virtSecGroups) {
    const sgChain = sanitizeIdentifier(sg.name);
    if (!virtSgMap.has(sg.name)) {
      virtSgMap.set(sg.name, sg);
    }
    void sgChain;
  }
  const hostDevSet = new Set(Array.from(ifDeviceMap.values()));
  const vnicSgJumps: Array<{ devName: string; sgChain: string; sgName: string }> = [];
  const seenVnicBindings = new Set<string>();
  if (virtSecGroups.length > 0 && state.virt) {
    for (const vm of state.virt.vms ?? []) {
      if (!vm.enabled) continue;
      (vm.nics ?? []).forEach((nic, idx) => {
        const devName = nic.vnet && isValidDevice(nic.vnet) ? nic.vnet : `tap${vm.vmid}i${idx}`;
        for (const sgName of nic.securityGroups ?? []) {
          if (virtSgMap.has(sgName)) {
            const sgChain = sanitizeIdentifier(sgName);
            const bindKey = `${devName}::${sgChain}`;
            if (seenVnicBindings.has(bindKey)) continue;
            seenVnicBindings.add(bindKey);
            vnicSgJumps.push({ devName, sgChain, sgName });
          }
        }
      });
    }
    for (const ct of state.virt.containers ?? []) {
      if (!ct.enabled) continue;
      (ct.nics ?? []).forEach((nic, idx) => {
        const customVnet =
          nic.vnet && isValidDevice(nic.vnet) && !hostDevSet.has(nic.vnet) && !/^eth\d+$/.test(nic.vnet)
            ? nic.vnet
            : '';
        const devName = customVnet || `veth${ct.ctid}i${idx}`;
        for (const sgName of nic.securityGroups ?? []) {
          if (virtSgMap.has(sgName)) {
            const sgChain = sanitizeIdentifier(sgName);
            const bindKey = `${devName}::${sgChain}`;
            if (seenVnicBindings.has(bindKey)) continue;
            seenVnicBindings.add(bindKey);
            vnicSgJumps.push({ devName, sgChain, sgName });
          }
        }
      });
    }
  }

  // Forward chain (routed traffic between interfaces)
  lines.push('  chain forward {');
  lines.push('    type filter hook forward priority filter; policy drop;');
  if (crowdsecEnabled) {
    for (const csLine of crowdsecNft.rules) {
      lines.push(`    ${csLine} comment "crowdsec-drop"`);
    }
  }
  lines.push('    ip saddr @blocked_ips drop comment "ai-micro-segmentation"');
  lines.push('    ip daddr @blocked_ips drop comment "ai-micro-segmentation"');
  lines.push('    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"');
  lines.push('    ip6 daddr @blocked_ips6 drop comment "ai-micro-segmentation"');
  lines.push('    ether saddr @blocked_macs drop comment "ai-micro-segmentation"');

  // Per-VNIC Micro-Segmentation Security Groups (evaluated BEFORE bridge blanket accept!)
  for (const binding of vnicSgJumps) {
    lines.push(`    iifname "${binding.devName}" jump virt_sg_${binding.sgChain}_out`);
    lines.push(`    oifname "${binding.devName}" jump virt_sg_${binding.sgChain}_in`);
  }

  appendHostedEdgeBridgeForwardRules(lines, state);

  if (state.system.flowtableOffload && enabledDevices.length >= 2) {
    const ftDevs = `{ ${enabledDevices.join(', ')} }`;
    lines.push(`    iifname ${ftDevs} oifname ${ftDevs} meta l4proto { tcp, udp } ct state established flow add @ft_fastpath`);
  }
  lines.push('    ct state established,related accept');
  lines.push('    ct state invalid drop');

  // GeoIP forward rules run AFTER established/related accept so allow-mode replies to approved outbound flows are not dropped
  if (state.geoip?.enabled && geoipCompiled.forwardRules.length > 0) {
    for (const rule of geoipCompiled.forwardRules) {
      lines.push(`    ${rule}`);
    }
  }

  if (state.upnp?.enabled) {
    lines.push('    jump upnp_forward');
  }
  if (capabilities.k3sEnabled) {
    lines.push('    iifname "cni0" accept comment "k3s-pod-forward"');
    lines.push('    oifname "cni0" accept comment "k3s-pod-forward"');
    lines.push('    iifname "flannel*" accept comment "k3s-flannel-forward"');
    lines.push('    oifname "flannel*" accept comment "k3s-flannel-forward"');
    if (state.k3s?.cniPlugin === 'cilium-ebpf') {
      lines.push('    iifname "cilium*" accept comment "k3s-cilium-forward"');
      lines.push('    oifname "cilium*" accept comment "k3s-cilium-forward"');
      lines.push('    iifname "lxc*" accept comment "k3s-cilium-pod-forward"');
      lines.push('    oifname "lxc*" accept comment "k3s-cilium-pod-forward"');
    }
  }
  appendDockerBridgeForwardRules(lines, state);
  if (capabilities.virtEnabled) {
    lines.push('    iifname "vmbr*" accept comment "virt-bridge-forward"');
    lines.push('    oifname "vmbr*" accept comment "virt-bridge-forward"');
  }
  if (lxcPluginEnabled && !explicitEnabledDevices.has('lxcbr0')) {
    lines.push('    iifname "lxcbr0" accept comment "lxc-bridge-forward"');
    lines.push('    oifname "lxcbr0" accept comment "lxc-bridge-forward"');
  }
  if (ipsecEnabled) {
    lines.push('    iifname "xfrm*" accept comment "ipsec-xfrm-forward"');
    lines.push('    oifname "xfrm*" accept comment "ipsec-xfrm-forward"');
  }
  if (openvpnEnabled) {
    lines.push(`    iifname ${openvpnDevExpr} accept comment "openvpn-dco-forward"`);
    lines.push(`    oifname ${openvpnDevExpr} accept comment "openvpn-dco-forward"`);
  }
  if (state.wireguard?.enabled && !hasExplicitWg0Interface && !hasSharedWgInboundRules) {
    lines.push('    iifname "wg0" accept comment "wireguard-forward"');
    lines.push('    oifname "wg0" accept comment "wireguard-forward"');
  }
  for (const inst of unboundExtraWgInstances) {
    const instInRules = state.rules.some((r) => r.enabled && r.interface === inst.name && r.direction !== 'out');
    if (inst.role === 'client') {
      lines.push(`    oifname "${inst.name}" accept comment "wireguard-client-egress-${inst.name}"`);
    } else if (!hasExplicitWgInboundRules && !instInRules) {
      lines.push(`    iifname "${inst.name}" accept comment "wireguard-forward-${inst.name}"`);
      lines.push(`    oifname "${inst.name}" accept comment "wireguard-forward-${inst.name}"`);
    }
  }
  if (state.headscale?.enabled && !hasExplicitTs0Interface && !hasExplicitTsInboundRules) {
    lines.push('    iifname "tailscale0" accept comment "tailscale-forward"');
    lines.push('    oifname "tailscale0" accept comment "tailscale-forward"');
  }

  const matchesInterfaceRule = (r: FirewallRule, iface: Interface) =>
    r.interface === iface.name ||
    (iface.device === 'wg0' && (r.interface === 'wg0' || r.interface === 'wireguard')) ||
    (iface.device === 'tailscale0' && (r.interface === 'tailscale0' || r.interface === 'tailscale'));

  const hasOutboundRulesFor = (iface: Interface) =>
    state.rules.some((r) => r.enabled && r.direction === 'out' && (matchesInterfaceRule(r, iface) || isFloating(r.interface)));

  // Bughunt 2026-12-21 F-01: egress + Suricata evaluation lives INSIDE
  // the single `forward` base chain now. The old `forward_egress`
  // (filter + 5) and `forward_suricata` (filter + 10) base chains were
  // unreachable: a terminal verdict in `forward` (established accept,
  // a matching ingress rule, or the policy drop) ends evaluation, so
  // no forwarded packet ever reached them — every `direction: 'out'`
  // rule was dead and Suricata IPS never inspected forwarded traffic.
  //
  // Order inside `forward` (new flows; established flows are accepted
  // above, as before): egress policy first, then Suricata queueing,
  // then the ingress dispatcher. Egress-first matters because an
  // ingress `pass` is terminal — if the dispatcher ran first, a
  // default-allow LAN rule would accept LAN->WAN traffic before an
  // out-rule on WAN could block it, and the out-rule would still be
  // dead. A matching egress rule decides (pass accepts, block drops,
  // as before); no matching egress rule returns here and the ingress
  // dispatcher decides. Suricata queues after egress so the firewall
  // policy (cheap) runs before IPS inspection; the loop-guard mark
  // still skips already-inspected (re-injected) packets. The hosted
  // infra blanket accepts above are unchanged: bridge/pod/VM traffic
  // they accept never reaches egress/Suricata, exactly as the old
  // layout intended.
  //
  // Known behaviour change: an egress `pass` rule now short-circuits
  // the ingress dispatcher, so it also skips ingress policy-routing
  // marks (gateway/gatewayGroup) for the packets it matches. Use
  // `direction: 'out'` pass rules for allow-listing, not for traffic
  // that needs a policy-routing mark — put the mark on the ingress
  // rule instead.
  for (const iface of state.interfaces) {
    if (!iface.enabled || !isValidDevice(iface.device)) continue;
    if (hasOutboundRulesFor(iface)) {
      const safeChainName = sanitizeIdentifier(iface.name);
      lines.push(`    oifname "${iface.device}" jump forward_out_${safeChainName}`);
    }
  }
  if (state.wireguard?.enabled && !hasExplicitWg0Interface && hasSharedWgOutboundRules) {
    lines.push('    oifname "wg0" jump forward_out_wireguard');
  }
  for (const inst of unboundExtraWgInstances) {
    const instOutRules = state.rules.some((r) => r.enabled && r.interface === inst.name && r.direction === 'out');
    if (instOutRules) {
      lines.push(`    oifname "${inst.name}" jump forward_out_${inst.name}`);
    } else if (inst.role !== 'client' && hasSharedWgOutboundRules) {
      lines.push(`    oifname "${inst.name}" jump forward_out_wireguard`);
    }
  }
  if (state.headscale?.enabled && !hasExplicitTs0Interface && hasExplicitTsOutboundRules) {
    lines.push('    oifname "tailscale0" jump forward_out_tailscale');
  }
  if (suricataNft.rules.length > 0) {
    if (hostedEdgeWanBridge) {
      lines.push(`    iifname "${hostedEdgeWanBridge}" oifname "${hostedEdgeWanBridge}" accept comment "hosted-edge-wan-bridge-l2"`);
    }
    if (hostedEdgeLanBridge) {
      lines.push(`    iifname "${hostedEdgeLanBridge}" oifname "${hostedEdgeLanBridge}" accept comment "hosted-edge-lan-bridge-l2"`);
    }
    for (const r of suricataNft.rules) {
      lines.push(`    ${r}`);
    }
  }

  // Inbound interface dispatcher for forward
  for (const iface of state.interfaces) {
    if (!iface.enabled || !isValidDevice(iface.device)) continue;
    const dev = iface.device;
    const safeChainName = sanitizeIdentifier(iface.name);
    lines.push(`    iifname "${dev}" jump forward_${safeChainName}`);
  }
  if (state.wireguard?.enabled && !hasExplicitWg0Interface && hasSharedWgInboundRules) {
    lines.push(`    iifname "wg0" jump forward_wireguard`);
  }
  for (const inst of unboundExtraWgInstances) {
    const instInRules = state.rules.some((r) => r.enabled && r.interface === inst.name && r.direction !== 'out');
    if (instInRules) {
      lines.push(`    iifname "${inst.name}" jump forward_${inst.name}`);
    } else if (inst.role !== 'client' && hasSharedWgInboundRules) {
      lines.push(`    iifname "${inst.name}" jump forward_wireguard`);
    }
  }
  if (state.headscale?.enabled && !hasExplicitTs0Interface && hasExplicitTsInboundRules) {
    lines.push(`    iifname "tailscale0" jump forward_tailscale`);
  }
  lines.push('  }');
  lines.push('');

  // Output chain
  lines.push('  chain output {');
  lines.push('    type filter hook output priority filter; policy accept;');
  for (const iface of state.interfaces) {
    if (!iface.enabled || !isValidDevice(iface.device)) continue;
    if (hasOutboundRulesFor(iface)) {
      const safeChainName = sanitizeIdentifier(iface.name);
      lines.push(`    oifname "${iface.device}" jump output_${safeChainName}`);
    }
  }
  if (state.wireguard?.enabled && !hasExplicitWg0Interface && hasSharedWgOutboundRules) {
    lines.push(`    oifname "wg0" jump output_wireguard`);
  }
  for (const inst of unboundExtraWgInstances) {
    const instOutRules = state.rules.some((r) => r.enabled && r.interface === inst.name && r.direction === 'out');
    if (instOutRules) {
      lines.push(`    oifname "${inst.name}" jump output_${inst.name}`);
    } else if (inst.role !== 'client' && hasSharedWgOutboundRules) {
      lines.push(`    oifname "${inst.name}" jump output_wireguard`);
    }
  }
  if (state.headscale?.enabled && !hasExplicitTs0Interface && hasExplicitTsOutboundRules) {
    lines.push(`    oifname "tailscale0" jump output_tailscale`);
  }
  lines.push('  }');
  lines.push('');

  // Postrouting chain (SNAT, Masquerade, 1:1 BINAT, NPTv6, Hairpin NAT)
  lines.push('  chain postrouting {');
  lines.push('    type nat hook postrouting priority srcnat; policy accept;');
  if (hostedEdgeWanBridge) {
    lines.push(`    iifname "${hostedEdgeWanBridge}" oifname "${hostedEdgeWanBridge}" accept comment "hosted-edge-wan-bridge-l2-bypass"`);
  }
  if (hostedEdgeLanBridge) {
    lines.push(`    iifname "${hostedEdgeLanBridge}" oifname "${hostedEdgeLanBridge}" accept comment "hosted-edge-lan-bridge-l2-bypass"`);
  }
  if ((state.wireguard?.enabled || serverWgInstances.length > 0 || openvpnEnabled) && lanDevicesSet.length > 0) {
    const wgServerSnatDevs = [
      ...(state.wireguard?.enabled ? ['"wg0"'] : []),
      ...serverWgInstances.map((inst) => `"${inst.name}"`),
    ];
    const vpnSnatDevs = Array.from(
      new Set([
        ...wgServerSnatDevs,
        ...(openvpnEnabled ? openvpnDevsSet : []),
      ]),
    );
    if (vpnSnatDevs.length > 0) {
      const vpnSnatExpr = vpnSnatDevs.length === 1 ? vpnSnatDevs[0]! : `{ ${vpnSnatDevs.join(', ')} }`;
      lines.push(
        `    iifname ${vpnSnatExpr} oifname { ${lanDevicesSet.join(', ')} } masquerade comment "vpn-to-lan-snat"`,
      );
    }
  }
  for (const inst of clientWgInstances) {
    lines.push(`    oifname "${inst.name}" masquerade comment "wireguard-client-outbound-snat-${inst.name}"`);
  }
  if (hostedEdgeLanBridge) {
    const optToLanDevs = Array.from(
      new Set([
        ...lanInterfaces
          .filter((i) => i.device !== hostedEdgeLanBridge && i.device !== hostedEdgeWanBridge)
          .map((i) => `"${i.device}"`),
        ...(lxcPluginEnabled && !explicitEnabledDevices.has('lxcbr0') ? ['"lxcbr0"'] : []),
      ]),
    );
    const lanBridgeIface = state.interfaces.find(
      (i) => i.enabled && i.device === hostedEdgeLanBridge && Boolean(i.ipv4Address),
    );
    const cidrSource = [
      lanBridgeIface?.ipv4Address,
      state.hostedEdge?.lan?.hostAddress,
      state.hostedEdge?.lan?.edgeAddress,
    ].find((candidate) => Boolean(candidate && isValidIPv4(candidate.split('/')[0]?.trim() || '')));
    const hostedLanCidr = cidrSource ? ipv4ToNetworkCidr(cidrSource) ?? '' : '';
    const edgeGatewayIps = Array.from(
      new Set(
        [
          state.hostedEdge?.lan?.edgeAddress,
          state.hostedEdge?.lan?.edgeMgmtAddress,
          lanBridgeIface?.ipv4Gateway,
        ]
          .map((raw) => (raw || '').split('/')[0]?.trim() || '')
          .filter((ip) => isValidIPv4(ip)),
      ),
    );
    if (optToLanDevs.length > 0 && hostedLanCidr && isValidCIDR(hostedLanCidr)) {
      const optExpr = optToLanDevs.length === 1 ? optToLanDevs[0]! : `{ ${optToLanDevs.join(', ')} }`;
      const exclExpr =
        edgeGatewayIps.length === 0
          ? ''
          : edgeGatewayIps.length === 1
            ? ` ip daddr != ${edgeGatewayIps[0]}`
            : ` ip daddr != { ${edgeGatewayIps.join(', ')} }`;
      lines.push(
        `    iifname ${optExpr} oifname "${hostedEdgeLanBridge}" ip daddr ${hostedLanCidr}${exclExpr} masquerade comment "hosted-edge-opt-to-lan-snat"`,
      );
    }
  }
  for (const hpLine of hairpinPostroutingLines) {
    lines.push(hpLine);
  }
  for (const nat of sortedNat) {
    if (!nat.enabled) continue;
    const ifaceDev = ifDeviceMap.get(nat.interface) || nat.interface;
    if (!isValidDevice(ifaceDev)) continue;

    if (nat.type === 'nptv6' && nat.targetIp) {
      const srcHasV6 = Boolean(nat.source && nat.source !== 'any' && nat.source.includes(':'));
      const dstHasV6 = Boolean(nat.destination && nat.destination !== 'any' && nat.destination.includes(':'));
      const intPrefix = srcHasV6 ? nat.source.trim() : nat.targetIp.trim();
      const extPrefix = srcHasV6 ? nat.targetIp.trim() : dstHasV6 ? nat.destination.trim() : '';
      if (
        intPrefix &&
        extPrefix &&
        isValidCIDR(intPrefix) &&
        isValidCIDR(extPrefix) &&
        !/[;\r\n#{}'"]/.test(intPrefix) &&
        !/[;\r\n#{}'"]/.test(extPrefix)
      ) {
        lines.push(`    oifname "${ifaceDev}" ip6 saddr ${intPrefix} snat ip6 prefix to ${extPrefix} comment "nptv6-outbound"`);
      }
      continue;
    }

    if (nat.type === 'binat' && nat.targetIp) {
      const extIp =
        nat.destination === 'wan_ip'
          ? resolveWanIpv4(nat.interface)
          : (nat.destination || '').trim();
      const intIp = nat.targetIp.trim();
      if (!extIp || extIp === 'any' || /[;\r\n#{}'"]/.test(extIp)) continue;
      const isV6 = intIp.includes(':') || extIp.includes(':');
      if (isV6 ? !(isValidIPv6(extIp) && isValidIPv6(intIp)) : !(isValidIPv4(extIp) && isValidIPv4(intIp))) continue;
      const family = isV6 ? 'ip6' : 'ip';
      lines.push(`    oifname "${ifaceDev}" ${family} saddr ${intIp} snat ${family} to ${extIp} comment "binat-outbound"`);
      continue;
    }

    if (nat.type !== 'masquerade' && !(nat.type === 'snat' && nat.targetIp)) continue;

    let resolvedSnatTarget = '';
    let snatIsV6 = false;
    if (nat.type === 'snat' && nat.targetIp) {
      resolvedSnatTarget = nat.targetIp.trim();
      if (resolvedSnatTarget === 'wan_ip') {
        resolvedSnatTarget = resolveWanIpv4(nat.interface);
      }
      if (!resolvedSnatTarget || !(isValidIPv4(resolvedSnatTarget) || isValidIPv6(resolvedSnatTarget) || isValidCIDR(resolvedSnatTarget))) {
        continue;
      }
      snatIsV6 = resolvedSnatTarget.includes(':');
    }

    const matchClauses: string[] = [`oifname "${ifaceDev}"`];
    if (nat.source && nat.source !== 'any') {
      const srcClause = resolveEndpointClause(
        nat.source,
        'saddr',
        state.interfaces,
        state.aliases,
        emittedSets,
        false,
        nat.type === 'snat' && snatIsV6 && isDualStackAlias(nat.source),
      );
      if (srcClause === null) continue;
      if (srcClause) matchClauses.push(srcClause);
    }
    if (nat.destination && nat.destination !== 'any' && nat.destination !== 'wan_ip') {
      const dstClause = resolveEndpointClause(
        nat.destination,
        'daddr',
        state.interfaces,
        state.aliases,
        emittedSets,
        false,
        nat.type === 'snat' && snatIsV6 && isDualStackAlias(nat.destination),
      );
      if (dstClause === null) continue;
      if (dstClause) matchClauses.push(dstClause);
    }

    const hasIp4Clause = matchClauses.some((c) => c.startsWith('ip '));
    const hasIp6Clause = matchClauses.some((c) => c.startsWith('ip6 '));
    if (hasIp4Clause && hasIp6Clause) continue;

    if (nat.type === 'masquerade') {
      lines.push(`    ${matchClauses.join(' ')} masquerade comment "outbound-nat"`);
    } else if (nat.type === 'snat' && resolvedSnatTarget) {
      if ((snatIsV6 && hasIp4Clause) || (!snatIsV6 && hasIp6Clause)) continue;
      const family = snatIsV6 ? 'ip6' : 'ip';
      lines.push(`    ${matchClauses.join(' ')} snat ${family} to ${resolvedSnatTarget} comment "outbound-snat"`);
    }
  }
  if (state.upnp?.enabled) {
    lines.push('    jump upnp_postrouting');
  }
  // Default WAN/Gateway masquerade if no outbound rules configured
  const hasExplicitOutboundNat = state.nat.some((n) => n.enabled && (n.type === 'masquerade' || n.type === 'snat'));
  const resolvedGatewayDevices = (): string[] => {
    const gatewayIfaces = new Set((state.gateways || []).filter((g) => g.enabled).map((g) => g.interface));
    for (const iface of state.interfaces) {
      if (iface.enabled && inferInterfaceRole(iface) === 'wan') {
        gatewayIfaces.add(iface.name);
      }
    }
    if (gatewayIfaces.size === 0) {
      gatewayIfaces.add('wan');
    }
    const devs: string[] = [];
    for (const gwIfaceName of gatewayIfaces) {
      const iface = state.interfaces.find((i) => i.name === gwIfaceName);
      if (iface && isValidDevice(iface.device) && iface.device !== hostedEdgeLanBridge) {
        devs.push(iface.device);
      }
    }
    return devs;
  };
  if (!hasExplicitOutboundNat) {
    for (const gwDev of resolvedGatewayDevices()) {
      lines.push(`    oifname "${gwDev}" masquerade comment "default-gateway-masquerade"`);
    }
  } else if (lxcPluginEnabled && !explicitEnabledDevices.has('lxcbr0')) {
    const coversLxc = state.nat.some(
      (n) =>
        n.enabled &&
        (n.type === 'masquerade' || n.type === 'snat') &&
        (!n.source || n.source === 'any' || n.source === '10.0.3.0/24'),
    );
    if (!coversLxc) {
      for (const gwDev of resolvedGatewayDevices()) {
        lines.push(`    ip saddr 10.0.3.0/24 oifname "${gwDev}" masquerade comment "lxcbr0-outbound-nat"`);
      }
    }
  }
  lines.push('  }');
  lines.push('');

  // 5. Per-Interface Input, Forward, and Outbound Chains
  for (const iface of state.interfaces) {
    if (!iface.enabled) continue;
    const isWan = inferInterfaceRole(iface) === 'wan';
    const safeChainName = sanitizeIdentifier(iface.name);

    // For WAN interfaces, local input rules MUST be explicitly assigned to the WAN interface.
    // Floating ('any' / 'floating') rules apply to forwarded transit traffic, but do not open local host input on WAN.
    const inputRules = state.rules
      .filter((r) => r.enabled && (matchesInterfaceRule(r, iface) || (!isWan && isFloating(r.interface))))
      .sort(compareRulesForQuickSemantics);

    // Forward chain evaluates interface-specific and floating transit rules
    const forwardRules = state.rules
      .filter((r) => r.enabled && (matchesInterfaceRule(r, iface) || isFloating(r.interface)))
      .sort(compareRulesForQuickSemantics);

    const outboundRules = forwardRules.filter((r) => r.direction === 'out');

    // Input chain for interface
    lines.push(`  chain input_${safeChainName} {`);
    for (const rule of inputRules) {
      if (rule.direction === 'in') {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
    }
    lines.push('  }');
    lines.push('');

    // Inbound Forward chain for interface
    lines.push(`  chain forward_${safeChainName} {`);
    for (const rule of forwardRules) {
      if (rule.direction !== 'out') {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
    }
    lines.push('  }');
    lines.push('');

    // Outbound Forward & Output chains when direction === 'out' rules exist
    if (outboundRules.length > 0) {
      lines.push(`  chain forward_out_${safeChainName} {`);
      for (const rule of outboundRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');

      lines.push(`  chain output_${safeChainName} {`);
      for (const rule of outboundRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');
    }
  }

  // Per-VNIC Hypervisor Security Group subchains
  const formatSgRule = (
    sgRule: {
      direction: 'in' | 'out';
      action: 'accept' | 'drop' | 'reject';
      protocol: 'any' | 'tcp' | 'udp' | 'icmp' | 'ipv6-icmp';
      cidr: string;
      port: string;
      description: string;
    },
    addrDir: 'saddr' | 'daddr',
  ): string => {
    if (sgRule.action !== 'accept' && sgRule.action !== 'drop' && sgRule.action !== 'reject') {
      return '';
    }
    if (
      sgRule.protocol !== 'any' &&
      sgRule.protocol !== 'tcp' &&
      sgRule.protocol !== 'udp' &&
      sgRule.protocol !== 'icmp' &&
      sgRule.protocol !== 'ipv6-icmp'
    ) {
      return '';
    }
    const parts: string[] = [];
    if (sgRule.cidr && sgRule.cidr !== 'any') {
      const cidrVal = sgRule.cidr.trim();
      if (!(isValidIPv4(cidrVal) || isValidIPv6(cidrVal) || isValidCIDR(cidrVal))) return '';
      const fam = cidrVal.includes(':') ? 'ip6' : 'ip';
      parts.push(`${fam} ${addrDir} ${cidrVal}`);
    }
    const hasPort = Boolean(sgRule.port && sgRule.port !== 'any');
    if (hasPort) {
      if (!isValidPortSpec(sgRule.port)) return '';
      if (sgRule.port.startsWith('$')) {
        const setName = `set_${sanitizeIdentifier(sgRule.port.slice(1))}`;
        if (emittedSets.get(setName)?.setType !== 'inet_service') return '';
      }
    }
    if (sgRule.protocol === 'tcp' || sgRule.protocol === 'udp') {
      if (hasPort) {
        parts.push(`${sgRule.protocol} dport ${formatPort(sgRule.port)}`);
      } else {
        parts.push(`meta l4proto ${sgRule.protocol}`);
      }
    } else if (sgRule.protocol === 'any' && hasPort) {
      // Hunt #2 S5-2 pattern: narrow to tcp+udp instead of dropping the port.
      parts.push('meta l4proto { tcp, udp }');
      parts.push(`th dport ${formatPort(sgRule.port)}`);
    } else if (sgRule.protocol !== 'any') {
      if (hasPort) {
        warnings.push(
          `Security-group rule (${sgRule.action} ${sgRule.protocol} ${sgRule.cidr}) specifies a port for a port-less protocol; rule dropped instead of widened.`,
        );
        return '';
      }
      parts.push(`meta l4proto ${sgRule.protocol}`);
    }
    parts.push(sgRule.action);
    if (sgRule.description) {
      const safeDesc = sgRule.description.replace(/[\r\n]+/g, ' ').replace(/[\\"]/g, "'").trim();
      parts.push(`comment "${safeDesc}"`);
    }
    return parts.join(' ');
  };

  const emittedSgChains = new Set<string>();
  const virtSgChainBlocks: string[] = [];
  const referencedSgServiceSets = new Set<string>();
  for (const sg of virtSecGroups) {
    const sgChain = sanitizeIdentifier(sg.name);
    if (emittedSgChains.has(sgChain)) continue;
    emittedSgChains.add(sgChain);

    const block: string[] = [];
    block.push(`  chain virt_sg_${sgChain}_in {`);
    block.push('    ct state established,related accept');
    block.push('    ct state invalid drop');
    for (const rule of (sg.rules ?? []).filter((r) => r.direction === 'in')) {
      const stmt = formatSgRule(rule, 'saddr');
      if (stmt) {
        block.push(`    ${stmt}`);
        if (rule.port?.startsWith('$')) {
          referencedSgServiceSets.add(`set_${sanitizeIdentifier(rule.port.slice(1))}`);
        }
      }
    }
    block.push('    drop comment "virt-sg-default-drop"');
    block.push('  }');
    block.push('');

    block.push(`  chain virt_sg_${sgChain}_out {`);
    block.push('    ct state established,related accept');
    block.push('    ct state invalid drop');
    for (const rule of (sg.rules ?? []).filter((r) => r.direction === 'out')) {
      const stmt = formatSgRule(rule, 'daddr');
      if (stmt) {
        block.push(`    ${stmt}`);
        if (rule.port?.startsWith('$')) {
          referencedSgServiceSets.add(`set_${sanitizeIdentifier(rule.port.slice(1))}`);
        }
      }
    }
    block.push('    drop comment "virt-sg-default-drop"');
    block.push('  }');
    block.push('');

    virtSgChainBlocks.push(...block);
  }
  lines.push(...virtSgChainBlocks);

  // Tailscale pseudo-interface chains (when custom rules exist for tailscale0/tailscale)
  if (state.headscale?.enabled && !hasExplicitTs0Interface && (hasExplicitTsInboundRules || hasExplicitTsOutboundRules)) {
    const tsRules = state.rules
      .filter((r) => r.enabled && (r.interface === 'tailscale0' || r.interface === 'tailscale' || isFloating(r.interface)))
      .sort(compareRulesForQuickSemantics);

    if (hasExplicitTsInboundRules) {
      lines.push(`  chain input_tailscale {`);
      for (const rule of tsRules) {
        if (rule.direction === 'in') {
          for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
            lines.push(`    ${stmt}`);
          }
        }
      }
      lines.push('  }');
      lines.push('');

      lines.push(`  chain forward_tailscale {`);
      for (const rule of tsRules) {
        if (rule.direction !== 'out') {
          for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
            lines.push(`    ${stmt}`);
          }
        }
      }
      lines.push('  }');
      lines.push('');
    }

    if (hasExplicitTsOutboundRules) {
      const tsOutRules = tsRules.filter((r) => r.direction === 'out');
      lines.push(`  chain forward_out_tailscale {`);
      for (const rule of tsOutRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');

      lines.push(`  chain output_tailscale {`);
      for (const rule of tsOutRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');
    }
  }

  // WireGuard pseudo-interface chains (shared for wg0/server instances + isolated per-instance chains)
  for (const inst of unboundExtraWgInstances) {
    const instRules = state.rules
      .filter((r) => r.enabled && r.interface === inst.name)
      .sort(compareRulesForQuickSemantics);
    if (instRules.some((r) => r.direction !== 'out')) {
      lines.push(`  chain input_${inst.name} {`);
      for (const rule of instRules) {
        if (rule.direction === 'in') {
          for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
            lines.push(`    ${stmt}`);
          }
        }
      }
      lines.push('  }');
      lines.push('');

      lines.push(`  chain forward_${inst.name} {`);
      for (const rule of instRules) {
        if (rule.direction !== 'out') {
          for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
            lines.push(`    ${stmt}`);
          }
        }
      }
      lines.push('  }');
      lines.push('');
    }
    const instOutRules = instRules.filter((r) => r.direction === 'out');
    if (instOutRules.length > 0) {
      lines.push(`  chain forward_out_${inst.name} {`);
      for (const rule of instOutRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');

      lines.push(`  chain output_${inst.name} {`);
      for (const rule of instOutRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');
    }
  }

  const hasAnyUnboundServerWgInterface =
    (Boolean(state.wireguard?.enabled) && !hasExplicitWg0Interface) || unboundServerWgInstances.length > 0;
  if (hasAnyUnboundServerWgInterface && (hasSharedWgInboundRules || hasSharedWgOutboundRules)) {
    const wgRules = state.rules
      .filter((r) => r.enabled && (r.interface === 'wg0' || r.interface === 'wireguard' || isFloating(r.interface)))
      .sort(compareRulesForQuickSemantics);

    if (hasSharedWgInboundRules) {
      lines.push(`  chain input_wireguard {`);
      for (const rule of wgRules) {
        if (rule.direction === 'in') {
          for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
            lines.push(`    ${stmt}`);
          }
        }
      }
      lines.push('  }');
      lines.push('');

      lines.push(`  chain forward_wireguard {`);
      for (const rule of wgRules) {
        if (rule.direction !== 'out') {
          for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
            lines.push(`    ${stmt}`);
          }
        }
      }
      lines.push('  }');
      lines.push('');
    }

    if (hasSharedWgOutboundRules) {
      const wgOutRules = wgRules.filter((r) => r.direction === 'out');
      lines.push(`  chain forward_out_wireguard {`);
      for (const rule of wgOutRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');

      lines.push(`  chain output_wireguard {`);
      for (const rule of wgOutRules) {
        for (const stmt of formatRuleStatements(rule, state.aliases, state.interfaces, emittedSets, nflogOptions)) {
          lines.push(`    ${stmt}`);
        }
      }
      lines.push('  }');
      lines.push('');
    }
  }

  lines.push('}');
  lines.push('');

  // Dedicated L2 Bridge Security Group table for bridged VM/LXC tap & veth ports
  if (vnicSgJumps.length > 0 && virtSgChainBlocks.length > 0) {
    lines.push('table bridge axonwall_virt {}');
    lines.push('flush table bridge axonwall_virt');
    lines.push('table bridge axonwall_virt {');
    for (const setName of referencedSgServiceSets) {
      const els = emittedServiceSetElements.get(setName);
      if (!els || els.length === 0) continue;
      lines.push(`  set ${setName} {`);
      lines.push('    type inet_service;');
      lines.push('    flags interval;');
      lines.push('    auto-merge;');
      lines.push(`    elements = { ${els.join(', ')} };`);
      lines.push('  }');
    }
    lines.push('  chain forward {');
    lines.push('    type filter hook forward priority filter; policy accept;');
    lines.push('    ether type arp accept');
    for (const binding of vnicSgJumps) {
      lines.push(`    iifname "${binding.devName}" jump virt_sg_${binding.sgChain}_out`);
      lines.push(`    oifname "${binding.devName}" jump virt_sg_${binding.sgChain}_in`);
    }
    lines.push('  }');
    lines.push('');
    lines.push(...virtSgChainBlocks);
    lines.push('}');
    lines.push('');
  }

  return {
    nftScript: lines.join('\n'),
    files,
    reloadServices,
    warnings,
  };
}

export function compileSatelliteNftables(node: any): CompileResult {
  const lines: string[] = [];
  const warnings: string[] = [];
  const files: { path: string; content: string; fileMode: number }[] = [];
  const reloadServices: string[] = [];

  const isEdgeNgfw = node?.role === 'edge-ngfw';
  const wanDev = isValidDevice(node?.wanInterface || 'eth0') ? (node?.wanInterface || 'eth0') : 'eth0';
  const lanDev = isValidDevice(node?.lanInterface || 'eth1') ? (node?.lanInterface || 'eth1') : 'eth1';
  const fastpathOffload = isEdgeNgfw ? node?.fastpathOffload === true : Boolean(node?.fastpathOffload);
  const hwOffload = Boolean(node?.hardwareOffload || node?.skuProfile === 'sku-x86-enterprise-10g-25g');

  const disabledV6Set = new Set<string>();
  if (Array.isArray(node?.disabledIpv6Interfaces)) {
    for (const dev of node.disabledIpv6Interfaces) {
      if (typeof dev === 'string' && isValidDevice(dev)) {
        disabledV6Set.add(dev);
      }
    }
  }
  if (node?.ipv6Mode === 'disabled') {
    disabledV6Set.add(wanDev);
    disabledV6Set.add(lanDev);
  }
  const zones: Array<{
    name: string;
    vlanId: number;
    ipv4Cidr: string;
    ipv6Mode?: string;
    isolateClients?: boolean;
    allowInternet?: boolean;
  }> = Array.isArray(node?.zones) ? node.zones : [];
  for (const zone of zones) {
    if (zone && typeof zone.vlanId === 'number' && zone.vlanId >= 1 && zone.vlanId <= 4094) {
      const zDev = `${lanDev}.${zone.vlanId}`;
      if (zone.ipv6Mode === 'disabled' && isValidDevice(zDev)) {
        disabledV6Set.add(zDev);
      }
    }
  }
  const disabledV6Devs = Array.from(disabledV6Set);

  const rawPortForwards: Array<{
    proto: 'tcp' | 'udp';
    wanPort: number;
    targetIp: string;
    targetPort: number;
    destinationIp?: string;
    snat?: boolean;
    enabled?: boolean;
    comment?: string;
  }> = Array.isArray(node?.portForwards) ? node.portForwards : [];
  const portForwards = rawPortForwards.filter((pf) => pf && pf.enabled !== false);
  const syncDevRaw = typeof node?.syncInterface === 'string' ? node.syncInterface.trim() : '';
  const syncDev = syncDevRaw && isValidDevice(syncDevRaw) && syncDevRaw !== wanDev && syncDevRaw !== lanDev ? syncDevRaw : '';
  const vrrpEnabled = Boolean(node?.vrrp?.enabled);
  const vrrpDevRaw = typeof node?.vrrp?.interface === 'string' ? node.vrrp.interface.trim() : '';
  const vrrpDev = vrrpDevRaw && isValidDevice(vrrpDevRaw) ? vrrpDevRaw : wanDev;

  const ipv6Allow: Array<{
    proto: 'tcp' | 'udp' | 'ipv6-icmp';
    dstIp6: string;
    dstPort?: number;
    comment?: string;
  }> = Array.isArray(node?.ipv6Allow) ? node.ipv6Allow : [];

  const safeNodeId = String(node?.id ?? 'unknown').replace(/[^a-zA-Z0-9._-]/g, '_');
  const safeSkuProfile = String(node?.skuProfile || 'generic').replace(/[^a-zA-Z0-9._-]/g, '_');

  lines.push('#!/usr/sbin/nft -f');
  lines.push(
    isEdgeNgfw
      ? `# Axonwall Auto-Generated Super-Slim Edge NGFW (PID 1 UKI) nftables configuration`
      : '# Axonwall Auto-Generated Satellite nftables configuration',
  );
  lines.push(`# Node: ${safeNodeId} | Role: ${isEdgeNgfw ? 'edge-ngfw' : 'satellite'} | SKU: ${safeSkuProfile} | Generated: ${new Date().toISOString()}`);
  lines.push('');
  if (isEdgeNgfw) {
    // Diskless Edge NGFW UKI runs Axonwall's native netlink nftables compiler
    // (no `nft` binary, no Docker/other tables) which accepts `flush ruleset`
    // followed by a single `table inet axonwall {` block (and atomically
    // replaces only `table inet axonwall` via netlink).
    lines.push('flush ruleset');
  } else {
    // Hunt #2 S5-5: never `flush ruleset` on full-OS satellites -- it wipes
    // other tables (Docker, etc.). Replace only our own table.
    lines.push('table inet axonwall {}');
    lines.push('flush table inet axonwall');
  }
  lines.push('table inet axonwall {');
  lines.push('  set blocked_ips {');
  lines.push('    type ipv4_addr;');
  lines.push('    flags interval;');
  lines.push('  }');
  lines.push('  set blocked_ips6 {');
  lines.push('    type ipv6_addr;');
  lines.push('    flags interval;');
  lines.push('  }');
  lines.push('  set blocked_macs {');
  lines.push('    type ether_addr;');
  lines.push('  }');
  lines.push('');

  if (fastpathOffload && wanDev !== lanDev) {
    lines.push('  flowtable fastpath {');
    lines.push('    hook ingress priority 0;');
    lines.push(`    devices = { "${wanDev}", "${lanDev}" };`);
    if (hwOffload) {
      lines.push('    flags offload;');
    }
    lines.push('  }');
    lines.push('');
  }

  if (isEdgeNgfw && portForwards.length > 0) {
    lines.push('  chain prerouting {');
    lines.push('    type nat hook prerouting priority dstnat; policy accept;');
    for (const pf of portForwards) {
      if (!pf || (pf.proto !== 'tcp' && pf.proto !== 'udp')) continue;
      if (!Number.isInteger(pf.wanPort) || pf.wanPort < 1 || pf.wanPort > 65535) continue;
      if (!Number.isInteger(pf.targetPort) || pf.targetPort < 1 || pf.targetPort > 65535) continue;
      if (!pf.targetIp || !isValidIPv4(pf.targetIp)) continue;
      const safeComment = pf.comment
        ? pf.comment.replace(/[\r\n]+/g, ' ').replace(/[\\"]/g, "'").trim()
        : `port-forward-${pf.wanPort}`;
      const dstIp = typeof pf.destinationIp === 'string' ? pf.destinationIp.trim() : '';
      const dstMatch = dstIp && isValidIPv4(dstIp) ? `ip daddr ${dstIp} ` : '';
      lines.push(
        `    iifname "${wanDev}" ${dstMatch}${pf.proto} dport ${pf.wanPort} dnat ip to ${pf.targetIp}:${pf.targetPort} comment "${safeComment}"`,
      );
    }
    lines.push('  }');
    lines.push('');
  }

  lines.push('  chain input {');
  lines.push('    type filter hook input priority filter; policy drop;');
  for (const dev of disabledV6Devs) {
    lines.push(`    iifname "${dev}" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"`);
  }
  lines.push('    ip saddr @blocked_ips drop comment "ai-micro-segmentation"');
  lines.push('    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"');
  lines.push('    ether saddr @blocked_macs drop comment "ai-micro-segmentation"');

  if (isEdgeNgfw) {
    lines.push(`    iifname "${lanDev}" oifname "${lanDev}" accept comment "allow-lan-subordinate-transit"`);
  }

  lines.push('    ct state established,related accept');
  lines.push('    ct state invalid drop');
  lines.push('    iif "lo" accept');

  if (!isEdgeNgfw) {
    // Hunt #2 S5-5: SSH only from the LAN/management side, never WAN.
    lines.push('    # Allow management protocols (LAN side only)');
    lines.push(`    iifname "${lanDev}" tcp dport 22 accept comment "allow-ssh"`);
    if (syncDev) {
      lines.push(`    iifname "${syncDev}" tcp dport 22 accept comment "allow-ssh-sync"`);
    }
  } else {
    lines.push('    # Zero-Shell Edge NGFW UKI: no SSH daemon; permit RFC 4890 ICMPv6, DHCPv6 client & LAN control-plane');
    lines.push('    meta l4proto icmp accept comment "allow-icmpv4-diag"');
    lines.push(
      '    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6"',
      '    ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "rfc4890-ndp-hoplimit-255"',
    );
    lines.push(
      `    iifname "${wanDev}" meta l4proto udp udp sport 67 udp dport 68 accept comment "allow-dhcpv4-client"`,
    );
    lines.push(
      `    iifname "${wanDev}" meta l4proto udp udp sport 547 udp dport 546 accept comment "allow-dhcpv6-client"`,
    );
    lines.push(`    iifname "${lanDev}" accept comment "allow-lan-control-plane"`);
    if (syncDev) {
      lines.push(`    iifname "${syncDev}" accept comment "allow-ha-heartbeat-plane"`);
    }
    if (vrrpEnabled) {
      lines.push(`    iifname "${vrrpDev}" ip protocol 112 accept comment "allow-edge-vrrp"`);
    }
  }

  const wgTunnelIp = node.wireguard?.tunnelIp || node.tunnelIp;
  if (wgTunnelIp) {
    lines.push('    udp dport 51820 accept comment "allow-wireguard"');
    lines.push('    iifname "wg-axon0" accept comment "allow-wg-mesh-traffic"');
  }

  // Headscale listener (WireGuard hole punching). Hunt #2 S5-5: only
  // when the node actually runs headscale/tailscale (explicit opt-in
  // flags), not unconditionally on every satellite.
  const headscaleEnabled = Boolean(node?.headscale?.enabled ?? node?.tailscale?.enabled ?? node?.headscaleEnabled);
  if (headscaleEnabled) {
    lines.push('    udp dport 41641 accept comment "headscale-mesh"');
    lines.push('    iifname "tailscale0" accept comment "allow-tailscale-mesh-traffic"');
  }

  if (isEdgeNgfw) {
    // Must be the LAST input rule: a terminal drop placed earlier would shadow the
    // WireGuard / Headscale accepts above and cut the edge off from the Hub.
    lines.push(`    iifname "${wanDev}" limit rate 10/second log prefix "axonwall-rule:wan-drop: "`);
    lines.push(`    iifname "${wanDev}" drop comment "log-and-drop-wan-input"`);
  }

  lines.push('  }');
  lines.push('');

  lines.push('  chain forward {');
  lines.push('    type filter hook forward priority filter; policy drop;');
  for (const dev of disabledV6Devs) {
    lines.push(`    iifname "${dev}" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"`);
    lines.push(`    oifname "${dev}" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"`);
  }
  lines.push('    ip saddr @blocked_ips drop comment "ai-micro-segmentation"');
  lines.push('    ip daddr @blocked_ips drop comment "ai-micro-segmentation"');
  lines.push('    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"');
  lines.push('    ip6 daddr @blocked_ips6 drop comment "ai-micro-segmentation"');
  lines.push('    ether saddr @blocked_macs drop comment "ai-micro-segmentation"');

  if (fastpathOffload && wanDev !== lanDev) {
    // Only offload flows conntrack has already confirmed; offloading on the first
    // packet would bypass the accept/drop decision below.
    lines.push(
      `    iifname { "${wanDev}", "${lanDev}" } oifname { "${wanDev}", "${lanDev}" } meta l4proto { tcp, udp } ct state established flow add @fastpath comment "wire-speed-flowtable-offload"`,
    );
  }

  if (isEdgeNgfw) {
    lines.push(`    iifname "${lanDev}" oifname "${lanDev}" accept comment "allow-lan-subordinate-transit"`);
  }

  lines.push('    ct state established,related accept');
  lines.push('    ct state invalid drop');
  if (isEdgeNgfw) {
    lines.push(
      '    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6-forward"',
    );
    lines.push(`    iifname "${lanDev}" oifname "${wanDev}" accept comment "allow-lan-to-wan"`);

    for (const zone of zones) {
      if (!zone || typeof zone.vlanId !== 'number' || zone.vlanId < 1 || zone.vlanId > 4094) continue;
      const zDev = `${lanDev}.${zone.vlanId}`;
      if (!isValidDevice(zDev)) continue;
      const zName = sanitizeIdentifier(zone.name || `vlan${zone.vlanId}`);
      const isIsolated =
        Boolean(zone.isolateClients) ||
        zName.toLowerCase() === 'iot' ||
        zName.toLowerCase() === 'guest';
      if (zone.allowInternet !== false) {
        lines.push(`    iifname "${zDev}" oifname "${wanDev}" accept comment "zone-${zName}-to-wan"`);
      }
      if (isIsolated) {
        lines.push(`    iifname "${zDev}" oifname != "${wanDev}" drop comment "zone-${zName}-east-west-drop"`);
      }
    }

    for (const pf of portForwards) {
      if (!pf || (pf.proto !== 'tcp' && pf.proto !== 'udp')) continue;
      if (!Number.isInteger(pf.targetPort) || pf.targetPort < 1 || pf.targetPort > 65535) continue;
      if (!pf.targetIp || !isValidIPv4(pf.targetIp)) continue;
      const safeComment = pf.comment
        ? pf.comment.replace(/[\r\n]+/g, ' ').replace(/[\\"]/g, "'").trim()
        : `allow-dnat-${pf.wanPort}`;
      lines.push(
        `    iifname "${wanDev}" ip daddr ${pf.targetIp} ${pf.proto} dport ${pf.targetPort} accept comment "${safeComment}"`,
      );
    }

    for (const rule of ipv6Allow) {
      if (
        !rule ||
        !rule.dstIp6 ||
        !(isValidIPv6(rule.dstIp6) || (rule.dstIp6.includes(':') && isValidCIDR(rule.dstIp6)))
      ) {
        continue;
      }
      const safeComment = rule.comment
        ? rule.comment.replace(/[\r\n]+/g, ' ').replace(/[\\"]/g, "'").trim()
        : 'ipv6-pinhole';
      // Hunt #2 S5-5: pinholes are WAN-ingress only, and tcp/udp
      // pinholes must name a port -- no all-ports opens.
      if (rule.proto === 'ipv6-icmp') {
        lines.push(`    iifname "${wanDev}" ip6 daddr ${rule.dstIp6} meta l4proto ipv6-icmp accept comment "${safeComment}"`);
      } else if (rule.proto === 'tcp' || rule.proto === 'udp') {
        if (!Number.isInteger(rule.dstPort) || (rule.dstPort as number) < 1 || (rule.dstPort as number) > 65535) {
          warnings.push(
            `Satellite ipv6Allow ${rule.proto} pinhole to ${rule.dstIp6} has no valid dstPort; skipped instead of opening all ports.`,
          );
          continue;
        }
        lines.push(`    iifname "${wanDev}" ip6 daddr ${rule.dstIp6} ${rule.proto} dport ${rule.dstPort} accept comment "${safeComment}"`);
      }
    }
  }
  // Hunt #2 S5-5: mesh forward accepts only when that mesh is configured.
  if (wgTunnelIp) {
    lines.push('    iifname "wg-axon0" accept');
  }
  if (headscaleEnabled) {
    lines.push('    iifname "tailscale0" accept');
  }
  lines.push('  }');
  lines.push('');

  lines.push('  chain output {');
  lines.push('    type filter hook output priority filter; policy accept;');
  for (const dev of disabledV6Devs) {
    lines.push(`    oifname "${dev}" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"`);
  }
  lines.push('  }');

  if (isEdgeNgfw) {
    lines.push('');
    lines.push('  chain postrouting {');
    lines.push('    type nat hook postrouting priority srcnat; policy accept;');
    for (const pf of portForwards) {
      if (!pf || !pf.snat || (pf.proto !== 'tcp' && pf.proto !== 'udp')) continue;
      if (!Number.isInteger(pf.targetPort) || pf.targetPort < 1 || pf.targetPort > 65535) continue;
      if (!pf.targetIp || !isValidIPv4(pf.targetIp)) continue;
      lines.push(
        `    meta nfproto ipv4 oifname "${lanDev}" ip daddr ${pf.targetIp} ${pf.proto} dport ${pf.targetPort} ct status dnat masquerade comment "edge-dnat-return-snat-${pf.wanPort}"`,
      );
    }
    lines.push(`    meta nfproto ipv4 oifname "${wanDev}" masquerade comment "edge-ngfw-wan-masquerade"`);
    lines.push('  }');
  }

  lines.push('}');
  lines.push('');

  return {
    nftScript: lines.join('\n'),
    files,
    reloadServices,
    warnings,
  };
}

// Bughunt 2026-12-21 F-05: returns null for an unparseable address
// instead of substituting a phantom 192.168.1.0/24 -- callers must
// drop the rule/config line (with a warning), never match or block
// a subnet the operator never configured.
function ipv4ToNetworkCidr(addrOrCidr: string): string | null {
  const parts = addrOrCidr.trim().split('/');
  const ip = parts[0];
  const parsedPrefix = Number.parseInt(parts[1] ?? '', 10);
  const prefix = Number.isNaN(parsedPrefix) ? 24 : Math.max(0, Math.min(32, parsedPrefix));
  if (!isValidIPv4(ip)) return null;
  const octets = ip.split('.').map((o) => Number.parseInt(o, 10));
  const num = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const net = (num & mask) >>> 0;
  const netIp = `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}`;
  return `${netIp}/${prefix}`;
}

function resolveEndpointClause(
  endpoint: string,
  dir: 'saddr' | 'daddr',
  interfaces: Interface[],
  aliases: Alias[],
  emittedSets?: Map<string, { setType: string; isV6: boolean; hasDualV6?: boolean }>,
  invert = false,
  forceV6Set = false,
): string | null {
  if (!endpoint || endpoint === 'any') return '';
  const op = invert ? '!= ' : '';
  if (endpoint.startsWith('$')) {
    const rawName = endpoint.slice(1);
    const aliasName = sanitizeIdentifier(rawName);
    const baseSetName = `set_${aliasName}`;
    const setName = forceV6Set ? `${baseSetName}_v6` : baseSetName;
    if (emittedSets) {
      const setInfo = emittedSets.get(setName);
      if (!setInfo || setInfo.setType === 'inet_service') return null;
      if (setInfo.setType === 'ether_addr') {
        return `ether ${dir} ${op}@${setName}`;
      }
      return `${setInfo.isV6 ? 'ip6' : 'ip'} ${dir} ${op}@${setName}`;
    }
    const matchedAlias = aliases.find((a) => a.name.toLowerCase() === rawName.toLowerCase());
    if (!matchedAlias || !matchedAlias.enabled || matchedAlias.entries.length === 0) return null;
    if (matchedAlias.type === 'mac') {
      return `ether ${dir} ${op}@${setName}`;
    }
    const isV6 = forceV6Set || matchedAlias.entries.some((e) => e.includes(':'));
    return `${isV6 ? 'ip6' : 'ip'} ${dir} ${op}@${setName}`;
  }

  if (endpoint === 'wan_ip') {
    const wanIface =
      interfaces.find((i) => i.enabled && inferInterfaceRole(i) === 'wan' && i.ipv4Address) ||
      interfaces.find((i) => inferInterfaceRole(i) === 'wan' && i.ipv4Address);
    const wanIp = wanIface?.ipv4Address?.split('/')[0]?.trim();
    if (wanIp && isValidIPv4(wanIp)) {
      return `ip ${dir} ${op}${wanIp}`;
    }
    return `fib ${dir} type ${invert ? '!= ' : ''}local`;
  }

  if (endpoint === 'self') {
    return `fib ${dir} type ${invert ? '!= ' : ''}local`;
  }

  if (endpoint === 'lan_net') {
    const lanIface =
      interfaces.find((i) => i.enabled && i.name === 'lan' && i.ipv4Address) ||
      interfaces.find((i) => i.enabled && inferInterfaceRole(i) === 'lan' && i.ipv4Address) ||
      interfaces.find((i) => inferInterfaceRole(i) === 'lan' && i.ipv4Address);
    // Bughunt 2026-12-21 F-05: no LAN interface/address resolves
    // -> return null so the caller drops the rule with a warning,
    // instead of silently matching/blocking 192.168.1.0/24.
    const lanCidr = lanIface?.ipv4Address ? ipv4ToNetworkCidr(lanIface.ipv4Address) : null;
    if (!lanCidr) return null;
    return `ip ${dir} ${op}${lanCidr}`;
  }

  if (!(isValidIPv4(endpoint) || isValidIPv6(endpoint) || isValidCIDR(endpoint))) {
    return null;
  }

  if (endpoint.includes(':')) {
    return `ip6 ${dir} ${op}${endpoint}`;
  }
  return `ip ${dir} ${op}${endpoint}`;
}

function formatPort(val: string): string {
  if (val.startsWith('$')) return `@set_${sanitizeIdentifier(val.slice(1))}`;
  if (val.includes(',') && !val.trim().startsWith('{')) return `{ ${val} }`;
  return val;
}

const SAFE_DSCP_REGEX = /^(?:[0-9]|[1-5][0-9]|6[0-3]|cs[0-7]|ef|af[1-4][1-3]|va|le)$/i;

interface RuleFormatOptions {
  nflogEnabled?: boolean;
  nflogGroup?: number;
  nflogRateLimitPerSec?: number;
  // Hunt #2 S5-8: dropped rules must surface in CompileResult.warnings
  // (a silently dropped block rule fails open).
  warnings?: string[];
}

function warnRuleDropped(options: RuleFormatOptions | undefined, rule: FirewallRule, reason: string): void {
  if (!options?.warnings) return;
  const label = rule.description || rule.id || `sortOrder ${rule.sortOrder}`;
  const msg = `Firewall rule '${label}' (${rule.action} ${rule.protocol} ${rule.source} -> ${rule.destination}) was dropped: ${reason}.`;
  if (!options.warnings.includes(msg)) options.warnings.push(msg);
}

function formatRuleStatements(
  rule: FirewallRule,
  aliases: Alias[],
  interfaces: Interface[] = [],
  emittedSets?: Map<string, { setType: string; isV6: boolean; hasDualV6?: boolean }>,
  options?: RuleFormatOptions,
): string[] {
  const srcDual =
    Boolean(rule.source?.startsWith('$')) &&
    Boolean(emittedSets?.get(`set_${sanitizeIdentifier(rule.source!.slice(1))}`)?.hasDualV6);
  const dstDual =
    Boolean(rule.destination?.startsWith('$')) &&
    Boolean(emittedSets?.get(`set_${sanitizeIdentifier(rule.destination!.slice(1))}`)?.hasDualV6);

  if (srcDual || dstDual) {
    const v4Stmts = formatSingleRuleStatements(rule, aliases, interfaces, emittedSets, false, options);
    const v6Stmts = formatSingleRuleStatements(rule, aliases, interfaces, emittedSets, true, options);
    return [...v4Stmts, ...v6Stmts].filter(Boolean);
  }

  return formatSingleRuleStatements(rule, aliases, interfaces, emittedSets, false, options).filter(Boolean);
}

function formatSingleRuleStatements(
  rule: FirewallRule,
  aliases: Alias[],
  interfaces: Interface[] = [],
  emittedSets?: Map<string, { setType: string; isV6: boolean; hasDualV6?: boolean }>,
  forceDualV6 = false,
  options?: RuleFormatOptions,
): string[] {
  const matchParts: string[] = [];

  if (
    (rule.source && (!isValidFirewallEndpoint(rule.source) || /[;\r\n#{}'"]/.test(rule.source))) ||
    (rule.destination && (!isValidFirewallEndpoint(rule.destination) || /[;\r\n#{}'"]/.test(rule.destination))) ||
    (rule.sourcePort && rule.sourcePort !== 'any' && !isValidPortSpec(rule.sourcePort)) ||
    (rule.destinationPort && rule.destinationPort !== 'any' && !isValidPortSpec(rule.destinationPort))
  ) {
    warnRuleDropped(options, rule, 'invalid endpoint or port specification');
    return [];
  }

  // Verify port aliases exist as inet_service sets before emitting rule
  if (rule.sourcePort?.startsWith('$')) {
    const setName = `set_${sanitizeIdentifier(rule.sourcePort.slice(1))}`;
    if (emittedSets && emittedSets.get(setName)?.setType !== 'inet_service') {
      warnRuleDropped(options, rule, `source port alias '${rule.sourcePort}' is unknown, disabled, empty or not a port alias`);
      return [];
    }
  }
  if (rule.destinationPort?.startsWith('$')) {
    const setName = `set_${sanitizeIdentifier(rule.destinationPort.slice(1))}`;
    if (emittedSets && emittedSets.get(setName)?.setType !== 'inet_service') {
      warnRuleDropped(options, rule, `destination port alias '${rule.destinationPort}' is unknown, disabled, empty or not a port alias`);
      return [];
    }
  }

  // Source Address
  if (rule.source && rule.source !== 'any') {
    const srcUseV6 =
      forceDualV6 &&
      rule.source.startsWith('$') &&
      Boolean(emittedSets?.get(`set_${sanitizeIdentifier(rule.source.slice(1))}`)?.hasDualV6);
    const srcClause = resolveEndpointClause(
      rule.source,
      'saddr',
      interfaces,
      aliases,
      emittedSets,
      Boolean(rule.invertSource),
      srcUseV6,
    );
    if (srcClause === null) {
      warnRuleDropped(options, rule, `source '${rule.source}' could not be resolved (unknown/disabled/empty alias or invalid endpoint)`);
      return [];
    }
    if (srcClause) matchParts.push(srcClause);
  }

  // Destination Address
  if (rule.destination && rule.destination !== 'any') {
    const dstUseV6 =
      forceDualV6 &&
      rule.destination.startsWith('$') &&
      Boolean(emittedSets?.get(`set_${sanitizeIdentifier(rule.destination.slice(1))}`)?.hasDualV6);
    const dstClause = resolveEndpointClause(
      rule.destination,
      'daddr',
      interfaces,
      aliases,
      emittedSets,
      Boolean(rule.invertDestination),
      dstUseV6,
    );
    if (dstClause === null) {
      warnRuleDropped(options, rule, `destination '${rule.destination}' could not be resolved (unknown/disabled/empty alias or invalid endpoint)`);
      return [];
    }
    if (dstClause) matchParts.push(dstClause);
  }

  // Reject mixed IPv4 + IPv6 in a single nftables rule statement
  const hasIp4Clause = matchParts.some((p) => p.startsWith('ip '));
  const hasIp6Clause = matchParts.some((p) => p.startsWith('ip6 '));
  if (hasIp4Clause && hasIp6Clause) {
    warnRuleDropped(options, rule, 'mixed IPv4 and IPv6 endpoints cannot be expressed in one nft rule; split it into two rules');
    return [];
  }

  // DSCP / DiffServ matching. Hunt #2 S5-2 (related): a DSCP clause used
  // to force `ip dscp` (IPv4-only) unless an IPv6 clause existed, so a
  // dual-stack DSCP rule silently did not match IPv6. When neither family
  // is pinned by an endpoint clause, emit BOTH families as two statement
  // variants (handled via matchVariants below).
  const matchVariants: string[][] = [matchParts];
  if (rule.dscp !== undefined && SAFE_DSCP_REGEX.test(String(rule.dscp).trim())) {
    const dscpToken = String(rule.dscp).trim().toLowerCase();
    if (hasIp6Clause || rule.protocol === 'ipv6-icmp') {
      matchParts.push(`ip6 dscp ${dscpToken}`);
    } else if (hasIp4Clause || rule.protocol === 'icmp') {
      matchParts.push(`ip dscp ${dscpToken}`);
    } else {
      matchVariants.push([...matchParts, `ip6 dscp ${dscpToken}`]);
      matchParts.push(`ip dscp ${dscpToken}`);
    }
  }

  // Protocol & Ports. Hunt #2 S5-2: ports used to be silently dropped
  // for protocol any/icmp/esp/..., widening a narrow pass to accept-all
  // (or a narrow block to block-all). Now: 'any' + ports narrows to
  // tcp+udp with the ports applied (matching simulator port semantics);
  // a port-less protocol + ports drops the rule with a loud warning
  // (schema also rejects it) -- never silently widen.
  const hasSport = Boolean(rule.sourcePort && rule.sourcePort !== 'any');
  const hasDport = Boolean(rule.destinationPort && rule.destinationPort !== 'any');
  const hasPorts = hasSport || hasDport;

  const protoParts: string[] = [];
  if (rule.protocol === 'tcp' || rule.protocol === 'udp') {
    if (hasPorts) {
      if (hasSport) protoParts.push(`${rule.protocol} sport ${formatPort(rule.sourcePort!)}`);
      if (hasDport) protoParts.push(`${rule.protocol} dport ${formatPort(rule.destinationPort!)}`);
    } else {
      protoParts.push(`meta l4proto ${rule.protocol}`);
    }
  } else if (rule.protocol === 'tcp_udp' || (rule.protocol === 'any' && hasPorts)) {
    protoParts.push('meta l4proto { tcp, udp }');
    if (hasSport) protoParts.push(`th sport ${formatPort(rule.sourcePort!)}`);
    if (hasDport) protoParts.push(`th dport ${formatPort(rule.destinationPort!)}`);
  } else if (rule.protocol === 'ipv6-icmp') {
    protoParts.push('meta l4proto ipv6-icmp');
  } else if (rule.protocol !== 'any') {
    protoParts.push(`meta l4proto ${rule.protocol}`);
  }
  if (hasPorts && !['any', 'tcp', 'udp', 'tcp_udp'].includes(rule.protocol)) {
    warnRuleDropped(
      options,
      rule,
      `protocol '${rule.protocol}' has no ports; refusing to widen the rule by dropping the port restriction`,
    );
    return [];
  }
  for (const variant of matchVariants) variant.push(...protoParts);

  // Hunt #2 S5-3: schedule window HH:MM-HH:MM enforced via meta hour
  // (local time on the appliance). A wrapping window (22:00-06:00)
  // becomes two variants. An unparseable schedule (schema rejects it,
  // but compile must not trust that) drops the rule with a warning
  // rather than applying it 24x7.
  if (rule.schedule) {
    const m = /^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$/.exec(rule.schedule.trim());
    if (!m) {
      warnRuleDropped(options, rule, `schedule '${rule.schedule}' is not a valid HH:MM-HH:MM window; refusing to apply the rule unscheduled`);
      return [];
    }
    const start = `${m[1]}:${m[2]}`;
    const end = `${m[3]}:${m[4]}`;
    if (start !== end) {
      const baseVariants = matchVariants.map((v) => [...v]);
      matchVariants.length = 0;
      for (const base of baseVariants) {
        if (start < end) {
          matchVariants.push([...base, `meta hour >= "${start}"`, `meta hour < "${end}"`]);
        } else {
          matchVariants.push([...base, `meta hour >= "${start}"`]);
          matchVariants.push([...base, `meta hour < "${end}"`]);
        }
      }
    }
  }

  // Per-rule PPS Rate Limiting (applied strictly to the verdict statement)
  let rateLimitPpsClause = '';
  if (rule.rateLimitPps && Number.isInteger(rule.rateLimitPps) && rule.rateLimitPps > 0) {
    rateLimitPpsClause =
      rule.action === 'pass'
        ? `limit rate ${rule.rateLimitPps}/second`
        : `limit rate over ${rule.rateLimitPps}/second`;
  }

  // Policy Routing: Mark packets for Linux ip rule / multi-WAN routing tables (bit 0 cleared to avoid Suricata 0x1 loop-guard collision)
  let markClause = '';
  if (rule.action === 'pass') {
    if (rule.gatewayGroup) {
      const markVal = hashStringToInt(rule.gatewayGroup, 0x1000, 0x7fff) & ~1;
      markClause = `meta mark set 0x${markVal.toString(16)}`;
    } else if (rule.gateway) {
      const markVal = hashStringToInt(rule.gateway, 0x100, 0xfff) & ~1;
      markClause = `meta mark set 0x${markVal.toString(16)}`;
    }
  }

  // Action
  const actionMap: Record<string, string> = {
    pass: 'accept',
    block: 'drop',
    reject: 'reject',
  };
  const actionStr = actionMap[rule.action] || 'drop';

  // Comment
  let commentClause = '';
  if (rule.description) {
    const safeDesc = rule.description.replace(/[\r\n]+/g, ' ').replace(/[\\"]/g, "'").trim();
    commentClause = `comment "${safeDesc}"`;
  }

  // Logging: when rate-limited, emit a non-terminating log statement BEFORE the verdict rule so packets above rateLimit still execute the verdict
  const statements: string[] = [];
  for (const variantParts of matchVariants) {
  if (rule.log) {
    const safeRuleId = (rule.id || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 8) || 'log';
    const nflogGroup =
      typeof options?.nflogGroup === 'number' && Number.isInteger(options.nflogGroup) && options.nflogGroup >= 0
        ? options.nflogGroup
        : 0;
    const logStmt = options?.nflogEnabled
      ? `log prefix "axonwall-rule:${safeRuleId}: " group ${nflogGroup}`
      : `log prefix "axonwall-rule:${safeRuleId}: "`;
    const rateLimit =
      typeof options?.nflogRateLimitPerSec === 'number' &&
      Number.isInteger(options.nflogRateLimitPerSec) &&
      options.nflogRateLimitPerSec >= 0
        ? options.nflogRateLimitPerSec
        : 50;

    if (rateLimit > 0) {
      const logLine = [...variantParts, `limit rate ${rateLimit}/second`, logStmt].filter(Boolean).join(' ');
      const verdictLine = [...variantParts, rateLimitPpsClause, markClause, actionStr, commentClause]
        .filter(Boolean)
        .join(' ');
      statements.push(logLine, verdictLine);
    } else {
      const singleLine = [...variantParts, rateLimitPpsClause, logStmt, markClause, actionStr, commentClause]
        .filter(Boolean)
        .join(' ');
      statements.push(singleLine);
    }
  } else {
    const verdictLine = [...variantParts, rateLimitPpsClause, markClause, actionStr, commentClause]
      .filter(Boolean)
      .join(' ');
    statements.push(verdictLine);
  }
  }
  return statements;
}

function hashStringToInt(str: string, min: number, max: number): number {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = (hash << 5) - hash + str.charCodeAt(i);
    hash |= 0;
  }
  const span = max - min + 1;
  return min + (Math.abs(hash) % span);
}
