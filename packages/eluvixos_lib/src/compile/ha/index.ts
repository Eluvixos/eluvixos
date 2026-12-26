import type { HighAvailabilityConfig, HostedEdgeConfig, DesiredState, HaSyncSections } from '../../schemas/index.js';
import { vrrpInstancesForSite } from './sync-scope.js';
import { resolveKeaHaHookPathPure as resolveKeaHaHookPath, type OsFamily } from '../../os/pure.js';
import { haEffectiveRole, haLocalAddress, haLocalNode, haPeerAddresses, haPrimaryPeerAddress } from './topology.js';

export {
  haEffectiveRole,
  haFailbackEligible,
  haFencingAssessment,
  haLocalAddress,
  haLocalNode,
  haPeerAddresses,
  haPkiSanIps,
  haPrimaryPeerAddress,
  haTopologyAssessment,
  type HaFenceState,
  type HaTopologyAssessment,
} from './topology.js';

/**
 * Ensures VRRP instances carrying Hosted Edge's LAN VIP automatically track
 * Hosted Edge's management IP (edgeMgmtAddress) when trackHostedEdgeIp is omitted.
 */
export function withHostedEdgeVrrpTracking(
  ha: HighAvailabilityConfig,
  hostedEdge?: HostedEdgeConfig,
): HighAvailabilityConfig {
  if (!hostedEdge?.enabled || !ha?.enabled || !Array.isArray(ha.vrrpInstances)) {
    return ha;
  }
  const edgeLanIp = (hostedEdge.lan?.edgeAddress || '').split('/')[0]?.trim();
  const edgeMgmtIp = (hostedEdge.lan?.edgeMgmtAddress || '').split('/')[0]?.trim();
  if (!edgeLanIp || !edgeMgmtIp || edgeLanIp === edgeMgmtIp) {
    return ha;
  }
  let changed = false;
  const nextInstances = ha.vrrpInstances.map((vi) => {
    if (vi.trackHostedEdgeIp && vi.trackHostedEdgeIp.trim() !== '') {
      return vi;
    }
    const matchesEdgeLan = (vi.virtualIps ?? []).some(
      (vip) => vip.split(/\s+/)[0]?.split('/')[0]?.trim() === edgeLanIp,
    );
    if (!matchesEdgeLan) {
      return vi;
    }
    changed = true;
    return { ...vi, trackHostedEdgeIp: edgeMgmtIp };
  });
  return changed ? { ...ha, vrrpInstances: nextInstances } : ha;
}

/**
 * Compiles keepalived VRRP configuration (/etc/keepalived/keepalived.conf).
 */
export function compileKeepalived(
  ha: HighAvailabilityConfig,
  hostname: string = 'axonwall',
  hostedEdge?: HostedEdgeConfig,
  options?: { k3sEnabled?: boolean },
): string {
  const effectiveHa = withHostedEdgeVrrpTracking(ha, hostedEdge);
  const lines: string[] = [];
  const safeHostname = hostname.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '') || 'axonwall';

  lines.push('! Configuration File for keepalived (EluvixOS Managed)');
  lines.push('');
  lines.push('global_defs {');
  lines.push(`    router_id ${safeHostname}`);
  lines.push('    script_user root');
  lines.push('    enable_script_security');
  lines.push('    vrrp_garp_master_refresh 60');
  lines.push('}');
  lines.push('');

  // Track script for local axonwalld daemon health
  lines.push('vrrp_script chk_axonwalld {');
  lines.push('    script "/usr/bin/pgrep -x axonwalld"');
  lines.push('    interval 2');
  lines.push('    weight 2');
  lines.push('}');
  lines.push('');

  if (options?.k3sEnabled) {
    lines.push('vrrp_script chk_k3s_api {');
    lines.push('    script "/usr/bin/curl -ksSf --max-time 2 https://127.0.0.1:6443/readyz -o /dev/null"');
    lines.push('    interval 3');
    lines.push('    fall 2');
    lines.push('    rise 2');
    lines.push('    weight -30');
    lines.push('}');
    lines.push('');
  }

  for (const vrrp of vrrpInstancesForSite(effectiveHa.vrrpInstances, effectiveHa.site)) {
    const safeName = vrrp.name.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
    const safeInterface = vrrp.interface.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
    if (!safeName || !safeInterface) continue;

    const safeTrackIp = (vrrp.trackHostedEdgeIp || '').split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '');
    if (safeTrackIp) {
      lines.push(`vrrp_script chk_edge_down_${safeName} {`);
      lines.push(`    script "/bin/sh -c '! /bin/ping -c 1 -W 1 ${safeTrackIp} >/dev/null 2>&1'"`);
      lines.push('    interval 2');
      lines.push('    fall 1');
      lines.push('    rise 2');
      lines.push('}');
      lines.push('');
    }

    const effectiveRole = haEffectiveRole(effectiveHa);
    const isMaster = effectiveRole === 'master' && !effectiveHa.maintenanceMode;
    const useNoPreempt = vrrp.nopreempt !== false;
    // Keepalived forbids `nopreempt` on a `state MASTER` instance; force BACKUP initial state when nopreempt is enabled
    const vrrpState = useNoPreempt ? 'BACKUP' : isMaster ? 'MASTER' : 'BACKUP';
    // In maintenance mode, drop priority to lowest to force peer takeover
    const effectivePriority = effectiveHa.maintenanceMode ? 1 : Math.max(1, Math.min(255, Number(vrrp.priority) || 100));
    const safeVrid = Math.max(1, Math.min(255, Number(vrrp.vrid) || 1));

    lines.push(`vrrp_instance ${safeName} {`);
    lines.push(`    state ${vrrpState}`);
    lines.push(`    interface ${safeInterface}`);
    lines.push(`    virtual_router_id ${safeVrid}`);
    lines.push(`    priority ${effectivePriority}`);
    lines.push('    advert_int 1');
    // N-node VRRP (4.13): declared nodes switch the instance to
    // unicast peer lists (multicast does not scale past a pair and
    // floods the segment). Legacy peerAddress shapes keep today's
    // multicast output byte-for-byte.
    const peerAddresses = haPeerAddresses(effectiveHa);
    const localAddress = haLocalAddress(effectiveHa);
    if ((effectiveHa.nodes?.length ?? 0) > 2 && localAddress && peerAddresses.length > 0) {
      const safeLocal = localAddress.split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '');
      if (safeLocal) {
        lines.push(`    unicast_src_ip ${safeLocal}`);
        lines.push('    unicast_peer {');
        for (const peer of peerAddresses) {
          const safePeer = peer.split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '');
          if (safePeer) lines.push(`        ${safePeer}`);
        }
        lines.push('    }');
      }
    }
    if (useNoPreempt) {
      lines.push('    nopreempt');
    }

    if (vrrp.authPassword) {
      const safePassword = vrrp.authPassword.split(/[\r\n]/)[0].trim().replace(/[\r\n\s{}]+/g, '').slice(0, 8);
      if (safePassword) {
        lines.push('    authentication {');
        lines.push('        auth_type PASS');
        lines.push(`        auth_pass ${safePassword}`);
        lines.push('    }');
      }
    }

    lines.push('    virtual_ipaddress {');
    for (const vip of vrrp.virtualIps) {
      const safeVip = vip.split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:./]/g, '');
      if (safeVip) {
        lines.push(`        ${safeVip}`);
      }
    }
    lines.push('    }');

    lines.push('    track_script {');
    lines.push('        chk_axonwalld');
    if (options?.k3sEnabled) {
      lines.push('        chk_k3s_api');
    }
    if (safeTrackIp) {
      lines.push(`        chk_edge_down_${safeName}`);
    }
    lines.push('    }');

    if (!vrrp.independentSync) {
      lines.push('    notify_master "/usr/local/bin/axonwall-ha-notify MASTER"');
      lines.push('    notify_backup "/usr/local/bin/axonwall-ha-notify BACKUP"');
      lines.push('    notify_fault  "/usr/local/bin/axonwall-ha-notify FAULT"');
    }
    lines.push('}');
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Compiles conntrackd configuration (/etc/conntrackd/conntrackd.conf) for state sync.
 */
export function compileConntrackd(ha: HighAvailabilityConfig, localIp: string = '127.0.0.1'): string {
  const sync = ha.conntrackSync;
  const lines: string[] = [];
  const safeMode = sync.mode === 'NOTRACK' || sync.mode === 'ALARM' ? sync.mode : 'FTFW';
  const bufSize = Math.max(1024, Number(sync.bufferSize) || 12492800);
  const safeLocalIp = localIp.split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '') || '127.0.0.1';
  const safeInterface = sync.interface.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
  const safePort = Math.max(1, Math.min(65535, Number(sync.port) || 3780));

  lines.push('# conntrackd.conf - EluvixOS High Availability State Synchronization');
  lines.push('Sync {');
  lines.push(`    Mode ${safeMode} {`);
  if (safeMode === 'FTFW') {
    lines.push('        ResendQueueSize 131072');
  }
  lines.push('        CommitTimeout 180');
  lines.push('        PurgeTimeout 60');
  if (safeMode === 'FTFW') {
    lines.push('        ACKWindowSize 300');
  }
  lines.push('    }');
  lines.push('');

  if (sync.protocol === 'multicast') {
    const safeMulticastGroup = (sync.multicastGroup || '225.0.0.50').split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '');
    const mcastKey = safeMulticastGroup.includes(':') ? 'IPv6_address' : 'IPv4_address';
    const ifaceKey = safeLocalIp.includes(':') ? 'IPv6_interface' : 'IPv4_interface';
    lines.push('    Multicast {');
    lines.push(`        ${mcastKey} ${safeMulticastGroup}`);
    lines.push(`        Group ${safePort}`);
    lines.push(`        ${ifaceKey} ${safeLocalIp}`);
    lines.push(`        Interface ${safeInterface}`);
    lines.push(`        SndSocketBuffer ${bufSize}`);
    lines.push(`        RcvSocketBuffer ${bufSize}`);
    lines.push('        Checksum on');
    lines.push('    }');
  } else {
    // Unicast UDP
    const effectivePeer = haPrimaryPeerAddress(ha);
    const rawPeer = (sync.peerAddress || effectivePeer || '192.168.1.2').split(/[\r\n]/)[0].trim();
    const safePeerAddress = rawPeer.replace(/[^a-fA-F0-9:.]/g, '');
    const srcKey = safeLocalIp.includes(':') ? 'IPv6_address' : 'IPv4_address';
    const dstKey = safePeerAddress.includes(':') ? 'IPv6_Destination_Address' : 'IPv4_Destination_Address';
    lines.push('    UDP {');
    lines.push(`        ${srcKey} ${safeLocalIp}`);
    lines.push(`        ${dstKey} ${safePeerAddress}`);
    lines.push(`        Port ${safePort}`);
    lines.push(`        Interface ${safeInterface}`);
    lines.push(`        SndSocketBuffer ${bufSize}`);
    lines.push(`        RcvSocketBuffer ${bufSize}`);
    lines.push('        Checksum on');
    lines.push('    }');
  }

  lines.push('}');
  lines.push('');

  lines.push('General {');
  lines.push('    Nice -20');
  lines.push('    HashSize 32768');
  lines.push('    HashLimit 131072');
  lines.push('    LogFile /var/log/conntrackd.log');
  lines.push('    Syslog on');
  lines.push('    LockFile /var/lock/conntrackd.lock');
  lines.push('    UNIX {');
  lines.push('        Path /var/run/conntrackd.ctl');
  lines.push('        Backlog 20');
  lines.push('    }');
  lines.push('    Filter From Userspace {');
  lines.push('        Protocol Accept {');
  lines.push('            TCP');
  lines.push('            UDP');
  lines.push('            ICMP');
  lines.push('        }');
  lines.push('        Address Ignore {');
  lines.push('            IPv4_address 127.0.0.1');

  if (sync.filterIgnoreIps && sync.filterIgnoreIps.length > 0) {
    for (const ip of sync.filterIgnoreIps) {
      const safeIp = ip.split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '');
      if (safeIp && safeIp !== '127.0.0.1') {
        lines.push(`            ${safeIp.includes(':') ? 'IPv6_address' : 'IPv4_address'} ${safeIp}`);
      }
    }
  }

  lines.push('        }');
  lines.push('    }');
  lines.push('}');

  return lines.join('\n');
}

/**
 * Filters DesiredState for mTLS replication according to the selected HaSyncSections.
 */
export function filterHaSyncState(state: DesiredState, sync: HaSyncSections): Partial<DesiredState> {
  const filtered: Partial<DesiredState> = {
    version: state.version,
  };

  if (sync.firewall) {
    filtered.rules = state.rules;
    filtered.nat = state.nat;
  }

  if (sync.aliases) {
    filtered.aliases = state.aliases;
  }

  if (sync.dhcp) {
    filtered.dhcp = state.dhcp;
  }

  if (sync.dns) {
    filtered.dns = state.dns;
  }

  if (sync.vpn) {
    filtered.wireguard = state.wireguard;
    filtered.ipsec = state.ipsec;
    filtered.openvpn = state.openvpn;
    filtered.rosenpass = state.rosenpass;
  }

  if (sync.interfaces) {
    filtered.interfaces = state.interfaces;
    filtered.vlans = state.vlans;
    filtered.bridges = state.bridges;
    filtered.bonds = state.bonds;
    filtered.virtualIps = state.virtualIps;
    filtered.gateways = state.gateways;
    filtered.gatewayGroups = state.gatewayGroups;
  }

  if (sync.sqlite) {
    filtered.headscale = state.headscale;
  }

  if (state.capabilities) {
    filtered.capabilities = state.capabilities;
  }

  if (sync.nas !== false && state.nas) {
    filtered.nas = state.nas;
  }

  if (sync.k3s !== false && state.k3s) {
    filtered.k3s = state.k3s;
  }

  return filtered;
}

/**
 * Compiles ISC Kea DHCPv4 HA hook configuration block.
 */
export function compileKeaHaHook(
  ha: HighAvailabilityConfig,
  localIp: string,
  opts?: {
    osFamily?: OsFamily;
    arch?: string;
    hookPath?: string;
    probeHost?: boolean;
    existsFn?: (p: string) => boolean;
  },
): Record<string, any> | null {
  if (!ha.enabled) return null;

  const effectiveRole = haEffectiveRole(ha);
  const effectivePeer = haPrimaryPeerAddress(ha);
  const safePeer = effectivePeer.trim();
  const safeLocal = (localIp || '').trim();
  const safeHostRegex = /^[a-zA-Z0-9.:-]+$/;
  if (!safePeer || !safeHostRegex.test(safePeer)) {
    throw new Error(`Invalid HA peerAddress for Kea HA hook: ${effectivePeer}`);
  }
  if (!safeLocal || !safeHostRegex.test(safeLocal)) {
    throw new Error(`Invalid localIp for Kea HA hook: ${localIp}`);
  }

  // Kea hot-standby is a primary/standby pair. In a declared
  // topology the pair is the master plus the highest-priority
  // backup; a further backup has no Kea HA role, and rendering it
  // as a second 'axon-secondary' would split lease state. Fail
  // closed instead of inventing a role (4.13 remainder).
  const localNode = haLocalNode(ha);
  if (localNode && (ha.nodes?.length ?? 0) > 2 && localNode.role === 'backup') {
    const standby = [...(ha.nodes ?? [])]
      .filter((n) => n.role === 'backup')
      .sort((a, b) => (b.vrrpPriority ?? 100) - (a.vrrpPriority ?? 100))[0];
    if (standby && standby.id !== localNode.id) {
      throw new Error(
        `Kea HA is pair-only: local node ${localNode.id} is neither the declared master nor the highest-priority backup (${standby.id}); refusing to render a second standby`,
      );
    }
  }

  const isPrimary = effectiveRole === 'master';
  const library =
    opts?.hookPath ||
    resolveKeaHaHookPath({
      osFamily: opts?.osFamily,
      arch: opts?.arch,
      probeHost: opts?.probeHost,
      existsFn: opts?.existsFn,
    });
  const formatUrlHost = (h: string) => (h.includes(':') && !h.startsWith('[') ? `[${h}]` : h);
  return {
    library,
    parameters: {
      'high-availability': [
        {
          'this-server-name': isPrimary ? 'axon-primary' : 'axon-secondary',
          mode: 'hot-standby',
          'heartbeat-delay': 10000,
          'max-response-delay': 60000,
          'max-ack-delay': 5000,
          'max-unacked-clients': 10,
          peers: [
            {
              name: 'axon-primary',
              url: `http://${formatUrlHost(isPrimary ? safeLocal : safePeer)}:8001/`,
              role: 'primary',
              auto_failover: true,
            },
            {
              name: 'axon-secondary',
              url: `http://${formatUrlHost(!isPrimary ? safeLocal : safePeer)}:8001/`,
              role: 'standby',
              auto_failover: true,
            },
          ],
        },
      ],
    },
  };
}

/**
 * Compiles Litestream configuration (/etc/litestream.yml) for SQLite database replication.
 */
export function compileLitestreamConfig(ha: HighAvailabilityConfig): string {
  const sync = ha.sqliteSync ?? {
    enabled: false,
    mode: 'direct_stream' as const,
    databases: ['/var/lib/eluvixos/headscale/db.sqlite'],
    syncIntervalSeconds: 5,
    listenPort: 9876,
    transport: 'mtls' as const,
    requireSignedPayloads: false,
  };
  const lines: string[] = [];

  lines.push('# /etc/litestream.yml - Managed by EluvixOS High Availability');
  lines.push('# Documentation: https://litestream.io/reference/config/');
  lines.push('');
  lines.push('dbs:');

  for (const dbPath of sync.databases) {
    const safeDbPath = (dbPath || '').replace(/[\r\n\0]/g, '').trim();
    if (!safeDbPath) continue;
    lines.push(`  - path: ${JSON.stringify(safeDbPath)}`);
    lines.push('    replicas:');
    if (sync.litestreamBucket) {
      const safeBucket = (sync.litestreamBucket || '').replace(/[\r\n\0]/g, '').trim();
      const safeS3Path = safeDbPath.replace(/\//g, '_');
      lines.push(`      - type: s3`);
      lines.push(`        bucket: ${JSON.stringify(safeBucket)}`);
      lines.push(`        path: ${JSON.stringify(safeS3Path)}`);
      if (sync.litestreamEndpoint) {
        const safeEndpoint = (sync.litestreamEndpoint || '').replace(/[\r\n\0]/g, '').trim();
        lines.push(`        endpoint: ${JSON.stringify(safeEndpoint)}`);
      }
      if (sync.litestreamAccessKeyId) {
        const safeKeyId = (sync.litestreamAccessKeyId || '').replace(/[\r\n\0]/g, '').trim();
        lines.push(`        access-key-id: ${JSON.stringify(safeKeyId)}`);
      }
      if (sync.litestreamSecretAccessKey) {
        const safeSecret = (sync.litestreamSecretAccessKey || '').replace(/[\r\n\0]/g, '').trim();
        lines.push(`        secret-access-key: ${JSON.stringify(safeSecret)}`);
      }
    } else {
      // Local/peer directory replica
      const replicaDir = safeDbPath.endsWith('.sqlite')
        ? safeDbPath.slice(0, -7) + '.replica'
        : `${safeDbPath}.replica`;
      lines.push(`      - type: file`);
      lines.push(`        path: ${JSON.stringify(replicaDir)}`);
    }
    const safeInterval = Math.max(1, Math.min(86400, Number(sync.syncIntervalSeconds) || 5));
    lines.push(`        sync-interval: ${safeInterval}s`);
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Compiles native EluvixOS SQLite sync daemon configuration (/etc/eluvixos/sqlite_sync.json).
 */
export function compileSqliteSyncConfig(ha: HighAvailabilityConfig, localIp: string = '127.0.0.1'): Record<string, any> {
  const sync = ha.sqliteSync ?? {
    enabled: false,
    mode: 'direct_stream' as const,
    databases: ['/var/lib/eluvixos/headscale/db.sqlite'],
    syncIntervalSeconds: 5,
    listenPort: 9876,
    transport: 'mtls' as const,
    requireSignedPayloads: false,
  };
  const effectiveRole = haEffectiveRole(ha);
  const effectivePeer = haPrimaryPeerAddress(ha);
  const isMaster = effectiveRole === 'master' && !ha.maintenanceMode;

  return {
    enabled: Boolean(sync.enabled && ha.enabled),
    nodeRole: isMaster ? 'master' : 'backup',
    mode: sync.mode,
    databases: sync.databases,
    syncIntervalSeconds: sync.syncIntervalSeconds,
    listenPort: sync.listenPort,
    transport: sync.transport,
    requireSignedPayloads: sync.requireSignedPayloads,
    peerAddress: sync.peerAddress || effectivePeer,
    peerPort: sync.peerPort || sync.listenPort,
    authToken: sync.authToken || '',
    localAddress: localIp,
    autoPromoteHeadscale: true,
    checkpointOnSync: true,
  };
}

export * from './sync-scope.js';
