import type { DesiredState, EdgePortForward, SatelliteNode } from '@eluvixos/lib/schemas';

export interface ExposureServiceRow {
  serviceId: string;
  label: string;
  category: 'ingress' | 'vpn' | 'control' | 'emergency' | 'custom';
  proto: 'tcp' | 'udp';
  wanPort: number;
  targetIp: string;
  targetPort: number;
  sourceHint: string;
  discovered: boolean;
}

export interface WanFailoverEntry {
  id: string;
  label: string;
  kind: 'uki' | 'host';
  priority: number;
  vrid: number;
  vipCidr: string;
  nodeIp: string;
  roleBadge: 'primary' | 'standby' | 'break-glass' | 'host-fallback';
  vrrpState?: 'MASTER' | 'BACKUP' | 'DISABLED';
  online?: boolean;
}

export type CellExposureMode = 'closed' | 'vip-only' | 'node-wan';

export function resolveHubLanVip(state: DesiredState): string {
  const lanVrrp = (state.ha?.vrrpInstances ?? []).find((vi) => {
    const firstVip = (vi.virtualIps?.[0] || '').split('/')[0]?.trim();
    return firstVip && !firstVip.startsWith('148.');
  });
  const firstLanVip = lanVrrp?.virtualIps?.[0]?.split('/')[0]?.trim();
  if (firstLanVip) return firstLanVip;

  const lanIface = (state.interfaces ?? []).find(
    (iface) => iface.role === 'lan' || iface.name === 'lan'
  );
  const lanIp = lanIface?.ipv4Address?.split('/')[0]?.trim();
  if (lanIp) return lanIp;

  return state.hostedEdge?.lan?.hostAddress?.split('/')[0]?.trim() || '10.80.0.200';
}

export function resolvePrimaryWanVip(state: DesiredState): string {
  for (const node of state.fleet?.nodes ?? []) {
    if (node.role === 'edge-ngfw' && node.vrrp?.enabled && node.vrrp.virtualIps?.[0]) {
      return node.vrrp.virtualIps[0].split('/')[0]?.trim() || '';
    }
  }
  for (const vi of state.ha?.vrrpInstances ?? []) {
    if (vi.name === 'VI_WAN' && vi.virtualIps?.[0]) {
      return vi.virtualIps[0].split('/')[0]?.trim() || '';
    }
  }
  return '';
}

export function buildWanFailoverOrder(
  state: DesiredState,
  liveById?: Map<string, { online: boolean; vrrpState?: 'MASTER' | 'BACKUP' | 'DISABLED'; ip?: string }>
): WanFailoverEntry[] {
  const entries: WanFailoverEntry[] = [];

  for (const node of state.fleet?.nodes ?? []) {
    if (node.role !== 'edge-ngfw') continue;
    const live = liveById?.get(node.id);
    if (node.vrrp?.enabled) {
      entries.push({
        id: node.id,
        label: node.name || node.id,
        kind: 'uki',
        priority: node.vrrp.priority ?? 100,
        vrid: node.vrrp.vrid ?? 51,
        vipCidr: node.vrrp.virtualIps?.[0] || '—',
        nodeIp: node.wanAddress?.split('/')[0] || live?.ip || '—',
        roleBadge:
          node.edgeRole === 'primary'
            ? 'primary'
            : node.edgeRole === 'break-glass'
              ? 'break-glass'
              : 'standby',
        vrrpState: live?.vrrpState,
        online: live?.online,
      });
    }
  }

  for (const vi of state.ha?.vrrpInstances ?? []) {
    const vip = vi.virtualIps?.[0] || '';
    const isWanVip = vi.name === 'VI_WAN' || vi.interface === 'eth1' || vi.independentSync;
    if (!isWanVip || !vip) continue;
    const hostName = state.system?.hostname || 'primary-host';
    entries.push({
      id: `host:${hostName}:${vi.name}`,
      label: `${hostName} (Full Host Fallback)`,
      kind: 'host',
      priority: vi.priority ?? 150,
      vrid: vi.vrid ?? 51,
      vipCidr: vip,
      nodeIp: 'keepalived',
      roleBadge: 'host-fallback',
    });
  }

  return entries.sort((a, b) => b.priority - a.priority);
}

export function buildExposureMatrixCatalog(state: DesiredState): ExposureServiceRow[] {
  const defaultTargetIp = resolveHubLanVip(state);
  const rows: ExposureServiceRow[] = [];
  const seenKey = new Set<string>();

  const pushRow = (row: ExposureServiceRow) => {
    const key = `${row.proto}:${row.wanPort}->${row.targetIp}:${row.targetPort}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);
    rows.push(row);
  };

  pushRow({
    serviceId: 'https-ingress',
    label: 'HTTPS / HAProxy & K3s Ingress',
    category: 'ingress',
    proto: 'tcp',
    wanPort: 443,
    targetIp: defaultTargetIp,
    targetPort: 443,
    sourceHint: state.haproxy?.enabled ? 'HAProxy SNI (:443)' : 'Ingress (:443)',
    discovered: true,
  });

  pushRow({
    serviceId: 'http-acme',
    label: 'HTTP / ACME Challenge',
    category: 'ingress',
    proto: 'tcp',
    wanPort: 80,
    targetIp: defaultTargetIp,
    targetPort: 80,
    sourceHint: 'Ingress / ACME (:80)',
    discovered: true,
  });

  const wgPort = state.wireguard?.listenPort ?? 51820;
  pushRow({
    serviceId: 'wireguard-primary',
    label: 'WireGuard VPN',
    category: 'vpn',
    proto: 'udp',
    wanPort: wgPort,
    targetIp: defaultTargetIp,
    targetPort: wgPort,
    sourceHint: `wg (${wgPort}/udp)`,
    discovered: true,
  });

  if (wgPort !== 51821) {
    pushRow({
      serviceId: 'wireguard-wg1',
      label: 'WireGuard Service (wg1)',
      category: 'vpn',
      proto: 'udp',
      wanPort: 51821,
      targetIp: defaultTargetIp,
      targetPort: 51821,
      sourceHint: 'wg1 (51821/udp)',
      discovered: true,
    });
  }

  if (state.headscale?.enabled !== false) {
    pushRow({
      serviceId: 'headscale-mesh',
      label: 'Headscale Mesh (UDP Hole-Punch)',
      category: 'vpn',
      proto: 'udp',
      wanPort: 41641,
      targetIp: defaultTargetIp,
      targetPort: 41641,
      sourceHint: state.headscale?.magicDnsDomain || 'headscale',
      discovered: true,
    });
  }

  if (state.rosenpass?.enabled) {
    const rpPort = state.rosenpass.listenPort ?? 9999;
    pushRow({
      serviceId: 'rosenpass-pq',
      label: 'Rosenpass PQ-KEM',
      category: 'vpn',
      proto: 'udp',
      wanPort: rpPort,
      targetIp: defaultTargetIp,
      targetPort: rpPort,
      sourceHint: `rosenpass (${rpPort}/udp)`,
      discovered: true,
    });
  }

  if (state.openvpn?.enabled) {
    const ovpnPort = state.openvpn.servers?.[0]?.port ?? 1194;
    const ovpnProto = state.openvpn.servers?.[0]?.protocol === 'tcp' ? 'tcp' : 'udp';
    pushRow({
      serviceId: 'openvpn-dco',
      label: 'OpenVPN DCO',
      category: 'vpn',
      proto: ovpnProto,
      wanPort: ovpnPort,
      targetIp: defaultTargetIp,
      targetPort: ovpnPort,
      sourceHint: `openvpn (${ovpnPort}/${ovpnProto})`,
      discovered: true,
    });
  }

  if (state.ipsec?.enabled) {
    pushRow({
      serviceId: 'ipsec-ike',
      label: 'IPsec IKEv2 (500/udp)',
      category: 'vpn',
      proto: 'udp',
      wanPort: 500,
      targetIp: defaultTargetIp,
      targetPort: 500,
      sourceHint: 'strongSwan IKE',
      discovered: true,
    });
    pushRow({
      serviceId: 'ipsec-natt',
      label: 'IPsec NAT-T (4500/udp)',
      category: 'vpn',
      proto: 'udp',
      wanPort: 4500,
      targetIp: defaultTargetIp,
      targetPort: 4500,
      sourceHint: 'strongSwan NAT-T',
      discovered: true,
    });
  }

  if (state.k3s?.enabled) {
    pushRow({
      serviceId: 'k3s-api',
      label: 'K3s Kubernetes API',
      category: 'control',
      proto: 'tcp',
      wanPort: 6443,
      targetIp: defaultTargetIp,
      targetPort: 6443,
      sourceHint: 'k3s-server (:6443)',
      discovered: true,
    });
  }

  pushRow({
    serviceId: 'breakglass-ssh',
    label: 'Break-Glass Host SSH',
    category: 'emergency',
    proto: 'tcp',
    wanPort: 22,
    targetIp: defaultTargetIp,
    targetPort: 22,
    sourceHint: 'Emergency SSH (:22)',
    discovered: true,
  });

  pushRow({
    serviceId: 'breakglass-proxmox',
    label: 'Emergency Hypervisor UI',
    category: 'emergency',
    proto: 'tcp',
    wanPort: 8006,
    targetIp: '10.80.0.13',
    targetPort: 8006,
    sourceHint: 'Proxmox VE (:8006)',
    discovered: true,
  });

  // Append any custom portForwards configured on Edge UKIs or Hosted Edge
  const allForwards: EdgePortForward[] = [
    ...(state.hostedEdge?.portForwards ?? []),
    ...(state.fleet?.nodes ?? [])
      .filter((n) => n.role === 'edge-ngfw')
      .flatMap((n) => n.portForwards ?? []),
  ];

  for (const pf of allForwards) {
    pushRow({
      serviceId: pf.serviceId || `custom-${pf.proto}-${pf.wanPort}-${pf.targetIp}-${pf.targetPort}`,
      label: pf.comment || `Forward ${pf.proto.toUpperCase()} ${pf.wanPort}`,
      category: 'custom',
      proto: pf.proto,
      wanPort: pf.wanPort,
      targetIp: pf.targetIp,
      targetPort: pf.targetPort,
      sourceHint: 'Configured rule',
      discovered: false,
    });
  }

  return rows;
}

export function matchForwardForRow(
  forwards: readonly EdgePortForward[] | undefined,
  row: Pick<ExposureServiceRow, 'proto' | 'wanPort' | 'targetIp' | 'targetPort'>
): EdgePortForward | undefined {
  return (forwards ?? []).find(
    (pf) =>
      pf.proto === row.proto &&
      pf.wanPort === row.wanPort &&
      pf.targetIp === row.targetIp &&
      pf.targetPort === row.targetPort &&
      pf.enabled !== false
  );
}

export function getCellExposureMode(pf: EdgePortForward | undefined): CellExposureMode {
  if (!pf || pf.enabled === false) return 'closed';
  return pf.destinationIp && pf.destinationIp.trim() !== '' ? 'vip-only' : 'node-wan';
}

export function applyCellExposureMode(
  forwards: readonly EdgePortForward[] | undefined,
  row: ExposureServiceRow,
  mode: CellExposureMode,
  vipIp: string,
  snat: boolean
): EdgePortForward[] {
  const filtered = (forwards ?? []).filter(
    (pf) =>
      !(
        pf.proto === row.proto &&
        pf.wanPort === row.wanPort &&
        pf.targetIp === row.targetIp &&
        pf.targetPort === row.targetPort
      )
  );
  if (mode === 'closed') {
    return filtered;
  }
  // Hunt S1B-2: 'vip-only' with no VIP used to emit a forward with no
  // destinationIp, which reads back as 'node-wan' — silently broader
  // exposure than the operator selected (incl. SSH/k3s rows). Refuse.
  if (mode === 'vip-only' && !vipIp.trim()) {
    throw new Error(
      `Cannot set ${row.label} to VIP-only: no VIP address is configured for this node`
    );
  }
  const nextForward: EdgePortForward = {
    proto: row.proto,
    wanPort: row.wanPort,
    targetIp: row.targetIp,
    targetPort: row.targetPort,
    ...(mode === 'vip-only' && vipIp ? { destinationIp: vipIp } : {}),
    snat,
    enabled: true,
    serviceId: row.serviceId,
    comment: row.label,
  };
  return [...filtered, nextForward];
}

export function computeMatrixPosture(nodes: readonly SatelliteNode[]): 'transitional-snat' | 'pure-uki-direct' | 'mixed' | 'none' {
  let snatCount = 0;
  let directCount = 0;
  for (const node of nodes) {
    if (node.role !== 'edge-ngfw') continue;
    for (const pf of node.portForwards ?? []) {
      if (pf.enabled === false) continue;
      if (pf.snat) snatCount++;
      else directCount++;
    }
  }
  if (snatCount === 0 && directCount === 0) return 'none';
  if (snatCount > 0 && directCount === 0) return 'transitional-snat';
  if (directCount > 0 && snatCount === 0) return 'pure-uki-direct';
  return 'mixed';
}
