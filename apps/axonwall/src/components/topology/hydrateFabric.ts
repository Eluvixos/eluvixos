import {
  canonicalDcLabel,
  type FabricProbeSnapshot,
  type MultiDcNetBoxInventoryInput,
} from '@axonwall/lib/compile/topology';
import type {
  DesiredState,
  TopologyCableEdge,
  TopologyCableMedium,
  TopologyCanvasNode,
  TopologyPortSpec,
} from '@axonwall/lib/schemas';
import type { TopologyFabricSnapshot, TopologyLocalProbeSnapshot } from '@/server/agent';
import { autoLayoutTopologyNodes } from './autoLayout';

export function buildProbeSnapshotForEval(
  fabric: TopologyFabricSnapshot | null,
  state: DesiredState | null,
): FabricProbeSnapshot {
  const localHostId = fabric?.local?.localHostId || state?.system?.hostname || 'axonwall-local';
  const gateways = (state?.gateways ?? []).map((gw) => ({
    hostId: localHostId,
    name: gw.name,
    targetIp: gw.monitorIp || gw.gatewayIp || '',
    reachable: true,
    lossPct: 0,
    latencyMs: 0,
  }));

  const localTunnels = fabric?.local?.tunnels ?? [];
  const peerTunnels = (fabric?.peers ?? []).flatMap((p) => p.tunnels ?? []);

  return {
    localHostId,
    nics: fabric?.local?.nics ?? [],
    tunnels: [...localTunnels, ...peerTunnels],
    gateways,
    k3s: fabric?.local?.k3s
      ? {
          nodes: fabric.local.k3s.nodes,
          ingresses: fabric.local.k3s.ingresses.map((i) => ({
            ...i,
            kind: i.kind,
          })),
          services: fabric.local.k3s.services,
          workloads: fabric.local.k3s.workloads,
          pvcs: fabric.local.k3s.pvcs.map((p) => ({ ...p })),
          networkPolicies: fabric.local.k3s.networkPolicies,
        }
      : undefined,
    peers: fabric?.peers ?? [],
    librenms: (() => {
      const basePorts = (fabric?.librenms?.ports ?? []).map((p) => ({
        deviceHost: p.deviceHost || '',
        ifName: p.ifName,
        ifOperStatus: p.ifOperStatus,
        ifAdminStatus: p.ifAdminStatus,
        ifMtu: p.ifMtu,
        ifVlan: p.ifVlan,
        inRateBps: p.inRateBps,
        outRateBps: p.outRateBps,
        inErrors: p.inErrors,
        outErrors: p.outErrors,
      }));
      if (fabric?.netflow?.available && fabric.netflow.interfaces?.length) {
        for (const nf of fabric.netflow.interfaces) {
          const devHost =
            nf.exporterIp === '127.0.0.1' || nf.exporterIp === '::1' ? localHostId : nf.exporterIp;
          const exists = basePorts.some(
            (bp) => bp.deviceHost === devHost && bp.ifName === nf.device,
          );
          if (!exists) {
            basePorts.push({
              deviceHost: devHost,
              ifName: nf.device,
              ifOperStatus: 'up',
              ifAdminStatus: 'up',
              ifMtu: undefined,
              ifVlan: undefined,
              inRateBps: nf.rxBps,
              outRateBps: nf.txBps,
              inErrors: undefined,
              outErrors: undefined,
            });
          }
        }
      }
      if (!fabric?.librenms && basePorts.length === 0) return undefined;
      return {
        available: Boolean(fabric?.librenms?.available || fabric?.netflow?.available),
        devices: fabric?.librenms?.devices ?? [],
        ports: basePorts,
        links: (fabric?.librenms?.links ?? []).map((l) => ({
          localDevice: l.localDevice || '',
          localPort: l.localPort,
          remoteDevice: l.remoteDevice,
          remotePort: l.remotePort,
          protocol: l.protocol,
          active: l.active,
        })),
        alerts: fabric?.librenms?.alerts ?? [],
      };
    })(),
  };
}

function slugId(prefix: string, raw: string): string {
  const clean = raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return `${prefix}-${clean || 'node'}`;
}

function isEphemeralVirtualNic(dev: string): boolean {
  return /^(lo|veth[0-9a-f]+|cni\d+|flannel[-.]\w*|vnet\d+|cali[0-9a-f]+|cilium_\w+|docker\d+|virbr\d+-nic)$/i.test(
    dev.trim(),
  );
}

function parseIpv4Cidr(raw?: string): { ip: number; prefix: number; network: number } | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const [ipStr, pfxStr] = trimmed.split('/');
  if (!ipStr) return null;
  const octets = ipStr.split('.').map((o) => Number.parseInt(o, 10));
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return null;
  }
  const prefix = pfxStr !== undefined ? Number.parseInt(pfxStr, 10) : 32;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const ip =
    (((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return { ip, prefix, network: (ip & mask) >>> 0 };
}

function sameIpv4Subnet(a?: string, b?: string): boolean {
  const pa = parseIpv4Cidr(a);
  const pb = parseIpv4Cidr(b);
  if (!pa || !pb) return false;
  return pa.prefix === pb.prefix && pa.network === pb.network;
}

function ipInIpv4Cidr(ip?: string, cidr?: string): boolean {
  const pip = parseIpv4Cidr(ip);
  const pc = parseIpv4Cidr(cidr);
  if (!pip || !pc) return false;
  const mask = pc.prefix === 0 ? 0 : (0xffffffff << (32 - pc.prefix)) >>> 0;
  return ((pip.ip & mask) >>> 0) === pc.network;
}

const EDGE_ROLE_ORDER: Record<string, number> = {
  primary: 0,
  standby: 1,
  'break-glass': 2,
};

const DEFAULT_DC_PALETTE = ['#38bdf8', '#a78bfa', '#34d399', '#f59e0b', '#fb7185', '#2dd4bf'];

function mergePorts(existing: TopologyPortSpec[], discovered: TopologyPortSpec[]): TopologyPortSpec[] {
  const byId = new Map<string, TopologyPortSpec>();
  for (const p of existing) byId.set(p.id, p);
  for (const p of discovered) {
    const prev = byId.get(p.id);
    if (!prev) {
      byId.set(p.id, p);
    } else {
      byId.set(p.id, {
        ...p,
        ...prev,
        speedMbps: prev.speedMbps ?? p.speedMbps,
        mtu: prev.mtu ?? p.mtu,
        subnetCidr: prev.subnetCidr ?? p.subnetCidr,
        vlanIds: prev.vlanIds?.length ? prev.vlanIds : p.vlanIds,
      });
    }
  }
  return Array.from(byId.values());
}

function mapNetBoxRoleToKind(role?: string, devName?: string): TopologyCanvasNode['kind'] {
  const r = `${role || ''} ${devName || ''}`.toLowerCase();
  if (/(wan-uplink|isp-uplink|wan uplink|\bwan\b)/.test(r) && !/(firewall|edge|ngfw|uki)/.test(r)) return 'wan';
  if (/(firewall|edge|ngfw|router|gateway|opnsense|pfsense|uki)/.test(r)) return 'edge-ngfw';
  if (/(switch|tor-|spine|leaf)/.test(r)) return 'switch';
  if (/patch/.test(r)) return 'patch-panel';
  if (/(nas|storage|zfs|truenas|san)/.test(r)) return 'nas';
  if (/(k3s|k8s|kubernetes|worker|master)/.test(r)) return 'k3s-node';
  if (/vault/.test(r)) return 'vault';
  if (/satellite/.test(r)) return 'satellite';
  return 'generic-host';
}

function mapCableTypeToMedium(type?: string): TopologyCableMedium {
  const t = (type || '').toLowerCase();
  if (t.includes('om4') || t.includes('mmf')) return 'fiber-om4';
  if (t.includes('os2') || t.includes('smf')) return 'fiber-os2';
  if (t.includes('dac') || t.includes('sfp')) return 'sfp-dac';
  return 'rj45-cat6a';
}

function ensurePort(node: TopologyCanvasNode, portName: string, kind: TopologyPortSpec['kind'] = 'physical-nic'): string {
  const existing = node.ports.find((p) => p.id === portName || p.name.toLowerCase() === portName.toLowerCase());
  if (existing) return existing.id;
  node.ports = [
    ...node.ports,
    { id: portName, name: portName, kind, vlanIds: [], planned: false },
  ];
  return portName;
}

function canonicalCableEdgeKey(c: TopologyCableEdge): string {
  const left = `${c.sourceNodeId}:${c.sourcePortId}`;
  const right = `${c.targetNodeId}:${c.targetPortId}`;
  const ordered = left <= right ? `${left}<->${right}` : `${right}<->${left}`;
  return `${c.interDc ? 'inter' : 'intra'}:${ordered}`;
}

function selectorMatches(svcSel?: Record<string, string>, wlSel?: Record<string, string>): boolean {
  if (!svcSel || !wlSel) return false;
  const entries = Object.entries(svcSel);
  if (entries.length === 0) return false;
  return entries.every(([k, v]) => wlSel[k] === v);
}

function stripK3sPrefix(label: string): string {
  return label.replace(/^K3s\s+/i, '').trim().toLowerCase();
}

function hydrateK3sCluster(opts: {
  k3s: NonNullable<TopologyLocalProbeSnapshot['k3s']>;
  prefix: string;
  hostNodeId: string;
  hostNodeLabel: string;
  dcLabel: string;
  dcColor: string;
  dcSourceId?: string;
  isLocalDc: boolean;
  nodeMap: Map<string, TopologyCanvasNode>;
  upsertDiscoveredNode: (n: TopologyCanvasNode) => void;
  upsertCable: (c: TopologyCableEdge) => void;
}) {
  const {
    k3s,
    prefix,
    hostNodeId,
    hostNodeLabel,
    dcLabel,
    dcColor,
    dcSourceId,
    isLocalDc,
    nodeMap,
    upsertDiscoveredNode,
    upsertCable,
  } = opts;

  const dcFields = {
    datacenter: dcLabel,
    netboxSourceId: dcSourceId,
  };
  const dcMeta = {
    dcColor,
    ...(isLocalDc ? { isLocalDc: true } : {}),
  };

  // Nodes (merge metadata into matching host/peer node instead of duplicating klaxon/saxon/ichabod/cosmo)
  for (const kn of k3s.nodes ?? []) {
    const existingHost = Array.from(nodeMap.values()).find(
      (n) =>
        (n.datacenter || '').toLowerCase() === dcLabel.toLowerCase() &&
        n.kind === 'edge-ngfw' &&
        ((n.hostRef || '').toLowerCase() === kn.name.toLowerCase() ||
          n.label.toLowerCase() === kn.name.toLowerCase()),
    );
    if (existingHost) {
      existingHost.metadata = {
        ...(existingHost.metadata ?? {}),
        k3sRoles: kn.roles,
        k3sStatus: kn.status,
        k3sInternalIp: kn.internalIp,
      };
      nodeMap.set(existingHost.id, existingHost);
      continue;
    }

    const nid = prefix ? slugId(`k3s-${prefix}-node`, kn.name) : slugId('k3s-node', kn.name);
    upsertDiscoveredNode({
      id: nid,
      kind: 'k3s-node',
      label: `K3s ${kn.name}`,
      hostRef: kn.name,
      layer: 'k3s',
      managed: true,
      position: { x: 1020, y: 520 },
      ports: [{ id: 'cni', name: kn.internalIp || 'flannel', kind: 'physical-nic', vlanIds: [], planned: false }],
      ...dcFields,
      metadata: {
        ...dcMeta,
        roles: kn.roles,
        status: kn.status,
        unschedulable: kn.unschedulable,
        nodeName: kn.name,
        primaryIp: kn.internalIp,
      },
    });
    const hostNode = nodeMap.get(hostNodeId);
    if (hostNode) {
      const hostPort = hostNode.ports.find((p) => p.id === 'eth0' || p.id === 'br-lan')?.id || hostNode.ports[0]?.id || 'eth0';
      upsertCable({
        id: `auto-k3s-node-${nid}-${hostNodeId}`,
        sourceNodeId: hostNodeId,
        sourcePortId: hostPort,
        targetNodeId: nid,
        targetPortId: 'cni',
        layer: 'k3s',
        medium: 'k3s-route',
        status: 'virtual',
        cableLabel: 'K3s Cluster',
        vlanIds: [],
        sourceDcId: dcSourceId,
        targetDcId: dcSourceId,
      });
    }
  }

  // Services
  const svcIdMap = new Map<string, { nodeId: string; portId: string; namespace: string; name: string; selector?: Record<string, string> }>();
  for (const svc of (k3s.services ?? []).slice(0, 28)) {
    if (svc.namespace === 'kube-system' && svc.name === 'kube-dns') continue;
    const nid = prefix
      ? slugId(`k3s-${prefix}-svc`, `${svc.namespace}-${svc.name}`)
      : slugId('k3s-svc', `${svc.namespace}-${svc.name}`);
    const pName = String(svc.ports?.[0] ?? 80);
    svcIdMap.set(`${svc.namespace}/${svc.name}`, {
      nodeId: nid,
      portId: pName,
      namespace: svc.namespace,
      name: svc.name,
      selector: svc.selector,
    });
    upsertDiscoveredNode({
      id: nid,
      kind: 'k3s-service',
      label: `${svc.name} (${svc.namespace})`,
      hostRef: svc.name,
      layer: 'k3s',
      managed: true,
      position: { x: 1640, y: 120 },
      ports: [{ id: pName, name: `${svc.type || 'ClusterIP'}:${pName}`, kind: 'service', vlanIds: [], planned: false }],
      ...dcFields,
      metadata: {
        ...dcMeta,
        namespace: svc.namespace,
        name: svc.name,
        clusterIp: svc.clusterIp,
        readyEndpoints: svc.readyEndpoints,
      },
    });
  }

  // Ingresses / CRDs
  for (const ing of k3s.ingresses ?? []) {
    const nid = prefix
      ? slugId(`k3s-${prefix}-ing`, `${ing.kind}-${ing.namespace}-${ing.name}`)
      : slugId('k3s-ing', `${ing.kind}-${ing.namespace}-${ing.name}`);
    const isCrd = ing.kind !== 'Ingress';
    upsertDiscoveredNode({
      id: nid,
      kind: isCrd ? 'k3s-crd' : 'k3s-ingress',
      label: `${ing.kind}: ${ing.name}`,
      hostRef: ing.name,
      layer: 'k3s',
      managed: true,
      position: { x: 1330, y: 120 },
      ports: [{ id: 'http', name: ing.hosts?.[0] || ing.namespace, kind: 'ingress', vlanIds: [], planned: false }],
      ...dcFields,
      metadata: { ...dcMeta, namespace: ing.namespace, name: ing.name, kind: ing.kind, hosts: ing.hosts },
    });
    for (const b of ing.backendServices ?? []) {
      const target = svcIdMap.get(`${ing.namespace}/${b.name}`);
      if (target) {
        upsertCable({
          id: `auto-k3s-ing-${nid}-${target.nodeId}`,
          sourceNodeId: nid,
          sourcePortId: 'http',
          targetNodeId: target.nodeId,
          targetPortId: target.portId,
          layer: 'k3s',
          medium: 'k3s-route',
          status: 'virtual',
          cableLabel: `:${b.port || 80}`,
          vlanIds: [],
          sourceDcId: dcSourceId,
          targetDcId: dcSourceId,
        });
      }
    }
  }

  // Workloads (and wire matching Services -> Workloads)
  const wlEntries: Array<{ nodeId: string; namespace: string; name: string; selector?: Record<string, string> }> = [];
  for (const wl of (k3s.workloads ?? []).slice(0, 24)) {
    const nid = prefix
      ? slugId(`k3s-${prefix}-wl`, `${wl.namespace}-${wl.name}`)
      : slugId('k3s-wl', `${wl.namespace}-${wl.name}`);
    wlEntries.push({ nodeId: nid, namespace: wl.namespace, name: wl.name, selector: wl.selector });
    upsertDiscoveredNode({
      id: nid,
      kind: 'k3s-workload',
      label: `${wl.kind}: ${wl.name}`,
      hostRef: wl.name,
      layer: 'k3s',
      managed: true,
      position: { x: 1960, y: 120 },
      ports: [{ id: 'pods', name: `${wl.readyReplicas}/${wl.desiredReplicas}`, kind: 'generic', vlanIds: [], planned: false }],
      ...dcFields,
      metadata: { ...dcMeta, namespace: wl.namespace, name: wl.name, kind: wl.kind, replicas: wl.desiredReplicas, readyReplicas: wl.readyReplicas },
    });
  }
  for (const svc of svcIdMap.values()) {
    const matchedWl = wlEntries.find(
      (wl) =>
        wl.namespace === svc.namespace &&
        (selectorMatches(svc.selector, wl.selector) ||
          wl.name.toLowerCase() === svc.name.toLowerCase() ||
          wl.name.toLowerCase().startsWith(svc.name.toLowerCase()) ||
          svc.name.toLowerCase().startsWith(wl.name.toLowerCase())),
    );
    if (matchedWl) {
      upsertCable({
        id: `auto-k3s-svc-wl-${svc.nodeId}-${matchedWl.nodeId}`,
        sourceNodeId: svc.nodeId,
        sourcePortId: svc.portId,
        targetNodeId: matchedWl.nodeId,
        targetPortId: 'pods',
        layer: 'k3s',
        medium: 'k3s-route',
        status: 'virtual',
        vlanIds: [],
        sourceDcId: dcSourceId,
        targetDcId: dcSourceId,
      });
    }
  }

  // PVCs (and wire matching Workloads -> PVCs)
  for (const pvc of (k3s.pvcs ?? []).slice(0, 16)) {
    const nid = prefix
      ? slugId(`k3s-${prefix}-pvc`, `${pvc.namespace}-${pvc.name}`)
      : slugId('k3s-pvc', `${pvc.namespace}-${pvc.name}`);
    upsertDiscoveredNode({
      id: nid,
      kind: 'k3s-pvc',
      label: `PVC: ${pvc.name}`,
      hostRef: pvc.name,
      layer: 'k3s',
      managed: true,
      position: { x: 1960, y: 420 },
      ports: [{ id: 'vol', name: pvc.capacity || 'vol', kind: 'storage', vlanIds: [], planned: false }],
      ...dcFields,
      metadata: {
        ...dcMeta,
        namespace: pvc.namespace,
        name: pvc.name,
        storageClass: pvc.storageClass,
        capacity: pvc.capacity,
        bound: pvc.bound,
        hostNodeLabel,
      },
    });
    const matchedWl = wlEntries.find(
      (wl) =>
        wl.namespace === pvc.namespace &&
        (pvc.name.toLowerCase().startsWith(wl.name.toLowerCase()) ||
          wl.name.toLowerCase().startsWith(pvc.name.toLowerCase().split('-')[0] || '__')),
    );
    if (matchedWl) {
      upsertCable({
        id: `auto-k3s-wl-pvc-${matchedWl.nodeId}-${nid}`,
        sourceNodeId: matchedWl.nodeId,
        sourcePortId: 'pods',
        targetNodeId: nid,
        targetPortId: 'vol',
        layer: 'k3s',
        medium: 'k3s-route',
        status: 'virtual',
        vlanIds: [],
        sourceDcId: dcSourceId,
        targetDcId: dcSourceId,
      });
    }
  }
}

/**
 * Combines saved `topology.yaml` nodes & cables (or an active What-If scenario) with
 * live discovered local, HA, fleet, remote DC peers (VMs/CTs/K3s), LibreNMS, and
 * Multi-DC NetBox inventories into a unified, deduplicated 3-DC fabric graph.
 */
export function hydrateFabricGraph(
  state: DesiredState | null,
  fabric: TopologyFabricSnapshot | null,
  savedNodes: TopologyCanvasNode[],
  savedCables: TopologyCableEdge[],
  multiDcInventories?: MultiDcNetBoxInventoryInput[],
): { nodes: TopologyCanvasNode[]; cables: TopologyCableEdge[] } {
  const nodeMap = new Map<string, TopologyCanvasNode>();
  const savedPositions = new Map<string, { x: number; y: number }>();

  for (const n of savedNodes) {
    nodeMap.set(n.id, structuredClone(n));
    savedPositions.set(n.id, n.position);
  }

  const upsertDiscoveredNode = (candidate: TopologyCanvasNode) => {
    const prev = nodeMap.get(candidate.id);
    if (!prev) {
      nodeMap.set(candidate.id, candidate);
    } else {
      nodeMap.set(candidate.id, {
        ...candidate,
        ...prev,
        datacenter: prev.datacenter || candidate.datacenter,
        netboxSourceId: prev.netboxSourceId || candidate.netboxSourceId,
        position: savedPositions.get(candidate.id) ?? candidate.position,
        ports: mergePorts(prev.ports ?? [], candidate.ports ?? []),
        metadata: { ...(candidate.metadata ?? {}), ...(prev.metadata ?? {}) },
      });
    }
  };

  const cableMap = new Map<string, TopologyCableEdge>();
  for (const c of savedCables) {
    cableMap.set(c.id, structuredClone(c));
  }
  const upsertCable = (c: TopologyCableEdge) => {
    if (!cableMap.has(c.id)) {
      cableMap.set(c.id, c);
    }
  };

  // Resolve NetBox source metadata per DC
  const nbSources = state?.topology?.netboxSources ?? [];
  const localNbSrc = nbSources.find((s) => s.isLocal) ?? nbSources[0];
  const localDc = canonicalDcLabel(localNbSrc?.datacenter || 'LocalDC');
  const localDcColor = localNbSrc?.color || DEFAULT_DC_PALETTE[0]!;
  const localSourceId = localNbSrc?.id;

  const findNbSourceForDc = (rawDc?: string) => {
    const target = canonicalDcLabel(rawDc).toLowerCase();
    if (!target) return undefined;
    return nbSources.find(
      (s) =>
        canonicalDcLabel(s.datacenter).toLowerCase() === target ||
        s.id.toLowerCase() === target,
    );
  };

  const localHostName = fabric?.local?.localHostId || state?.system?.hostname || 'axonwall-edge';
  const localHostId = slugId('host', localHostName);
  const localPorts: TopologyPortSpec[] = [];
  const enabledIfaces = (state?.interfaces ?? []).filter((i) => i.enabled);
  const wanInterfaces = enabledIfaces.filter((i) => i.role === 'wan' || i.role === 'wan-delegated');
  const lanInterfaces = enabledIfaces.filter((i) => i.role === 'lan' || i.role === 'opt');
  const primaryLanIf =
    lanInterfaces.find((i) => i.role === 'lan') ||
    lanInterfaces[0];
  const localLanIps = new Set<string>();
  for (const li of lanInterfaces) {
    const bare = li.ipv4Address?.split('/')[0]?.trim();
    if (bare) localLanIps.add(bare);
  }
  for (const vi of state?.ha?.vrrpInstances ?? []) {
    for (const vip of vi.virtualIps ?? []) {
      const bare = vip.split('/')[0]?.trim();
      if (bare) localLanIps.add(bare);
    }
  }
  for (const vip of state?.virtualIps ?? []) {
    const bare = vip.ip?.split('/')[0]?.trim();
    if (bare) localLanIps.add(bare);
  }

  // Classify local border Edge UKIs from fleet.nodes
  const fleetNodes = state?.fleet?.nodes ?? [];
  const localBorderFleetNodes = fleetNodes
    .filter((sat) => {
      if (sat.role !== 'edge-ngfw') return false;
      if (sat.edgePlacement === 'dedicated' || sat.edgePlacement === 'hosted') return true;
      if (sat.lanAddress && lanInterfaces.some((li) => sameIpv4Subnet(sat.lanAddress, li.ipv4Address))) {
        return true;
      }
      if (sat.portForwards?.some((pf) => localLanIps.has(pf.targetIp?.trim() || ''))) {
        return true;
      }
      return false;
    })
    .sort((a, b) => {
      const oa = EDGE_ROLE_ORDER[a.edgeRole || ''] ?? 9;
      const ob = EDGE_ROLE_ORDER[b.edgeRole || ''] ?? 9;
      if (oa !== ob) return oa - ob;
      return (a.name || a.id).localeCompare(b.name || b.id);
    });
  const localBorderFleetIds = new Set(localBorderFleetNodes.map((s) => s.id));

  const hostedEdge = state?.hostedEdge?.enabled ? state.hostedEdge : undefined;
  const hostedEdgeHostname = hostedEdge?.hostname?.trim() || `${localHostName}-edge`;
  const hostedEdgeAlreadyInFleet =
    Boolean(hostedEdge) &&
    localBorderFleetNodes.some(
      (s) =>
        s.id.toLowerCase() === hostedEdgeHostname.toLowerCase() ||
        (s.name || '').toLowerCase() === hostedEdgeHostname.toLowerCase(),
    );
  const hasBorderEdgeUkis =
    localBorderFleetNodes.length > 0 || (Boolean(hostedEdge) && !hostedEdgeAlreadyInFleet);

  const hasFirewall = state?.capabilities?.firewallEnabled !== false;
  const localKind: TopologyCanvasNode['kind'] = hasFirewall
    ? 'edge-ngfw'
    : state?.capabilities?.nasEnabled
      ? 'nas'
      : state?.capabilities?.k3sEnabled
        ? 'k3s-node'
        : 'generic-host';

  for (const ifc of enabledIfaces) {
    const dev = ifc.device || ifc.name;
    const probeNic = fabric?.local?.nics.find((n) => n.device === dev || n.name === ifc.name);
    localPorts.push({
      id: dev,
      name: `${ifc.name} (${dev})`,
      kind: ifc.role === 'wan' || ifc.role === 'wan-delegated' ? 'wan-uplink' : 'physical-nic',
      speedMbps: probeNic?.speedMbps || undefined,
      mtu: ifc.mtu || probeNic?.mtu || 1500,
      vlanIds: [],
      subnetCidr: ifc.ipv4Address || undefined,
      planned: false,
    });
  }
  for (const nic of fabric?.local?.nics ?? []) {
    if (isEphemeralVirtualNic(nic.device)) continue;
    if (!localPorts.some((p) => p.id === nic.device)) {
      localPorts.push({
        id: nic.device,
        name: nic.device,
        kind: nic.device.startsWith('wg') || nic.device === 'tailscale0' ? 'tunnel' : 'physical-nic',
        speedMbps: nic.speedMbps || undefined,
        mtu: nic.mtu || undefined,
        vlanIds: [],
        subnetCidr: nic.ipv4Addresses?.[0],
        planned: false,
      });
    }
  }
  if (localPorts.length === 0) {
    localPorts.push({ id: 'eth0', name: 'eth0', kind: 'physical-nic', vlanIds: [], planned: false });
  }

  upsertDiscoveredNode({
    id: localHostId,
    kind: localKind,
    label: localHostName,
    hostRef: localHostName,
    datacenter: localDc,
    netboxSourceId: localSourceId,
    layer: 'physical',
    managed: true,
    position: { x: hasBorderEdgeUkis ? 700 : 380, y: 120 },
    ports: localPorts,
    metadata: {
      role: localKind,
      domain: state?.system?.domain || 'axonwall.local',
      dcColor: localDcColor,
      isLocalDc: true,
      primaryIp: primaryLanIf?.ipv4Address?.split('/')[0],
      ...(hasBorderEdgeUkis ? { tierRole: 'core-appliance', isBorderEdge: false } : {}),
    },
  });

  // Peer Axonwall Hosts (same-site HA peer + remote DC anchors)
  const peerNodesById = new Map<string, TopologyCanvasNode>();
  const peers = state?.topology?.peers ?? [];
  peers.forEach((peer, peerIdx) => {
    const peerProbe = fabric?.peers.find((pp) => pp.peerId === peer.id);
    const matchedNb = findNbSourceForDc(peer.site);
    const peerDc = canonicalDcLabel(peer.site || matchedNb?.datacenter || localDc);
    const isPeerLocalDc = peerDc.toLowerCase() === localDc.toLowerCase();
    const peerDcColor =
      matchedNb?.color ||
      (isPeerLocalDc ? localDcColor : DEFAULT_DC_PALETTE[(peerIdx + 1) % DEFAULT_DC_PALETTE.length]!);

    const ports: TopologyPortSpec[] = (peerProbe?.nics ?? [])
      .filter((n) => !isEphemeralVirtualNic(n.device))
      .map((n) => ({
        id: n.device,
        name: n.device,
        kind: n.device.startsWith('wg') || n.device === 'tailscale0' ? 'tunnel' : 'physical-nic',
        speedMbps: n.speedMbps || undefined,
        mtu: n.mtu || undefined,
        vlanIds: [],
        subnetCidr: n.ipv4Addresses?.[0],
        planned: false,
      }));
    if (ports.length === 0) {
      ports.push({ id: 'eth0', name: 'eth0', kind: 'physical-nic', vlanIds: [], planned: !peerProbe?.reachable });
    }
    const kindMap: Record<string, TopologyCanvasNode['kind']> = {
      'edge-ngfw': 'edge-ngfw',
      'k3s-storage': 'k3s-node',
      vault: 'vault',
      nas: 'nas',
      satellite: 'satellite',
      generic: 'generic-host',
    };
    const peerNodeId = slugId('peer', peer.id);
    const primaryLanPort = ports.find((p) => p.id === 'br-lan' || p.id === 'eth0' || p.id === 'enp2s0');
    const peerNode: TopologyCanvasNode = {
      id: peerNodeId,
      kind: kindMap[peer.role] || 'generic-host',
      label: peer.name,
      hostRef: peer.id,
      datacenter: peerDc,
      netboxSourceId: matchedNb?.id || (isPeerLocalDc ? localSourceId : undefined),
      layer: 'physical',
      managed: true,
      position: { x: hasBorderEdgeUkis ? 700 : 1020, y: 280 },
      ports,
      metadata: {
        apiUrl: peer.apiUrl,
        role: peer.role,
        site: peer.site,
        rack: peer.rack,
        peerId: peer.id,
        dcColor: peerDcColor,
        ...(isPeerLocalDc ? { isLocalDc: true } : {}),
        ...(primaryLanPort?.subnetCidr ? { primaryIp: primaryLanPort.subnetCidr.split('/')[0] } : {}),
        ...(peer.role === 'edge-ngfw' && (isPeerLocalDc ? hasBorderEdgeUkis : Boolean(peerProbe?.vms?.some((v) => /edge-ngfw/i.test(v.name))))
          ? { tierRole: 'core-appliance', isBorderEdge: false }
          : {}),
      },
    };
    upsertDiscoveredNode(peerNode);
    peerNodesById.set(peer.id, nodeMap.get(peerNodeId) || peerNode);

    // Hydrate remote DC peer's live VMs, Containers, and K3s cluster
    if (!isPeerLocalDc && peerProbe?.reachable) {
      for (const vm of peerProbe.vms ?? []) {
        const nid = slugId(`vm-${peer.id}`, String(vm.vmid));
        upsertDiscoveredNode({
          id: nid,
          kind: /edge-ngfw/i.test(vm.name) ? 'edge-ngfw' : 'kvm-vm',
          label: `VM ${vm.vmid}: ${vm.name}`,
          hostRef: String(vm.vmid),
          datacenter: peerDc,
          netboxSourceId: matchedNb?.id,
          layer: /edge-ngfw/i.test(vm.name) ? 'physical' : 'virt',
          managed: true,
          position: { x: 1330, y: 520 },
          ports: [{ id: 'virtio0', name: 'virtio0', kind: 'virtual-nic', vlanIds: [], planned: false }],
          metadata: {
            dcColor: peerDcColor,
            vmid: vm.vmid,
            status: vm.status,
            peerHost: peer.name,
            ...(/edge-ngfw/i.test(vm.name) ? { isBorderEdge: true, tierRole: 'border-edge', edgePlacement: 'hosted' } : {}),
          },
        });
        const peerAnchor = nodeMap.get(peerNodeId);
        if (peerAnchor && !/edge-ngfw/i.test(vm.name)) {
          const br = peerAnchor.ports.find((p) => p.id === 'br-lan' || p.id === 'eth0')?.id || peerAnchor.ports[0]!.id;
          upsertCable({
            id: `auto-vm-${peer.id}-${vm.vmid}`,
            sourceNodeId: peerNodeId,
            sourcePortId: br,
            targetNodeId: nid,
            targetPortId: 'virtio0',
            layer: 'virt',
            medium: 'rj45-cat6a',
            status: 'virtual',
            vlanIds: [],
            sourceDcId: matchedNb?.id,
            targetDcId: matchedNb?.id,
          });
        }
      }

      for (const ct of peerProbe.containers ?? []) {
        const nid = slugId(`ct-${peer.id}`, String(ct.ctid));
        upsertDiscoveredNode({
          id: nid,
          kind: 'lxc-container',
          label: `LXC ${ct.ctid}: ${ct.name}`,
          hostRef: String(ct.ctid),
          datacenter: peerDc,
          netboxSourceId: matchedNb?.id,
          layer: 'virt',
          managed: true,
          position: { x: 1330, y: 660 },
          ports: [{ id: 'eth0', name: 'eth0', kind: 'virtual-nic', vlanIds: [], subnetCidr: ct.ipAddress, planned: false }],
          metadata: { dcColor: peerDcColor, ctid: ct.ctid, status: ct.status, peerHost: peer.name },
        });
      }

      if (peerProbe.k3s?.available) {
        hydrateK3sCluster({
          k3s: peerProbe.k3s,
          prefix: peer.id,
          hostNodeId: peerNodeId,
          hostNodeLabel: peer.name,
          dcLabel: peerDc,
          dcColor: peerDcColor,
          dcSourceId: matchedNb?.id,
          isLocalDc: false,
          nodeMap,
          upsertDiscoveredNode,
          upsertCable,
        });
      }
    }
  });

  // Fleet Satellites & Border Edge UKIs
  const borderEdgeEndpoints: Array<{
    nodeId: string;
    label: string;
    wanPortId: string;
    lanPortId: string;
    edgeRole?: string;
    lanAddress?: string;
    wanAddress?: string;
    vrrpVips?: string[];
  }> = [];

  for (const sat of fleetNodes) {
    const satId = slugId('sat', sat.id);
    const isLocalBorder = localBorderFleetIds.has(sat.id);
    const wanPortId = sat.wanInterface || 'eth1';
    const lanPortId = sat.lanInterface || 'eth0';
    const ports: TopologyPortSpec[] = [
      {
        id: wanPortId,
        name: wanPortId,
        kind: 'wan-uplink',
        vlanIds: [],
        subnetCidr: sat.wanAddress || undefined,
        planned: false,
      },
    ];
    if (isLocalBorder || sat.lanInterface || sat.lanAddress) {
      if (!ports.some((p) => p.id === lanPortId)) {
        ports.push({
          id: lanPortId,
          name: lanPortId,
          kind: 'physical-nic',
          vlanIds: [],
          subnetCidr: sat.lanAddress || undefined,
          planned: false,
        });
      }
    }
    if (sat.syncInterface && !ports.some((p) => p.id === sat.syncInterface)) {
      ports.push({
        id: sat.syncInterface,
        name: sat.syncInterface,
        kind: 'physical-nic',
        vlanIds: [],
        subnetCidr: sat.syncAddress || undefined,
        planned: false,
      });
    }
    if ((!isLocalBorder || sat.wireguard?.tunnelIp || sat.wireguard?.connected) && !ports.some((p) => p.id === 'wg0')) {
      ports.push({
        id: 'wg0',
        name: 'wg0',
        kind: 'tunnel',
        vlanIds: [],
        subnetCidr: sat.wireguard?.tunnelIp,
        planned: false,
      });
    }
    upsertDiscoveredNode({
      id: satId,
      kind: sat.role === 'edge-ngfw' ? 'edge-ngfw' : 'satellite',
      label: sat.name || sat.id,
      hostRef: sat.id,
      datacenter: localDc,
      netboxSourceId: localSourceId,
      layer: 'physical',
      managed: true,
      position: { x: isLocalBorder ? 380 : 1020, y: 120 },
      ports,
      metadata: {
        dcColor: localDcColor,
        isLocalDc: true,
        fleetId: sat.id,
        role: sat.role,
        status: sat.status,
        ip: sat.ip,
        edgeRole: sat.edgeRole,
        edgePlacement: sat.edgePlacement,
        wanAddress: sat.wanAddress,
        lanAddress: sat.lanAddress,
        vrrpVips: sat.vrrp?.virtualIps,
        primaryIp: sat.lanAddress || sat.wanAddress || sat.ip,
        ...(isLocalBorder ? { isBorderEdge: true, tierRole: 'border-edge' } : {}),
      },
    });
    if (isLocalBorder) {
      borderEdgeEndpoints.push({
        nodeId: satId,
        label: sat.name || sat.id,
        wanPortId,
        lanPortId,
        edgeRole: sat.edgeRole,
        lanAddress: sat.lanAddress,
        wanAddress: sat.wanAddress,
        vrrpVips: sat.vrrp?.virtualIps,
      });
    }
  }

  // Hosted Edge UKI VM (local host)
  if (hostedEdge && !hostedEdgeAlreadyInFleet) {
    const edgeNodeId = slugId('edge', hostedEdgeHostname);
    const edgeWanPortId = hostedEdge.wan?.bridgeName || hostedEdge.wan?.hostDevice || 'br-wan';
    const edgeLanPortId = hostedEdge.lan?.bridgeName || 'br-lan';
    upsertDiscoveredNode({
      id: edgeNodeId,
      kind: 'edge-ngfw',
      label: hostedEdgeHostname,
      hostRef: hostedEdgeHostname,
      datacenter: localDc,
      netboxSourceId: localSourceId,
      layer: 'physical',
      managed: true,
      position: { x: 380, y: 120 },
      ports: [
        {
          id: edgeWanPortId,
          name: edgeWanPortId,
          kind: 'wan-uplink',
          vlanIds: [],
          subnetCidr: hostedEdge.wan?.ipv4Address || undefined,
          planned: false,
        },
        {
          id: edgeLanPortId,
          name: edgeLanPortId,
          kind: 'physical-nic',
          vlanIds: [],
          subnetCidr: hostedEdge.lan?.edgeAddress || undefined,
          planned: false,
        },
      ],
      metadata: {
        dcColor: localDcColor,
        isLocalDc: true,
        role: 'edge-ngfw',
        edgePlacement: 'hosted',
        edgeRole: hostedEdge.ha?.role === 'standby' ? 'standby' : 'primary',
        isBorderEdge: true,
        tierRole: 'border-edge',
        lanAddress: hostedEdge.lan?.edgeAddress,
        wanAddress: hostedEdge.wan?.ipv4Address,
        primaryIp: hostedEdge.lan?.edgeAddress || hostedEdge.wan?.ipv4Address,
      },
    });
    borderEdgeEndpoints.unshift({
      nodeId: edgeNodeId,
      label: hostedEdgeHostname,
      wanPortId: edgeWanPortId,
      lanPortId: edgeLanPortId,
      edgeRole: hostedEdge.ha?.role === 'standby' ? 'standby' : 'primary',
      lanAddress: hostedEdge.lan?.edgeAddress,
      wanAddress: hostedEdge.wan?.ipv4Address,
    });
  }

  // WAN Uplink circuit(s)
  if (borderEdgeEndpoints.length > 0) {
    const primaryWanIf = wanInterfaces[0];
    const wanPortId = primaryWanIf?.name || 'wan';
    const wanId = slugId('wan', wanPortId);
    const primaryEdge = borderEdgeEndpoints[0]!;
    upsertDiscoveredNode({
      id: wanId,
      kind: 'wan',
      label: `WAN Uplink (${wanPortId})`,
      hostRef: wanPortId,
      datacenter: localDc,
      netboxSourceId: localSourceId,
      layer: 'physical',
      managed: false,
      position: { x: 40, y: 120 },
      ports: [{ id: wanPortId, name: wanPortId, kind: 'wan-uplink', vlanIds: [], planned: false }],
      metadata: {
        dcColor: localDcColor,
        isLocalDc: true,
        type: primaryWanIf?.type || 'uplink',
        subnet: primaryEdge.wanAddress || primaryWanIf?.ipv4Address,
      },
    });

    const localLanPortId = primaryLanIf?.device || primaryLanIf?.name || localPorts[0]!.id;
    const haPeerIp = state?.ha?.enabled ? (state.ha.peerAddress || state.ha.peerIp || '').split('/')[0]?.trim() : '';
    const haSyncIf = state?.ha?.enabled ? state.ha.syncInterface?.trim() : '';

    const haPeerNode = state?.ha?.enabled
      ? Array.from(peerNodesById.values()).find((pn) => {
          if (haPeerIp && pn.ports.some((p) => p.subnetCidr?.split('/')[0]?.trim() === haPeerIp)) return true;
          if (haPeerIp && typeof pn.metadata?.apiUrl === 'string' && pn.metadata.apiUrl.includes(haPeerIp)) return true;
          if (primaryLanIf?.ipv4Address && pn.ports.some((p) => sameIpv4Subnet(p.subnetCidr, primaryLanIf.ipv4Address))) return true;
          return false;
        }) ||
        Array.from(peerNodesById.values()).find(
          (pn) =>
            pn.kind === 'edge-ngfw' &&
            pn.metadata?.role === 'edge-ngfw' &&
            ((pn.datacenter || '').toLowerCase() === localDc.toLowerCase() ||
              (!localNbSrc &&
                Array.from(peerNodesById.values()).filter((p) => p.kind === 'edge-ngfw').length === 1)),
        )
      : undefined;

    for (const edge of borderEdgeEndpoints) {
      const isBreakGlass = edge.edgeRole === 'break-glass';
      const vipLabel = edge.vrrpVips?.[0] ? ` (VIP ${edge.vrrpVips[0].split('/')[0]})` : '';
      const roleTag = edge.edgeRole ? ` [${edge.edgeRole}]` : '';
      upsertCable({
        id: `auto-wan-${edge.nodeId}`,
        sourceNodeId: wanId,
        sourcePortId: wanPortId,
        targetNodeId: edge.nodeId,
        targetPortId: edge.wanPortId,
        layer: 'physical',
        medium: 'fiber-os2',
        status: isBreakGlass ? 'planned' : 'installed',
        cableLabel: `ISP ${wanPortId}${roleTag}${edge.edgeRole === 'primary' ? vipLabel : ''}`,
        vlanIds: [],
        sourceDcId: localSourceId,
        targetDcId: localSourceId,
      });

      const targetLanPort =
        (edge.lanAddress && localPorts.find((p) => sameIpv4Subnet(p.subnetCidr, edge.lanAddress))?.id) ||
        localLanPortId;
      upsertCable({
        id: `auto-edge-lan-${edge.nodeId}-${localHostId}`,
        sourceNodeId: edge.nodeId,
        sourcePortId: edge.lanPortId,
        targetNodeId: localHostId,
        targetPortId: targetLanPort,
        layer: 'physical',
        medium: 'rj45-cat6a',
        status: isBreakGlass ? 'planned' : 'installed',
        cableLabel: `LAN Transit (${edge.label} → ${localHostName})`,
        vlanIds: [],
        sourceDcId: localSourceId,
        targetDcId: localSourceId,
      });

      if (haPeerNode && !isBreakGlass) {
        const peerLanPort =
          (edge.lanAddress && haPeerNode.ports.find((p) => sameIpv4Subnet(p.subnetCidr, edge.lanAddress))?.id) ||
          haPeerNode.ports.find((p) => p.id === targetLanPort)?.id ||
          haPeerNode.ports[0]?.id ||
          'eth0';
        upsertCable({
          id: `auto-edge-lan-${edge.nodeId}-${haPeerNode.id}`,
          sourceNodeId: edge.nodeId,
          sourcePortId: edge.lanPortId,
          targetNodeId: haPeerNode.id,
          targetPortId: peerLanPort,
          layer: 'physical',
          medium: 'rj45-cat6a',
          status: 'installed',
          cableLabel: `LAN Transit (${edge.label} → ${haPeerNode.label})`,
          vlanIds: [],
          sourceDcId: localSourceId,
          targetDcId: localSourceId,
        });
      }
    }

    if (haPeerNode && haSyncIf) {
      const peerSyncPort =
        (haPeerIp && haPeerNode.ports.find((p) => ipInIpv4Cidr(haPeerIp, p.subnetCidr))?.id) ||
        haPeerNode.ports.find((p) => p.id === haSyncIf)?.id ||
        haSyncIf;
      if (!haPeerNode.ports.some((p) => p.id === peerSyncPort)) {
        haPeerNode.ports = [
          ...haPeerNode.ports,
          { id: peerSyncPort, name: peerSyncPort, kind: 'physical-nic', vlanIds: [], subnetCidr: haPeerIp, planned: false },
        ];
        nodeMap.set(haPeerNode.id, haPeerNode);
      }
      upsertCable({
        id: `auto-ha-sync-${localHostId}-${haPeerNode.id}`,
        sourceNodeId: localHostId,
        sourcePortId: haSyncIf,
        targetNodeId: haPeerNode.id,
        targetPortId: peerSyncPort,
        layer: 'physical',
        medium: 'sfp-dac',
        status: 'installed',
        cableLabel: `HA Sync (${haSyncIf})`,
        color: '#f59e0b',
        vlanIds: [],
        sourceDcId: localSourceId,
        targetDcId: localSourceId,
      });
    }
  } else if (wanInterfaces.length > 0) {
    wanInterfaces.forEach((wanIf, idx) => {
      const wanId = slugId('wan', wanIf.name || `wan-${idx}`);
      const dev = wanIf.device || wanIf.name;
      upsertDiscoveredNode({
        id: wanId,
        kind: 'wan',
        label: `WAN Uplink (${wanIf.name})`,
        hostRef: wanIf.name,
        datacenter: localDc,
        netboxSourceId: localSourceId,
        layer: 'physical',
        managed: false,
        position: { x: 40, y: 80 + idx * 160 },
        ports: [{ id: wanIf.name, name: wanIf.name, kind: 'wan-uplink', vlanIds: [], planned: false }],
        metadata: { dcColor: localDcColor, isLocalDc: true, type: wanIf.type, subnet: wanIf.ipv4Address },
      });
      upsertCable({
        id: `auto-wan-${wanIf.name}`,
        sourceNodeId: wanId,
        sourcePortId: wanIf.name,
        targetNodeId: localHostId,
        targetPortId: dev,
        layer: 'physical',
        medium: 'fiber-os2',
        status: 'installed',
        cableLabel: `ISP ${wanIf.name}`,
        vlanIds: [],
        sourceDcId: localSourceId,
        targetDcId: localSourceId,
      });
    });
  }

  // Local VLANs & WireGuard Overlays
  for (const vlan of state?.vlans ?? []) {
    const vlanNodeId = slugId('vlan', String(vlan.tag));
    const vlanIf = vlan.vlanInterface || `${vlan.parentInterface}.${vlan.tag}`;
    upsertDiscoveredNode({
      id: vlanNodeId,
      kind: 'vlan',
      label: `VLAN ${vlan.tag} (${vlan.description || vlanIf})`,
      hostRef: vlanIf,
      datacenter: localDc,
      netboxSourceId: localSourceId,
      layer: 'l2-l3',
      managed: true,
      position: { x: 700, y: 100 },
      ports: [{ id: vlanIf, name: vlanIf, kind: 'vlan-if', vlanIds: [vlan.tag], planned: false }],
      metadata: { dcColor: localDcColor, isLocalDc: true, vlanTag: vlan.tag, parentInterface: vlan.parentInterface },
    });
    upsertCable({
      id: `auto-vlan-${vlan.tag}`,
      sourceNodeId: localHostId,
      sourcePortId: vlan.parentInterface,
      targetNodeId: vlanNodeId,
      targetPortId: vlanIf,
      layer: 'l2-l3',
      medium: 'vlan-trunk',
      status: 'virtual',
      cableLabel: `802.1Q ${vlan.tag}`,
      vlanIds: [vlan.tag],
      sourceDcId: localSourceId,
      targetDcId: localSourceId,
    });
  }

  if (state?.wireguard?.enabled) {
    const wgId = 'vpn-wireguard';
    upsertDiscoveredNode({
      id: wgId,
      kind: 'vpn-overlay',
      label: `WireGuard :${state.wireguard.listenPort}`,
      hostRef: 'wg0',
      datacenter: localDc,
      netboxSourceId: localSourceId,
      layer: 'vpn',
      managed: true,
      position: { x: 700, y: 280 },
      ports: [{ id: 'wg0', name: 'wg0', kind: 'tunnel', vlanIds: [], subnetCidr: state.wireguard.address, planned: false }],
      metadata: {
        dcColor: localDcColor,
        isLocalDc: true,
        listenPort: state.wireguard.listenPort,
        peersCount: state.wireguard.peers?.length ?? 0,
      },
    });
    upsertCable({
      id: 'auto-wg-local',
      sourceNodeId: localHostId,
      sourcePortId: localPorts[0]!.id,
      targetNodeId: wgId,
      targetPortId: 'wg0',
      layer: 'vpn',
      medium: 'wireguard',
      status: 'virtual',
      cableLabel: 'WG Overlay',
      vlanIds: [],
      sourceDcId: localSourceId,
      targetDcId: localSourceId,
    });
  }

  // LibreNMS Discovered Switches/Devices
  if (fabric?.librenms?.available) {
    for (const dev of fabric.librenms.devices) {
      const hostName = dev.sysName || dev.hostname;
      if (!hostName || hostName === localHostName) continue;
      const matchedNode = Array.from(nodeMap.values()).find(
        (n) =>
          n.label.toLowerCase() === hostName.toLowerCase() ||
          (n.hostRef && n.hostRef.toLowerCase() === hostName.toLowerCase()),
      );
      if (matchedNode) continue;

      const devPorts: TopologyPortSpec[] = fabric.librenms.ports
        .filter((p) => (p.deviceHost || '').toLowerCase() === dev.hostname.toLowerCase())
        .slice(0, 8)
        .map((p) => ({
          id: p.ifName,
          name: p.ifName,
          kind: 'switch-port',
          speedMbps: p.ifSpeedBps ? Math.round(p.ifSpeedBps / 1_000_000) : undefined,
          mtu: p.ifMtu || undefined,
          vlanIds: p.ifVlan ? [Number.parseInt(p.ifVlan, 10)].filter((v) => Number.isFinite(v) && v >= 1) : [],
          planned: false,
        }));
      upsertDiscoveredNode({
        id: slugId('lnms-sw', hostName),
        kind: 'switch',
        label: hostName,
        hostRef: dev.hostname,
        datacenter: localDc,
        netboxSourceId: localSourceId,
        layer: 'physical',
        managed: false,
        position: { x: 700, y: 420 },
        ports: devPorts.length > 0 ? devPorts : [{ id: 'mgmt', name: 'mgmt', kind: 'switch-port', vlanIds: [], planned: false }],
        metadata: { dcColor: localDcColor, isLocalDc: true, os: dev.os, hardware: dev.hardware, ip: dev.ip, source: 'librenms' },
      });
    }
  }

  // Local Kubernetes Cluster
  if (fabric?.local?.k3s) {
    hydrateK3sCluster({
      k3s: fabric.local.k3s,
      prefix: '',
      hostNodeId: localHostId,
      hostNodeLabel: localHostName,
      dcLabel: localDc,
      dcColor: localDcColor,
      dcSourceId: localSourceId,
      isLocalDc: true,
      nodeMap,
      upsertDiscoveredNode,
      upsertCable,
    });
  }

  // Local KVM VMs & LXC Containers
  for (const vm of fabric?.local?.vms ?? []) {
    if (hostedEdge && (vm.name.toLowerCase() === hostedEdgeHostname.toLowerCase() || /edge-ngfw/i.test(vm.name))) {
      continue;
    }
    const nid = slugId('vm', String(vm.vmid));
    upsertDiscoveredNode({
      id: nid,
      kind: 'kvm-vm',
      label: `VM ${vm.vmid}: ${vm.name}`,
      hostRef: String(vm.vmid),
      datacenter: localDc,
      netboxSourceId: localSourceId,
      layer: 'virt',
      managed: true,
      position: { x: 1330, y: 520 },
      ports: [{ id: 'virtio0', name: 'virtio0', kind: 'virtual-nic', vlanIds: [], planned: false }],
      metadata: { dcColor: localDcColor, isLocalDc: true, vmid: vm.vmid, status: vm.status },
    });
  }
  for (const ct of fabric?.local?.containers ?? []) {
    const nid = slugId('ct', String(ct.ctid));
    upsertDiscoveredNode({
      id: nid,
      kind: 'lxc-container',
      label: `LXC ${ct.ctid}: ${ct.name}`,
      hostRef: String(ct.ctid),
      datacenter: localDc,
      netboxSourceId: localSourceId,
      layer: 'virt',
      managed: true,
      position: { x: 1330, y: 660 },
      ports: [{ id: 'eth0', name: 'eth0', kind: 'virtual-nic', vlanIds: [], subnetCidr: ct.ipAddress, planned: false }],
      metadata: { dcColor: localDcColor, isLocalDc: true, ctid: ct.ctid, status: ct.status },
    });
  }

  // Merge Multi-DC NetBox inventories with strict same-DC deduplication
  if (multiDcInventories && multiDcInventories.length > 0) {
    multiDcInventories.forEach((inv, dcIdx) => {
      const dcLabel = canonicalDcLabel(inv.datacenter);
      const isLocal = dcLabel.toLowerCase() === localDc.toLowerCase();
      const color = inv.color || DEFAULT_DC_PALETTE[dcIdx % DEFAULT_DC_PALETTE.length]!;
      const resolvedByDevName = new Map<string, TopologyCanvasNode>();

      const resolveOrCreateNbNode = (
        devName: string,
        devMeta?: MultiDcNetBoxInventoryInput['devices'][number],
      ): TopologyCanvasNode => {
        const key = devName.trim().toLowerCase();
        const cached = resolvedByDevName.get(key);
        if (cached) return cached;

        const mappedKind = mapNetBoxRoleToKind(devMeta?.role, devName);
        const existingMatch = Array.from(nodeMap.values()).find((n) => {
          if ((n.datacenter || '').toLowerCase() !== dcLabel.toLowerCase()) return false;
          if ((n.hostRef || '').toLowerCase() === key || stripK3sPrefix(n.label) === key) return true;
          if (mappedKind === 'wan' && n.kind === 'wan') return true;
          if (
            mappedKind === 'edge-ngfw' &&
            n.kind === 'edge-ngfw' &&
            n.metadata?.isBorderEdge === true &&
            /edge-ngfw/i.test(n.label) &&
            /edge|uki/i.test(`${devMeta?.role || ''} ${devMeta?.comments || ''}`)
          ) {
            return true;
          }
          return false;
        });

        const nbPorts: TopologyPortSpec[] = (inv.interfaces ?? [])
          .filter((i) => i.deviceName.toLowerCase() === key)
          .map((i) => ({
            id: i.name,
            name: i.name,
            kind: i.name.startsWith('wg') || i.name === 'tailscale0'
              ? ('tunnel' as const)
              : i.type?.toLowerCase().includes('sfp')
                ? ('sfp' as const)
                : ('physical-nic' as const),
            mtu: i.mtu || undefined,
            vlanIds: [],
            planned: false,
          }));

        const metaText = `${devMeta?.role || ''} ${devMeta?.deviceType || ''} ${devMeta?.comments || ''}`;
        const isBorderEdge = /(edge[-_\s]?uki|hosted edge|dedicated edge)/i.test(metaText);
        const isCoreAppliance = !isBorderEdge && /(core[-_\s]?firewall|axonwall[-_\s]?appliance)/i.test(metaText);

        if (existingMatch) {
          const merged: TopologyCanvasNode = {
            ...existingMatch,
            label: existingMatch.kind === 'edge-ngfw' && /edge-ngfw/i.test(existingMatch.label) ? devName : existingMatch.label,
            hostRef: existingMatch.hostRef || devName,
            datacenter: dcLabel,
            netboxSourceId: inv.sourceId,
            ports: mergePorts(existingMatch.ports ?? [], nbPorts),
            metadata: {
              ...(existingMatch.metadata ?? {}),
              dcColor: color,
              netboxSourceName: inv.name,
              ...(isLocal ? { isLocalDc: true } : {}),
              ...(isBorderEdge ? { isBorderEdge: true, tierRole: 'border-edge' } : {}),
              ...(isCoreAppliance && existingMatch.metadata?.isBorderEdge !== true
                ? { isBorderEdge: false, tierRole: 'core-appliance' }
                : {}),
              ...(devMeta?.id ? { netboxDeviceId: devMeta.id } : {}),
              ...(devMeta?.role ? { netboxRole: devMeta.role } : {}),
              ...(devMeta?.site ? { netboxSite: devMeta.site } : {}),
              ...(devMeta?.rack ? { netboxRack: devMeta.rack } : {}),
              ...(devMeta?.primaryIp ? { primaryIp: devMeta.primaryIp.split('/')[0] } : {}),
            },
          };
          nodeMap.set(existingMatch.id, merged);
          resolvedByDevName.set(key, merged);
          return merged;
        }

        const id = `dc-${slugId('', inv.sourceId).slice(1)}-${slugId('', devName).slice(1)}`;
        const created: TopologyCanvasNode = {
          id,
          kind: mappedKind,
          label: devName,
          hostRef: devName,
          datacenter: dcLabel,
          netboxSourceId: inv.sourceId,
          layer: 'physical',
          managed: false,
          position: { x: dcIdx * 900 + 80, y: 120 },
          ports: nbPorts.length > 0 ? nbPorts : [{ id: 'eth0', name: 'eth0', kind: 'physical-nic', vlanIds: [], planned: true }],
          metadata: {
            dcColor: color,
            netboxSourceName: inv.name,
            ...(isLocal ? { isLocalDc: true } : {}),
            ...(isBorderEdge ? { isBorderEdge: true, tierRole: 'border-edge' } : {}),
            ...(isCoreAppliance ? { isBorderEdge: false, tierRole: 'core-appliance' } : {}),
            ...(devMeta?.id ? { netboxDeviceId: devMeta.id } : {}),
            ...(devMeta?.role ? { netboxRole: devMeta.role } : {}),
            ...(devMeta?.site ? { netboxSite: devMeta.site } : {}),
            ...(devMeta?.rack ? { netboxRack: devMeta.rack } : {}),
            ...(devMeta?.primaryIp ? { primaryIp: devMeta.primaryIp.split('/')[0] } : {}),
          },
        };
        nodeMap.set(id, created);
        resolvedByDevName.set(key, created);
        return created;
      };

      for (const dev of inv.devices ?? []) {
        if (!dev.name) continue;
        resolveOrCreateNbNode(dev.name, dev);
      }

      for (const c of inv.cables ?? []) {
        if (!c.aDevice || !c.bDevice) continue;
        const srcNode = resolveOrCreateNbNode(c.aDevice);
        const dstNode = resolveOrCreateNbNode(c.bDevice);
        const srcPort = ensurePort(srcNode, c.aInterface || 'eth0');
        const dstPort = ensurePort(dstNode, c.bInterface || 'eth0');
        const cid = c.id
          ? `dc-${inv.sourceId}-cable-${c.id}`
          : `dc-${inv.sourceId}-cable-${c.aDevice}-${srcPort}-${c.bDevice}-${dstPort}`;
        upsertCable({
          id: cid,
          sourceNodeId: srcNode.id,
          sourcePortId: srcPort,
          targetNodeId: dstNode.id,
          targetPortId: dstPort,
          layer: 'physical',
          medium: mapCableTypeToMedium(c.type),
          status: c.status === 'planned' ? 'planned' : 'installed',
          cableLabel: c.label || `${c.aDevice}:${srcPort} ↔ ${c.bDevice}:${dstPort}`,
          color: c.color || color,
          lengthMeters: c.length || undefined,
          vlanIds: [],
          notes: c.comments,
          interDc: false,
          sourceDcId: inv.sourceId,
          targetDcId: inv.sourceId,
        });
      }
    });
  }

  // Always materialize configured inter-DC links across the unified node map
  for (const link of state?.topology?.interDcLinks ?? []) {
    const findEndpoint = (dcId: string, devName: string): TopologyCanvasNode | undefined => {
      const targetDev = devName.trim().toLowerCase();
      const targetDc = canonicalDcLabel(dcId).toLowerCase();
      return Array.from(nodeMap.values()).find((n) => {
        const dcMatch =
          (n.netboxSourceId || '').toLowerCase() === dcId.toLowerCase() ||
          (n.datacenter || '').toLowerCase() === targetDc;
        if (!dcMatch) return false;
        return (
          n.id === devName ||
          (n.hostRef || '').toLowerCase() === targetDev ||
          n.label.toLowerCase() === targetDev
        );
      });
    };
    const srcNode = findEndpoint(link.sourceDcId, link.sourceDevice);
    const dstNode = findEndpoint(link.targetDcId, link.targetDevice);
    if (!srcNode || !dstNode || srcNode.id === dstNode.id) continue;
    const srcPort = ensurePort(srcNode, link.sourceInterface || 'wg0', 'tunnel');
    const dstPort = ensurePort(dstNode, link.targetInterface || 'wg0', 'tunnel');
    upsertCable({
      id: `interdc-${link.id}`,
      sourceNodeId: srcNode.id,
      sourcePortId: srcPort,
      targetNodeId: dstNode.id,
      targetPortId: dstPort,
      layer: link.medium === 'wireguard' || link.medium === 'ipsec' || link.medium === 'headscale' ? 'vpn' : 'l2-l3',
      medium: link.medium,
      status: link.status,
      cableLabel: link.name,
      color: '#f59e0b',
      vlanIds: [],
      notes: link.notes,
      interDc: true,
      sourceDcId: link.sourceDcId,
      targetDcId: link.targetDcId,
    });
  }

  // Deduplicate cables connecting the exact same pair of endpoints
  const seenEdgeKeys = new Set<string>();
  const dedupedCables: TopologyCableEdge[] = [];
  for (const c of cableMap.values()) {
    if (!nodeMap.has(c.sourceNodeId) || !nodeMap.has(c.targetNodeId)) continue;
    const k = canonicalCableEdgeKey(c);
    if (seenEdgeKeys.has(k)) continue;
    seenEdgeKeys.add(k);
    dedupedCables.push(c);
  }

  const allNodes = Array.from(nodeMap.values());
  const laidOut = autoLayoutTopologyNodes(allNodes).map((n) => ({
    ...n,
    position: savedPositions.get(n.id) ?? n.position,
  }));

  return {
    nodes: laidOut,
    cables: dedupedCables,
  };
}
