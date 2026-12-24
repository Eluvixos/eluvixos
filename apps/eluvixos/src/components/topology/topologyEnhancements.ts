import type { FabricHealthEvaluation, HealthTone } from '@eluvixos/lib/compile/topology';
import type { TopologyCableEdge, TopologyCanvasNode } from '@eluvixos/lib/schemas';
import type { NetFlowTopologyOverlaySnapshot } from '@/server/agent';
import type {
  EdgeLabelMode,
  FocusDepthMode,
  PortDisplayMode,
  TopologyFilterLayer,
  TopologyLodMode,
  TopologyTierVisibility,
  TrafficAnimMode,
} from './types';

export type EdgeColorMode = 'health' | 'heatmap' | 'protocol';
export type TrafficClass = 'https' | 'vpn' | 'k3s' | 'dns' | 'ha' | 'ssh' | 'general';

export interface TopologyViewPrefs {
  lodMode: TopologyLodMode;
  portDisplayMode: PortDisplayMode;
  alwaysShowSpecs: boolean;
  pinLegibility: boolean;
  edgeLabelMode: EdgeLabelMode;
  edgeColorMode: EdgeColorMode;
  trafficAnimMode: TrafficAnimMode;
  focusDepth: FocusDepthMode;
  focusIsolate: boolean;
  densityMode: 'full' | 'infra';
  tierVisibility: TopologyTierVisibility;
  groupK3sByNamespace: boolean;
  expandedNamespaces: string[];
}

export interface SavedViewBookmark {
  id: string;
  name: string;
  builtIn?: boolean;
  dcFilter?: string;
  layerFilter?: TopologyFilterLayer;
  prefs: Partial<TopologyViewPrefs>;
}

const PREFS_STORAGE_KEY = 'axonwall:topology-view:v1';
const BOOKMARKS_STORAGE_KEY = 'axonwall:topology-bookmarks:v1';

export const DEFAULT_VIEW_PREFS: TopologyViewPrefs = {
  lodMode: 'auto',
  portDisplayMode: 'auto',
  alwaysShowSpecs: false,
  pinLegibility: true,
  edgeLabelMode: 'auto',
  edgeColorMode: 'health',
  trafficAnimMode: 'live',
  focusDepth: 'off',
  focusIsolate: false,
  densityMode: 'full',
  tierVisibility: {
    k3sNodes: true,
    k3sNetworking: true,
    k3sWorkloads: true,
    virt: true,
  },
  groupK3sByNamespace: false,
  expandedNamespaces: [],
};

export const BUILT_IN_BOOKMARKS: SavedViewBookmark[] = [
  {
    id: 'builtin-noc-wallboard',
    name: 'NOC Wallboard',
    builtIn: true,
    dcFilter: 'all',
    layerFilter: 'all',
    prefs: {
      lodMode: 'compact',
      portDisplayMode: 'collapsed',
      alwaysShowSpecs: false,
      pinLegibility: true,
      edgeLabelMode: 'active',
      edgeColorMode: 'heatmap',
      trafficAnimMode: 'live',
      densityMode: 'infra',
      groupK3sByNamespace: false,
      tierVisibility: { k3sNodes: false, k3sNetworking: false, k3sWorkloads: false, virt: false },
    },
  },
  {
    id: 'builtin-kaus-k3s-debug',
    name: 'Kaus K3s Debug',
    builtIn: true,
    dcFilter: 'Kaus',
    layerFilter: 'all',
    prefs: {
      lodMode: 'detailed',
      portDisplayMode: 'expanded',
      alwaysShowSpecs: true,
      edgeLabelMode: 'all',
      edgeColorMode: 'health',
      trafficAnimMode: 'live',
      densityMode: 'full',
      groupK3sByNamespace: true,
      tierVisibility: { k3sNodes: true, k3sNetworking: true, k3sWorkloads: true, virt: false },
    },
  },
  {
    id: 'builtin-wan-vpn-paths',
    name: 'WAN & VPN Paths',
    builtIn: true,
    dcFilter: 'all',
    layerFilter: 'vpn',
    prefs: {
      lodMode: 'standard',
      portDisplayMode: 'auto',
      alwaysShowSpecs: true,
      edgeLabelMode: 'all',
      edgeColorMode: 'protocol',
      trafficAnimMode: 'all',
      densityMode: 'full',
      groupK3sByNamespace: false,
      tierVisibility: { k3sNodes: false, k3sNetworking: false, k3sWorkloads: false, virt: false },
    },
  },
];

export function loadViewPrefs(): TopologyViewPrefs {
  if (typeof window === 'undefined') return DEFAULT_VIEW_PREFS;
  try {
    const raw = window.localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return DEFAULT_VIEW_PREFS;
    const parsed = JSON.parse(raw) as Partial<TopologyViewPrefs>;
    return {
      ...DEFAULT_VIEW_PREFS,
      ...parsed,
      tierVisibility: {
        ...DEFAULT_VIEW_PREFS.tierVisibility,
        ...(parsed.tierVisibility ?? {}),
      },
      expandedNamespaces: Array.isArray(parsed.expandedNamespaces) ? parsed.expandedNamespaces : [],
    };
  } catch {
    return DEFAULT_VIEW_PREFS;
  }
}

export function saveViewPrefs(prefs: TopologyViewPrefs): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(prefs));
  } catch {}
}

export function loadCustomBookmarks(): SavedViewBookmark[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.localStorage.getItem(BOOKMARKS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((b) => b && typeof b.id === 'string' && typeof b.name === 'string') : [];
  } catch {
    return [];
  }
}

export function saveCustomBookmarks(bookmarks: SavedViewBookmark[]): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(BOOKMARKS_STORAGE_KEY, JSON.stringify(bookmarks));
  } catch {}
}

/**
 * Utilization percentage (0..100) from rx+tx bps against link speedMbps (default 1000 Mbps if unknown).
 */
export function computeUtilizationPct(rxBps?: number, txBps?: number, speedMbps?: number): number {
  const peak = Math.max(rxBps ?? 0, txBps ?? 0);
  if (peak <= 0) return 0;
  const capacityBps = Math.max(1, speedMbps ?? 1000) * 1_000_000;
  return Math.min(100, (peak / capacityBps) * 100);
}

export function utilizationHeatmapColor(utilPct: number): string {
  if (utilPct >= 85) return '#f43f5e'; // rose-500 (near saturation)
  if (utilPct >= 65) return '#f97316'; // orange-500
  if (utilPct >= 35) return '#f59e0b'; // amber-500
  if (utilPct >= 10) return '#10b981'; // emerald-500
  return '#38bdf8'; // sky-400 (cool / idle)
}

export const TRAFFIC_CLASS_STYLE: Record<TrafficClass, { label: string; color: string; glow: string }> = {
  https: { label: 'HTTPS', color: '#38bdf8', glow: '#7dd3fc' },
  vpn: { label: 'VPN', color: '#a78bfa', glow: '#c4b5fd' },
  k3s: { label: 'K3s', color: '#22d3ee', glow: '#67e8f9' },
  dns: { label: 'DNS', color: '#34d399', glow: '#6ee7b7' },
  ha: { label: 'HA', color: '#fbbf24', glow: '#fde68a' },
  ssh: { label: 'SSH', color: '#fb7185', glow: '#fda4af' },
  general: { label: 'FLOW', color: '#94a3b8', glow: '#cbd5e1' },
};

export function inferEdgeTrafficClass(
  cable: TopologyCableEdge,
  netflow?: NetFlowTopologyOverlaySnapshot,
  srcNode?: TopologyCanvasNode,
  dstNode?: TopologyCanvasNode,
): TrafficClass {
  // Check live NetFlow dominantProtocol for either endpoint port
  if (netflow?.available && netflow.interfaces?.length) {
    const portNames = new Set([cable.sourcePortId.toLowerCase(), cable.targetPortId.toLowerCase()]);
    const match = netflow.interfaces.find((inf) => portNames.has(inf.device.toLowerCase()) && inf.dominantProtocol);
    const p = match?.dominantProtocol?.toLowerCase() ?? '';
    if (p === 'https' || p === 'tls') return 'https';
    if (p === 'vpn' || p === 'wireguard') return 'vpn';
    if (p === 'dns') return 'dns';
    if (p === 'k3s') return 'k3s';
    if (p === 'ssh') return 'ssh';
  }

  const label = (cable.cableLabel || '').toLowerCase();
  if (cable.interDc || cable.layer === 'vpn' || cable.medium === 'wireguard' || cable.medium === 'ipsec' || cable.medium === 'headscale') {
    return 'vpn';
  }
  if (label.includes('ha') || label.includes('sync') || cable.sourcePortId === 'eth2' || cable.targetPortId === 'eth2') {
    return 'ha';
  }
  if (cable.layer === 'k3s' || srcNode?.layer === 'k3s' || dstNode?.layer === 'k3s') {
    if (srcNode?.kind === 'k3s-ingress' || dstNode?.kind === 'k3s-ingress') return 'https';
    return 'k3s';
  }
  if (label.includes('dns') || label.includes(':53')) return 'dns';
  if (label.includes('443') || srcNode?.kind === 'wan' || dstNode?.kind === 'wan') return 'https';
  return 'general';
}

export interface FailureSimulationResult {
  severedNodes: Set<string>;
  severedCables: Set<string>;
  impactedNodes: Set<string>;
  impactedK3sServices: string[];
  impactedDcs: string[];
  haProtectedNodes: Set<string>;
  backupEdges: Set<string>;
}

/**
 * Computes BFS reachability blast radius when simulating severed cables or node outages.
 * Nodes reachable from WAN/root gateways before the failure that lose reachability become
 * `impactedNodes`; nodes that stay reachable via a surviving alternate path are marked `haProtectedNodes`.
 */
export function evaluateFailureSimulation(
  nodes: TopologyCanvasNode[],
  cables: TopologyCableEdge[],
  downNodes: Set<string>,
  downCables: Set<string>,
): FailureSimulationResult {
  const empty: FailureSimulationResult = {
    severedNodes: new Set(downNodes),
    severedCables: new Set(downCables),
    impactedNodes: new Set(),
    impactedK3sServices: [],
    impactedDcs: [],
    haProtectedNodes: new Set(),
    backupEdges: new Set(),
  };
  if (downNodes.size === 0 && downCables.size === 0) return empty;

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const roots = nodes
    .filter((n) => n.kind === 'wan' || (n.kind === 'edge-ngfw' && n.metadata?.isLocalDc === true))
    .map((n) => n.id);
  const effectiveRoots = roots.length > 0 ? roots : nodes.slice(0, 1).map((n) => n.id);

  const bfs = (blockedNodes: Set<string>, blockedCables: Set<string>) => {
    const visited = new Set<string>();
    const usedEdges = new Set<string>();
    const queue: string[] = [];
    for (const r of effectiveRoots) {
      if (blockedNodes.has(r)) continue;
      if (!visited.has(r)) {
        visited.add(r);
        queue.push(r);
      }
    }
    while (queue.length > 0) {
      const cur = queue.shift()!;
      for (const c of cables) {
        if (blockedCables.has(c.id)) continue;
        if (blockedNodes.has(c.sourceNodeId) || blockedNodes.has(c.targetNodeId)) continue;
        const next = c.sourceNodeId === cur ? c.targetNodeId : c.targetNodeId === cur ? c.sourceNodeId : null;
        if (!next) continue;
        if (!visited.has(next)) {
          visited.add(next);
          usedEdges.add(c.id);
          queue.push(next);
        }
      }
    }
    return { visited, usedEdges };
  };

  const baseline = bfs(new Set(), new Set());
  const failed = bfs(downNodes, downCables);

  const impactedNodes = new Set<string>();
  const impactedK3sServices: string[] = [];
  const impactedDcSet = new Set<string>();
  const haProtectedNodes = new Set<string>();
  const backupEdges = new Set<string>();

  for (const nid of baseline.visited) {
    if (downNodes.has(nid)) continue;
    const node = nodeMap.get(nid);
    if (!failed.visited.has(nid)) {
      impactedNodes.add(nid);
      if (node?.kind === 'k3s-service' || node?.kind === 'k3s-ingress') {
        impactedK3sServices.push(node.label);
      }
      if (node?.datacenter) {
        impactedDcSet.add(node.datacenter);
      }
    } else if (!effectiveRoots.includes(nid)) {
      // Check if this surviving node changed its route or sits adjacent to a severed element
      const touchedByFailure = cables.some(
        (c) =>
          (c.sourceNodeId === nid || c.targetNodeId === nid) &&
          (downCables.has(c.id) || downNodes.has(c.sourceNodeId) || downNodes.has(c.targetNodeId)),
      );
      if (touchedByFailure) {
        haProtectedNodes.add(nid);
      }
    }
  }

  for (const eid of failed.usedEdges) {
    if (!baseline.usedEdges.has(eid)) {
      backupEdges.add(eid);
    }
  }

  return {
    severedNodes: new Set(downNodes),
    severedCables: new Set(downCables),
    impactedNodes,
    impactedK3sServices,
    impactedDcs: Array.from(impactedDcSet),
    haProtectedNodes,
    backupEdges,
  };
}

const GROUPABLE_K3S_KINDS = new Set<TopologyCanvasNode['kind']>([
  'k3s-ingress',
  'k3s-crd',
  'k3s-netpol',
  'k3s-service',
  'k3s-workload',
  'k3s-pvc',
]);

/**
 * Collapses K3s workloads/services/ingresses/PVCs into expandable per-(datacenter, namespace)
 * super-nodes while deduplicating rewired edges.
 */
export function applyK3sNamespaceGrouping(
  nodes: TopologyCanvasNode[],
  cables: TopologyCableEdge[],
  health: FabricHealthEvaluation,
  enabled: boolean,
  expandedNamespaces: Set<string>,
): { nodes: TopologyCanvasNode[]; cables: TopologyCableEdge[]; health: FabricHealthEvaluation } {
  if (!enabled) return { nodes, cables, health };

  const groups = new Map<string, TopologyCanvasNode[]>();
  const nodeToGroup = new Map<string, string>();
  const passthroughNodes: TopologyCanvasNode[] = [];

  for (const n of nodes) {
    const ns = typeof n.metadata?.namespace === 'string' && n.metadata.namespace ? n.metadata.namespace : '';
    if (!GROUPABLE_K3S_KINDS.has(n.kind) || !ns) {
      passthroughNodes.push(n);
      continue;
    }
    const dc = n.datacenter || 'default';
    const nsKey = `${dc}:${ns}`;
    if (expandedNamespaces.has(nsKey)) {
      passthroughNodes.push(n);
      continue;
    }
    const list = groups.get(nsKey) ?? [];
    list.push(n);
    groups.set(nsKey, list);
  }

  if (groups.size === 0) return { nodes, cables, health };

  const nextNodeHealth = { ...health.nodeHealth };
  const nextPortHealth = { ...health.portHealth };
  const nextCableHealth = { ...health.cableHealth };
  const groupNodes: TopologyCanvasNode[] = [];

  for (const [nsKey, members] of groups.entries()) {
    const [dc, ns] = nsKey.split(':', 2);
    const groupId = `ns-group-${dc!.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}-${ns!.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}`;
    for (const m of members) nodeToGroup.set(m.id, groupId);

    const avgX = Math.round(members.reduce((acc, m) => acc + m.position.x, 0) / members.length);
    const avgY = Math.round(members.reduce((acc, m) => acc + m.position.y, 0) / members.length);
    let greenCount = 0;
    let redCount = 0;
    let svcCount = 0;
    let wlCount = 0;
    let pvcCount = 0;
    let ingCount = 0;
    for (const m of members) {
      const st = health.nodeHealth[m.id]?.status;
      if (st === 'green') greenCount++;
      if (st === 'red') redCount++;
      if (m.kind === 'k3s-service') svcCount++;
      else if (m.kind === 'k3s-workload') wlCount++;
      else if (m.kind === 'k3s-pvc') pvcCount++;
      else if (m.kind === 'k3s-ingress' || m.kind === 'k3s-crd') ingCount++;
    }
    const aggStatus: HealthTone = redCount > 0 ? 'red' : greenCount > 0 ? 'green' : 'yellow';
    nextNodeHealth[groupId] = {
      status: aggStatus,
      reason: `${members.length} resources (${greenCount} healthy${redCount > 0 ? `, ${redCount} faulty` : ''})`,
    };
    nextPortHealth[`${groupId}:ns`] = nextNodeHealth[groupId]!;

    const memberKinds = [
      ingCount > 0 ? `${ingCount} ing` : '',
      svcCount > 0 ? `${svcCount} svc` : '',
      wlCount > 0 ? `${wlCount} wl` : '',
      pvcCount > 0 ? `${pvcCount} pvc` : '',
    ]
      .filter(Boolean)
      .join(' · ');

    groupNodes.push({
      id: groupId,
      kind: 'k3s-service',
      label: `ns: ${ns}`,
      hostRef: ns,
      datacenter: dc,
      netboxSourceId: members[0]?.netboxSourceId,
      layer: 'k3s',
      managed: true,
      position: { x: avgX, y: avgY },
      ports: [{ id: 'ns', name: `${members.length} res`, kind: 'service', vlanIds: [], planned: false }],
      metadata: {
        dcColor: members[0]?.metadata?.dcColor,
        isNamespaceGroup: true,
        namespaceKey: nsKey,
        namespace: ns,
        memberCount: members.length,
        readySummary: `${greenCount}/${members.length} ready`,
        memberKinds,
      },
    });
  }

  const dedupCables = new Map<string, TopologyCableEdge>();
  for (const c of cables) {
    const newSrc = nodeToGroup.get(c.sourceNodeId) ?? c.sourceNodeId;
    const newDst = nodeToGroup.get(c.targetNodeId) ?? c.targetNodeId;
    if (newSrc === newDst) continue; // collapse internal namespace edges
    const newSrcPort = nodeToGroup.has(c.sourceNodeId) ? 'ns' : c.sourcePortId;
    const newDstPort = nodeToGroup.has(c.targetNodeId) ? 'ns' : c.targetPortId;
    const key = `${newSrc}:${newSrcPort}->${newDst}:${newDstPort}`;
    if (dedupCables.has(key)) continue;
    const newId = nodeToGroup.has(c.sourceNodeId) || nodeToGroup.has(c.targetNodeId) ? `grp-${key}` : c.id;
    const rewired: TopologyCableEdge = {
      ...c,
      id: newId,
      sourceNodeId: newSrc,
      sourcePortId: newSrcPort,
      targetNodeId: newDst,
      targetPortId: newDstPort,
    };
    dedupCables.set(key, rewired);
    if (health.cableHealth[c.id]) {
      nextCableHealth[newId] = health.cableHealth[c.id]!;
    }
  }

  return {
    nodes: [...passthroughNodes, ...groupNodes],
    cables: Array.from(dedupCables.values()),
    health: {
      portHealth: nextPortHealth,
      nodeHealth: nextNodeHealth,
      cableHealth: nextCableHealth,
    },
  };
}
