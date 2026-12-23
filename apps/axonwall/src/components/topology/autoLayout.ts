import type { TopologyCanvasNode } from '@axonwall/lib/schemas';

const TIER_COLUMN: Record<TopologyCanvasNode['kind'], number> = {
  wan: 0,
  'edge-ngfw': 1,
  haproxy: 2,
  'vpn-overlay': 2,
  vip: 2,
  switch: 2,
  'patch-panel': 2,
  vlan: 2,
  'bridge-bond': 2,
  vault: 3,
  nas: 3,
  satellite: 3,
  'generic-host': 3,
  'k3s-node': 3,
  'kvm-vm': 4,
  'lxc-container': 4,
  'k3s-ingress': 4,
  'k3s-crd': 4,
  'k3s-netpol': 4,
  'k3s-service': 5,
  'k3s-workload': 6,
  'k3s-pvc': 6,
};

const MAX_ROWS_PER_SUBCOLUMN = 7;

export interface DcZoneBounds {
  datacenter: string;
  color: string;
  x: number;
  y: number;
  width: number;
  height: number;
  nodeCount: number;
  infraCount: number;
  k3sCount: number;
  vmCount: number;
}

function resolveTierColumn(node: TopologyCanvasNode, hasBorderEdges: boolean): number {
  if (node.kind === 'edge-ngfw') {
    if (node.metadata?.isBorderEdge === true || node.metadata?.tierRole === 'border-edge') {
      return 1;
    }
    if (node.metadata?.tierRole === 'core-appliance' || hasBorderEdges) {
      return 2;
    }
  }
  return TIER_COLUMN[node.kind] ?? 3;
}

function layoutTierGroups(
  grpNodes: TopologyCanvasNode[],
  startX: number,
  startY: number,
  colSpacing: number,
  rowBaseSpacing: number,
  positioned: Map<string, { x: number; y: number }>,
): number {
  const hasBorderEdges = grpNodes.some(
    (n) => n.metadata?.isBorderEdge === true || n.metadata?.tierRole === 'border-edge',
  );
  const columns = new Map<number, TopologyCanvasNode[]>();
  for (const node of grpNodes) {
    const col = resolveTierColumn(node, hasBorderEdges);
    const list = columns.get(col) ?? [];
    list.push(node);
    columns.set(col, list);
  }
  const sortedCols = Array.from(columns.entries()).sort((a, b) => a[0] - b[0]);
  let localColIdx = 0;

  for (const [, colNodes] of sortedCols) {
    // Wrap tall tier columns (e.g. K3s services/workloads/PVCs) into balanced sub-columns.
    const subColCount = Math.max(1, Math.ceil(colNodes.length / MAX_ROWS_PER_SUBCOLUMN));
    for (let sc = 0; sc < subColCount; sc++) {
      const slice = colNodes.slice(sc * MAX_ROWS_PER_SUBCOLUMN, (sc + 1) * MAX_ROWS_PER_SUBCOLUMN);
      let curY = startY;
      for (const node of slice) {
        positioned.set(node.id, { x: startX + localColIdx * colSpacing, y: curY });
        const portCount = Math.max(1, node.ports?.length ?? 1);
        curY += rowBaseSpacing + Math.max(0, portCount - 2) * 26;
      }
      localColIdx++;
    }
  }
  return Math.max(1, localColIdx);
}

/**
 * Deterministic left-to-right tiered fabric layout.
 * When nodes carry `datacenter`, lays out each DC in its own horizontal zone column
 * (local DC first) separated by a wide gutter for clear inter-DC stitching, wrapping
 * tall K3s/workload columns into balanced sub-columns.
 */
export function autoLayoutTopologyNodes(nodes: TopologyCanvasNode[]): TopologyCanvasNode[] {
  const dcNamesRaw = Array.from(
    new Set(nodes.map((n) => n.datacenter).filter((d): d is string => Boolean(d && d.trim()))),
  );

  // Order local DC first, then alphabetically for deterministic placement
  const dcNames = dcNamesRaw.sort((a, b) => {
    const aLocal = nodes.some((n) => n.datacenter === a && n.metadata?.isLocalDc === true);
    const bLocal = nodes.some((n) => n.datacenter === b && n.metadata?.isLocalDc === true);
    if (aLocal !== bLocal) return aLocal ? -1 : 1;
    return a.localeCompare(b);
  });

  if (dcNames.length === 0) {
    const positioned = new Map<string, { x: number; y: number }>();
    layoutTierGroups(nodes, 40, 40, 330, 175, positioned);
    return nodes.map((n) => ({
      ...n,
      position: positioned.get(n.id) ?? n.position,
    }));
  }

  // Multi-DC zone column layout
  const colSpacing = 315;
  const rowBaseSpacing = 172;
  const dcGap = 240;
  const padTop = 108;
  const positioned = new Map<string, { x: number; y: number }>();
  let cursorX = 60;

  const groups: Array<{ key: string; list: TopologyCanvasNode[] }> = dcNames.map((dc) => ({
    key: dc,
    list: nodes.filter((n) => n.datacenter === dc),
  }));
  const unassigned = nodes.filter((n) => !n.datacenter);
  if (unassigned.length > 0) {
    groups.push({ key: '__unassigned__', list: unassigned });
  }

  for (const grp of groups) {
    const colsUsed = layoutTierGroups(grp.list, cursorX, padTop, colSpacing, rowBaseSpacing, positioned);
    const zoneWidth = colsUsed * colSpacing;
    cursorX += zoneWidth + dcGap;
  }

  return nodes.map((n) => ({
    ...n,
    position: positioned.get(n.id) ?? n.position,
  }));
}

/**
 * Computes bounding boxes for rendering translucent Data Center zone frames behind grouped nodes.
 */
export function computeDcZoneBounds(nodes: TopologyCanvasNode[]): DcZoneBounds[] {
  const byDc = new Map<string, TopologyCanvasNode[]>();
  for (const n of nodes) {
    if (!n.datacenter || n.metadata?.isInterDcStub === true) continue;
    const list = byDc.get(n.datacenter) ?? [];
    list.push(n);
    byDc.set(n.datacenter, list);
  }
  const palette = ['#38bdf8', '#a78bfa', '#34d399', '#f59e0b', '#fb7185', '#2dd4bf'];
  const bounds: DcZoneBounds[] = [];
  let idx = 0;
  for (const [dc, list] of byDc.entries()) {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    let infraCount = 0;
    let k3sCount = 0;
    let vmCount = 0;
    for (const n of list) {
      if (n.layer === 'k3s') k3sCount++;
      else if (n.layer === 'virt') vmCount++;
      else infraCount++;
      const estW = 285;
      const estH = 110 + Math.max(1, n.ports?.length ?? 1) * 32;
      minX = Math.min(minX, n.position.x);
      minY = Math.min(minY, n.position.y);
      maxX = Math.max(maxX, n.position.x + estW);
      maxY = Math.max(maxY, n.position.y + estH);
    }
    const firstColor = list.find((n) => typeof n.metadata?.dcColor === 'string')?.metadata?.dcColor as string | undefined;
    bounds.push({
      datacenter: dc,
      color: firstColor || palette[idx % palette.length]!,
      x: minX - 32,
      y: minY - 76,
      width: Math.max(360, maxX - minX + 64),
      height: Math.max(240, maxY - minY + 104),
      nodeCount: list.length,
      infraCount,
      k3sCount,
      vmCount,
    });
    idx++;
  }
  return bounds;
}
