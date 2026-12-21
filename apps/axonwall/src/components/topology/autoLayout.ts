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

export interface DcZoneBounds {
  datacenter: string;
  color: string;
  x: number;
  y: number;
  width: number;
  height: number;
  nodeCount: number;
}

/**
 * Deterministic left-to-right tiered fabric layout.
 * When nodes carry `datacenter`, lays out each DC in its own horizontal zone column
 * separated by a wide gutter for clear inter-DC stitching.
 */
export function autoLayoutTopologyNodes(nodes: TopologyCanvasNode[]): TopologyCanvasNode[] {
  const dcNames = Array.from(
    new Set(nodes.map((n) => n.datacenter).filter((d): d is string => Boolean(d && d.trim()))),
  );

  if (dcNames.length === 0) {
    const columns = new Map<number, TopologyCanvasNode[]>();
    for (const node of nodes) {
      const col = TIER_COLUMN[node.kind] ?? 3;
      const list = columns.get(col) ?? [];
      list.push(node);
      columns.set(col, list);
    }

    const colSpacing = 330;
    const rowBaseSpacing = 175;
    const positioned = new Map<string, { x: number; y: number }>();

    for (const [col, colNodes] of Array.from(columns.entries()).sort((a, b) => a[0] - b[0])) {
      let curY = 40;
      for (const node of colNodes) {
        positioned.set(node.id, { x: 40 + col * colSpacing, y: curY });
        const portCount = Math.max(1, node.ports?.length ?? 1);
        curY += rowBaseSpacing + Math.max(0, portCount - 2) * 26;
      }
    }

    return nodes.map((n) => ({
      ...n,
      position: positioned.get(n.id) ?? n.position,
    }));
  }

  // Multi-DC zone column layout
  const colSpacing = 320;
  const rowBaseSpacing = 180;
  const dcGap = 220;
  const padTop = 95;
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
    const columns = new Map<number, TopologyCanvasNode[]>();
    for (const node of grp.list) {
      const col = TIER_COLUMN[node.kind] ?? 3;
      const list = columns.get(col) ?? [];
      list.push(node);
      columns.set(col, list);
    }
    const sortedCols = Array.from(columns.entries()).sort((a, b) => a[0] - b[0]);
    let localColIdx = 0;
    for (const [, colNodes] of sortedCols) {
      let curY = padTop;
      for (const node of colNodes) {
        positioned.set(node.id, { x: cursorX + localColIdx * colSpacing, y: curY });
        const portCount = Math.max(1, node.ports?.length ?? 1);
        curY += rowBaseSpacing + Math.max(0, portCount - 2) * 26;
      }
      localColIdx++;
    }
    const zoneWidth = Math.max(1, localColIdx) * colSpacing;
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
    if (!n.datacenter) continue;
    const list = byDc.get(n.datacenter) ?? [];
    list.push(n);
    byDc.set(n.datacenter, list);
  }
  const palette = ['#38bdf8', '#10b981', '#a78bfa', '#f59e0b', '#fb7185', '#2dd4bf'];
  const bounds: DcZoneBounds[] = [];
  let idx = 0;
  for (const [dc, list] of byDc.entries()) {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const n of list) {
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
      x: minX - 28,
      y: minY - 62,
      width: Math.max(340, maxX - minX + 56),
      height: Math.max(220, maxY - minY + 90),
      nodeCount: list.length,
    });
    idx++;
  }
  return bounds;
}
