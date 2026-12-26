import type {
  TopologyCableEdge,
  TopologyCableMedium,
  TopologyCanvasNode,
  TopologyInterDcLink,
  TopologyNetBoxSource,
  TopologyPortSpec,
} from '../../schemas/index.js';
import type { HostTunnelProbe } from './index.js';

export interface MultiDcNetBoxDevice {
  id?: number;
  name: string;
  role?: string;
  deviceType?: string;
  site?: string;
  rack?: string;
  primaryIp?: string;
  status?: string;
  comments?: string;
}

export interface MultiDcNetBoxInterface {
  id?: number;
  deviceId?: number;
  deviceName: string;
  name: string;
  type?: string;
  enabled?: boolean;
  mtu?: number;
  macAddress?: string;
  description?: string;
}

export interface MultiDcNetBoxCable {
  id?: number;
  aDevice: string;
  aInterface: string;
  bDevice: string;
  bInterface: string;
  type?: string;
  status?: string;
  label?: string;
  color?: string;
  length?: number;
  lengthUnit?: string;
  comments?: string;
}

export interface MultiDcNetBoxInventoryInput {
  sourceId: string;
  name: string;
  datacenter: string;
  color?: string;
  endpoint?: string;
  available: boolean;
  error?: string;
  sites: string[];
  racks?: Array<{ id?: number; name: string; site?: string; uHeight?: number }>;
  devices: MultiDcNetBoxDevice[];
  interfaces: MultiDcNetBoxInterface[];
  cables: MultiDcNetBoxCable[];
  prefixes: string[];
  vlans: number[];
}

export interface DcTopologySummary {
  sourceId: string;
  name: string;
  datacenter: string;
  color: string;
  available: boolean;
  error?: string;
  endpoint?: string;
  devices: number;
  cables: number;
  prefixes: number;
  vlans: number;
  interDcLinks: number;
  sites: string[];
}

export interface StitchMultiDcOptions {
  inventories: MultiDcNetBoxInventoryInput[];
  existingNodes?: TopologyCanvasNode[];
  existingCables?: TopologyCableEdge[];
  savedInterDcLinks?: TopologyInterDcLink[];
  liveTunnels?: HostTunnelProbe[];
}

export interface StitchMultiDcResult {
  nodes: TopologyCanvasNode[];
  cables: TopologyCableEdge[];
  interDcLinks: TopologyInterDcLink[];
  dcSummaries: DcTopologySummary[];
}

export interface NetBoxPushPartition {
  sourceId: string;
  name: string;
  datacenter: string;
  devices: Array<{
    name: string;
    role?: string;
    primaryIp?: string;
    status?: string;
    comments?: string;
  }>;
  cables: Array<{
    aDevice: string;
    aInterface: string;
    bDevice: string;
    bInterface: string;
    type?: string;
    status?: string;
    label?: string;
    color?: string;
    length?: number;
    lengthUnit?: string;
    comments?: string;
  }>;
}

const DEFAULT_DC_COLORS = ['#38bdf8', '#10b981', '#a78bfa', '#f59e0b', '#fb7185', '#2dd4bf'];

function slug(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'item';
}

export function canonicalDcLabel(raw?: string): string {
  const trimmed = (raw || '').trim();
  if (!trimmed) return '';
  if (/^[a-z0-9_-]+$/.test(trimmed)) {
    return trimmed
      .split(/[-_]+/)
      .filter(Boolean)
      .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
      .join(' ');
  }
  return trimmed;
}

function stripCidrIp(raw?: string): string {
  if (!raw) return '';
  return raw.trim().split('/')[0]!.trim();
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

function canonicalInterDcKey(aDc: string, aNode: string, bDc: string, bNode: string): string {
  const left = `${aDc.toLowerCase()}:${aNode.toLowerCase()}`;
  const right = `${bDc.toLowerCase()}:${bNode.toLowerCase()}`;
  return left < right ? `${left}<->${right}` : `${right}<->${left}`;
}

function pickBorderNode(dcNodes: TopologyCanvasNode[]): TopologyCanvasNode | undefined {
  const hasWg = (n: TopologyCanvasNode) =>
    n.ports.some((p) => p.kind === 'tunnel' || p.name.toLowerCase().startsWith('wg'));
  return (
    dcNodes.find((n) => n.kind === 'edge-ngfw' && hasWg(n)) ||
    dcNodes.find((n) => n.kind === 'edge-ngfw' && n.metadata?.isBorderEdge !== true) ||
    dcNodes.find((n) => n.kind === 'edge-ngfw') ||
    dcNodes.find((n) => n.kind === 'satellite') ||
    dcNodes.find((n) => n.kind === 'switch') ||
    dcNodes[0]
  );
}

function ensurePort(node: TopologyCanvasNode, portName: string, kind: TopologyPortSpec['kind'] = 'tunnel'): string {
  const existing = node.ports.find((p) => p.id === portName || p.name.toLowerCase() === portName.toLowerCase());
  if (existing) return existing.id;
  node.ports = [
    ...node.ports,
    {
      id: portName,
      name: portName,
      kind,
      vlanIds: [],
      planned: false,
    },
  ];
  return portName;
}

function ipInPrefix(ip: string, cidr: string): boolean {
  const parts = cidr.split('/');
  if (parts.length !== 2) return false;
  const prefixLen = Number(parts[1]);
  if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) return false;
  const toNum = (addr: string): number | null => {
    const oct = addr.split('.').map((x) => Number(x));
    if (oct.length !== 4 || oct.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
    return (((oct[0]! << 24) | (oct[1]! << 16) | (oct[2]! << 8) | oct[3]!) >>> 0);
  };
  const a = toNum(ip);
  const b = toNum(parts[0]!);
  if (a === null || b === null) return false;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (a & mask) === (b & mask);
}

/**
 * Merges multiple NetBox DC inventories into one namespaced multi-DC Topology Studio graph,
 * automatically detecting inter-DC WireGuard/shared-prefix/comment links and preserving
 * saved coordinates and manual inter-DC links.
 */
export function stitchMultiDcNetBoxInventories(opts: StitchMultiDcOptions): StitchMultiDcResult {
  const existingNodes = opts.existingNodes ?? [];
  const existingCables = opts.existingCables ?? [];
  const savedInterDcLinks = opts.savedInterDcLinks ?? [];
  const liveTunnels = opts.liveTunnels ?? [];

  const nodesById = new Map<string, TopologyCanvasNode>();
  const cablesById = new Map<string, TopologyCableEdge>();

  for (const n of existingNodes) {
    nodesById.set(n.id, structuredClone(n));
  }
  for (const c of existingCables) {
    cablesById.set(c.id, structuredClone(c));
  }

  const dcNodesBySource = new Map<string, TopologyCanvasNode[]>();
  const dcDeviceLookup = new Map<string, Map<string, TopologyCanvasNode>>();
  const dcColorBySource = new Map<string, string>();
  const dcNameBySource = new Map<string, string>();
  const dcSummaries: DcTopologySummary[] = [];

  opts.inventories.forEach((inv, dcIdx) => {
    const color = inv.color || DEFAULT_DC_COLORS[dcIdx % DEFAULT_DC_COLORS.length]!;
    dcColorBySource.set(inv.sourceId, color);
    dcNameBySource.set(inv.sourceId, inv.datacenter);

    const srcSlug = slug(inv.sourceId);
    const localNodes: TopologyCanvasNode[] = [];
    const byDevName = new Map<string, TopologyCanvasNode>();

    const findOrCreateDeviceNode = (devName: string, devMeta?: MultiDcNetBoxDevice): TopologyCanvasNode => {
      const key = devName.toLowerCase();
      const cached = byDevName.get(key);
      if (cached) return cached;

      const existingMatch = Array.from(nodesById.values()).find(
        (n) =>
          n.netboxSourceId === inv.sourceId &&
          ((n.hostRef || '').toLowerCase() === key || n.label.toLowerCase() === key),
      );
      const id = existingMatch?.id || `dc-${srcSlug}-${slug(devName)}`;

      const nbPorts: TopologyPortSpec[] = (inv.interfaces ?? [])
        .filter((i) => i.deviceName.toLowerCase() === key)
        .map((i) => ({
          id: i.name,
          name: i.name,
          kind: i.name.startsWith('wg')
            ? ('tunnel' as const)
            : i.type?.toLowerCase().includes('sfp')
              ? ('sfp' as const)
              : ('physical-nic' as const),
          mtu: i.mtu || undefined,
          vlanIds: [],
          planned: false,
        }));

      const mergedPorts = (() => {
        if (!existingMatch) {
          return nbPorts.length > 0
            ? nbPorts
            : [{ id: 'eth0', name: 'eth0', kind: 'physical-nic' as const, vlanIds: [], planned: true }];
        }
        const map = new Map<string, TopologyPortSpec>();
        for (const p of existingMatch.ports) map.set(p.id, p);
        for (const p of nbPorts) {
          if (!map.has(p.id)) map.set(p.id, p);
        }
        return Array.from(map.values());
      })();

      const metaText = `${devMeta?.role || ''} ${devMeta?.deviceType || ''} ${devMeta?.comments || ''}`;
      const isBorderEdge = /(edge[-_\s]?uki|hosted edge|dedicated edge)/i.test(metaText);
      const isCoreAppliance = !isBorderEdge && /(core[-_\s]?firewall|axonwall[-_\s]?appliance)/i.test(metaText);
      const node: TopologyCanvasNode = {
        id,
        kind: existingMatch?.kind || mapNetBoxRoleToKind(devMeta?.role, devName),
        label: existingMatch?.label || devName,
        hostRef: devName,
        datacenter: canonicalDcLabel(inv.datacenter),
        netboxSourceId: inv.sourceId,
        layer: existingMatch?.layer || 'physical',
        managed: existingMatch?.managed ?? false,
        position: existingMatch?.position ?? { x: dcIdx * 900 + 80, y: 120 + localNodes.length * 170 },
        ports: mergedPorts,
        metadata: {
          ...(existingMatch?.metadata ?? {}),
          dcColor: color,
          netboxSourceName: inv.name,
          ...(isBorderEdge ? { isBorderEdge: true, tierRole: 'border-edge' } : {}),
          ...(isCoreAppliance ? { isBorderEdge: false, tierRole: 'core-appliance' } : {}),
          ...(devMeta?.id ? { netboxDeviceId: devMeta.id } : {}),
          ...(devMeta?.role ? { netboxRole: devMeta.role } : {}),
          ...(devMeta?.site ? { netboxSite: devMeta.site } : {}),
          ...(devMeta?.rack ? { netboxRack: devMeta.rack } : {}),
          ...(devMeta?.primaryIp ? { primaryIp: devMeta.primaryIp } : {}),
        },
      };
      nodesById.set(id, node);
      byDevName.set(key, node);
      localNodes.push(node);
      return node;
    };

    for (const d of inv.devices ?? []) {
      if (!d.name) continue;
      findOrCreateDeviceNode(d.name, d);
    }

    let dcCableCount = 0;
    for (const c of inv.cables ?? []) {
      if (!c.aDevice || !c.bDevice) continue;
      const srcNode = findOrCreateDeviceNode(c.aDevice);
      const dstNode = findOrCreateDeviceNode(c.bDevice);
      const srcPort = ensurePort(srcNode, c.aInterface || 'eth0', 'physical-nic');
      const dstPort = ensurePort(dstNode, c.bInterface || 'eth0', 'physical-nic');
      const cableId = c.id
        ? `dc-${srcSlug}-cable-${c.id}`
        : `dc-${srcSlug}-cable-${slug(c.aDevice)}-${slug(srcPort)}-${slug(c.bDevice)}-${slug(dstPort)}`;
      cablesById.set(cableId, {
        id: cableId,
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
      dcCableCount++;
    }

    dcNodesBySource.set(inv.sourceId, localNodes);
    dcDeviceLookup.set(inv.sourceId, byDevName);
    dcSummaries.push({
      sourceId: inv.sourceId,
      name: inv.name,
      datacenter: inv.datacenter,
      color,
      available: inv.available,
      error: inv.error,
      endpoint: inv.endpoint,
      devices: localNodes.length,
      cables: dcCableCount,
      prefixes: (inv.prefixes ?? []).length,
      vlans: (inv.vlans ?? []).length,
      interDcLinks: 0,
      sites: inv.sites ?? [],
    });
  });

  // Auto-stitch + manual inter-DC links
  const interDcLinksByKey = new Map<string, TopologyInterDcLink>();
  const registerInterDcLink = (link: TopologyInterDcLink) => {
    const srcLookup = dcDeviceLookup.get(link.sourceDcId);
    const dstLookup = dcDeviceLookup.get(link.targetDcId);
    const srcNode =
      srcLookup?.get(link.sourceDevice.toLowerCase()) ||
      Array.from(nodesById.values()).find(
        (n) => n.id === link.sourceDevice || (n.label.toLowerCase() === link.sourceDevice.toLowerCase() && n.netboxSourceId === link.sourceDcId),
      );
    const dstNode =
      dstLookup?.get(link.targetDevice.toLowerCase()) ||
      Array.from(nodesById.values()).find(
        (n) => n.id === link.targetDevice || (n.label.toLowerCase() === link.targetDevice.toLowerCase() && n.netboxSourceId === link.targetDcId),
      );
    if (!srcNode || !dstNode || srcNode.id === dstNode.id) return;

    const key = canonicalInterDcKey(link.sourceDcId, srcNode.id, link.targetDcId, dstNode.id);
    if (interDcLinksByKey.has(key) && link.autoDetected) return;
    interDcLinksByKey.set(key, link);

    const srcPort = ensurePort(srcNode, link.sourceInterface || 'wg0', 'tunnel');
    const dstPort = ensurePort(dstNode, link.targetInterface || 'wg0', 'tunnel');
    const edgeId = `interdc-${slug(link.id)}`;
    cablesById.set(edgeId, {
      id: edgeId,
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
  };

  // Manual links always take precedence
  for (const ml of savedInterDcLinks) {
    registerInterDcLink(ml);
  }

  // 1. Auto-stitch via shared NetBox prefixes (non-private-supernet transit/VPN subnets)
  const prefixOwners = new Map<string, MultiDcNetBoxInventoryInput[]>();
  for (const inv of opts.inventories) {
    for (const pfx of inv.prefixes ?? []) {
      const norm = pfx.trim();
      if (!norm) continue;
      const list = prefixOwners.get(norm) ?? [];
      if (!list.some((x) => x.sourceId === inv.sourceId)) list.push(inv);
      prefixOwners.set(norm, list);
    }
  }
  for (const [pfx, owners] of prefixOwners.entries()) {
    if (owners.length < 2) continue;
    for (let i = 0; i < owners.length; i++) {
      for (let j = i + 1; j < owners.length; j++) {
        const a = owners[i]!;
        const b = owners[j]!;
        const aBorder = pickBorderNode(dcNodesBySource.get(a.sourceId) ?? []);
        const bBorder = pickBorderNode(dcNodesBySource.get(b.sourceId) ?? []);
        if (!aBorder || !bBorder) continue;
        registerInterDcLink({
          id: `auto-pfx-${slug(a.sourceId)}-${slug(b.sourceId)}-${slug(pfx)}`,
          name: `${a.datacenter} ↔ ${b.datacenter} (${pfx})`,
          sourceDcId: a.sourceId,
          sourceDevice: aBorder.hostRef || aBorder.label,
          sourceInterface: 'wg0',
          targetDcId: b.sourceId,
          targetDevice: bBorder.hostRef || bBorder.label,
          targetInterface: 'wg0',
          medium: 'wireguard',
          status: 'virtual',
          subnetCidr: pfx,
          autoDetected: true,
          notes: `Auto-stitched via shared NetBox prefix ${pfx}`,
        });
      }
    }
  }

  // 2. Auto-stitch via interface descriptions / device comments referencing another DC or peer hostname
  for (const a of opts.inventories) {
    const aNodes = dcNodesBySource.get(a.sourceId) ?? [];
    for (const ifc of a.interfaces ?? []) {
      const desc = (ifc.description || '').toLowerCase();
      if (!desc) continue;
      for (const b of opts.inventories) {
        if (b.sourceId === a.sourceId) continue;
        const dcToken = b.datacenter.toLowerCase().replace(/dc$/, '');
        const matchedDev = (dcNodesBySource.get(b.sourceId) ?? []).find(
          (bn) => bn.label.length >= 4 && desc.includes(bn.label.toLowerCase()),
        );
        if (!matchedDev && (!dcToken || dcToken.length < 3 || !desc.includes(dcToken))) continue;
        const srcNode = dcDeviceLookup.get(a.sourceId)?.get(ifc.deviceName.toLowerCase()) || pickBorderNode(aNodes);
        const dstNode = matchedDev || pickBorderNode(dcNodesBySource.get(b.sourceId) ?? []);
        if (!srcNode || !dstNode) continue;
        registerInterDcLink({
          id: `auto-if-${slug(a.sourceId)}-${slug(b.sourceId)}-${slug(ifc.name)}`,
          name: `${a.datacenter} ↔ ${b.datacenter} (${ifc.name})`,
          sourceDcId: a.sourceId,
          sourceDevice: srcNode.hostRef || srcNode.label,
          sourceInterface: ifc.name,
          targetDcId: b.sourceId,
          targetDevice: dstNode.hostRef || dstNode.label,
          targetInterface: ifc.name.startsWith('wg') ? ifc.name : 'wg0',
          medium: ifc.name.startsWith('wg') || desc.includes('wireguard') || desc.includes('wg') ? 'wireguard' : 'l3-route',
          status: 'virtual',
          autoDetected: true,
          notes: `Auto-stitched from ${ifc.deviceName}:${ifc.name} description`,
        });
      }
    }
  }

  // 3. Auto-stitch via live WireGuard / IPsec tunnel endpoints
  for (const t of liveTunnels) {
    const epIp = stripCidrIp(t.peerEndpoint);
    if (!epIp) continue;
    const localNode = Array.from(nodesById.values()).find(
      (n) => (n.hostRef || '').toLowerCase() === t.hostId.toLowerCase() || n.label.toLowerCase() === t.hostId.toLowerCase(),
    );
    if (!localNode?.netboxSourceId) continue;
    for (const inv of opts.inventories) {
      if (inv.sourceId === localNode.netboxSourceId) continue;
      const remoteMatch = (inv.devices ?? []).find((d) => stripCidrIp(d.primaryIp) === epIp);
      const inRemotePrefix = (inv.prefixes ?? []).some((pfx) => ipInPrefix(epIp, pfx));
      if (!remoteMatch && !inRemotePrefix) continue;
      const dstNode = remoteMatch
        ? dcDeviceLookup.get(inv.sourceId)?.get(remoteMatch.name.toLowerCase())
        : pickBorderNode(dcNodesBySource.get(inv.sourceId) ?? []);
      if (!dstNode) continue;
      registerInterDcLink({
        id: `auto-tun-${slug(localNode.netboxSourceId)}-${slug(inv.sourceId)}-${slug(t.name)}`,
        name: `${dcNameBySource.get(localNode.netboxSourceId) || localNode.datacenter} ↔ ${inv.datacenter} (${t.name})`,
        sourceDcId: localNode.netboxSourceId,
        sourceDevice: localNode.hostRef || localNode.label,
        sourceInterface: t.name,
        targetDcId: inv.sourceId,
        targetDevice: dstNode.hostRef || dstNode.label,
        targetInterface: t.name,
        medium: t.kind === 'ipsec' ? 'ipsec' : t.kind === 'headscale' ? 'headscale' : 'wireguard',
        status: t.up ? 'installed' : 'planned',
        autoDetected: true,
        notes: `Auto-stitched from live ${t.kind} tunnel ${t.name} -> ${t.peerEndpoint}`,
      });
    }
  }

  // Count inter-DC links per DC summary
  const interDcLinks = Array.from(interDcLinksByKey.values());
  for (const s of dcSummaries) {
    s.interDcLinks = interDcLinks.filter((l) => l.sourceDcId === s.sourceId || l.targetDcId === s.sourceId).length;
  }

  return {
    nodes: Array.from(nodesById.values()),
    cables: Array.from(cablesById.values()),
    interDcLinks,
    dcSummaries,
  };
}

/**
 * Partitions canvas nodes and intra-DC cables by NetBox source for safe DC-scoped bi-directional push.
 * Inter-DC overlay edges are intentionally excluded from physical NetBox cable writes.
 */
export function partitionCanvasByNetBoxSource(
  nodes: TopologyCanvasNode[],
  cables: TopologyCableEdge[],
  sources: TopologyNetBoxSource[],
): NetBoxPushPartition[] {
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const physicalKinds = new Set(['edge-ngfw', 'k3s-node', 'vault', 'nas', 'satellite', 'switch', 'patch-panel', 'generic-host']);

  return sources
    .filter((s) => s.enabled)
    .map((src) => {
      const dcNodes = nodes.filter((n) => n.netboxSourceId === src.id && physicalKinds.has(n.kind));
      const dcNodeIds = new Set(dcNodes.map((n) => n.id));
      const devices = dcNodes.map((n) => {
        const edgeRole = typeof n.metadata?.edgeRole === 'string' ? n.metadata.edgeRole : '';
        const isBorderEdge = n.metadata?.isBorderEdge === true;
        const role =
          typeof n.metadata?.netboxRole === 'string'
            ? n.metadata.netboxRole
            : isBorderEdge
              ? 'Edge UKI'
              : n.kind;
        const commentSuffix = isBorderEdge
          ? ` — Edge UKI${edgeRole ? ` (${edgeRole})` : ''}`
          : n.metadata?.tierRole === 'core-appliance'
            ? ' — Core Firewall / Router'
            : '';
        return {
          name: n.hostRef || n.label,
          role,
          primaryIp: typeof n.metadata?.primaryIp === 'string' ? n.metadata.primaryIp : undefined,
          status: 'active',
          comments: `Synced from EluvixOS Multi-DC Topology Studio (${src.datacenter})${commentSuffix}`,
        };
      });
      const dcCables = cables
        .filter((c) => !c.interDc && dcNodeIds.has(c.sourceNodeId) && dcNodeIds.has(c.targetNodeId))
        .map((c) => {
          const s = nodeMap.get(c.sourceNodeId);
          const d = nodeMap.get(c.targetNodeId);
          return {
            aDevice: s?.hostRef || s?.label || c.sourceNodeId,
            aInterface: s?.ports.find((p) => p.id === c.sourcePortId)?.name || c.sourcePortId,
            bDevice: d?.hostRef || d?.label || c.targetNodeId,
            bInterface: d?.ports.find((p) => p.id === c.targetPortId)?.name || c.targetPortId,
            type: c.medium === 'fiber-om4' ? 'mmf-om4' : c.medium === 'fiber-os2' ? 'smf-os2' : 'cat6a',
            status: c.status === 'planned' ? 'planned' : 'connected',
            label: c.cableLabel || c.id,
            color: c.color,
            length: c.lengthMeters,
            lengthUnit: c.lengthMeters ? 'm' : undefined,
            comments: c.notes,
          };
        });

      return {
        sourceId: src.id,
        name: src.name,
        datacenter: src.datacenter,
        devices,
        cables: dcCables,
      };
    });
}
