import { describe, expect, it } from 'vitest';
import type { FabricHealthEvaluation } from '@axonwall/lib/compile/topology';
import type { TopologyCableEdge, TopologyCanvasNode } from '@axonwall/lib/schemas';
import {
  applyK3sNamespaceGrouping,
  BUILT_IN_BOOKMARKS,
  computeUtilizationPct,
  evaluateFailureSimulation,
  inferEdgeTrafficClass,
  utilizationHeatmapColor,
} from '../topologyEnhancements';

describe('topologyEnhancements', () => {
  it('computes bandwidth utilization % and heatmap colors accurately', () => {
    expect(computeUtilizationPct(0, 0, 1000)).toBe(0);
    expect(computeUtilizationPct(500_000_000, 100_000_000, 1000)).toBe(50);
    expect(computeUtilizationPct(2_000_000_000, 0, 1000)).toBe(100);
    expect(utilizationHeatmapColor(5)).toBe('#38bdf8');
    expect(utilizationHeatmapColor(20)).toBe('#10b981');
    expect(utilizationHeatmapColor(50)).toBe('#f59e0b');
    expect(utilizationHeatmapColor(75)).toBe('#f97316');
    expect(utilizationHeatmapColor(92)).toBe('#f43f5e');
  });

  it('infers edge traffic class from NetFlow dominantProtocol and fallback metadata', () => {
    const cable: TopologyCableEdge = {
      id: 'c1',
      sourceNodeId: 'a',
      sourcePortId: 'eth1',
      targetNodeId: 'b',
      targetPortId: 'eth0',
      layer: 'physical',
      medium: 'rj45-cat6a',
      status: 'installed',
      vlanIds: [],
    };
    expect(
      inferEdgeTrafficClass(cable, {
        available: true,
        timestamp: '',
        windowSec: 60,
        totalBps: 1000,
        totalFlows: 1,
        interfaces: [{ exporterIp: '127.0.0.1', device: 'eth1', rxBps: 1000, txBps: 0, flows: 1, dominantProtocol: 'dns' }],
      }),
    ).toBe('dns');

    expect(
      inferEdgeTrafficClass({ ...cable, interDc: true, layer: 'vpn', medium: 'wireguard' }),
    ).toBe('vpn');
  });

  it('evaluates failure simulation blast radius and detects HA-protected paths', () => {
    const nodes: TopologyCanvasNode[] = [
      { id: 'wan', kind: 'wan', label: 'WAN', layer: 'physical', managed: false, position: { x: 0, y: 0 }, ports: [], metadata: {} },
      { id: 'fw1', kind: 'edge-ngfw', label: 'klaxon', layer: 'physical', managed: true, datacenter: 'Kaus', position: { x: 100, y: 0 }, ports: [], metadata: { isLocalDc: true } },
      { id: 'fw2', kind: 'edge-ngfw', label: 'saxon', layer: 'physical', managed: true, datacenter: 'Kaus', position: { x: 100, y: 100 }, ports: [], metadata: {} },
      { id: 'svc', kind: 'k3s-service', label: 'portal', layer: 'k3s', managed: true, datacenter: 'Kaus', position: { x: 200, y: 50 }, ports: [], metadata: {} },
      { id: 'leaf', kind: 'k3s-service', label: 'single-homed', layer: 'k3s', managed: true, datacenter: 'Oltorf', position: { x: 300, y: 0 }, ports: [], metadata: {} },
    ];
    const cables: TopologyCableEdge[] = [
      { id: 'w-fw1', sourceNodeId: 'wan', sourcePortId: 'w', targetNodeId: 'fw1', targetPortId: 'e1', layer: 'physical', medium: 'rj45-cat6a', status: 'installed', vlanIds: [] },
      { id: 'w-fw2', sourceNodeId: 'wan', sourcePortId: 'w', targetNodeId: 'fw2', targetPortId: 'e1', layer: 'physical', medium: 'rj45-cat6a', status: 'installed', vlanIds: [] },
      { id: 'fw1-svc', sourceNodeId: 'fw1', sourcePortId: 'e0', targetNodeId: 'svc', targetPortId: 's', layer: 'k3s', medium: 'k3s-route', status: 'virtual', vlanIds: [] },
      { id: 'fw2-svc', sourceNodeId: 'fw2', sourcePortId: 'e0', targetNodeId: 'svc', targetPortId: 's', layer: 'k3s', medium: 'k3s-route', status: 'virtual', vlanIds: [] },
      { id: 'fw1-leaf', sourceNodeId: 'fw1', sourcePortId: 'wg2', targetNodeId: 'leaf', targetPortId: 'wg0', layer: 'vpn', medium: 'wireguard', status: 'installed', interDc: true, vlanIds: [] },
    ];

    const res = evaluateFailureSimulation(nodes, cables, new Set(['fw1']), new Set());
    expect(res.impactedNodes.has('leaf')).toBe(true);
    expect(res.impactedK3sServices).toContain('single-homed');
    expect(res.impactedDcs).toContain('Oltorf');
    expect(res.impactedNodes.has('svc')).toBe(false);
    expect(res.haProtectedNodes.has('svc')).toBe(true);
  });

  it('collapses K3s resources into per-namespace super-nodes and deduplicates edges', () => {
    const nodes: TopologyCanvasNode[] = [
      { id: 'host', kind: 'edge-ngfw', label: 'klaxon', layer: 'physical', managed: true, datacenter: 'Kaus', position: { x: 0, y: 0 }, ports: [{ id: 'eth0', name: 'eth0', kind: 'physical-nic', vlanIds: [], planned: false }], metadata: {} },
      { id: 'svc1', kind: 'k3s-service', label: 'netbox', layer: 'k3s', managed: true, datacenter: 'Kaus', position: { x: 200, y: 0 }, ports: [{ id: '8080', name: '8080', kind: 'service', vlanIds: [], planned: false }], metadata: { namespace: 'netbox' } },
      { id: 'wl1', kind: 'k3s-workload', label: 'netbox-wl', layer: 'k3s', managed: true, datacenter: 'Kaus', position: { x: 400, y: 0 }, ports: [{ id: 'pods', name: '1/1', kind: 'generic', vlanIds: [], planned: false }], metadata: { namespace: 'netbox' } },
    ];
    const cables: TopologyCableEdge[] = [
      { id: 'h-svc', sourceNodeId: 'host', sourcePortId: 'eth0', targetNodeId: 'svc1', targetPortId: '8080', layer: 'k3s', medium: 'k3s-route', status: 'virtual', vlanIds: [] },
      { id: 'h-wl', sourceNodeId: 'host', sourcePortId: 'eth0', targetNodeId: 'wl1', targetPortId: 'pods', layer: 'k3s', medium: 'k3s-route', status: 'virtual', vlanIds: [] },
      { id: 'svc-wl', sourceNodeId: 'svc1', sourcePortId: '8080', targetNodeId: 'wl1', targetPortId: 'pods', layer: 'k3s', medium: 'k3s-route', status: 'virtual', vlanIds: [] },
    ];
    const health: FabricHealthEvaluation = {
      nodeHealth: { host: { status: 'green', reason: 'ok' }, svc1: { status: 'green', reason: 'ok' }, wl1: { status: 'red', reason: 'crash' } },
      portHealth: {},
      cableHealth: {},
    };

    const grouped = applyK3sNamespaceGrouping(nodes, cables, health, true, new Set());
    expect(grouped.nodes.length).toBe(2);
    const nsNode = grouped.nodes.find((n) => n.metadata?.isNamespaceGroup === true)!;
    expect(nsNode.label).toBe('ns: netbox');
    expect(grouped.health.nodeHealth[nsNode.id]?.status).toBe('red');
    // Internal svc-wl edge collapsed & duplicate host->ns edges deduplicated to 1
    expect(grouped.cables.length).toBe(1);

    // Expanding keeps original nodes untouched
    const expanded = applyK3sNamespaceGrouping(nodes, cables, health, true, new Set(['Kaus:netbox']));
    expect(expanded.nodes.length).toBe(3);
    expect(BUILT_IN_BOOKMARKS.length).toBe(3);
  });
});
