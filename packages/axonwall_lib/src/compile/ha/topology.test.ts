import { describe, expect, it } from 'vitest';
import { DesiredStateSchema, HighAvailabilityConfigSchema } from '../../schemas/index.js';
import { compileKeepalived } from './index.js';
import { haPeerAddresses, haTopologyAssessment } from './topology.js';

// Capability program Phase 4 slice 4.13: N-node topology model,
// quorum validation, degraded labelling. Legacy 2-node HA shapes
// must keep working (existing ha.test.ts covers them).

const nodes3 = [
  { id: 'node-a', address: '10.0.0.1', role: 'master' as const, vrrpPriority: 150 },
  { id: 'node-b', address: '10.0.0.2', role: 'backup' as const, vrrpPriority: 120 },
  { id: 'node-c', address: '10.0.0.3', role: 'backup' as const, vrrpPriority: 110 },
];

describe('ha topology assessment (4.13)', () => {
  it('3-node quorum math', () => {
    const a = haTopologyAssessment({ enabled: true, nodes: nodes3, peerAddress: '' });
    expect(a).toMatchObject({ nodeCount: 3, quorumSize: 2, faultTolerance: 1, degraded: false, label: 'ha-3-node' });
  });
  it('2-node is degraded-labelled, legacy shape included', () => {
    const declared = haTopologyAssessment({ enabled: true, nodes: nodes3.slice(0, 2), peerAddress: '' }, { embeddedEtcd: true });
    expect(declared.degraded).toBe(true);
    expect(declared.label).toBe('degraded-2-node');
    expect(declared.warnings.join(' ')).toContain('loses quorum');
    const legacy = haTopologyAssessment({ enabled: true, nodes: [], peerAddress: '10.0.0.2' });
    expect(legacy).toMatchObject({ nodeCount: 2, degraded: true });
  });
  it('even counts warn, N-node remainder flagged', () => {
    const a = haTopologyAssessment({
      enabled: true,
      nodes: [...nodes3, { id: 'node-d', address: '10.0.0.4', role: 'backup' as const, vrrpPriority: 100 }],
      peerAddress: '',
    });
    expect(a.warnings.join(' ')).toContain('even node count');
    expect(a.warnings.join(' ')).toContain('spike-gated');
  });
  it('peer derivation excludes self', () => {
    expect(haPeerAddresses({ nodes: nodes3, nodeId: 'node-b', peerAddress: '' })).toEqual([
      '10.0.0.1',
      '10.0.0.3',
    ]);
    expect(haPeerAddresses({ nodes: [], peerAddress: '10.0.0.2' })).toEqual(['10.0.0.2']);
  });
});

describe('ha nodes validation (4.13)', () => {
  const state = (ha: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
    ha: { enabled: true, ...ha },
    ...extra,
  });
  it('sound 3-node declaration parses', () => {
    const parsed = DesiredStateSchema.parse(state({ nodeId: 'node-a', nodes: nodes3 }));
    expect(parsed.ha?.nodes).toHaveLength(3);
  });
  it('duplicate id/address/priority and master count are fenced', () => {
    expect(() =>
      DesiredStateSchema.parse(state({ nodes: [nodes3[0], { ...nodes3[1], id: 'node-a' }] })),
    ).toThrow(/duplicate ha node id/);
    expect(() =>
      DesiredStateSchema.parse(state({ nodes: [nodes3[0], { ...nodes3[1], address: '10.0.0.1' }] })),
    ).toThrow(/duplicate ha node address/);
    expect(() =>
      DesiredStateSchema.parse(state({ nodes: [nodes3[0], { ...nodes3[1], vrrpPriority: 150 }] })),
    ).toThrow(/duplicate ha vrrpPriority/);
    expect(() =>
      DesiredStateSchema.parse(state({ nodes: [nodes3[1], nodes3[2]] })),
    ).toThrow(/exactly one master/);
    expect(() =>
      DesiredStateSchema.parse(state({ nodes: [nodes3[0], { ...nodes3[1], role: 'master' }] })),
    ).toThrow(/exactly one master/);
  });
  it('nodes without ha.enabled and unknown nodeId are fenced', () => {
    expect(() =>
      DesiredStateSchema.parse({ ha: { enabled: false, nodes: nodes3 } }),
    ).toThrow(/ha\.enabled is false/);
    expect(() =>
      DesiredStateSchema.parse(state({ nodeId: 'node-z', nodes: nodes3 })),
    ).toThrow(/not one of ha\.nodes/);
  });
  it('2-member embedded etcd cannot claim ha-3-node', () => {
    expect(() =>
      DesiredStateSchema.parse(
        state(
          { nodes: nodes3.slice(0, 2) },
          {
            k3s: { enabled: true, haTopology: 'embedded-etcd' },
            identity: { topology: 'ha-3-node', superMode: true },
          },
        ),
      ),
    ).toThrow(/degraded-2-node or add a third node|at least 3 ha\.nodes/);
  });
});

describe('keepalived N-node unicast (4.13)', () => {
  const ha = (nodes: typeof nodes3, nodeId: string) =>
    HighAvailabilityConfigSchema.parse({
      enabled: true,
      nodeId,
      nodes,
      vrrpInstances: [{ name: 'lan', interface: 'eth0', virtualIps: ['10.0.0.254/24'], priority: 150 }],
    });
  it('3-node emits unicast peer list excluding self', () => {
    const conf = compileKeepalived(ha(nodes3, 'node-a'));
    expect(conf).toContain('unicast_src_ip 10.0.0.1');
    expect(conf).toContain('unicast_peer {');
    expect(conf).toContain('        10.0.0.2');
    expect(conf).toContain('        10.0.0.3');
  });
  it('legacy 2-node output has no unicast block', () => {
    const legacy = HighAvailabilityConfigSchema.parse({
      enabled: true,
      peerAddress: '10.0.0.2',
      vrrpInstances: [{ name: 'lan', interface: 'eth0', virtualIps: ['10.0.0.254/24'] }],
    });
    expect(compileKeepalived(legacy)).not.toContain('unicast_peer');
  });
});
