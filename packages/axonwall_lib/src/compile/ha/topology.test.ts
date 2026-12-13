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

describe('ha topology derivation (daemon generalization)', () => {
  it('primary peer: backup polls master, master pairs with highest-priority backup', async () => {
    const { haEffectiveRole, haPrimaryPeerAddress } = await import('./topology.js');
    expect(haPrimaryPeerAddress({ nodes: nodes3, nodeId: 'node-c', peerAddress: '' })).toBe('10.0.0.1');
    expect(haPrimaryPeerAddress({ nodes: nodes3, nodeId: 'node-b', peerAddress: '' })).toBe('10.0.0.1');
    expect(haPrimaryPeerAddress({ nodes: nodes3, nodeId: 'node-a', peerAddress: '' })).toBe('10.0.0.2');
    // Explicit peer naming a declared peer is honoured.
    expect(
      haPrimaryPeerAddress({ nodes: nodes3, nodeId: 'node-a', peerAddress: '10.0.0.3' }),
    ).toBe('10.0.0.3');
    // Legacy shape unchanged.
    expect(haPrimaryPeerAddress({ nodes: [], peerAddress: '10.0.0.2' })).toBe('10.0.0.2');
    // Declared role wins over the legacy pair fields.
    expect(
      haEffectiveRole({ nodes: nodes3, nodeId: 'node-c', role: 'master', nodeRole: 'master' }),
    ).toBe('backup');
    expect(haEffectiveRole({ nodes: [], role: undefined, nodeRole: 'backup' })).toBe('backup');
  });

  it('invalid topologies fail closed', () => {
    const state = (ha: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
      ha: { enabled: true, ...ha },
      ...extra,
    });
    // nodeId without nodes, and nodes without nodeId.
    expect(() => DesiredStateSchema.parse(state({ nodeId: 'node-a' }))).toThrow(
      /ha\.nodes is empty/,
    );
    expect(() => DesiredStateSchema.parse(state({ nodes: nodes3 }))).toThrow(
      /ha\.nodeId is unset/,
    );
    // Single declared node is not a topology.
    expect(() =>
      DesiredStateSchema.parse(state({ nodeId: 'node-a', nodes: [nodes3[0]] })),
    ).toThrow(/single node/);
    // Peer outside the declared topology, and peer == self.
    expect(() =>
      DesiredStateSchema.parse(
        state({ nodeId: 'node-a', nodes: nodes3, peerAddress: '10.0.0.9' }),
      ),
    ).toThrow(/must be one of ha\.nodes addresses/);
    expect(() =>
      DesiredStateSchema.parse(state({ nodeId: 'node-a', nodes: nodes3, peerIp: '10.0.0.9' })),
    ).toThrow(/must be one of ha\.nodes addresses/);
    expect(() =>
      DesiredStateSchema.parse(
        state({ nodeId: 'node-a', nodes: nodes3, peerAddress: '10.0.0.1' }),
      ),
    ).toThrow(/own address/);
    // Node address must be an IP (it lands in unicast/chrony/SANs).
    expect(() =>
      DesiredStateSchema.parse(
        state({ nodeId: 'node-a', nodes: [{ ...nodes3[0], address: 'fw-a.lan' }, nodes3[1]] }),
      ),
    ).toThrow(/must be an IP address/);
    // Legacy pair claiming ha-3-node with no declared nodes (D3).
    expect(() =>
      DesiredStateSchema.parse(
        state(
          { peerAddress: '10.0.0.2' },
          { identity: { topology: 'ha-3-node', superMode: true } },
        ),
      ),
    ).toThrow(/at least 3 ha\.nodes/);
    // Degraded 2-node remains permitted (warn, do not block, N5).
    const degraded = DesiredStateSchema.parse(
      state(
        { nodeId: 'node-a', nodes: nodes3.slice(0, 2) },
        { identity: { topology: 'degraded-2-node', superMode: true } },
      ),
    );
    expect(degraded.ha?.nodes).toHaveLength(2);
  });

  it('kea hook is pair-only in an N-node topology', async () => {
    const { compileKeaHaHook } = await import('./index.js');
    const haFor = (nodeId: string) =>
      HighAvailabilityConfigSchema.parse({ enabled: true, nodeId, nodes: nodes3 });
    const primary = compileKeaHaHook(haFor('node-a'), '10.0.0.1', { osFamily: 'debian' }) as any;
    expect(primary.parameters['high-availability'][0]['this-server-name']).toBe('axon-primary');
    expect(primary.parameters['high-availability'][0].peers[1].url).toContain('10.0.0.2');
    const standby = compileKeaHaHook(haFor('node-b'), '10.0.0.2', { osFamily: 'debian' }) as any;
    expect(standby.parameters['high-availability'][0]['this-server-name']).toBe('axon-secondary');
    expect(standby.parameters['high-availability'][0].peers[0].url).toContain('10.0.0.1');
    expect(() => compileKeaHaHook(haFor('node-c'), '10.0.0.3', { osFamily: 'debian' })).toThrow(
      /pair-only/,
    );
  });

  it('sqlite sync config derives peer and role from the topology', async () => {
    const { compileSqliteSyncConfig } = await import('./index.js');
    const ha = HighAvailabilityConfigSchema.parse({
      enabled: true,
      nodeId: 'node-c',
      nodes: nodes3,
      sqliteSync: { enabled: true },
    });
    const cfg = compileSqliteSyncConfig(ha, '10.0.0.3');
    expect(cfg.nodeRole).toBe('backup');
    expect(cfg.peerAddress).toBe('10.0.0.1');
  });
});
