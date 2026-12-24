import { describe, expect, it } from 'vitest';
import { DesiredStateSchema, HaFencingConfigSchema, HighAvailabilityConfigSchema } from '../../schemas/index.js';
import { directoryShapeFromState, fencedDirectoryUri, haDirectoryVip } from '../../ldap/shape.js';
import { compileFreeRadiusLdapModule } from '../freeradius/index.js';
import { decknexusHook } from '../decknexus-integration.js';
import { compileKeepalived } from './index.js';
import { haFailbackEligible, haFencingAssessment, haPkiSanIps } from './topology.js';

// Quorum write fencing slice 1 (grill-me F1-F10): schema +
// topology/fencing model + VIP-centric consumer rendering.
// Flag default-off; flag-off rendering byte-identical (F10).

const nodes3 = [
  { id: 'node-a', address: '10.0.0.1', role: 'master' as const, vrrpPriority: 150 },
  { id: 'node-b', address: '10.0.0.2', role: 'backup' as const, vrrpPriority: 120 },
  { id: 'node-c', address: '10.0.0.3', role: 'backup' as const, vrrpPriority: 110 },
];
const vrrp = [{ name: 'lan', interface: 'eth0', virtualIps: ['10.0.0.254/24'], priority: 150 }];

function fencedState(fencing: Record<string, unknown> = { enabled: true }, extra: Record<string, unknown> = {}) {
  return DesiredStateSchema.parse({
    system: { domain: 'example.org' },
    identity: { domain: 'example.org', baseDn: 'dc=example,dc=org' },
    ha: { enabled: true, nodeId: 'node-a', nodes: nodes3, vrrpInstances: vrrp, fencing },
    ...extra,
  });
}

describe('ha.fencing schema (slice 1)', () => {
  it('defaults: disabled, 90s promotion, 600s failback stability', () => {
    expect(HaFencingConfigSchema.parse({})).toEqual({
      enabled: false,
      promotionTimeoutSeconds: 90,
      failbackStabilitySeconds: 600,
    });
    const ha = HighAvailabilityConfigSchema.parse({ enabled: true });
    expect(ha.fencing).toEqual({
      enabled: false,
      promotionTimeoutSeconds: 90,
      failbackStabilitySeconds: 600,
    });
  });

  it('timeout bounds are schema-enforced (F7)', () => {
    expect(() => HaFencingConfigSchema.parse({ promotionTimeoutSeconds: 29 })).toThrow();
    expect(() => HaFencingConfigSchema.parse({ promotionTimeoutSeconds: 1801 })).toThrow();
    expect(HaFencingConfigSchema.parse({ promotionTimeoutSeconds: 30 }).promotionTimeoutSeconds).toBe(30);
    expect(HaFencingConfigSchema.parse({ promotionTimeoutSeconds: 1800 }).promotionTimeoutSeconds).toBe(1800);
    expect(() => HaFencingConfigSchema.parse({ failbackStabilitySeconds: 59 })).toThrow();
    expect(() => HaFencingConfigSchema.parse({ failbackStabilitySeconds: 3601 })).toThrow();
  });

  it('sound fenced topology parses', () => {
    const parsed = fencedState({ enabled: true, promotionTimeoutSeconds: 120 });
    expect(parsed.ha?.fencing).toMatchObject({ enabled: true, promotionTimeoutSeconds: 120 });
  });

  it('fencing without ha.enabled / declared topology / VIP is fenced', () => {
    expect(() =>
      DesiredStateSchema.parse({
        ha: { enabled: false, nodeId: 'node-a', nodes: nodes3, vrrpInstances: vrrp, fencing: { enabled: true } },
      }),
    ).toThrow(/ha\.fencing\.enabled but ha\.enabled is false/);
    // Legacy peerAddress pair: no declared topology to take quorum of.
    expect(() =>
      DesiredStateSchema.parse({
        ha: { enabled: true, peerAddress: '10.0.0.2', vrrpInstances: vrrp, fencing: { enabled: true } },
      }),
    ).toThrow(/requires a declared topology/);
    expect(() =>
      DesiredStateSchema.parse({
        ha: { enabled: true, nodeId: 'node-a', nodes: nodes3, fencing: { enabled: true } },
      }),
    ).toThrow(/requires a VRRP VIP/);
    // Top-level virtualIps satisfies the VIP fence.
    const parsed = DesiredStateSchema.parse({
      ha: { enabled: true, nodeId: 'node-a', nodes: nodes3, fencing: { enabled: true } },
      virtualIps: [{ ip: '10.0.0.254', interface: 'eth0' }],
    });
    expect(parsed.ha?.fencing.enabled).toBe(true);
  });
});

describe('ha fencing assessment (slice 1)', () => {
  const ha = (fencing: Record<string, unknown> = { enabled: true }, nodes = nodes3) =>
    HighAvailabilityConfigSchema.parse({ enabled: true, nodeId: 'node-a', nodes, vrrpInstances: vrrp, fencing });

  it('quorum met: master is effective authority, not fenced', () => {
    const s = haFencingAssessment(ha(), ['node-a', 'node-b'], { epoch: 7 });
    expect(s).toMatchObject({
      fencingEnabled: true,
      declaredNodeCount: 3,
      quorumSize: 2,
      liveNodeCount: 2,
      quorumMet: true,
      fenced: false,
      promoted: false,
      effectiveAuthorityNodeId: 'node-a',
      epoch: 7,
    });
  });

  it('master dead but quorum met: highest-priority live backup holds authority', () => {
    const s = haFencingAssessment(ha(), ['node-b', 'node-c']);
    expect(s.fenced).toBe(false);
    expect(s.effectiveAuthorityNodeId).toBe('node-b');
  });

  it('no quorum: fenced, no authority (F1); unknown ids never count', () => {
    const s = haFencingAssessment(ha(), ['node-a', 'node-z']);
    expect(s).toMatchObject({ liveNodeCount: 1, quorumMet: false, fenced: true, effectiveAuthorityNodeId: null });
  });

  it('2-node survivor auto-promotes only after the promotion timeout (F2/F7)', () => {
    const two = ha({ enabled: true }, nodes3.slice(0, 2));
    expect(haFencingAssessment(two, ['node-b'], { peerUnreachableForSeconds: 89 })).toMatchObject({
      fenced: true,
      promoted: false,
      effectiveAuthorityNodeId: null,
    });
    expect(haFencingAssessment(two, ['node-b'], { peerUnreachableForSeconds: 90 })).toMatchObject({
      fenced: false,
      promoted: true,
      effectiveAuthorityNodeId: 'node-b',
    });
  });

  it('flag off: declared master writes, never fenced (F10)', () => {
    const s = haFencingAssessment(ha({ enabled: false }), ['node-b']);
    expect(s).toMatchObject({ fencingEnabled: false, fenced: false, effectiveAuthorityNodeId: 'node-a' });
  });

  it('fencing requested without a topology fails closed', () => {
    const legacy = HighAvailabilityConfigSchema.parse({
      enabled: true,
      peerAddress: '10.0.0.2',
      fencing: { enabled: true },
    });
    expect(haFencingAssessment(legacy, [])).toMatchObject({ fenced: true, effectiveAuthorityNodeId: null });
  });

  it('failback needs stability window plus zero lag (F8)', () => {
    expect(haFailbackEligible({ stableForSeconds: 599, replicationLagSeconds: 0 })).toBe(false);
    expect(haFailbackEligible({ stableForSeconds: 600, replicationLagSeconds: 1 })).toBe(false);
    expect(haFailbackEligible({ stableForSeconds: 600, replicationLagSeconds: 0 })).toBe(true);
  });
});

describe('VIP-centric consumer rendering (F5/F10)', () => {
  it('VIP resolution: vrrpInstances first, CIDR stripped, top-level fallback', () => {
    expect(haDirectoryVip(fencedState())).toBe('10.0.0.254');
    expect(haDirectoryVip({ virtualIps: [{ ip: '10.0.0.253/24' }] })).toBe('10.0.0.253');
    expect(haDirectoryVip({ ha: { vrrpInstances: [{ virtualIps: ['fd00::254/64'] }] } })).toBe('fd00::254');
    expect(haDirectoryVip({ ha: { vrrpInstances: [{ virtualIps: ['evil;rm'] }] } })).toBe('');
    expect(fencedDirectoryUri({ ha: { enabled: true, fencing: { enabled: true }, vrrpInstances: [{ virtualIps: ['fd00::254/64'] }] } })).toBe(
      'ldaps://[fd00::254]:636',
    );
  });

  it('flag on: shape + FreeRADIUS + DeckNexus render the VIP endpoint', () => {
    const state = fencedState();
    expect(directoryShapeFromState(state).uri).toBe('ldaps://10.0.0.254:636');
    const radius = compileFreeRadiusLdapModule(directoryShapeFromState(state));
    expect(radius).toContain("\tserver = 'ldaps://10.0.0.254:636'");
    expect(radius).not.toContain('127.0.0.1');
    const deck = decknexusHook.compileFiles?.({
      system: { domain: 'example.org' },
      identity: { domain: 'example.org', baseDn: 'dc=example,dc=org', backend: 'openldap' },
      decknexus: { enabled: true },
      ha: state.ha,
    } as never);
    expect(deck?.files[0].content).toContain('DECKNEXUS_LDAP_URL=ldaps://10.0.0.254:636');
  });

  it('flag off negative control: byte-identical to pre-fencing rendering (F10)', () => {
    // Pre-change expectations, verbatim: OpenLDAP loopback shape URI,
    // FreeRADIUS server line, DeckNexus env URL.
    const off = fencedState({ enabled: false });
    const absent = DesiredStateSchema.parse({
      system: { domain: 'example.org' },
      identity: { domain: 'example.org', baseDn: 'dc=example,dc=org' },
      ha: { enabled: true, nodeId: 'node-a', nodes: nodes3, vrrpInstances: vrrp },
    });
    for (const state of [off, absent]) {
      expect(fencedDirectoryUri(state)).toBeUndefined();
      expect(directoryShapeFromState(state).uri).toBe('ldap://127.0.0.1:389');
      expect(compileFreeRadiusLdapModule(directoryShapeFromState(state))).toContain(
        "\tserver = 'ldap://127.0.0.1:389'",
      );
    }
    // Whole-module equality: flag-off module == module from a state
    // with no ha section at all (the pre-fencing input shape).
    const noHa = DesiredStateSchema.parse({
      system: { domain: 'example.org' },
      identity: { domain: 'example.org', baseDn: 'dc=example,dc=org' },
    });
    expect(compileFreeRadiusLdapModule(directoryShapeFromState(off))).toBe(
      compileFreeRadiusLdapModule(directoryShapeFromState(noHa)),
    );
    const deck = decknexusHook.compileFiles?.({
      system: { domain: 'example.org' },
      identity: { domain: 'example.org', baseDn: 'dc=example,dc=org', backend: 'openldap' },
      decknexus: { enabled: true },
      ha: off.ha,
    } as never);
    expect(deck?.files[0].content).toContain('DECKNEXUS_LDAP_URL=ldap://127.0.0.1:389');
  });

  it('replication-adjacent rendering unchanged: keepalived identical on/off', () => {
    const on = fencedState().ha!;
    const off = fencedState({ enabled: false }).ha!;
    expect(compileKeepalived(on)).toBe(compileKeepalived(off));
  });
});

describe('haPkiSanIps VIP SAN (slice 4)', () => {
  it('fencing on: declared nodes plus the directory VIP, last', () => {
    expect(haPkiSanIps(fencedState())).toEqual(['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.254']);
  });

  it('flag off / absent / ha disabled: exactly the declared nodes (F10)', () => {
    const nodesOnly = ['10.0.0.1', '10.0.0.2', '10.0.0.3'];
    expect(haPkiSanIps(fencedState({ enabled: false }))).toEqual(nodesOnly);
    expect(
      haPkiSanIps({
        ha: { enabled: true, nodes: nodes3, vrrpInstances: vrrp },
      }),
    ).toEqual(nodesOnly);
    expect(
      haPkiSanIps({
        ha: { enabled: false, fencing: { enabled: true }, nodes: nodes3, vrrpInstances: vrrp },
      }),
    ).toEqual(nodesOnly);
    expect(haPkiSanIps(undefined)).toEqual([]);
    expect(haPkiSanIps(null)).toEqual([]);
  });

  it('top-level virtualIps fallback; VIP already a node is not duplicated', () => {
    expect(
      haPkiSanIps({
        ha: { enabled: true, fencing: { enabled: true }, nodes: nodes3 },
        virtualIps: [{ ip: '10.0.0.254' }],
      }),
    ).toEqual(['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.254']);
    expect(
      haPkiSanIps({
        ha: {
          enabled: true,
          fencing: { enabled: true },
          nodes: nodes3,
          vrrpInstances: [{ virtualIps: ['10.0.0.2/24'] }],
        },
      }),
    ).toEqual(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
  });
});
