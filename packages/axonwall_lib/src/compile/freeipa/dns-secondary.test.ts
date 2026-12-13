import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../../schemas/index.js';
import { compileDnsAuthority } from '../dns-authority-integration.js';
import { compileDnsSecondaryArrangement } from './dns-secondary.js';

// Capability program Phase 4 slice 4.14: host BIND secondary of the
// IPA identity zone, Unbound forward flip + rollback, Kea dhcp.
// escape hatch. Live AXFR/NOTIFY spike-gated (D18).

function stateWith(dnsSecondary: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  return DesiredStateSchema.parse({
    capabilities: { k3sEnabled: true },
    identity: { backend: 'freeipa', domain: 'id.example.org', topology: 'single' },
    dnsAuthority: { enabled: true, backend: 'freeipa' },
    freeipa: { enabled: true, dnsSecondary },
    ...extra,
  });
}

describe('dns secondary arrangement (4.14)', () => {
  it('secondary stanza, forward flip, dhcp escape hatch', () => {
    const a = compileDnsSecondaryArrangement(
      stateWith({ enabled: true, primaryServers: ['10.0.0.11', '10.0.0.12'], tsigKeyName: 'ipa-axfr' }),
    );
    expect(a.enabled).toBe(true);
    expect(a.namedConfSecondary).toContain('zone "id.example.org"');
    expect(a.namedConfSecondary).toContain('type secondary;');
    expect(a.namedConfSecondary).toContain('primaries { 10.0.0.11 key "ipa-axfr"; 10.0.0.12 key "ipa-axfr"; };');
    expect(a.namedConfSecondary).toContain('allow-transfer { none; };');
    // Kea escape hatch: dhcp. stays host-BIND primary dynamic.
    expect(a.namedConfDhcpPrimary).toContain('zone "dhcp.id.example.org"');
    expect(a.namedConfDhcpPrimary).toContain('type primary;');
    // Unbound forward: IPA primaries, host secondary fallback,
    // dhcp. always to host BIND side port.
    expect(a.unboundForward).toContain('name: "id.example.org"');
    expect(a.unboundForward).toContain('forward-addr: 10.0.0.11');
    expect(a.unboundForward).toContain('forward-addr: 127.0.0.1@5354');
    expect(a.unboundForward).toContain('name: "dhcp.id.example.org"');
    // Rollback forward: host BIND only.
    expect(a.unboundForwardRollback).not.toContain('10.0.0.11');
    expect(a.unboundForwardRollback).toContain('forward-addr: 127.0.0.1@5354');
  });

  it('disabled/incomplete arrangements emit nothing', () => {
    expect(compileDnsSecondaryArrangement(stateWith({ enabled: false })).enabled).toBe(false);
    const bad = compileDnsSecondaryArrangement(
      stateWith({ enabled: true, primaryServers: ['not-an-ip'] }),
    );
    expect(bad.enabled).toBe(false);
    expect(bad.warnings.join(' ')).toContain('not an IP');
  });

  it('validation fences secondary without IPA DNS or primaries', () => {
    expect(() =>
      DesiredStateSchema.parse({
        capabilities: { k3sEnabled: true },
        identity: { domain: 'id.example.org', topology: 'single' },
        freeipa: { enabled: true, dnsEnabled: false, dnsSecondary: { enabled: true, primaryServers: ['10.0.0.11'] } },
      }),
    ).toThrow(/dnsSecondary requires freeipa\.dnsEnabled/);
    expect(() => stateWith({ enabled: true, primaryServers: [] })).toThrow(/primaryServers/);
  });

  it('host named.conf carries secondary-only config under freeipa backend', () => {
    const state = stateWith({ enabled: true, primaryServers: ['10.0.0.11'] });
    const arrangement = compileDnsSecondaryArrangement(state);
    const compiled = compileDnsAuthority(state.dnsAuthority, {
      secondaryArrangement: {
        namedConfSecondary: arrangement.namedConfSecondary,
        namedConfDhcpPrimary: arrangement.namedConfDhcpPrimary,
      },
    });
    expect(compiled).not.toBeNull();
    expect(compiled!.namedConf).toContain('type secondary;');
    expect(compiled!.namedConf).toContain('zone "dhcp.id.example.org"');
    expect(compiled!.namedConf).not.toContain('type primary;\n\tfile "/var/lib/bind/axonwall/zones');
    // Without the arrangement, freeipa backend stays out entirely.
    expect(compileDnsAuthority(state.dnsAuthority)).toBeNull();
  });
});
