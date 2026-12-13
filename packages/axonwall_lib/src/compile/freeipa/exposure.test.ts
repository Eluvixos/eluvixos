import { describe, expect, it } from 'vitest';
import {
  FREEIPA_DOGTAG_INTERNAL_PORTS,
  compileFreeIpaExposure,
} from './exposure.js';
import { collectRecordDeclarations } from '../records/index.js';
import type { DesiredState } from '../../schemas/index.js';

// Capability program Phase 4 slice 4.6: HAProxy TCP fronting, SRV
// record declarations, Unbound overrides, Dogtag ports never
// exposed. SPIKE-GATED live SAN/SSSD proof (D18).

function state(over: Record<string, unknown> = {}): Partial<DesiredState> {
  return {
    k3s: { enabled: true },
    identity: { domain: 'id.example.com', topology: 'ha-3-node', superMode: true },
    freeipa: { enabled: true, mode: 'ha', replicas: 3 },
    plugins: [
      { id: 'freeipa', enabled: true },
      { id: 'haproxy', enabled: true },
    ],
    virtualIps: [{ interface: 'lan', ip: '10.0.0.10' }],
    ...over,
  } as Partial<DesiredState>;
}

describe('compileFreeIpaExposure (4.6)', () => {
  it('fronts 389/636/88/464 on the VIP with per-server backends', () => {
    const plan = compileFreeIpaExposure(state());
    expect(plan.enabled).toBe(true);
    expect(plan.exposedPorts).toEqual([389, 636, 88, 464]);
    for (const port of [389, 636, 88, 464]) {
      expect(plan.haproxyTcp).toContain(`bind 10.0.0.10:${port}`);
    }
    expect(plan.haproxyTcp).toContain('server freeipa ipa.id.example.com:636');
    expect(plan.haproxyTcp).toContain('server freeipa-3 ipa3.id.example.com:88');
    expect(plan.haproxyTcp).toContain('mode tcp');
  });

  it('never exposes Dogtag internal ports (asserted)', () => {
    const plan = compileFreeIpaExposure(state());
    for (const port of FREEIPA_DOGTAG_INTERNAL_PORTS) {
      expect(plan.exposedPorts).not.toContain(port);
      expect(plan.haproxyTcp).not.toMatch(new RegExp(`:${port}\\b`));
      expect(JSON.stringify(plan.recordDeclarations)).not.toContain(` ${port} `);
    }
  });

  it('declares SRV/TXT/CNAME/A records that the collector accepts', () => {
    const plan = compileFreeIpaExposure(state());
    const names = plan.recordDeclarations.map((d) => `${d.name} ${d.type}`);
    for (const want of [
      '_ldap._tcp SRV',
      '_ldaps._tcp SRV',
      '_kerberos._tcp SRV',
      '_kerberos._udp SRV',
      '_kpasswd._tcp SRV',
      '_kpasswd._udp SRV',
      '_kerberos TXT',
      'ipa-ca CNAME',
      'ipa A',
    ]) {
      expect(names).toContain(want);
    }
    const collected = collectRecordDeclarations(plan.recordDeclarations, ['id.example.com']);
    expect(collected.warnings).toEqual([]);
    const rendered = (collected.byZone.get('id.example.com') ?? []).map((r) => r.rendered);
    expect(rendered.some((r) => r.includes('636 ipa.id.example.com.'))).toBe(true);
    expect(rendered.some((r) => r === 'ipa.id.example.com.')).toBe(true);
  });

  it('pins FQDNs in Unbound and forwards the identity zone when servers known', () => {
    const plan = compileFreeIpaExposure(state(), { ipaDnsServers: ['10.43.0.53'] });
    expect(plan.unboundOverrides).toContain('ipa.id.example.com');
    expect(plan.unboundOverrides).toContain('10.0.0.10');
    expect(plan.unboundOverrides).toContain('forward-zone:');
    expect(plan.unboundOverrides).toContain('forward-addr: 10.43.0.53');
    const unknown = compileFreeIpaExposure(state());
    expect(unknown.warnings.join(' ')).toContain('Unbound forwarding');
  });

  it('exposure toggles remove frontends and declarations together', () => {
    const plan = compileFreeIpaExposure(
      state({
        freeipa: {
          enabled: true,
          mode: 'ha',
          replicas: 3,
          exposure: { ldap: false, ldaps: true, kerberos: false, kpasswd: false, webUi: false },
        },
      }),
    );
    expect(plan.exposedPorts).toEqual([636]);
    expect(plan.haproxyTcp).not.toContain(':389');
    expect(plan.recordDeclarations.some((d) => d.name.startsWith('_kerberos'))).toBe(false);
    expect(plan.webUi).toBeNull();
  });

  it('web UI shape and UDP spike-gate flag', () => {
    const plan = compileFreeIpaExposure(state());
    expect(plan.webUi).toEqual({
      host: 'ipa.id.example.com',
      namespace: 'freeipa',
      service: 'freeipa',
      port: 443,
    });
    expect(plan.warnings.join(' ')).toContain('UDP');
    expect(plan.warnings.join(' ')).toContain('spike-gated');
  });

  it('disabled FreeIPA exposes nothing', () => {
    const plan = compileFreeIpaExposure(state({ freeipa: { enabled: false } }));
    expect(plan.enabled).toBe(false);
    expect(plan.haproxyTcp).toBe('');
    expect(plan.recordDeclarations).toEqual([]);
  });
});
