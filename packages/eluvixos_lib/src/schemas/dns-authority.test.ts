import { describe, expect, it } from 'vitest';
import { DesiredStateSchema, DnsAuthorityConfigSchema } from './index.js';
import {
  disablePluginWithDependents,
  enablePluginWithDependencies,
  findPluginById,
  isPluginEnabled,
} from '../plugins/index.js';

// Capability program slice 1.4: dnsAuthority DesiredState section
// (field contract matches the axonwall/plugins dns-authority
// compiler) + manifest literal.

describe('DnsAuthorityConfigSchema', () => {
  it('defaults match the plugins compiler contract', () => {
    const cfg = DnsAuthorityConfigSchema.parse({});
    expect(cfg.enabled).toBe(false);
    expect(cfg.backend).toBe('bind9');
    expect(cfg.listenPort).toBe(5354);
    expect(cfg.dynamicSubdomain).toBe('dhcp');
    expect(cfg.tsigKeyName).toBe('axonwall-ddns');
    expect(cfg.defaultTtl).toBe(3600);
    expect(cfg.zones).toEqual([]);
  });

  it('accepts zones with records and reverse zones', () => {
    const cfg = DnsAuthorityConfigSchema.parse({
      enabled: true,
      zones: [
        {
          name: 'home.arpa',
          records: [{ name: 'nas', type: 'A', value: '192.168.1.10' }],
        },
      ],
      reverseZones: ['1.168.192.in-addr.arpa'],
    });
    expect(cfg.zones[0]?.records[0]?.name).toBe('nas');
  });

  it('rejects .local zones (negative control, naming policy D2)', () => {
    expect(
      DnsAuthorityConfigSchema.safeParse({ zones: [{ name: 'axonwall.local' }] }).success,
    ).toBe(false);
    expect(
      DnsAuthorityConfigSchema.safeParse({ reverseZones: ['local'] }).success,
    ).toBe(false);
  });

  it('rejects a TSIG secret-shaped key name and bad dynamic subdomain', () => {
    expect(
      DnsAuthorityConfigSchema.safeParse({ tsigKeyName: 'aGVsbG8td29ybGQ=' }).success,
    ).toBe(false);
    expect(
      DnsAuthorityConfigSchema.safeParse({ dynamicSubdomain: 'two.labels' }).success,
    ).toBe(false);
    expect(DnsAuthorityConfigSchema.parse({ dynamicSubdomain: '' }).dynamicSubdomain).toBe('');
  });
});

describe('dnsAuthority cross-field rules', () => {
  it('FreeIPA DNS backend requires the FreeIPA identity backend (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      dnsAuthority: { enabled: true, backend: 'freeipa' },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.some((i) => i.message.includes('identity.backend freeipa'))).toBe(true);
    }
  });

  it('BIND side port must differ from the Unbound resolver port (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      dns: { enabled: true, listenPort: 5354 },
      dnsAuthority: { enabled: true, listenPort: 5354 },
    });
    expect(res.success).toBe(false);
  });

  it('host BIND alongside FreeIPA identity is allowed (SRV publishing shape)', () => {
    const res = DesiredStateSchema.safeParse({
      k3s: { enabled: true },
      identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
      dnsAuthority: { enabled: true, backend: 'bind9', zones: [{ name: 'example.com' }] },
    });
    expect(res.success).toBe(true);
  });
});

describe('dns-authority manifest + enablement', () => {
  it('manifest mirrors the plugins plugin.json contract', () => {
    const m = findPluginById('dns-authority');
    expect(m).toBeDefined();
    expect(m?.version).toBe('0.1.0');
    expect(m?.defaultEnabled).toBe(false);
    expect(m?.dependencies).toEqual([]);
    expect(m?.provides).toEqual(['dns-authority']);
    expect(m?.systemdUnits).toEqual(['bind9', 'kea-dhcp-ddns-server']);
    expect(m?.packages?.debian).toEqual(['bind9', 'kea-dhcp-ddns-server']);
    expect(m?.packages?.alpine).toEqual(['bind', 'kea']);
    expect(m?.menuEntry?.path).toBe('/services/dns-authority');
    expect(['Eluvixos/plugins', 'axonwall/plugins']).toContain(m?.source?.repo);
  });

  it('enable/disable syncs the dnsAuthority section', () => {
    const fresh = DesiredStateSchema.parse({});
    expect(isPluginEnabled('dns-authority', fresh)).toBe(false);
    const en = enablePluginWithDependencies('dns-authority', fresh);
    expect(en.state.dnsAuthority?.enabled).toBe(true);
    expect(isPluginEnabled('dns-authority', en.state)).toBe(true);
    const dis = disablePluginWithDependents('dns-authority', en.state);
    expect(dis.state.dnsAuthority?.enabled).toBe(false);
    expect(isPluginEnabled('dns-authority', dis.state)).toBe(false);
  });
});
