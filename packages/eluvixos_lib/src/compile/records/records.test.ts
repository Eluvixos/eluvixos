import { describe, expect, it } from 'vitest';
import {
  collectRecordDeclarations,
  renderZoneRecords,
  type DnsRecordDeclaration,
} from './index.js';

// Capability program slice 1.3: record declarations, N9 first-wins
// conflict policy (reconciled with the plugins dns-authority
// compiler), and the golden declaration-to-zone rendering.

const ZONES = ['example.com', 'id.example.com'];

describe('collectRecordDeclarations', () => {
  it('routes declarations to zones (declared, inferred longest-suffix, FQDN names)', () => {
    const { byZone, warnings } = collectRecordDeclarations(
      [
        { zone: 'example.com', name: '@', type: 'MX', value: '10 mail.example.com', owner: 'mail-gateway' },
        { name: '_ldap._tcp.id.example.com', type: 'SRV', value: '0 100 389 ipa1.id.example.com', owner: 'freeipa' },
        { name: 'www', zone: 'example.com', type: 'A', value: '192.0.2.10', owner: 'dns-authority' },
      ],
      ZONES,
    );
    expect(warnings).toEqual([]);
    expect(byZone.get('example.com')).toHaveLength(2);
    const srv = byZone.get('id.example.com')?.[0];
    expect(srv?.name).toBe('_ldap._tcp');
    expect(srv?.rendered).toBe('0 100 389 ipa1.id.example.com.');
  });

  it('golden: declaration set renders to zone-file lines', () => {
    const declarations: DnsRecordDeclaration[] = [
      { zone: 'example.com', name: '@', type: 'MX', value: 'mail.example.com', priority: 10, owner: 'mail-gateway' },
      { zone: 'example.com', name: '@', type: 'TXT', value: 'v=spf1 mx -all', owner: 'mail-gateway' },
      { zone: 'example.com', name: '_dmarc', type: 'TXT', value: 'v=DMARC1; p=reject', owner: 'mail-gateway' },
      { zone: 'example.com', name: 'autoconfig', type: 'CNAME', value: 'mail.example.com', owner: 'mail-gateway' },
      { zone: 'example.com', name: 'ns1', type: 'A', value: '192.0.2.53', ttl: 300, owner: 'dns-authority' },
    ];
    const { byZone, warnings } = collectRecordDeclarations(declarations, ['example.com']);
    expect(warnings).toEqual([]);
    expect(renderZoneRecords(byZone.get('example.com')!)).toBe(
      [
        // Sort order matches the plugins dns-authority renderer
        // (name localeCompare), so swapping renderers is byte-stable.
        '_dmarc 3600 IN TXT "v=DMARC1; p=reject"',
        '@ 3600 IN MX 10 mail.example.com.',
        '@ 3600 IN TXT "v=spf1 mx -all"',
        'autoconfig 3600 IN CNAME mail.example.com.',
        'ns1 300 IN A 192.0.2.53',
        '',
      ].join('\n'),
    );
  });

  it('N9 first-wins: cross-owner conflict keeps the first and warns (negative control)', () => {
    const { byZone, warnings } = collectRecordDeclarations(
      [
        { zone: 'example.com', name: 'www', type: 'A', value: '192.0.2.1', owner: 'dns-authority' },
        { zone: 'example.com', name: 'www', type: 'A', value: '192.0.2.2', owner: 'some-plugin' },
      ],
      ZONES,
    );
    const records = byZone.get('example.com')!;
    expect(records).toHaveLength(1);
    expect(records[0]?.rendered).toBe('192.0.2.1');
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("keeping dns-authority's");
  });

  it('identical re-declarations dedupe; same-owner multi-value records coexist', () => {
    const { byZone, warnings } = collectRecordDeclarations(
      [
        { zone: 'example.com', name: '@', type: 'TXT', value: 'v=spf1 mx -all', owner: 'mail-gateway' },
        { zone: 'example.com', name: '@', type: 'TXT', value: 'v=spf1 mx -all', owner: 'mail-gateway' },
        { zone: 'example.com', name: '@', type: 'NS', value: 'ns1.example.com', owner: 'dns-authority' },
        { zone: 'example.com', name: '@', type: 'NS', value: 'ns2.example.com', owner: 'dns-authority' },
      ],
      ZONES,
    );
    expect(warnings).toEqual([]);
    expect(byZone.get('example.com')).toHaveLength(3);
  });

  it('rejects CNAME coexistence in both orders (negative control)', () => {
    const a = collectRecordDeclarations(
      [
        { zone: 'example.com', name: 'www', type: 'A', value: '192.0.2.1', owner: 'x' },
        { zone: 'example.com', name: 'www', type: 'CNAME', value: 'other.example.com', owner: 'y' },
      ],
      ZONES,
    );
    expect(a.byZone.get('example.com')).toHaveLength(1);
    expect(a.warnings[0]).toContain('CNAME www');

    const b = collectRecordDeclarations(
      [
        { zone: 'example.com', name: 'www', type: 'CNAME', value: 'other.example.com', owner: 'y' },
        { zone: 'example.com', name: 'www', type: 'A', value: '192.0.2.1', owner: 'x' },
      ],
      ZONES,
    );
    expect(b.byZone.get('example.com')).toHaveLength(1);
    expect(b.warnings[0]).toContain('CNAME exists');
  });

  it('drops declarations for unconfigured zones and rejects injection-shaped values', () => {
    const { byZone, warnings } = collectRecordDeclarations(
      [
        { zone: 'other.example', name: '@', type: 'A', value: '192.0.2.1', owner: 'x' },
        { zone: 'example.com', name: 'www', type: 'A', value: '192.0.2.1; evil', owner: 'x' },
        { zone: 'example.com', name: 'www', type: 'A', value: '999.0.2.1', owner: 'x' },
        { zone: 'example.com', name: 'www', type: 'BOGUS', value: 'x', owner: 'x' },
        { zone: 'example.com', name: 'bad name!', type: 'A', value: '192.0.2.1', owner: 'x' },
      ],
      ZONES,
    );
    expect(byZone.get('example.com')).toHaveLength(0);
    expect(warnings).toHaveLength(5);
    expect(warnings[0]).toContain('no matching static zone');
  });
});
