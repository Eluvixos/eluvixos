import { describe, expect, it } from 'vitest';
import { DesiredStateSchema, DnsAuthorityConfigSchema } from '../schemas/index.js';
import { compileDnsAuthority } from './dns-authority-integration.js';
import { compileUnbound } from './unbound/index.js';
import { compileKeaDhcp4 } from './kea/index.js';
import { compileNftables } from './nft/index.js';

// Capability program slices 1.5-1.6: BIND9 authoritative compiler
// integration, Unbound forwarding, Kea D2. Goldens + fail-closed
// negative controls (no TSIG secret, journal preservation shape,
// .local refusal, side port never opened by nft).

const SECRET = 'dGVzdC10c2lnLXNlY3JldC1mb3ItdGVzdHMtb25seQ==';

function config(overrides: Record<string, unknown> = {}) {
  return DnsAuthorityConfigSchema.parse({
    enabled: true,
    zones: [
      {
        name: 'home.arpa',
        records: [{ name: 'nas', type: 'A', value: '192.168.1.10' }],
      },
    ],
    reverseZones: ['1.168.192.in-addr.arpa'],
    ...overrides,
  });
}

describe('compileDnsAuthority', () => {
  it('golden: authoritative-only named.conf on the side port', () => {
    const compiled = compileDnsAuthority(config(), { serial: 2026121301, tsigSecret: SECRET })!;
    expect(compiled.listenPort).toBe(5354);
    expect(compiled.namedConf).toContain('listen-on port 5354 { any; };');
    expect(compiled.namedConf).toContain('recursion no;');
    expect(compiled.namedConf).toContain('allow-recursion { none; };');
    expect(compiled.namedConf).toContain('zone "home.arpa" {');
    expect(compiled.namedConf).toContain('zone "dhcp.home.arpa" {');
    expect(compiled.namedConf).toContain('zone "1.168.192.in-addr.arpa" {');
    expect(compiled.namedConf).toContain('allow-transfer { none; };');
    expect(compiled.namedConf).toContain('update-policy { grant "axonwall-ddns" zonesub ANY; };');
    expect(compiled.staticZones).toEqual(['home.arpa']);
    expect(compiled.dynamicZones).toEqual(['dhcp.home.arpa', '1.168.192.in-addr.arpa']);
  });

  it('golden: static zone file renders DesiredState records + declarations', () => {
    const compiled = compileDnsAuthority(config(), {
      serial: 42,
      declarations: [
        { zone: 'home.arpa', name: '@', type: 'MX', value: '10 mail.home.arpa', owner: 'mail-gateway' },
      ],
    })!;
    const zone = compiled.staticZoneFiles[0]!;
    expect(zone.path).toBe('/var/lib/bind/axonwall/zones/db.home.arpa');
    expect(zone.content).toContain('$ORIGIN home.arpa.');
    expect(zone.content).toContain('@ IN SOA ns1.home.arpa. hostmaster.home.arpa. ( 42 ');
    expect(zone.content).toContain('nas 3600 IN A 192.168.1.10');
    expect(zone.content).toContain('@ 3600 IN MX 10 mail.home.arpa.');
    // Daemon-mediated records block (DKIM selector TXT): present and
    // empty at compile time -- the public key is daemon-generated.
    expect(zone.content).toContain(
      '; BEGIN axonwall mediated records (daemon-managed)\n; END axonwall mediated records\n',
    );
    // Exactly one marker block: the pinned submodule compiler emits
    // it and the integration layer must not append a second one.
    expect(zone.content.match(/BEGIN axonwall mediated records/g)).toHaveLength(1);
    expect(zone.content.match(/END axonwall mediated records/g)).toHaveLength(1);
    expect(zone.content).not.toContain('_domainkey');
  });

  it('mediated-records marker never lands in journal-owned seed zones (negative control)', () => {
    const compiled = compileDnsAuthority(config(), { serial: 42, tsigSecret: SECRET })!;
    for (const seed of compiled.seedZoneFiles) {
      expect(seed.content).not.toContain('mediated records');
    }
  });

  it('journal preservation: dynamic zones are seeds in a separate tree, never static files', () => {
    const compiled = compileDnsAuthority(config(), { serial: 42, tsigSecret: SECRET })!;
    // Regeneration only ever rewrites staticZoneFiles; dynamic data
    // lives under the dynamic tree with a journal, seeded once.
    expect(compiled.staticZoneFiles.map((f) => f.path)).toEqual([
      '/var/lib/bind/axonwall/zones/db.home.arpa',
    ]);
    expect(compiled.seedZoneFiles.map((f) => f.path)).toEqual([
      '/var/lib/bind/axonwall/dynamic/db.dhcp.home.arpa',
      '/var/lib/bind/axonwall/dynamic/db.1.168.192.in-addr.arpa',
    ]);
    for (const seed of compiled.seedZoneFiles) {
      expect(seed.content).toContain('BIND journal owns this zone. Do not edit or regenerate.');
    }
    expect(compiled.namedConf).toContain(
      'journal "/var/lib/bind/axonwall/dynamic/db.dhcp.home.arpa.jnl";',
    );
    // Recompiling with different static content cannot touch seeds:
    const again = compileDnsAuthority(
      config({
        zones: [{ name: 'home.arpa', records: [{ name: 'nas', type: 'A', value: '192.168.1.99' }] }],
      }),
      { serial: 43, tsigSecret: SECRET },
    )!;
    expect(again.seedZoneFiles).toEqual(compiled.seedZoneFiles);
  });

  it('fail-closed without a TSIG secret: no update-policy, no Kea D2 (negative control)', () => {
    const compiled = compileDnsAuthority(config(), { serial: 42 })!;
    expect(compiled.namedConf).not.toContain('grant "axonwall-ddns"');
    expect(compiled.namedConf).not.toContain('key "axonwall-ddns"');
    // Daemon mediation markers are present for the daemon to fill.
    expect(compiled.namedConf).toContain('// BEGIN axonwall tsig (daemon-managed)');
    expect(compiled.namedConf).toContain('// BEGIN axonwall update-policy (daemon-managed)');
    expect(compiled.keaDdnsConf).toBeNull();
    expect(compiled.warnings.some((w) => w.includes('fail-closed'))).toBe(true);
  });

  it('fail-closed with an invalid TSIG secret (negative control)', () => {
    const compiled = compileDnsAuthority(config(), { serial: 42, tsigSecret: 'short!' })!;
    expect(compiled.keaDdnsConf).toBeNull();
    expect(compiled.warnings.some((w) => w.includes('not valid base64'))).toBe(true);
  });

  it('Kea D2 config: RFC 2136 to dynamic + reverse zones with TSIG key name', () => {
    const compiled = compileDnsAuthority(config(), { serial: 42, tsigSecret: SECRET })!;
    const d2 = JSON.parse(compiled.keaDdnsConf!);
    expect(d2.DhcpDdns['tsig-keys'][0].name).toBe('axonwall-ddns');
    expect(d2.DhcpDdns['tsig-keys'][0].algorithm).toBe('HMAC-SHA256');
    expect(d2.DhcpDdns['forward-ddns']['ddns-domains']).toEqual([
      {
        name: 'dhcp.home.arpa.',
        'key-name': 'axonwall-ddns',
        'dns-servers': [{ 'ip-address': '127.0.0.1', port: 5354 }],
      },
    ]);
    expect(d2.DhcpDdns['reverse-ddns']['ddns-domains'][0].name).toBe(
      '1.168.192.in-addr.arpa.',
    );
  });

  it('refuses .local zones at the compiler gate (negative control)', () => {
    const cfg = config();
    // Bypass schema validation the way a hand-edited state could.
    (cfg.zones as Array<{ name: string }>).push({ name: 'axonwall.local' } as never);
    const compiled = compileDnsAuthority(cfg, { serial: 42 })!;
    expect(compiled.staticZones).toEqual(['home.arpa']);
    expect(compiled.warnings.some((w) => w.includes('.local'))).toBe(true);
  });

  it('disabled or FreeIPA backend compiles to nothing', () => {
    expect(compileDnsAuthority(DnsAuthorityConfigSchema.parse({}))).toBeNull();
    expect(compileDnsAuthority(config({ backend: 'freeipa' }))).toBeNull();
  });

  it('secondary servers get AXFR/NOTIFY; invalid entries are dropped with warnings', () => {
    const compiled = compileDnsAuthority(
      config({ secondaryServers: ['192.168.1.2', 'not-an-ip'] }),
      { serial: 42, tsigSecret: SECRET },
    )!;
    expect(compiled.namedConf).toContain('allow-transfer { key "axonwall-ddns"; 192.168.1.2; };');
    expect(compiled.namedConf).toContain('also-notify { 192.168.1.2; };');
    expect(compiled.warnings.some((w) => w.includes('not-an-ip'))).toBe(true);
  });
});

describe('Unbound forwarding + Kea DHCP4 DDNS wiring', () => {
  it('Unbound forwards authority zones to the side port, fail-closed', () => {
    const dns = DesiredStateSchema.parse({}).dns;
    const { unboundConfig } = compileUnbound(dns, undefined, [], {
      authorityZones: ['home.arpa', '1.168.192.in-addr.arpa'],
      authorityPort: 5354,
    });
    expect(unboundConfig).toContain('local-zone: "home.arpa." transparent');
    expect(unboundConfig).toContain('name: "home.arpa."');
    expect(unboundConfig).toContain('forward-addr: 127.0.0.1@5354');
    expect(unboundConfig).toContain('forward-first: no');
    expect(unboundConfig).toContain('do-not-query-localhost: no');
  });

  it('Kea DHCP4 emits dhcp-ddns settings with the qualifying suffix, no secret', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [
        { name: 'lan', device: 'eth1', type: 'static', ipv4Address: '192.168.1.1/24', dhcpServer: true },
      ],
      dhcp: {
        enabled: true,
        subnets: [
          {
            interface: 'lan',
            subnet: '192.168.1.0/24',
            poolStart: '192.168.1.100',
            poolEnd: '192.168.1.200',
          },
        ],
      },
    });
    const { keaDhcp4Config } = compileKeaDhcp4(state.dhcp, state.interfaces, {
      ddns: { qualifyingSuffix: 'dhcp.home.arpa' },
    });
    const kea = JSON.parse(keaDhcp4Config);
    expect(kea.Dhcp4['dhcp-ddns']['enable-updates']).toBe(true);
    expect(kea.Dhcp4['dhcp-ddns']['server-port']).toBe(53001);
    expect(kea.Dhcp4['ddns-qualifying-suffix']).toBe('dhcp.home.arpa');
    expect(kea.Dhcp4['ddns-send-updates']).toBe(true);
    expect(keaDhcp4Config).not.toContain('secret');
  });
});

describe('compileNftables dns-authority integration', () => {
  it('emits named.conf + zones + managed config, forwards in Unbound, opens no nft port', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [
        { name: 'lan', device: 'eth1', type: 'static', ipv4Address: '192.168.1.1/24', dhcpServer: true },
      ],
      plugins: [{ id: 'dns-authority', enabled: true }],
      dnsAuthority: {
        enabled: true,
        zones: [{ name: 'home.arpa', records: [{ name: 'nas', type: 'A', value: '192.168.1.10' }] }],
      },
    });
    const result = compileNftables(state);
    const paths = result.files.map((f) => f.path);
    expect(paths).toContain('/etc/bind/named.conf');
    expect(paths).toContain('/var/lib/bind/axonwall/zones/db.home.arpa');
    expect(paths).toContain('/etc/axonwall/managed/dns_authority_config.json');
    const managed = JSON.parse(
      result.files.find((f) => f.path.endsWith('dns_authority_config.json'))!.content,
    );
    expect(managed.tsigKeyName).toBe('axonwall-ddns');
    expect(JSON.stringify(managed)).not.toContain('secret');
    const unbound = result.files.find((f) => f.path.includes('unbound'))!;
    expect(unbound.content).toContain('forward-addr: 127.0.0.1@5354');
    const kea = result.files.find((f) => f.path === '/etc/kea/kea-dhcp4.conf')!;
    expect(kea.content).toContain('dhcp.home.arpa');
    // Side port is loopback-only by design: no nft accept for 5354.
    expect(result.nftScript).not.toContain('5354');
    expect(result.reloadServices).toContain('bind9');
  });

  it('disabled dns-authority emits nothing and forwards nothing', () => {
    const state = DesiredStateSchema.parse({});
    const result = compileNftables(state);
    expect(result.files.map((f) => f.path)).not.toContain('/etc/bind/named.conf');
    const unbound = result.files.find((f) => f.path.includes('unbound'));
    expect(unbound?.content ?? '').not.toContain('5354');
  });
});
