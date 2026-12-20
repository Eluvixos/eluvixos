import { describe, it, expect } from 'vitest';
import { compileNftables, compileSatelliteNftables } from './index.js';
import { lintRuleset } from '../../lint/index.js';
import { isValidIPv4, isValidCIDR, isValidPortRange, isValidDevice } from '../../util/index.js';
import { mintSupabaseToken, verifyToken } from '../../ldap/index.js';
import { InterfaceSchema, DesiredStateSchema, type DesiredState } from '../../schemas/index.js';

describe('Axonwall Network Utils & Schemas', () => {
  it('validates IPv4, CIDR, comma-separated ports, and port ranges correctly', () => {
    expect(isValidIPv4('192.168.1.1')).toBe(true);
    expect(isValidIPv4('999.1.1.1')).toBe(false);
    expect(isValidCIDR('192.168.1.0/24')).toBe(true);
    expect(isValidCIDR('10.0.0.1/33')).toBe(false);
    expect(isValidPortRange('80')).toBe(true);
    expect(isValidPortRange('1000-2000')).toBe(true);
    expect(isValidPortRange('80, 443')).toBe(true);
    expect(isValidPortRange('22, 80, 443, 2966, 3000')).toBe(true);
    expect(isValidPortRange('8000-8080, 9000')).toBe(true);
    expect(isValidPortRange('70000')).toBe(false);
    expect(isValidPortRange('80, 70000')).toBe(false);
    expect(isValidPortRange('2000-1000')).toBe(false);
  });

  it('validates InterfaceSchema device identifier against command injection characters', () => {
    expect(() => InterfaceSchema.parse({ name: 'wan', device: 'eth0' })).not.toThrow();
    expect(() => InterfaceSchema.parse({ name: 'vlan10', device: 'enp1s0.10' })).not.toThrow();
    expect(() => InterfaceSchema.parse({ name: 'bad', device: 'eth0; rm -rf /' })).toThrow('Invalid device identifier');
  });
});

const sampleState: DesiredState = {
  version: 1,
    system: {
      hostname: 'axonwall-core',
      domain: 'axonwall.local',
      dnsServers: ['1.1.1.1'],
      timezone: 'UTC',
      flowtableOffload: true,
      antiLockout: {
        enabled: true,
        interface: 'lan',
        ports: [22, 80, 443, 3000],
      },
    },
    interfaces: [
      {
        name: 'wan',
        device: 'eth0',
        type: 'dhcp',
        enabled: true,
        description: 'WAN Uplink',
        mtu: 1500,
      },
      {
        name: 'lan',
        device: 'eth1',
        type: 'static',
        enabled: true,
        description: 'Corporate LAN',
        ipv4Address: '192.168.100.1/24',
        mtu: 1500,
      },
    ],
    aliases: [
      {
        name: 'web_servers',
        type: 'host',
        entries: ['192.168.100.10', '192.168.100.11'],
        description: 'Internal Web Servers',
        enabled: true,
      },
      {
        name: 'unused_alias',
        type: 'network',
        entries: ['10.50.0.0/16'],
        description: 'Unused test network',
        enabled: true,
      },
    ],
    rules: [
      {
        action: 'pass',
        direction: 'in',
        interface: 'lan',
        quick: true,
        protocol: 'tcp',
        source: 'any',
        sourcePort: '',
        destination: '$web_servers',
        destinationPort: '80',
        gateway: undefined,
        log: true,
        enabled: true,
        description: 'Allow LAN to Web Servers HTTP',
        sortOrder: 10,
      },
      {
        action: 'pass',
        direction: 'in',
        interface: 'lan',
        quick: true,
        protocol: 'any',
        source: 'any',
        sourcePort: '',
        destination: 'any',
        destinationPort: '',
        gateway: undefined,
        log: false,
        enabled: true,
        description: 'Default LAN Catch-All',
        sortOrder: 100,
      },
      {
        action: 'block',
        direction: 'in',
        interface: 'lan',
        quick: true,
        protocol: 'tcp',
        source: 'any',
        sourcePort: '',
        destination: 'any',
        destinationPort: '23',
        gateway: undefined,
        log: true,
        enabled: true,
        description: 'Shadowed Block Telnet Rule',
        sortOrder: 110,
      },
    ],
    nat: [
      {
        type: 'masquerade',
        interface: 'wan',
        protocol: 'any',
        source: 'any',
        sourcePort: '',
        destination: 'any',
        destinationPort: '',
        enabled: true,
        description: 'Default Outbound NAT',
        sortOrder: 100,
        log: false,
      },
    ],
    gateways: [],
    gatewayGroups: [],
    vlans: [],
    bridges: [],
    bonds: [],
    virtualIps: [],
    vrfs: [],
    dhcp: { enabled: true, subnets: [] },
    dns: { enabled: true, listenPort: 53, dnssec: true, dotEnabled: true, dotUpstreams: [], hostOverrides: [] },
    routes: [],
  };

describe('Axonwall nftables Compiler', () => {
  it('compiles valid nftables ruleset with atomic table flush, anti-lockout, aliases, flowtable, and chains', () => {
    const res = compileNftables(sampleState);
    expect(res.nftScript).toContain('table inet axonwall {}\nflush table inet axonwall\ntable inet axonwall {');
    expect(res.nftScript).toContain('set set_web_servers {');
    expect(res.nftScript).toContain('192.168.100.10, 192.168.100.11');
    expect(res.nftScript).toContain('flowtable ft_fastpath {');
    expect(res.nftScript).toContain('iifname "eth1" tcp dport { 22, 80, 443, 3000 } accept comment "anti-lockout"');
    expect(res.nftScript).toContain('ip daddr @set_web_servers tcp dport 80');
    expect(res.nftScript).toContain('oifname "eth0" masquerade');
  });

  it('supports IPv6 aliases/rules, ipv6-icmp, comma-separated ports, DNAT edge cases, floating rules, and Suricata physical device mapping', () => {
    const advState: DesiredState = {
      ...sampleState,
      suricata: {
        enabled: true,
        mode: 'ips',
        interfaces: ['wan'],
        nfqueueFailOpen: true,
        nfqueueBypass: true,
        ruleSources: [],
        homeNet: ['192.168.100.0/24'],
      },
      aliases: [
        { name: 'v6_hosts', type: 'host', entries: ['2001:db8::10'], description: 'v6 host', enabled: true },
        { name: 'app_ports', type: 'port', entries: ['8000-8080', '8443'], description: 'ports', enabled: true },
      ],
      rules: [
        {
          action: 'pass',
          direction: 'in',
          interface: 'floating',
          quick: true,
          protocol: 'tcp',
          source: '2001:db8::1/128',
          sourcePort: '',
          destination: '$v6_hosts',
          destinationPort: '80, 443',
          log: false,
          enabled: true,
          description: 'IPv6 multi-port rule',
          sortOrder: 10,
        },
        {
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          quick: true,
          protocol: 'ipv6-icmp',
          source: 'any',
          sourcePort: '',
          destination: 'any',
          destinationPort: '',
          log: false,
          enabled: true,
          description: 'Allow ICMPv6',
          sortOrder: 20,
        },
      ],
      nat: [
        {
          type: 'dnat',
          interface: 'wan',
          protocol: 'any',
          source: 'any',
          sourcePort: '',
          destination: 'wan_ip',
          destinationPort: '8080',
          targetIp: '192.168.100.50',
          targetPort: '80',
          enabled: true,
          description: 'DNAT any proto with port',
          sortOrder: 10,
          log: false,
        },
        {
          type: 'dnat',
          interface: 'wan',
          protocol: 'tcp',
          source: 'any',
          sourcePort: '',
          destination: 'wan_ip',
          destinationPort: '',
          targetIp: '192.168.100.51',
          enabled: true,
          description: 'DNAT tcp without port',
          sortOrder: 20,
          log: false,
        },
        {
          type: 'dnat',
          interface: 'wan',
          protocol: 'tcp',
          source: 'any',
          sourcePort: '',
          destination: 'wan_ip',
          destinationPort: '9000',
          targetIp: '',
          enabled: true,
          description: 'Skipped DNAT without targetIp',
          sortOrder: 30,
          log: false,
        },
      ],
    };

    const res = compileNftables(advState);
    expect(res.nftScript).toContain('set set_v6_hosts {\n    type ipv6_addr;\n    flags interval;');
    expect(res.nftScript).toContain('set set_app_ports {\n    type inet_service;\n    flags interval;');
    expect(res.nftScript).toContain('iifname "eth0" queue num 0-3 bypass comment "suricata-ips-inbound"');
    expect(res.nftScript).toContain('ip6 saddr 2001:db8::1/128 ip6 daddr @set_v6_hosts tcp dport { 80, 443 } accept');
    expect(res.nftScript).toContain('meta l4proto ipv6-icmp accept');
    expect(res.nftScript).toContain('iifname "eth0" meta l4proto { tcp, udp } th dport 8080 dnat ip to 192.168.100.50:80');
    expect(res.nftScript).toContain('iifname "eth0" meta l4proto tcp dnat ip to 192.168.100.51');
    expect(res.nftScript).not.toContain('dport 9000');
  });

  it('compiles satellite nftables for both nested and top-level tunnelIp and Super-Slim Edge NGFW UKI role', () => {
    const sat1 = compileSatelliteNftables({ id: 'sat-1', tunnelIp: '10.99.0.5/24' });
    expect(sat1.nftScript).toContain('table inet axonwall {}\nflush table inet axonwall\ntable inet axonwall {');
    expect(sat1.nftScript).toContain('udp dport 51820 accept comment "allow-wireguard"');
    expect(sat1.nftScript).toContain('tcp dport 22 accept comment "allow-ssh"');
    const sat2 = compileSatelliteNftables({ id: 'sat-2', wireguard: { tunnelIp: '10.99.0.6/24' } });
    expect(sat2.nftScript).toContain('udp dport 51820 accept comment "allow-wireguard"');

    const edgeUki = compileSatelliteNftables({
      id: 'edge-n100-01',
      role: 'edge-ngfw',
      skuProfile: 'sku-x86-intel-n100-i226',
      wanInterface: 'eth0',
      lanInterface: 'eth1',
      fastpathOffload: true,
      wireguard: { tunnelIp: '10.99.0.10/24' },
    });
    expect(edgeUki.nftScript).toContain('flush ruleset\ntable inet axonwall {');
    expect(edgeUki.nftScript).not.toContain('flush table inet axonwall');
    expect(edgeUki.nftScript).toContain('flowtable fastpath {');
    expect(edgeUki.nftScript).toContain('devices = { "eth0", "eth1" };');
    expect(edgeUki.nftScript).toContain('meta l4proto { tcp, udp } ct state established flow add @fastpath comment "wire-speed-flowtable-offload"');
    expect(edgeUki.nftScript).toContain('icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6"');
    expect(edgeUki.nftScript).toContain('ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "rfc4890-ndp-hoplimit-255"');
    expect(edgeUki.nftScript).toContain('iifname "eth0" meta l4proto udp udp sport 67 udp dport 68 accept comment "allow-dhcpv4-client"');
    expect(edgeUki.nftScript).toContain('iifname "eth0" meta l4proto udp udp sport 547 udp dport 546 accept comment "allow-dhcpv6-client"');
    expect(edgeUki.nftScript).toContain('oifname "eth0" masquerade comment "edge-ngfw-wan-masquerade"');
    expect(edgeUki.nftScript).toContain('log prefix "axonwall-rule:wan-drop: "');
    // The terminal WAN drop must come after the WireGuard / Headscale accepts
    const wanDropIdx = edgeUki.nftScript.indexOf('log-and-drop-wan-input');
    expect(wanDropIdx).toBeGreaterThan(edgeUki.nftScript.indexOf('headscale-mesh'));
    if (edgeUki.nftScript.includes('allow-wireguard')) {
      expect(wanDropIdx).toBeGreaterThan(edgeUki.nftScript.indexOf('allow-wireguard'));
    }
    expect(edgeUki.nftScript).not.toContain('tcp dport 22 accept');
  });

  it('compiles satellite nftables with disabledIpv6Interfaces, hardwareOffload, portForwards, ipv6Allow, and VLAN zones', () => {
    const edgeEnterprise = compileSatelliteNftables({
      id: 'edge-10g-01',
      role: 'edge-ngfw',
      skuProfile: 'sku-x86-enterprise-10g-25g',
      wanInterface: 'eth0',
      lanInterface: 'eth1',
      fastpathOffload: true,
      hardwareOffload: true,
      disabledIpv6Interfaces: ['eth0'],
      portForwards: [
        { proto: 'tcp', wanPort: 443, targetIp: '10.0.0.2', targetPort: 443, comment: 'k3s-https-ingress' },
        { proto: 'udp', wanPort: 51820, targetIp: '10.0.0.2', targetPort: 51820 },
      ],
      ipv6Allow: [
        { proto: 'tcp', dstIp6: '2001:db8:1::2', dstPort: 443, comment: 'allow-v6-https' },
      ],
      zones: [
        { name: 'iot', vlanId: 40, ipv4Cidr: '10.0.40.1/24', ipv6Mode: 'disabled', isolateClients: true, allowInternet: true },
        { name: 'trusted', vlanId: 20, ipv4Cidr: '10.0.20.1/24', ipv6Mode: 'delegated', isolateClients: false, allowInternet: true },
      ],
    });

    expect(edgeEnterprise.nftScript).toContain('flags offload;');
    expect(edgeEnterprise.nftScript).toContain('iifname "eth0" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"');
    expect(edgeEnterprise.nftScript).toContain('oifname "eth0" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"');
    expect(edgeEnterprise.nftScript).toContain('iifname "eth1.40" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"');
    expect(edgeEnterprise.nftScript).toContain('oifname "eth1.40" meta nfproto ipv6 drop comment "ipv6-disabled-on-interface"');
    expect(edgeEnterprise.nftScript).toContain('chain prerouting {');
    expect(edgeEnterprise.nftScript).toContain('iifname "eth0" tcp dport 443 dnat ip to 10.0.0.2:443 comment "k3s-https-ingress"');
    expect(edgeEnterprise.nftScript).toContain('iifname "eth0" ip daddr 10.0.0.2 tcp dport 443 accept comment "k3s-https-ingress"');
    expect(edgeEnterprise.nftScript).toContain('ip6 daddr 2001:db8:1::2 tcp dport 443 accept comment "allow-v6-https"');
    expect(edgeEnterprise.nftScript).toContain('iifname "eth1.40" oifname "eth0" accept comment "zone-iot-to-wan"');
    expect(edgeEnterprise.nftScript).toContain('iifname "eth1.40" oifname != "eth0" drop comment "zone-iot-east-west-drop"');
    expect(edgeEnterprise.nftScript).toContain('iifname "eth1.20" oifname "eth0" accept comment "zone-trusted-to-wan"');
  });

  it('compiles satellite nftables with destinationIp, snat return masquerade, enabled filter, syncInterface, and VRRP allow', () => {
    const edgeHa = compileSatelliteNftables({
      id: 'suzuki',
      role: 'edge-ngfw',
      wanInterface: 'eth1',
      lanInterface: 'eth0',
      syncInterface: 'eth2',
      vrrp: {
        enabled: true,
        vrid: 51,
        interface: 'eth1',
        priority: 200,
        virtualIps: ['148.135.193.200/27'],
      },
      portForwards: [
        { proto: 'tcp', wanPort: 443, targetIp: '10.80.0.200', targetPort: 443, destinationIp: '148.135.193.200', snat: true, comment: 'https-vip' },
        { proto: 'tcp', wanPort: 22, targetIp: '10.80.0.200', targetPort: 22, enabled: false, comment: 'disabled-ssh' },
      ],
    });

    expect(edgeHa.nftScript).toContain('iifname "eth1" ip daddr 148.135.193.200 tcp dport 443 dnat ip to 10.80.0.200:443 comment "https-vip"');
    expect(edgeHa.nftScript).not.toContain('disabled-ssh');
    expect(edgeHa.nftScript).toContain('iifname "eth2" accept comment "allow-ha-heartbeat-plane"');
    expect(edgeHa.nftScript).toContain('iifname "eth1" ip protocol 112 accept comment "allow-edge-vrrp"');
    expect(edgeHa.nftScript).toContain('meta nfproto ipv4 oifname "eth0" ip daddr 10.80.0.200 tcp dport 443 ct status dnat masquerade comment "edge-dnat-return-snat-443"');
    expect(edgeHa.nftScript).toContain('meta l4proto icmp accept comment "allow-icmpv4-diag"');
    expect(edgeHa.nftScript).not.toContain('icmp type {');
  });

  it('detects shadowed rules and unused aliases via linter', () => {
    const issues = lintRuleset(sampleState);
    const shadowed = issues.find((i) => i.type === 'shadowed_rule');
    const unused = issues.find((i) => i.type === 'unused_alias');

    expect(shadowed).toBeDefined();
    expect(shadowed?.message).toContain('Shadowed Block Telnet Rule');
    expect(unused).toBeDefined();
    expect(unused?.aliasName).toBe('unused_alias');
  });

  it('tracks shadowed catch-all per direction, respects quick=false, and normalizes port wildcards in duplicate detection', () => {
    const state: DesiredState = {
      ...sampleState,
      rules: [
        {
          id: 'r1',
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          quick: false,
          protocol: 'any',
          source: 'any',
          sourcePort: '',
          destination: 'any',
          destinationPort: '',
          log: false,
          enabled: true,
          description: 'Non-quick catch-all',
          sortOrder: 10,
        },
        {
          id: 'r2',
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          quick: true,
          protocol: 'any',
          source: 'any',
          sourcePort: 'any',
          destination: 'any',
          destinationPort: 'any',
          log: false,
          enabled: true,
          description: 'Quick inbound catch-all',
          sortOrder: 20,
        },
        {
          id: 'r3',
          action: 'block',
          direction: 'out',
          interface: 'lan',
          quick: true,
          protocol: 'tcp',
          source: 'any',
          sourcePort: '',
          destination: 'any',
          destinationPort: '25',
          log: false,
          enabled: true,
          description: 'Outbound rule not shadowed by inbound catch-all',
          sortOrder: 30,
        },
      ],
    };
    const issues = lintRuleset(state);
    expect(issues.some((i) => i.type === 'shadowed_rule')).toBe(false);
    expect(issues.some((i) => i.type === 'duplicate_rule' && i.ruleId === 'r2')).toBe(true);
  });
});

describe('Axonwall JWT Minting & Verification', () => {
  it('signs and verifies Supabase-compatible JWT with roles, privileges, and passwordChangeRequired', async () => {
    const secret = 'super-secret-jwt-token-with-at-least-32-chars!';
    const session = {
      userId: 'cn=josh,ou=users,dc=axonwall,dc=local',
      username: 'josh',
      displayName: 'Joshua Cox',
      source: 'ldap' as const,
      roles: ['admin'],
      privileges: ['*' as const],
      exp: Math.floor(Date.now() / 1000) + 3600,
      passwordChangeRequired: true,
    };

    const token = await mintSupabaseToken(session, secret);
    expect(typeof token).toBe('string');

    const verified = await verifyToken(token, secret);
    expect(verified).not.toBeNull();
    expect(verified?.username).toBe('josh');
    expect(verified?.roles).toEqual(['admin']);
    expect(verified?.privileges).toEqual(['*']);
    expect(verified?.passwordChangeRequired).toBe(true);
  });

  it('sanitizes newlines and backslashes in nft rule description comments', () => {
    const state: DesiredState = {
      ...sampleState,
      rules: [
        {
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          quick: true,
          protocol: 'tcp',
          source: 'any',
          sourcePort: '',
          destination: 'any',
          destinationPort: '80',
          log: false,
          enabled: true,
          description: 'rule 1\nchain exploit { type filter hook input priority -10; }\ncomment "injection"',
          sortOrder: 1,
        },
      ],
    };
    const compiled = compileNftables(state);
    expect(compiled.nftScript).not.toContain('\nchain exploit');
    expect(compiled.nftScript).toContain('comment "rule 1 chain exploit { type filter hook input priority -10; } comment \'injection\'"');
  });

  it('validates InterfaceSchema name against invalid characters and path traversal', () => {
    expect(() => InterfaceSchema.parse({ name: 'lan', device: 'eth0' })).not.toThrow();
    expect(() => InterfaceSchema.parse({ name: 'wan.100', device: 'eth0' })).not.toThrow();
    expect(() => InterfaceSchema.parse({ name: 'lan/../../etc', device: 'eth0' })).toThrow('Invalid interface name');
    expect(() => InterfaceSchema.parse({ name: 'lan foo', device: 'eth0' })).toThrow('Invalid interface name');
  });
});


describe('Axonwall nftables Compiler — HA sync rule (audit S-04)', () => {
  const haState = (listenPort?: number): DesiredState =>
    DesiredStateSchema.parse({
      interfaces: [
        { name: 'wan', device: 'eth0', type: 'dhcp', enabled: true },
        { name: 'lan', device: 'eth1', type: 'static', enabled: true, ipv4Address: '192.168.100.1/24' },
      ],
      ha: {
        enabled: true,
        syncInterface: 'lan',
        ...(listenPort !== undefined ? { sqliteSync: { listenPort } } : {}),
      },
    });

  it('opens the default HA sync port 9876 on the sync interface, not 8443/9443', () => {
    const res = compileNftables(haState());
    expect(res.nftScript).toContain('iifname "eth1" tcp dport 9876 accept comment "ha-state-and-zfs-sync"');
    expect(res.nftScript).toContain('iifname "eth1" udp dport 3780 accept comment "ha-conntrackd-sync"');
    expect(res.nftScript).toContain('iifname "eth1" ip protocol 112 accept comment "ha-vrrp"');
    expect(res.nftScript).not.toContain('8443');
    expect(res.nftScript).not.toContain('9443');
  });

  it('opens a configured custom HA sync port', () => {
    const res = compileNftables(haState(9999));
    expect(res.nftScript).toContain('iifname "eth1" tcp dport 9999 accept comment "ha-state-and-zfs-sync"');
    expect(res.nftScript).not.toContain('tcp dport 9876 accept comment "ha-state-and-zfs-sync"');
  });

  it('emits no HA sync rule when HA is disabled', () => {
    const res = compileNftables(DesiredStateSchema.parse({}));
    expect(res.nftScript).not.toContain('ha-state-and-zfs-sync');
  });
});

describe('Axonwall nftables Compiler — Device Validation and Flowtable Handling', () => {
  it('validates device names correctly with isValidDevice', () => {
    expect(isValidDevice('eth0')).toBe(true);
    expect(isValidDevice('ens18')).toBe(true);
    expect(isValidDevice('vlan.100')).toBe(true);
    expect(isValidDevice('')).toBe(false);
    expect(isValidDevice(undefined)).toBe(false);
    expect(isValidDevice(null)).toBe(false);
    expect(isValidDevice('none')).toBe(false);
    expect(isValidDevice('NONE')).toBe(false);
    expect(isValidDevice('null')).toBe(false);
    expect(isValidDevice('disabled')).toBe(false);
    expect(isValidDevice('unassigned')).toBe(false);
  });

  it('filters out device "none" from flowtable devices and interface dispatchers', () => {
    const stateWithNone: DesiredState = DesiredStateSchema.parse({
      system: {
        flowtableOffload: true,
      },
      interfaces: [
        { name: 'wan', device: 'ens19', type: 'static', enabled: true, ipv4Address: '148.135.193.214/27' },
        { name: 'lan', device: 'none', type: 'static', enabled: true, ipv4Address: '192.168.1.1/24' },
        { name: 'opt1', device: 'ens18', type: 'dhcp', enabled: true },
      ],
    });

    const res = compileNftables(stateWithNone);
    expect(res.nftScript).toContain('devices = { "ens19", "ens18" };');
    expect(res.nftScript).not.toContain('"none"');
    expect(res.nftScript).not.toContain('iifname "none"');
  });

  it('omits flowtable entirely if all interfaces have invalid devices', () => {
    const stateNoDevs: DesiredState = DesiredStateSchema.parse({
      system: {
        flowtableOffload: true,
      },
      interfaces: [
        { name: 'wan', device: 'none', type: 'dhcp', enabled: true },
        { name: 'lan', device: 'unassigned', type: 'static', enabled: true },
      ],
    });

    const res = compileNftables(stateNoDevs);
    expect(res.nftScript).not.toContain('flowtable ft_fastpath');
    expect(res.nftScript).not.toContain('flow add @ft_fastpath');
  });

  it('supports Multi-WAN, Multi-LAN, and Authoritative vs Joined Network DHCP across N ports', () => {
    const multiPortState: DesiredState = DesiredStateSchema.parse({
      system: {
        flowtableOffload: true,
        antiLockout: {
          enabled: true,
          interface: 'lan1',
          interfaces: ['lan1', 'lan2', 'mgmt', 'wan1', 'wan2'],
          ports: [22, 443, 2966],
        },
      },
      interfaces: [
        { name: 'wan1', role: 'wan', device: 'eth0', type: 'dhcp', enabled: true, dhcpServer: false },
        { name: 'wan2', role: 'wan', device: 'eth1', type: 'static', enabled: true, dhcpServer: false, ipv4Address: '203.0.113.2/24' },
        { name: 'lan1', role: 'lan', device: 'eth2', type: 'static', enabled: true, dhcpServer: true, ipv4Address: '192.168.10.1/24' },
        { name: 'lan2', role: 'lan', device: 'eth3', type: 'static', enabled: true, dhcpServer: false, ipv4Address: '192.168.20.250/24' },
        { name: 'mgmt', role: 'lan', device: 'eth4', type: 'dhcp', enabled: true, dhcpServer: false },
      ],
      dhcp: {
        enabled: true,
        subnets: [
          {
            interface: 'lan1',
            subnet: '192.168.10.0/24',
            poolStart: '192.168.10.100',
            poolEnd: '192.168.10.200',
            routers: ['192.168.10.1'],
          },
          {
            interface: 'lan2',
            subnet: '192.168.20.0/24',
            poolStart: '192.168.20.100',
            poolEnd: '192.168.20.200',
            routers: ['192.168.20.250'],
          },
          {
            interface: 'wan2',
            subnet: '203.0.113.0/24',
            poolStart: '203.0.113.100',
            poolEnd: '203.0.113.200',
          },
        ],
      },
    });

    const res = compileNftables(multiPortState);
    // Both WAN interfaces receive outbound NAT masquerading
    expect(res.nftScript).toContain('oifname "eth0" masquerade comment "default-gateway-masquerade"');
    expect(res.nftScript).toContain('oifname "eth1" masquerade comment "default-gateway-masquerade"');

    // All LAN interfaces receive anti-lockout rules, while WAN interfaces never do
    expect(res.nftScript).toContain('iifname "eth2" tcp dport { 22, 443, 2966 } accept comment "anti-lockout-lan1"');
    expect(res.nftScript).toContain('iifname "eth3" tcp dport { 22, 443, 2966 } accept comment "anti-lockout-lan2"');
    expect(res.nftScript).toContain('iifname "eth4" tcp dport { 22, 443, 2966 } accept comment "anti-lockout-mgmt"');
    expect(res.nftScript).not.toContain('anti-lockout-wan1');
    expect(res.nftScript).not.toContain('anti-lockout-wan2');

    // Kea DHCPv4 only binds to authoritative LAN interfaces (lan1 -> eth2), never joined networks (lan2, mgmt) or WANs (wan2)
    const keaFile = res.files.find((f) => f.path === '/etc/kea/kea-dhcp4.conf');
    expect(keaFile).toBeDefined();
    const keaParsed = JSON.parse(keaFile!.content);
    expect(keaParsed.Dhcp4['interfaces-config'].interfaces).toEqual(['eth2']);
    expect(keaParsed.Dhcp4.subnet4).toHaveLength(1);
    expect(keaParsed.Dhcp4.subnet4[0].subnet).toBe('192.168.10.0/24');
  });

  it('emits WireGuard wg0 tunnel input and forward rules in Firewall Mode (both default-accept and custom rule chains)', () => {
    const baseState = DesiredStateSchema.parse({
      interfaces: [
        { name: 'wan', device: 'eth0', type: 'dhcp', role: 'wan', enabled: true },
        { name: 'lan', device: 'eth1', type: 'static', role: 'lan', enabled: true, ipv4Address: '10.60.0.1/24' },
      ],
      // Hunt #2: enabled WireGuard requires a valid 44-char base64
      // PrivateKey (fail-closed); fixture key is all-zero bytes.
      wireguard: { enabled: true, listenPort: 51820, address: '10.8.0.1/24', privateKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', peers: [] },
    });

    const defaultCompiled = compileNftables(baseState);
    expect(defaultCompiled.nftScript).toContain('udp dport 51820 accept comment "wireguard-service"');
    expect(defaultCompiled.nftScript).toContain('iifname "wg0" accept comment "wireguard-tunnel-input"');
    expect(defaultCompiled.nftScript).toContain('iifname "wg0" accept comment "wireguard-forward"');
    expect(defaultCompiled.nftScript).toContain('oifname "wg0" accept comment "wireguard-forward"');

    const customRuleState = DesiredStateSchema.parse({
      ...baseState,
      rules: [
        {
          id: 'bbbbbbbb-1111-4111-8111-111111111111',
          interface: 'wg0',
          direction: 'in',
          action: 'pass',
          protocol: 'tcp',
          destinationPort: '22',
          enabled: true,
          description: 'Allow SSH on wg0',
        },
      ],
    });

    const customCompiled = compileNftables(customRuleState);
    expect(customCompiled.nftScript).toContain('iifname "wg0" jump input_wireguard');
    expect(customCompiled.nftScript).toContain('iifname "wg0" jump forward_wireguard');
    expect(customCompiled.nftScript).toContain('chain input_wireguard');
    expect(customCompiled.nftScript).toContain('tcp dport 22 accept comment "Allow SSH on wg0"');
    expect(customCompiled.nftScript).not.toContain('iifname "wg0" accept comment "wireguard-tunnel-input"');
  });

  it('validates SatelliteNodeSchema id & metrics.skuProfile and sanitizes node.id/skuProfile in compileSatelliteNftables (SEC-H12)', async () => {
    const { SatelliteNodeSchema } = await import('../../schemas/index.js');
    expect(() => SatelliteNodeSchema.parse({ id: 'sat-1\nflush ruleset', name: 'bad' })).toThrow();
    expect(() =>
      SatelliteNodeSchema.parse({
        id: 'sat-1',
        name: 'bad-sku',
        metrics: { skuProfile: 'evil\ncomment' as any },
      }),
    ).toThrow();
    expect(() =>
      SatelliteNodeSchema.parse({
        id: 'sat_01.edge-a',
        name: 'good',
        metrics: { skuProfile: 'generic-edge' },
      }),
    ).not.toThrow();

    const sanitized = compileSatelliteNftables({
      id: 'sat-1\nflush ruleset; #',
      skuProfile: 'sku-vm-virtio\nadd rule',
    });
    expect(sanitized.nftScript).toContain('# Node: sat-1_flush_ruleset___ | Role: satellite | SKU: sku-vm-virtio_add_rule');
    expect(sanitized.nftScript).not.toContain('\nflush ruleset;');
    expect(sanitized.nftScript).not.toContain('\nadd rule');
  });

  it('excludes wan-delegated ports and bridge devices from ft_fastpath', () => {
    const bridgeState = DesiredStateSchema.parse({
      system: {
        flowtableOffload: true,
      },
      interfaces: [
        { name: 'wan', role: 'wan-delegated', device: 'enp2s0', type: 'dhcp', enabled: true },
        { name: 'lan', role: 'lan', device: 'br-lan', type: 'static', ipv4Address: '10.11.5.2/24', enabled: true },
        { name: 'opt1', role: 'opt', device: 'enp4s0', type: 'static', ipv4Address: '10.11.7.1/24', enabled: true },
      ],
      hostedEdge: {
        enabled: true,
        wan: { hostDevice: 'enp2s0', bridgeName: 'br-wan' },
        lan: { bridgeName: 'br-lan', hostDevices: ['enp3s0'], edgeAddress: '10.11.5.1/24', edgeMgmtAddress: '10.11.5.3/24', hostAddress: '10.11.5.2/24' },
      },
    });

    const res = compileNftables(bridgeState);
    const ftBlock = res.nftScript.match(/flowtable ft_fastpath \{[\s\S]*?\n  \}/)?.[0] || '';
    expect(ftBlock).toContain('flowtable ft_fastpath {');
    expect(ftBlock).toContain('devices = { "enp4s0" };');
    expect(ftBlock).not.toContain('"enp2s0"');
    expect(ftBlock).not.toContain('"br-lan"');
    expect(res.nftScript).toContain('iifname "br-wan" oifname "br-wan" accept comment "hosted-edge-wan-bridge-l2"');
    expect(res.nftScript).toContain('iifname "br-lan" oifname "br-lan" accept comment "hosted-edge-lan-bridge-l2"');
    expect(res.nftScript).not.toContain('flow add @ft_fastpath');
  });

  it('scopes flow add @ft_fastpath strictly to routed ports after bridge L2 accept rules', () => {
    const multiRouted = DesiredStateSchema.parse({
      system: { flowtableOffload: true },
      interfaces: [
        { name: 'wan', role: 'wan-delegated', device: 'enp2s0', type: 'dhcp', enabled: true },
        { name: 'lan', role: 'lan', device: 'br-lan', type: 'static', ipv4Address: '10.11.5.2/24', enabled: true },
        { name: 'opt1', role: 'opt', device: 'enp4s0', type: 'static', ipv4Address: '10.11.7.1/24', enabled: true },
        { name: 'opt2', role: 'opt', device: 'enp5s0', type: 'static', ipv4Address: '10.11.6.1/24', enabled: true },
      ],
      bridges: [{ name: 'br-extra', ports: ['enp6s0'], enabled: true }],
      hostedEdge: {
        enabled: true,
        wan: { hostDevice: 'enp2s0', bridgeName: 'br-wan' },
        lan: { bridgeName: 'br-lan', hostDevices: ['enp3s0'], edgeAddress: '10.11.5.1/24', edgeMgmtAddress: '10.11.5.3/24', hostAddress: '10.11.5.2/24' },
      },
    });
    const res = compileNftables(multiRouted);
    expect(res.nftScript).toContain('iifname "br-extra" oifname "br-extra" accept comment "bridge-l2-forward"');
    expect(res.nftScript).toContain('iifname { "enp4s0", "enp5s0" } oifname { "enp4s0", "enp5s0" } meta l4proto { tcp, udp } ct state established flow add @ft_fastpath');
    const brLanPos = res.nftScript.indexOf('hosted-edge-lan-bridge-l2');
    const ftAddPos = res.nftScript.indexOf('flow add @ft_fastpath');
    expect(brLanPos).toBeGreaterThan(-1);
    expect(ftAddPos).toBeGreaterThan(brLanPos);
  });

  it('prevents br_netfilter and unconfigured tlsDecryption from hijacking Hosted Edge br-lan HTTPS traffic', () => {
    const stateNoCa = DesiredStateSchema.parse({
      plugins: [{ id: 'tls-decryption', enabled: true }],
      tlsDecryption: { enabled: true, transparentProxyPort: 3129 },
      interfaces: [
        { name: 'wan', role: 'wan-delegated', device: 'enp2s0', type: 'dhcp', enabled: true },
        { name: 'lan', role: 'lan', device: 'br-lan', type: 'static', ipv4Address: '10.11.5.2/24', enabled: true },
        { name: 'opt1', role: 'opt', device: 'enp4s0', type: 'static', ipv4Address: '10.11.7.1/24', enabled: true },
      ],
      hostedEdge: {
        enabled: true,
        wan: { hostDevice: 'enp2s0', bridgeName: 'br-wan' },
        lan: { bridgeName: 'br-lan', hostDevices: ['enp3s0'], edgeAddress: '10.11.5.1/24', edgeMgmtAddress: '10.11.5.3/24', hostAddress: '10.11.5.2/24' },
      },
    });
    const resNoCa = compileNftables(stateNoCa);
    expect(resNoCa.nftScript).toContain('iifname "br-wan" accept comment "hosted-edge-wan-bridge-l2-bypass"');
    expect(resNoCa.nftScript).toContain('iifname "br-lan" oifname "br-lan" accept comment "hosted-edge-lan-bridge-l2-bypass"');
    expect(resNoCa.nftScript).not.toContain('iifname "br-lan" fib daddr type != local accept comment "hosted-edge-lan-bridge-l2-bypass"');
    expect(resNoCa.nftScript).toContain('hosted-edge-opt-dns-redirect');
    expect(resNoCa.nftScript).not.toContain('tls-decryption-intercept');
    expect(resNoCa.warnings.some((w) => w.includes('caCertificateId'))).toBe(true);

    const stateWithCa = DesiredStateSchema.parse({
      ...stateNoCa,
      tlsDecryption: {
        enabled: true,
        caCertificateId: '11111111-1111-4111-8111-111111111111',
        transparentProxyPort: 3129,
      },
    });
    const resWithCa = compileNftables(stateWithCa);
    expect(resWithCa.nftScript).not.toContain('iifname "br-lan" fib daddr type != local tcp dport 443 redirect');
    expect(resWithCa.nftScript).toContain('iifname "enp4s0" fib daddr type != local tcp dport 443 redirect to :3129 comment "tls-decryption-intercept"');
  });

  it('emits kea-dhcp4-server input allow, opt-to-lan SNAT, and edge-ngfw subordinate transit accept', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [
        { name: 'wan', role: 'wan-delegated', device: 'enp2s0', type: 'dhcp', enabled: true },
        {
          name: 'lan',
          role: 'lan',
          device: 'br-lan',
          type: 'static',
          ipv4Address: '10.11.5.2/24',
          ipv4Gateway: '10.11.5.1',
          dhcpServer: true,
          enabled: true,
        },
        {
          name: 'opt1',
          role: 'opt',
          device: 'enp4s0',
          type: 'static',
          ipv4Address: '10.11.7.1/24',
          dhcpServer: true,
          enabled: true,
        },
        {
          name: 'opt2',
          role: 'opt',
          device: 'enp5s0',
          type: 'static',
          ipv4Address: '10.11.6.1/24',
          dhcpServer: true,
          enabled: true,
        },
      ],
      hostedEdge: {
        enabled: true,
        wan: { hostDevice: 'enp2s0', bridgeName: 'br-wan' },
        lan: {
          bridgeName: 'br-lan',
          hostDevices: ['enp3s0'],
          edgeAddress: '10.11.5.1/24',
          edgeMgmtAddress: '10.11.5.3/24',
          hostAddress: '10.11.5.2/24',
        },
      },
    });

    const hostRes = compileNftables(state);
    expect(hostRes.nftScript).toContain(
      'iifname { "br-lan", "enp4s0", "enp5s0" } udp sport 68 udp dport 67 accept comment "kea-dhcp4-server"',
    );
    expect(hostRes.nftScript).toContain(
      'iifname { "enp4s0", "enp5s0" } oifname "br-lan" ip daddr 10.11.5.0/24 ip daddr != { 10.11.5.1, 10.11.5.3 } masquerade comment "hosted-edge-opt-to-lan-snat"',
    );

    const edgeRes = compileSatelliteNftables({
      id: 'zeus',
      role: 'edge-ngfw',
      wanInterface: 'eth0',
      lanInterface: 'eth1',
    });
    const transitIdx = edgeRes.nftScript.indexOf(
      'iifname "eth1" oifname "eth1" accept comment "allow-lan-subordinate-transit"',
    );
    const invalidIdx = edgeRes.nftScript.indexOf('ct state invalid drop');
    expect(transitIdx).toBeGreaterThan(-1);
    expect(invalidIdx).toBeGreaterThan(transitIdx);
  });
});


describe('Axonwall nftables Compiler — Docker bridge accepts (Kasm agent)', () => {
  // Docker installed for a Kasm workspace agent creates docker0/br-<id>
  // bridges outside desired state; the forward/input policy drop broke
  // container egress until a runtime nft shim was inserted (wiped by the
  // next daemon apply). Hunt #2 S5-1 then gated the accepts behind an
  // explicit containerBridgeTrust opt-in (default OFF: an unconditional
  // docker0/br-* accept bypasses every user rule), so fixtures opt in
  // and a default-off assertion guards the gate.
  const forwardRules = [
    'iifname "docker0" accept comment "docker-bridge-forward"',
    'oifname "docker0" accept comment "docker-bridge-forward"',
    'iifname "br-*" iifname != { "br-lan", "br-wan" } accept comment "docker-bridge-forward"',
    'oifname "br-*" oifname != { "br-lan", "br-wan" } accept comment "docker-bridge-forward"',
  ];
  const inputRules = [
    'iifname "docker0" accept comment "docker-bridge-input"',
    'iifname "br-*" iifname != { "br-lan", "br-wan" } accept comment "docker-bridge-input"',
  ];

  it('emits no docker bridge accepts by default (opt-in gate)', () => {
    const res = compileNftables(sampleState);
    expect(res.nftScript).not.toContain('docker-bridge-forward');
    expect(res.nftScript).not.toContain('docker-bridge-input');
  });

  it('emits docker bridge forward/input accepts in firewall mode', () => {
    const res = compileNftables({ ...sampleState, containerBridgeTrust: { enabled: true } });
    for (const rule of [...forwardRules, ...inputRules]) {
      expect(res.nftScript).toContain(rule);
    }
    // Forward accepts live in the policy-drop forward chain, after the
    // blocklist drops so AI micro-segmentation still applies.
    const fwdBody = res.nftScript.split('  chain forward {')[1]!.split('\n  }')[0]!;
    expect(fwdBody).toContain('policy drop');
    expect(fwdBody.indexOf('docker-bridge-forward')).toBeGreaterThan(fwdBody.indexOf('ai-micro-segmentation'));
  });

  it('emits docker bridge forward/input accepts in host mode (core-firewall disabled)', () => {
    const hostModeState = DesiredStateSchema.parse({
      containerBridgeTrust: { enabled: true },
      plugins: [{ id: 'core-firewall', enabled: false }],
      interfaces: [{ name: 'lan', role: 'lan', device: 'enp2s0', type: 'static', ipv4Address: '10.80.0.202/24', enabled: true }],
    });
    const res = compileNftables(hostModeState);
    for (const rule of [...forwardRules, ...inputRules]) {
      expect(res.nftScript).toContain(rule);
    }
  });

  it('excludes Axonwall-managed br-* bridges from the docker wildcard', () => {
    const state = DesiredStateSchema.parse({
      containerBridgeTrust: { enabled: true },
      interfaces: [
        { name: 'wan', device: 'eth0', type: 'dhcp', enabled: true },
        { name: 'lan', device: 'br-custom', type: 'static', ipv4Address: '192.168.100.1/24', enabled: true },
      ],
      bridges: [{ name: 'br-guests', members: [] }],
      hostedEdge: {
        enabled: true,
        wan: { bridgeName: 'br-edgewan' },
        lan: { bridgeName: 'br-edgelan' },
      },
    });
    const res = compileNftables(state);
    expect(res.nftScript).toContain(
      'iifname "br-*" iifname != { "br-custom", "br-edgelan", "br-edgewan", "br-guests", "br-lan", "br-wan" } accept comment "docker-bridge-forward"',
    );
    // No unguarded br-* blanket accept anywhere.
    expect(res.nftScript).not.toContain('iifname "br-*" accept');
    expect(res.nftScript).not.toContain('oifname "br-*" accept');
  });

  it('emits edge-ngfw ruleset header compatible with native netlink compiler', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [
        { name: 'wan', device: 'eth0', role: 'wan', type: 'dhcp', enabled: true },
        { name: 'lan', device: 'eth1', role: 'lan', type: 'static', ipv4Address: '10.46.49.1/24', enabled: true },
      ],
      hostedEdge: {
        enabled: true,
        runtime: 'libvirt',
        hostname: 'jukiter',
        wan: { hostDevice: 'eth0', ipv4Mode: 'dhcp', ipv6Mode: 'auto' },
        lan: { hostDevices: ['eth1'], edgeAddress: '10.46.49.1/24', hostAddress: '10.46.49.2/24', ipv6Mode: 'delegated' },
        portForwards: [
          { proto: 'udp', wanPort: 51280, targetIp: '10.46.49.2', targetPort: 51280, comment: 'wireguard-site2site' },
          { proto: 'tcp', wanPort: 443, targetIp: '10.46.49.2', targetPort: 443, comment: 'https' },
        ],
      },
    });
    const edge = compileSatelliteNftables({
      role: 'edge-ngfw',
      wanDevice: 'eth0',
      lanDevice: 'eth1',
      lanCidr: '10.46.49.0/24',
      portForwards: state.hostedEdge!.portForwards,
    });
    expect(edge.nftScript).toContain('flush ruleset\ntable inet axonwall {');
    expect(edge.nftScript).not.toContain('flush table inet axonwall');
    expect(edge.nftScript).toContain('udp dport 51280 dnat ip to 10.46.49.2:51280');
    expect(edge.nftScript).toContain('oifname "eth0" masquerade comment "edge-ngfw-wan-masquerade"');
  });
});
