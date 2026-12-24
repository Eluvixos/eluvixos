import { describe, it, expect } from 'vitest';
import { importOpnsenseConfig } from './index.js';
import { compileKeaDhcp4 } from '../../compile/kea/index.js';
import { compileUnbound } from '../../compile/unbound/index.js';
import { compileWireGuard } from '../../compile/wireguard/index.js';
import { compileHaProxy } from '../../compile/haproxy/index.js';
import { compileNftables } from '../../compile/nft/index.js';
import { DesiredStateSchema } from '../../schemas/index.js';

const SAMPLE_OPNSENSE_XML = `<?xml version="1.0"?>
<opnsense version="24.7">
  <system>
    <hostname>opnsense-core</hostname>
    <domain>lab.local</domain>
    <dnsserver>1.1.1.1</dnsserver>
    <timezone>UTC</timezone>
  </system>
  <interfaces>
    <wan>
      <if>vtnet0</if>
      <ipaddr>dhcp</ipaddr>
      <descr>WAN Uplink</descr>
    </wan>
    <lan>
      <if>vtnet1</if>
      <ipaddr>192.168.1.1</ipaddr>
      <subnet>24</subnet>
      <descr>Office LAN</descr>
    </lan>
  </interfaces>
  <aliases>
    <alias>
      <name>internal_hosts</name>
      <type>host</type>
      <address>192.168.1.10 192.168.1.20</address>
      <descr>Internal DB and API</descr>
    </alias>
  </aliases>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><address>192.168.1.10</address><port>443</port></destination>
      <descr>Allow LAN to HTTPS</descr>
    </rule>
    <rule>
      <type>block</type>
      <interface>wan</interface>
      <protocol>any</protocol>
      <source><any/></source>
      <destination><any/></destination>
      <descr>Block unsolicited WAN</descr>
    </rule>
  </filter>
  <nat>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <destination><port>8080</port></destination>
      <target>192.168.1.10</target>
      <local_port>80</local_port>
      <descr>Forward 8080 to Internal Web</descr>
    </rule>
  </nat>
  <dhcpd>
    <lan>
      <enable>1</enable>
      <range><from>192.168.1.100</from><to>192.168.1.200</to></range>
      <gateway>192.168.1.1</gateway>
      <dnsserver>192.168.1.1</dnsserver>
      <staticmap>
        <mac>52:54:00:11:22:33</mac>
        <ipaddr>192.168.1.50</ipaddr>
        <hostname>office-printer</hostname>
      </staticmap>
    </lan>
  </dhcpd>
  <unbound>
    <hosts>
      <host>storage</host>
      <domain>lab.local</domain>
      <ip>192.168.1.25</ip>
    </hosts>
  </unbound>
</opnsense>`;

describe('OPNsense XML Importer', () => {
  it('parses OPNsense config.xml into Axonwall DesiredState with full fidelity', () => {
    const report = importOpnsenseConfig(SAMPLE_OPNSENSE_XML);

    expect(report.success).toBe(true);
    expect(report.interfacesCount).toBe(2);
    expect(report.aliasesCount).toBe(1);
    expect(report.rulesCount).toBe(2);
    expect(report.natRulesCount).toBe(1);
    expect(report.dhcpSubnetsCount).toBe(1);
    expect(report.dnsOverridesCount).toBe(1);

    expect(report.state.system.hostname).toBe('opnsense-core');
    expect(report.state.interfaces[0].device).toBe('vtnet0');
    expect(report.state.aliases[0].name).toBe('internal_hosts');
    expect(report.state.aliases[0].entries).toEqual(['192.168.1.10', '192.168.1.20']);
    expect(report.state.rules[0].destination).toBe('192.168.1.10');
    expect(report.state.rules[0].destinationPort).toBe('443');
    expect(report.state.nat[0].targetIp).toBe('192.168.1.10');
    expect(report.state.nat[0].targetPort).toBe('80');
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('fails closed on unknown/non-pass rule types and skips match rules [SEC-H20]', () => {
    const xml = `<?xml version="1.0"?>
<opnsense>
  <filter>
    <rule>
      <type>match</type>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><any/><port>443</port></destination>
      <descr>OPNsense match rule</descr>
    </rule>
    <rule>
      <type>unknown_op</type>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><any/><port>22</port></destination>
      <descr>Invalid OPNsense type</descr>
    </rule>
  </filter>
</opnsense>`;
    const report = importOpnsenseConfig(xml);
    expect(report.rulesCount).toBe(1);
    expect(report.state.rules[0]!.action).toBe('block');
    expect(report.state.rules[0]!.enabled).toBe(false);
    expect(report.reviewItems?.length).toBe(1);
    expect(report.warnings.some((w) => w.includes('match'))).toBe(true);

    const { nftScript } = compileNftables(report.state);
    expect(nftScript).not.toContain('dport 443');
    expect(nftScript).not.toContain('dport 22');
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('preserves DNAT source/destination filters and disables negated DNAT rules [SEC-H20]', () => {
    const xml = `<?xml version="1.0"?>
<opnsense>
  <nat>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><address>203.0.113.42</address><port>50000</port></source>
      <destination><address>198.51.100.5</address><port>8443</port></destination>
      <target>192.168.1.10</target>
      <local_port>443</local_port>
      <descr>Partner-only DNAT</descr>
    </rule>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><not/><address>198.51.100.99</address></source>
      <destination><port>80</port></destination>
      <target>192.168.1.11</target>
      <local_port>80</local_port>
      <descr>Negated DNAT</descr>
    </rule>
  </nat>
</opnsense>`;
    const report = importOpnsenseConfig(xml);
    expect(report.natRulesCount).toBe(2);
    expect(report.state.nat[0]!.source).toBe('203.0.113.42');
    expect(report.state.nat[0]!.sourcePort).toBe('50000');
    expect(report.state.nat[0]!.destination).toBe('198.51.100.5');
    expect(report.state.nat[0]!.destinationPort).toBe('8443');
    expect(report.state.nat[0]!.targetIp).toBe('192.168.1.10');
    expect(report.state.nat[0]!.targetPort).toBe('443');
    expect(report.state.nat[0]!.enabled).toBe(true);

    expect(report.state.nat[1]!.enabled).toBe(false);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('disables XML entity expansion against XXE / Billion Laughs [SEC-L10]', () => {
    const xxeXml = `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY secret "EXPANDED_OPN_SECRET">
]>
<opnsense>
  <system>
    <hostname>&secret;</hostname>
  </system>
</opnsense>`;
    const report = importOpnsenseConfig(xxeXml);
    expect(report.state.system.hostname).not.toBe('EXPANDED_OPN_SECRET');
  });
});

describe('Core Services Compilers (Kea, Unbound, WireGuard)', () => {
  it('compiles Kea DHCPv4 JSON configuration', () => {
    const report = importOpnsenseConfig(SAMPLE_OPNSENSE_XML);
    const { keaDhcp4Config } = compileKeaDhcp4(report.state.dhcp, report.state.interfaces);

    const parsed = JSON.parse(keaDhcp4Config);
    expect(parsed.Dhcp4).toBeDefined();
    expect(parsed.Dhcp4.subnet4).toHaveLength(1);
    expect(parsed.Dhcp4.subnet4[0].pools[0].pool).toBe('192.168.1.100 - 192.168.1.200');
    expect(parsed.Dhcp4.subnet4[0].reservations[0]['hw-address']).toBe('52:54:00:11:22:33');
    expect(parsed.Dhcp4.subnet4[0].reservations[0]['ip-address']).toBe('192.168.1.50');
  });

  it('compiles Unbound DNS configuration with overrides', () => {
    const report = importOpnsenseConfig(SAMPLE_OPNSENSE_XML);
    const { unboundConfig } = compileUnbound(report.state.dns);

    expect(unboundConfig).toContain('server:');
    expect(unboundConfig).toContain('local-data: "storage.lab.local. IN A 192.168.1.25"');
    expect(unboundConfig).toContain('forward-zone:');
  });

  it('compiles WireGuard wg0.conf', () => {
    const wgState = {
      enabled: true,
      address: '10.50.0.1/24',
      listenPort: 51820,
      privateKey: 'YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=',
      peers: [
        {
          id: 'peer-1',
          name: 'admin-laptop',
          publicKey: 'YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=',
          allowedIps: ['10.50.0.2/32'],
          persistentKeepalive: 25,
          enabled: true,
        },
      ],
    };

    const { wgConfig } = compileWireGuard(wgState);
    expect(wgConfig).toContain('[Interface]');
    expect(wgConfig).toContain('Address = 10.50.0.1/24');
    expect(wgConfig).toContain('ListenPort = 51820');
    expect(wgConfig).toContain('[Peer]');
    expect(wgConfig).toContain('PublicKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=');
    expect(wgConfig).toContain('AllowedIPs = 10.50.0.2/32');
  });
});

describe('OPNsense MVC & Real-World Top-of-Rack Importer', () => {
  it('imports MVC aliases, DHCP subnets/staticmaps, Dnsmasq, VLAN PCP, IPv6, NAT aliases/assoc rules, WireGuard, OpenVPN, DynDNS, ACME, and HAProxy', () => {
    const richXml = `<?xml version="1.0"?>
<opnsense version="26.7">
  <system>
    <hostname>zeus</hostname>
    <domain>thalhalla.net</domain>
    <dnsserver>10.11.5.12</dnsserver>
    <dnsserver>10.11.5.86</dnsserver>
    <timezone>America/Chicago</timezone>
  </system>
  <interfaces>
    <wan><if>vtnet0</if><enable>1</enable><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6></wan>
    <lan><if>vtnet1</if><enable>1</enable><ipaddr>10.11.5.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6><subnetv6>64</subnetv6><descr>LAN</descr></lan>
    <opt1><if>vtnet2</if><enable>1</enable><ipaddr>10.11.7.1</ipaddr><subnet>24</subnet><descr>GoogleWifi</descr></opt1>
    <lo0><if>lo0</if><enable>1</enable><ipaddr>127.0.0.1</ipaddr><subnet>8</subnet><descr>Loopback</descr></lo0>
    <openvpn><if>openvpn</if><enable>1</enable><descr>OpenVPN (Group)</descr></openvpn>
    <wireguard><if>wireguard</if><enable>1</enable><descr>WireGuard (Group)</descr></wireguard>
  </interfaces>
  <vlans>
    <vlan><if>vtnet0</if><tag>888</tag><pcp>1</pcp><vlanif>vlan01</vlanif><descr>chinernet</descr></vlan>
  </vlans>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan,wan</interface>
      <protocol>tcp</protocol>
      <source><address>10.11.5.12</address></source>
      <destination><any/></destination>
      <descr>DNS host out</descr>
    </rule>
    <rule>
      <interface>wan</interface>
      <protocol>tcp/udp</protocol>
      <associated-rule-id>nat_123</associated-rule-id>
      <source><any/></source>
      <destination><address>gitea_ssh</address><port>2222</port></destination>
      <descr>GiteaSSH</descr>
    </rule>
  </filter>
  <nat>
    <rule>
      <disabled>0</disabled>
      <interface>wan</interface>
      <protocol>tcp/udp</protocol>
      <destination><port>2222</port></destination>
      <target>gitea_ssh</target>
      <local-port>2222</local-port>
      <descr>GiteaSSH</descr>
    </rule>
  </nat>
  <dhcpd>
    <lan>
      <enable>1</enable>
      <range><from>10.11.5.100</from><to>10.11.5.200</to></range>
      <dnsserver>10.11.5.12</dnsserver>
      <staticmap>
        <mac>52:54:00:0c:7a:56</mac>
        <ipaddr>10.11.5.32</ipaddr>
        <hostname>thothcrypt</hostname>
      </staticmap>
    </lan>
    <opt1>
      <enable>1</enable>
      <range><from>10.11.7.100</from><to>10.11.7.200</to></range>
      <dnsserver/>
    </opt1>
  </dhcpd>
  <dnsmasq>
    <enable>1</enable>
    <port>53</port>
    <regdhcp>1</regdhcp>
    <regdhcpstatic>1</regdhcpstatic>
    <hosts>
      <host>gitea</host>
      <domain>1105.oltorf</domain>
      <ip>10.11.5.86</ip>
      <descr>Gitea</descr>
    </hosts>
  </dnsmasq>
  <openvpn>
    <openvpn-server>
      <vpnid>1</vpnid>
      <protocol>UDP</protocol>
      <dev_mode>tun</dev_mode>
      <local_port>1194</local_port>
      <tunnel_network>192.168.88.0/24</tunnel_network>
      <local_network>10.11.5.0/24</local_network>
      <crypto>AES-256-CBC</crypto>
      <digest>SHA512</digest>
      <description>Thalhalla SSL VPN</description>
    </openvpn-server>
  </openvpn>
  <OPNsense>
    <Firewall>
      <Alias>
        <aliases>
          <alias uuid="a1">
            <enabled>1</enabled>
            <name>gitea_ssh</name>
            <type>host</type>
            <content>10.11.5.86</content>
          </alias>
          <alias uuid="a2">
            <enabled>1</enabled>
            <name>nginx_autoblock</name>
            <type>external</type>
            <content/>
          </alias>
        </aliases>
      </Alias>
    </Firewall>
    <unboundplus>
      <hosts>
        <host>
          <enabled>1</enabled>
          <hostname>nas</hostname>
          <domain>1105.oltorf</domain>
          <server>10.11.5.50</server>
        </host>
      </hosts>
    </unboundplus>
    <wireguard>
      <general><enabled>1</enabled></general>
      <server>
        <servers>
          <server uuid="s0">
            <enabled>1</enabled>
            <name>OltorfWG0</name>
            <instance>0</instance>
            <privkey>YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=</privkey>
            <port>51280</port>
            <tunneladdress>10.11.4.1/24</tunneladdress>
            <peers>c1</peers>
          </server>
          <server uuid="s1">
            <enabled>1</enabled>
            <name>OltorfWG5</name>
            <instance>5</instance>
            <privkey>YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=</privkey>
            <port>51288</port>
            <tunneladdress>10.11.3.1/24</tunneladdress>
            <peers>c1</peers>
          </server>
        </servers>
      </server>
      <client>
        <clients>
          <client uuid="c1">
            <enabled>1</enabled>
            <name>Yoga6Linux</name>
            <pubkey>YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=</pubkey>
            <tunneladdress>10.11.4.5/32</tunneladdress>
          </client>
        </clients>
      </client>
    </wireguard>
    <DynDNS>
      <general><enabled>1</enabled></general>
      <accounts>
        <account uuid="d1">
          <enabled>1</enabled>
          <service>cloudflare</service>
          <password>cf-api-token-test-value-0000000000</password>
          <hostnames>dyn1105.oltorf.net</hostnames>
          <zone>oltorf.net</zone>
          <interface>wan</interface>
          <checkip_timeout>60</checkip_timeout>
        </account>
        <account uuid="d2">
          <enabled>1</enabled>
          <service>freemyip</service>
          <hostnames>oltorf1105.freemyip.com</hostnames>
          <interface>wan</interface>
        </account>
      </accounts>
    </DynDNS>
    <AcmeClient>
      <settings><enabled>1</enabled></settings>
      <accounts>
        <account uuid="aa1">
          <enabled>1</enabled>
          <name>Coopadmin</name>
          <email>admin@example.org</email>
          <ca>letsencrypt</ca>
        </account>
      </accounts>
      <validations>
        <validation uuid="av1">
          <enabled>1</enabled>
          <method>http01</method>
        </validation>
      </validations>
      <certificates>
        <certificate uuid="ac1">
          <enabled>1</enabled>
          <name>1105.oltorf.net</name>
          <altNames>git.oltorf.net</altNames>
          <account>aa1</account>
          <validationMethod>av1</validationMethod>
          <renewInterval>29</renewInterval>
          <statusCode>200</statusCode>
        </certificate>
      </certificates>
    </AcmeClient>
    <HAProxy>
      <general><enabled>1</enabled></general>
      <users>
        <user uuid="u1"><enabled>1</enabled><name>monitaur</name><password>testpass</password></user>
      </users>
      <groups>
        <group uuid="g1"><enabled>1</enabled><name>ops</name><members>u1</members></group>
      </groups>
      <servers>
        <server uuid="hs1"><enabled>1</enabled><name>gitea_srv</name><address>10.11.5.86</address><port>443</port><ssl>1</ssl><sslVerify>0</sslVerify></server>
        <server uuid="hs2"><enabled>1</enabled><name>web_srv</name><address>10.11.5.206</address><port>80</port><ssl>0</ssl></server>
      </servers>
      <acls>
        <acl uuid="ha1"><name>acl_git</name><expression>hdr</expression><hdr>git.oltorf.net</hdr><negate>0</negate></acl>
        <acl uuid="ha2"><name>acl_acme</name><expression>path_beg</expression><path_beg>/.well-known/acme-challenge/</path_beg><negate>0</negate></acl>
      </acls>
      <actions>
        <action uuid="act1"><enabled>1</enabled><name>route_git</name><type>use_backend</type><linkedAcls>ha1</linkedAcls><use_backend>be1</use_backend></action>
        <action uuid="act2"><enabled>1</enabled><name>route_acme</name><type>use_backend</type><linkedAcls>ha2</linkedAcls><use_backend>be2</use_backend></action>
      </actions>
      <backends>
        <backend uuid="be1"><enabled>1</enabled><name>Gitea</name><mode>http</mode><algorithm>source</algorithm><linkedServers>hs1</linkedServers><basicAuthEnabled>1</basicAuthEnabled><basicAuthGroups>g1</basicAuthGroups></backend>
        <backend uuid="be2"><enabled>1</enabled><name>web_default</name><mode>http</mode><algorithm>roundrobin</algorithm><linkedServers>hs2</linkedServers><basicAuthEnabled>0</basicAuthEnabled></backend>
      </backends>
      <frontends>
        <frontend uuid="fe1"><enabled>1</enabled><name>OltorfWebS</name><bind>0.0.0.0:443</bind><ssl_enabled>1</ssl_enabled><ssl_hstsEnabled>1</ssl_hstsEnabled><defaultBackend>be2</defaultBackend><forwardFor>1</forwardFor><linkedActions>act1,act2</linkedActions></frontend>
      </frontends>
    </HAProxy>
  </OPNsense>
</opnsense>`;

    const report = importOpnsenseConfig(richXml);
    expect(report.success).toBe(true);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();

    // Pseudo-interfaces excluded; roles + IPv6 mapped
    const ifNames = report.state.interfaces.map((i) => i.name);
    expect(ifNames).toEqual(['wan', 'lan', 'opt1']);
    expect(report.state.interfaces.find((i) => i.name === 'wan')?.ipv6Mode).toBe('auto');
    expect(report.state.interfaces.find((i) => i.name === 'lan')?.ipv6Mode).toBe('delegated');
    expect(report.state.interfaces.find((i) => i.name === 'opt1')?.role).toBe('opt');

    // VLAN PCP preserved
    expect(report.state.vlans[0]?.priority).toBe(1);

    // MVC aliases parsed; empty external alias disabled
    expect(report.aliasesCount).toBe(2);
    expect(report.state.aliases.find((a) => a.name === 'gitea_ssh')?.entries).toEqual(['10.11.5.86']);
    expect(report.state.aliases.find((a) => a.name === 'nginx_autoblock')?.enabled).toBe(false);

    // Associated NAT rule imported as pass (no manual_review) & comma interface split
    expect(report.reviewItems).toHaveLength(0);
    expect(report.state.rules.filter((r) => r.interface === 'lan' || r.interface === 'wan')).toHaveLength(3);
    expect(report.state.rules[2]?.action).toBe('pass');
    expect(report.state.rules[2]?.enabled).toBe(true);

    // NAT target alias resolved & hyphenated local-port honored
    expect(report.state.nat[0]?.targetIp).toBe('10.11.5.86');
    expect(report.state.nat[0]?.targetPort).toBe('2222');
    expect(report.state.nat[0]?.enabled).toBe(true);

    // Real DHCP subnets derived + empty dnsserver filtered + staticmap retained
    const lanDhcp = report.state.dhcp.subnets.find((s) => s.interface === 'lan');
    const opt1Dhcp = report.state.dhcp.subnets.find((s) => s.interface === 'opt1');
    expect(lanDhcp?.subnet).toBe('10.11.5.0/24');
    expect(lanDhcp?.routers).toEqual(['10.11.5.1']);
    expect(lanDhcp?.staticMappings).toHaveLength(1);
    expect(opt1Dhcp?.subnet).toBe('10.11.7.0/24');
    expect(opt1Dhcp?.dnsServers).toEqual([]);

    // DNS overrides merged from dnsmasq + unboundplus + system dns preserved
    expect(report.dnsOverridesCount).toBe(2);
    expect(report.state.dns.dotEnabled).toBe(false);
    expect(report.state.dns.dotUpstreams).toEqual(['10.11.5.12', '10.11.5.86']);

    // WireGuard, OpenVPN, DynDNS, ACME, HAProxy imported and compilable
    expect(report.state.wireguard?.enabled).toBe(true);
    expect(report.state.wireguard?.listenPort).toBe(51280);
    expect(report.state.wireguard?.peers).toHaveLength(1);
    expect(report.warnings.some((w) => w.includes('OltorfWG5'))).toBe(true);
    expect(report.state.openvpn?.servers[0]?.port).toBe(1194);
    expect(report.state.ddns?.entries.find((e) => e.provider === 'cloudflare')?.enabled).toBe(true);
    expect(report.state.ddns?.entries.find((e) => e.hostname === 'oltorf1105.freemyip.com')?.enabled).toBe(true);
    expect(report.state.acme?.certificates[0]?.domain).toBe('1105.oltorf.net');

    expect(report.state.haproxy?.enabled).toBe(true);
    const hapCfg = compileHaProxy(report.state.haproxy!);
    expect(hapCfg).toContain('userlist auth_Gitea');
    expect(hapCfg).toContain('http_auth(auth_Gitea)');
    expect(hapCfg).toContain('Strict-Transport-Security');
    expect(hapCfg).toContain('server gitea_srv 10.11.5.86:443 ssl verify none');
    expect(hapCfg).toContain('use_backend Gitea if host_rule_0');
    expect(hapCfg).toContain('use_backend web_default if allow_path_0');
  });

  it('resolves <network> tokens, DNAT port aliases & service names, XML "0" flags, Unbound DoT/forward arrays, MTU/subnet/description limits, and IPv6 WireGuard endpoints', () => {
    const longDesc = 'x'.repeat(320);
    const edgeXml = `<?xml version="1.0"?>
<opnsense version="24.7">
  <interfaces>
    <wan><if>vtnet0</if><enable>1</enable><ipaddr>dhcp</ipaddr><mtu>99999</mtu><descr>${longDesc}</descr></wan>
    <lan><if>vtnet1</if><enable>1</enable><ipaddr>192.168.10.1</ipaddr><subnet>24</subnet><mtu>100</mtu></lan>
    <opt1><if>vtnet2</if><enable>1</enable><ipaddr>10.11.7.1</ipaddr><subnet>24</subnet></opt1>
    <opt2><if>vtnet3</if><enable>1</enable><ipaddr>10.11.8.1</ipaddr><subnet>99</subnet><ipaddrv6>2001:db8:8::1</ipaddrv6><subnetv6>999</subnetv6></opt2>
  </interfaces>
  <aliases>
    <alias><name>app_port_single</name><type>port</type><address>8443</address></alias>
    <alias><name>app_ports_multi</name><type>port</type><address>8080 8443</address></alias>
    <alias><name>disabled_alias</name><type>host</type><address>10.0.0.99</address><enabled>0</enabled></alias>
  </aliases>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <protocol>tcp</protocol>
      <source><network>lan</network></source>
      <destination><network>wanip</network><port>imaps</port></destination>
      <descr>LAN to WANIP IMAPS</descr>
    </rule>
    <rule>
      <type>pass</type>
      <interface>opt1</interface>
      <protocol>tcp</protocol>
      <source><network>opt1</network><any>0</any><not>0</not></source>
      <destination><address>10.11.8.10</address><port>submission</port></destination>
      <descr>OPT1 subnet with zero any/not tags</descr>
    </rule>
    <rule>
      <type>pass</type>
      <interface>opt2</interface>
      <protocol>udp</protocol>
      <source><network>opt2</network></source>
      <destination><any/></destination>
      <descr>Dual-stack opt2 synthesized alias</descr>
    </rule>
    <rule>
      <type>block</type>
      <interface>wan</interface>
      <source><network>bogons</network></source>
      <destination><network>__opt1_network</network></destination>
      <descr>Built-in OPNsense tables</descr>
    </rule>
  </filter>
  <nat>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <destination><network>wanip</network><port>https</port></destination>
      <target>192.168.10.50</target>
      <local-port>app_port_single</local-port>
      <descr>Single port alias DNAT</descr>
    </rule>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <destination><port>ftp</port></destination>
      <target>192.168.10.51</target>
      <local-port>app_ports_multi</local-port>
      <descr>Multi port alias DNAT</descr>
    </rule>
    <rule>
      <interface>wan</interface>
      <protocol>udp</protocol>
      <destination><port>openvpn</port></destination>
      <target>192.168.10.52</target>
      <local-port>sip</local-port>
      <descr>Named ports DNAT</descr>
    </rule>
  </nat>
  <OPNsense>
    <unboundplus>
      <hosts>
        <host><enabled>1</enabled><hostname>db</hostname><domain>lab.local</domain><server>192.168.10.20</server><description>${longDesc}</description></host>
      </hosts>
      <dots>
        <dot><enabled>1</enabled><type>forward</type><server>10.0.0.53</server><port>53</port></dot>
        <dot><enabled>1</enabled><type>dot</type><server/></dot>
        <dot><enabled>1</enabled><type>dot</type><server>9.9.9.9</server><port>853</port><verify>dns.quad9.net</verify></dot>
      </dots>
    </unboundplus>
    <wireguard>
      <general><enabled>1</enabled></general>
      <server><servers><server uuid="s0"><enabled>1</enabled><name>wg0</name><port>51820</port><tunneladdress>10.99.0.1/24</tunneladdress><peers>c1,c2</peers></server></servers></server>
      <client><clients>
        <client uuid="c1"><enabled>1</enabled><name>v6peer</name><pubkey>YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=</pubkey><tunneladdress>10.99.0.2/32</tunneladdress><serveraddress>2001:db8::10</serveraddress><serverport>51820</serverport></client>
        <client uuid="c2"><enabled>1</enabled><name>noport</name><pubkey>YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=</pubkey><tunneladdress>10.99.0.3/32</tunneladdress><serveraddress>203.0.113.99</serveraddress></client>
      </clients></client>
    </wireguard>
    <DynDNS>
      <general><enabled>0</enabled></general>
      <accounts><account uuid="d1"><enabled>1</enabled><service>cloudflare</service><hostnames>dyn.lab.local</hostnames><dynipv6host>0</dynipv6host></account></accounts>
    </DynDNS>
    <AcmeClient>
      <settings><enabled>0</enabled></settings>
      <certificates><certificate uuid="ac1"><enabled>1</enabled><name>cert.lab.local</name></certificate></certificates>
    </AcmeClient>
  </OPNsense>
</opnsense>`;

    const report = importOpnsenseConfig(edgeXml);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();

    // Interfaces: MTU clamped, invalid subnet/subnetv6 defaulted, description sliced
    const wan = report.state.interfaces.find((i) => i.name === 'wan')!;
    const lan = report.state.interfaces.find((i) => i.name === 'lan')!;
    const opt2 = report.state.interfaces.find((i) => i.name === 'opt2')!;
    expect(wan.mtu).toBe(65535);
    expect(wan.description.length).toBe(255);
    expect(lan.mtu).toBe(576);
    expect(opt2.ipv4Address).toBe('10.11.8.1/24');
    expect(opt2.ipv6Address).toBe('2001:db8:8::1/64');

    // Aliases: enabled='0' respected
    expect(report.state.aliases.find((a) => a.name === 'disabled_alias')?.enabled).toBe(false);

    // Rules: <network> resolution + '0' <any>/<not> + built-in tokens disabled with warnings
    expect(report.state.rules[0]!.source).toBe('lan_net');
    expect(report.state.rules[0]!.destination).toBe('wan_ip');
    expect(report.state.rules[0]!.destinationPort).toBe('993');
    expect(report.state.rules[1]!.source).toBe('10.11.7.0/24');
    expect(report.state.rules[1]!.invertSource).toBeUndefined();
    expect(report.state.rules[1]!.destinationPort).toBe('587');
    expect(report.state.rules[1]!.enabled).toBe(true);
    expect(report.state.rules[2]!.source).toBe('$opt2_net');
    expect(report.state.rules[3]!.source).toBe('any');
    expect(report.state.rules[3]!.destination).toBe('any');
    expect(report.state.rules[3]!.enabled).toBe(false);
    expect(report.warnings.some((w) => w.includes('bogons') && w.includes('__opt1_network'))).toBe(true);

    // NAT: single-port alias resolved, multi-port alias disabled with targetPort '', named ports expanded
    expect(report.state.nat[0]!.destination).toBe('wan_ip');
    expect(report.state.nat[0]!.destinationPort).toBe('443');
    expect(report.state.nat[0]!.targetPort).toBe('8443');
    expect(report.state.nat[0]!.enabled).toBe(true);
    expect(report.state.nat[1]!.destinationPort).toBe('21');
    expect(report.state.nat[1]!.targetPort).toBe('');
    expect(report.state.nat[1]!.enabled).toBe(false);
    expect(report.state.nat[2]!.destinationPort).toBe('1194');
    expect(report.state.nat[2]!.targetPort).toBe('5060');

    // Unbound host overrides + DoT unwrapped (forward not misclassified as DoT, empty server skipped)
    expect(report.state.dns.hostOverrides[0]!.ip).toBe('192.168.10.20');
    expect(report.state.dns.hostOverrides[0]!.description.length).toBe(255);
    expect(report.state.dns.dotEnabled).toBe(true);
    expect(report.state.dns.dotUpstreams).toEqual(['9.9.9.9@853#dns.quad9.net']);
    expect(report.state.system.dnsServers).toContain('10.0.0.53');

    // WireGuard IPv6 endpoint bracketed; missing port omits endpoint
    expect(report.state.wireguard?.peers[0]!.endpoint).toBe('[2001:db8::10]:51820');
    expect(report.state.wireguard?.peers[1]!.endpoint).toBeUndefined();

    // XML '0' truthiness for DynDNS & AcmeClient
    expect(report.state.ddns?.enabled).toBe(false);
    expect(report.state.ddns?.entries[0]!.ipVersion).toBe('ipv4');
    expect(report.state.acme?.enabled).toBe(false);
  });

  it('imports multi-instance WireGuard with overlap Table=off, pre-registers network:wireguard, extracts CA+cert chains, and compiles HAProxy multi-cert + HTTP-01 + HTTPS redirect', () => {
    const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');
    const leaf1 = b64('-----BEGIN CERTIFICATE-----\nLEAF-OLTORF\n-----END CERTIFICATE-----');
    const key1 = b64('-----BEGIN PRIVATE KEY-----\nKEY-OLTORF\n-----END PRIVATE KEY-----');
    const leaf2 = b64('-----BEGIN CERTIFICATE-----\nLEAF-THALHALLA\n-----END CERTIFICATE-----');
    const key2 = b64('-----BEGIN PRIVATE KEY-----\nKEY-THALHALLA\n-----END PRIVATE KEY-----');
    const leafExtra = b64('-----BEGIN CERTIFICATE-----\nLEAF-FW-BOKBOT\n-----END CERTIFICATE-----');
    const keyExtra = b64('-----BEGIN PRIVATE KEY-----\nKEY-FW-BOKBOT\n-----END PRIVATE KEY-----');
    const caInter = b64('-----BEGIN CERTIFICATE-----\nCA-YR1\n-----END CERTIFICATE-----');
    const caRoot = b64('-----BEGIN CERTIFICATE-----\nCA-ROOT-YR\n-----END CERTIFICATE-----');

    const fullXml = `<?xml version="1.0"?>
<opnsense version="26.7">
  <interfaces>
    <wan><if>vtnet0</if><enable>1</enable><ipaddr>dhcp</ipaddr></wan>
    <lan><if>vtnet1</if><enable>1</enable><ipaddr>10.11.5.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <ca>
    <refid>ca_root</refid>
    <descr>Root YR</descr>
    <crt>${caRoot}</crt>
  </ca>
  <ca>
    <refid>ca_inter</refid>
    <descr>YR1</descr>
    <caref>ca_root</caref>
    <crt>${caInter}</crt>
  </ca>
  <cert>
    <refid>c_oltorf</refid>
    <descr>1105.oltorf.net (ACME Client)</descr>
    <caref>ca_inter</caref>
    <crt>${leaf1}</crt>
    <prv>${key1}</prv>
  </cert>
  <cert>
    <refid>c_thalhalla</refid>
    <descr>1105.thalhalla.net (ACME Client)</descr>
    <caref>ca_inter</caref>
    <crt>${leaf2}</crt>
    <prv>${key2}</prv>
  </cert>
  <cert>
    <refid>c_fwbok</refid>
    <descr>fw.bokbot.com</descr>
    <crt>${leafExtra}</crt>
    <prv>${keyExtra}</prv>
  </cert>
  <filter>
    <rule>
      <type>pass</type>
      <interface>wireguard</interface>
      <ipprotocol>inet</ipprotocol>
      <direction>in</direction>
      <source><network>wireguard</network></source>
      <destination><any>1</any></destination>
      <descr>Allow WireGuard clients</descr>
    </rule>
  </filter>
  <OPNsense>
    <wireguard>
      <general><enabled>1</enabled></general>
      <server>
        <servers>
          <server uuid="s0">
            <enabled>1</enabled>
            <name>OltorfWireguard</name>
            <instance>0</instance>
            <privkey>YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=</privkey>
            <port>51280</port>
            <mtu>1420</mtu>
            <tunneladdress>10.11.4.1/24</tunneladdress>
            <peers>p1</peers>
          </server>
          <server uuid="s5">
            <enabled>1</enabled>
            <name>OltorfWireguard88</name>
            <instance>5</instance>
            <privkey>YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=</privkey>
            <port>51288</port>
            <tunneladdress>10.11.3.1/24</tunneladdress>
            <peers>p1,p2</peers>
          </server>
        </servers>
      </server>
      <client>
        <clients>
          <client uuid="p1">
            <enabled>1</enabled>
            <name>thoth_artemis</name>
            <pubkey>YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=</pubkey>
            <psk>Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=</psk>
            <tunneladdress>10.11.4.10/32</tunneladdress>
            <keepalive></keepalive>
          </client>
          <client uuid="p2">
            <enabled>1</enabled>
            <name>mobile_explicit_ka</name>
            <pubkey>ZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGQ=</pubkey>
            <tunneladdress>10.11.4.11/32</tunneladdress>
            <keepalive>30</keepalive>
          </client>
        </clients>
      </client>
    </wireguard>
    <AcmeClient>
      <settings>
        <enabled>1</enabled>
        <challengePort>43580</challengePort>
      </settings>
      <accounts>
        <account uuid="acc_prod">
          <enabled>1</enabled>
          <name>Coopadmin</name>
          <email>coopadmin@webhosting.coop</email>
          <ca>letsencrypt</ca>
        </account>
        <account uuid="acc_stage">
          <enabled>1</enabled>
          <name>CoopadminTest</name>
          <email>coopadmin@webhosting.coop</email>
          <ca>letsencrypt_test</ca>
        </account>
      </accounts>
      <validations>
        <validation uuid="val_http">
          <enabled>1</enabled>
          <method>http01</method>
        </validation>
      </validations>
      <certificates>
        <certificate uuid="ac1">
          <enabled>1</enabled>
          <name>1105.oltorf.net</name>
          <altNames>git.oltorf.net</altNames>
          <account>acc_prod</account>
          <validationMethod>val_http</validationMethod>
          <certRefId>c_oltorf</certRefId>
          <statusCode>200</statusCode>
        </certificate>
        <certificate uuid="ac2">
          <enabled>1</enabled>
          <name>test.thalhalla.net</name>
          <account>acc_stage</account>
          <validationMethod>val_http</validationMethod>
          <certRefId>c_thalhalla</certRefId>
          <statusCode>200</statusCode>
        </certificate>
      </certificates>
    </AcmeClient>
    <HAProxy>
      <general><enabled>1</enabled></general>
      <servers>
        <server uuid="srv_enforcer"><enabled>1</enabled><name>enforcer</name><address>10.11.5.1</address><port>6080</port></server>
        <server uuid="srv_web"><enabled>1</enabled><name>web_srv</name><address>10.11.5.206</address><port>80</port></server>
        <server uuid="srv_acme"><enabled>1</enabled><name>acme_challenge_host</name><address>127.0.0.1</address><port>43580</port></server>
      </servers>
      <backends>
        <backend uuid="be_enforcer"><enabled>1</enabled><name>enforcer</name><description>enforce https</description><mode>http</mode><linkedServers>srv_enforcer</linkedServers></backend>
        <backend uuid="be_web"><enabled>1</enabled><name>web</name><mode>http</mode><linkedServers>srv_web</linkedServers></backend>
        <backend uuid="be_acme"><enabled>1</enabled><name>acme_challenge_backend</name><mode>http</mode><linkedServers>srv_acme</linkedServers></backend>
      </backends>
      <acls>
        <acl uuid="acl_acme"><name>acl_acme</name><expression>path_beg</expression><path_beg>/.well-known/acme-challenge/</path_beg><negate>0</negate></acl>
      </acls>
      <actions>
        <action uuid="act_acme"><enabled>1</enabled><name>acme_route</name><type>use_backend</type><linkedAcls>acl_acme</linkedAcls><use_backend>be_acme</use_backend></action>
      </actions>
      <frontends>
        <frontend uuid="fe80">
          <enabled>1</enabled>
          <name>OltorfWeb</name>
          <bind>0.0.0.0:80</bind>
          <ssl_enabled>0</ssl_enabled>
          <defaultBackend>be_enforcer</defaultBackend>
          <linkedActions>act_acme</linkedActions>
        </frontend>
        <frontend uuid="fe443">
          <enabled>1</enabled>
          <name>OltorfWebS</name>
          <bind>0.0.0.0:443</bind>
          <ssl_enabled>1</ssl_enabled>
          <ssl_hstsEnabled>1</ssl_hstsEnabled>
          <ssl_default_certificate>c_oltorf</ssl_default_certificate>
          <ssl_certificates>c_oltorf,c_thalhalla,c_fwbok</ssl_certificates>
          <defaultBackend>be_web</defaultBackend>
        </frontend>
      </frontends>
    </HAProxy>
  </OPNsense>
</opnsense>`;

    const report = importOpnsenseConfig(fullXml);
    expect(DesiredStateSchema.safeParse(report.state).success).toBe(true);

    // 1. Pre-registered wireguard rule resolves cleanly with 0 reviewItems and enabled=true
    expect(report.reviewItems).toHaveLength(0);
    const wgRule = report.state.rules.find((r) => r.interface === 'wireguard');
    expect(wgRule?.enabled).toBe(true);
    expect(wgRule?.source).toBe('$wireguard_net');

    // 2. WireGuard wg0 + wg5 with overlap Table=off and empty keepalive=0
    expect(report.state.wireguard?.mtu).toBe(1420);
    expect(report.state.wireguard?.peers[0]?.persistentKeepalive).toBe(0);
    expect(report.state.wireguard?.additionalInstances).toHaveLength(1);
    const wg5 = report.state.wireguard?.additionalInstances?.[0]!;
    expect(wg5.name).toBe('wg5');
    expect(wg5.listenPort).toBe(51288);
    expect(wg5.address).toBe('10.11.3.1/24');
    expect(wg5.tableOff).toBe(true);
    expect(wg5.peers[1]?.persistentKeepalive).toBe(30);

    // 3. ACME accounts, accountName binding, and extracted CA+cert chains (including HAProxy-only cert fw.bokbot.com)
    expect(report.state.acme?.http01ListenPort).toBe(43580);
    expect(report.state.acme?.certificates.find((c) => c.domain === '1105.oltorf.net')?.accountName).toBe('Coopadmin');
    expect(report.state.acme?.certificates.find((c) => c.domain === 'test.thalhalla.net')?.accountName).toBe('CoopadminTest');
    const impOltorf = report.state.acme?.importedCertificates?.find((c) => c.name === '1105.oltorf.net');
    expect(impOltorf?.certPem).toContain('LEAF-OLTORF');
    expect(impOltorf?.caPem).toContain('CA-YR1');
    expect(impOltorf?.caPem).toContain('CA-ROOT-YR');
    expect(impOltorf?.keyPem).toContain('KEY-OLTORF');
    expect(report.state.acme?.importedCertificates?.some((c) => c.name === 'fw.bokbot.com')).toBe(true);

    // 4. HAProxy multi-cert + :80 HTTPS redirect
    const fe80 = report.state.haproxy?.frontends.find((f) => f.bindPort === 80);
    const fe443 = report.state.haproxy?.frontends.find((f) => f.bindPort === 443);
    expect(fe80?.redirectHttpToHttps).toBe(true);
    expect(fe443?.certNames).toEqual(['1105.oltorf.net', 'test.thalhalla.net', 'fw.bokbot.com']);

    // 5. Full nftables + artifacts compilation
    const compiled = compileNftables(report.state);
    expect(compiled.reloadServices).toContain('wg-quick@wg0');
    expect(compiled.reloadServices).toContain('wg-quick@wg5');
    const wg0Conf = compiled.files.find((f) => f.path === '/etc/wireguard/wg0.conf')?.content || '';
    const wg5Conf = compiled.files.find((f) => f.path === '/etc/wireguard/wg5.conf')?.content || '';
    expect(wg0Conf).toContain('MTU = 1420');
    expect(wg0Conf).not.toContain('PersistentKeepalive');
    expect(wg5Conf).toContain('ListenPort = 51288');
    expect(wg5Conf).toContain('Table = off');
    expect(wg5Conf).toContain('PersistentKeepalive = 30');
    expect(compiled.nftScript).toContain('udp dport 51288 accept');
    expect(compiled.nftScript).toContain('iifname "wg5" jump input_wireguard');
    expect(compiled.nftScript).toContain('iifname "wg5" jump forward_wireguard');

    const hapCfg = compiled.files.find((f) => f.path === '/etc/haproxy/haproxy.cfg')?.content || '';
    expect(hapCfg).toContain(
      'bind *:443 ssl crt /etc/eluvixos/certs/1105_oltorf_net.pem crt /etc/eluvixos/certs/test_thalhalla_net.pem crt /etc/eluvixos/certs/fw_bokbot_com.pem',
    );
    expect(hapCfg).toContain('http-request set-var(txn.redirect_bypass) int(1) if { path_beg /.well-known/acme-challenge/ }');
    expect(hapCfg).toContain('http-request redirect scheme https code 301 if !{ ssl_fc } !{ var(txn.redirect_bypass) -m int eq 1 }');

    const acmeJsonFile = compiled.files.find((f) => f.path === '/etc/eluvixos/managed/acme_config.json');
    expect(acmeJsonFile).toBeDefined();
    const acmePayload = JSON.parse(acmeJsonFile!.content);
    expect(acmePayload.requiredCertNames.map((c: any) => c.safeName)).toEqual([
      '1105_oltorf_net',
      'test_thalhalla_net',
      'fw_bokbot_com',
    ]);
  });

  it('imports Tier 2 OPNsense sections (CrowdSec, ClamAV, NetFlow, NodeExporter, SNMP) and Phase B plugins', () => {
    const xml = `<opnsense>
      <system><hostname>fw-tier2</hostname><domain>example.net</domain></system>
      <interfaces><lan><if>em0</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan></interfaces>
      <snmpd><enable>1</enable><rocommunity>public</rocommunity><syslocation>Rack1</syslocation><syscontact>noc@example.net</syscontact></snmpd>
      <OPNsense>
        <crowdsec><general><agent_enabled>1</agent_enabled><firewall_bouncer_enabled>1</firewall_bouncer_enabled><lapi_listen_port>8080</lapi_listen_port></general></crowdsec>
        <clamav><general><enabled>1</enabled></general></clamav>
        <Netflow><capture><interfaces>em0</interfaces><version>v9</version><targets>10.0.0.50:2055</targets></capture><collect><enable>1</enable></collect></Netflow>
        <NodeExporter><enabled>1</enabled><listenaddress>10.0.0.1</listenaddress><listenport>9100</listenport></NodeExporter>
        <postfix><general><enabled>1</enabled><myhostname>mx.example.net</myhostname><mydomain>example.net</mydomain></general></postfix>
        <Rspamd><general><enabled>1</enabled></general></Rspamd>
        <proxy><general><enabled>1</enabled><forward><port>3128</port></forward></general></proxy>
        <tftp><general><enabled>1</enabled></general></tftp>
        <Nginx><general><enabled>1</enabled></general></Nginx>
      </OPNsense>
    </opnsense>`;
    const report = importOpnsenseConfig(xml);
    expect(report.state.crowdsec?.enabled).toBe(true);
    expect(report.state.hostDefense?.clamavEnabled).toBe(true);
    expect(report.state.observability?.flowExport.enabled).toBe(true);
    expect(report.state.observability?.flowExport.collectorHost).toBe('10.0.0.50');
    expect(report.state.observability?.offload?.metrics.exposeScrape).toBe(true);
    expect(report.state.snmp?.enabled).toBe(true);
    expect(report.state.mailGateway?.enabled).toBe(true);
    expect(report.state.mailGateway?.rspamdEnabled).toBe(true);
    expect(report.state.cachingProxy?.enabled).toBe(true);
    expect(report.state.netbootPxe?.enabled).toBe(true);
    expect(report.state.reverseProxyWaf?.enabled).toBe(true);
  });
});
