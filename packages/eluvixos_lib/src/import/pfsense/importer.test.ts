import { describe, it, expect } from 'vitest';
import { importPfsenseConfig } from './index.js';
import { compileNftables } from '../../compile/nft/index.js';
import { DesiredStateSchema } from '../../schemas/index.js';

const SAMPLE_PFSENSE_XML = `<?xml version="1.0"?>
<pfsense>
  <version>22.4</version>
  <system>
    <hostname>pfsense-router</hostname>
    <domain>office.internal</domain>
    <dnsserver>1.1.1.1</dnsserver>
    <dnsserver>8.8.8.8</dnsserver>
    <timezone>America/New_York</timezone>
  </system>
  <interfaces>
    <wan>
      <enable></enable>
      <if>vtnet0</if>
      <descr>WAN ISP</descr>
      <ipaddr>dhcp</ipaddr>
      <mtu>1500</mtu>
    </wan>
    <lan>
      <enable></enable>
      <if>vtnet1</if>
      <descr>Corporate LAN</descr>
      <ipaddr>192.168.10.1</ipaddr>
      <subnet>24</subnet>
    </lan>
    <opt1>
      <enable></enable>
      <if>vtnet1.100</if>
      <descr>Guest Network</descr>
      <ipaddr>10.0.100.1</ipaddr>
      <subnet>24</subnet>
    </opt1>
  </interfaces>
  <vlans>
    <tag>
      <if>vtnet1</if>
      <tag>100</tag>
      <descr>Guest Wi-Fi VLAN</descr>
    </tag>
  </vlans>
  <aliases>
    <alias>
      <name>Admin_Hosts</name>
      <type>host</type>
      <address>192.168.10.50 192.168.10.51</address>
      <descr>IT Administrators</descr>
    </alias>
    <alias>
      <name>Web_Services</name>
      <type>port</type>
      <address>80 443 8443</address>
      <descr>HTTP and HTTPS ports</descr>
    </alias>
  </aliases>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <protocol>tcp</protocol>
      <source>
        <network>lan</network>
      </source>
      <destination>
        <any></any>
        <port>Web_Services</port>
      </destination>
      <descr>Allow LAN to Web Services</descr>
    </rule>
    <rule>
      <type>block</type>
      <interface>opt1</interface>
      <protocol>any</protocol>
      <source>
        <network>opt1</network>
      </source>
      <destination>
        <network>lan</network>
      </destination>
      <descr>Isolate Guest from LAN</descr>
    </rule>
  </filter>
  <nat>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <destination>
        <port>8443</port>
      </destination>
      <target>192.168.10.25</target>
      <local-port>443</local-port>
      <descr>Forward WAN 8443 to internal HTTPS</descr>
    </rule>
    <outbound>
      <rule>
        <interface>wan</interface>
        <source>
          <network>192.168.10.0/24</network>
        </source>
        <descr>Outbound Masquerade LAN</descr>
      </rule>
    </outbound>
  </nat>
  <dhcpd>
    <lan>
      <enable></enable>
      <range>
        <from>192.168.10.100</from>
        <to>192.168.10.200</to>
      </range>
      <gateway>192.168.10.1</gateway>
      <dnsserver>192.168.10.1</dnsserver>
      <staticmap>
        <mac>52:54:00:aa:bb:cc</mac>
        <ipaddr>192.168.10.25</ipaddr>
        <hostname>fileserver</hostname>
        <descr>NAS Storage</descr>
      </staticmap>
    </lan>
  </dhcpd>
  <unbound>
    <hosts>
      <host>fileserver</host>
      <domain>office.internal</domain>
      <ip>192.168.10.25</ip>
      <descr>Internal NAS</descr>
    </hosts>
  </unbound>
  <staticroutes>
    <route>
      <network>10.20.0.0/16</network>
      <gateway>192.168.10.254</gateway>
      <descr>Datacenter VPN Route</descr>
    </route>
  </staticroutes>
</pfsense>`;

describe('pfSense XML Importer', () => {
  it('parses pfSense config.xml into Axonwall DesiredState with full fidelity', () => {
    const report = importPfsenseConfig(SAMPLE_PFSENSE_XML);

    expect(report.success).toBe(true);
    expect(report.vendor).toBe('pfsense');
    expect(report.interfacesCount).toBe(3);
    expect(report.vlansCount).toBe(1);
    expect(report.aliasesCount).toBe(2);
    expect(report.rulesCount).toBe(2);
    expect(report.natRulesCount).toBe(2);
    expect(report.dhcpSubnetsCount).toBe(1);
    expect(report.dnsOverridesCount).toBe(1);
    expect(report.routesCount).toBe(1);

    expect(report.state.system.hostname).toBe('pfsense-router');
    expect(report.state.system.domain).toBe('office.internal');
    expect(report.state.system.timezone).toBe('America/New_York');

    // Interfaces & VLANs
    expect(report.state.interfaces[0].device).toBe('vtnet0');
    expect(report.state.interfaces[0].type).toBe('dhcp');
    expect(report.state.interfaces[1].ipv4Address).toBe('192.168.10.1/24');
    expect(report.state.vlans[0].tag).toBe(100);
    expect(report.state.vlans[0].parentInterface).toBe('vtnet1');

    // Aliases
    expect(report.state.aliases[0].name).toBe('Admin_Hosts');
    expect(report.state.aliases[0].entries).toEqual(['192.168.10.50', '192.168.10.51']);
    expect(report.state.aliases[1].name).toBe('Web_Services');
    expect(report.state.aliases[1].type).toBe('port');

    // Rules
    expect(report.state.rules[0].action).toBe('pass');
    expect(report.state.rules[0].destinationPort).toBe('$Web_Services');
    expect(report.state.rules[1].action).toBe('block');

    // NAT
    expect(report.state.nat[0].type).toBe('dnat');
    expect(report.state.nat[0].targetIp).toBe('192.168.10.25');
    expect(report.state.nat[0].targetPort).toBe('443');
    expect(report.state.nat[1].type).toBe('masquerade');

    // DHCP & DNS
    expect(report.state.dhcp.subnets[0].poolStart).toBe('192.168.10.100');
    expect(report.state.dhcp.subnets[0].staticMappings[0].hostname).toBe('fileserver');
    expect(report.state.dns.hostOverrides[0].hostname).toBe('fileserver');

    // Routes
    expect(report.state.routes[0].network).toBe('10.20.0.0/16');
    expect(report.state.routes[0].gateway).toBe('192.168.10.254');

    // Verify it compiles cleanly to nftables
    const { nftScript } = compileNftables(report.state);
    expect(nftScript).toContain('table inet axonwall');
    expect(nftScript).toContain('192.168.10.25');
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('fails closed on unknown/non-pass rule types and skips match rules [SEC-H20]', () => {
    const xml = `<?xml version="1.0"?>
<pfsense>
  <filter>
    <rule>
      <type>match</type>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><any/><port>443</port></destination>
      <descr>Traffic shaper match rule</descr>
    </rule>
    <rule>
      <type>bogus_action</type>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><any/><port>22</port></destination>
      <descr>Unknown type rule</descr>
    </rule>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><any/><port>23</port></destination>
      <descr>Missing type rule</descr>
    </rule>
  </filter>
</pfsense>`;
    const report = importPfsenseConfig(xml);
    expect(report.rulesCount).toBe(2);
    expect(report.state.rules.every((r) => r.action === 'block' && r.enabled === false)).toBe(true);
    expect(report.reviewItems?.length).toBe(2);
    expect(report.warnings.some((w) => w.includes('match'))).toBe(true);

    const { nftScript } = compileNftables(report.state);
    expect(nftScript).not.toContain('dport 443');
    expect(nftScript).not.toContain('dport 22');
    expect(nftScript).not.toContain('dport 23');
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('preserves DNAT source/destination filters and disables negated DNAT rules [SEC-H20]', () => {
    const xml = `<?xml version="1.0"?>
<pfsense>
  <aliases>
    <alias>
      <name>Partner_Net</name>
      <type>network</type>
      <address>203.0.113.0/24</address>
    </alias>
  </aliases>
  <nat>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><address>Partner_Net</address><port>1024:65535</port></source>
      <destination><address>198.51.100.10</address><port>8443</port></destination>
      <target>192.168.10.25</target>
      <local-port>443</local-port>
      <descr>Restricted Partner Forward</descr>
    </rule>
    <rule>
      <interface>wan</interface>
      <protocol>tcp</protocol>
      <source><not/><address>198.51.100.99</address></source>
      <destination><port>80</port></destination>
      <target>192.168.10.26</target>
      <local-port>80</local-port>
      <descr>Negated DNAT source</descr>
    </rule>
  </nat>
</pfsense>`;
    const report = importPfsenseConfig(xml);
    expect(report.natRulesCount).toBe(2);
    expect(report.state.nat[0]!.source).toBe('$Partner_Net');
    expect(report.state.nat[0]!.sourcePort).toBe('1024-65535');
    expect(report.state.nat[0]!.destination).toBe('198.51.100.10');
    expect(report.state.nat[0]!.destinationPort).toBe('8443');
    expect(report.state.nat[0]!.targetIp).toBe('192.168.10.25');
    expect(report.state.nat[0]!.targetPort).toBe('443');
    expect(report.state.nat[0]!.enabled).toBe(true);

    expect(report.state.nat[1]!.enabled).toBe(false);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('disables XML entity expansion against XXE / Billion Laughs [SEC-L10]', () => {
    const xxeXml = `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY secret "EXPANDED_ENTITY_VALUE">
]>
<pfsense>
  <system>
    <hostname>&secret;</hostname>
  </system>
</pfsense>`;
    const report = importPfsenseConfig(xxeXml);
    expect(report.state.system.hostname).not.toBe('EXPANDED_ENTITY_VALUE');
  });

  it('records all 9 advanced pfSense subsystems in warnings and reviewItems (D14)', () => {
    const xml = `<pfsense>
  <version>23.3</version>
  <system><hostname>pf-edge</hostname><domain>example.com</domain></system>
  <openvpn>
    <openvpn-server><vpnid>1</vpnid><description>Remote Access</description><protocol>UDP4</protocol><local_port>1194</local_port></openvpn-server>
    <openvpn-client><vpnid>2</vpnid><description>DC Link</description><server_addr>203.0.113.10</server_addr><server_port>1195</server_port></openvpn-client>
  </openvpn>
  <dyndnses>
    <dyndns><type>cloudflare</type><host>edge</host><domainname>example.com</domainname></dyndns>
  </dyndnses>
  <ca><refid>ca1</refid><descr>Internal CA</descr></ca>
  <cert><refid>c1</refid><descr>WebGUI Cert</descr></cert>
  <syslog><enable/><remoteserver>10.0.0.50:514</remoteserver></syslog>
  <snmpd><enable/><rocommunity>public</rocommunity></snmpd>
  <installedpackages>
    <wireguard>
      <tunnels><item><name>tun_wg0</name><listenport>51820</listenport></item></tunnels>
      <peers><item><descr>peer-a</descr></item></peers>
    </wireguard>
    <acme>
      <certificates><item><name>wildcard</name><status>active</status></item></certificates>
    </acme>
    <haproxy>
      <ha_backends><item><name>fe-https</name><status>active</status></item></ha_backends>
      <ha_pools><item><name>be-app</name></item></ha_pools>
    </haproxy>
    <postfix><enable/></postfix>
    <clamav><enable/></clamav>
    <suricata><enable/></suricata>
    <softflowd><config><interface>lan</interface></config></softflowd>
    <squid><enable/></squid>
    <nginx><enable/></nginx>
  </installedpackages>
</pfsense>`;
    const report = importPfsenseConfig(xml);
    const ids = (report.reviewItems ?? []).map((r) => r.ruleId);
    expect(ids).toContain('pfsense-wg-0');
    expect(ids).toContain('pfsense-ovpn-srv-0');
    expect(ids).toContain('pfsense-ovpn-cli-0');
    expect(ids).toContain('pfsense-dyndns-0');
    expect(ids).toContain('pfsense-acme-0');
    expect(ids).toContain('pfsense-haproxy-0');
    expect(ids).toContain('pfsense-mail-gateway');
    expect(ids).toContain('pfsense-malware-ids');
    expect(ids).toContain('pfsense-observability');
    expect(ids).toContain('pfsense-proxy');
    expect(report.warnings.length).toBeGreaterThanOrEqual(9);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('handles empty/minimal pfSense XML without crashing', () => {
    const report = importPfsenseConfig('<pfsense><system><hostname>bare</hostname></system></pfsense>');
    expect(report.success).toBe(true);
    expect(report.reviewItems ?? []).toHaveLength(0);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('compiles L2/L3 HA, multi-WAN, and Section 10 subsystems into valid DesiredState with zero secret leakage [D14b]', () => {
    const wgPrivSecret = 'WG_PRIVATE_KEY_DO_NOT_LEAK_1111111111111111=';
    const wgPskSecret = 'WG_PSK_SECRET_DO_NOT_LEAK_22222222222222222=';
    const wgPubKey = 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ABCDEFG=';
    const carpSecret = 'CARP_VIP_PASSWORD_DO_NOT_LEAK_3333';
    const ddnsSecret = 'DYNDNS_API_TOKEN_DO_NOT_LEAK_4444';
    const snmpSecret = 'SNMP_RO_COMMUNITY_DO_NOT_LEAK_5555';
    const acmeDnsSecret = 'ACME_DNS_CF_KEY_DO_NOT_LEAK_6666';

    const fullXml = `<?xml version="1.0"?>
<pfsense>
  <version>24.03</version>
  <system>
    <hostname>pf-ha-edge</hostname>
    <domain>corp.example.com</domain>
    <dnsserver>1.1.1.1</dnsserver>
  </system>
  <bridges>
    <bridged>
      <bridgeif>bridge0</bridgeif>
      <members>opt1,opt2</members>
      <enablestp>1</enablestp>
      <descr>DMZ Bridge</descr>
    </bridged>
  </bridges>
  <laggs>
    <lagg>
      <laggif>lagg0</laggif>
      <members>ix0,ix1</members>
      <proto>lacp</proto>
      <descr>Core LACP Uplink</descr>
    </lagg>
    <lagg>
      <laggif>lagg1</laggif>
      <members>em0,em1</members>
      <proto>failover</proto>
      <descr>Mgmt Failover</descr>
    </lagg>
    <lagg>
      <laggif>lagg2</laggif>
      <members>igb0,igb1</members>
      <proto>loadbalance</proto>
      <descr>Load Balanced Trunk</descr>
    </lagg>
  </laggs>
  <vip>
    <vip>
      <interface>wan</interface>
      <mode>carp</mode>
      <subnet>203.0.113.10</subnet>
      <subnet_bits>29</subnet_bits>
      <vhid>10</vhid>
      <password>${carpSecret}</password>
      <descr>WAN CARP VIP</descr>
    </vip>
    <vip>
      <interface>lan</interface>
      <mode>ipalias</mode>
      <subnet>192.168.10.250</subnet>
      <subnet_bits>32</subnet_bits>
      <descr>LAN Alias VIP</descr>
    </vip>
  </vip>
  <gateways>
    <gateway_item>
      <name>WAN_FIBER</name>
      <interface>wan</interface>
      <gateway>203.0.113.1</gateway>
      <weight>2</weight>
      <defaultgw/>
    </gateway_item>
    <gateway_item>
      <name>WAN_LTE</name>
      <interface>opt1</interface>
      <gateway>198.51.100.1</gateway>
      <weight>1</weight>
    </gateway_item>
    <gateway_group>
      <name>WAN_FAILOVER</name>
      <item>WAN_FIBER|1|2</item>
      <item>WAN_LTE|2|1</item>
      <item>WAN_OLD|0|1</item>
      <trigger>downlosslatency</trigger>
      <descr>Primary Fiber with LTE Backup</descr>
    </gateway_group>
  </gateways>
  <openvpn>
    <openvpn-server>
      <vpnid>1</vpnid>
      <description>Remote Access VPN</description>
      <protocol>UDP4</protocol>
      <local_port>1194</local_port>
      <tunnel_network>10.8.0.0/24</tunnel_network>
      <crypto>AES-256-GCM</crypto>
    </openvpn-server>
  </openvpn>
  <dyndnses>
    <dyndns>
      <type>cloudflare</type>
      <host>gw</host>
      <domainname>example.com</domainname>
      <interface>wan</interface>
      <password>${ddnsSecret}</password>
      <ttl>600</ttl>
    </dyndns>
  </dyndnses>
  <ca><refid>ca1</refid><descr>Corp Root CA</descr></ca>
  <cert><refid>cert1</refid><descr>Edge TLS</descr></cert>
  <syslog><enable/><remoteserver>10.0.0.50:514</remoteserver></syslog>
  <snmpd>
    <enable/>
    <rocommunity>${snmpSecret}</rocommunity>
    <syslocation>DC-1</syslocation>
    <syscontact>noc@example.com</syscontact>
  </snmpd>
  <installedpackages>
    <wireguard>
      <tunnels>
        <item>
          <name>tun_wg0</name>
          <listenport>51820</listenport>
          <mtu>1420</mtu>
          <privatekey>${wgPrivSecret}</privatekey>
          <addresses>
            <row><address>10.200.0.1</address><mask>24</mask></row>
          </addresses>
        </item>
        <item>
          <name>tun_wg1</name>
          <listenport>51821</listenport>
          <addresses>
            <row><address>10.201.0.1/24</address></row>
          </addresses>
        </item>
      </tunnels>
      <peers>
        <item>
          <tun>tun_wg0</tun>
          <descr>branch-a</descr>
          <publickey>${wgPubKey}</publickey>
          <presharedkey>${wgPskSecret}</presharedkey>
          <endpoint>198.51.100.55:51820</endpoint>
          <persistentkeepalive>15</persistentkeepalive>
          <allowedips>
            <row><address>10.200.0.2</address><mask>32</mask></row>
          </allowedips>
        </item>
      </peers>
    </wireguard>
    <acme>
      <accountkeys>
        <item>
          <name>le-prod</name>
          <email>ops@example.com</email>
          <acmeserver>letsencrypt-production-2</acmeserver>
        </item>
      </accountkeys>
      <certificates>
        <item>
          <name>edge-wildcard</name>
          <acmeaccount>le-prod</acmeaccount>
          <renewafter>21</renewafter>
          <a_domainlist>
            <item>
              <name>*.example.com</name>
              <method>dns_cf</method>
              <dns_cf><key>${acmeDnsSecret}</key></dns_cf>
            </item>
            <item>
              <name>example.com</name>
              <method>dns_cf</method>
            </item>
          </a_domainlist>
        </item>
      </certificates>
    </acme>
    <haproxy>
      <ha_backends>
        <item>
          <name>fe_https</name>
          <backend_serverpool>be_web</backend_serverpool>
          <a_extaddr>
            <item><extaddr_port>443</extaddr_port><extaddr_ssl>yes</extaddr_ssl></item>
          </a_extaddr>
        </item>
      </ha_backends>
      <ha_pools>
        <item>
          <name>be_web</name>
          <balance>leastconn</balance>
          <ha_servers>
            <item><name>web1</name><address>192.168.10.20</address><port>8443</port><ssl>yes</ssl></item>
          </ha_servers>
        </item>
      </ha_pools>
    </haproxy>
    <softflowd>
      <config>
        <interface>lan</interface>
        <host>10.0.0.99</host>
        <port>2055</port>
        <version>9</version>
      </config>
    </softflowd>
    <suricata>
      <rule><item><interface>wan</interface></item></rule>
    </suricata>
    <postfix>
      <enable/>
      <myhostname>mx.corp.example.com</myhostname>
      <mydomain>corp.example.com</mydomain>
    </postfix>
  </installedpackages>
</pfsense>`;

    const report = importPfsenseConfig(fullXml);
    const parsed = DesiredStateSchema.safeParse(report.state);
    expect(parsed.success).toBe(true);

    // Zero secret leakage across entire serialized report
    const serialized = JSON.stringify(report);
    for (const secret of [wgPrivSecret, wgPskSecret, carpSecret, ddnsSecret, snmpSecret, acmeDnsSecret]) {
      expect(serialized).not.toContain(secret);
    }

    // L2/L3 HA & multi-WAN constructs
    expect(report.state.bridges).toHaveLength(1);
    expect(report.state.bridges[0]).toMatchObject({
      name: 'bridge0',
      stp: true,
      description: 'DMZ Bridge',
    });
    expect(report.state.bridges[0]!.members.map((m) => m.interface)).toEqual(['opt1', 'opt2']);

    expect(report.state.bonds).toHaveLength(3);
    expect(report.state.bonds[0]).toMatchObject({ name: 'lagg0', mode: '802.3ad', members: ['ix0', 'ix1'] });
    expect(report.state.bonds[1]).toMatchObject({ name: 'lagg1', mode: 'active-backup', members: ['em0', 'em1'] });
    expect(report.state.bonds[2]).toMatchObject({ name: 'lagg2', mode: 'balance-xor', members: ['igb0', 'igb1'] });

    expect(report.state.virtualIps).toHaveLength(2);
    expect(report.state.virtualIps[0]).toMatchObject({
      interface: 'wan',
      ip: '203.0.113.10',
      subnetBits: 29,
      type: 'carp',
      vhid: 10,
    });
    expect(report.state.virtualIps[0]!.password).toBeUndefined();
    expect(report.state.virtualIps[1]).toMatchObject({
      interface: 'lan',
      ip: '192.168.10.250',
      subnetBits: 32,
      type: 'alias',
    });

    expect(report.state.gatewayGroups).toHaveLength(1);
    expect(report.state.gatewayGroups[0]).toMatchObject({
      name: 'WAN_FAILOVER',
      trigger: 'both',
      members: [
        { gatewayName: 'WAN_FIBER', tier: 1, weight: 2 },
        { gatewayName: 'WAN_LTE', tier: 2, weight: 1 },
      ],
    });

    // Section 10 subsystems (all secret-bearing blocks disabled by default)
    expect(report.state.wireguard?.enabled).toBe(false);
    expect(report.state.wireguard?.listenPort).toBe(51820);
    expect(report.state.wireguard?.address).toBe('10.200.0.1/24');
    expect(report.state.wireguard?.mtu).toBe(1420);
    expect(report.state.wireguard?.privateKey).toBeUndefined();
    expect(report.state.wireguard?.peers[0]).toMatchObject({
      name: 'branch-a',
      publicKey: wgPubKey,
      allowedIps: ['10.200.0.2/32'],
      endpoint: '198.51.100.55:51820',
      persistentKeepalive: 15,
    });
    expect(report.state.wireguard?.peers[0]!.presharedKey).toBeUndefined();
    expect(report.state.wireguard?.additionalInstances).toHaveLength(1);
    expect(report.state.wireguard?.additionalInstances?.[0]).toMatchObject({
      name: 'wg1',
      listenPort: 51821,
      address: '10.201.0.1/24',
      enabled: false,
    });

    expect(report.state.openvpn?.enabled).toBe(false);
    expect(report.state.openvpn?.servers[0]).toMatchObject({
      port: 1194,
      protocol: 'udp',
      tunnelNetwork: '10.8.0.0/24',
      enabled: false,
    });

    expect(report.state.ddns?.enabled).toBe(false);
    expect(report.state.ddns?.entries[0]).toMatchObject({
      provider: 'cloudflare',
      hostname: 'gw.example.com',
      interface: 'wan',
      enabled: false,
    });
    expect(report.state.ddns?.entries[0]!.apiToken).toBeUndefined();

    expect(report.state.acme?.enabled).toBe(false);
    expect(report.state.acme?.accounts[0]).toMatchObject({ name: 'le-prod', email: 'ops@example.com', enabled: false });
    expect(report.state.acme?.certificates[0]).toMatchObject({
      name: 'edge-wildcard',
      domain: '*.example.com',
      altNames: ['example.com'],
      challengeType: 'dns-01',
      dnsProvider: 'cf',
      accountName: 'le-prod',
    });
    expect(report.state.acme?.certificates[0]!.dnsApiToken).toBeUndefined();

    expect(report.state.haproxy?.enabled).toBe(false);
    expect(report.state.haproxy?.frontends[0]).toMatchObject({
      name: 'fe_https',
      bindPort: 443,
      ssl: true,
      defaultBackend: 'be_web',
    });
    expect(report.state.haproxy?.backends[0]).toMatchObject({
      name: 'be_web',
      balance: 'leastconn',
      servers: [{ name: 'web1', address: '192.168.10.20', port: 8443, ssl: true, check: true }],
    });

    expect(report.state.snmp).toMatchObject({
      enabled: false,
      version: 'v3',
      community: '',
      sysLocation: 'DC-1',
      sysContact: 'noc@example.com',
    });

    expect(report.state.netflow?.enabled).toBe(false);
    expect(report.state.netflow?.selfExport.targets[0]).toMatchObject({
      host: '10.0.0.99',
      port: 2055,
      version: 'netflow9',
      interfaces: ['lan'],
      enabled: false,
    });

    expect(report.state.observability?.metrics.enabled).toBe(false);
    expect(report.state.observability?.flowExport).toMatchObject({
      enabled: false,
      version: 'netflow9',
      collectorHost: '10.0.0.99',
      collectorPort: 2055,
      interfaces: ['lan'],
    });

    expect(report.state.suricata).toMatchObject({ enabled: false, mode: 'ids', interfaces: ['wan'] });
    expect(report.state.mailGateway).toMatchObject({
      enabled: false,
      myhostname: 'mx.corp.example.com',
      mydomain: 'corp.example.com',
    });

    // Review items preserved for secret/key re-binding
    const reviewIds = (report.reviewItems ?? []).map((r) => r.ruleId);
    expect(reviewIds).toContain('pfsense-vip-carp-0');
    expect(reviewIds).toContain('pfsense-wg-0');
    expect(reviewIds).toContain('pfsense-wg-1');
    expect(reviewIds).toContain('pfsense-ovpn-srv-0');
    expect(reviewIds).toContain('pfsense-dyndns-0');
    expect(reviewIds).toContain('pfsense-acme-0');
    expect(reviewIds).toContain('pfsense-haproxy-0');
    expect(reviewIds).toContain('pfsense-mail-gateway');
    expect(reviewIds).toContain('pfsense-malware-ids');
    expect(reviewIds).toContain('pfsense-observability');
  });
});

describe('pfSense compiler review follow-up (#49)', () => {
  const wgKey = 'A'.repeat(43) + '=';

  it('does not default WireGuard peers to wildcard allowedIps', () => {
    const report = importPfsenseConfig(`<pfsense><installedpackages><wireguard>
      <tunnels><item><name>tun_wg0</name><listenport>51820</listenport></item></tunnels>
      <peers>
        <item><tun>tun_wg0</tun><descr>no-allowed</descr><publickey>${wgKey}</publickey></item>
        <item><tun>tun_wg0</tun><descr>short-key</descr><publickey>abc</publickey></item>
        <item><tun>tun_missing</tun><descr>orphan</descr><publickey>${wgKey}</publickey><allowedips><row><address>10.0.0.2</address><mask>32</mask></row></allowedips></item>
      </peers></wireguard></installedpackages></pfsense>`);
    const peers = report.state.wireguard?.peers ?? [];
    expect(peers).toHaveLength(1);
    expect(peers[0]).toMatchObject({ name: 'no-allowed', allowedIps: [] });
    expect(JSON.stringify(report.state)).not.toContain('0.0.0.0/0');
    const w = report.warnings.join('\n');
    expect(w).toContain('no wildcard default');
    expect(w).toContain('short-key');
    expect(w).toContain('orphan');
    expect(w).toContain('dropped');
  });

  it('warns on tunnels beyond wg99 instead of silently dropping', () => {
    const tunnels = Array.from({ length: 101 }, (_, i) =>
      `<item><name>tun_wg${i}</name><listenport>${51820 + i}</listenport></item>`).join('');
    const report = importPfsenseConfig(
      `<pfsense><installedpackages><wireguard><tunnels>${tunnels}</tunnels></wireguard></installedpackages></pfsense>`);
    expect(report.state.wireguard?.additionalInstances).toHaveLength(99);
    expect(report.warnings.join('\n')).toContain('1 dropped');
  });

  it('warns on unknown DynDNS provider mapped to custom', () => {
    const report = importPfsenseConfig(`<pfsense><dyndnses><dyndns>
      <type>namecheap</type><host>gw</host><domainname>example.com</domainname><interface>wan</interface>
    </dyndns></dyndnses></pfsense>`);
    expect(report.state.ddns?.entries[0]).toMatchObject({ provider: 'custom', enabled: false });
    expect(report.warnings.join('\n')).toContain('unrecognized provider "namecheap"');
  });

  it('does not arm nested schema defaults (netflow listener, suricata sources, scanners, mail mynetworks)', () => {
    const report = importPfsenseConfig(`<pfsense>
      <installedpackages>
        <softflowd><config><host>10.0.0.99</host><port>2055</port><interface>lan</interface><version>9</version></config></softflowd>
        <suricata><rule><item><interface>wan</interface></item></rule></suricata>
        <clamav><enable>yes</enable></clamav>
        <postfix><enable>yes</enable></postfix>
      </installedpackages></pfsense>`);
    expect(report.state.netflow?.listeners).toEqual([]);
    expect(report.state.netflow?.alerting.enabled).toBe(false);
    expect(report.state.netflow?.alerting.rules).toEqual([]);
    expect(report.state.suricata?.ruleSources).toEqual([]);
    expect(report.state.hostDefense).toMatchObject({
      clamavEnabled: true, rkhunterEnabled: false, aideEnabled: false,
      yaraEnabled: false, autoQuarantineOnCritical: false,
    });
    expect(report.state.mailGateway?.mynetworks).toEqual(['127.0.0.0/8']);
  });

  it('dedupes keyed collections and re-validates assembled state', () => {
    const report = importPfsenseConfig(`<pfsense>
      <aliases>
        <alias><name>Dup</name><type>host</type><address>10.0.0.1</address></alias>
        <alias><name>Dup</name><type>host</type><address>10.0.0.2</address></alias>
      </aliases>
      <gateways>
        <gateway_item><name>GW</name><interface>wan</interface><gateway>10.0.0.254</gateway></gateway_item>
        <gateway_item><name>GW</name><interface>wan</interface><gateway>10.0.0.253</gateway></gateway_item>
      </gateways></pfsense>`);
    expect(report.state.aliases).toHaveLength(1);
    expect(report.state.aliases[0]?.entries).toEqual(['10.0.0.1']);
    expect(report.state.gateways).toHaveLength(1);
    expect(report.aliasesCount).toBe(1);
    expect(report.warnings.join('\n')).toContain('Duplicate alias "Dup"');
    expect(report.warnings.join('\n')).not.toContain('failed schema validation');
    expect(DesiredStateSchema.safeParse(report.state).success).toBe(true);
  });
});
