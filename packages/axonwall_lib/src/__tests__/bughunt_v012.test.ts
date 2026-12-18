import { describe, it, expect } from 'vitest';
import {
  DesiredStateSchema,
  RosenpassConfigSchema,
  compileRosenpass,
  compileNftables,
} from '../index.js';
import { compileGeoIp } from '../compile/geoip/index.js';
import { compileK3s } from '../compile/k3s/index.js';
import { compileHaProxy } from '../compile/haproxy/index.js';
import { compileNutUps } from '../compile/nut/index.js';
import { compileOpenVpn } from '../compile/openvpn/index.js';
import { compileCachingProxy } from '../compile/caching-proxy/index.js';
import { compileReverseProxyWaf } from '../compile/reverse-proxy-waf/index.js';
import { buildHostedEdgeSyncPlan, compileHostedEdge } from '../compile/virt/index.js';
import { importOpnsenseConfig } from '../import/opnsense/index.js';
import { importPfsenseConfig } from '../import/pfsense/index.js';

describe('v0.12.0 Bug Hunt Regressions (@axonwall/lib)', () => {
  it('preserves OPNsense <disabled>1</disabled> rules, <enable>1</enable> interfaces, and tcp/udp protocol', () => {
    const xml = `<?xml version="1.0"?>
<opnsense>
  <interfaces>
    <wan>
      <if>eth0</if>
      <enable>1</enable>
      <ipaddr>dhcp</ipaddr>
    </wan>
  </interfaces>
  <aliases>
    <alias>
      <name>web_ports</name>
      <type>port</type>
      <address>80,443</address>
    </alias>
  </aliases>
  <filter>
    <rule>
      <type>pass</type>
      <interface>wan</interface>
      <direction>any</direction>
      <ipprotocol>inet</ipprotocol>
      <protocol>tcp/udp</protocol>
      <disabled>1</disabled>
      <source><any/></source>
      <destination><any/><port>8000:8010</port></destination>
      <descr>Should stay disabled</descr>
    </rule>
  </filter>
</opnsense>`;

    const report = importOpnsenseConfig(xml);
    expect(report.state.interfaces?.length).toBeGreaterThan(0);
    const wan = report.state.interfaces?.find((i) => i.name === 'wan');
    expect(wan?.enabled).toBe(true);
    expect(report.state.rules?.length).toBe(1);
    const rule = report.state.rules?.[0];
    expect(rule?.enabled).toBe(false);
    expect(rule?.direction).toBe('in');
    expect(rule?.protocol).toBe('tcp_udp');
    expect(rule?.destinationPort).toBe('8000-8010');
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('preserves pfSense <disabled>1</disabled> rules, <enable>1</enable> interfaces, and skips dynamic gateways', () => {
    const xml = `<?xml version="1.0"?>
<pfsense>
  <interfaces>
    <lan>
      <if>eth1</if>
      <enable>1</enable>
      <ipaddr>10.10.0.1</ipaddr>
      <subnet>24</subnet>
    </lan>
  </interfaces>
  <gateways>
    <gateway_item>
      <name>WAN_GW</name>
      <interface>wan</interface>
      <gateway>dynamic</gateway>
    </gateway_item>
  </gateways>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <ipprotocol>inet</ipprotocol>
      <protocol>tcp/udp</protocol>
      <disabled>1</disabled>
      <source><any/></source>
      <destination><any/><port>9000:9010</port></destination>
      <descr>Disabled pfSense rule</descr>
    </rule>
  </filter>
</pfsense>`;

    const report = importPfsenseConfig(xml);
    const lan = report.state.interfaces?.find((i) => i.name === 'lan');
    expect(lan?.enabled).toBe(true);
    expect(report.state.rules?.[0]?.enabled).toBe(false);
    expect(report.state.rules?.[0]?.protocol).toBe('tcp_udp');
    expect(report.state.rules?.[0]?.destinationPort).toBe('9000-9010');
    expect((report.state.routing?.gateways ?? []).some((g) => g.address === 'dynamic')).toBe(false);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('emits auto-merge and deduplicates overlapping CIDRs for GeoIP FR + RO', () => {
    const geo = compileGeoIp({
      enabled: true,
      mode: 'block',
      direction: 'in',
      countries: ['FR', 'RO', 'IN'],
      excludedSubnets: ['10.0.0.0/8'],
      log: false,
    });
    const text = geo.nftSetDefinitions.join('\n');
    expect(text).toContain('auto-merge;');
    expect(text).not.toContain('82.76.0.0/14');
    expect(text).not.toContain('182.64.0.0/11');
  });

  it('rejects using IP alias in destinationPort and inet_service alias as IP endpoint', () => {
    const state = DesiredStateSchema.parse({
      aliases: [
        { name: 'bad_ip_as_port', type: 'host', entries: ['203.0.113.5'], enabled: true },
        { name: 'svc_ports', type: 'port', entries: ['80', '443'], enabled: true },
      ],
      rules: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          interface: 'wan',
          direction: 'in',
          action: 'pass',
          protocol: 'tcp',
          source: 'any',
          destination: 'any',
          destinationPort: '$bad_ip_as_port',
          enabled: true,
        },
        {
          id: '22222222-2222-4222-8222-222222222222',
          interface: 'wan',
          direction: 'in',
          action: 'pass',
          protocol: 'tcp',
          source: 'any',
          destination: '$svc_ports',
          destinationPort: '443',
          enabled: true,
        },
      ],
    });

    const compiled = compileNftables(state);
    expect(compiled.nftScript).not.toContain('dport @set_bad_ip_as_port');
    expect(compiled.nftScript).not.toContain('ip daddr @set_svc_ports');
  });

  it('forces K3s secondary node to agent mode under single-server-ha-agent', () => {
    const state = DesiredStateSchema.parse({
      ha: { enabled: true, nodeRole: 'backup', peerAddress: '10.80.0.10', interface: 'eth0', authSecret: 'secret' },
      k3s: { enabled: true, role: 'server', haTopology: 'single-server-ha-agent', autoJoinHaPeer: true },
    });
    const compiled = compileK3s(state, 'test-token');
    expect(compiled.k3sConfigYaml).toContain('K3s Agent Configuration');
    expect(compiled.k3sConfigYaml).toContain('server: "https://10.80.0.10:6443"');
    expect(compiled.k3sConfigYaml).not.toContain('cluster-init: true');
  });

  it('remaps Rosenpass default listenAddresses to custom listenPort and assigns distinct peer PQ paths', () => {
    const cfg = RosenpassConfigSchema.parse({
      enabled: true,
      listenPort: 19999,
      peers: [
        {
          name: 'alpha-node',
          wgPeerPublicKey: 'PeerAlphaCurve25519Base64PublicKeyHere00000=',
          endpoint: '203.0.113.10:19999',
          enabled: true,
        },
        {
          name: 'beta-node',
          wgPeerPublicKey: 'PeerBetaCurve25519Base64PublicKeyHere000000=',
          endpoint: '203.0.113.20:19999',
          enabled: true,
        },
      ],
    });

    const res = compileRosenpass(cfg);
    expect(res.configToml).toContain('listen = ["[::]:19999"]');
    expect(res.configToml).not.toContain('0.0.0.0:9999');
    expect(res.configToml).not.toContain('[::]:9999');
    expect(res.configToml).toContain('/etc/rosenpass/peers/alpha-node-pq.pk');
    expect(res.configToml).toContain('/etc/rosenpass/peers/beta-node-pq.pk');
  });

  it('compiles LXC lxcbr0 bridge, /etc/default/lxc-net, Kea DHCP/DNS/NAT/forward rules, and Hosted Edge return routes', () => {
    const state = DesiredStateSchema.parse({
      plugins: [
        { id: 'core-firewall', enabled: true },
        { id: 'lxc', enabled: true },
        { id: 'core-virt', enabled: true },
      ],
      hostedEdge: {
        enabled: true,
        wan: { hostDevice: 'enp2s0', bridgeName: 'br-wan', ipv4Mode: 'dhcp' },
        lan: { bridgeName: 'br-lan', hostAddress: '10.11.5.2/24', edgeAddress: '10.11.5.1/24' },
      },
      interfaces: [
        { name: 'wan', role: 'wan', device: 'br-wan', type: 'dhcp', enabled: true },
        { name: 'lan', role: 'lan', device: 'br-lan', type: 'static', ipv4Address: '10.11.5.2/24', ipv4Gateway: '10.11.5.1', enabled: true },
        { name: 'opt1', role: 'opt', device: 'enp4s0', type: 'static', ipv4Address: '10.11.7.1/24', enabled: true },
      ],
      dhcp: { enabled: true, subnets: [] },
      dns: { enabled: true, listenPort: 53, dnssec: true, dotEnabled: true, dotUpstreams: ['1.1.1.1'], hostOverrides: [] },
      nat: [{ id: '00000000-0000-4000-8000-000000000001', type: 'masquerade', interface: 'wan', source: '10.11.5.0/24', destination: 'any', enabled: true }],
    });

    const compiled = compileNftables(state, { hostedEdgeZtpToken: 'ztp-test-lxc-123' });
    const lxcNetFile = compiled.files.find((f) => f.path === '/etc/default/lxc-net');
    expect(lxcNetFile?.content).toContain('USE_LXC_BRIDGE="false"');

    const netdevFile = compiled.files.find((f) => f.path === '/etc/axonwall/managed/netdev_config.json');
    const netdevJson = JSON.parse(netdevFile!.content);
    const lxcBr = netdevJson.bridges.find((b: any) => b.name === 'lxcbr0');
    expect(lxcBr?.ipv4Address).toBe('10.0.3.1/24');

    expect(compiled.nftScript).toContain('iifname "lxcbr0" udp dport 67 accept comment "kea-dhcp4-lxcbr0"');
    expect(compiled.nftScript).toContain('iifname "lxcbr0" meta l4proto { tcp, udp } th dport 53 accept comment "lxcbr0-dns"');
    expect(compiled.nftScript).toContain('iifname "lxcbr0" accept comment "lxc-bridge-forward"');
    expect(compiled.nftScript).toContain('oifname "lxcbr0" accept comment "lxc-bridge-forward"');
    expect(compiled.nftScript).toContain('oifname "br-lan" ip daddr 10.11.5.0/24');
    expect(compiled.nftScript).toContain('"lxcbr0"');
    expect(compiled.nftScript).toContain('ip saddr 10.0.3.0/24 oifname "br-wan" masquerade comment "lxcbr0-outbound-nat"');

    const edgeCompiled = compileHostedEdge(state, { ztpToken: 'ztp-test-lxc-123' });
    expect(edgeCompiled.userData).toContain('destination: 10.0.3.0/24');
    const syncPlan = buildHostedEdgeSyncPlan(state);
    expect(syncPlan.routes.some((r) => r.destination === '10.0.3.0/24')).toBe(true);

    // Host-Mode LXC ruleset + CrowdSec enforcement
    const hostModeState = DesiredStateSchema.parse({
      plugins: [
        { id: 'core-firewall', enabled: false },
        { id: 'lxc', enabled: true },
        { id: 'crowdsec-bouncer', enabled: true },
      ],
      interfaces: [{ name: 'lan', role: 'lan', device: 'enp2s0', type: 'static', ipv4Address: '10.80.0.202/24', enabled: true }],
      crowdsec: { enabled: true, remediationSetName: 'crowdsec_blackhole', action: 'drop' },
    });
    const hostCompiled = compileNftables(hostModeState);
    expect(hostCompiled.nftScript).toContain('iifname "lxcbr0" accept comment "lxc-bridge-input"');
    expect(hostCompiled.nftScript).toContain('ip saddr 10.0.3.0/24 oifname != "lxcbr0" masquerade comment "lxcbr0-hostmode-nat"');
    expect(hostCompiled.nftScript).toContain('set crowdsec_blackhole');
    expect(hostCompiled.nftScript).toContain('comment "crowdsec-drop"');
    expect(hostCompiled.files.some((f) => f.path === '/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml')).toBe(true);
  });

  it('decouples WireGuard additionalInstances (wg6) from wg0 enabled flag and fixes HAProxy/WAF/Squid/NUT/OpenVPN compilers', () => {
    // 1. wg6 works with wg0 disabled
    const wg6State = DesiredStateSchema.parse({
      wireguard: {
        enabled: false,
        listenPort: 51820,
        address: '10.11.4.1/24',
        additionalInstances: [
          {
            name: 'wg6',
            enabled: true,
            address: '10.11.8.1/24',
            listenPort: 51289,
            privateKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            peers: [],
          },
        ],
      },
      interfaces: [{ name: 'lan', role: 'lan', device: 'eth1', type: 'static', ipv4Address: '10.11.5.2/24', enabled: true }],
    });
    const wg6Nft = compileNftables(wg6State);
    expect(wg6Nft.files.some((f) => f.path === '/etc/wireguard/wg6.conf')).toBe(true);
    expect(wg6Nft.files.some((f) => f.path === '/etc/wireguard/wg0.conf')).toBe(false);
    expect(wg6Nft.reloadServices).toContain('wg-quick@wg6');
    expect(wg6Nft.nftScript).toContain('udp dport 51289 accept comment "wireguard-service-wg6"');
    expect(wg6Nft.nftScript).toContain('iifname "wg6" accept comment "wireguard-tunnel-input-wg6"');

    // 2. HAProxy mixed TCP backend uses mode tcp + option tcplog, fallback cert, and no ACME on TCP
    const hapCfg = compileHaProxy({
      enabled: true,
      mode: 'http',
      frontends: [
        { name: 'fe_tls', bindPort: 443, ssl: true, certName: '', defaultBackend: 'be_http', hostRules: [], pathRules: [] },
        { name: 'fe_pg', bindPort: 5432, ssl: false, certName: '', defaultBackend: 'be_tcp', hostRules: [], pathRules: [] },
      ],
      backends: [
        { name: 'be_http', mode: 'http', balance: 'roundrobin', servers: [{ name: 'web1', address: '127.0.0.1', port: 8080, check: true }] },
        { name: 'be_tcp', mode: 'tcp', balance: 'roundrobin', servers: [{ name: 'pg1', address: '127.0.0.1', port: 5432, check: true }] },
      ],
    });
    expect(hapCfg).toContain('ssl crt /etc/axonwall/certs/haproxy-default.pem');
    expect(hapCfg).toContain('frontend fe_pg\n    bind *:5432\n    mode tcp\n    option tcplog');

    // 3. K3s workload ACME requiredCertNames + WAF SSL certificate + Squid transparent + NUT upsd.users/upsmon.conf
    const servicesState = DesiredStateSchema.parse({
      plugins: [
        { id: 'core-k3s', enabled: true },
        { id: 'reverse-proxy-waf', enabled: true },
      ],
      k3s: {
        enabled: true,
        workloads: [{ id: 'w1', name: 'grafana', image: 'grafana/grafana:latest', enabled: true, port: 3000, ingressHostname: 'grafana.local', exposeViaHaproxy: false }],
      },
      reverseProxyWaf: {
        enabled: true,
        upstreams: [{ serverName: 'app.example.com', upstreamUrl: 'http://10.11.5.50:8080', listenPort: 8443, ssl: true, wafEnabled: true }],
      },
      ups: { enabled: true, name: 'apc1500', driver: 'usbhid-ups', port: 'auto', shutdownBatteryPct: 20, lowBatteryRuntimeSec: 300 },
    });
    const svcBundle = compileNftables(servicesState);
    const acmeJson = JSON.parse(svcBundle.files.find((f) => f.path === '/etc/axonwall/managed/acme_config.json')!.content);
    const reqNames = (acmeJson.requiredCertNames as Array<{ safeName: string }>).map((c) => c.safeName);
    expect(reqNames).toContain('haproxy-default');
    expect(reqNames).toContain('axonwall-waf-default');
    expect(svcBundle.files.find((f) => f.path === '/etc/nginx/conf.d/axonwall-waf.conf')?.content).toContain(
      'ssl_certificate /etc/axonwall/certs/axonwall-waf-default.pem;',
    );
    expect(svcBundle.files.find((f) => f.path === '/etc/nut/upsd.users')?.content).toContain('[upsmon]');
    expect(svcBundle.files.find((f) => f.path === '/etc/nut/upsmon.conf')?.content).toContain('MONITOR apc1500@localhost 1 upsmon');

    const squidTransparent = compileCachingProxy({ enabled: true, listenPort: 3128, transparent: true, allowedSubnets: ['10.11.5.0/24'], cacheSizeMb: 512 });
    expect(squidTransparent).toContain('http_port 127.0.0.1:3129\nhttp_port 3128 intercept');

    // 4. OpenVPN tap/CBC auto-disables DCO + de-collides multiple default servers
    const ovpnMulti = compileOpenVpn({
      enabled: true,
      servers: [
        { name: 'srv1', enabled: true, protocol: 'udp', port: 1194, deviceType: 'tap', tunnelNetwork: '10.8.0.0/24', cipher: 'AES-256-GCM', authDigest: 'SHA256', dcoEnabled: true, clientToClient: false, duplicateCn: false, caCert: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----', serverCert: '-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----', serverKey: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----', cso: [], description: '' },
        { name: 'srv2', enabled: true, protocol: 'udp', port: 1195, deviceType: 'tun', tunnelNetwork: '10.9.0.0/24', cipher: 'AES-256-CBC', authDigest: 'SHA256', dcoEnabled: true, clientToClient: false, duplicateCn: false, caCert: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----', serverCert: '-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----', serverKey: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----', cso: [], description: '' },
      ],
    });
    expect(ovpnMulti.servers).toHaveLength(2);
    expect(ovpnMulti.servers[0]!.devName).toBe('ovpn-dco0');
    expect(ovpnMulti.servers[0]!.serverConf).toContain('disable-dco');
    expect(ovpnMulti.servers[0]!.serverConf).toContain('status /var/log/axonwall/openvpn-status.log 10');
    expect(ovpnMulti.servers[1]!.devName).toBe('ovpn-dco1');
    expect(ovpnMulti.servers[1]!.serverConf).toContain('disable-dco');
    expect(ovpnMulti.servers[1]!.serverConf).toContain('status /var/log/axonwall/openvpn-srv2-status.log 10');
    void compileNutUps;
  });
});
