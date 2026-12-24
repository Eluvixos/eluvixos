import { describe, it, expect } from 'vitest';
import { DesiredStateSchema } from '../schemas/index.js';
import { compileNftables } from './nft/index.js';
import { compileOpenVpn } from './openvpn/index.js';
import { compileMailGateway } from './mail-gateway-integration.js';
import { compileCachingProxy } from './caching-proxy/index.js';
import { compileNetbootPxe } from './netboot-pxe/index.js';
import { compileReverseProxyWaf } from './reverse-proxy-waf/index.js';

describe('OpenVPN PKI materialization and Phase B extension compilers', () => {
  it('emits pkiFiles, dh none, data-ciphers-fallback, and tls-crypt in compileOpenVpn & compileNftables', () => {
    const ovpn = compileOpenVpn({
      enabled: true,
      servers: [
        {
          name: 'RemoteVPN',
          enabled: true,
          protocol: 'udp',
          port: 1194,
          deviceType: 'tun',
          devName: 'ovpns1',
          dcoEnabled: false,
          tunnelNetwork: '10.8.0.0/24',
          cipher: 'AES-256-CBC',
          authDigest: 'SHA256',
          caCert: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
          serverCert: '-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----',
          serverKey: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
          tlsCryptKey: '-----BEGIN OpenVPN Static key V1-----\nTLS\n-----END OpenVPN Static key V1-----',
          clientToClient: false,
          duplicateCn: false,
          cso: [],
          description: '',
        },
      ],
    });
    expect(ovpn.servers).toHaveLength(1);
    const srv = ovpn.servers[0]!;
    expect(srv.serverConf).toContain('dh none');
    expect(srv.serverConf).toContain('data-ciphers-fallback AES-256-CBC');
    expect(srv.serverConf).toContain('tls-crypt /var/lib/eluvixos/openvpn/RemoteVPN/tls-crypt.key');
    expect(Object.keys(srv.pkiFiles).sort()).toEqual(['ca.crt', 'server.crt', 'server.key', 'tls-crypt.key']);

    const state = DesiredStateSchema.parse({
      interfaces: [{ name: 'lan', role: 'lan', device: 'br-lan', type: 'static', ipv4Address: '10.11.5.2/24', enabled: true }],
      plugins: [{ id: 'openvpn', enabled: true }],
      openvpn: { enabled: true, servers: [srv.serverConf ? {
        name: 'RemoteVPN',
        enabled: true,
        protocol: 'udp',
        port: 1194,
        deviceType: 'tun',
        devName: 'ovpns1',
        dcoEnabled: false,
        tunnelNetwork: '10.8.0.0/24',
        cipher: 'AES-256-CBC',
        authDigest: 'SHA256',
        caCert: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
        serverCert: '-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----',
        serverKey: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
        tlsCryptKey: '-----BEGIN OpenVPN Static key V1-----\nTLS\n-----END OpenVPN Static key V1-----',
      } : {}] },
    });
    const nft = compileNftables(state);
    expect(nft.files.some((f) => f.path === '/var/lib/eluvixos/openvpn/RemoteVPN/ca.crt')).toBe(true);
    expect(nft.files.some((f) => f.path === '/var/lib/eluvixos/openvpn/RemoteVPN/tls-crypt.key')).toBe(true);
  });

  it('compiles mail-gateway, caching-proxy, netboot-pxe, and reverse-proxy-waf files and nft rules', () => {
    expect(compileMailGateway({ enabled: true, myhostname: 'mx.example.com', mydomain: 'example.com', relayDomains: [], mynetworks: ['127.0.0.0/8'], rspamdEnabled: true, smtpPort: 25 })?.mainCf).toContain('smtpd_milters = inet:127.0.0.1:11332');
    expect(compileCachingProxy({ enabled: true, listenPort: 3128, transparent: false, allowedSubnets: ['10.11.5.0/24'], cacheSizeMb: 512 })).toContain('http_port 3128');
    expect(compileNetbootPxe({ enabled: true, tftpPort: 69, rootDir: '/srv/tftp', listenInterface: 'lan' })).toContain('TFTP_DIRECTORY="/srv/tftp"');
    expect(compileReverseProxyWaf({ enabled: true, upstreams: [{ serverName: 'app.example.com', upstreamUrl: 'http://10.11.5.50:8080', listenPort: 8443, ssl: true, wafEnabled: true }] })).toContain('proxy_pass http://10.11.5.50:8080;');

    const state = DesiredStateSchema.parse({
      interfaces: [
        { name: 'wan', role: 'wan', device: 'enp2s0', type: 'dhcp', enabled: true },
        { name: 'lan', role: 'lan', device: 'br-lan', type: 'static', ipv4Address: '10.11.5.2/24', enabled: true },
      ],
      plugins: [
        { id: 'mail-gateway', enabled: true },
        { id: 'caching-proxy', enabled: true },
        { id: 'netboot-pxe', enabled: true },
        { id: 'reverse-proxy-waf', enabled: true },
      ],
      mailGateway: { enabled: true, myhostname: 'mx.example.com', mydomain: 'example.com', rspamdEnabled: true, smtpPort: 25 },
      cachingProxy: { enabled: true, listenPort: 3128, allowedSubnets: ['10.11.5.0/24'] },
      netbootPxe: { enabled: true, tftpPort: 69, rootDir: '/srv/tftp' },
      reverseProxyWaf: { enabled: true, upstreams: [{ serverName: 'app.example.com', upstreamUrl: 'http://10.11.5.50:8080', listenPort: 8443, ssl: true, wafEnabled: true }] },
    });
    const compiled = compileNftables(state);
    expect(compiled.files.map((f) => f.path)).toEqual(
      expect.arrayContaining([
        '/etc/postfix/main.cf',
        '/etc/squid/squid.conf',
        '/etc/default/tftpd-hpa',
        '/etc/nginx/conf.d/axonwall-waf.conf',
      ]),
    );
    expect(compiled.reloadServices).toEqual(expect.arrayContaining(['postfix', 'rspamd', 'squid', 'tftpd-hpa', 'nginx']));
    expect(compiled.nftScript).toContain('tcp dport 25 accept comment "mail-gateway-smtp"');
    expect(compiled.nftScript).toContain('tcp dport 3128 accept comment "caching-proxy-squid"');
    expect(compiled.nftScript).toContain('udp dport 69 accept comment "netboot-pxe-tftp"');
    expect(compiled.nftScript).toContain('tcp dport { 8443 } accept comment "reverse-proxy-waf"');
  });
});
