import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../schemas/index.js';
import { compileHaProxy } from '../compile/haproxy/index.js';
import { parseWireGuardConf } from '../compile/wireguard/index.js';
import { compileNftables } from '../compile/nft/index.js';
import { compileAcme } from '../compile/acme/index.js';
import { compileNetbootPxe } from '../compile/netboot-pxe/index.js';
import { findPluginById } from '../plugins/index.js';
import { decknexusHook } from '../compile/decknexus-integration.js';

const PRIVKEY = 'cGxhY2Vob2xkZXJwcml2YXRla2V5MTIzNDU2Nzg5MDE=';
const PUBKEY = 'cGxhY2Vob2xkZXJwdWJsaWNrZXkxMjM0NTY3ODkwMTI=';

describe('wave 1-2 security & compiler regression checks', () => {
  it('enforces HAProxy mixed mode, strict HTTPS redirect, SSL SNI, and IPv6 bracketing', () => {
    const cfg = compileHaProxy({
      enabled: true,
      mode: 'http',
      frontends: [
        {
          name: 'web_in',
          bindPort: 80,
          ssl: false,
          redirectHttpToHttps: true,
          defaultBackend: 'be_app',
          hostRules: [{ hostname: 'app.example.com', backend: 'be_app' }],
          pathRules: [{ matchType: 'beg', path: '/api', backend: 'be_app' }],
        },
        {
          name: 'tcp_tls',
          bindPort: 8443,
          ssl: true,
          defaultBackend: 'be_tcp',
          hostRules: [{ hostname: 'db.example.com', backend: 'be_tcp' }],
        },
      ],
      backends: [
        {
          name: 'be_app',
          mode: 'http',
          balance: 'roundrobin',
          servers: [{ name: 'v6', address: 'fd00::10', port: 8080, check: false }],
        },
        {
          name: 'be_tcp',
          mode: 'tcp',
          balance: 'roundrobin',
          servers: [{ name: 'db', address: '10.0.0.5', port: 5432, check: false }],
        },
      ],
    });

    expect(cfg).toContain('server v6 [fd00::10]:8080');
    expect(cfg).not.toContain('redirect_bypass) int(1) if host_rule_0');
    expect(cfg).not.toContain('redirect_bypass) int(1) if allow_path_0');
    expect(cfg).toContain('http-request redirect scheme https code 301 if !{ ssl_fc } !{ var(txn.redirect_bypass) -m int eq 1 }');
    expect(cfg).toContain('acl sni_rule_0 ssl_fc_sni -i db.example.com');
    expect(cfg).not.toContain('tcp-request content accept if { req.ssl_hello_type 1 }');
  });

  it('parses WireGuard comments/multi-Address/Table=off and isolates client WG instances in nftables', () => {
    const raw = `
[Interface] # edge tunnel
PrivateKey = ${PRIVKEY} ; key comment
Address = 10.77.0.2/32
Address = fd00:77::2/128
Table = off

[Peer]
PublicKey = ${PUBKEY}
Endpoint = peer.example.com:51820
AllowedIPs = 0.0.0.0/0
`;
    const parsed = parseWireGuardConf(raw, { name: 'wg1' });
    expect(parsed.instance.role).toBe('client');
    expect(parsed.instance.enabled).toBe(true);
    expect(parsed.instance.address).toBe('10.77.0.2/32, fd00:77::2/128');
    expect(parsed.instance.table).toBe('off');
    expect(parsed.instance.peers[0]?.persistentKeepalive).toBe(0);

    expect(() =>
      parseWireGuardConf(`[Interface]\nPrivateKey = badkey\nAddress = 10.0.0.2/32`, { name: 'wg2' }),
    ).toThrow(/base64/i);

    const state = DesiredStateSchema.parse({
      interfaces: [{ name: 'lan', device: 'eth1', role: 'lan', type: 'static', ipv4Address: '10.10.0.1/24', enabled: true }],
      wireguard: {
        enabled: false,
        listenPort: 51820,
        address: '10.10.99.1/24',
        additionalInstances: [parsed.instance],
      },
    });
    const nft = compileNftables(state).nftScript;
    expect(nft).toContain('oifname "wg1" accept comment "wireguard-client-egress-wg1"');
    expect(nft).toContain('oifname "wg1" masquerade comment "wireguard-client-outbound-snat-wg1"');
    expect(nft).not.toContain('iifname "wg1" accept');
    expect(nft).not.toContain('vpn-to-lan-snat');
  });

  it('validates ACME URL/email quotes and Netboot TFTP containment/interface scoping', () => {
    expect(() =>
      DesiredStateSchema.parse({
        acme: {
          enabled: true,
          accounts: [{ id: 'a1', name: 'bad', caDirectoryUrl: 'http://insecure.example/dir', email: 'a@b.com' }],
        },
      }),
    ).toThrow();

    const { renewScript } = compileAcme({
      enabled: true,
      http01ListenPort: 43580,
      accounts: [
        {
          id: 'a1',
          name: 'le',
          caDirectoryUrl: 'https://acme-v02.api.letsencrypt.org/directory',
          email: "ops+test'quote@example.com",
          enabled: true,
        },
      ],
      certificates: [
        {
          id: 'c1',
          name: 'fw',
          domain: 'fw.example.com',
          altNames: [],
          challengeType: 'http-01',
          keyType: 'ec-256',
          dnsProvider: 'cloudflare',
          autoRenew: true,
          reloadServices: ['haproxy'],
        },
      ],
      importedCertificates: [],
    });
    expect(renewScript).toContain("--server 'https://acme-v02.api.letsencrypt.org/directory'");
    expect(renewScript).toContain('--register-unsafely-without-email');

    const { renewScript: hashEmailScript } = compileAcme({
      enabled: true,
      http01ListenPort: 43580,
      accounts: [
        {
          id: 'a1',
          name: 'le',
          caDirectoryUrl: 'https://acme-v02.api.letsencrypt.org/directory',
          email: 'ops+test#1@example.com',
          enabled: true,
        },
      ],
      certificates: [
        {
          id: 'c1',
          name: 'fw',
          domain: 'fw.example.com',
          altNames: [],
          challengeType: 'http-01',
          keyType: 'ec-256',
          dnsProvider: 'cloudflare',
          autoRenew: true,
          reloadServices: ['haproxy'],
        },
      ],
      importedCertificates: [],
    });
    expect(hashEmailScript).toContain("--email 'ops+test#1@example.com'");

    expect(() =>
      DesiredStateSchema.parse({
        netbootPxe: { enabled: true, rootDir: '/srv/tftp/../../etc', listenInterface: 'lan' },
      }),
    ).toThrow();
    expect(compileNetbootPxe({ enabled: true, rootDir: '/srv/tftp/boot', listenInterface: 'lan', tftpPort: 69 })).toContain(
      'TFTP_DIRECTORY="/srv/tftp/boot"',
    );
  });

  it('keeps DeckNexus opt-in by default and gates WAN TCP/443 rule on exposeWanHttps', () => {
    const manifest = findPluginById('decknexus');
    expect(manifest?.defaultEnabled).toBe(false);
    expect(manifest?.dependencies).toEqual(['directory-ldap', 'headscale']);
    expect(decknexusHook.compileNftRules?.({ decknexus: { enabled: true } }).rules).toEqual([]);
    expect(decknexusHook.compileNftRules?.({ decknexus: { enabled: true, exposeWanHttps: true } }).rules).toEqual([
      'tcp dport 443 accept comment "decknexus-portal-https"',
    ]);
  });
});
