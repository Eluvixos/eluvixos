import { describe, it, expect } from 'vitest';
import { parseWireGuardConf, compileWireGuardInstance } from './index.js';

const SAMPLE_PRIVKEY = 'cGxhY2Vob2xkZXJwcml2YXRla2V5MTIzNDU2Nzg5MDE=';
const SAMPLE_PUBKEY = 'cGxhY2Vob2xkZXJwdWJsaWNrZXkxMjM0NTY3ODkwMTI=';

describe('parseWireGuardConf', () => {
  it('parses a standard client .conf, strips DNS with warning, and round-trips through compileWireGuardInstance', () => {
    const raw = `
[Interface]
PrivateKey = ${SAMPLE_PRIVKEY}
Address = 10.77.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = ${SAMPLE_PUBKEY}
Endpoint = eluvix.example.com:51820
AllowedIPs = 10.77.0.1/32, 10.77.0.0/24
PersistentKeepalive = 25
`;

    const { instance, warnings } = parseWireGuardConf(raw, {
      name: 'wg1',
      description: 'External Eluvix',
    });

    expect(instance.name).toBe('wg1');
    expect(instance.description).toBe('External Eluvix');
    expect(instance.address).toBe('10.77.0.2/32');
    expect(instance.listenPort).toBe(51821);
    expect(instance.privateKey).toBe(SAMPLE_PRIVKEY);
    expect(instance.peers).toHaveLength(1);
    expect(instance.peers[0]?.endpoint).toBe('eluvix.example.com:51820');
    expect(instance.peers[0]?.allowedIps).toEqual(['10.77.0.1/32', '10.77.0.0/24']);
    expect(warnings.some((w) => w.includes('DNS'))).toBe(true);

    const compiled = compileWireGuardInstance(instance);
    expect(compiled.wgConfig).toContain('Address = 10.77.0.2/32');
    expect(compiled.wgConfig).toContain('ListenPort = 51821');
    expect(compiled.wgConfig).toContain(`PrivateKey = ${SAMPLE_PRIVKEY}`);
    expect(compiled.wgConfig).toContain(`PublicKey = ${SAMPLE_PUBKEY}`);
    expect(compiled.wgConfig).toContain('Endpoint = eluvix.example.com:51820');
    expect(compiled.wgConfig).not.toContain('DNS =');
  });

  it('warns on 0.0.0.0/0 AllowedIPs and ListenPort 51820', () => {
    const raw = `
[Interface]
PrivateKey = ${SAMPLE_PRIVKEY}
Address = 10.77.0.2/32
ListenPort = 51820

[Peer]
PublicKey = ${SAMPLE_PUBKEY}
AllowedIPs = 0.0.0.0/0
`;

    const { warnings } = parseWireGuardConf(raw, { name: 'wg2' });
    expect(warnings.some((w) => w.includes('51820'))).toBe(true);
    expect(warnings.some((w) => w.includes('0.0.0.0/0'))).toBe(true);
  });
});
