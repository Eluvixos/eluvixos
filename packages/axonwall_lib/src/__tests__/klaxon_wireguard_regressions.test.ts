import { describe, it, expect } from 'vitest';
import { DesiredStateSchema, compileNftables } from '../index.js';

// Klaxon (2026-12-20): plugin-enable apply failed with
// "WireGuard interface has no valid PrivateKey" even though
// wireguard.enabled was false. wg1/wg2 exist as enabled
// additionalInstances whose keys live outside desired state
// (externally managed tunnels), so the compiler must not let a
// keyless extra instance fail the whole apply: skip emitting its
// wg-quick file, warn, and keep its nft rules so live tunnel
// traffic stays under policy.
describe('klaxon WireGuard regressions (@axonwall/lib)', () => {
  it('compiles with wireguard.enabled=false and keyless enabled wg1/wg2 additionalInstances', () => {
    const state = DesiredStateSchema.parse({
      wireguard: {
        enabled: false,
        listenPort: 51820,
        address: '10.11.4.1/24',
        additionalInstances: [
          {
            name: 'wg1',
            enabled: true,
            address: '10.80.1.2/30',
            listenPort: 51821,
            peers: [],
          },
          {
            name: 'wg2',
            enabled: true,
            address: '10.80.2.2/30',
            listenPort: 51822,
            peers: [],
          },
        ],
      },
      interfaces: [
        { name: 'lan', role: 'lan', device: 'eth1', type: 'static', ipv4Address: '10.80.0.202/24', enabled: true },
      ],
    });
    const compiled = compileNftables(state);
    // No wg-quick files for the keyless instances (nothing to reload,
    // live tunnels untouched), and no wg0 either.
    expect(compiled.files.some((f) => f.path === '/etc/wireguard/wg1.conf')).toBe(false);
    expect(compiled.files.some((f) => f.path === '/etc/wireguard/wg2.conf')).toBe(false);
    expect(compiled.files.some((f) => f.path === '/etc/wireguard/wg0.conf')).toBe(false);
    expect(compiled.reloadServices).not.toContain('wg-quick@wg1');
    expect(compiled.reloadServices).not.toContain('wg-quick@wg2');
    // The skip is surfaced, not silent.
    expect(compiled.warnings.some((w) => w.includes('wg1') && w.includes('PrivateKey'))).toBe(true);
    expect(compiled.warnings.some((w) => w.includes('wg2') && w.includes('PrivateKey'))).toBe(true);
    // nft rules for the live tunnels are retained.
    expect(compiled.nftScript).toContain('iifname "wg1" accept comment "wireguard-tunnel-input-wg1"');
    expect(compiled.nftScript).toContain('iifname "wg2" accept comment "wireguard-tunnel-input-wg2"');
  });

  it('still emits wg-quick config for a keyed additionalInstance alongside a keyless one', () => {
    const state = DesiredStateSchema.parse({
      wireguard: {
        enabled: false,
        listenPort: 51820,
        address: '10.11.4.1/24',
        additionalInstances: [
          {
            name: 'wg1',
            enabled: true,
            address: '10.80.1.2/30',
            listenPort: 51821,
            peers: [],
          },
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
      interfaces: [
        { name: 'lan', role: 'lan', device: 'eth1', type: 'static', ipv4Address: '10.80.0.202/24', enabled: true },
      ],
    });
    const compiled = compileNftables(state);
    expect(compiled.files.some((f) => f.path === '/etc/wireguard/wg6.conf')).toBe(true);
    expect(compiled.reloadServices).toContain('wg-quick@wg6');
    expect(compiled.files.some((f) => f.path === '/etc/wireguard/wg1.conf')).toBe(false);
  });
});
