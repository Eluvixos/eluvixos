import { describe, expect, it } from 'vitest';
import {
  buildTailscaleGatewayCommand,
  buildTailscaleRoamingCommand,
  sanitizeCidrList,
} from '../shell-quote';

describe('Headscale multi-DC gateway command helpers', () => {
  it('sanitizeCidrList separates valid IPv4/IPv6 CIDRs from invalid tokens and deduplicates', () => {
    const res = sanitizeCidrList('10.0.0.0/24, 10.10.0.0/24 10.0.0.0/24, not-a-cidr, fd00:10::/48, 10.0.0.1');
    expect(res.valid).toEqual(['10.0.0.0/24', '10.10.0.0/24', 'fd00:10::/48']);
    expect(res.invalid).toEqual(['not-a-cidr', '10.0.0.1']);
  });

  it('buildTailscaleGatewayCommand builds a properly quoted multi-DC subnet router command', () => {
    const cmd = buildTailscaleGatewayCommand({
      serverUrl: 'https://headscale.example.com:8443/',
      authKey: 'hskey-abc123_XYZ',
      hostname: 'dc1-gw',
      advertiseRoutes: ['10.0.0.0/24', '10.10.0.0/24'],
      acceptRoutes: true,
      advertiseExitNode: false,
    });

    expect(cmd).toBe(
      "sudo tailscale up --login-server='https://headscale.example.com:8443' --authkey='hskey-abc123_XYZ' --hostname='dc1-gw' --advertise-routes='10.0.0.0/24,10.10.0.0/24' --accept-routes"
    );
  });

  it('buildTailscaleGatewayCommand rejects unsafe URL/hostname/CIDR injection inputs and supports exit node', () => {
    const cmd = buildTailscaleGatewayCommand({
      serverUrl: 'https://evil.com/$(whoami)',
      authKey: 'bad key with spaces; rm -rf /',
      hostname: 'bad;id',
      advertiseRoutes: ['10.20.0.0/24', '10.20.0.0/24;touch /tmp/pwn'],
      acceptRoutes: false,
      advertiseExitNode: true,
    });

    expect(cmd).toBe(
      "sudo tailscale up --login-server='<YOUR_HEADSCALE_URL>' --authkey='<YOUR_AUTH_KEY>' --advertise-routes='10.20.0.0/24' --advertise-exit-node"
    );
    expect(cmd).not.toContain('whoami');
    expect(cmd).not.toContain('rm -rf');
    expect(cmd).not.toContain('touch /tmp/pwn');
  });

  it('buildTailscaleRoamingCommand emits --accept-routes by default', () => {
    expect(buildTailscaleRoamingCommand('https://headscale.example.com:8443')).toBe(
      "sudo tailscale up --login-server='https://headscale.example.com:8443' --accept-routes"
    );
    expect(buildTailscaleRoamingCommand('', false)).toBe(
      "sudo tailscale up --login-server='<YOUR_HEADSCALE_URL>'"
    );
  });
});
