import { describe, expect, it } from 'vitest';
import { DECKNEXUS_CADDY_PATH, DECKNEXUS_ENV_PATH, decknexusHook } from './index';

describe('decknexus Axonwall plugin compiler', () => {
  it('emits nothing when disabled', () => {
    expect(decknexusHook.compileFiles?.({ decknexus: { enabled: false } }).files).toEqual([]);
    expect(decknexusHook.compileNftRules?.({ decknexus: { enabled: false } }).rules).toEqual([]);
  });

  it('emits fail-closed env and Cloudflare Origin CA Caddy vhost when configured', () => {
    const out = decknexusHook.compileFiles?.({
      decknexus: {
        enabled: true,
        domain: 'portal.axonwall.com',
        headscalePublicUrl: 'https://mesh.axonwall.com',
        tlsMode: 'origin-cert',
      },
    });
    expect(out?.files).toHaveLength(2);
    const envFile = out?.files.find((f) => f.path === DECKNEXUS_ENV_PATH);
    const caddyFile = out?.files.find((f) => f.path === DECKNEXUS_CADDY_PATH);
    expect(envFile?.fileMode).toBe(0o600);
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_SIGNUP=false');
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_PASSWORD_RESET=false');
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_PASSWORD_CHANGE=false');
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_SSH_KEY_MANAGEMENT=false');
    expect(envFile?.content).toContain('DECKNEXUS_ADMIN_GROUPS=decknexus-admins,axonwall-admin,axonwall-admins,admins');
    expect(caddyFile?.content).toContain('portal.axonwall.com {');
    expect(caddyFile?.content).toContain('tls /etc/caddy/certs/decknexus-origin.crt /etc/caddy/certs/decknexus-origin.key');
  });
});
