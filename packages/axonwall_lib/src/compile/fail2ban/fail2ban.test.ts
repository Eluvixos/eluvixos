import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../../schemas/index.js';
import { compileFail2banBundle, sanitizeIniValue } from './index.js';

describe('Fail2ban compiler & extensible plugin contributions', () => {
  it('renders [DEFAULT] nftables policy and core jails (sshd, console, controller, recidive)', () => {
    const state = DesiredStateSchema.parse({
      plugins: [{ id: 'fail2ban', enabled: true }],
      fail2ban: {
        enabled: true,
        banAction: 'nftables-multiport',
        bantime: '2h',
        findtime: '15m',
        maxretry: 4,
        ignoreIps: ['10.80.0.0/24'],
      },
    });

    const bundle = compileFail2banBundle(state);
    expect(bundle.jailConf).toContain('banaction = nftables-multiport');
    expect(bundle.jailConf).toContain('bantime = 2h');
    expect(bundle.jailConf).toContain('findtime = 15m');
    expect(bundle.jailConf).toContain('maxretry = 4');
    expect(bundle.jailConf).toContain('ignoreip = 127.0.0.1/8 ::1 10.80.0.0/24');
    expect(bundle.jails.map((j) => j.name)).toEqual([
      'sshd',
      'axonwall-console',
      'axonwall-controller',
      'recidive',
    ]);
    expect(bundle.filterFiles.map((f) => f.path)).toContain('/etc/fail2ban/filter.d/axonwall-console.conf');
  });

  it('includes directory-ldap and headscale jails automatically when those plugins are enabled', () => {
    const state = DesiredStateSchema.parse({
      plugins: [
        { id: 'fail2ban', enabled: true },
        { id: 'directory-ldap', enabled: true },
        { id: 'headscale', enabled: true },
      ],
      identity: { ldapEnabled: true },
      headscale: { enabled: true },
    });

    const bundle = compileFail2banBundle(state);
    expect(bundle.jails.map((j) => j.name)).toContain('axonwall-slapd');
    expect(bundle.jails.map((j) => j.name)).toContain('axonwall-headscale');
  });

  it('merges plugin contributions deterministically, applies jailOverrides, and strips INI newline injection', () => {
    const state = DesiredStateSchema.parse({
      plugins: [{ id: 'fail2ban', enabled: true }],
      fail2ban: {
        jailOverrides: {
          sshd: { maxretry: 3, enabled: false },
        },
        customJails: [
          {
            name: 'custom-app',
            filter: 'axonwall-console',
            enabled: true,
            port: '9000',
            journalmatch: '_SYSTEMD_UNIT=custom.service\n[injected]\nenabled = true',
          },
        ],
      },
    });

    const bundle = compileFail2banBundle(state, [
      {
        filters: [
          {
            name: 'plugin-ext',
            failregex: ['^.*auth failed from <HOST>$'],
          },
        ],
        jails: [
          {
            name: 'plugin-jail',
            owner: 'my-plugin',
            filter: 'plugin-ext',
            port: '8443',
          },
        ],
      },
      {
        jails: [
          {
            name: 'plugin-jail',
            owner: 'shadowed-plugin',
            filter: 'sshd',
            port: '9999',
          },
        ],
      },
    ]);

    const sshd = bundle.jails.find((j) => j.name === 'sshd');
    expect(sshd?.enabled).toBe(false);
    expect(sshd?.maxretry).toBe(3);

    const pj = bundle.jails.find((j) => j.name === 'plugin-jail');
    expect(pj?.owner).toBe('my-plugin');
    expect(pj?.port).toBe('8443');

    expect(bundle.jailConf).not.toContain('\n[injected]');
    expect(sanitizeIniValue('foo\r\nbar\0baz')).toBe('foo  bar baz');
  });
});
