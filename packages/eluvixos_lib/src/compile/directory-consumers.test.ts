import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../schemas/index.js';
import { directoryShapeForBackend } from '../ldap/index.js';
import { compileVigilanteLdapEnv } from './vigilante/index.js';
import { compileEluvixBundle } from './eluvix/index.js';
import { compileNetBoxBundle } from './netbox/index.js';
import { compileLibreNmsBundle } from './librenms/index.js';
import { compileVowBundle } from './vow/index.js';
import { decknexusHook } from './decknexus-integration.js';
import { compileFreeRadiusLdapModule } from './freeradius/index.js';

// Slice 2.4: every directory consumer compiles from the active
// provider shape. OpenLDAP shape keeps today's DIT; FreeIPA shape
// moves bases/filters/group semantics. No consumer hardcodes the
// OpenLDAP tree any more.

const base = {
  system: { domain: 'example.org' },
  identity: { domain: 'example.org', baseDn: 'dc=example,dc=org' },
  // Pod LDAP URLs are rewritten to the appliance LAN IP; without a
  // LAN interface the compilers now fail closed to local auth
  // instead of emitting a placeholder directory host.
  interfaces: [
    { name: 'lan', device: 'eth1', type: 'static', role: 'lan', enabled: true, ipv4Address: '10.20.0.1/24' },
  ],
};

function stateWith(backend: 'openldap' | 'freeipa', extra: Record<string, unknown> = {}) {
  return DesiredStateSchema.parse({
    ...base,
    ...(backend === 'freeipa'
      ? {
          capabilities: { k3sEnabled: true },
          plugins: [{ id: 'core-k3s', enabled: true }],
        }
      : {}),
    identity: {
      ...base.identity,
      backend,
      ...(backend === 'freeipa' ? { topology: 'single' } : {}),
    },
    ...extra,
  });
}

describe('directory consumer provider shapes (2.4)', () => {
  it('vigilante env carries shape bases for both backends', () => {
    const ldap = compileVigilanteLdapEnv(stateWith('openldap'));
    expect(ldap).toContain('VIGILANTE_LDAP_USER_SEARCH_BASE=ou=users,dc=example,dc=org');
    expect(ldap).toContain('VIGILANTE_LDAP_GROUP_MEMBER_ATTR=memberUid');
    const ipa = compileVigilanteLdapEnv(stateWith('freeipa'));
    expect(ipa).toContain(
      'VIGILANTE_LDAP_USER_SEARCH_BASE=cn=users,cn=accounts,dc=example,dc=org',
    );
    expect(ipa).toContain('VIGILANTE_LDAP_GROUP_MEMBER_ATTR=member');
    expect(ipa).not.toContain('ou=users');
  });

  it('eluvix bundle follows shape, explicit override wins', () => {
    const ipa = compileEluvixBundle(stateWith('freeipa'));
    const json = JSON.stringify(ipa);
    expect(json).toContain('cn=users,cn=accounts,dc=example,dc=org');
    // SAN-valid server FQDN URI (4.6/4.8), never loopback.
    expect(json).toContain('ldaps://ipa.example.org:636');
    const ldap = compileEluvixBundle(stateWith('openldap'));
    expect(JSON.stringify(ldap)).toContain('ou=users,dc=example,dc=org');
  });

  it('netbox switches group type and bases by shape', () => {
    const ldap = compileNetBoxBundle(
      stateWith('openldap', { netbox: { enabled: true, ldapAuth: { enabled: true } } }),
    );
    expect(JSON.stringify(ldap)).toContain('PosixGroupType');
    expect(JSON.stringify(ldap)).toContain('ou=groups,dc=example,dc=org');
    const ipa = compileNetBoxBundle(
      stateWith('freeipa', { netbox: { enabled: true, ldapAuth: { enabled: true } } }),
    );
    const json = JSON.stringify(ipa);
    expect(json).toContain('GroupOfNamesType');
    expect(json).toContain('cn=groups,cn=accounts,dc=example,dc=org');
    expect(json).toContain('cn=svc-netbox,cn=sysaccounts,cn=etc,dc=example,dc=org');
    expect(json).not.toContain('ou=users');
  });

  it('librenms suffix/groupbase/member attr follow shape', () => {
    const ldap = compileLibreNmsBundle(
      stateWith('openldap', { librenms: { enabled: true, ldapAuth: { enabled: true } } }),
    );
    expect(JSON.stringify(ldap)).toContain('ou=users,dc=example,dc=org');
    const ipa = compileLibreNmsBundle(
      stateWith('freeipa', { librenms: { enabled: true, ldapAuth: { enabled: true } } }),
    );
    const json = JSON.stringify(ipa);
    expect(json).toContain('cn=users,cn=accounts,dc=example,dc=org');
    expect(json).toContain('cn=groups,cn=accounts,dc=example,dc=org');
    expect(json).not.toContain('ou=users');
  });

  it('vow keycloak federation + authz follow shape', () => {
    const extra = {
      capabilities: { k3sEnabled: true },
      vow: { enabled: true, enabledApps: ['keycloak'] },
      plugins: [
        { id: 'core-k3s', enabled: true },
        { id: 'vigilant-octo-waffle', enabled: true },
      ],
    };
    const ldap = compileVowBundle(stateWith('openldap', extra));
    expect(ldap.argoManifestsYaml).toContain('ou=users,dc=example,dc=org');
    expect(ldap.argoManifestsYaml).toContain('LOAD_GROUPS_BY_MEMBER_ATTRIBUTE');
    const ipa = compileVowBundle(stateWith('freeipa', extra));
    expect(ipa.argoManifestsYaml).toContain('cn=users,cn=accounts,dc=example,dc=org');
    expect(ipa.argoManifestsYaml).toContain('GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE');
    expect(ipa.argoManifestsYaml).not.toContain('ou=users');
    expect(ipa.authzYaml).toContain('backend: freeipa');
    expect(ipa.enablerEnv).toContain('VOW_LDAP_BACKEND="freeipa"');
  });

  it('decknexus env follows shape', () => {
    const ldap = decknexusHook.compileFiles?.({
      ...base,
      identity: { ...base.identity, backend: 'openldap' },
      decknexus: { enabled: true },
    });
    expect(ldap?.files[0].content).toContain(
      'DECKNEXUS_LDAP_USER_SEARCH_BASE=ou=users,dc=example,dc=org',
    );
    const ipa = decknexusHook.compileFiles?.({
      ...base,
      identity: { ...base.identity, backend: 'freeipa' },
      decknexus: { enabled: true },
    });
    expect(ipa?.files[0].content).toContain(
      'DECKNEXUS_LDAP_USER_SEARCH_BASE=cn=users,cn=accounts,dc=example,dc=org',
    );
    expect(ipa?.files[0].content).toContain('DECKNEXUS_LDAP_URL=ldaps://127.0.0.1:636');
    expect(ipa?.files[0].content).not.toContain('ou=users');
  });

  it('freeradius rlm_ldap is bind-as-user PAP, never MS-CHAPv2', () => {
    for (const backend of ['openldap', 'freeipa'] as const) {
      const conf = compileFreeRadiusLdapModule(
        directoryShapeForBackend(backend, 'dc=example,dc=org'),
      );
      expect(conf).toContain('EAP-TTLS/PAP');
      expect(conf).toContain('EAP-TLS');
      expect(conf).not.toMatch(/mschap/i);
      expect(conf).toContain('$ENV{FREERADIUS_LDAP_BIND_PASSWORD}');
      expect(conf).toContain('(uid=');
    }
    const ipa = compileFreeRadiusLdapModule(
      directoryShapeForBackend('freeipa', 'dc=example,dc=org'),
    );
    expect(ipa).toContain("base_dn = 'cn=users,cn=accounts,dc=example,dc=org'");
    expect(ipa).toContain('cn=svc-freeradius,cn=sysaccounts,cn=etc,dc=example,dc=org');
    expect(ipa).not.toContain('memberUid');
    const ldap = compileFreeRadiusLdapModule(
      directoryShapeForBackend('openldap', 'dc=example,dc=org'),
    );
    expect(ldap).toContain("base_dn = 'ou=users,dc=example,dc=org'");
    expect(ldap).toContain('memberUid=');
  });
});
