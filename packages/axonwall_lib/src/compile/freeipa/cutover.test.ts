import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../../schemas/index.js';
import { directoryShapeFromState } from '../../ldap/index.js';
import { shadowedPluginsForState } from '../../plugins/index.js';

// Capability program Phase 4 slice 4.9: consumer cutover goldens.
// identity.backend flips the provider shape every consumer binding
// regenerates from; rollback is the same flip back while OpenLDAP
// stays intact. Live per-consumer auth smoke is spike-gated (D18).

function stateWith(backend: 'openldap' | 'freeipa') {
  return DesiredStateSchema.parse({
    system: { domain: 'example.org' },
    capabilities: { k3sEnabled: true },
    plugins: [{ id: 'core-k3s', enabled: true }],
    identity: {
      backend,
      domain: 'id.example.org',
      topology: 'single',
      ...(backend === 'openldap' ? { ldapEnabled: true } : {}),
    },
    freeipa: { enabled: true, domain: 'id.example.org' },
  });
}

describe('consumer cutover shape flip (4.9)', () => {
  it('freeipa shape carries SAN FQDN URI, accounts DIT, member semantics', () => {
    const shape = directoryShapeFromState(stateWith('freeipa'));
    expect(shape).toMatchObject({
      backend: 'freeipa',
      uri: 'ldaps://ipa.id.example.org:636',
      baseDn: 'dc=id,dc=example,dc=org',
      userSearchBase: 'cn=users,cn=accounts,dc=id,dc=example,dc=org',
      groupSearchBase: 'cn=groups,cn=accounts,dc=id,dc=example,dc=org',
      groupSearchFilter: '(member={userDn})',
      groupMemberAttr: 'member',
      sshKeyAttr: 'ipaSshPubKey',
      serviceAccountBase: 'cn=sysaccounts,cn=etc,dc=id,dc=example,dc=org',
      userDnTemplate: 'uid=%u,cn=users,cn=accounts,dc=id,dc=example,dc=org',
    });
  });

  it('rollback flip restores the OpenLDAP shape exactly', () => {
    const shape = directoryShapeFromState(stateWith('openldap'));
    expect(shape).toMatchObject({
      backend: 'openldap',
      uri: 'ldap://127.0.0.1:389',
      userSearchBase: 'ou=users,dc=id,dc=example,dc=org',
      groupSearchBase: 'ou=groups,dc=id,dc=example,dc=org',
      groupMemberAttr: 'memberUid',
      sshKeyAttr: 'sshPublicKey',
      serviceAccountBase: 'ou=services,dc=id,dc=example,dc=org',
    });
  });

  it('directory-ldap is shadowed only after the flip', () => {
    expect(shadowedPluginsForState(stateWith('openldap'))).toEqual([]);
    const shadowed = shadowedPluginsForState(stateWith('freeipa'));
    expect(shadowed.map((s) => s.pluginId)).toEqual(['directory-ldap']);
    expect(shadowed[0]?.shadowedBy).toBe('freeipa');
  });

  it('explicit server FQDN wins over derivation', () => {
    const state = DesiredStateSchema.parse({
      capabilities: { k3sEnabled: true },
      identity: { backend: 'freeipa', domain: 'id.example.org', topology: 'single' },
      freeipa: { enabled: true, serverFqdns: ['auth.id.example.org'] },
    });
    expect(directoryShapeFromState(state).uri).toBe('ldaps://auth.id.example.org:636');
  });
});
