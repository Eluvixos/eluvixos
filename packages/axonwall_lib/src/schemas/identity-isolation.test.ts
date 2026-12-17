import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from './index.js';
import {
  identitySyncExcluded,
  mergeClusterState,
} from '../compile/ha/sync-scope.js';

const ok = (state: unknown) => DesiredStateSchema.safeParse(state).success;

describe('identity isolation lockdown', () => {
  it('defaults to central (legacy documents unchanged)', () => {
    const parsed = DesiredStateSchema.parse({ identity: {} });
    expect(parsed.identity?.isolation.mode).toBe('central');
    expect(ok({})).toBe(true);
  });

  it('central allows group-authorized central LDAP', () => {
    expect(
      ok({ identity: { isolation: { mode: 'central', allowedGroups: ['axonwall-admins'] } } }),
    ).toBe(true);
    expect(
      ok({ identity: { isolation: { mode: 'central', separateDomain: 'vault.example.com' } } }),
    ).toBe(false);
  });

  it('none is local break-glass only, fail-closed', () => {
    expect(
      ok({ identity: { isolation: { mode: 'none', breakGlassUsers: ['josh'] } } }),
    ).toBe(true);
    // no break-glass user = unloginable vault
    expect(ok({ identity: { isolation: { mode: 'none' } } })).toBe(false);
    expect(
      ok({
        identity: {
          ldapEnabled: true,
          isolation: { mode: 'none', breakGlassUsers: ['josh'] },
        },
      }),
    ).toBe(false);
    expect(
      ok({
        identity: { isolation: { mode: 'none', breakGlassUsers: ['josh'] } },
        plugins: [{ id: 'directory-ldap', enabled: true }],
      }),
    ).toBe(false);
    expect(
      ok({
        identity: {
          isolation: { mode: 'none', breakGlassUsers: ['josh'], allowedGroups: ['admins'] },
        },
      }),
    ).toBe(false);
  });

  it('separate requires its own domain, named groups, break-glass', () => {
    const base = {
      system: { domain: 'example.com' },
      identity: {
        isolation: {
          mode: 'separate',
          separateDomain: 'vault.example.com',
          allowedGroups: ['vault-keepers'],
          breakGlassUsers: ['josh'],
        },
      },
    };
    expect(ok(base)).toBe(true);
    expect(
      ok({
        ...base,
        identity: { isolation: { ...base.identity.isolation, separateDomain: 'example.com' } },
      }),
    ).toBe(false);
    expect(
      ok({
        ...base,
        identity: { isolation: { ...base.identity.isolation, allowedGroups: [] } },
      }),
    ).toBe(false);
    expect(
      ok({
        ...base,
        identity: { isolation: { ...base.identity.isolation, breakGlassUsers: [] } },
      }),
    ).toBe(false);
  });

  it('single-node unified: one LDAP serves everything incl vaults', () => {
    expect(
      ok({
        identity: { ldapEnabled: true, isolation: { mode: 'single', allowedGroups: ['admins'] } },
      }),
    ).toBe(true);
    expect(
      ok({
        identity: { superMode: true, topology: 'ha-3-node', isolation: { mode: 'single' } },
        ha: { enabled: true, nodes: [{ id: 'a', address: '10.0.0.1' }, { id: 'b', address: '10.0.0.2' }, { id: 'c', address: '10.0.0.3' }] },
      }),
    ).toBe(false);
    // single identity is host-local for HA sync
    const single = { identity: { isolation: { mode: 'single' } } };
    const central = { identity: { isolation: { mode: 'central' } } };
    expect(identitySyncExcluded(single, central)).toBe(true);
  });

  it('HA sync excludes vault identity in both directions', () => {
    const vault = {
      identity: { isolation: { mode: 'none', breakGlassUsers: ['josh'] } },
      plugins: [{ id: 'directory-ldap', enabled: false }, { id: 'headscale', enabled: false }],
      dns: { forwarders: ['10.0.0.1'] },
    };
    const central = {
      identity: { isolation: { mode: 'central', allowedGroups: ['axonwall-admins'] } },
      plugins: [{ id: 'directory-ldap', enabled: true }, { id: 'headscale', enabled: true }],
      dns: { forwarders: ['10.0.0.2'] },
    };
    expect(identitySyncExcluded(vault, central)).toBe(true);
    const mergedVault = mergeClusterState(structuredClone(vault), structuredClone(central));
    expect(mergedVault.identity.isolation.mode).toBe('none');
    expect(mergedVault.plugins.find((p: any) => p.id === 'directory-ldap')?.enabled).toBe(false);
    expect(mergedVault.dns.forwarders).toEqual(['10.0.0.2']); // non-identity still syncs
    const mergedCentral = mergeClusterState(structuredClone(central), structuredClone(vault));
    expect(mergedCentral.identity.isolation.mode).toBe('central');
    expect(mergedCentral.plugins.find((p: any) => p.id === 'directory-ldap')?.enabled).toBe(true);
  });

  it('central-to-central identity still syncs', () => {
    const a = { identity: { isolation: { mode: 'central', allowedGroups: ['a'] } } };
    const b = { identity: { isolation: { mode: 'central', allowedGroups: ['b'] } } };
    expect(identitySyncExcluded(a, b)).toBe(false);
    expect(mergeClusterState(structuredClone(a), structuredClone(b)).identity.isolation.allowedGroups).toEqual(['b']);
  });
});
