import { describe, expect, it } from 'vitest';
import {
  ALLOWLISTED_OFFICIAL_PLUGIN_REPOS,
  PluginManifestSchema,
  PluginSourceSchema,
} from '../schemas/index.js';
import {
  BUILTIN_PLUGINS,
  capabilityProviders,
  findPluginById,
  shadowedPluginsForState,
} from './index.js';

// Capability program slice 1.2: manifest provides/conflicts, populated
// holders, and the shadowing surface. TS/Go parity (the drift gate) is
// asserted in lean-core.test.ts; here are the schema negative controls
// and the capability-row semantics.

const base = {
  id: 'example-plugin',
  name: 'Example',
  version: '0.1.0',
  systemdUnits: [],
  privileges: [],
};

describe('PluginManifestSchema provides/conflicts', () => {
  it('accepts well-formed capability declarations', () => {
    const parsed = PluginManifestSchema.parse({
      ...base,
      provides: ['directory'],
      conflicts: ['directory-ldap'],
    });
    expect(parsed.provides).toEqual(['directory']);
    expect(parsed.conflicts).toEqual(['directory-ldap']);
  });

  it('rejects malformed, duplicate, and self-conflicting entries (negative controls)', () => {
    expect(() =>
      PluginManifestSchema.parse({ ...base, provides: ['DNS Authority!'] }),
    ).toThrow();
    expect(() =>
      PluginManifestSchema.parse({ ...base, provides: ['mail', 'mail'] }),
    ).toThrow(/unique/);
    expect(() =>
      PluginManifestSchema.parse({ ...base, conflicts: ['example-plugin'] }),
    ).toThrow(/own id/);
    expect(() =>
      PluginManifestSchema.parse({ ...base, conflicts: 'directory-ldap' }),
    ).toThrow();
  });

  it('dual-allowlists Eluvixos/* and legacy axonwall/* official plugin sources while gating third-party repos', () => {
    for (const repo of [
      ...ALLOWLISTED_OFFICIAL_PLUGIN_REPOS,
      'eluvixos/plugins',
      'eluvixos/eluvixos',
    ]) {
      const parsed = PluginSourceSchema.parse({ repo, official: true });
      expect(parsed.official).toBe(true);
    }
    expect(() =>
      PluginSourceSchema.parse({ repo: 'third-party/plugins', official: true }),
    ).toThrow(/non-allowlisted repo requires verification/);
    expect(
      PluginSourceSchema.parse({
        repo: 'third-party/plugins',
        official: true,
        verification: {
          catalogSha256: 'a'.repeat(64),
          signatureAlgorithm: 'RSA-PKCS1v15-SHA256',
          signingKeyFingerprint: 'SHA256:example',
        },
      }).official,
    ).toBe(true);
  });

  it('every builtin manifest satisfies the schema', () => {
    for (const plugin of BUILTIN_PLUGINS) {
      expect(() => PluginManifestSchema.parse(plugin), plugin.id).not.toThrow();
    }
  });
});

describe('populated capability holders', () => {
  it('directory, mail, kubernetes, and dns-resolver rows are declared', () => {
    expect(findPluginById('directory-ldap')?.provides).toEqual(['directory']);
    expect(findPluginById('mail-gateway')?.provides).toEqual(['mail']);
    expect(findPluginById('core-k3s')?.provides).toEqual(['kubernetes']);
    expect(findPluginById('core-firewall')?.provides).toContain('dns-resolver');

    const providers = capabilityProviders();
    // Two-tier directory row (Phase 4): lightweight + FreeIPA providers.
    expect(providers.get('directory')).toEqual(['directory-ldap', 'freeipa']);
    expect(providers.get('mail')).toEqual(['enterprise-mail', 'mail-gateway']);
  });

  it('directory-ldap is shadowed under the FreeIPA backend, not otherwise', () => {
    expect(shadowedPluginsForState(null)).toEqual([]);
    expect(
      shadowedPluginsForState({ identity: { backend: 'openldap' } } as never),
    ).toEqual([]);
    const shadowed = shadowedPluginsForState({
      identity: { backend: 'freeipa' },
    } as never);
    expect(shadowed).toHaveLength(1);
    expect(shadowed[0]?.pluginId).toBe('directory-ldap');
    expect(shadowed[0]?.reason).toContain('shadowed in super mode');
  });
});
