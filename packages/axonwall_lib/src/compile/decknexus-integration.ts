/**
 * decknexus monorepo integration (capability program slice 2.4).
 *
 * The canonical DeckNexus compiler lives in axonwall/plugins
 * (plugins/decknexus/compile) and is consumed through the
 * `compile/decknexus/` submodule symlink (Batch 1 pattern). The
 * plugin compiler hardcodes the OpenLDAP directory shape; the
 * monorepo layer rewrites the emitted env file's LDAP lines from
 * the active directory provider shape (identity.backend selects
 * URI/bases/filters/group semantics), so a FreeIPA backend moves
 * DeckNexus to the enterprise DIT without forking the compiler.
 */
import { directoryShapeForBackend, fencedDirectoryUri, type FencingEndpointState } from '../ldap/shape.js';
import {
  decknexusHook as rawDecknexusHook,
  DECKNEXUS_ENV_PATH,
} from './decknexus/index.js';

export { DECKNEXUS_CADDY_PATH, DECKNEXUS_ENV_PATH } from './decknexus/index.js';

type DecknexusState = Record<string, unknown> &
  FencingEndpointState & {
    identity?: { backend?: string; baseDn?: string; domain?: string };
    system?: { domain?: string };
  };

function ldapEnvLines(state: DecknexusState): string[] {
  const identityDomain = state.identity?.domain || state.system?.domain || 'axonwall.local';
  const derivedBaseDn = identityDomain
    .trim()
    .toLowerCase()
    .replace(/\.$/, '')
    .split('.')
    .filter(Boolean)
    .map((label) => `dc=${label}`)
    .join(',');
  const baseDn = state.identity?.baseDn?.trim() || derivedBaseDn;
  // Quorum fencing (F5): VIP endpoint when enabled; undefined
  // flag-off keeps today's URI byte-identical (F10).
  const fencedUri = fencedDirectoryUri(state);
  const shape = directoryShapeForBackend(
    state.identity?.backend === 'freeipa' ? 'freeipa' : 'openldap',
    baseDn,
    fencedUri ? { uri: fencedUri } : {},
  );
  return [
    `DECKNEXUS_LDAP_URL=${shape.uri}`,
    `DECKNEXUS_LDAP_BACKEND=${shape.backend}`,
    `DECKNEXUS_LDAP_BASE_DN=${baseDn}`,
    `DECKNEXUS_LDAP_USER_SEARCH_BASE=${shape.userSearchBase}`,
    `DECKNEXUS_LDAP_GROUP_SEARCH_BASE=${shape.groupSearchBase}`,
    `DECKNEXUS_LDAP_GROUP_SEARCH_FILTER=${shape.groupSearchFilter}`,
    `DECKNEXUS_LDAP_GROUP_MEMBER_ATTR=${shape.groupMemberAttr}`,
  ];
}

export const decknexusHook: typeof rawDecknexusHook = {
  pluginId: rawDecknexusHook.pluginId,
  source: rawDecknexusHook.source,
  compileNftRules(state, ctx) {
    return rawDecknexusHook.compileNftRules?.(state, ctx) ?? { sets: [], rules: [] };
  },
  compileFiles(state, ctx) {
    const out = rawDecknexusHook.compileFiles?.(state, ctx) ?? { files: [] };
    if (out.files.length === 0) return out;
    const lines = ldapEnvLines(state as DecknexusState);
    return {
      ...out,
      files: out.files.map((file) =>
        file.path === DECKNEXUS_ENV_PATH
          ? {
              ...file,
              content: file.content.replace(
                /^DECKNEXUS_LDAP_URL=.*$/m,
                lines.join('\n'),
              ),
            }
          : file,
      ),
    };
  },
};
