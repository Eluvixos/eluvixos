// Browser-safe directory provider shape helpers.
//
// Split out of ldap/index.ts (which holds the ldapts client and
// node:crypto) so console pages can import consumer compilers
// without pulling Node-only modules into the browser bundle.
// This module must never import ldapts or node:* modules.

// ---------------------------------------------------------------------------
// Directory provider shape (capability program slices 2.1/2.4).
//
// TS mirror of the daemon's DirectoryProviderShape
// (apps/axonwalld/engine/directory_provider.go): everything a
// consumer compiler needs to bind to the active directory without
// hardcoding a DIT. OpenLDAP (ou=users, posixGroup/memberUid) and
// FreeIPA (cn=users,cn=accounts, POSIX groups with member/memberOf,
// ipaSshPubKey) differ in bases, filters, and group semantics, so
// consumer compilers take a shape and default to the OpenLDAP shape
// derived from their existing baseDn -- byte-identical output until
// a FreeIPA shape is supplied (Phase 4 supplies the real URI/CA).
// ---------------------------------------------------------------------------

export type DirectoryBackend = 'openldap' | 'freeipa';

export interface DirectoryProviderShape {
  backend: DirectoryBackend;
  uri: string;
  baseDn: string;
  userSearchBase: string;
  userSearchFilter: string;
  groupSearchBase: string;
  groupSearchFilter: string;
  /** Group membership attribute: memberUid (uid values) or member (DN values). */
  groupMemberAttr: 'memberUid' | 'member';
  groupObjectClass: string;
  userObjectClasses: string[];
  sshKeyAttr: string;
  serviceAccountBase: string;
  /** User DN template containing %u, for auth_bind consumers. */
  userDnTemplate: string;
  tlsCaFile?: string;
}

export function openLdapShape(baseDn: string, opts: { uri?: string; tlsCaFile?: string } = {}): DirectoryProviderShape {
  return {
    backend: 'openldap',
    uri: opts.uri ?? 'ldap://127.0.0.1:389',
    baseDn,
    userSearchBase: `ou=users,${baseDn}`,
    userSearchFilter: '(uid={username})',
    groupSearchBase: `ou=groups,${baseDn}`,
    groupSearchFilter: '(|(memberUid={username})(member={userDn}))',
    groupMemberAttr: 'memberUid',
    groupObjectClass: 'posixGroup',
    userObjectClasses: ['inetOrgPerson', 'posixAccount'],
    sshKeyAttr: 'sshPublicKey',
    serviceAccountBase: `ou=services,${baseDn}`,
    userDnTemplate: `uid=%u,ou=users,${baseDn}`,
    ...(opts.tlsCaFile ? { tlsCaFile: opts.tlsCaFile } : {}),
  };
}

export function freeIpaShape(baseDn: string, opts: { uri?: string; tlsCaFile?: string } = {}): DirectoryProviderShape {
  return {
    backend: 'freeipa',
    uri: opts.uri ?? 'ldaps://127.0.0.1:636',
    baseDn,
    userSearchBase: `cn=users,cn=accounts,${baseDn}`,
    userSearchFilter: '(uid={username})',
    groupSearchBase: `cn=groups,cn=accounts,${baseDn}`,
    groupSearchFilter: '(member={userDn})',
    groupMemberAttr: 'member',
    groupObjectClass: 'posixGroup',
    userObjectClasses: ['inetOrgPerson', 'posixAccount'],
    sshKeyAttr: 'ipaSshPubKey',
    serviceAccountBase: `cn=sysaccounts,cn=etc,${baseDn}`,
    userDnTemplate: `uid=%u,cn=users,cn=accounts,${baseDn}`,
    ...(opts.tlsCaFile ? { tlsCaFile: opts.tlsCaFile } : {}),
  };
}

export function directoryShapeForBackend(
  backend: DirectoryBackend | undefined,
  baseDn: string,
  opts: { uri?: string; tlsCaFile?: string } = {},
): DirectoryProviderShape {
  return backend === 'freeipa' ? freeIpaShape(baseDn, opts) : openLdapShape(baseDn, opts);
}

/** Group DN for a group cn under the shape's group search base. */
export function groupDnForShape(shape: DirectoryProviderShape, cn: string): string {
  return `cn=${cn},${shape.groupSearchBase}`;
}

/**
 * Provider shape from DesiredState identity selection (slice 2.4).
 * Consumer compilers call this instead of hardcoding the OpenLDAP
 * DIT: identity.backend selects the shape, identity.baseDn (or the
 * identity/system domain derivation) supplies the base. Explicit
 * per-consumer overrides in their own config still win at the call
 * site.
 */
/** Structural slice of DesiredState the fencing endpoint reads. */
export interface FencingEndpointState {
  ha?: {
    enabled?: boolean;
    fencing?: { enabled?: boolean };
    vrrpInstances?: { virtualIps?: string[] }[];
  };
  virtualIps?: { ip?: string }[];
}

/**
 * The VRRP VIP consumers render as the directory endpoint under
 * quorum write fencing (F5): first ha.vrrpInstances[].virtualIps
 * entry (CIDR stripped), else first top-level virtualIps[].ip --
 * the same precedence the k3s compiler uses. '' when none.
 */
export function haDirectoryVip(state: FencingEndpointState | null | undefined): string {
  const raw =
    state?.ha?.vrrpInstances?.flatMap((vi) => vi.virtualIps ?? []).find((v) => Boolean(v?.trim())) ||
    state?.virtualIps?.find((v) => Boolean(v.ip?.trim()))?.ip ||
    '';
  const vip = raw.split('/')[0]?.trim() ?? '';
  // VIPs land in rendered URIs/config lines: IP characters only.
  return /^[0-9a-fA-F:.]+$/.test(vip) && /[0-9]/.test(vip) ? vip : '';
}

/**
 * VIP-centric directory URI when ha.fencing.enabled (F5), else
 * undefined so callers keep today's endpoint byte-identical (F10).
 * LDAPS on 636 for both backends: slapd serves ldaps:/// on all
 * interfaces and FreeIPA is LDAPS-only; plaintext off-loopback
 * would leak bind credentials. Undefined (today's URI) when
 * fencing is on but no VIP resolves -- validated DesiredState
 * fences that shape, compilers stay total on unvalidated input.
 * All-peer replication (syncrepl) never uses this URI.
 */
export function fencedDirectoryUri(
  state: FencingEndpointState | null | undefined,
): string | undefined {
  if (!state?.ha?.enabled || !state?.ha?.fencing?.enabled) return undefined;
  const vip = haDirectoryVip(state);
  if (!vip) return undefined;
  const host = vip.includes(':') ? `[${vip}]` : vip;
  return `ldaps://${host}:636`;
}

export function directoryShapeFromState(state: {
  identity?: { backend?: string; baseDn?: string; domain?: string };
  system?: { domain?: string };
  freeipa?: { domain?: string; serverFqdns?: string[] };
} & FencingEndpointState): DirectoryProviderShape {
  const domain =
    state.freeipa?.domain || state.identity?.domain || state.system?.domain || 'axonwall.local';
  const derivedBaseDn = domain
    .trim()
    .toLowerCase()
    .replace(/\.$/, '')
    .split('.')
    .filter(Boolean)
    .map((label) => `dc=${label}`)
    .join(',');
  const baseDn = state.identity?.baseDn?.trim() || derivedBaseDn;
  const backend = state.identity?.backend === 'freeipa' ? 'freeipa' : 'openldap';
  // FreeIPA consumers bind LDAPS to the SAN-valid server FQDN
  // (slice 4.6/4.8): explicit declaration first, else the derived
  // ipa.<domain>. Never loopback once a domain is known.
  const fqdn =
    state.freeipa?.serverFqdns?.[0]?.trim().toLowerCase().replace(/\.$/, '') ||
    (domain && domain !== 'axonwall.local' ? `ipa.${domain.toLowerCase().replace(/\.$/, '')}` : '');
  const fencedUri = fencedDirectoryUri(state);
  return directoryShapeForBackend(backend, baseDn, {
    ...(fencedUri
      ? { uri: fencedUri }
      : backend === 'freeipa' && fqdn
        ? { uri: `ldaps://${fqdn}:636` }
        : {}),
  });
}
