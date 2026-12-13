/**
 * BOUNDARY NOTE (capability program slice 2.4): monorepo copy of
 * the decknexus compiler. The canonical source lives in
 * axonwall/plugins (plugins/decknexus/compile); the submodule pin
 * predates the provider-shape repointing, so this copy carries it
 * monorepo-side. At pin bump, replace this directory with the
 * symlink ../../../../plugins/plugins/decknexus/compile and delete
 * the copy. Do not edit the submodule copy from this repo.
 */
/**
 * DeckNexus Axonwall plugin compiler hook.
 *
 * Emits:
 * 1. /etc/axonwall/decknexus/decknexus.env (0600) with fail-closed security defaults
 * 2. /etc/axonwall/caddy.d/decknexus.caddy (0644) supporting custom portal.<domain>
 *    with either automatic ACME TLS or Cloudflare Origin CA cert termination
 * 3. Optional WAN TCP/443 nftables allow rule when exposeWanHttps is true
 */

type DesiredState = Record<string, unknown> & {
  identity?: { backend?: string; baseDn?: string; domain?: string };
  system?: { domain?: string };
  decknexus?: {
    enabled?: boolean;
    domain?: string;
    headscalePublicUrl?: string;
    headscaleApiUrl?: string;
    listenPort?: number;
    tlsMode?: 'acme' | 'origin-cert';
    tlsCertPath?: string;
    tlsKeyPath?: string;
    allowSignup?: boolean;
    allowPasswordReset?: boolean;
    allowPasswordChange?: boolean;
    allowSshKeyManagement?: boolean;
    allowDeviceRegistration?: boolean;
    groupCreationPolicy?: 'admins' | 'delegated' | 'disabled';
    maxDevicesPerUser?: number;
    exposeWanHttps?: boolean;
  };
};

interface NftRulesContribution {
  sets: string[];
  rules: string[];
  allowPorts?: Array<{ dev: string; port: number; safeZoneName: string }>;
}

interface CompileFile {
  path: string;
  content: string;
  fileMode: number;
}

interface NftHookFiles {
  files: CompileFile[];
  reloadServices?: string[];
  warnings?: string[];
}

interface NftHookContext {
  warnings?: string[];
  ifDeviceMap?: Map<string, string>;
  lanExpr?: string;
}

interface NftPluginHook {
  pluginId: string;
  source: { repo: string; url?: string; ref?: string; official: boolean };
  compileNftRules?: (state: DesiredState, ctx?: NftHookContext) => NftRulesContribution;
  compileFiles?: (state: DesiredState, ctx?: NftHookContext) => NftHookFiles;
}

const EMPTY_NFT: NftRulesContribution = { sets: [], rules: [] };
const EMPTY_FILES: NftHookFiles = { files: [] };

export const DECKNEXUS_ENV_PATH = '/etc/axonwall/decknexus/decknexus.env';
export const DECKNEXUS_CADDY_PATH = '/etc/axonwall/caddy.d/decknexus.caddy';

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

export function sanitizeDomain(raw?: string): string {
  const cleaned = String(raw ?? '').trim().toLowerCase();
  if (DOMAIN_RE.test(cleaned)) return cleaned;
  return 'portal.axonwall.local';
}

export function sanitizeUrl(raw: string | undefined, fallback: string): string {
  const cleaned = String(raw ?? '').trim().replace(/[\r\n]/g, '');
  if (/^https?:\/\/[^\s'"]+$/.test(cleaned)) return cleaned.replace(/\/+$/, '');
  return fallback;
}

export function sanitizePath(raw: string | undefined, fallback: string): string {
  const cleaned = String(raw ?? '').trim();
  if (/^\/[a-zA-Z0-9._/-]+$/.test(cleaned) && !cleaned.includes('..')) return cleaned;
  return fallback;
}

export const decknexusHook: NftPluginHook = {
  pluginId: 'decknexus',
  source: {
    repo: 'DeckNexus/decknexus',
    url: 'https://github.com/DeckNexus/decknexus',
    official: false,
  },
  compileNftRules(state) {
    const cfg = state.decknexus;
    if (!cfg?.enabled || cfg.exposeWanHttps !== true) return EMPTY_NFT;
    return {
      sets: [],
      rules: ['tcp dport 443 accept comment "decknexus-portal-https"'],
    };
  },
  compileFiles(state) {
    const cfg = state.decknexus;
    if (!cfg?.enabled) return EMPTY_FILES;

    const domain = sanitizeDomain(cfg.domain);
    const domainLabels = domain.split('.');
    const parentDomain = domainLabels.length >= 3 ? domainLabels.slice(1).join('.') : domain;
    const listenPort =
      typeof cfg.listenPort === 'number' && cfg.listenPort >= 1024 && cfg.listenPort <= 65535
        ? Math.trunc(cfg.listenPort)
        : 3100;
    const headscalePublicUrl = sanitizeUrl(cfg.headscalePublicUrl, `https://mesh.${parentDomain}`);
    const headscaleApiUrl = sanitizeUrl(cfg.headscaleApiUrl, 'http://127.0.0.1:8080');
    const tlsMode = cfg.tlsMode === 'origin-cert' ? 'origin-cert' : 'acme';
    const tlsCertPath = sanitizePath(cfg.tlsCertPath, '/etc/caddy/certs/decknexus-origin.crt');
    const tlsKeyPath = sanitizePath(cfg.tlsKeyPath, '/etc/caddy/certs/decknexus-origin.key');
    const groupCreationPolicy =
      cfg.groupCreationPolicy === 'admins' || cfg.groupCreationPolicy === 'delegated'
        ? cfg.groupCreationPolicy
        : 'disabled';
    const rawMaxDevices = Number(cfg.maxDevicesPerUser);
    const maxDevicesPerUser = Number.isFinite(rawMaxDevices)
      ? Math.max(1, Math.min(500, Math.trunc(rawMaxDevices)))
      : 10;

    // Provider shape (slice 2.4), inlined to keep this hook
    // self-contained: identity.backend selects URI/bases/filters/
    // group semantics; mirrors ldap/index.ts directoryShapeFromState.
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
    const freeipa = state.identity?.backend === 'freeipa';
    const ldapShape = freeipa
      ? {
          backend: 'freeipa',
          url: 'ldaps://127.0.0.1:636',
          userSearchBase: `cn=users,cn=accounts,${baseDn}`,
          groupSearchBase: `cn=groups,cn=accounts,${baseDn}`,
          groupSearchFilter: '(member={userDn})',
          groupMemberAttr: 'member',
        }
      : {
          backend: 'openldap',
          url: 'ldap://127.0.0.1:389',
          userSearchBase: `ou=users,${baseDn}`,
          groupSearchBase: `ou=groups,${baseDn}`,
          groupSearchFilter: '(|(memberUid={username})(member={userDn}))',
          groupMemberAttr: 'memberUid',
        };

    const envContent = [
      '# Managed by Axonwall DeckNexus plugin — do not edit by hand.',
      `PORT=${listenPort}`,
      'HOSTNAME=127.0.0.1',
      `DECKNEXUS_PUBLIC_URL=https://${domain}`,
      `DECKNEXUS_HEADSCALE_PUBLIC_URL=${headscalePublicUrl}`,
      `DECKNEXUS_HEADSCALE_API_URL=${headscaleApiUrl}`,
      'DECKNEXUS_HEADSCALE_API_KEY_FILE=/etc/axonwall/decknexus/headscale-api.key',
      'DECKNEXUS_AUTH_MODE=ldap',
      `DECKNEXUS_LDAP_URL=${ldapShape.url}`,
      `DECKNEXUS_LDAP_BACKEND=${ldapShape.backend}`,
      `DECKNEXUS_LDAP_BASE_DN=${baseDn}`,
      `DECKNEXUS_LDAP_USER_SEARCH_BASE=${ldapShape.userSearchBase}`,
      `DECKNEXUS_LDAP_GROUP_SEARCH_BASE=${ldapShape.groupSearchBase}`,
      `DECKNEXUS_LDAP_GROUP_SEARCH_FILTER=${ldapShape.groupSearchFilter}`,
      `DECKNEXUS_LDAP_GROUP_MEMBER_ATTR=${ldapShape.groupMemberAttr}`,
      'DECKNEXUS_LDAP_BIND_PASSWORD_FILE=/etc/axonwall/decknexus/ldap-bind.secret',
      'DECKNEXUS_ADMIN_GROUPS=decknexus-admins,axonwall-admin,axonwall-admins,admins',
      'DECKNEXUS_SESSION_SECRET_FILE=/etc/axonwall/decknexus/session.secret',
      `DECKNEXUS_ALLOW_SIGNUP=${cfg.allowSignup === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_PASSWORD_RESET=${cfg.allowPasswordReset === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_PASSWORD_CHANGE=${cfg.allowPasswordChange === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_SSH_KEY_MANAGEMENT=${cfg.allowSshKeyManagement === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_DEVICE_REGISTRATION=${cfg.allowDeviceRegistration === false ? 'false' : 'true'}`,
      `DECKNEXUS_GROUP_CREATION_POLICY=${groupCreationPolicy}`,
      `DECKNEXUS_MAX_DEVICES_PER_USER=${maxDevicesPerUser}`,
      'DECKNEXUS_GROUP_RULES_PATH=/var/lib/decknexus/group-rules.json',
      'DECKNEXUS_DEVICE_STATE_PATH=/var/lib/decknexus/device-quarantine.json',
      'DECKNEXUS_HEADSCALE_POLICY_PATH=/var/lib/decknexus/acl.hujson',
      '',
    ].join('\n');

    const tlsLine = tlsMode === 'origin-cert' ? `\ttls ${tlsCertPath} ${tlsKeyPath}` : '';
    const caddyLines = [
      '# Managed by Axonwall DeckNexus plugin',
      `${domain} {`,
      ...(tlsLine ? [tlsLine] : []),
      `\treverse_proxy 127.0.0.1:${listenPort}`,
      '}',
      '',
    ].join('\n');

    return {
      files: [
        { path: DECKNEXUS_ENV_PATH, content: envContent, fileMode: 0o600 },
        { path: DECKNEXUS_CADDY_PATH, content: caddyLines, fileMode: 0o644 },
      ],
      reloadServices: ['decknexus.service', 'caddy.service'],
    };
  },
};
