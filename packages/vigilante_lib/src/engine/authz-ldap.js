import fsSync from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { load as yamlLoad } from 'js-yaml';
import { getVigilanteAuthzFile, getVigilanteConfigFile } from './config.js';
import { assertSafeOutboundTarget, classifyIpRange } from './ssrf.js';

export const MAX_LDAP_BUFFER_BYTES = 1024 * 1024; // 1 MB socket buffer cap
const VALID_LDAP_ROLES = new Set(['owner', 'admin', 'operator', 'viewer']);

export const DEFAULT_AXONWALL_PLUGIN_PATHS = [
  '/etc/eluvixos/ldap-plugins/vigilante.json',
  '/etc/eluvixos/ldap-plugins/core-vigilante.json',
  '/etc/eluvixos/vigilante/ldap.json',
  '/var/lib/eluvixos/vigilante/ldap.json'
];

export const DEFAULT_ROLE_MAPPING = {
  ownerGroups: ['axonwall-admin'],
  adminGroups: ['vigilante-admin'],
  operatorGroups: ['axonwall-operator', 'vigilante-operator'],
  viewerGroups: ['axonwall-readonly', 'vigilante-readonly']
};

export const DEFAULT_VIGIL_GROUP = 'vigil';

/**
 * RFC 4515 Section 3: Escape special characters in LDAP search filter assertion values.
 * @param {string} value
 * @returns {string}
 */
export function escapeLdapFilter(value) {
  return String(value ?? '').replace(/[\0*()\\]/g, ch => {
    const hex = ch.charCodeAt(0).toString(16).padStart(2, '0');
    return `\\${hex}`;
  });
}

/**
 * RFC 4514: Escape special characters in LDAP Relative Distinguished Name (RDN) values.
 * @param {string} value
 * @returns {string}
 */
export function escapeLdapDnValue(value) {
  const s = String(value ?? '');
  if (!s) return '';
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const code = ch.charCodeAt(0);
    if (code === 0) {
      out += '\\00';
    } else if (i === 0 && (ch === ' ' || ch === '#')) {
      out += `\\${ch}`;
    } else if (i === s.length - 1 && ch === ' ') {
      out += '\\ ';
    } else if (['"', '+', ',', ';', '<', '>', '\\'].includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return out;
}

function splitCsv(val) {
  if (!val) return [];
  if (Array.isArray(val)) return val.map(x => String(x).trim()).filter(Boolean);
  const str = String(val).trim();
  if (!str) return [];
  if (str.startsWith('[')) {
    try {
      const parsed = JSON.parse(str);
      if (Array.isArray(parsed)) return parsed.map(x => String(x).trim()).filter(Boolean);
    } catch {
      // Fall through to delimiter parsing
    }
  }
  if (str.includes(';')) {
    return str.split(';').map(s => s.trim()).filter(Boolean);
  }
  // Preserve single LDAP DN strings (which contain commas between RDNs)
  if (str.includes('=')) {
    return [str];
  }
  return str
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
}

function splitLdapRdns(dn) {
  const s = String(dn ?? '').trim();
  if (!s) return [];
  const rdns = [];
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '\\' && i + 1 < s.length) {
      cur += ch + s[i + 1];
      i++;
    } else if (ch === ',') {
      if (cur.trim()) rdns.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) {
    rdns.push(cur.trim());
  }
  return rdns;
}

function normalizeLdapRdns(dn) {
  return splitLdapRdns(dn).map(rdn => {
    const eqIdx = rdn.indexOf('=');
    if (eqIdx === -1) return rdn.toLowerCase();
    const attr = rdn.slice(0, eqIdx).trim().toLowerCase();
    const val = rdn.slice(eqIdx + 1).trim().toLowerCase();
    return `${attr}=${val}`;
  });
}

/**
 * Normalize an RFC 4514 LDAP Distinguished Name for exact comparison.
 */
export function normalizeLdapDn(dn) {
  return normalizeLdapRdns(dn).join(',');
}

function isLdapDn(value) {
  const rdns = splitLdapRdns(value);
  return rdns.length > 0 && /^[a-zA-Z0-9.-]+\s*=/.test(rdns[0]);
}

function isDnUnderBase(dn, baseDn) {
  if (!dn || !baseDn) return false;
  const dnRdns = normalizeLdapRdns(dn);
  const baseRdns = normalizeLdapRdns(baseDn);
  if (dnRdns.length === 0 || baseRdns.length === 0 || dnRdns.length <= baseRdns.length) {
    return false;
  }
  const offset = dnRdns.length - baseRdns.length;
  for (let i = 0; i < baseRdns.length; i++) {
    if (dnRdns[offset + i] !== baseRdns[i]) {
      return false;
    }
  }
  return true;
}

function extractCnFromFirstRdn(dnOrNormDn) {
  const rdns = normalizeLdapRdns(dnOrNormDn);
  if (rdns.length === 0) return null;
  const match = /^cn=(.+)$/i.exec(rdns[0]);
  return match ? match[1].trim().toLowerCase() : null;
}

/**
 * Resolve Vigilante LDAP configuration from:
 * 1. Explicit overrides
 * 2. EluvixOS plugin binding JSON (/etc/eluvixos/ldap-plugins/vigilante.json, /etc/eluvixos/vigilante/ldap.json, etc.)
 * 3. Vigilante config.yaml / authz.yaml (ldap section)
 * 4. VIGILANTE_LDAP_* environment variables
 *
 * @param {Object} [overrides]
 */
export function resolveVigilanteLdapConfig(overrides = {}) {
  let fileBinding = null;
  let discoveredPath = null;

  const candidatePaths = [
    overrides.pluginConfigPath,
    process.env.VIGILANTE_LDAP_CONFIG_PATH,
    process.env.VIGILANTE_LDAP_PLUGIN_CONFIG_PATH,
    ...DEFAULT_AXONWALL_PLUGIN_PATHS
  ].filter(Boolean);

  for (const p of candidatePaths) {
    try {
      if (fsSync.existsSync(p)) {
        const raw = fsSync.readFileSync(p, 'utf8');
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          fileBinding = parsed;
          discoveredPath = p;
          break;
        }
      }
    } catch {
      // Ignore unreadable or malformed file and try next candidate
    }
  }

  let yamlLdap = null;
  const yamlCandidates = [
    overrides.configFilePath || getVigilanteConfigFile(),
    overrides.authzFilePath || getVigilanteAuthzFile()
  ].filter(Boolean);

  for (const yp of yamlCandidates) {
    try {
      if (fsSync.existsSync(yp)) {
        const raw = fsSync.readFileSync(yp, 'utf8');
        const parsed = yamlLoad(raw);
        if (parsed && typeof parsed === 'object' && parsed.ldap && typeof parsed.ldap === 'object') {
          yamlLdap = { ...(yamlLdap || {}), ...parsed.ldap };
          if (!discoveredPath) discoveredPath = yp;
        }
      }
    } catch {
      // Ignore unreadable YAML
    }
  }

  const envEnabled = process.env.VIGILANTE_LDAP_ENABLED;
  const envUri = process.env.VIGILANTE_LDAP_URI || process.env.VIGILANTE_LDAP_URL;
  const envBaseDN = process.env.VIGILANTE_LDAP_BASE_DN;
  const envBindDN = process.env.VIGILANTE_LDAP_BIND_DN;
  const envBindPassword = process.env.VIGILANTE_LDAP_BIND_PASSWORD;

  const baseDN =
    overrides.baseDN ||
    envBaseDN ||
    fileBinding?.baseDn ||
    fileBinding?.baseDN ||
    yamlLdap?.baseDN ||
    yamlLdap?.baseDn ||
    'dc=axonwall,dc=local';

  const uri =
    overrides.uri ||
    envUri ||
    fileBinding?.url ||
    fileBinding?.uri ||
    yamlLdap?.uri ||
    yamlLdap?.url ||
    'ldap://127.0.0.1:389';

  const enabled =
    overrides.enabled !== undefined
      ? Boolean(overrides.enabled)
      : envEnabled !== undefined
      ? envEnabled === 'true' || envEnabled === '1'
      : yamlLdap?.enabled !== undefined
      ? Boolean(yamlLdap.enabled)
      : fileBinding?.enabled !== undefined
      ? Boolean(fileBinding.enabled)
      : Boolean(fileBinding || envUri || envBaseDN);

  const bindDN =
    overrides.bindDN !== undefined
      ? overrides.bindDN
      : envBindDN ||
        fileBinding?.bindDn ||
        fileBinding?.bindDN ||
        yamlLdap?.bindDN ||
        yamlLdap?.bindDn ||
        '';

  const bindPassword =
    overrides.bindPassword !== undefined
      ? overrides.bindPassword
      : envBindPassword ||
        fileBinding?.bindPassword ||
        yamlLdap?.bindPassword ||
        '';

  const userSearchBase =
    overrides.userSearchBase ||
    process.env.VIGILANTE_LDAP_USER_SEARCH_BASE ||
    fileBinding?.userSearchBase ||
    yamlLdap?.userSearchBase ||
    `ou=users,${baseDN}`;

  const userSearchFilter =
    overrides.userSearchFilter ||
    process.env.VIGILANTE_LDAP_USER_SEARCH_FILTER ||
    fileBinding?.userSearchFilter ||
    yamlLdap?.userSearchFilter ||
    '(uid={username})';

  const groupSearchBase =
    overrides.groupSearchBase ||
    process.env.VIGILANTE_LDAP_GROUP_SEARCH_BASE ||
    fileBinding?.groupSearchBase ||
    yamlLdap?.groupSearchBase ||
    `ou=groups,${baseDN}`;

  const groupSearchFilter =
    overrides.groupSearchFilter ||
    process.env.VIGILANTE_LDAP_GROUP_SEARCH_FILTER ||
    fileBinding?.groupSearchFilter ||
    yamlLdap?.groupSearchFilter ||
    '(|(memberUid={username})(member={userDn}))';

  const bindingRoleGroups = fileBinding?.roleGroups || {};
  const yamlRoleMapping = yamlLdap?.roleMapping || {};
  const overrideMapping = overrides.roleMapping || {};

  const ownerGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.ownerGroups,
      ...splitCsv(process.env.VIGILANTE_LDAP_OWNER_GROUPS),
      ...splitCsv(yamlRoleMapping.ownerGroups),
      ...splitCsv(overrideMapping.ownerGroups)
    ])
  );

  const adminGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.adminGroups,
      ...splitCsv(bindingRoleGroups.admin).filter(g => !ownerGroups.includes(g)),
      ...splitCsv(process.env.VIGILANTE_LDAP_ADMIN_GROUPS),
      ...splitCsv(yamlRoleMapping.adminGroups),
      ...splitCsv(overrideMapping.adminGroups)
    ])
  );

  const operatorGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.operatorGroups,
      ...splitCsv(bindingRoleGroups.operator),
      ...splitCsv(process.env.VIGILANTE_LDAP_OPERATOR_GROUPS),
      ...splitCsv(yamlRoleMapping.operatorGroups),
      ...splitCsv(overrideMapping.operatorGroups)
    ])
  );

  const viewerGroups = Array.from(
    new Set([
      ...DEFAULT_ROLE_MAPPING.viewerGroups,
      ...splitCsv(bindingRoleGroups.readonly),
      ...splitCsv(process.env.VIGILANTE_LDAP_VIEWER_GROUPS || process.env.VIGILANTE_LDAP_READONLY_GROUPS),
      ...splitCsv(yamlRoleMapping.viewerGroups),
      ...splitCsv(overrideMapping.viewerGroups)
    ])
  );

  const autoProvisionPrincipals =
    overrides.autoProvisionPrincipals !== undefined
      ? Boolean(overrides.autoProvisionPrincipals)
      : process.env.VIGILANTE_LDAP_AUTO_PROVISION !== undefined
      ? process.env.VIGILANTE_LDAP_AUTO_PROVISION !== 'false' && process.env.VIGILANTE_LDAP_AUTO_PROVISION !== '0'
      : yamlLdap?.autoProvisionPrincipals !== undefined
      ? Boolean(yamlLdap.autoProvisionPrincipals)
      : true;

  const allowLocalBreakGlass =
    overrides.allowLocalBreakGlass !== undefined
      ? Boolean(overrides.allowLocalBreakGlass)
      : process.env.VIGILANTE_LDAP_ALLOW_BREAK_GLASS !== undefined
      ? process.env.VIGILANTE_LDAP_ALLOW_BREAK_GLASS !== 'false' && process.env.VIGILANTE_LDAP_ALLOW_BREAK_GLASS !== '0'
      : yamlLdap?.allowLocalBreakGlass !== undefined
      ? Boolean(yamlLdap.allowLocalBreakGlass)
      : true;

  const rawDefaultRole =
    overrides.defaultRole !== undefined
      ? overrides.defaultRole
      : process.env.VIGILANTE_LDAP_DEFAULT_ROLE !== undefined
      ? process.env.VIGILANTE_LDAP_DEFAULT_ROLE
      : yamlLdap?.defaultRole !== undefined
      ? yamlLdap.defaultRole
      : fileBinding?.defaultRole !== undefined
      ? fileBinding.defaultRole
      : null;

  let defaultRole = null;
  if (rawDefaultRole !== null && rawDefaultRole !== undefined) {
    const trimmedRole = String(rawDefaultRole).trim().toLowerCase();
    if (trimmedRole && trimmedRole !== 'none' && trimmedRole !== 'null') {
      if (!VALID_LDAP_ROLES.has(trimmedRole)) {
        throw new Error(`Invalid LDAP defaultRole '${rawDefaultRole}'`);
      }
      defaultRole = trimmedRole;
    }
  }

  if (enabled || overrides.uri !== undefined || envUri || fileBinding?.url || fileBinding?.uri || yamlLdap?.uri || yamlLdap?.url) {
    parseLdapTarget(uri);
  }

  const timeoutMs = Number(
    overrides.timeoutMs || process.env.VIGILANTE_LDAP_TIMEOUT_MS || yamlLdap?.timeoutMs || 5000
  );

  const tlsRejectUnauthorized =
    overrides.tlsRejectUnauthorized !== undefined
      ? Boolean(overrides.tlsRejectUnauthorized)
      : process.env.VIGILANTE_LDAP_TLS_REJECT_UNAUTHORIZED !== undefined
      ? process.env.VIGILANTE_LDAP_TLS_REJECT_UNAUTHORIZED !== 'false' &&
        process.env.VIGILANTE_LDAP_TLS_REJECT_UNAUTHORIZED !== '0'
      : yamlLdap?.tlsRejectUnauthorized !== undefined
      ? Boolean(yamlLdap.tlsRejectUnauthorized)
      : fileBinding?.tlsRejectUnauthorized !== undefined
      ? Boolean(fileBinding.tlsRejectUnauthorized)
      : true;

  const tlsCaFile =
    overrides.tlsCaFile ||
    process.env.VIGILANTE_LDAP_TLS_CA_FILE ||
    fileBinding?.tlsCaFile ||
    yamlLdap?.tlsCaFile ||
    null;

  const vigilGroup =
    overrides.vigilGroup ||
    process.env.VIGILANTE_LDAP_VIGIL_GROUP ||
    fileBinding?.roleGroups?.vigil ||
    yamlLdap?.vigilGroup ||
    DEFAULT_VIGIL_GROUP;

  const podUri =
    overrides.podUri ||
    process.env.VIGILANTE_LDAP_POD_URI ||
    fileBinding?.podUri ||
    yamlLdap?.podUri ||
    null;

  const source = overrides.uri
    ? 'override'
    : envUri || envBaseDN || envEnabled !== undefined
    ? 'env'
    : fileBinding
    ? 'axonwall-plugin'
    : yamlLdap
    ? 'config-yaml'
    : 'default';

  return {
    enabled,
    uri,
    podUri,
    baseDN,
    bindDN,
    bindPassword,
    userSearchBase,
    userSearchFilter,
    groupSearchBase,
    groupSearchFilter,
    autoProvisionPrincipals,
    allowLocalBreakGlass,
    defaultRole,
    vigilGroup,
    timeoutMs,
    tlsRejectUnauthorized,
    tlsCaFile,
    roleMapping: {
      ownerGroups,
      adminGroups,
      operatorGroups,
      viewerGroups
    },
    source,
    discoveredPath
  };
}

/**
 * Map a list of LDAP group DNs (or explicit bare CNs when requireDn is false)
 * to the highest-privilege Vigilante CASL role.
 * Precedence: owner > admin > operator > viewer > defaultRole (defaults to null / fail-closed).
 *
 * @param {string[]} groups
 * @param {Object} [roleMapping]
 * @param {string|null} [defaultRole=null]
 * @param {Object} [options={}]
 * @returns {'owner' | 'admin' | 'operator' | 'viewer' | null}
 */
export function mapLdapGroupsToRole(
  groups = [],
  roleMapping = DEFAULT_ROLE_MAPPING,
  defaultRole = null,
  options = {}
) {
  const groupSearchBase = options?.groupSearchBase ? normalizeLdapDn(options.groupSearchBase) : null;
  const requireDn = Boolean(options?.requireDn);

  const normalizedDns = new Set();
  const verifiedBaseCns = new Set();

  for (const g of groups || []) {
    const s = String(g ?? '').trim();
    if (!s) continue;
    if (isLdapDn(s)) {
      const normDn = normalizeLdapDn(s);
      normalizedDns.add(normDn);
      if (groupSearchBase && isDnUnderBase(normDn, groupSearchBase)) {
        const cn = extractCnFromFirstRdn(normDn);
        if (cn) verifiedBaseCns.add(cn);
      }
    } else if (!requireDn) {
      verifiedBaseCns.add(s.toLowerCase());
    }
  }

  const hasAny = list =>
    (list || []).some(mapped => {
      const m = String(mapped ?? '').trim();
      if (!m) return false;
      if (isLdapDn(m)) {
        return normalizedDns.has(normalizeLdapDn(m));
      }
      return verifiedBaseCns.has(m.toLowerCase());
    });

  if (hasAny(roleMapping.ownerGroups)) return 'owner';
  if (hasAny(roleMapping.adminGroups)) return 'admin';
  if (hasAny(roleMapping.operatorGroups)) return 'operator';
  if (hasAny(roleMapping.viewerGroups)) return 'viewer';
  return defaultRole || null;
}

// =============================================================================
// Minimal Zero-Dependency ASN.1 BER / RFC 4511 LDAPv3 Wire Client
// =============================================================================

function berEncodeLength(len) {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function berEncodeElement(tag, payload) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  return Buffer.concat([Buffer.from([tag]), berEncodeLength(buf.length), buf]);
}

function berEncodeInt(value) {
  let v = Number(value);
  if (v === 0) return berEncodeElement(0x02, Buffer.from([0]));
  const bytes = [];
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  if (bytes[0] & 0x80) bytes.unshift(0x00);
  return berEncodeElement(0x02, Buffer.from(bytes));
}

function berEncodeEnum(value) {
  return berEncodeElement(0x0a, Buffer.from([Number(value) & 0xff]));
}

function berEncodeBool(value) {
  return berEncodeElement(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function berEncodeOctetString(str) {
  return berEncodeElement(0x04, Buffer.from(String(str ?? ''), 'utf8'));
}

function berEncodeSequence(items) {
  return berEncodeElement(0x30, Buffer.concat(items));
}

function berDecodeLength(buf, offset) {
  if (offset >= buf.length) return null;
  const first = buf[offset];
  if ((first & 0x80) === 0) {
    return { length: first, bytesRead: 1 };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 3 || offset + 1 + numBytes > buf.length) return null;
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    length = ((length << 8) | buf[offset + 1 + i]) >>> 0;
  }
  return { length, bytesRead: 1 + numBytes };
}

function berReadElement(buf, offset = 0) {
  if (offset >= buf.length) return null;
  const tag = buf[offset];
  const lenInfo = berDecodeLength(buf, offset + 1);
  if (!lenInfo || lenInfo.length < 0) return null;
  const valueStart = offset + 1 + lenInfo.bytesRead;
  const valueEnd = valueStart + lenInfo.length;
  if (valueEnd < valueStart || valueEnd > buf.length) return null;
  return {
    tag,
    length: lenInfo.length,
    value: buf.subarray(valueStart, valueEnd),
    nextOffset: valueEnd
  };
}

function berReadChildren(buf) {
  const children = [];
  let offset = 0;
  while (offset < buf.length) {
    const el = berReadElement(buf, offset);
    if (!el) break;
    children.push(el);
    offset = el.nextOffset;
  }
  return children;
}

function berReadInt(el) {
  if (!el || el.value.length === 0) return 0;
  let v = 0;
  for (let i = 0; i < el.value.length; i++) {
    v = (v << 8) | el.value[i];
  }
  return v;
}

/**
 * Encode an RFC 4515 filter string into ASN.1 BER Filter bytes.
 */
function encodeLdapFilterAst(filterStr) {
  const s = String(filterStr || '').trim();
  const inner = s.startsWith('(') && s.endsWith(')') ? s.slice(1, -1).trim() : s;

  if (inner.startsWith('&') || inner.startsWith('|')) {
    const tag = inner[0] === '&' ? 0xa0 : 0xa1;
    const subFilters = splitTopLevelFilters(inner.slice(1));
    return berEncodeElement(tag, Buffer.concat(subFilters.map(encodeLdapFilterAst)));
  }

  if (inner.startsWith('!')) {
    return berEncodeElement(0xa2, encodeLdapFilterAst(inner.slice(1)));
  }

  const eqIdx = inner.indexOf('=');
  if (eqIdx === -1) {
    return berEncodeElement(0x87, Buffer.from(inner, 'utf8'));
  }

  const attr = inner.slice(0, eqIdx).trim();
  const rawVal = inner.slice(eqIdx + 1);

  if (rawVal === '*') {
    // Present filter [7] AttributeDescription
    return berEncodeElement(0x87, Buffer.from(attr, 'utf8'));
  }

  if (rawVal.includes('*')) {
    // Substring filter [4] SubstringFilter ::= SEQUENCE { type AttributeDescription, substrings SEQUENCE OF CHOICE { initial [0], any [1], final [2] } }
    const subParts = rawVal.split('*');
    const subEls = [];
    for (let i = 0; i < subParts.length; i++) {
      if (!subParts[i]) continue;
      const partBytes = unescapeFilterValueToBuffer(subParts[i]);
      const choiceTag = i === 0 ? 0x80 : i === subParts.length - 1 ? 0x82 : 0x81;
      subEls.push(berEncodeElement(choiceTag, partBytes));
    }
    return berEncodeElement(
      0xa4,
      Buffer.concat([berEncodeOctetString(attr), berEncodeSequence(subEls)])
    );
  }

  // Equality match [3] AttributeValueAssertion
  const unescapedBytes = unescapeFilterValueToBuffer(rawVal);
  return berEncodeElement(
    0xa3,
    Buffer.concat([berEncodeOctetString(attr), berEncodeElement(0x04, unescapedBytes)])
  );
}

function splitTopLevelFilters(s) {
  const parts = [];
  let depth = 0;
  let start = -1;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '(') {
      if (depth === 0) start = i;
      depth++;
    } else if (s[i] === ')') {
      depth--;
      if (depth === 0 && start !== -1) {
        parts.push(s.slice(start, i + 1));
        start = -1;
      }
    }
  }
  return parts;
}

function unescapeFilterValueToBuffer(rawVal) {
  const bytes = [];
  for (let i = 0; i < rawVal.length; i++) {
    if (rawVal[i] === '\\' && i + 2 < rawVal.length && /^[0-9a-fA-F]{2}$/.test(rawVal.slice(i + 1, i + 3))) {
      bytes.push(parseInt(rawVal.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const charBuf = Buffer.from(rawVal[i], 'utf8');
      for (const b of charBuf) bytes.push(b);
    }
  }
  return Buffer.from(bytes);
}

function buildBindRequest(messageId, bindDN, password) {
  const bindReq = berEncodeElement(
    0x60, // [APPLICATION 0] BindRequest
    Buffer.concat([
      berEncodeInt(3), // version 3
      berEncodeOctetString(bindDN || ''),
      berEncodeElement(0x80, Buffer.from(String(password ?? ''), 'utf8')) // [0] simple auth
    ])
  );
  return berEncodeSequence([berEncodeInt(messageId), bindReq]);
}

function buildSearchRequest(messageId, baseDN, filterStr, attributes = [], options = {}) {
  const sizeLimit =
    Number.isInteger(options?.sizeLimit) && options.sizeLimit >= 0 ? options.sizeLimit : 100;
  const searchReq = berEncodeElement(
    0x63, // [APPLICATION 3] SearchRequest
    Buffer.concat([
      berEncodeOctetString(baseDN),
      berEncodeEnum(2), // wholeSubtree (2)
      berEncodeEnum(0), // neverDerefAliases (0)
      berEncodeInt(sizeLimit), // sizeLimit (0 = unlimited)
      berEncodeInt(10), // timeLimit
      berEncodeBool(false), // typesOnly
      encodeLdapFilterAst(filterStr),
      berEncodeSequence(attributes.map(a => berEncodeOctetString(a)))
    ])
  );
  return berEncodeSequence([berEncodeInt(messageId), searchReq]);
}

function buildUnbindRequest(messageId) {
  const unbindReq = berEncodeElement(0x42, Buffer.alloc(0)); // [APPLICATION 2] UnbindRequest
  return berEncodeSequence([berEncodeInt(messageId), unbindReq]);
}

const BLOCKED_LDAP_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data'
]);
const MAX_SEARCH_ENTRIES = 1000;

export function parseLdapTarget(uri) {
  if (typeof uri !== 'string' || !uri.trim()) {
    throw new Error('Invalid LDAP URI: non-empty string required');
  }
  const raw = uri.trim();
  if (/[\s\0\r\n]/.test(raw)) {
    throw new Error('Invalid LDAP URI: whitespace and control characters are not allowed');
  }
  if (!/^ldaps?:\/\//i.test(raw)) {
    throw new Error(`Invalid LDAP URI '${uri}': scheme must be ldap:// or ldaps://`);
  }
  const u = new URL(raw);
  if (u.protocol !== 'ldap:' && u.protocol !== 'ldaps:') {
    throw new Error(`Invalid LDAP URI '${uri}': unsupported protocol '${u.protocol}'`);
  }
  if (u.username || u.password) {
    throw new Error('Invalid LDAP URI: embedded credentials are not permitted');
  }
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash) {
    throw new Error('Invalid LDAP URI: path, query, and fragment components are not permitted');
  }
  const host = u.hostname.replace(/^\[|\]$/g, '').split('%')[0].replace(/\.+$/, '').toLowerCase();
  if (!host) {
    throw new Error(`Invalid LDAP URI '${uri}': missing hostname`);
  }
  if (BLOCKED_LDAP_HOSTNAMES.has(host)) {
    throw new Error(`Blocked SSRF LDAP URI: metadata hostname '${host}' is forbidden`);
  }
  const ipCls = classifyIpRange(host);
  if (ipCls === 'metadata' || ipCls === 'unspecified' || ipCls === 'reserved' || ipCls === 'invalid') {
    throw new Error(`Blocked SSRF LDAP URI: address '${host}' (${ipCls}) is not permitted`);
  }
  const isTls = u.protocol === 'ldaps:';
  const port = u.port ? Number(u.port) : isTls ? 636 : 389;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid LDAP URI '${uri}': invalid port '${u.port}'`);
  }
  return { isTls, host, port, url: u };
}

function berPeekDeclaredTotalLength(buf) {
  if (buf.length < 2) return null;
  const first = buf[1];
  if ((first & 0x80) === 0) {
    return { total: 2 + first, invalid: false };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 3) {
    return { total: Infinity, invalid: true };
  }
  if (buf.length < 2 + numBytes) return null;
  let len = 0;
  for (let i = 0; i < numBytes; i++) {
    len = ((len << 8) | buf[2 + i]) >>> 0;
  }
  return { total: 2 + numBytes + len, invalid: false };
}

export class MinimalLdapSession {
  constructor(
    uri,
    timeoutMs = 5000,
    tlsRejectUnauthorized = true,
    { maxBufferBytes = MAX_LDAP_BUFFER_BYTES, dnsLookup, caFile = null } = {}
  ) {
    this.uri = uri;
    this.timeoutMs = timeoutMs;
    this.tlsRejectUnauthorized = tlsRejectUnauthorized !== false;
    this.caFile = caFile || null;
    this.maxBufferBytes = Number.isInteger(maxBufferBytes) && maxBufferBytes > 0
      ? maxBufferBytes
      : MAX_LDAP_BUFFER_BYTES;
    this.dnsLookup = dnsLookup;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.nextMsgId = 1;
    this.pending = null;
    this.connectTimer = null;
  }

  async connect() {
    const { isTls, host, port, url } = parseLdapTarget(this.uri);
    const { isIp, addresses } = await assertSafeOutboundTarget(url.toString(), {
      label: 'LDAP URI',
      allowedProtocols: ['ldap:', 'ldaps:'],
      allowPrivate: true,
      allowLoopback: true,
      allowMetadata: false,
      failOnDnsError: true,
      ...(this.dnsLookup ? { dnsLookup: this.dnsLookup } : {})
    });
    const pinnedIp = addresses[0];
    const family = pinnedIp ? net.isIP(pinnedIp) : 0;
    if (!pinnedIp || (family !== 4 && family !== 6)) {
      throw new Error(`LDAP connection failed: no valid resolved address for '${host}'`);
    }
    const pinnedLookup = (_reqHost, opts, cb) => {
      const callback = typeof opts === 'function' ? opts : cb;
      if (typeof opts === 'object' && opts?.all) {
        callback(null, [{ address: pinnedIp, family }]);
      } else {
        callback(null, pinnedIp, family);
      }
    };

    return await new Promise((resolve, reject) => {
      let settled = false;
      const clearConnectTimer = () => {
        if (this.connectTimer) {
          clearTimeout(this.connectTimer);
          this.connectTimer = null;
        }
      };
      this.connectTimer = setTimeout(() => {
        this.connectTimer = null;
        if (!settled) {
          settled = true;
          this.close();
          reject(new Error(`LDAP connection timed out (${host}:${port})`));
        }
      }, this.timeoutMs);

      const onConnect = () => {
        if (!settled) {
          settled = true;
          clearConnectTimer();
          resolve();
        }
      };

      const onError = err => {
        clearConnectTimer();
        if (!settled) {
          settled = true;
          reject(err);
        } else if (this.pending) {
          const p = this.pending;
          this.pending = null;
          clearTimeout(p.timer);
          p.reject(err);
        }
      };

      this.socket = isTls
        ? tls.connect(
            {
              host,
              port,
              lookup: pinnedLookup,
              ...(isIp ? {} : { servername: host }),
              ...(this.caFile && fsSync.existsSync(this.caFile) ? { ca: [fsSync.readFileSync(this.caFile)] } : {}),
              rejectUnauthorized: this.tlsRejectUnauthorized
            },
            onConnect
          )
        : net.createConnection({ host, port, lookup: pinnedLookup }, onConnect);

      this.socket.on('error', onError);
      this.socket.on('data', chunk => {
        if (this.buffer.length + chunk.length > this.maxBufferBytes) {
          this._failAndClose(
            new Error(`LDAP socket buffer exceeded maximum cap (${this.maxBufferBytes} bytes)`)
          );
          return;
        }
        this.buffer = Buffer.concat([this.buffer, chunk]);
        this._drainBuffer();
      });
      this.socket.on('close', () => {
        clearConnectTimer();
        if (!settled) {
          settled = true;
          reject(new Error('LDAP socket closed before connection established'));
        } else if (this.pending) {
          const p = this.pending;
          this.pending = null;
          clearTimeout(p.timer);
          p.reject(new Error('LDAP socket closed unexpectedly'));
        }
      });
    });
  }

  _failAndClose(err) {
    this.buffer = Buffer.alloc(0);
    if (this.pending) {
      const p = this.pending;
      this.pending = null;
      clearTimeout(p.timer);
      p.reject(err);
    }
    this.close();
  }

  _drainBuffer() {
    while (this.buffer.length > 0) {
      const declared = berPeekDeclaredTotalLength(this.buffer);
      if (declared) {
        if (declared.invalid || declared.total > this.maxBufferBytes) {
          this._failAndClose(
            new Error(`LDAP message size exceeds maximum buffer cap (${this.maxBufferBytes} bytes)`)
          );
          return;
        }
      }

      const msgEl = berReadElement(this.buffer, 0);
      if (!msgEl) break;
      this.buffer = this.buffer.subarray(msgEl.nextOffset);

      if (msgEl.tag !== 0x30) {
        this._failAndClose(new Error(`Malformed LDAPMessage: expected SEQUENCE tag 0x30, got 0x${msgEl.tag.toString(16)}`));
        return;
      }

      const children = berReadChildren(msgEl.value);
      if (children.length < 2) {
        this._failAndClose(new Error('Malformed LDAPMessage: expected messageID and protocolOp'));
        return;
      }
      const msgIdEl = children[0];
      const opEl = children[1];
      if (!msgIdEl || msgIdEl.tag !== 0x02 || msgIdEl.value.length < 1 || msgIdEl.value.length > 4) {
        this._failAndClose(new Error('Malformed LDAPMessage: invalid INTEGER messageID'));
        return;
      }
      const respMsgId = berReadInt(msgIdEl);

      if (!this.pending) continue;

      if (respMsgId !== this.pending.msgId) {
        this._failAndClose(
          new Error(`LDAP messageId correlation mismatch: expected ${this.pending.msgId}, got ${respMsgId}`)
        );
        return;
      }

      if (opEl.tag === 0x61 && this.pending.type === 'bind') {
        // BindResponse [APPLICATION 1]
        const bindChildren = berReadChildren(opEl.value);
        const resultEl = bindChildren[0];
        const p = this.pending;
        this.pending = null;
        clearTimeout(p.timer);
        if (!resultEl || resultEl.tag !== 0x0a || resultEl.value.length < 1) {
          p.reject(new Error('Malformed LDAP BindResponse: missing ENUMERATED resultCode'));
          continue;
        }
        const resultCode = berReadInt(resultEl);
        const diagnosticMessage = bindChildren[2] ? bindChildren[2].value.toString('utf8') : '';
        p.resolve({ resultCode, diagnosticMessage });
      } else if (opEl.tag === 0x64 && this.pending.type === 'search') {
        // SearchResultEntry [APPLICATION 4]
        if (this.pending.entries.length >= MAX_SEARCH_ENTRIES) {
          this._failAndClose(new Error(`LDAP search exceeded maximum entry cap (${MAX_SEARCH_ENTRIES})`));
          return;
        }
        const entryChildren = berReadChildren(opEl.value);
        const objectName = entryChildren[0] ? entryChildren[0].value.toString('utf8') : '';
        const attrs = {};
        if (entryChildren[1]) {
          const attrSeqs = berReadChildren(entryChildren[1].value);
          for (const attrSeq of attrSeqs) {
            const parts = berReadChildren(attrSeq.value);
            if (parts.length >= 2) {
              const attrName = parts[0].value.toString('utf8').toLowerCase();
              const valEls = berReadChildren(parts[1].value);
              attrs[attrName] = valEls.map(v => v.value.toString('utf8'));
            }
          }
        }
        this.pending.entries.push({ dn: objectName, attributes: attrs });
      } else if (opEl.tag === 0x65 && this.pending.type === 'search') {
        // SearchResultDone [APPLICATION 5]
        const doneChildren = berReadChildren(opEl.value);
        const resultEl = doneChildren[0];
        const p = this.pending;
        this.pending = null;
        clearTimeout(p.timer);
        if (!resultEl || resultEl.tag !== 0x0a || resultEl.value.length < 1) {
          p.reject(new Error('Malformed LDAP SearchResultDone: missing ENUMERATED resultCode'));
          continue;
        }
        const resultCode = berReadInt(resultEl);
        p.resolve({ resultCode, entries: p.entries });
      } else {
        this._failAndClose(
          new Error(`Unexpected LDAP protocolOp 0x${opEl.tag.toString(16)} for pending '${this.pending.type}'`)
        );
        return;
      }
    }
  }

  bind(bindDN, password) {
    if (!this.socket || this.socket.destroyed) {
      return Promise.reject(new Error('LDAP socket is not connected'));
    }
    if (this.pending) {
      return Promise.reject(new Error('Concurrent LDAP requests on MinimalLdapSession are not supported'));
    }
    const msgId = this.nextMsgId++;
    const packet = buildBindRequest(msgId, bindDN, password);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending = null;
        reject(new Error('LDAP bind request timed out'));
      }, this.timeoutMs);
      this.pending = { msgId, type: 'bind', timer, resolve, reject };
      this.socket.write(packet);
    });
  }

  search(baseDN, filterStr, attributes = [], options = {}) {
    if (!this.socket || this.socket.destroyed) {
      return Promise.reject(new Error('LDAP socket is not connected'));
    }
    if (this.pending) {
      return Promise.reject(new Error('Concurrent LDAP requests on MinimalLdapSession are not supported'));
    }
    const msgId = this.nextMsgId++;
    const packet = buildSearchRequest(msgId, baseDN, filterStr, attributes, options);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending = null;
        reject(new Error('LDAP search request timed out'));
      }, this.timeoutMs);
      this.pending = { msgId, type: 'search', entries: [], timer, resolve, reject };
      this.socket.write(packet);
    });
  }

  close() {
    if (this.connectTimer) {
      clearTimeout(this.connectTimer);
      this.connectTimer = null;
    }
    if (this.pending) {
      const p = this.pending;
      this.pending = null;
      clearTimeout(p.timer);
      p.reject(new Error('LDAP session closed'));
    }
    try {
      if (this.socket && !this.socket.destroyed) {
        const msgId = this.nextMsgId++;
        this.socket.write(buildUnbindRequest(msgId));
        this.socket.end();
        this.socket.destroy();
      }
    } catch {
      // Ignore socket close errors
    }
  }
}

function buildFilterFromTemplate(template, replacements) {
  let out = String(template || '(uid={username})');
  for (const [k, v] of Object.entries(replacements)) {
    const escaped = escapeLdapFilter(v);
    out = out
      .replace(new RegExp(`\\{\\{${k}\\}\\}`, 'g'), () => escaped)
      .replace(new RegExp(`\\{${k}\\}`, 'g'), () => escaped);
  }
  return out;
}

/**
 * Authenticate a user against EluvixOS's local OpenLDAP directory (or configured LDAPv3 server)
 * and resolve their POSIX group memberships and Vigilante CASL role.
 *
 * @param {string} username
 * @param {string} password
 * @param {Object} [configOverrides]
 */
export async function authenticateLdapUser(username, password, configOverrides = {}) {
  const cleanUser = String(username ?? '').trim();
  const cleanPass = String(password ?? '');

  if (!cleanUser || !cleanPass) {
    return {
      ok: false,
      code: 'INVALID_CREDENTIALS',
      error: 'Username and password are required.'
    };
  }

  let cfg;
  try {
    cfg = resolveVigilanteLdapConfig(configOverrides);
  } catch (err) {
    return {
      ok: false,
      code: 'INVALID_LDAP_CONFIG',
      error: err?.message || 'Invalid OpenLDAP configuration.'
    };
  }
  if (!cfg.enabled) {
    return {
      ok: false,
      code: 'LDAP_DISABLED',
      error: 'OpenLDAP authentication is not enabled.'
    };
  }

  const sessionOpts = {
    ...(configOverrides.maxBufferBytes ? { maxBufferBytes: configOverrides.maxBufferBytes } : {}),
    ...(configOverrides.dnsLookup ? { dnsLookup: configOverrides.dnsLookup } : {}),
    ...(cfg.tlsCaFile ? { caFile: cfg.tlsCaFile } : {})
  };
  const hasServiceBind = Boolean(cfg.bindDN && cfg.bindPassword);
  const lookupSession = hasServiceBind
    ? new MinimalLdapSession(cfg.uri, cfg.timeoutMs, cfg.tlsRejectUnauthorized, sessionOpts)
    : null;
  let userSession = null;
  let userDN = '';
  let displayName = cleanUser;
  let email = undefined;
  let groups = [];

  try {
    let groupSearchSession = null;

    if (hasServiceBind && lookupSession) {
      await lookupSession.connect();

      // Phase 1: Bind with service account and search for the user entry
      const svcBind = await lookupSession.bind(cfg.bindDN, cfg.bindPassword);
      if (svcBind.resultCode !== 0) {
        return {
          ok: false,
          code: 'SERVICE_BIND_FAILED',
          error: `LDAP service account bind failed (code ${svcBind.resultCode}).`
        };
      }

      const userFilter = buildFilterFromTemplate(cfg.userSearchFilter, {
        username: cleanUser,
        uid: cleanUser
      });
      const userSearch = await lookupSession.search(cfg.userSearchBase, userFilter, [
        'uid',
        'cn',
        'displayName',
        'mail',
        'memberOf',
        'pwdAccountLockedTime'
      ]);

      if (!userSearch.entries || userSearch.entries.length === 0) {
        return {
          ok: false,
          code: 'USER_NOT_FOUND',
          error: `User '${cleanUser}' was not found in OpenLDAP directory.`
        };
      }
      if (userSearch.entries.length !== 1) {
        return {
          ok: false,
          code: 'AMBIGUOUS_USER',
          error: `Ambiguous OpenLDAP user search for '${cleanUser}': expected 1 entry, found ${userSearch.entries.length}.`
        };
      }

      const entry = userSearch.entries[0];
      userDN = entry.dn;
      if (!userDN || !isLdapDn(userDN)) {
        return {
          ok: false,
          code: 'INVALID_USER_ENTRY',
          error: `Directory returned an invalid user DN for '${cleanUser}'.`
        };
      }
      const attrs = entry.attributes || {};

      if (attrs.pwdaccountlockedtime && attrs.pwdaccountlockedtime.length > 0) {
        return {
          ok: false,
          code: 'ACCOUNT_LOCKED',
          error: `Directory account '${cleanUser}' is locked by OpenLDAP password policy.`
        };
      }

      displayName =
        (attrs.displayname && attrs.displayname[0]) ||
        (attrs.cn && attrs.cn[0]) ||
        cleanUser;
      email = attrs.mail && attrs.mail[0] ? attrs.mail[0] : undefined;

      if (attrs.memberof && attrs.memberof.length > 0) {
        for (const mo of attrs.memberof) {
          if (isLdapDn(mo)) {
            groups.push(normalizeLdapDn(mo));
          }
        }
      }

      // Phase 2: Verify user password on a separate LDAP session
      const verifySession = new MinimalLdapSession(cfg.uri, cfg.timeoutMs, cfg.tlsRejectUnauthorized, sessionOpts);
      try {
        await verifySession.connect();
        const userBind = await verifySession.bind(userDN, cleanPass);
        if (userBind.resultCode !== 0) {
          return {
            ok: false,
            code: 'INVALID_CREDENTIALS',
            error: 'Invalid OpenLDAP username or password.'
          };
        }
      } finally {
        verifySession.close();
      }

      groupSearchSession = lookupSession;
    } else {
      userDN = `uid=${escapeLdapDnValue(cleanUser)},${cfg.userSearchBase}`;

      // Phase 2 (direct bind): Authenticate user and reuse the authenticated session for group lookup
      userSession = new MinimalLdapSession(cfg.uri, cfg.timeoutMs, cfg.tlsRejectUnauthorized, sessionOpts);
      await userSession.connect();
      const userBind = await userSession.bind(userDN, cleanPass);
      if (userBind.resultCode !== 0) {
        return {
          ok: false,
          code: 'INVALID_CREDENTIALS',
          error: 'Invalid OpenLDAP username or password.'
        };
      }

      groupSearchSession = userSession;
    }

    // Phase 3: Query POSIX / groupOfNames memberships in ou=groups,<baseDN>
    const groupFilter = buildFilterFromTemplate(cfg.groupSearchFilter, {
      username: cleanUser,
      uid: cleanUser,
      userDn: userDN,
      dn: userDN
    });
    const groupSearch = await groupSearchSession.search(cfg.groupSearchBase, groupFilter, ['cn']);
    if (groupSearch.entries && groupSearch.entries.length > 0) {
      for (const ge of groupSearch.entries) {
        if (!ge.dn || !isLdapDn(ge.dn) || !isDnUnderBase(ge.dn, cfg.groupSearchBase)) {
          continue;
        }
        const normGroupDn = normalizeLdapDn(ge.dn);
        groups.push(normGroupDn);
        if (!extractCnFromFirstRdn(normGroupDn)) {
          const cns = ge.attributes?.cn || [];
          for (const cn of cns) {
            const cleanCn = String(cn || '').trim();
            if (cleanCn && !isLdapDn(cleanCn)) {
              groups.push(normalizeLdapDn(`cn=${escapeLdapDnValue(cleanCn)},${cfg.groupSearchBase}`));
            }
          }
        }
      }
    }

    const dedupGroups = Array.from(new Set(groups.filter(Boolean)));

    const mappedRole = mapLdapGroupsToRole(dedupGroups, cfg.roleMapping, cfg.defaultRole, {
      groupSearchBase: cfg.groupSearchBase,
      requireDn: true
    });
    if (!mappedRole) {
      return {
        ok: false,
        code: 'NO_MAPPED_ROLE',
        error: `User '${cleanUser}' does not belong to any authorized Vigilante LDAP group.`
      };
    }

    return {
      ok: true,
      username: cleanUser,
      userDN,
      displayName,
      email,
      groups: dedupGroups,
      role: mappedRole,
      source: cfg.source
    };
  } catch (err) {
    return {
      ok: false,
      code: 'LDAP_UNAVAILABLE',
      error: err?.message || 'Failed to communicate with OpenLDAP server.'
    };
  } finally {
    if (userSession) userSession.close();
    if (lookupSession) lookupSession.close();
  }
}

/**
 * Inspect current Vigilante LDAP configuration and optionally probe TCP reachability.
 *
 * @param {Object} [configOverrides]
 */
export async function getVigilanteLdapStatus(configOverrides = {}) {
  const cfg = resolveVigilanteLdapConfig(configOverrides);
  const { port, url } = parseLdapTarget(cfg.uri);

  let reachable = false;
  if (cfg.enabled) {
    try {
      const { addresses } = await assertSafeOutboundTarget(url.toString(), {
        label: 'LDAP URI',
        allowedProtocols: ['ldap:', 'ldaps:'],
        allowPrivate: true,
        allowLoopback: true,
        allowMetadata: false,
        failOnDnsError: true
      });
      const pinnedIp = addresses[0];
      const family = pinnedIp ? net.isIP(pinnedIp) : 0;
      if (pinnedIp && (family === 4 || family === 6)) {
        reachable = await new Promise(resolve => {
          const sock = net.createConnection({ host: pinnedIp, port, family });
          const timer = setTimeout(() => {
            sock.destroy();
            resolve(false);
          }, 1200);
          sock.on('connect', () => {
            clearTimeout(timer);
            sock.destroy();
            resolve(true);
          });
          sock.on('error', () => {
            clearTimeout(timer);
            sock.destroy();
            resolve(false);
          });
        });
      }
    } catch {
      reachable = false;
    }
  }

  return {
    enabled: cfg.enabled,
    reachable,
    uri: cfg.uri,
    podUri: cfg.podUri,
    baseDN: cfg.baseDN,
    bindDN: cfg.bindDN,
    hasBindPassword: Boolean(cfg.bindPassword),
    userSearchBase: cfg.userSearchBase,
    groupSearchBase: cfg.groupSearchBase,
    autoProvisionPrincipals: cfg.autoProvisionPrincipals,
    allowLocalBreakGlass: cfg.allowLocalBreakGlass,
    defaultRole: cfg.defaultRole,
    vigilGroup: cfg.vigilGroup,
    tlsRejectUnauthorized: cfg.tlsRejectUnauthorized,
    tlsCaFile: cfg.tlsCaFile,
    roleMapping: cfg.roleMapping,
    source: cfg.source,
    discoveredPath: cfg.discoveredPath
  };
}

function extractCnName(rawGroupValue) {
  const trimmed = String(rawGroupValue || '').trim();
  if (!trimmed) return '';
  const match = /^cn=([^,]+)/i.exec(trimmed);
  return match ? match[1].trim() : trimmed;
}

function extractUsernameFromMemberDn(rawMemberDn) {
  const trimmed = String(rawMemberDn || '').trim();
  if (!trimmed) return '';
  const uidMatch = /^(?:uid|cn)=([^,]+)/i.exec(trimmed);
  return uidMatch ? uidMatch[1].trim() : trimmed;
}

function extractMemberUsernamesFromGroupEntry(entry) {
  const attrs = entry?.attributes || {};
  const members = new Set();
  for (const uidVal of attrs.memberuid || []) {
    const clean = String(uidVal || '').trim();
    if (clean) members.add(clean);
  }
  for (const dnVal of [...(attrs.member || []), ...(attrs.uniquemember || [])]) {
    const clean = extractUsernameFromMemberDn(dnVal);
    if (clean) members.add(clean);
  }
  return Array.from(members).sort();
}

async function withAuthenticatedLdapSession(configOverrides, fn) {
  let cfg;
  try {
    cfg = resolveVigilanteLdapConfig(configOverrides);
  } catch (err) {
    return {
      ok: false,
      code: 'INVALID_LDAP_CONFIG',
      error: err?.message || 'Invalid OpenLDAP configuration.'
    };
  }
  if (!cfg.enabled) {
    return {
      ok: false,
      code: 'LDAP_DISABLED',
      error: 'OpenLDAP integration is not enabled.'
    };
  }

  const sessionOpts = {
    ...(configOverrides.maxBufferBytes ? { maxBufferBytes: configOverrides.maxBufferBytes } : {}),
    ...(configOverrides.dnsLookup ? { dnsLookup: configOverrides.dnsLookup } : {}),
    ...(cfg.tlsCaFile ? { caFile: cfg.tlsCaFile } : {})
  };
  const session = new MinimalLdapSession(
    cfg.uri,
    cfg.timeoutMs,
    cfg.tlsRejectUnauthorized,
    sessionOpts
  );

  try {
    await session.connect();
    if (cfg.bindDN && cfg.bindPassword) {
      const bindRes = await session.bind(cfg.bindDN, cfg.bindPassword);
      if (bindRes.resultCode !== 0) {
        return {
          ok: false,
          code: 'SERVICE_BIND_FAILED',
          error: `LDAP service account bind failed (code ${bindRes.resultCode}).`
        };
      }
    }
    return await fn(session, cfg);
  } catch (err) {
    return {
      ok: false,
      code: 'LDAP_UNAVAILABLE',
      error: err?.message || 'Failed to communicate with OpenLDAP server.'
    };
  } finally {
    session.close();
  }
}

/**
 * List member usernames (`memberUid` / `member` / `uniqueMember`) of a single OpenLDAP group.
 *
 * @param {string} [groupName]
 * @param {Object} [configOverrides]
 */
export async function listLdapGroupMembers(groupName = DEFAULT_VIGIL_GROUP, configOverrides = {}) {
  const cleanGroup = String(groupName || DEFAULT_VIGIL_GROUP).trim();
  if (!cleanGroup) {
    return {
      ok: false,
      code: 'INVALID_GROUP',
      error: 'Group name is required.'
    };
  }

  return withAuthenticatedLdapSession(configOverrides, async (session, cfg) => {
    const groupRes = await session.search(
      cfg.groupSearchBase,
      `(cn=${escapeLdapFilter(cleanGroup)})`,
      ['cn', 'memberUid', 'member', 'uniqueMember'],
      { sizeLimit: 0 }
    );
    if (groupRes.resultCode !== 0) {
      return {
        ok: false,
        code: 'LDAP_GROUP_LOOKUP_FAILED',
        error: `OpenLDAP group lookup failed (code ${groupRes.resultCode}).`
      };
    }

    const members = new Set();
    for (const entry of groupRes.entries || []) {
      const entryDn = entry.objectName ? String(entry.objectName).trim() : '';
      if (entryDn && (!isLdapDn(entryDn) || !isDnUnderBase(entryDn, cfg.groupSearchBase))) continue;
      for (const member of extractMemberUsernamesFromGroupEntry(entry)) {
        members.add(member);
      }
    }

    return {
      ok: true,
      group: cleanGroup,
      found: (groupRes.entries || []).length > 0,
      members: Array.from(members).sort(),
      source: cfg.source
    };
  });
}

/**
 * Enumerate OpenLDAP users, password-policy lock state, and group memberships
 * for Vigil SOC SCIM 2.0 directory synchronization.
 *
 * @param {Object} [configOverrides]
 */
export async function listLdapUsersForVigilSync(configOverrides = {}) {
  return withAuthenticatedLdapSession(configOverrides, async (session, cfg) => {
    const vigilGroup = cfg.vigilGroup || DEFAULT_VIGIL_GROUP;

    const groupRes = await session.search(
      cfg.groupSearchBase,
      '(cn=*)',
      ['cn', 'memberUid', 'member', 'uniqueMember'],
      { sizeLimit: 0 }
    );
    if (groupRes.resultCode !== 0) {
      return {
        ok: false,
        code: 'LDAP_GROUP_LOOKUP_FAILED',
        error: `OpenLDAP group enumeration failed (code ${groupRes.resultCode}).`
      };
    }

    const vigilGroupLower = vigilGroup.toLowerCase();
    const groupMembersMap = new Map();
    const lowerToCanonicalGroup = new Map();
    const getOrCreateGroupSet = (rawCn) => {
      const cleanCn = String(rawCn || '').trim();
      const lower = cleanCn.toLowerCase();
      let canonical = lowerToCanonicalGroup.get(lower);
      if (!canonical) {
        canonical = cleanCn;
        lowerToCanonicalGroup.set(lower, canonical);
      }
      if (!groupMembersMap.has(canonical)) {
        groupMembersMap.set(canonical, new Set());
      }
      return { canonical, set: groupMembersMap.get(canonical) };
    };

    for (const entry of groupRes.entries || []) {
      const entryDn = entry.objectName ? String(entry.objectName).trim() : '';
      if (!entryDn || !isLdapDn(entryDn) || !isDnUnderBase(entryDn, cfg.groupSearchBase)) continue;
      const cn = extractCnFromFirstRdn(entryDn);
      if (!cn) continue;
      const { set } = getOrCreateGroupSet(cn);
      for (const m of extractMemberUsernamesFromGroupEntry(entry)) {
        set.add(m);
      }
    }

    const userRes = await session.search(
      cfg.userSearchBase,
      '(uid=*)',
      ['uid', 'cn', 'displayName', 'mail', 'memberOf', 'pwdAccountLockedTime'],
      { sizeLimit: 0 }
    );
    if (userRes.resultCode !== 0) {
      return {
        ok: false,
        code: 'LDAP_USER_LOOKUP_FAILED',
        error: `OpenLDAP user enumeration failed (code ${userRes.resultCode}).`
      };
    }

    const users = [];
    for (const entry of userRes.entries || []) {
      const userDn = entry.objectName ? String(entry.objectName).trim() : '';
      if (userDn && (!isLdapDn(userDn) || !isDnUnderBase(userDn, cfg.userSearchBase))) continue;
      const attrs = entry.attributes || {};
      const uid = attrs.uid?.[0] ? String(attrs.uid[0]).trim() : '';
      if (!uid) continue;

      const userGroups = new Set();
      for (const mo of attrs.memberof || []) {
        const moStr = String(mo || '').trim();
        if (!isLdapDn(moStr) || !isDnUnderBase(moStr, cfg.groupSearchBase)) continue;
        const cn = extractCnFromFirstRdn(moStr);
        if (cn) {
          const { canonical, set } = getOrCreateGroupSet(cn);
          userGroups.add(canonical);
          set.add(uid);
        }
      }
      for (const [groupCn, memberSet] of groupMembersMap.entries()) {
        if (memberSet.has(uid)) {
          userGroups.add(groupCn);
        }
      }

      const displayName =
        (attrs.displayname && attrs.displayname[0]) ||
        (attrs.cn && attrs.cn[0]) ||
        uid;
      const email = attrs.mail && attrs.mail[0] ? String(attrs.mail[0]).trim() : '';
      const locked = Boolean(attrs.pwdaccountlockedtime && attrs.pwdaccountlockedtime.length > 0);
      const groups = Array.from(userGroups).sort();

      users.push({
        username: uid,
        dn: entry.dn,
        displayName: String(displayName).trim() || uid,
        email,
        locked,
        groups,
        inVigilGroup: groups.some(g => g.toLowerCase() === vigilGroupLower)
      });
    }

    users.sort((a, b) => a.username.localeCompare(b.username));

    const groupsObj = {};
    for (const [cn, memberSet] of groupMembersMap.entries()) {
      groupsObj[cn] = Array.from(memberSet).sort();
    }

    const matchedVigilCanonical = lowerToCanonicalGroup.get(vigilGroupLower) || null;

    return {
      ok: true,
      baseDN: cfg.baseDN,
      vigilGroup,
      vigilGroupFound: Boolean(matchedVigilCanonical),
      users,
      vigilMembers: matchedVigilCanonical ? (groupsObj[matchedVigilCanonical] || []) : [],
      groups: groupsObj,
      source: cfg.source
    };
  });
}
