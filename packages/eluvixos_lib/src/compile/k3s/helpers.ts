import { inferInterfaceRole, type DesiredState } from '../../schemas/index.js';
import { isValidIPv4, isValidIPv6 } from '../../util/index.js';

export function yamlStr(v: unknown): string {
  return JSON.stringify(String(v ?? '').replace(/[\r\n\0]/g, ''));
}

export function indentMultiline(text: string, spaces: number): string {
  const pad = ' '.repeat(spaces);
  return text
    .split('\n')
    .map((line) => (line.length > 0 ? `${pad}${line}` : ''))
    .join('\n');
}

export function deriveBaseDn(domain?: string): string {
  const cleaned = (domain || 'axonwall.local').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!cleaned || cleaned === 'local' || cleaned === 'localhost') {
    return 'dc=axonwall,dc=local';
  }
  const parts = cleaned.split('.').filter((p) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(p));
  if (parts.length === 0) {
    return 'dc=axonwall,dc=local';
  }
  if (parts.length === 1) {
    parts.push('local');
  }
  return parts.map((p) => `dc=${p}`).join(',');
}

/**
 * Best-effort appliance LAN IPv4 from desired state, or '' when the
 * state carries no usable LAN address. Never fabricates a placeholder:
 * the old '192.168.1.1' fallback leaked into generated NetBox
 * ALLOWED_HOSTS and pod LDAP URLs on hosts whose compiled state had
 * no interfaces, breaking readiness probes and hanging every
 * authenticated request on a SYN to a nonexistent directory
 * (pallando, 2026-12-19). Callers must treat '' as "unknown" and
 * omit/fail closed instead of emitting a guessed address.
 */
export function resolveApplianceLanIp(state?: Partial<DesiredState> | null): string {
  const ifaces = state?.interfaces ?? [];
  const candidates = [
    ...ifaces.filter(
      (i) =>
        i.enabled !== false &&
        inferInterfaceRole(i) === 'lan' &&
        (i.role === 'lan' || (i.name || '').toLowerCase().trim() === 'lan'),
    ),
    ...ifaces.filter((i) => i.enabled !== false && inferInterfaceRole(i) !== 'wan'),
  ];
  for (const iface of candidates) {
    const raw = (iface.ipv4Address || (iface as { address?: string }).address || '').trim();
    const ip = raw.split('/')[0]?.trim();
    if (ip && isValidIPv4(ip) && !ip.startsWith('127.') && ip !== '0.0.0.0') {
      return ip;
    }
  }
  for (const vip of state?.virtualIps ?? []) {
    const ip = vip.ip.split('/')[0]?.trim();
    if (ip && isValidIPv4(ip) && !ip.startsWith('127.') && ip !== '0.0.0.0') {
      return ip;
    }
  }
  return '';
}

/**
 * Rewrite a loopback directory URL to the appliance LAN IP so pods
 * can reach the host slapd. Returns '' when the URL is loopback and
 * no LAN IP is known: the directory is then unreachable from pods and
 * callers must fail closed to local auth rather than emit a
 * placeholder host that hangs authentication.
 */
export function rewritePodLdapUrl(rawUrl: string, lanIp: string): string {
  const trimmed = rawUrl.trim() || 'ldap://127.0.0.1:389';
  if (/^ldap:\/\/(127\.0\.0\.1|localhost)(?::389)?(?=\/|$)/i.test(trimmed)) {
    if (!lanIp) return '';
    return `ldaps://${lanIp}:636`;
  }
  if (/^ldaps?:\/\/(127\.0\.0\.1|localhost)(?=[:/]|$)/i.test(trimmed)) {
    if (!lanIp) return '';
    return trimmed.replace(/^(ldaps?:\/\/)(127\.0\.0\.1|localhost)(?=[:/]|$)/i, `$1${lanIp}`);
  }
  return trimmed;
}

const SAFE_UNBOUND_DOMAIN_REGEX =
  /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export function buildUnboundLocalDataOverride(commentHeader: string, domain: string, ip: string): string {
  const safeHeader = String(commentHeader ?? '').replace(/[\r\n\0]+/g, ' ').trim();
  const cleanDomain = String(domain ?? '').trim().replace(/\.+$/, '');
  const cleanIp = String(ip ?? '').trim();

  if (!cleanDomain || cleanDomain.length > 253 || !SAFE_UNBOUND_DOMAIN_REGEX.test(cleanDomain)) {
    throw new Error(`Invalid Unbound local-data domain: ${domain}`);
  }
  const rrType = isValidIPv4(cleanIp) ? 'A' : isValidIPv6(cleanIp) ? 'AAAA' : null;
  if (!rrType) {
    throw new Error(`Invalid Unbound local-data IP address: ${ip}`);
  }

  return [
    `# ${safeHeader}`,
    'server:',
    `  local-data: "${cleanDomain}. IN ${rrType} ${cleanIp}"`,
    '',
  ].join('\n');
}
