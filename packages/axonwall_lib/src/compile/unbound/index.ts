import type { DnsConfig, HeadscaleConfig } from '../../schemas/index.js';
import { isValidCIDR, isValidIPv4, isValidIPv6 } from '../../util/index.js';
export * from './sinkhole.js';

export interface UnboundCompileResult {
  unboundConfig: string;
  /** Bughunt 2026-12-21 F5: warnings (e.g. forward-zone omitted). */
  warnings?: string[];
}

export interface UnboundConvergedRecord {
  fqdn: string;
  ip: string;
  comment?: string;
}

export interface UnboundCompileOptions {
  logQueries?: boolean;
  allowedSubnets?: string[];
  /**
   * Addresses to bind (Hunt #2 S5-13). Defaults to loopback only --
   * never all interfaces. Callers pass loopback + non-WAN interface
   * addresses.
   */
  bindAddresses?: string[];
  /**
   * dns-authority zones (slice 1.5): internal authoritative zones
   * served by BIND9 on its side port. Unbound stays the
   * client-facing resolver and forwards these zones (and only these)
   * to BIND; recursion for everything else is unchanged.
   */
  authorityZones?: string[];
  authorityPort?: number;
}

export function compileUnbound(
  dns: DnsConfig,
  headscale?: HeadscaleConfig,
  convergedRecords?: UnboundConvergedRecord[],
  options?: UnboundCompileOptions,
): UnboundCompileResult {
  const lines: string[] = [];
  const warnings: string[] = [];

  lines.push('# Axonwall Unbound DNS Configuration');
  lines.push('# Generated automatically by @axonwall/lib');
  lines.push('');
  lines.push('server:');
  lines.push(`  port: ${dns.listenPort}`);
  // Hunt #2 S5-13: bind only to explicit addresses (loopback by
  // default), never 0.0.0.0/::0, and allow recursion only from
  // loopback + validated caller-supplied subnets -- not all of
  // RFC1918/ULA/link-local regardless of configured interfaces.
  const bindAddresses = Array.from(
    new Set(
      (options?.bindAddresses ?? ['127.0.0.1', '::1'])
        .map((a) => a.trim())
        .filter((a) => isValidIPv4(a) || isValidIPv6(a)),
    ),
  );
  for (const addr of bindAddresses.length > 0 ? bindAddresses : ['127.0.0.1']) {
    lines.push(`  interface: ${addr}`);
  }
  lines.push('  interface-automatic: no');
  lines.push('  access-control: 127.0.0.0/8 allow');
  lines.push('  access-control: ::1/128 allow');
  const extraAccess = new Set<string>();
  if (headscale?.enabled) {
    extraAccess.add('100.64.0.0/10');
    extraAccess.add('fd7a:115c:a1e0::/48');
  }
  for (const rawCidr of options?.allowedSubnets ?? []) {
    const clean = rawCidr.trim();
    // Validate as a real CIDR and refuse default routes: a
    // misconfigured 0.0.0.0/0 must not become an open resolver.
    if (!isValidCIDR(clean)) continue;
    const prefix = Number.parseInt(clean.split('/')[1] ?? '', 10);
    if (!Number.isInteger(prefix) || prefix <= 0) continue;
    extraAccess.add(clean);
  }
  for (const cidr of extraAccess) {
    lines.push(`  access-control: ${cidr} allow`);
  }
  lines.push('');
  lines.push('  hide-identity: yes');
  lines.push('  hide-version: yes');
  lines.push('  harden-glue: yes');
  lines.push('  harden-dnssec-stripped: yes');
  lines.push('  tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"');
  if (dns.dnssec) {
    lines.push('  auto-trust-anchor-file: "/var/lib/unbound/root.key"');
  }
  if (Boolean(options?.logQueries ?? dns.logQueries)) {
    lines.push('  log-queries: yes');
    lines.push('  log-replies: yes');
    lines.push('  log-tag-queryreply: yes');
    lines.push('  use-syslog: yes');
  }
  lines.push('');

  // Host Overrides
  if (dns.hostOverrides.length > 0) {
    lines.push('  # Local Host Overrides');
    for (const override of dns.hostOverrides) {
      const safeHostname = override.hostname.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
      const safeDomain = override.domain.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
      const safeIp = override.ip.split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '');
      if (!safeHostname || !safeDomain || !safeIp) continue;
      const fqdn = `${safeHostname}.${safeDomain}.`;
      const recordType = safeIp.includes(':') ? 'IN AAAA' : 'IN A';
      lines.push(`  local-data: "${fqdn} ${recordType} ${safeIp}"`);
      // Also generate PTR reverse record if needed
      lines.push(`  local-data-ptr: "${safeIp} ${fqdn}"`);
    }
    lines.push('');
  }

  // Converged Workload Auto-DNS (KVM VMs, LXC Containers, K3s Ingresses)
  if (convergedRecords && convergedRecords.length > 0) {
    lines.push('  # Converged Compute & K3s Auto-Registered Split-Horizon DNS');
    const seenFqdn = new Set<string>();
    for (const rec of convergedRecords) {
      const safeFqdn = rec.fqdn.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '').replace(/\.+$/, '');
      const safeIp = rec.ip.split(/[\r\n]/)[0].trim().replace(/[^a-fA-F0-9:.]/g, '');
      if (!safeFqdn || !safeIp || seenFqdn.has(`${safeFqdn}:${safeIp}`)) continue;
      seenFqdn.add(`${safeFqdn}:${safeIp}`);
      const recordType = safeIp.includes(':') ? 'IN AAAA' : 'IN A';
      lines.push(`  local-data: "${safeFqdn}. ${recordType} ${safeIp}"`);
    }
    lines.push('');
  }

  // DNS Blocklist / RPZ (AdBlock & Malware Sinkholing)
  if (dns.blocklist && dns.blocklist.enabled) {
    const rawAction = (dns.blocklist.action || 'always_null').split(/[\r\n]/)[0].trim();
    const action = rawAction === 'always_nxdomain' ? 'always_nxdomain' : 'always_null';
    lines.push('  # AdBlock and Malware Domain Sinkholing');

    // Whitelisted domains are set to transparent so they are resolved normally
    for (const domain of dns.blocklist.whitelist) {
      const safeDomain = domain.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
      if (safeDomain) {
        lines.push(`  local-zone: "${safeDomain}." transparent`);
      }
    }

    // Blacklisted domains are sinkholed
    for (const domain of dns.blocklist.blacklist) {
      const safeDomain = domain.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
      if (safeDomain) {
        lines.push(`  local-zone: "${safeDomain}." ${action}`);
      }
    }
    lines.push('');
  }

  // Upstream Forwarding (DNS-over-TLS or standard)
  // Bughunt 2026-12-21 F5: never emit an empty forward-zone "." --
  // with zero valid upstreams Unbound would fail every lookup (or
  // fail to start). Omit the block so Unbound falls back to
  // recursion, and warn so the operator fixes the upstreams.
  const validDotUpstreams = dns.dotUpstreams.map(validateDotUpstream).filter(Boolean);
  const validPlainUpstreams = dns.dotUpstreams
    .map((upstream) => {
      const validated = validateDotUpstream(upstream);
      return validated ? validated.split('@')[0] : '';
    })
    .filter(Boolean);
  const forwardUpstreams = dns.dotEnabled ? validDotUpstreams : validPlainUpstreams;
  if (forwardUpstreams.length > 0) {
    lines.push('forward-zone:');
    lines.push('  name: "."');
    if (dns.dotEnabled) lines.push('  forward-tls-upstream: yes');
    for (const upstream of forwardUpstreams) {
      lines.push(`  forward-addr: ${upstream}`);
    }
  } else if (dns.dotUpstreams.length > 0) {
    warnings.push(
      `All ${dns.dotUpstreams.length} configured DNS upstream(s) are invalid; forward-zone omitted -- Unbound will recurse directly. Fix the upstream addresses.`,
    );
  }

  // dns-authority forwarding (slice 1.5): internal zones to BIND9's
  // side port. local-zone transparent keeps Unbound from answering
  // NXDOMAIN from its own local data for names under the zone;
  // do-not-query-localhost must be off or the forward target
  // (127.0.0.1) is never queried. If BIND is down these zones fail
  // closed (SERVFAIL) rather than leaking to upstream resolvers --
  // the daemon status surface makes that visible (slice 1.7).
  const authorityZones = (options?.authorityZones ?? [])
    .map((z) => z.split(/[\r\n]/)[0].trim().toLowerCase().replace(/\.+$/, ''))
    .filter((z) => /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(z) && z.includes('.'));
  if (authorityZones.length > 0) {
    const authorityPort =
      Number.isInteger(options?.authorityPort) &&
      (options!.authorityPort as number) >= 1 &&
      (options!.authorityPort as number) <= 65535
        ? options!.authorityPort
        : 5354;
    lines.push('');
    lines.push('# dns-authority (BIND9) internal zones');
    lines.push('server:');
    lines.push('  do-not-query-localhost: no');
    for (const zone of authorityZones) {
      lines.push(`  local-zone: "${zone}." transparent`);
      lines.push(`  domain-insecure: "${zone}."`);
    }
    for (const zone of authorityZones) {
      lines.push('forward-zone:');
      lines.push(`  name: "${zone}."`);
      lines.push(`  forward-addr: 127.0.0.1@${authorityPort}`);
      lines.push('  forward-first: no');
    }
  }

  // Headscale MagicDNS integration
  if (headscale?.enabled && headscale.magicDnsDomain) {
    const safeMagicDomain = headscale.magicDnsDomain.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
    if (safeMagicDomain) {
      lines.push('');
      lines.push('# Headscale MagicDNS Forwarding');
      lines.push('server:');
      lines.push('  do-not-query-localhost: no');
      lines.push(`  local-zone: "${safeMagicDomain}." transparent`);
      lines.push('forward-zone:');
      lines.push(`  name: "${safeMagicDomain}."`);
      lines.push('  forward-addr: 127.0.0.1@5353');
    }
  }

  return {
    unboundConfig: lines.join('\n') + '\n',
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

/**
 * Hunt #2 S5-13: a DoT upstream must be `IP[@port][#authname]` with a
 * real IP, a valid port and a hostname authname. Anything else (incl.
 * `#` comment-truncation shapes) is dropped, not character-stripped
 * into a different resolver.
 */
function validateDotUpstream(raw: string): string {
  const trimmed = raw.trim();
  const m = /^([^@#\s]+)(?:@(\d{1,5}))?(?:#([A-Za-z0-9.-]+))?$/.exec(trimmed);
  if (!m) return '';
  const ip = m[1]!;
  if (!isValidIPv4(ip) && !isValidIPv6(ip)) return '';
  if (m[2] !== undefined) {
    const port = Number.parseInt(m[2], 10);
    if (port < 1 || port > 65535) return '';
  }
  return trimmed;
}
