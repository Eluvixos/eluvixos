import type { DnsConfig, HeadscaleConfig } from '../../schemas/index.js';
export * from './sinkhole.js';

export interface UnboundCompileResult {
  unboundConfig: string;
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

  lines.push('# Axonwall Unbound DNS Configuration');
  lines.push('# Generated automatically by @axonwall/lib');
  lines.push('');
  lines.push('server:');
  lines.push(`  port: ${dns.listenPort}`);
  lines.push('  interface: 0.0.0.0');
  lines.push('  interface: ::0');
  lines.push('  interface-automatic: yes');
  lines.push('  access-control: 127.0.0.0/8 allow');
  lines.push('  access-control: 10.0.0.0/8 allow');
  lines.push('  access-control: 172.16.0.0/12 allow');
  lines.push('  access-control: 192.168.0.0/16 allow');
  lines.push('  access-control: fc00::/7 allow');
  lines.push('  access-control: fe80::/10 allow');
  const extraAccess = new Set<string>();
  if (headscale?.enabled) {
    extraAccess.add('100.64.0.0/10');
    extraAccess.add('fd7a:115c:a1e0::/48');
  }
  for (const rawCidr of options?.allowedSubnets ?? []) {
    const clean = rawCidr.replace(/[^0-9a-fA-F.:/]/g, '').trim();
    if (clean.includes('/')) extraAccess.add(clean);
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
  if (dns.dotEnabled && dns.dotUpstreams.length > 0) {
    lines.push('forward-zone:');
    lines.push('  name: "."');
    lines.push('  forward-tls-upstream: yes');
    for (const upstream of dns.dotUpstreams) {
      const safeUpstream = upstream.split(/[\r\n]/)[0].trim().replace(/[\r\n\s"';]/g, '');
      if (safeUpstream) {
        lines.push(`  forward-addr: ${safeUpstream}`);
      }
    }
  } else if (dns.dotUpstreams.length > 0) {
    lines.push('forward-zone:');
    lines.push('  name: "."');
    for (const upstream of dns.dotUpstreams) {
      const plain = upstream.split(/[\r\n]/)[0].split('@')[0].trim().replace(/[\r\n\s"';]/g, '');
      if (plain) {
        lines.push(`  forward-addr: ${plain}`);
      }
    }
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
  };
}
