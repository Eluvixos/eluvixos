import type { DesiredState } from '../../schemas/index.js';
import { freeIpaDomain, resolveFreeIpaConfig } from './index.js';

// DNS secondary arrangement (capability program Phase 4, slice
// 4.14).
//
// When FreeIPA integrated BIND is authoritative for the identity
// zone, host BIND runs as a SECONDARY of that zone (AXFR/NOTIFY
// from the IPA primaries) so identity names keep resolving if the
// cluster is down, and Unbound forwards the zone to the IPA
// primaries with the host secondary as fallback. Rollback flips
// the Unbound forward back to host BIND primary (the pre-cutover
// arrangement) -- one compile flag, no zone surgery.
//
// Kea escape hatch: the dynamic `dhcp.` subdomain NEVER moves to
// IPA. Lease registrations stay on host BIND with the static
// daemon-persisted TSIG key (Kea D2 cannot do GSS-TSIG), so the
// arrangement always keeps `dhcp.<domain>` a host-BIND primary
// dynamic zone and forwards that subdomain to host BIND even while
// the identity zone forwards to IPA.
//
// TSIG for AXFR is optional and daemon-mediated: only the key NAME
// appears here; the secret never enters DesiredState or this
// compiler. Live AXFR/NOTIFY against IPA BIND is spike-gated (D18).

export interface DnsSecondaryArrangement {
  enabled: boolean;
  zone: string;
  primaries: string[];
  /** named.conf stanza: host BIND secondary of the IPA zone. */
  namedConfSecondary: string;
  /** named.conf stanza: dhcp. dynamic primary escape hatch. */
  namedConfDhcpPrimary: string;
  /** Unbound forward-zone for the identity zone (IPA primary). */
  unboundForward: string;
  /** Unbound forward-zone rollback (host BIND primary). */
  unboundForwardRollback: string;
  warnings: string[];
  spikeGated: true;
}

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;

export function compileDnsSecondaryArrangement(
  state?: Partial<DesiredState> | null,
  opts: { hostBindPort?: number; dynamicSubdomain?: string } = {},
): DnsSecondaryArrangement {
  const config = resolveFreeIpaConfig(state);
  const zone = freeIpaDomain(state);
  const hostBindPort = opts.hostBindPort ?? state?.dnsAuthority?.listenPort ?? 5354;
  const dynamicLabel = (opts.dynamicSubdomain ?? state?.dnsAuthority?.dynamicSubdomain ?? 'dhcp')
    .trim()
    .toLowerCase();
  const warnings: string[] = [];
  const primaries = (config.dnsSecondary.primaryServers ?? []).filter(
    (ip) => IPV4_RE.test(ip) || IPV6_RE.test(ip),
  );
  for (const ip of config.dnsSecondary.primaryServers ?? []) {
    if (!primaries.includes(ip)) {
      warnings.push(`dnsSecondary primary ${JSON.stringify(ip)} is not an IP address; ignored`);
    }
  }
  const enabled = Boolean(config.enabled && config.dnsSecondary.enabled && zone && primaries.length > 0);
  if (config.dnsSecondary.enabled && !enabled) {
    warnings.push(
      'freeipa.dnsSecondary.enabled but the arrangement is incomplete (freeipa enabled, identity domain, and at least one primary IP required); no secondary emitted',
    );
  }
  if (!enabled) {
    return {
      enabled: false,
      zone,
      primaries,
      namedConfSecondary: '',
      namedConfDhcpPrimary: '',
      unboundForward: '',
      unboundForwardRollback: '',
      warnings,
      spikeGated: true,
    };
  }

  const tsigKeyName = config.dnsSecondary.tsigKeyName;
  const primariesList = primaries
    .map((ip) => (tsigKeyName ? `${ip} key "${tsigKeyName}"` : ip))
    .join('; ');
  const namedConfSecondary = [
    `// Host BIND secondary of the FreeIPA identity zone (4.14).`,
    `// AXFR/NOTIFY from IPA primaries; live transfer spike-gated (D18).`,
    `zone "${zone}" {`,
    '\ttype secondary;',
    `\tprimaries { ${primariesList}; };`,
    `\tfile "/var/lib/bind/axonwall/secondary/db.${zone}";`,
    `\tallow-notify { ${primaries.map((ip) => `${ip};`).join(' ')} };`,
    '\tallow-query { localhost; localnets; };',
    '\tallow-transfer { none; };',
    '};',
    '',
  ].join('\n');

  const dhcpZone = dynamicLabel ? `${dynamicLabel}.${zone}` : '';
  const namedConfDhcpPrimary = dhcpZone
    ? [
        `// Kea escape hatch (4.14): ${dhcpZone} stays a host-BIND primary`,
        `// dynamic zone with static TSIG; it never moves to IPA (Kea D2`,
        `// cannot do GSS-TSIG). Daemon mediates the update-policy key.`,
        `zone "${dhcpZone}" {`,
        '\ttype primary;',
        `\tfile "/var/lib/bind/axonwall/dynamic/db.${dhcpZone}";`,
        `\tjournal "/var/lib/bind/axonwall/dynamic/db.${dhcpZone}.jnl";`,
        '\t// BEGIN axonwall update-policy (daemon-managed)',
        '\t// END axonwall update-policy',
        '\tallow-query { localhost; localnets; };',
        '\tallow-transfer { none; };',
        '};',
        '',
      ].join('\n')
    : '';

  const forwardZone = (name: string, addrs: string[]) =>
    [
      'forward-zone:',
      `    name: "${name}"`,
      ...addrs.map((a) => `    forward-addr: ${a}`),
      '    forward-first: no',
      '',
    ].join('\n');

  // Identity zone forwards to IPA primaries (port 53), falling back
  // to the host secondary on the BIND side port. The dhcp.
  // subdomain always forwards to host BIND.
  const unboundForward =
    forwardZone(zone, [
      ...primaries,
      `127.0.0.1@${hostBindPort}`,
    ]) + (dhcpZone ? forwardZone(dhcpZone, [`127.0.0.1@${hostBindPort}`]) : '');

  // Rollback: identity zone forwards to host BIND primary again;
  // dhcp. unchanged. Flip = recompile with this block instead.
  const unboundForwardRollback =
    forwardZone(zone, [`127.0.0.1@${hostBindPort}`]) +
    (dhcpZone ? forwardZone(dhcpZone, [`127.0.0.1@${hostBindPort}`]) : '');

  if (!tsigKeyName) {
    warnings.push(
      'dnsSecondary AXFR is unauthenticated (no TSIG key name); set freeipa.dnsSecondary.tsigKeyName for signed transfers (secret is daemon-mediated)',
    );
  }
  warnings.push(
    'DNS secondary arrangement is spike-gated (D18): live AXFR/NOTIFY against FreeIPA integrated BIND is unverified.',
  );

  return {
    enabled,
    zone,
    primaries,
    namedConfSecondary,
    namedConfDhcpPrimary,
    unboundForward,
    unboundForwardRollback,
    warnings,
    spikeGated: true,
  };
}
