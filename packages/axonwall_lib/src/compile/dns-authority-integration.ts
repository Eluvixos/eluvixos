/**
 * dns-authority monorepo integration (capability program slices
 * 1.5-1.7, 4.14).
 *
 * The canonical BIND9 compiler lives in axonwall/plugins
 * (plugins/dns-authority/compile) and is consumed through the
 * `compile/dns-authority/` submodule symlink (Batch 1 pattern). This
 * module is the monorepo-side layer the plugin compiler deliberately
 * does not carry:
 *
 * - FreeIPA backend gating: enterprise DNS is FreeIPA's integrated
 *   BIND, so the host compiler must not also claim the zones as
 *   primary. With a secondary arrangement (4.14) host BIND
 *   secondaries the identity zone and keeps the dhcp. dynamic
 *   primary; without one it stays out entirely.
 * - Daemon mediation markers (1.7): the console compiler never sees
 *   the TSIG secret, so when dynamic zones exist without a valid
 *   secret it leaves marker-delimited blocks in named.conf that
 *   engine/dns_authority.go fills with the key + update-policy at
 *   apply time. Empty blocks are valid named.conf (DDNS fail-closed)
 *   until the daemon mediates.
 * - Mediated-records marker block in static zone files: the DKIM
 *   selector TXT value is daemon-generated, so the daemon fills the
 *   block at apply time (engine/dns_authority.go).
 * - The secret-free managed config the daemon mediates from, and the
 *   Kea D2 config builder.
 */
import type { DnsAuthorityConfig } from '../schemas/index.js';
import { identityDomainProblem } from '../schemas/index.js';
import {
  compileDnsAuthority as compileDnsAuthorityPlugin,
  DNS_AUTHORITY_DEFAULT_PORT,
  DNS_AUTHORITY_DYNAMIC_DIR,
  DNS_AUTHORITY_ZONE_DIR,
  type CompiledDnsAuthority as CompiledDnsAuthorityPlugin,
  type CompiledDnsFile,
} from './dns-authority/index.js';
import { normalizeZoneName, type DnsRecordDeclaration } from './records/index.js';

export { DNS_AUTHORITY_DEFAULT_PORT, DNS_AUTHORITY_DYNAMIC_DIR, DNS_AUTHORITY_ZONE_DIR };
export type { CompiledDnsFile, DnsRecordDeclaration };

export const DNS_AUTHORITY_MANAGED_CONFIG_PATH =
  '/etc/axonwall/managed/dns_authority_config.json';

/**
 * Daemon-mediated record block markers for static zone files. Some
 * record values only exist daemon-side at apply time (the DKIM
 * public key is daemon-generated, so the console compiler can never
 * render the selector TXT); the compiler leaves this marker block
 * and engine/dns_authority.go fills it from the mail-gateway managed
 * config + persisted public TXT, the same marker pattern as the
 * TSIG/update-policy blocks in named.conf. Empty block = nothing
 * mediated (DKIM disabled, key not yet provisioned, or the mail
 * domain is not a static zone here).
 */
export const MEDIATED_RECORDS_BEGIN = '; BEGIN axonwall mediated records (daemon-managed)';
export const MEDIATED_RECORDS_END = '; END axonwall mediated records';

export interface DnsAuthorityCompileOptions {
  /** Record declarations from other plugins (record-declaration contract). */
  declarations?: DnsRecordDeclaration[];
  /** Daemon-persisted TSIG secret (base64). Absent = dynamic update fail-closed. */
  tsigSecret?: string;
  /**
   * SOA serial for static zones. The daemon supplies a persisted,
   * monotonically increasing serial; the compiler is pure and cannot
   * invent one. Defaults to 1 with a warning.
   */
  serial?: number;
  /**
   * Host-BIND secondary arrangement for the FreeIPA identity zone
   * (slice 4.14), precompiled by compile/freeipa/dns-secondary.
   * Only consulted when backend is freeipa: named.conf then carries
   * ONLY the secondary + dhcp. escape-hatch stanzas (IPA BIND is
   * authoritative; host BIND secondaries it).
   */
  secondaryArrangement?: { namedConfSecondary: string; namedConfDhcpPrimary: string };
}

export interface CompiledDnsAuthority extends CompiledDnsAuthorityPlugin {
  reverseZones: string[];
  listenPort: number;
  tsigKeyName: string;
  dynamicSubdomain: string;
}

const TSIG_SECRET_RE = /^[A-Za-z0-9+/=]+$/;

function isReverseZone(zone: string): boolean {
  return zone.endsWith('.in-addr.arpa') || zone.endsWith('.ip6.arpa');
}

export function compileDnsAuthority(
  config?: DnsAuthorityConfig,
  opts: DnsAuthorityCompileOptions = {},
): CompiledDnsAuthority | null {
  if (!config || !config.enabled) return null;
  if (config.backend === 'freeipa' && !opts.secondaryArrangement) return null;
  if (config.backend === 'freeipa' && opts.secondaryArrangement) {
    const port =
      Number.isInteger(config.listenPort) && config.listenPort >= 1 && config.listenPort <= 65535
        ? config.listenPort
        : DNS_AUTHORITY_DEFAULT_PORT;
    const conf = [
      '// /etc/bind/named.conf - managed by Axonwall dns-authority plugin. Do not edit.',
      '// FreeIPA integrated BIND is authoritative for the identity zone;',
      '// host BIND is its secondary plus the dhcp. dynamic primary (4.14).',
      'options {',
      `\tlisten-on port ${port} { any; };`,
      `\tlisten-on-v6 port ${port} { any; };`,
      '\trecursion no;',
      '\tallow-recursion { none; };',
      '\tallow-query-cache { none; };',
      '\tallow-query { localhost; localnets; };',
      '\tdnssec-validation no;',
      '\tauth-nxdomain no;',
      '\tversion "none";',
      '\thostname "none";',
      `\tdirectory "${DNS_AUTHORITY_ZONE_DIR}";`,
      '};',
      '',
      opts.secondaryArrangement.namedConfSecondary,
      opts.secondaryArrangement.namedConfDhcpPrimary,
    ].join('\n');
    return {
      namedConf: conf,
      staticZoneFiles: [],
      seedZoneFiles: [],
      keaDdnsConf: null,
      warnings: [
        'dnsAuthority.backend freeipa with host-BIND secondary arrangement (4.14); AXFR/NOTIFY live behaviour spike-gated (D18)',
      ],
      staticZones: [],
      dynamicZones: [],
      reverseZones: [],
      listenPort: port,
      tsigKeyName: config.tsigKeyName ?? 'axonwall-ddns',
      dynamicSubdomain: config.dynamicSubdomain ?? 'dhcp',
    };
  }

  const compiled = compileDnsAuthorityPlugin(
    {
      enabled: config.enabled,
      listenPort: config.listenPort,
      zones: config.zones,
      dynamicSubdomain: config.dynamicSubdomain,
      reverseZones: config.reverseZones,
      tsigKeyName: config.tsigKeyName,
      allowQueryNetworks: config.allowQueryNetworks,
      secondaryServers: config.secondaryServers,
      defaultTtl: config.defaultTtl,
      soa: config.soa,
    },
    {
      declarations: opts.declarations,
      tsigSecret: opts.tsigSecret,
      serial: opts.serial,
    },
  );
  if (!compiled) return null;

  const tsigSecret =
    typeof opts.tsigSecret === 'string' &&
    TSIG_SECRET_RE.test(opts.tsigSecret) &&
    opts.tsigSecret.length >= 24
      ? opts.tsigSecret
      : null;

  let namedConf = compiled.namedConf;
  if (!tsigSecret && compiled.dynamicZones.length > 0) {
    // Daemon mediation markers (1.7), in the positions the daemon's
    // regexes expect: the tsig block right after the options block,
    // an update-policy block inside every dynamic zone stanza
    // (identified by its journal line; static stanzas have none).
    namedConf = namedConf.replace(
      '};\n\n',
      '};\n\n// BEGIN axonwall tsig (daemon-managed)\n// END axonwall tsig\n\n',
    );
    namedConf = namedConf.replace(
      /^(\tjournal "[^"]+";)$/gm,
      '$1\n\t// BEGIN axonwall update-policy (daemon-managed)\n\t// END axonwall update-policy',
    );
  }

  // Mediated-records marker block in static zone files only:
  // dynamic/reverse seeds are journal-owned and must never carry
  // daemon-rewritten content. Appended here (integration layer)
  // because the pinned plugin compiler does not emit it yet;
  // idempotent so the plugins pin bump that carries the marker in
  // the submodule compiler cannot double-emit.
  const staticZoneFiles = compiled.staticZoneFiles.map((file) =>
    file.content.includes(MEDIATED_RECORDS_BEGIN)
      ? file
      : {
          ...file,
          content:
            file.content.replace(/\n?$/, '\n') +
            MEDIATED_RECORDS_BEGIN +
            '\n' +
            MEDIATED_RECORDS_END +
            '\n',
        },
  );

  const reverseZones: string[] = [];
  for (const raw of config.reverseZones ?? []) {
    const zone = normalizeZoneName(String(raw));
    if (identityDomainProblem(zone)) continue;
    if (!reverseZones.includes(zone)) reverseZones.push(zone);
  }

  return {
    ...compiled,
    namedConf,
    staticZoneFiles,
    reverseZones,
    listenPort:
      Number.isInteger(config.listenPort) && config.listenPort >= 1 && config.listenPort <= 65535
        ? config.listenPort
        : DNS_AUTHORITY_DEFAULT_PORT,
    tsigKeyName: /^[a-z0-9-]+$/i.test(config.tsigKeyName ?? '')
      ? config.tsigKeyName
      : 'axonwall-ddns',
    dynamicSubdomain: (config.dynamicSubdomain ?? 'dhcp').trim().toLowerCase(),
  };
}

/**
 * Kea DHCP-DDNS (D2) config (slice 1.6): RFC 2136 updates to the BIND
 * dynamic subdomain + reverse zones, TSIG-signed. The secret arrives
 * from the daemon's persisted store; this function is never called
 * with a DesiredState value. Conflict policy: Kea's D2
 * `ddns-conflict-resolution-mode` is left at its default
 * (check-with-dhcid) -- lease hostnames are DHCID-protected, so a
 * second client cannot hijack another's name.
 */
export function compileKeaDdnsConf(opts: {
  dynamicZones: string[];
  reverseZones: string[];
  tsigKeyName: string;
  tsigSecret: string;
  listenPort: number;
}): string {
  const ddnsDomain = (name: string) => ({
    name: `${name}.`,
    'key-name': opts.tsigKeyName,
    'dns-servers': [{ 'ip-address': '127.0.0.1', port: opts.listenPort }],
  });
  return (
    JSON.stringify(
      {
        DhcpDdns: {
          'ip-address': '127.0.0.1',
          port: 53001,
          'dns-server-timeout': 500,
          'ncr-protocol': 'UDP',
          'ncr-format': 'JSON',
          'tsig-keys': [
            { name: opts.tsigKeyName, algorithm: 'HMAC-SHA256', secret: opts.tsigSecret },
          ],
          'forward-ddns': {
            'ddns-domains': opts.dynamicZones.filter((z) => !isReverseZone(z)).map(ddnsDomain),
          },
          'reverse-ddns': {
            'ddns-domains': opts.dynamicZones.filter(isReverseZone).map(ddnsDomain),
          },
        },
      },
      null,
      2,
    ) + '\n'
  );
}

/**
 * Secret-free managed config for the daemon: everything
 * engine/dns_authority.go needs to mediate TSIG/seed/serial and to
 * report status, with no secret values (key name only).
 */
export function dnsAuthorityManagedConfig(
  config: DnsAuthorityConfig,
  compiled: CompiledDnsAuthority,
): Record<string, unknown> {
  return {
    enabled: true,
    backend: config.backend,
    listenPort: compiled.listenPort,
    // TTL for daemon-mediated records (DKIM selector TXT).
    defaultTtl: Math.min(86400, Math.max(60, config.defaultTtl || 3600)),
    staticZones: compiled.staticZones,
    dynamicZones: compiled.dynamicZones,
    reverseZones: compiled.reverseZones,
    dynamicSubdomain: compiled.dynamicSubdomain,
    tsigKeyName: compiled.tsigKeyName,
    secondaryServers: config.secondaryServers ?? [],
  };
}
