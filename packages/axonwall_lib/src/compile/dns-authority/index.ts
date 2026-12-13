/**
 * dns-authority compiler integration (capability program slices
 * 1.5-1.6, design D9).
 *
 * Shape: BIND9 serves authoritative zones on a side port (5354 by
 * default); Unbound stays the client-facing resolver and
 * forwards/stubs internal zones here (compiled in the Unbound
 * compiler). Static zones are regenerated from DesiredState plus
 * record declarations contributed by other plugins (slice 1.3
 * collector); the dynamic subdomain and reverse zones are journalled
 * by BIND and are NEVER regenerated -- this compiler only emits seed
 * content for them, which the daemon writes if (and only if) the file
 * does not exist yet. Regenerating a dynamic zone file would destroy
 * DHCP-registered names.
 *
 * Secrets: the TSIG secret is daemon-generated and persisted; it is
 * passed in via compile options, never read from DesiredState, and
 * never defaulted. Without it, dynamic update is fail-closed: no
 * update-policy is emitted and no Kea D2 config is produced. The
 * console-side hook therefore emits the secret-free subset plus a
 * managed config; the daemon (engine/dns_authority.go) mediates the
 * secret, the seed files, and the SOA serial at apply time.
 *
 * Boundary: the canonical compiler lives in axonwall/plugins
 * (plugins/dns-authority/compile). The submodule pin predates it, so
 * this monorepo copy implements the same contract (same config shape,
 * output paths, named.conf shape, warnings) on top of the slice 1.3
 * collector; at the pin bump it is replaced by the submodule symlink
 * (Batch 1 pattern) and this file is deleted.
 */
import type { DnsAuthorityConfig } from '../../schemas/index.js';
import { identityDomainProblem } from '../../schemas/index.js';
import {
  collectRecordDeclarations,
  normalizeZoneName,
  renderZoneRecords,
  type DnsRecordDeclaration,
} from '../records/index.js';

export const DNS_AUTHORITY_DEFAULT_PORT = 5354;
export const DNS_AUTHORITY_ZONE_DIR = '/var/lib/bind/axonwall/zones';
export const DNS_AUTHORITY_DYNAMIC_DIR = '/var/lib/bind/axonwall/dynamic';
export const DNS_AUTHORITY_MANAGED_CONFIG_PATH =
  '/etc/axonwall/managed/dns_authority_config.json';

export type { DnsRecordDeclaration };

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
   * When backend is freeipa and this is present, named.conf carries
   * ONLY the secondary + dhcp. escape-hatch stanzas (IPA BIND is
   * authoritative; host BIND secondaries it). With backend bind9
   * the stanzas append to the normal primary config.
   */
  secondaryArrangement?: { namedConfSecondary: string; namedConfDhcpPrimary: string };
}

export interface CompiledDnsFile {
  path: string;
  content: string;
}

export interface CompiledDnsAuthority {
  namedConf: string;
  /** Regenerated on every compile: static zone files. */
  staticZoneFiles: CompiledDnsFile[];
  /**
   * Seed content for dynamic/reverse zones. The daemon writes these
   * ONLY when the target file does not exist; BIND's journal owns the
   * zone from then on. Never overwrite.
   */
  seedZoneFiles: CompiledDnsFile[];
  /** Kea DHCP-DDNS (D2) config, or null when DDNS is fail-closed/disabled. */
  keaDdnsConf: string | null;
  warnings: string[];
  staticZones: string[];
  dynamicZones: string[];
  reverseZones: string[];
  listenPort: number;
  tsigKeyName: string;
  dynamicSubdomain: string;
}

function isReverseZone(zone: string): boolean {
  return zone.endsWith('.in-addr.arpa') || zone.endsWith('.ip6.arpa');
}

const LABEL_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;
const CIDR_RE = /^[0-9a-fA-F.:]+\/\d{1,3}$/;
const TSIG_SECRET_RE = /^[A-Za-z0-9+/=]+$/;

function isHostname(value: string): boolean {
  const name = normalizeZoneName(value);
  return name.length > 0 && name.split('.').every((l) => LABEL_RE.test(l) || l === '*');
}

function renderZoneFile(
  zone: string,
  recordsText: string,
  hasApexNs: boolean,
  serial: number,
  defaultTtl: number,
  soa: DnsAuthorityConfig['soa'],
  seed: boolean,
): string {
  const mname =
    soa?.mname && isHostname(soa.mname) ? `${normalizeZoneName(soa.mname)}.` : `ns1.${zone}.`;
  const rname =
    soa?.rname && isHostname(soa.rname)
      ? `${normalizeZoneName(soa.rname)}.`
      : `hostmaster.${zone}.`;
  const lines = [
    seed
      ? `; Zone ${zone} - seeded by Axonwall dns-authority plugin; BIND journal owns this zone. Do not edit or regenerate.`
      : `; Zone ${zone} - managed by Axonwall dns-authority plugin. Do not edit.`,
    `$ORIGIN ${zone}.`,
    `$TTL ${defaultTtl}`,
    `@ IN SOA ${mname} ${rname} ( ${serial} ${soa?.refresh ?? 3600} ${soa?.retry ?? 600} ${soa?.expire ?? 604800} ${soa?.minimum ?? 300} )`,
  ];
  if (!hasApexNs) lines.push(`@ ${defaultTtl} IN NS ${mname}`);
  if (recordsText) lines.push(recordsText.replace(/\n$/, ''));
  return lines.join('\n') + '\n';
}

export function compileDnsAuthority(
  config?: DnsAuthorityConfig,
  opts: DnsAuthorityCompileOptions = {},
): CompiledDnsAuthority | null {
  if (!config || !config.enabled) return null;
  // Enterprise DNS is FreeIPA's integrated BIND; the host compiler
  // must not also claim the zones as primary. With a secondary
  // arrangement (4.14) host BIND secondaries the identity zone and
  // keeps the dhcp. dynamic primary; without one it stays out.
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
  const warnings: string[] = [];
  const port =
    Number.isInteger(config.listenPort) && config.listenPort >= 1 && config.listenPort <= 65535
      ? config.listenPort
      : DNS_AUTHORITY_DEFAULT_PORT;
  const defaultTtl = Math.min(86400, Math.max(60, config.defaultTtl || 3600));
  const serial = Number.isInteger(opts.serial) && (opts.serial as number) > 0 ? (opts.serial as number) : 1;
  if (serial === 1 && opts.serial === undefined) {
    warnings.push('SOA serial defaulted to 1; the daemon must supply a persisted, increasing serial');
  }
  const keyName = /^[a-z0-9-]+$/i.test(config.tsigKeyName ?? '')
    ? config.tsigKeyName
    : 'axonwall-ddns';
  const tsigSecret =
    typeof opts.tsigSecret === 'string' &&
    TSIG_SECRET_RE.test(opts.tsigSecret) &&
    opts.tsigSecret.length >= 24
      ? opts.tsigSecret
      : null;
  if (opts.tsigSecret !== undefined && tsigSecret === null) {
    warnings.push(
      'TSIG secret supplied by the daemon is not valid base64 of sufficient length; dynamic update is fail-closed',
    );
  }

  // Static zones (naming policy enforced here as well as in
  // DesiredState validation: the compiler is the last gate before
  // named.conf).
  const staticZones: string[] = [];
  const zoneDeclarations: DnsRecordDeclaration[] = [];
  for (const zoneCfg of config.zones ?? []) {
    const zone = normalizeZoneName(String(zoneCfg.name ?? ''));
    const problem = identityDomainProblem(zone);
    if (problem) {
      warnings.push(`zone ${JSON.stringify(zoneCfg.name)} rejected: ${problem}`);
      continue;
    }
    if (staticZones.includes(zone)) {
      warnings.push(`zone ${zone} declared twice; keeping the first declaration`);
      continue;
    }
    staticZones.push(zone);
    // Operator zone content enters the collector first, owned by
    // dns-authority, so N9 first-wins gives it precedence over
    // plugin declarations for the same name+type.
    for (const rec of zoneCfg.records ?? []) {
      zoneDeclarations.push({ ...rec, zone, owner: rec.owner ?? 'dns-authority' });
    }
  }

  const collected = collectRecordDeclarations(
    [...zoneDeclarations, ...(opts.declarations ?? [])],
    staticZones,
    defaultTtl,
  );
  warnings.push(...collected.warnings);

  // Dynamic zones: subdomain under every static zone + reverse zones.
  const dynamicZones: string[] = [];
  const reverseZones: string[] = [];
  const dynamicLabel = (config.dynamicSubdomain ?? 'dhcp').trim().toLowerCase();
  if (dynamicLabel) {
    if (!LABEL_RE.test(dynamicLabel)) {
      warnings.push(
        `dynamicSubdomain ${JSON.stringify(config.dynamicSubdomain)} is not a valid label; dynamic subdomain disabled`,
      );
    } else if (staticZones.length === 0) {
      warnings.push('dynamic subdomain requested but no static zone is configured; dynamic subdomain disabled');
    } else {
      for (const zone of staticZones) dynamicZones.push(`${dynamicLabel}.${zone}`);
    }
  }
  for (const raw of config.reverseZones ?? []) {
    const zone = normalizeZoneName(String(raw));
    const problem = identityDomainProblem(zone);
    if (problem) {
      warnings.push(`reverse zone ${JSON.stringify(raw)} rejected: ${problem}`);
      continue;
    }
    if (!reverseZones.includes(zone)) reverseZones.push(zone);
    if (!dynamicZones.includes(zone)) dynamicZones.push(zone);
  }

  const secondaries = (config.secondaryServers ?? []).filter(
    (ip) => IPV4_RE.test(ip) || IPV6_RE.test(ip),
  );
  for (const ip of config.secondaryServers ?? []) {
    if (!secondaries.includes(ip)) {
      warnings.push(`secondary server ${JSON.stringify(ip)} is not an IP address; ignored`);
    }
  }
  const allowQuery = (config.allowQueryNetworks ?? []).filter(
    (n) => CIDR_RE.test(n) || IPV4_RE.test(n),
  );
  for (const n of config.allowQueryNetworks ?? []) {
    if (!allowQuery.includes(n)) {
      warnings.push(`allowQueryNetworks entry ${JSON.stringify(n)} is not a CIDR/IP; ignored`);
    }
  }

  const ddnsEnabled = dynamicZones.length > 0 && tsigSecret !== null;
  if (dynamicZones.length > 0 && tsigSecret === null) {
    warnings.push(
      'dynamic zones configured but no daemon-persisted TSIG secret was supplied; RFC 2136 update is fail-closed (no update-policy, no Kea D2 config)',
    );
  }

  const allowTransfer =
    secondaries.length > 0
      ? `allow-transfer { ${tsigSecret ? `key "${keyName}"; ` : ''}${secondaries.map((ip) => `${ip};`).join(' ')} };`
      : 'allow-transfer { none; };';
  const notifyLines =
    secondaries.length > 0
      ? ['notify explicit;', `also-notify { ${secondaries.map((ip) => `${ip};`).join(' ')} };`]
      : ['notify no;'];

  const conf: string[] = [
    '// /etc/bind/named.conf - managed by Axonwall dns-authority plugin. Do not edit.',
    '// Authoritative-only: recursion is refused; Unbound is the client-facing resolver',
    `// and forwards internal zones to this side port (${port}).`,
    'options {',
    `\tlisten-on port ${port} { any; };`,
    `\tlisten-on-v6 port ${port} { any; };`,
    '\trecursion no;',
    '\tallow-recursion { none; };',
    '\tallow-query-cache { none; };',
    `\tallow-query { localhost; localnets; ${allowQuery.map((n) => `${n};`).join(' ')} };`,
    '\tdnssec-validation no;',
    '\tauth-nxdomain no;',
    '\tversion "none";',
    '\thostname "none";',
    `\tdirectory "${DNS_AUTHORITY_ZONE_DIR}";`,
    '};',
    '',
  ];
  if (tsigSecret) {
    conf.push(`key "${keyName}" {`, '\talgorithm hmac-sha256;', `\tsecret "${tsigSecret}";`, '};', '');
  } else if (dynamicZones.length > 0) {
    // Daemon mediation markers (slice 1.7): the console compiler
    // never sees the TSIG secret, so it leaves marker-delimited
    // blocks the daemon fills with the key + update-policy at apply
    // time. Empty blocks are valid named.conf (DDNS fail-closed)
    // until the daemon mediates.
    conf.push('// BEGIN axonwall tsig (daemon-managed)', '// END axonwall tsig', '');
  }

  const staticZoneFiles: CompiledDnsFile[] = [];
  for (const zone of staticZones) {
    const records = collected.byZone.get(zone) ?? [];
    const path = `${DNS_AUTHORITY_ZONE_DIR}/db.${zone}`;
    staticZoneFiles.push({
      path,
      content: renderZoneFile(
        zone,
        renderZoneRecords(records),
        records.some((r) => r.name === '@' && r.type === 'NS'),
        serial,
        defaultTtl,
        config.soa,
        false,
      ),
    });
    conf.push(
      `zone "${zone}" {`,
      '\ttype primary;',
      `\tfile "${path}";`,
      `\t${allowTransfer}`,
      ...notifyLines.map((l) => `\t${l}`),
      '};',
      '',
    );
  }

  const seedZoneFiles: CompiledDnsFile[] = [];
  for (const zone of dynamicZones) {
    const path = `${DNS_AUTHORITY_DYNAMIC_DIR}/db.${zone}`;
    seedZoneFiles.push({
      path,
      content: renderZoneFile(zone, '', false, 1, 300, config.soa, true),
    });
    conf.push(
      `zone "${zone}" {`,
      '\ttype primary;',
      `\tfile "${path}";`,
      `\tjournal "${path}.jnl";`,
      ...(ddnsEnabled
        ? [`\tupdate-policy { grant "${keyName}" zonesub ANY; };`]
        : [
            '\t// BEGIN axonwall update-policy (daemon-managed)',
            '\t// END axonwall update-policy',
          ]),
      `\t${allowTransfer}`,
      ...notifyLines.map((l) => `\t${l}`),
      '};',
      '',
    );
  }

  let keaDdnsConf: string | null = null;
  if (ddnsEnabled && tsigSecret) {
    keaDdnsConf = compileKeaDdnsConf({
      dynamicZones,
      reverseZones,
      tsigKeyName: keyName,
      tsigSecret,
      listenPort: port,
    });
  }

  return {
    namedConf: conf.join('\n'),
    staticZoneFiles,
    seedZoneFiles,
    keaDdnsConf,
    warnings,
    staticZones,
    dynamicZones,
    reverseZones,
    listenPort: port,
    tsigKeyName: keyName,
    dynamicSubdomain: dynamicLabel,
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
    staticZones: compiled.staticZones,
    dynamicZones: compiled.dynamicZones,
    reverseZones: compiled.reverseZones,
    dynamicSubdomain: compiled.dynamicSubdomain,
    tsigKeyName: compiled.tsigKeyName,
    secondaryServers: config.secondaryServers ?? [],
  };
}
