/**
 * Record-declaration mechanism (capability program slice 1.3, design
 * §1.4).
 *
 * Plugins declare the DNS records they own (mail MX/SPF/DKIM/DMARC,
 * Kerberos/LDAP SRV, ipa-ca, ...) instead of hand-rolling record
 * management per DNS backend. The collector validates declarations,
 * routes them to their zone, and hands the accepted set to whichever
 * DNS backend renderer is active: the lightweight BIND9 zone
 * generation today, FreeIPA `ipa dnsrecord-*`/LDIF in the enterprise
 * tier. Ownership is per-capability (`owner`), so a backend takeover
 * re-renders the same declarations into the new backend.
 *
 * The declaration shape is the contract the axonwall/plugins
 * dns-authority and mail-gateway compilers already speak
 * (`DnsRecordDeclaration` / `MailRecordDeclaration` there): zone
 * optional (inferred by longest suffix match), name relative to the
 * zone ('@' for the apex) or an FQDN inside it, MX/SRV priority either
 * embedded in `value` or in `priority`.
 *
 * Conflict policy (program decision N9, reconciled with the plugins
 * implementation): FIRST-WINS + WARNING. Two owners declaring the same
 * name+type with different values never silently overwrite each
 * other -- the first declaration stands and the clash is surfaced as
 * a compiler warning. Identical re-declarations dedupe. CNAME
 * exclusivity is enforced the same way. Invalid declarations are
 * rejected with warnings, never rendered: a declaration is
 * plugin-supplied input to a zone file, so value validation here is
 * the injection fence (semicolons are zone-file comments outside
 * quoted TXT strings, newlines are record injection everywhere).
 */

export interface DnsRecordDeclaration {
  /** Zone the record belongs to; inferred by suffix match when omitted. */
  zone?: string;
  /** Record name relative to the zone ('@' for the apex), or an FQDN inside the zone. */
  name: string;
  type: string;
  value: string;
  ttl?: number;
  /** Capability/plugin that owns the record. */
  owner?: string;
  /** MX/SRV priority when not embedded in `value`. */
  priority?: number;
}

export interface AcceptedRecord {
  zone: string;
  /** Name relative to the zone ('@' for the apex). */
  name: string;
  type: string;
  /** Rendered zone-file rdata. */
  rendered: string;
  ttl: number;
  owner: string;
  declaration: DnsRecordDeclaration;
}

export interface CollectedRecords {
  /** Accepted records grouped by zone, sorted for deterministic rendering. */
  byZone: Map<string, AcceptedRecord[]>;
  warnings: string[];
}

export const RECORD_TYPES = new Set([
  'A',
  'AAAA',
  'CNAME',
  'MX',
  'NS',
  'PTR',
  'SRV',
  'TXT',
  'CAA',
]);

const LABEL_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;

export function normalizeZoneName(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, '');
}

function isHostname(value: string): boolean {
  const name = normalizeZoneName(value);
  return name.length > 0 && name.split('.').every((l) => LABEL_RE.test(l) || l === '*');
}

export function clampRecordTtl(ttl: number | undefined, fallback: number): number {
  if (!Number.isInteger(ttl)) return fallback;
  return Math.min(86400, Math.max(60, ttl as number));
}

/** Render one record value, or null when the value is invalid/injection-shaped. */
export function renderRecordValue(rec: DnsRecordDeclaration): string | null {
  const value = String(rec.value ?? '').trim();
  if (!value || /[\r\n\x00]/.test(value)) return null;
  if (rec.type.toUpperCase() !== 'TXT' && value.includes(';')) return null;
  switch (rec.type.toUpperCase()) {
    case 'A':
      return IPV4_RE.test(value) && value.split('.').every((o) => Number(o) <= 255)
        ? value
        : null;
    case 'AAAA':
      return IPV6_RE.test(value) && value.includes(':') ? value : null;
    case 'CNAME':
    case 'NS':
    case 'PTR':
      return isHostname(value) ? `${normalizeZoneName(value)}.` : null;
    case 'MX': {
      const embedded = value.match(/^(\d{1,5})\s+(\S+)$/);
      const priority = embedded ? Number(embedded[1]) : rec.priority;
      const host = embedded ? embedded[2] : value;
      if (!Number.isInteger(priority) || (priority as number) < 0 || (priority as number) > 65535) {
        return null;
      }
      return isHostname(host) ? `${priority} ${normalizeZoneName(host)}.` : null;
    }
    case 'SRV': {
      const parts = value.split(/\s+/);
      if (parts.length !== 4) return null;
      const [prio, weight, port, target] = parts;
      if (![prio, weight, port].every((n) => /^\d{1,5}$/.test(n) && Number(n) <= 65535)) {
        return null;
      }
      if (target !== '.' && !isHostname(target)) return null;
      return `${prio} ${weight} ${port} ${target === '.' ? '.' : `${normalizeZoneName(target)}.`}`;
    }
    case 'TXT': {
      const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      const chunks: string[] = [];
      for (let i = 0; i < escaped.length; i += 200) {
        chunks.push(`"${escaped.slice(i, i + 200)}"`);
      }
      return chunks.length > 1 ? `( ${chunks.join(' ')} )` : chunks[0];
    }
    case 'CAA': {
      const m = value.match(/^(\d{1,3})\s+(issue|issuewild|iodef)\s+"([^"]*)"$/);
      return m ? value : null;
    }
    default:
      return null;
  }
}

function relativizeName(name: string, zone: string): string | null {
  const n = name.trim().toLowerCase().replace(/\.$/, '');
  if (!n) return null;
  if (n === '@' || n === zone) return '@';
  if (n.endsWith(`.${zone}`)) return n.slice(0, -(zone.length + 1));
  return n;
}

function isValidRecordName(name: string): boolean {
  if (name === '@') return true;
  const labels = name.split('.');
  return labels.every(
    (l, i) => (l === '*' && i === 0) || LABEL_RE.test(l) || /^_[a-z0-9-]+$/.test(l),
  );
}

/**
 * Collect declarations into per-zone accepted sets.
 *
 * `zones` is the configured static zone list: a declaration whose zone
 * (declared or inferred) is not configured is dropped with a warning
 * -- the active backend only publishes into zones it serves. Static
 * zone records from DesiredState enter as declarations owned by
 * 'dns-authority' ahead of plugin declarations, so first-wins gives
 * the operator's explicit zone content precedence.
 */
export function collectRecordDeclarations(
  declarations: DnsRecordDeclaration[],
  zones: string[],
  defaultTtl = 3600,
): CollectedRecords {
  const warnings: string[] = [];
  const configured = zones.map(normalizeZoneName);
  const byZone = new Map<string, AcceptedRecord[]>();
  const seen = new Map<string, AcceptedRecord>();
  for (const zone of configured) byZone.set(zone, []);

  for (const decl of declarations) {
    const owner = decl.owner ?? 'unknown';
    let zone = decl.zone ? normalizeZoneName(decl.zone) : null;
    if (!zone) {
      const fqdn = normalizeZoneName(String(decl.name ?? ''));
      zone =
        configured
          .filter((z) => fqdn === z || fqdn.endsWith(`.${z}`))
          .sort((a, b) => b.length - a.length)[0] ?? null;
    }
    if (!zone || !byZone.has(zone)) {
      warnings.push(
        `record declaration ${decl.name} ${decl.type} from ${owner} has no matching static zone; dropped`,
      );
      continue;
    }
    const type = String(decl.type ?? '').toUpperCase();
    if (!RECORD_TYPES.has(type)) {
      warnings.push(`zone ${zone}: record ${decl.name} ${type} from ${owner} rejected (unsupported type)`);
      continue;
    }
    const name = relativizeName(String(decl.name ?? ''), zone);
    if (!name || !isValidRecordName(name)) {
      warnings.push(`zone ${zone}: record name ${JSON.stringify(decl.name)} from ${owner} rejected`);
      continue;
    }
    const rendered = renderRecordValue({ ...decl, type });
    if (rendered === null) {
      warnings.push(`zone ${zone}: record ${name} ${type} from ${owner} rejected (invalid value)`);
      continue;
    }
    const accepted = byZone.get(zone)!;
    const key = `${zone} ${name} ${type}`;
    const prior = seen.get(key);
    if (prior && prior.owner !== owner && prior.rendered !== rendered) {
      // N9 first-wins: never silently overwrite another capability's
      // record; keep the first declaration and surface the clash.
      warnings.push(
        `zone ${zone}: record ${name} ${type} declared by both ${prior.owner} and ${owner} with different values; keeping ${prior.owner}'s`,
      );
      continue;
    }
    if (type === 'CNAME' && accepted.some((a) => a.name === name && a.type !== 'CNAME')) {
      warnings.push(`zone ${zone}: CNAME ${name} from ${owner} rejected (other records exist at that name)`);
      continue;
    }
    if (type !== 'CNAME' && accepted.some((a) => a.name === name && a.type === 'CNAME')) {
      warnings.push(`zone ${zone}: record ${name} ${type} from ${owner} rejected (CNAME exists at that name)`);
      continue;
    }
    const entry: AcceptedRecord = {
      zone,
      name,
      type,
      rendered,
      ttl: clampRecordTtl(decl.ttl, defaultTtl),
      owner,
      declaration: decl,
    };
    if (!prior) seen.set(key, entry);
    if (!accepted.some((a) => a.name === name && a.type === type && a.rendered === rendered)) {
      accepted.push(entry);
    }
  }

  for (const records of byZone.values()) {
    records.sort((a, b) =>
      a.name === b.name
        ? a.type === b.type
          ? a.rendered.localeCompare(b.rendered)
          : a.type.localeCompare(b.type)
        : a.name.localeCompare(b.name),
    );
  }
  return { byZone, warnings };
}

/**
 * Render accepted records as zone-file lines (the BIND renderer's
 * record section; the golden declaration-to-zone shape). The SOA/NS
 * header is the zone renderer's business, not the collector's.
 */
export function renderZoneRecords(records: AcceptedRecord[]): string {
  return records.map((r) => `${r.name} ${r.ttl} IN ${r.type} ${r.rendered}`).join('\n') +
    (records.length > 0 ? '\n' : '');
}
