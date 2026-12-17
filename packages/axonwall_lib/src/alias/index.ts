import { isValidCIDR, isValidIPv4, isValidIPv6 } from '../util/index.js';
import { COUNTRY_CIDR_TABLE } from '../compile/geoip/index.js';
export * from './threat_feeds.js';

export interface SetDiff {
  toAdd: string[];
  toDelete: string[];
  nftStatements: string[];
}

/**
 * Parses raw text from a threat intelligence / URL Table feed (Spamhaus, FireHOL, etc.).
 * Ignores comments (# or ;) and empty lines, extracting valid IPv4 addresses and CIDRs.
 */
export function parseUrlTableFeed(rawText: string): string[] {
  const lines = rawText.split(/\r?\n/);
  const validIps: string[] = [];

  for (let line of lines) {
    line = line.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) {
      continue;
    }
    // Extract first token (in case line has inline comments)
    const token = line.split(/\s+/)[0]?.trim();
    if (token && (isValidCIDR(token) || isValidIPv4(token) || isValidIPv6(token))) {
      validIps.push(token);
    }
  }

  return Array.from(new Set(validIps));
}

/**
 * Computes an incremental delta between existing elements in an nftables named set
 * and the newly resolved entries, outputting minimal atomic nftables commands.
 */
export function computeSetDiff(
  tableName: string,
  setName: string,
  currentElements: string[],
  newElements: string[]
): SetDiff {
  const identRe = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
  if (!identRe.test(tableName) || !identRe.test(setName)) {
    throw new Error(`Invalid nftables identifier: table=${tableName}, set=${setName}`);
  }
  const validEl = (el: string) => isValidCIDR(el) || isValidIPv4(el) || isValidIPv6(el);
  const safeCurrent = currentElements.filter(validEl);
  const safeNew = newElements.filter(validEl);
  const currentSet = new Set(safeCurrent);
  const targetSet = new Set(safeNew);

  // Hunt #2 S5-15: one nft set has one address family; mixing v4 and v6
  // elements would produce statements nft rejects. Fail loudly.
  const families = new Set([...safeCurrent, ...safeNew].map((el) => (el.includes(':') ? 'v6' : 'v4')));
  if (families.size > 1) {
    throw new Error(
      `computeSetDiff: mixed IPv4 and IPv6 elements for set ${setName}; split into per-family sets`,
    );
  }
  const toAdd = safeNew.filter((el) => !currentSet.has(el));
  const toDelete = safeCurrent.filter((el) => !targetSet.has(el));

  const nftStatements: string[] = [];

  if (toDelete.length > 0) {
    nftStatements.push(`delete element inet ${tableName} ${setName} { ${toDelete.join(', ')} }`);
  }

  if (toAdd.length > 0) {
    nftStatements.push(`add element inet ${tableName} ${setName} { ${toAdd.join(', ')} }`);
  }

  return {
    toAdd,
    toDelete,
    nftStatements,
  };
}

/**
 * GeoIP country-to-prefix lookup against the same built-in table the
 * nft compiler uses. Hunt #2 S5-15: this used to be a mock returning
 * sample/TEST-NET prefixes for unknown countries, so a production
 * caller silently firewalled the wrong networks. Unknown codes now
 * return [] (fail-closed: no prefixes, caller must handle it).
 */
export function resolveGeoIpPrefixes(countryCode: string): string[] {
  const prefixes = COUNTRY_CIDR_TABLE[countryCode.trim().toUpperCase()];
  return prefixes ? [...prefixes] : [];
}

/**
 * ASN-to-prefix resolution. Hunt #2 S5-15: there is no real ASN data
 * source in lib; the old mock returned a few sample prefixes (and a
 * TEST-NET prefix for every other ASN). Return [] until a real source
 * is wired in, so callers fail closed instead of firewalling samples.
 */
export function resolveAsnPrefixes(_asn: number): string[] {
  return [];
}
