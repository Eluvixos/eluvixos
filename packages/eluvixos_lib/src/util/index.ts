/**
 * EluvixOS Network Utilities
 * High-performance IP, CIDR, Port, and MAC manipulation
 */

// NOTE: this module is client-reachable (schemas -> UI pages); it must not
// import node:* builtins. IP validation stays pure JS (see #307 regression:
// node:net here broke the Next production build / ISO + D-M9 CI).

export function isValidIPv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return false;
    const num = Number.parseInt(part, 10);
    if (num < 0 || num > 255) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
  }
  return true;
}

export function isValidIPv6(ip: string): boolean {
  // Zone ids (fe80::1%eth0) are not valid in nft ip6 clauses or alias
  // sets, so reject them here rather than letting them flow downstream.
  if (ip.includes('%')) return false;
  // Basic IPv6 regex pattern
  const ipv6Regex = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]+|::(ffff(:0{1,4})?:)?((25[0-5]|(2[0-4]|1?[0-9])?[0-9])\.){3}(25[0-5]|(2[0-4]|1?[0-9])?[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1?[0-9])?[0-9])\.){3}(25[0-5]|(2[0-4]|1?[0-9])?[0-9]))$/;
  return ipv6Regex.test(ip);
}

export function isValidCIDR(cidr: string): boolean {
  const parts = cidr.split('/');
  if (parts.length !== 2) return false;
  const [ip, prefix] = parts;
  if (!/^\d{1,3}$/.test(prefix) || (prefix.length > 1 && prefix.startsWith('0'))) {
    return false;
  }
  const prefixNum = Number.parseInt(prefix, 10);

  if (isValidIPv4(ip)) {
    return prefixNum >= 0 && prefixNum <= 32;
  }
  if (isValidIPv6(ip)) {
    return prefixNum >= 0 && prefixNum <= 128;
  }
  return false;
}

export function isValidPort(port: number | string): boolean {
  if (typeof port === 'string' && !/^\d+$/.test(port.trim())) return false;
  const p = typeof port === 'string' ? Number.parseInt(port.trim(), 10) : port;
  return Number.isInteger(p) && p >= 1 && p <= 65535;
}

export function isValidPortRange(range: string): boolean {
  const items = range.split(',').map((s) => s.trim());
  if (items.length === 0 || items.some((item) => item === '')) return false;
  for (const item of items) {
    if (item.includes('-')) {
      const parts = item.split('-');
      if (parts.length !== 2) return false;
      const [startStr, endStr] = parts.map((s) => s.trim());
      if (!isValidPort(startStr) || !isValidPort(endStr)) return false;
      const start = Number.parseInt(startStr, 10);
      const end = Number.parseInt(endStr, 10);
      if (start > end) return false;
    } else {
      if (!isValidPort(item)) return false;
    }
  }
  return true;
}

export function isValidMAC(mac: string): boolean {
  return /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/.test(mac);
}

export function sanitizeIdentifier(name: string): string {
  return name.replace(/[^a-zA-Z0-9_]/g, '_').toLowerCase();
}

export function isValidDevice(dev?: string | null): boolean {
  if (!dev) return false;
  const trimmed = dev.trim();
  const d = trimmed.toLowerCase();
  if (d === '' || d === 'none' || d === 'null' || d === 'disabled' || d === 'unassigned') {
    return false;
  }
  // Must start alphanumeric: a leading '-'/'.'/':' is option-injection
  // shaped when the name reaches shell-ish command builders (tc dev -x).
  // Test the trimmed value so surrounding whitespace cannot sneak past.
  return trimmed === dev && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$/.test(trimmed);
}
