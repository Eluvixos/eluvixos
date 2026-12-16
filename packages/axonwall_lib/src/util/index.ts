/**
 * Axonwall Network Utilities
 * High-performance IP, CIDR, Port, and MAC manipulation
 */

import { isIPv4, isIPv6 } from 'node:net';

export function isValidIPv4(ip: string): boolean {
  return isIPv4(ip);
}

export function isValidIPv6(ip: string): boolean {
  return isIPv6(ip);
}

export function isValidCIDR(cidr: string): boolean {
  const parts = cidr.split('/');
  if (parts.length !== 2) return false;
  const [ip, prefix] = parts;
  if (!/^\d{1,3}$/.test(prefix) || (prefix.length > 1 && prefix.startsWith('0'))) {
    return false;
  }
  const prefixNum = Number.parseInt(prefix, 10);

  if (isIPv4(ip)) {
    return prefixNum >= 0 && prefixNum <= 32;
  }
  if (isIPv6(ip)) {
    return prefixNum >= 0 && prefixNum <= 128;
  }
  return false;
}

export function isValidPort(port: number | string): boolean {
  if (typeof port === 'string' && !/^\d+$/.test(port.trim())) return false;
  const p = typeof port === 'string' ? Number.parseInt(port.trim(), 10) : port;
  return !Number.isNaN(p) && p >= 1 && p <= 65535;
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
  return /^[a-zA-Z0-9_.:-]{1,15}$/.test(dev);
}
