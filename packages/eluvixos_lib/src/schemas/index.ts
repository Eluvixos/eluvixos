import { z } from 'zod';
import { isValidIPv4, isValidIPv6, isValidCIDR, isValidMAC, isValidPortRange, sanitizeIdentifier } from '../util/index.js';

// Hunt #2 S5-S3: shared guard for operator-supplied URLs that downstream
// code fetches. Only http(s), no embedded credentials, no whitespace.
// Plain http is allowed only to loopback (local sidecars); anything
// off-box must be https so tokens/feeds are not sent in cleartext.
export function isSafeFetchUrl(val: string): boolean {
  if (!val || /\s/.test(val)) return false;
  try {
    const u = new URL(val);
    if (u.username || u.password) return false;
    if (u.protocol === 'https:') return u.hostname.length > 0;
    if (u.protocol === 'http:') {
      const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      return h === 'localhost' || h === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
    }
    return false;
  } catch {
    return false;
  }
}

// Pre-rename configs carry spool dirs under /var/lib/axonwall/.
// The daemon rejects those roots at startup (spoolDir must reside
// under /var/lib/eluvixos, /mnt, or a temp dir) and silently
// remaps, so the stored config never converges. Rewrite the
// legacy root at schema parse; custom roots (/mnt/...) pass
// through untouched.
export function rewriteLegacyAxonwallVarLibPath(p: string): string {
  if (p === '/var/lib/axonwall') return '/var/lib/eluvixos';
  if (p.startsWith('/var/lib/axonwall/')) return `/var/lib/eluvixos/${p.slice('/var/lib/axonwall/'.length)}`;
  return p;
}

const legacySpoolDir = (fallback: string) =>
  z.string().transform(rewriteLegacyAxonwallVarLibPath).default(fallback);

export const InterfaceTypeSchema = z.enum([
  'static',
  'dhcp',
  'pppoe',
  'track6',
  'vlan',
  'bridge',
  'wireguard',
  'loopback',
]);

export const InterfaceRoleSchema = z.enum(['wan', 'wan-delegated', 'lan', 'dmz', 'opt', 'mgmt', 'ha-sync']);
export type InterfaceRole = z.infer<typeof InterfaceRoleSchema>;

export const InterfaceSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1).max(32).regex(/^[a-zA-Z0-9_.-]+$/, 'Invalid interface name'), // e.g. "wan1", "wan2", "lan1", "lan2"
  device: z.string().min(1).max(15).regex(/^[a-zA-Z0-9_.:-]+$/, 'Invalid device identifier'), // e.g. "eth0", "enp1s0", "ens18"
  role: InterfaceRoleSchema.optional(),
  ipv6Mode: z.enum(['disabled', 'auto', 'static', 'delegated', 'ula-only']).optional(),
  dhcpServer: z.boolean().optional(),
  type: InterfaceTypeSchema.default('static'),
  enabled: z.boolean().default(true),
  description: z.string().max(255).default(''),
  ipv4Address: z.string().refine((val) => val === '' || isValidCIDR(val) || isValidIPv4(val), {
    message: 'Invalid IPv4 address or CIDR',
  }).optional(),
  ipv4Gateway: z.string().refine((val) => val === '' || isValidIPv4(val), {
    message: 'Invalid IPv4 gateway',
  }).optional(),
  ipv6Address: z.string().refine((val) => val === '' || isValidCIDR(val) || isValidIPv6(val), {
    message: 'Invalid IPv6 address or CIDR',
  }).optional(),
  ipv6Gateway: z.string().refine((val) => val === '' || isValidIPv6(val), {
    message: 'Invalid IPv6 gateway',
  }).optional(),
  mtu: z.number().int().min(576).max(65535).default(1500),
  macAddress: z.string().refine((val) => val === '' || isValidMAC(val), {
    message: 'Invalid MAC address',
  }).optional(),
  // Identity MAC of the physical NIC. Device names flip between eth*
  // (net.ifnames=0) and predictable enp*/ens* across boot paths/kernels;
  // the daemon resolves an absent configured device by this MAC.
  hardwareMac: z.string().refine((val) => val === '' || isValidMAC(val), {
    message: 'Invalid MAC address',
  }).optional(),
});
export type Interface = z.infer<typeof InterfaceSchema>;

export function inferInterfaceRole(iface: { name: string; role?: InterfaceRole }): 'wan' | 'lan' {
  if (iface.role === 'wan' || iface.role === 'wan-delegated') return 'wan';
  if (iface.role === 'lan' || iface.role === 'dmz' || iface.role === 'opt' || iface.role === 'mgmt' || iface.role === 'ha-sync') return 'lan';
  const n = (iface.name || '').toLowerCase().trim();
  if (n === 'wan' || n.startsWith('wan')) return 'wan';
  return 'lan';
}

export function isInterfaceAuthoritativeDhcp(
  iface: { name: string; role?: InterfaceRole; type?: string; dhcpServer?: boolean },
  dhcp?: { enabled?: boolean; subnets?: Array<{ interface: string; enabled?: boolean }> },
): boolean {
  if (inferInterfaceRole(iface) === 'wan') return false;
  if (iface.type && iface.type !== 'static') return false;
  if (typeof iface.dhcpServer === 'boolean') return iface.dhcpServer;
  if (dhcp?.subnets && dhcp.subnets.length > 0) {
    return dhcp.subnets.some((s) => s.interface === iface.name && (s.enabled ?? true));
  }
  const n = (iface.name || '').toLowerCase().trim();
  if (n.startsWith('opt')) return false;
  return n === 'lan' || n === 'lan1';
}

export const AliasTypeSchema = z.enum(['host', 'network', 'port', 'mac', 'urltable', 'geoip', 'asn', 'fqdn']);

export function isValidFirewallEndpoint(val: string): boolean {
  if (!val || /[;#\r\n"'{}]|[\s]/.test(val)) return false;
  if (val === 'any' || val === 'wan_ip' || val === 'lan_net' || val === 'self') return true;
  if (isValidIPv4(val) || isValidIPv6(val) || isValidCIDR(val)) return true;
  if (/^\$[a-zA-Z0-9_-]+$/.test(val)) return true;
  return false;
}

export function isValidPortSpec(val: string): boolean {
  if (!val || /[;#\r\n\t"'{}]/.test(val)) return false;
  const trimmed = val.trim();
  if (/^\$[a-zA-Z0-9_-]+$/.test(trimmed)) return true;
  if (/\s/.test(trimmed.replace(/, */g, ','))) return false;
  return isValidPortRange(trimmed);
}

export const AliasSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().regex(/^[a-zA-Z0-9_]+$/, 'Alias name must be alphanumeric or underscore'),
  type: AliasTypeSchema,
  entries: z.array(
    z.string().min(1).refine((v) => !/[;\r\n{}"']/.test(v), {
      message: 'Alias entry contains invalid characters',
    }),
  ),
  url: z.string().refine(isSafeFetchUrl, { message: 'Alias url must be an https URL (http only to loopback)' }).optional(),
  refreshIntervalHours: z.number().int().optional(),
  description: z.string().max(255).default(''),
  enabled: z.boolean().default(true),
});
export type Alias = z.infer<typeof AliasSchema>;

export const RuleActionSchema = z.enum(['pass', 'block', 'reject']);
export const RuleDirectionSchema = z.enum(['in', 'out']);
export const RuleProtocolSchema = z.enum(['any', 'tcp', 'udp', 'tcp_udp', 'icmp', 'ipv6-icmp', 'esp', 'ah', 'gre', 'ospf']);

export const FirewallRuleSchema = z.object({
  id: z.string().uuid().optional(),
  action: RuleActionSchema.default('pass'),
  direction: RuleDirectionSchema.default('in'),
  interface: z.string().min(1).default('lan'), // interface name or 'any' or 'floating'
  quick: z.boolean().default(true),
  protocol: RuleProtocolSchema.default('any'),
  source: z.string().refine(isValidFirewallEndpoint, {
    message: 'Invalid source endpoint (must be any, wan_ip, lan_net, self, IP, CIDR, or $alias)',
  }).default('any'), // 'any', IP, CIDR, or '$alias_name'
  invertSource: z.boolean().default(false).optional(),
  sourcePort: z.string().refine((val) => val === '' || val === 'any' || isValidPortSpec(val), {
    message: 'Invalid source port range or alias',
  }).default(''),
  destination: z.string().refine(isValidFirewallEndpoint, {
    message: 'Invalid destination endpoint (must be any, wan_ip, lan_net, self, IP, CIDR, or $alias)',
  }).default('any'),
  invertDestination: z.boolean().default(false).optional(),
  destinationPort: z.string().refine((val) => val === '' || val === 'any' || isValidPortSpec(val), {
    message: 'Invalid destination port range or alias',
  }).default(''),
  gateway: z.string().optional(), // for policy routing
  gatewayGroup: z.string().optional(), // for multi-WAN policy routing
  dscp: z
    .union([
      z.number().int().min(0).max(63),
      z.string().regex(/^(?:[0-9]|[1-5][0-9]|6[0-3]|cs[0-7]|ef|af[1-4][1-3]|va|le)$/i),
    ])
    .optional(), // QoS DSCP codepoint or DiffServ class match
  rateLimitPps: z.number().int().min(0).max(10000000).optional(), // per-rule PPS limit
  // Daily local-time window HH:MM-HH:MM (may wrap past midnight, e.g.
  // 22:00-06:00). Enforced by the nft compiler via meta hour (S5-3);
  // free-form strings are rejected instead of silently ignored.
  schedule: z
    .string()
    .regex(/^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$/, 'schedule must be HH:MM-HH:MM')
    .optional(),
  log: z.boolean().default(false),
  enabled: z.boolean().default(true),
  description: z.string().max(255).default(''),
  sortOrder: z.number().int().default(100),
}).superRefine((rule, ctx) => {
  // Hunt #2 S5-2: ports on a port-less protocol (icmp/esp/...) used to
  // compile to a bare accept/drop for the whole protocol. Reject at
  // schema time; protocol 'any' with ports is allowed and compiles to
  // tcp+udp only (see compile/nft).
  const portless = !['any', 'tcp', 'udp', 'tcp_udp'].includes(rule.protocol);
  const hasPorts =
    (rule.sourcePort && rule.sourcePort !== 'any') ||
    (rule.destinationPort && rule.destinationPort !== 'any');
  if (portless && hasPorts) {
    ctx.addIssue({
      code: 'custom',
      path: ['destinationPort'],
      message: `ports cannot be specified with protocol '${rule.protocol}' (no port concept); use tcp, udp, tcp_udp or any`,
    });
  }
});
export type FirewallRule = z.infer<typeof FirewallRuleSchema>;

export const NatTypeSchema = z.enum(['dnat', 'snat', 'masquerade', 'binat', 'nptv6']);

export const NatRuleSchema = z.object({
  id: z.string().uuid().optional(),
  type: NatTypeSchema.default('dnat'),
  interface: z.string().min(1).default('wan'),
  protocol: RuleProtocolSchema.default('tcp'),
  source: z.string().refine(isValidFirewallEndpoint, {
    message: 'Invalid NAT source endpoint',
  }).default('any'),
  sourcePort: z.string().refine((v) => !v || isValidPortSpec(v) || v === 'any', {
    message: 'Invalid NAT source port',
  }).default(''),
  destination: z.string().refine(isValidFirewallEndpoint, {
    message: 'Invalid NAT destination endpoint',
  }).default('wan_ip'),
  destinationPort: z.string().refine((v) => !v || isValidPortSpec(v) || v === 'any', {
    message: 'Invalid NAT destination port',
  }).default(''),
  targetIp: z.string().refine((v) => !v || isValidIPv4(v) || isValidIPv6(v) || isValidCIDR(v) || v === 'wan_ip', {
    message: 'Invalid NAT target IP',
  }).optional(), // translated internal IP or NPTv6 prefix
  targetPort: z.string().refine((v) => !v || v === 'any' || (!v.includes(',') && !v.startsWith('$') && isValidPortRange(v)), {
    message: 'Invalid NAT target port',
  }).optional(), // translated internal port (single port or start-end range)
  natReflection: z.boolean().optional(), // hairpin NAT reflection override
  log: z.boolean().default(false),
  enabled: z.boolean().default(true),
  description: z.string().max(255).default(''),
  sortOrder: z.number().int().default(100),
});
export type NatRule = z.infer<typeof NatRuleSchema>;

export const GatewaySchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1).max(32),
  interface: z.string().min(1),
  gatewayIp: z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), {
    message: 'Invalid gateway IP',
  }),
  monitorIp: z.string().optional(),
  weight: z.number().int().min(1).max(30).default(1),
  isDefault: z.boolean().default(false),
  enabled: z.boolean().default(true),
  description: z.union([z.string(), z.number().transform(String), z.null().transform(() => '')]).default(''),
});
export type Gateway = z.infer<typeof GatewaySchema>;

export const WireGuardPeerSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  publicKey: z.string().min(32),
  presharedKey: z.string().optional(),
  allowedIps: z.array(z.string()),
  endpoint: z.string().optional(), // host:port
  persistentKeepalive: z.number().int().min(0).max(3600).default(25),
  enabled: z.boolean().default(true),
});

export const WireGuardInstanceSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().regex(/^wg[0-9]{1,2}$/, 'WireGuard interface name must be wg0-wg99'),
  description: z.string().optional(),
  enabled: z.boolean().default(true),
  listenPort: z.number().int().min(1).max(65535),
  privateKey: z.string().min(32).optional(),
  address: z.string().min(1),
  mtu: z.number().int().min(576).max(9000).optional(),
  tableOff: z.boolean().default(false),
  table: z.string().regex(/^(off|main|default|[1-9][0-9]{0,9})$/i, 'Invalid WireGuard routing table').optional(),
  role: z.enum(['server', 'client']).default('server'),
  peers: z.array(WireGuardPeerSchema).default([]),
});
export type WireGuardInstance = z.infer<typeof WireGuardInstanceSchema>;

export const WireGuardConfigSchema = z.object({
  enabled: z.boolean().default(false),
  listenPort: z.number().int().min(1).max(65535).default(51820),
  privateKey: z.string().min(32).optional(),
  address: z.string().default('10.10.0.1/24'),
  mtu: z.number().int().min(576).max(9000).optional(),
  tableOff: z.boolean().optional(),
  peers: z.array(WireGuardPeerSchema).default([]),
  additionalInstances: z.array(WireGuardInstanceSchema).optional(),
});
export type WireGuardConfig = z.infer<typeof WireGuardConfigSchema>;
export type WireGuardPeer = z.infer<typeof WireGuardPeerSchema>;

export const RosenpassPeerSchema = z.object({
  id: z.string().optional(),
  name: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-zA-Z0-9_-]+$/, 'Peer name must only contain alphanumeric characters, hyphens, and underscores'),
  wgPeerPublicKey: z.string().min(32),
  endpoint: z.string().optional(), // host:port e.g. 203.0.113.20:9999
  pqPublicKeyPath: z.string().default('/etc/rosenpass/peers/peer-pq.pk'),
  pqPublicKeySha256: z.string().optional(),
  wgDevice: z.string().optional(),
  keyOut: z.string().optional(),
  enabled: z.boolean().default(true),
});
export type RosenpassPeer = z.infer<typeof RosenpassPeerSchema>;

export const RosenpassConfigSchema = z.object({
  enabled: z.boolean().default(false),
  listenPort: z.number().int().min(1).max(65535).default(9999),
  listenAddresses: z.array(z.string()).default(['[::]:9999']),
  wgDevice: z.string().default('wg0'),
  verbosity: z.enum(['Quiet', 'Verbose']).default('Quiet'),
  rekeyIntervalSeconds: z.number().int().min(30).max(300).default(120),
  failClosedBootGuard: z.boolean().default(true),
  memfdSecret: z.boolean().default(true),
  publicKeyPath: z.string().default('/etc/rosenpass/pq.pk'),
  secretKeyPath: z.string().default('/etc/rosenpass/pq.sk'),
  publicKeySha256: z.string().optional(),
  peers: z.array(RosenpassPeerSchema).default([]),
});
export type RosenpassConfig = z.infer<typeof RosenpassConfigSchema>;

export const AntiLockoutSchema = z.object({
  enabled: z.boolean().default(true),
  interface: z.string().optional(),
  interfaces: z.array(z.string()).optional(),
  ports: z.array(z.number()).default([80, 443, 22, 3000, 2966]),
});
export type AntiLockout = z.infer<typeof AntiLockoutSchema>;

export function normalizeAntiLockoutInterfaces(a?: { interface?: string; interfaces?: string[] }): string[] {
  if (!a) return ['lan'];
  if (a.interfaces && a.interfaces.length > 0) return a.interfaces;
  if (a.interface) return [a.interface];
  return ['lan'];
}

export const SystemSettingsSchema = z.object({
  hostname: z.string().default('axonwall'),
  domain: z.string().default('local'),
  dnsServers: z
    .array(
      z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), {
        message: 'Invalid DNS server IP',
      }),
    )
    .default(['1.1.1.1', '8.8.8.8']),
  timezone: z.string().default('UTC'),
  flowtableOffload: z.boolean().default(true),
  sshEnabled: z.boolean().optional(),
  sshPort: z.number().int().min(1).max(65535).optional(),
  webGuiPort: z.number().int().min(1).max(65535).optional(),
  antiLockout: AntiLockoutSchema.default({
    enabled: true,
    interface: 'lan',
    ports: [80, 443, 22, 3000, 2966],
  }),
  mcpEnabled: z.boolean().optional(),
});

/** Bughunt 2026-12-21 F6: IPv4 math for DHCP pool/reservation validation. */
function schemaIpv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number.parseInt(p, 10);
    if (Number.isNaN(n) || n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val >>> 0;
}

function schemaIpv4InCidr(ip: string, cidr: string): boolean {
  const slash = cidr.indexOf('/');
  if (slash < 0) return false;
  const ipInt = schemaIpv4ToUint32(ip);
  const netInt = schemaIpv4ToUint32(cidr.slice(0, slash));
  const prefix = Number.parseInt(cidr.slice(slash + 1), 10);
  if (ipInt === null || netInt === null || Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) >>> 0 === (netInt & mask) >>> 0;
}

function isValidDotUpstream(raw: string): boolean {
  const m = /^([^@#\s]+)(?:@(\d{1,5}))?(?:#([A-Za-z0-9.-]+))?$/.exec(raw.trim());
  if (!m) return false;
  if (!isValidIPv4(m[1]!) && !isValidIPv6(m[1]!)) return false;
  if (m[2] !== undefined) {
    const port = Number.parseInt(m[2], 10);
    if (port < 1 || port > 65535) return false;
  }
  return true;
}

export const DhcpStaticMappingSchema = z.object({
  id: z.string().uuid().optional(),
  mac: z.string().refine(isValidMAC, { message: 'Invalid MAC address' }),
  ip: z.string().refine(isValidIPv4, { message: 'Invalid IPv4 address' }),
  hostname: z.string().optional(),
  description: z.string().max(255).default(''),
});
export type DhcpStaticMapping = z.infer<typeof DhcpStaticMappingSchema>;

export const DhcpSubnetSchema = z
  .object({
    id: z.string().uuid().optional(),
    interface: z.string().min(1),
    subnet: z.string().refine(isValidCIDR, { message: 'Invalid subnet CIDR' }),
    poolStart: z.string().refine(isValidIPv4, { message: 'Invalid pool start IPv4' }),
    poolEnd: z.string().refine(isValidIPv4, { message: 'Invalid pool end IPv4' }),
    routers: z.array(z.string().refine(isValidIPv4, { message: 'Invalid IPv4 router' })).default([]),
    dnsServers: z.array(z.string().refine(isValidIPv4, { message: 'Invalid IPv4 DNS server' })).default([]),
    staticMappings: z.array(DhcpStaticMappingSchema).default([]),
    enabled: z.boolean().default(true),
  })
  .superRefine((sub, ctx) => {
    // Bughunt 2026-12-21 F6: Kea silently accepts a pool outside its
    // subnet (or start > end), then hands out unusable leases or
    // fails to start. Fail closed at parse time with a clear error.
    const start = schemaIpv4ToUint32(sub.poolStart);
    const end = schemaIpv4ToUint32(sub.poolEnd);
    if (start !== null && end !== null && start > end) {
      ctx.addIssue({
        code: 'custom',
        path: ['poolEnd'],
        message: `DHCP pool end ${sub.poolEnd} is before pool start ${sub.poolStart}`,
      });
    }
    if (!schemaIpv4InCidr(sub.poolStart, sub.subnet)) {
      ctx.addIssue({
        code: 'custom',
        path: ['poolStart'],
        message: `DHCP pool start ${sub.poolStart} is outside subnet ${sub.subnet}`,
      });
    }
    if (!schemaIpv4InCidr(sub.poolEnd, sub.subnet)) {
      ctx.addIssue({
        code: 'custom',
        path: ['poolEnd'],
        message: `DHCP pool end ${sub.poolEnd} is outside subnet ${sub.subnet}`,
      });
    }
    sub.staticMappings.forEach((m, i) => {
      if (!schemaIpv4InCidr(m.ip, sub.subnet)) {
        ctx.addIssue({
          code: 'custom',
          path: ['staticMappings', i, 'ip'],
          message: `DHCP reservation ${m.ip} is outside subnet ${sub.subnet}`,
        });
      }
    });
  });
export type DhcpSubnet = z.infer<typeof DhcpSubnetSchema>;

export const Dhcp6StaticMappingSchema = z.object({
  id: z.string().uuid().optional(),
  duid: z.string().min(4).max(128).regex(/^[0-9a-fA-F:-]+$/, 'Invalid DHCPv6 DUID'),
  ip6: z.string().refine(isValidIPv6, { message: 'Invalid IPv6 address' }),
  hostname: z.string().optional(),
  description: z.string().max(255).default(''),
});
export type Dhcp6StaticMapping = z.infer<typeof Dhcp6StaticMappingSchema>;

export const Dhcp6SubnetSchema = z.object({
  id: z.string().uuid().optional(),
  interface: z.string().min(1),
  subnet: z.string().refine((val) => val.includes(':') && isValidCIDR(val), {
    message: 'Invalid IPv6 subnet CIDR',
  }),
  poolStart: z.string().refine(isValidIPv6, { message: 'Invalid IPv6 pool start' }).optional(),
  poolEnd: z.string().refine(isValidIPv6, { message: 'Invalid IPv6 pool end' }).optional(),
  delegatedPrefix: z.string().refine((val) => !val || (val.includes(':') && isValidCIDR(val)), {
    message: 'Invalid IA_PD delegated prefix CIDR',
  }).optional(),
  delegatedLen: z.number().int().min(48).max(64).default(60),
  raMode: z.enum(['slaac', 'managed', 'assisted', 'stateless_dhcp', 'disabled']).default('assisted'),
  dnsServers: z.array(z.string().refine(isValidIPv6, { message: 'Invalid IPv6 DNS server' })).default([]),
  domainSearchList: z.array(z.string()).default([]),
  staticMappings: z.array(Dhcp6StaticMappingSchema).default([]),
  enabled: z.boolean().default(true),
});
export type Dhcp6Subnet = z.infer<typeof Dhcp6SubnetSchema>;

export const DhcpConfigSchema = z
  .object({
    enabled: z.boolean().default(true),
    subnets: z.array(DhcpSubnetSchema).default([]),
    dhcp6Enabled: z.boolean().default(false).optional(),
    subnets6: z.array(Dhcp6SubnetSchema).default([]).optional(),
    logLeases: z.boolean().default(false).optional(),
  })
  .superRefine((cfg, ctx) => {
    // Bughunt 2026-12-21 F6: duplicate subnet CIDRs make Kea refuse
    // to start (two subnets with the same prefix).
    const seen = new Map<string, number>();
    cfg.subnets.forEach((s, i) => {
      const key = s.subnet.trim();
      if (seen.has(key)) {
        ctx.addIssue({
          code: 'custom',
          path: ['subnets', i, 'subnet'],
          message: `Duplicate DHCP subnet ${key} (also at index ${seen.get(key)})`,
        });
      } else {
        seen.set(key, i);
      }
    });
  });
export type DhcpConfig = z.infer<typeof DhcpConfigSchema>;

export const DnsHostOverrideSchema = z.object({
  id: z.string().uuid().optional(),
  hostname: z.string().min(1),
  domain: z.string().min(1),
  ip: z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), { message: 'Invalid IP address' }),
  description: z.string().max(255).default(''),
});
export type DnsHostOverride = z.infer<typeof DnsHostOverrideSchema>;

export const DnsBlocklistFeedSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  url: z.string().refine(isSafeFetchUrl, { message: 'Blocklist feed url must be https (http only to loopback)' }),
  entriesCount: z.number().int().default(0),
  enabled: z.boolean().default(true),
});
export type DnsBlocklistFeed = z.infer<typeof DnsBlocklistFeedSchema>;

export const DnsBlocklistConfigSchema = z.object({
  enabled: z.boolean().default(false),
  feeds: z.array(DnsBlocklistFeedSchema).default([]),
  whitelist: z.array(z.string()).default([]),
  blacklist: z.array(z.string()).default([]),
  action: z.enum(['always_null', 'always_nxdomain']).default('always_null'),
});
export type DnsBlocklistConfig = z.infer<typeof DnsBlocklistConfigSchema>;

export const DnsConfigSchema = z.object({
  enabled: z.boolean().default(true),
  listenPort: z.number().int().min(1).max(65535).default(53),
  dnssec: z.boolean().default(true),
  dotEnabled: z.boolean().default(true),
  // Bughunt 2026-12-21 F5: reject invalid upstreams at parse time
  // (IP[@port][#tls-server-name]) instead of silently emitting an
  // empty forward-zone "." that breaks all DNS resolution.
  dotUpstreams: z
    .array(
      z.string().refine(isValidDotUpstream, {
        message: 'Invalid DoT upstream (expected IP[@port][#tls-server-name], e.g. 1.1.1.1@853#cloudflare-dns.com)',
      }),
    )
    .default(['1.1.1.1@853#cloudflare-dns.com', '9.9.9.9@853#dns.quad9.net']),
  hostOverrides: z.array(DnsHostOverrideSchema).default([]),
  blocklist: DnsBlocklistConfigSchema.optional(),
  autoRegisterVirtHosts: z.boolean().default(true).optional(),
  autoRegisterK3sIngresses: z.boolean().default(true).optional(),
  logQueries: z.boolean().default(false).optional(),
});
export type DnsConfig = z.infer<typeof DnsConfigSchema>;

export const MdnsReflectorConfigSchema = z.object({
  enabled: z.boolean().default(false),
  interfaces: z.array(z.string().min(1).regex(/^[a-zA-Z0-9_.-]+$/)).default([]),
  enableIpv6: z.boolean().default(true),
  allowSsdpDiscovery: z.boolean().default(false),
  description: z.string().max(255).default('Cross-VLAN mDNS / Bonjour / Matter Reflector'),
});
export type MdnsReflectorConfig = z.infer<typeof MdnsReflectorConfigSchema>;

export const UpnpAclRuleSchema = z.object({
  id: z.string().optional(),
  action: z.enum(['allow', 'deny']).default('allow'),
  externalPorts: z.string().regex(/^\d+(?:-\d+)?$/, 'Port or range e.g. 1024-65535').default('1024-65535'),
  internalCidr: z.string().refine(isValidCIDR, { message: 'Invalid internal subnet CIDR' }),
  internalPorts: z.string().regex(/^\d+(?:-\d+)?$/, 'Port or range e.g. 1024-65535').default('1024-65535'),
  description: z.string().max(128).default(''),
});
export type UpnpAclRule = z.infer<typeof UpnpAclRuleSchema>;

export const UpnpConfigSchema = z.object({
  enabled: z.boolean().default(false),
  externalInterface: z.string().default('wan'),
  internalInterfaces: z.array(z.string().min(1).regex(/^[a-zA-Z0-9_.-]+$/)).default(['lan']),
  enableUpnp: z.boolean().default(true),
  enableNatPmp: z.boolean().default(true),
  secureMode: z.boolean().default(true),
  stunHost: z.string().optional(),
  acls: z.array(UpnpAclRuleSchema).default([]),
});
export type UpnpConfig = z.infer<typeof UpnpConfigSchema>;

export const DdnsEntrySchema = z.object({
  id: z.string().optional(),
  provider: z.enum(['cloudflare', 'route53', 'duckdns', 'desec', 'linode', 'freemyip', 'custom']).default('cloudflare'),
  hostname: z.string().min(1).regex(/^[a-zA-Z0-9_.-]+$/, 'Invalid DDNS hostname'),
  zone: z.string().optional(),
  interface: z.string().default('wan'),
  ipVersion: z.enum(['ipv4', 'ipv6', 'dual']).default('ipv4'),
  apiToken: z.string().optional(),
  // Second credential for providers that need one — Route53's AWS
  // Secret Access Key (apiToken is the Access Key ID). Redacted
  // alongside apiToken wherever config is echoed (cloudinit).
  apiSecret: z.string().optional(),
  customUpdateUrl: z
    .string()
    .refine(isSafeFetchUrl, { message: 'customUpdateUrl must be https (http only to loopback); the DDNS token must not cross the network in cleartext' })
    .optional(),
  checkIntervalSeconds: z.number().int().min(60).max(86400).default(300),
  proxied: z.boolean().default(false),
  enabled: z.boolean().default(true),
});
export type DdnsEntry = z.infer<typeof DdnsEntrySchema>;

export const DdnsConfigSchema = z.object({
  enabled: z.boolean().default(false),
  entries: z.array(DdnsEntrySchema).default([]),
});
export type DdnsConfig = z.infer<typeof DdnsConfigSchema>;

export const StaticRouteSchema = z.object({
  id: z.string().uuid().optional(),
  network: z.string().refine(isValidCIDR, { message: 'Invalid route network CIDR' }),
  gateway: z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), { message: 'Invalid route gateway IP' }),
  interface: z.string().optional(),
  description: z.union([z.string(), z.number().transform(String), z.null().transform(() => '')]).default(''),
  enabled: z.boolean().default(true),
});
export type StaticRoute = z.infer<typeof StaticRouteSchema>;

export const GatewayGroupMemberSchema = z.object({
  gatewayName: z.string().min(1),
  tier: z.number().int().min(1).max(5).default(1),
  weight: z.number().int().min(1).max(30).default(1),
});
export type GatewayGroupMember = z.infer<typeof GatewayGroupMemberSchema>;

export const GatewayGroupSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  trigger: z.enum(['down', 'loss', 'latency', 'both']).default('down'),
  members: z.array(GatewayGroupMemberSchema).min(1),
  description: z.string().max(255).default(''),
});
export type GatewayGroup = z.infer<typeof GatewayGroupSchema>;

export const VlanSchema = z.object({
  id: z.string().uuid().optional(),
  tag: z.number().int().min(1).max(4094),
  parentInterface: z.string().min(1),
  vlanInterface: z.string().min(1),
  priority: z.number().int().min(0).max(7).default(0),
  description: z.string().max(255).default(''),
});
export type Vlan = z.infer<typeof VlanSchema>;

export const BridgeMemberSchema = z.object({
  interface: z.string().min(1),
  stp: z.boolean().default(true),
  cost: z.number().int().default(100),
  priority: z.number().int().default(32),
});
export type BridgeMember = z.infer<typeof BridgeMemberSchema>;

export const BridgeSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  members: z.array(BridgeMemberSchema).default([]),
  vlanFiltering: z.boolean().default(true),
  stp: z.boolean().default(false),
  ipv4Address: z.string().optional(),
  description: z.string().max(255).default(''),
});
export type Bridge = z.infer<typeof BridgeSchema>;

export const BondModeSchema = z.enum([
  '802.3ad',
  'active-backup',
  'balance-rr',
  'balance-xor',
  'broadcast',
  'balance-tlb',
  'balance-alb',
]);
export type BondMode = z.infer<typeof BondModeSchema>;

export const BondSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  members: z.array(z.string()).min(1),
  mode: BondModeSchema.default('802.3ad'),
  lacpRate: z.enum(['slow', 'fast']).default('fast'),
  xmitHashPolicy: z.enum(['layer2', 'layer2+3', 'layer3+4']).default('layer2+3'),
  miimon: z.number().int().default(100),
  description: z.string().max(255).default(''),
});
export type Bond = z.infer<typeof BondSchema>;

export const VirtualIpTypeSchema = z.enum(['alias', 'carp', 'proxyarp']);
export type VirtualIpType = z.infer<typeof VirtualIpTypeSchema>;

export const VirtualIpSchema = z.object({
  id: z.string().uuid().optional(),
  interface: z.string().min(1),
  ip: z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), { message: 'Invalid IP address' }),
  subnetBits: z.number().int().min(1).max(128).default(32),
  type: VirtualIpTypeSchema.default('alias'),
  vhid: z.number().int().min(1).max(255).optional(),
  password: z.string().optional(),
  description: z.string().max(255).default(''),
});
export type VirtualIp = z.infer<typeof VirtualIpSchema>;

export const VrfSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  tableId: z.number().int().min(1).max(65535),
  interfaces: z.array(z.string()).default([]),
  description: z.string().max(255).default(''),
});
export type Vrf = z.infer<typeof VrfSchema>;

export const IpsecTunnelSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  enabled: z.boolean().default(true),
  routeBased: z.boolean().default(true),
  xfrmInterfaceId: z.number().int().min(1).max(65535).default(1),
  localAddress: z.string().default('%any'),
  remoteAddress: z.string().min(1),
  authMethod: z.enum(['psk', 'pubkey']).default('psk'),
  presharedKey: z.string().optional(),
  ikeProposals: z.array(z.string()).default(['aes256-sha256-modp2048', 'aes256gcm16-prfsha256-ecp256']),
  espProposals: z.array(z.string()).default(['aes256gcm16-ecp256', 'aes256-sha256']),
  localTs: z.array(z.string()).default(['0.0.0.0/0']),
  remoteTs: z.array(z.string()).default(['0.0.0.0/0']),
  dpdDelay: z.number().int().default(30),
  dpdAction: z.enum(['restart', 'clear', 'hold']).default('restart'),
  description: z.string().max(255).default(''),
});
export type IpsecTunnel = z.infer<typeof IpsecTunnelSchema>;

export const IpsecConfigSchema = z.object({
  enabled: z.boolean().default(false),
  tunnels: z.array(IpsecTunnelSchema).default([]),
});
export type IpsecConfig = z.infer<typeof IpsecConfigSchema>;

export const OpenVpnCsoSchema = z.object({
  id: z.string().uuid().optional(),
  commonName: z
    .string()
    .min(1)
    .max(128)
    .regex(/^[a-zA-Z0-9_.-]+$/, 'Common Name must only contain alphanumeric characters, dots, hyphens, and underscores')
    .refine((val) => !val.includes('..') && !val.startsWith('.'), {
      message: 'Common Name cannot contain .. or start with .',
    }),
  assignedIp: z.string().refine(isValidIPv4, { message: 'Invalid IPv4' }).optional(),
  pushRoutes: z.array(z.string()).default([]),
  description: z.string().max(255).default(''),
});
export type OpenVpnCso = z.infer<typeof OpenVpnCsoSchema>;

export const OpenVpnServerSchema = z.object({
  id: z.string().uuid().optional(),
  name: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-zA-Z0-9_.-]+$/, 'Server name must only contain alphanumeric characters, dots, hyphens, and underscores'),
  enabled: z.boolean().default(true),
  protocol: z.enum(['udp', 'tcp']).default('udp'),
  port: z.number().int().min(1).max(65535).default(1194),
  deviceType: z.enum(['tun', 'tap']).default('tun'),
  devName: z
    .string()
    .regex(/^[a-zA-Z0-9_-]+$/, 'Device name must only contain alphanumeric characters, hyphens, and underscores')
    .default('ovpn-dco0'),
  dcoEnabled: z.boolean().default(true),
  tunnelNetwork: z.string().refine(isValidCIDR, { message: 'Invalid tunnel CIDR' }).default('10.8.0.0/24'),
  localNetwork: z.string().optional(),
  cipher: z.string().default('AES-256-GCM'),
  authDigest: z.string().default('SHA256'),
  caCert: z.string().optional(),
  serverCert: z.string().optional(),
  serverKey: z.string().optional(),
  dhParams: z.string().optional(),
  tlsCryptKey: z.string().optional(),
  tlsAuthKey: z.string().optional(),
  tlsAuthDirection: z.enum(['0', '1']).optional(),
  clientToClient: z.boolean().default(false),
  duplicateCn: z.boolean().default(false),
  cso: z.array(OpenVpnCsoSchema).default([]),
  description: z.string().max(255).default(''),
});
export type OpenVpnServer = z.infer<typeof OpenVpnServerSchema>;

export const OpenVpnConfigSchema = z.object({
  enabled: z.boolean().default(false),
  servers: z.array(OpenVpnServerSchema).default([]),
});
export type OpenVpnConfig = z.infer<typeof OpenVpnConfigSchema>;

export const TrafficShaperQueueSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  priority: z.number().int().min(1).max(7).default(3),
  bandwidthPercent: z.number().min(1).max(100).default(20),
  burst: z.string().default('15k'),
  codel: z.boolean().default(true),
  description: z.string().max(255).default(''),
});
export type TrafficShaperQueue = z.infer<typeof TrafficShaperQueueSchema>;

export const TrafficShaperInterfaceSchema = z.object({
  id: z.string().uuid().optional(),
  interface: z.string().min(1),
  downloadBandwidthMbps: z.number().min(0).default(100),
  uploadBandwidthMbps: z.number().min(0).default(50),
  scheduler: z.enum(['cake', 'fq_codel', 'htb']).default('cake'),
  cakeDiffserv: z.enum(['diffserv3', 'diffserv4', 'besteffort']).default('diffserv4'),
  cakeAckFilter: z.boolean().default(true),
  enabled: z.boolean().default(true),
  queues: z.array(TrafficShaperQueueSchema).default([]),
});
export type TrafficShaperInterface = z.infer<typeof TrafficShaperInterfaceSchema>;

export const TrafficShaperConfigSchema = z.object({
  enabled: z.boolean().default(false),
  interfaces: z.array(TrafficShaperInterfaceSchema).default([]),
});
export type TrafficShaperConfig = z.infer<typeof TrafficShaperConfigSchema>;

export const BgpNeighborSchema = z.object({
  peerIp: z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), { message: 'Invalid peer IP' }),
  remoteAs: z.number().int().min(1).max(4294967295),
  description: z.string().max(255).default(''),
  password: z.string().optional(),
  bfd: z.boolean().default(true),
  nextHopSelf: z.boolean().default(false),
  softReconfiguration: z.boolean().default(true),
});
export type BgpNeighbor = z.infer<typeof BgpNeighborSchema>;

export const BgpConfigSchema = z.object({
  enabled: z.boolean().default(false),
  asNumber: z.number().int().min(1).max(4294967295).default(64512),
  routerId: z.string().refine(isValidIPv4, { message: 'Invalid router ID' }).default('1.1.1.1'),
  networks: z.array(z.string()).default([]),
  neighbors: z.array(BgpNeighborSchema).default([]),
});
export type BgpConfig = z.infer<typeof BgpConfigSchema>;

export const OspfAreaSchema = z.object({
  areaId: z.string().default('0.0.0.0'),
  interfaces: z.array(z.string()).default([]),
  networks: z.array(z.string()).default([]),
});
export type OspfArea = z.infer<typeof OspfAreaSchema>;

export const OspfConfigSchema = z.object({
  enabled: z.boolean().default(false),
  routerId: z.string().refine(isValidIPv4, { message: 'Invalid router ID' }).default('1.1.1.1'),
  redistributeConnected: z.boolean().default(true),
  redistributeDefault: z.boolean().default(false),
  areas: z.array(OspfAreaSchema).default([]),
});
export type OspfConfig = z.infer<typeof OspfConfigSchema>;

export const FrrConfigSchema = z.object({
  enabled: z.boolean().default(false),
  bgp: BgpConfigSchema.prefault({}),
  ospf: OspfConfigSchema.prefault({}),
});
export type FrrConfig = z.infer<typeof FrrConfigSchema>;

export const PacketTracerQuerySchema = z.object({
  inInterface: z.string().min(1),
  srcIp: z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), { message: 'Invalid source IP' }),
  dstIp: z.string().refine((val) => isValidIPv4(val) || isValidIPv6(val), { message: 'Invalid destination IP' }),
  protocol: z.enum(['tcp', 'udp', 'icmp']).default('tcp'),
  srcPort: z.number().int().min(1).max(65535).default(12345),
  dstPort: z.number().int().min(1).max(65535).default(80),
  // Optional local time-of-day for evaluating scheduled rules (S5-3);
  // defaults to the current local time in the simulator.
  timeOfDay: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/).optional(),
  // Optional egress interface for forwarded transit traffic (bughunt
  // 2026-12-21 F-01). When set, the simulator evaluates `direction:
  // 'out'` rules for it BEFORE the ingress rules, mirroring the
  // merged `forward` chain. Omit it to keep the old ingress-only trace.
  outInterface: z.string().min(1).optional(),
});
export type PacketTracerQuery = z.infer<typeof PacketTracerQuerySchema>;

export const SuricataModeSchema = z.enum(['ids', 'ips']);
export const SuricataRuleSourceSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  url: z.string(),
  enabled: z.boolean().default(true),
});
export type SuricataRuleSource = z.infer<typeof SuricataRuleSourceSchema>;

export const TlsDecryptionSchema = z.object({
  enabled: z.boolean().default(false),
  caCertificateId: z.string().uuid().optional(),
  transparentProxyPort: z.number().int().default(3129),
  bypassedDomains: z.array(z.string()).default([]), // Don't intercept banks, healthcare
});
export type TlsDecryptionConfig = z.infer<typeof TlsDecryptionSchema>;

export const SuricataConfigSchema = z.object({
  enabled: z.boolean().default(false),
  mode: SuricataModeSchema.default('ips'),
  interfaces: z.array(z.string()).default(['wan']),
  nfqueueFailOpen: z.boolean().default(true),
  nfqueueBypass: z.boolean().default(true),
  tlsDecryption: TlsDecryptionSchema.optional(),
  ruleSources: z.array(SuricataRuleSourceSchema).default([
    {
      name: 'ET Open Ruleset',
      url: 'https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz',
      enabled: true,
    },
  ]),
  homeNet: z.array(z.string()).default(['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12']),
});
export type SuricataConfig = z.infer<typeof SuricataConfigSchema>;

// Bughunt 2026-12-21 F-06: the single source of truth for the
// captive-portal session timeout. The schema, the lib session
// manager and the console form must agree; previously the form
// defaulted new zones to 240 while the schema defaulted to 120.
export const DEFAULT_CAPTIVE_PORTAL_SESSION_TIMEOUT_MINUTES = 120;

export const CaptivePortalZoneSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1).regex(/^[a-zA-Z0-9_-]+$/),
  interface: z.string().min(1).regex(/^[a-zA-Z0-9_.:-]+$/),
  listenPort: z.number().int().default(8999),
  authServers: z.array(z.string()).default(['ldap_internal']),
  radiusSecret: z.string().optional(),
  // Audit 2026-12-14 L-34: captive sessions default to 2 hours, not
  // 12 — a 12-hour window lets a later DHCP reassignment inherit a
  // stranger's authenticated session.
  sessionTimeoutMinutes: z.number().int().min(1).default(DEFAULT_CAPTIVE_PORTAL_SESSION_TIMEOUT_MINUTES),
  idleTimeoutMinutes: z.number().int().min(1).default(60),
  passThroughMacs: z.array(z.string()).default([]),
  passThroughIps: z.array(z.string()).default([]),
  enableBandwidthQuotas: z.boolean().default(false),
  downloadLimitKbps: z.number().int().default(10000),
  uploadLimitKbps: z.number().int().default(5000),
  enabled: z.boolean().default(true),
});
export type CaptivePortalZone = z.infer<typeof CaptivePortalZoneSchema>;

export const CaptivePortalConfigSchema = z.object({
  enabled: z.boolean().default(false),
  radiusSecret: z.string().optional(),
  zones: z.array(CaptivePortalZoneSchema).default([]),
});
export type CaptivePortalConfig = z.infer<typeof CaptivePortalConfigSchema>;

export const AcmeAccountSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  email: z.string().email(),
  caDirectoryUrl: z
    .string()
    .regex(/^https:\/\/[^\s'"`\\$;|&<>]+$/, 'ACME directory URL must be an https:// URL with no whitespace or shell quotes')
    .default('https://acme-v02.api.letsencrypt.org/directory'),
  eabKid: z.string().optional(),
  eabHmacKey: z.string().optional(),
  enabled: z.boolean().default(true),
});
export type AcmeAccount = z.infer<typeof AcmeAccountSchema>;

export const AcmeCertificateSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1).regex(/^[a-zA-Z0-9_.-]+$/, 'Certificate name must contain only alphanumeric, dot, dash, or underscore characters'),
  domain: z.string().min(1).regex(/^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/, 'Invalid domain name'),
  altNames: z.array(z.string().regex(/^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/, 'Invalid altName')).default([]),
  challengeType: z.enum(['http-01', 'dns-01']).default('http-01'),
  dnsProvider: z.string().regex(/^[a-zA-Z0-9_-]+$/).optional(),
  dnsApiToken: z.string().optional(),
  dnsZoneDomain: z.string().optional(),
  accountName: z.string().optional(),
  autoRenew: z.boolean().default(true),
  renewDaysBeforeExpiry: z.number().int().default(30),
  deployServices: z.array(z.enum(['webgui', 'openvpn', 'ipsec', 'haproxy'])).default(['webgui']),
  status: z.enum(['pending', 'valid', 'expired', 'error']).default('pending'),
  expiresAt: z.string().optional(),
});
export type AcmeCertificate = z.infer<typeof AcmeCertificateSchema>;

export const ImportedTlsCertificateSchema = z.object({
  name: z.string().min(1).regex(/^[a-zA-Z0-9_.-]+$/),
  certPem: z.string().min(1),
  keyPem: z.string().optional(),
  caPem: z.string().optional(),
  expiresAt: z.string().optional(),
});
export type ImportedTlsCertificate = z.infer<typeof ImportedTlsCertificateSchema>;

export const InternalCASchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  commonName: z.string(),
  organization: z.string().optional(),
  privateKeyBase64: z.string().optional(),
  certificateBase64: z.string().optional(),
  isDecryptionRoot: z.boolean().default(false),
});
export type InternalCA = z.infer<typeof InternalCASchema>;

export const AcmeConfigSchema = z.object({
  enabled: z.boolean().default(false),
  http01ListenPort: z.number().int().min(1).max(65535).optional(),
  accounts: z.array(AcmeAccountSchema).default([]),
  certificates: z.array(AcmeCertificateSchema).default([]),
  importedCertificates: z.array(ImportedTlsCertificateSchema).optional(),
  internalCAs: z.array(InternalCASchema).default([]),
});
export type AcmeConfig = z.infer<typeof AcmeConfigSchema>;

export const CrowdSecConfigSchema = z.object({
  enabled: z.boolean().default(false),
  lapiUrl: z.string().default('http://127.0.0.1:8085/'),
  apiKey: z.string().optional(),
  remediationSetName: z.string().default('set_crowdsec_blacklists'),
  action: z.enum(['drop', 'reject']).default('drop'),
  logBanned: z.boolean().default(true),
});
export type CrowdSecConfig = z.infer<typeof CrowdSecConfigSchema>;

export const Fail2banJailOverrideSchema = z.object({
  enabled: z.boolean().optional(),
  maxretry: z.number().int().min(1).max(100).optional(),
  findtime: z.string().trim().max(32).optional(),
  bantime: z.string().trim().max(32).optional(),
  port: z.string().trim().max(128).optional(),
});
export type Fail2banJailOverride = z.infer<typeof Fail2banJailOverrideSchema>;

export const Fail2banCustomJailSchema = z.object({
  name: z.string().trim().min(1).max(63),
  filter: z.string().trim().min(1).max(63),
  enabled: z.boolean().default(true),
  port: z.string().trim().max(128).optional(),
  protocol: z.enum(['tcp', 'udp', 'all']).optional(),
  backend: z.enum(['systemd', 'auto', 'polling']).optional(),
  journalmatch: z.string().trim().max(256).optional(),
  logpath: z.string().trim().max(256).optional(),
  maxretry: z.number().int().min(1).max(100).optional(),
  findtime: z.string().trim().max(32).optional(),
  bantime: z.string().trim().max(32).optional(),
});
export type Fail2banCustomJail = z.infer<typeof Fail2banCustomJailSchema>;

export const Fail2banConfigSchema = z.object({
  enabled: z.boolean().optional(),
  banAction: z
    .enum(['nftables-multiport', 'nftables-allports', 'iptables-multiport'])
    .default('nftables-multiport'),
  bantime: z.string().trim().max(32).default('1h'),
  findtime: z.string().trim().max(32).default('10m'),
  maxretry: z.number().int().min(1).max(100).default(5),
  bantimeIncrement: z.boolean().default(true),
  recidiveEnabled: z.boolean().default(true),
  ignoreIps: z.array(z.string().trim().max(64)).default(['127.0.0.1/8', '::1']),
  jailOverrides: z.record(z.string(), Fail2banJailOverrideSchema).default({}),
  customJails: z.array(Fail2banCustomJailSchema).default([]),
});
export type Fail2banConfig = z.infer<typeof Fail2banConfigSchema>;

export const VrrpInstanceSchema = z.object({
  name: z.string().min(1).default('VI_WAN'),
  vrid: z.number().int().min(1).max(255).default(1),
  interface: z.string().min(1).default('eth0'),
  priority: z.number().int().min(1).max(255).default(100),
  nopreempt: z.boolean().optional(),
  independentSync: z.boolean().optional(),
  virtualIps: z.array(z.string()).default([]),
  authPassword: z.string().optional(),
  trackHostedEdgeIp: z.string().optional(),
  /** Site (L2 failure domain) allowed to bind these VIPs, e.g. "kaus". Empty = any site. Config syncs to every HA Config Master; only same-site masters bind it. */
  site: z.string().max(64).optional(),
});
export type VrrpInstance = z.infer<typeof VrrpInstanceSchema>;

export const ConntrackSyncSchema = z.object({
  enabled: z.boolean().default(false),
  interface: z.string().default('eth0'),
  protocol: z.enum(['multicast', 'unicast']).default('unicast'),
  peerAddress: z.string().optional(),
  port: z.number().int().default(3780),
  multicastGroup: z.string().optional(),
  bufferSize: z.number().int().optional(),
  filterIgnoreIps: z.array(z.string()).optional(),
  mode: z.enum(['FTFW', 'NOTRACK', 'ALARM']).optional(),
});
export type ConntrackSync = z.infer<typeof ConntrackSyncSchema>;

export const HaSyncSectionsSchema = z.object({
  interfaces: z.boolean().default(false),
  firewall: z.boolean().default(true),
  dhcp: z.boolean().default(true),
  dns: z.boolean().default(true),
  aliases: z.boolean().default(true),
  vpn: z.boolean().default(true),
  sqlite: z.boolean().optional().default(true),
  nas: z.boolean().optional(),
  zfs: z.boolean().optional(),
  k3s: z.boolean().optional(),
});
export type HaSyncSections = z.infer<typeof HaSyncSectionsSchema>;

export const HaSqliteSyncConfigSchema = z.object({
  enabled: z.boolean().default(false),
  mode: z.enum(['direct_stream', 'litestream']).default('direct_stream'),
  databases: z.array(z.string()).default([
    '/var/lib/eluvixos/headscale/db.sqlite',
  ]),
  syncIntervalSeconds: z.number().int().min(1).default(5),
  listenPort: z.number().int().min(1).max(65535).default(9876),
  peerAddress: z.string().optional(),
  peerPort: z.number().int().min(1).max(65535).optional(),
  authToken: z.string().optional(),
  transport: z.enum(['token-http', 'mtls']).default('mtls'),
  requireSignedPayloads: z.boolean().default(false),
  litestreamBucket: z.string().optional(),
  litestreamEndpoint: z.string().optional(),
  litestreamAccessKeyId: z.string().optional(),
  litestreamSecretAccessKey: z.string().optional(),
  /** Additional HA Config Master peers (beyond peerAddress). The current VRRP MASTER is the single config writer; every other master pulls from it. */
  peers: z
    .array(
      z.object({
        address: z.string().min(1),
        port: z.number().int().min(1).max(65535).optional(),
        name: z.string().max(64).optional(),
      })
    )
    .optional(),
  /** Apply the master's cluster-scoped config live on backups (instead of only at failover). */
  liveApply: z.boolean().default(true),
  /** Mirror cluster-scoped plugin enablement from the master. */
  syncPlugins: z.boolean().default(true),
});
export type HaSqliteSyncConfig = z.infer<typeof HaSqliteSyncConfigSchema>;

// N-node HA model (capability program slice 4.13). Legacy 2-node
// shapes (peerAddress/nodeRole) keep working untouched; when
// `nodes` is declared it is the topology source of truth and the
// quorum assessment derives from it. Exactly one master; VRRP
// priorities unique so failover order is deterministic.
export const HaNodeSchema = z.object({
  id: z.string().min(1).max(63),
  // Node addresses are sync-network IPs: they land in keepalived
  // unicast peer lists, chrony peer lines, syncrepl provider URIs,
  // and PKI SANs, all of which require an IP, not a hostname.
  address: z
    .string()
    .refine((v) => isValidIPv4(v) || isValidIPv6(v), { message: 'ha node address must be an IP address' }),
  role: z.enum(['master', 'backup']).default('backup'),
  vrrpPriority: z.number().int().min(1).max(254).default(100),
});
export type HaNode = z.infer<typeof HaNodeSchema>;

// Quorum write fencing (grill-me F1-F10, slice 1). Default-off:
// flag-off rendering is byte-identical to pre-fencing output (F10).
// When enabled, control-plane/directory writes require quorum
// (majority of declared nodes, F2; reads continue, F1); a 2-node
// survivor auto-promotes after promotionTimeoutSeconds (F2/F7);
// failback waits failbackStabilitySeconds of stability plus zero
// replication lag (F8). Consumers render the VRRP VIP as the
// directory endpoint (F5); all-peer replication is unchanged.
export const HaFencingConfigSchema = z.object({
  enabled: z.boolean().default(false),
  promotionTimeoutSeconds: z.number().int().min(30).max(1800).default(90),
  failbackStabilitySeconds: z.number().int().min(60).max(3600).default(600),
});
export type HaFencingConfig = z.infer<typeof HaFencingConfigSchema>;

export const HighAvailabilityConfigSchema = z.object({
  enabled: z.boolean().default(false),
  fencing: HaFencingConfigSchema.prefault({}),
  // Local node identity within `nodes` (slice 4.13).
  nodeId: z.string().max(63).optional(),
  nodes: z.array(HaNodeSchema).max(7).optional(),
  nodeRole: z.enum(['master', 'backup']).default('master'),
  role: z.enum(['master', 'backup']).optional(),
  peerAddress: z.string().default(''),
  peerIp: z.string().optional(),
  syncInterface: z.string().optional(),
  peerPort: z.number().int().default(2966),
  mtlsCert: z.string().optional(),
  mtlsKey: z.string().optional(),
  /** Site (L2 failure domain) this host lives in, e.g. "kaus", "checkpoint1", "oltorf". Host-scoped. */
  site: z.string().max(64).optional(),
  vrrpInstances: z.array(VrrpInstanceSchema).default([]),
  conntrackSync: ConntrackSyncSchema.prefault({ enabled: false }),
  sqliteSync: HaSqliteSyncConfigSchema.optional().default({
    enabled: false,
    mode: 'direct_stream',
    databases: ['/var/lib/eluvixos/headscale/db.sqlite'],
    syncIntervalSeconds: 5,
    listenPort: 9876,
    transport: 'mtls',
    requireSignedPayloads: false,
    liveApply: true,
    syncPlugins: true,
  }),
  syncSections: HaSyncSectionsSchema.default({
    interfaces: false,
    firewall: true,
    dhcp: true,
    dns: true,
    aliases: true,
    vpn: true,
    sqlite: true,
  }),
  maintenanceMode: z.boolean().optional(),
});
export type HighAvailabilityConfig = z.infer<typeof HighAvailabilityConfigSchema>;

export const ObservabilityOffloadSchema = z.object({
  enabled: z.boolean().default(false),
  nodeId: z.string().max(128).optional(),
  hubUrl: z.string().optional(),
  collectorHost: z.string().optional(),
  collectorPort: z.number().int().min(1).max(65535).default(2055),
  ipfixTransport: z.enum(['udp', 'tcp', 'tls']).default('udp'),
  ingestToken: z.string().optional(),
  useHaMtls: z.boolean().default(false),
  tlsCaCert: z.string().optional(),
  tlsInsecureSkipVerify: z.boolean().default(false),
  ipfix: z
    .object({
      enabled: z.boolean().default(true),
      version: z.enum(['ipfix', 'netflow9', 'netflow5']).default('ipfix'),
      activeTimeoutSec: z.number().int().min(5).max(300).default(15),
      samplingRate: z.number().int().min(1).max(65535).default(1),
      interfaces: z.array(z.string()).default([]),
      pushMetadata: z.boolean().default(true),
    })
    .prefault({}),
  metrics: z
    .object({
      enabled: z.boolean().default(true),
      remoteWriteUrl: z.string().optional(),
      intervalSec: z.number().int().min(5).max(300).default(15),
      exposeScrape: z.boolean().default(false),
      scrapeBind: z.string().default('127.0.0.1'),
      scrapePort: z.number().int().min(1).max(65535).default(9100),
      scrapeToken: z.string().optional(),
    })
    .prefault({}),
  logs: z
    .object({
      enabled: z.boolean().default(true),
      victoriaLogsUrl: z.string().optional(),
      flushIntervalSec: z.number().int().min(1).max(60).default(5),
      batchSize: z.number().int().min(10).max(5000).default(256),
      nflog: z
        .object({
          enabled: z.boolean().default(true),
          group: z.number().int().min(0).max(65535).default(0),
          rateLimitPerSec: z.number().int().min(0).max(100000).default(50),
        })
        .prefault({}),
      journald: z
        .object({
          enabled: z.boolean().default(true),
          units: z.array(z.string()).default([]),
        })
        .prefault({}),
      suricata: z
        .object({
          enabled: z.boolean().default(true),
        })
        .prefault({}),
      crowdsec: z
        .object({
          enabled: z.boolean().default(true),
        })
        .prefault({}),
      keaDhcp: z
        .object({
          enabled: z.boolean().default(true),
        })
        .prefault({}),
      unboundDns: z
        .object({
          enabled: z.boolean().default(false),
        })
        .prefault({}),
    })
    .prefault({}),
  buffer: z
    .object({
      maxMemoryMB: z.number().int().min(4).max(256).default(24),
      diskSpoolEnabled: z.boolean().default(false),
      diskSpoolDir: legacySpoolDir('/var/lib/eluvixos/telemetry-spool'),
      diskSpoolMaxMB: z.number().int().min(16).max(4096).default(256),
    })
    .prefault({}),
  activeMitigation: z
    .object({
      acceptRemoteBlocks: z.boolean().default(false),
      maxTtlSec: z.number().int().min(60).max(86400).default(3600),
      protectedCidrs: z.array(z.string()).default(['127.0.0.0/8', '10.8.0.0/24']),
    })
    .prefault({}),
});
export type ObservabilityOffloadConfig = z.infer<typeof ObservabilityOffloadSchema>;

export const ObservabilityConfigSchema = z.object({
  metrics: z.object({
    enabled: z.boolean().default(true),
    port: z.number().int().default(9090),
    retentionDays: z.number().int().default(30),
    scrapeIntervalSeconds: z.number().int().default(10),
  }).default({ enabled: true, port: 9090, retentionDays: 30, scrapeIntervalSeconds: 10 }),
  flowExport: z.object({
    enabled: z.boolean().default(false),
    version: z.enum(['ipfix', 'netflow9', 'netflow5']).default('ipfix'),
    collectorHost: z.string().optional(),
    collectorPort: z.number().int().default(2055),
    interfaces: z.array(z.string()).default([]),
  }).default({ enabled: false, version: 'ipfix', collectorPort: 2055, interfaces: [] }),
  alerting: z.object({
    enabled: z.boolean().default(false),
    webhookUrl: z.string().refine((v) => v === '' || isSafeFetchUrl(v), { message: 'webhookUrl must be https (http only to loopback)' }).optional(),
    emailRecipient: z.string().optional(),
    notifyOnFailover: z.boolean().default(true),
    notifyOnThreshold: z.boolean().default(true),
  }).default({ enabled: false, notifyOnFailover: true, notifyOnThreshold: true }),
  clickhouse: z.object({
    enabled: z.boolean().default(false),
    url: z.string().default('http://127.0.0.1:8123'),
    database: z.string().default('axonwall'),
    username: z.string().default('admin'),
    password: z.string().optional(),
  }).default({ enabled: false, url: 'http://127.0.0.1:8123', database: 'axonwall', username: 'admin' }),
  victoriaMetrics: z.object({
    enabled: z.boolean().default(false),
    url: z.string().default('http://127.0.0.1:8428'),
    bearerToken: z.string().optional(),
  }).optional(),
  victoriaLogs: z.object({
    enabled: z.boolean().default(false),
    url: z.string().default('http://127.0.0.1:9428'),
    bearerToken: z.string().optional(),
  }).optional(),
  offload: ObservabilityOffloadSchema.optional(),
  ebpfApm: z.object({
    enabled: z.boolean().default(false),
    serviceMapEnabled: z.boolean().default(true),
    l7ProtocolDissection: z.boolean().default(true),
    tlsUprobesEnabled: z.boolean().default(false),
    continuousProfilingEnabled: z.boolean().default(false),
    profilingSampleHz: z.number().int().min(19).max(999).default(99),
    automatedRcaInspections: z.boolean().default(true),
    xdpDualStackVlanEnabled: z.boolean().default(true),
    xdpLpmCidrDropEnabled: z.boolean().default(true).optional(),
    xdpSynFloodRateLimitPps: z.number().int().min(0).max(10000000).default(0).optional(),
    zfsArcZilTelemetryEnabled: z.boolean().default(true),
  }).default({
    enabled: false,
    serviceMapEnabled: true,
    l7ProtocolDissection: true,
    tlsUprobesEnabled: false,
    continuousProfilingEnabled: false,
    profilingSampleHz: 99,
    automatedRcaInspections: true,
    xdpDualStackVlanEnabled: true,
    xdpLpmCidrDropEnabled: true,
    xdpSynFloodRateLimitPps: 0,
    zfsArcZilTelemetryEnabled: true,
  }),
});
export type ObservabilityConfig = z.infer<typeof ObservabilityConfigSchema>;

export const NutUpsConfigSchema = z.object({
  enabled: z.boolean().default(false),
  name: z.string().default('axonups'),
  driver: z.string().default('usbhid-ups'),
  port: z.string().default('auto'),
  shutdownBatteryPct: z.number().int().min(1).max(50).default(20),
  lowBatteryRuntimeSec: z.number().int().default(300),
  monitorPassword: z.string().optional(),
});
export type NutUpsConfig = z.infer<typeof NutUpsConfigSchema>;

export const HaProxyHostRuleSchema = z.object({
  hostname: z.string().min(1),
  backend: z.string().min(1),
});
export type HaProxyHostRule = z.infer<typeof HaProxyHostRuleSchema>;

export const HaProxyPathRuleSchema = z.object({
  matchType: z.enum(['beg', 'exact']).default('beg'),
  path: z.string().min(1),
  methods: z.array(z.enum(['GET', 'POST', 'HEAD', 'OPTIONS'])).optional(),
  backend: z.string().min(1),
});
export type HaProxyPathRule = z.infer<typeof HaProxyPathRuleSchema>;

export const HaProxyAclConditionSchema = z.object({
  expression: z.enum(['hdr', 'hdr_sub', 'path_beg', 'path']),
  value: z.string().min(1),
  negate: z.boolean().default(false).optional(),
});
export type HaProxyAclCondition = z.infer<typeof HaProxyAclConditionSchema>;

export const HaProxyAclGroupSchema = z.object({
  backend: z.string().min(1),
  operator: z.enum(['and', 'or']).default('or'),
  acls: z.array(HaProxyAclConditionSchema).min(1),
});
export type HaProxyAclGroup = z.infer<typeof HaProxyAclGroupSchema>;

export const HaProxyRestrictedHostSubdomainSchema = z.object({
  domainSuffix: z.string().min(1),
  allowedSrcCidrs: z.array(z.string().min(1)).min(1),
});
export type HaProxyRestrictedHostSubdomain = z.infer<typeof HaProxyRestrictedHostSubdomainSchema>;

export const HaProxyFrontendSchema = z.object({
  name: z.string().min(1),
  bindPort: z.number().int().min(1).max(65535),
  acceptProxy: z.boolean().optional(),
  ssl: z.boolean().default(false),
  alpnH2: z.boolean().optional(),
  hsts: z.boolean().optional(),
  defaultBackend: z.string().min(1),
  certName: z.string().optional(),
  certNames: z.array(z.string()).default([]).optional(),
  redirectHttpToHttps: z.boolean().default(false).optional(),
  acmeChallengeBackend: z.string().optional(),
  restrictedHostSubdomains: z.array(HaProxyRestrictedHostSubdomainSchema).optional(),
  hostRules: z.array(HaProxyHostRuleSchema).default([]).optional(),
  strictHost: z.string().optional(),
  pathRules: z.array(HaProxyPathRuleSchema).optional(),
  aclGroups: z.array(HaProxyAclGroupSchema).default([]).optional(),
  silentDropUnmatched: z.boolean().optional(),
  sanitizeProxyHeaders: z.boolean().optional(),
});
export type HaProxyFrontend = z.infer<typeof HaProxyFrontendSchema>;

export const HaProxyBackendServerSchema = z.object({
  name: z.string().min(1),
  address: z.string().min(1),
  port: z.number().int().min(1).max(65535),
  check: z.boolean().default(true),
  sendProxyV2: z.boolean().optional(),
  ssl: z.boolean().optional(),
  sslVerify: z.enum(['none', 'required']).optional(),
});
export type HaProxyBackendServer = z.infer<typeof HaProxyBackendServerSchema>;

export const HaProxyBackendSchema = z.object({
  name: z.string().min(1),
  mode: z.enum(['http', 'tcp']).default('http'),
  balance: z.enum(['roundrobin', 'leastconn', 'source']).default('roundrobin'),
  healthCheckPath: z.string().optional(),
  serverTimeoutMs: z.number().int().min(1000).max(86400000).optional(),
  tunnelTimeoutMs: z.number().int().min(1000).max(86400000).optional(),
  basicAuthUsers: z.array(z.object({ username: z.string().min(1), password: z.string().min(1) })).optional(),
  servers: z.array(HaProxyBackendServerSchema).default([]),
});
export type HaProxyBackend = z.infer<typeof HaProxyBackendSchema>;

export const HaProxyPluginConfigSchema = z.object({
  enabled: z.boolean().default(false),
  mode: z.enum(['http', 'tcp']).default('http'),
  clientTimeoutMs: z.number().int().min(1000).max(86400000).optional(),
  serverTimeoutMs: z.number().int().min(1000).max(86400000).optional(),
  tunnelTimeoutMs: z.number().int().min(1000).max(86400000).optional(),
  frontends: z.array(HaProxyFrontendSchema).default([]),
  backends: z.array(HaProxyBackendSchema).default([]),
});
export type HaProxyPluginConfig = z.infer<typeof HaProxyPluginConfigSchema>;

export const FreeRadiusClientSchema = z.object({
  name: z.string().min(1),
  ipAddress: z.string().min(1),
  secret: z.string().min(1),
});
export type FreeRadiusClient = z.infer<typeof FreeRadiusClientSchema>;

export const FreeRadiusPluginConfigSchema = z.object({
  enabled: z.boolean().default(false),
  authPort: z.number().int().default(1812),
  acctPort: z.number().int().default(1813),
  clients: z.array(FreeRadiusClientSchema).default([]),
  ldapSync: z.boolean().default(true),
});
export type FreeRadiusPluginConfig = z.infer<typeof FreeRadiusPluginConfigSchema>;

export const SnmpV3UserSchema = z.object({
  username: z.string().min(1).max(64),
  authProtocol: z.enum(['SHA', 'SHA-256', 'SHA-512']).default('SHA-256'),
  authPassword: z.string().min(8).max(128),
  privProtocol: z.enum(['AES', 'AES-256']).default('AES'),
  privPassword: z.string().min(8).max(128),
  securityLevel: z.enum(['authPriv', 'authNoPriv']).default('authPriv'),
});
export type SnmpV3User = z.infer<typeof SnmpV3UserSchema>;

export const SnmpPluginConfigSchema = z.object({
  enabled: z.boolean().default(false),
  version: z.enum(['v2c', 'v3']).default('v3').optional(),
  community: z.string().default(''),
  sysLocation: z.string().default('EluvixOS Gateway'),
  sysContact: z.string().default('admin@local'),
  listenPort: z.number().int().default(161),
  bindAddresses: z.array(z.string()).default(['127.0.0.1']).optional(),
  v3Users: z.array(SnmpV3UserSchema).default([]).optional(),
});
export type SnmpPluginConfig = z.infer<typeof SnmpPluginConfigSchema>;

export const PluginCategorySchema = z.enum(['core_role', 'extension']);
export type PluginCategory = z.infer<typeof PluginCategorySchema>;

export const PluginLdapGroupSpecSchema = z.object({
  cn: z.string().min(1),
  gidNumber: z.number().int().min(1000).max(65535),
  description: z.string().default(''),
  role: z.enum(['admin', 'operator', 'readonly', 'vigil']),
});
export type PluginLdapGroupSpec = z.infer<typeof PluginLdapGroupSpecSchema>;

export const PluginLdapIntegrationSpecSchema = z.object({
  enabledByDefault: z.boolean().default(true),
  serviceAccountCn: z.string().min(1),
  groups: z.array(PluginLdapGroupSpecSchema).default([]),
  inheritApplianceRoleGroups: z.boolean().default(true),
  envPrefix: z.string().optional(),
});
export type PluginLdapIntegrationSpec = z.infer<typeof PluginLdapIntegrationSpecSchema>;

// Plugin-bundled binaries: a general capability (not emacs-only) for
// shipping a binary with a plugin instead of installing it system-wide.
// The daemon downloads each entry into the plugin's own directory
// (<baseDataDir>/<plugin-id>/), verifies its sha256, and extracts it
// there; it never installs anything into the system. `binDirs` (below)
// then puts the extracted tree's bin directories on PATH, for both
// daemon invocations and interactive shells.
//
// `name` is the artifact identifier: for `kind: 'archive'` it is the
// binary the archive provides (e.g. 'rosenpass'); for
// `kind: 'binary'` it is the binary the raw file provides (e.g.
// 'k3s'); for `kind: 'distroPackage'` it is the distro package name
// (e.g. 'emacs-nox') — the binaries it contributes are found via
// `binDirs` after extraction, not via `name`.
// An archive entry extracts exactly one binary by default
// (`extract: 'binary'`); with `extract: 'tree'` the whole archive is
// extracted into the plugin dir after stripping `stripComponents`
// leading path components, and every extracted file is recorded in
// bundled.json. `oses` gates an entry to the listed host OS families;
// a gated-out entry is skipped at install and ignored by
// verification, never an error.
// The `kind` discriminator is what lets the daemon tell the source
// kinds apart unambiguously: an archive entry MUST carry `url` and
// MUST NOT carry distro fields; a raw-binary entry MUST carry `url`
// and MUST NOT carry distro fields, `format`, or `pathInArchive` (a
// single file has no container and no member path); a
// distro-package entry MUST carry `distro`/`package`/`version`/`arch`
// and MUST NOT carry `url`.
//
// sha256 is REQUIRED on every entry (never optional). It must be a
// 64-char lowercase/uppercase hex digest, except for the temporary
// `SHA256_TODO_<name>` markers used while a hash is still being
// resolved from the upstream index — those markers MUST be replaced
// with the real digest before install, and the daemon MUST fail
// closed (refuse to download/extract) on any entry whose sha256 is
// still a SHA256_TODO_* marker or is not 64 hex chars.
export const PluginBundledBinarySha256Schema = z
  .string()
  .regex(
    /^(?:[0-9a-fA-F]{64}|SHA256_TODO_[A-Za-z0-9_-]+)$/,
    'sha256 must be a 64-char hex digest, or a temporary SHA256_TODO_<name> marker to be replaced before install',
  );

// Hunt #2 S5-10: bundled binaries are downloaded and executed; plain
// http (even with a pinned sha256) leaks what is installed and invites
// downgrade games. https only, no embedded credentials.
const isValidHttpUrl = (val: string): boolean => {
  if (!val || /\s/.test(val)) return false;
  try {
    const parsed = new URL(val);
    return parsed.protocol === 'https:' && parsed.hostname.length > 0 && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
};

const PluginBundledBinaryNameSchema = z
  .string()
  .min(1)
  .regex(/^[a-zA-Z0-9._-]+$/, 'binary name must be a plain file name')
  .refine((v) => v !== '.' && v !== '..', 'binary name must not be "." or ".."');

const PluginBundledOSListSchema = z
  .array(z.enum(['debian', 'alpine', 'arch']))
  .refine((arr) => new Set(arr).size === arr.length, 'oses entries must be unique')
  .optional();

const isValidRelativeArchivePath = (val: string): boolean => {
  if (!val || val.startsWith('/') || val.includes('\\') || /\s/.test(val)) return false;
  const segments = val.split('/');
  return !segments.some((seg) => seg === '' || seg === '..' || seg === '.');
};

export const PluginBundledArchiveBinarySchema = z
  .object({
    kind: z.literal('archive'),
    name: PluginBundledBinaryNameSchema,
    url: z
      .string()
      .min(1)
      .refine(isValidHttpUrl, 'archive url must be an https URL'),
    sha256: PluginBundledBinarySha256Schema,
    // Archive container: 'tar' (uncompressed tar, e.g. the rosenpass
    // v0.2.3 release tarball), 'tar.gz'/'tgz', or 'zip'. Defaults to
    // 'tar' when omitted.
    format: z.enum(['tar', 'tar.gz', 'tgz', 'zip']).optional(),
    // Path of the binary inside the archive, relative, no '..'. Defaults
    // to `name` when omitted. Must be omitted with extract 'tree'
    // (the strip selects the tree root there).
    pathInArchive: z
      .string()
      .min(1)
      .refine(isValidRelativeArchivePath, 'pathInArchive must be a clean relative path with no ".."')
      .optional(),
    // Extraction mode: 'binary' (default — exactly one member,
    // pathInArchive, into bin/) or 'tree' (the whole archive into
    // the plugin dir, preserving member paths after stripping
    // stripComponents leading components — e.g. the neovim release
    // tarball wraps everything under 'nvim-linux-x86_64/', so
    // stripComponents 1 lands bin/nvim, lib/... and share/... at
    // the plugin root). The whole tree is recorded in bundled.json
    // and re-verified on use.
    extract: z.enum(['binary', 'tree']).optional(),
    // Leading path components stripped from every member during
    // tree extraction. Only meaningful with extract 'tree'.
    stripComponents: z.number().int().min(0).max(8).optional(),
    // Host OS families this entry applies to ('debian', 'alpine',
    // 'arch'). Omitted means every OS. An entry gated away from
    // this host is skipped at install and ignored by verification
    // (e.g. the glibc-linked neovim tarball is debian-only; on
    // Alpine/Arch vim/neovim keep coming from the system packages).
    oses: PluginBundledOSListSchema,
  })
  .refine((v) => v.extract !== 'tree' || v.pathInArchive === undefined, {
    message: 'pathInArchive must be omitted with extract "tree" (the strip selects the tree root)',
  })
  .refine((v) => v.extract === 'tree' || v.stripComponents === undefined, {
    message: 'stripComponents is only meaningful with extract "tree"',
  });
export type PluginBundledArchiveBinary = z.infer<typeof PluginBundledArchiveBinarySchema>;

// Raw single-file binary: a direct download (no archive container),
// sha256-verified and placed at <plugindir>/bin/<name> with mode
// 0755 (e.g. k3s, which upstream ships as a bare static binary).
// Strict: `format`, `pathInArchive` and every distro field are
// rejected outright — they are meaningless for a single file — so a
// manifest that confuses this kind with 'archive' or
// 'distroPackage' fails validation instead of silently dropping
// fields (zod objects strip unknown keys by default; the older
// archive/distroPackage schemas rely on the daemon's validation for
// that check).
export const PluginBundledRawBinarySchema = z
  .object({
    kind: z.literal('binary'),
    name: PluginBundledBinaryNameSchema,
    url: z
      .string()
      .min(1)
      .refine(isValidHttpUrl, 'binary url must be an https URL'),
    sha256: PluginBundledBinarySha256Schema,
    oses: PluginBundledOSListSchema,
  })
  .strict();
export type PluginBundledRawBinary = z.infer<typeof PluginBundledRawBinarySchema>;

export const PluginBundledDistroPackageBinarySchema = z.object({
  kind: z.literal('distroPackage'),
  name: PluginBundledBinaryNameSchema,
  sha256: PluginBundledBinarySha256Schema,
  distro: z.literal('debian'),
  // Distro package name, e.g. 'emacs-nox'. The .deb/.apk filename is
  // derived from package + version + arch by the daemon (Debian
  // filenames drop the epoch, e.g. version '1:30.1+1-6' becomes
  // 'emacs-nox_30.1+1-6_amd64.deb' under pool/main/e/emacs/).
  package: z.string().regex(/^[a-z0-9][a-z0-9+.-]*$/, 'Invalid Debian package name'),
  // Debian *source* package name, e.g. 'gcc-14' for the binary
  // package libgccjit0, or 'emacs' for emacs-nox /
  // emacs-bin-common / emacs-common. The pool path is derived from
  // the source, not the binary package name; when omitted it
  // defaults to `package`. Required whenever the binary package is
  // built from a differently-named source (libgccjit0 ← gcc-14,
  // libisl23 ← isl, libmpc3 ← mpclib3, libmpfr6 ← mpfr4,
  // libasound2t64 / libasound2-data ← alsa-lib, liblcms2-2 ←
  // lcms2) — without it the daemon builds the wrong pool URL and
  // the download 404s.
  source: z.string().regex(/^[a-z0-9][a-z0-9+.-]*$/, 'Invalid Debian source package name').optional(),
  // Full version including epoch where the distro uses one, e.g.
  // '1:30.1+1-6' for Debian trixie emacs-nox.
  version: z.string().regex(/^(?:\d+:)?[0-9][a-zA-Z0-9.+~:-]*$/, 'Invalid Debian version'),
  // Target architecture, e.g. 'amd64' — or 'all' for
  // architecture-independent packages such as emacs-common.
  arch: z.string().regex(/^[a-z0-9][a-z0-9-]*$/, 'Invalid Debian architecture'),
  oses: PluginBundledOSListSchema,
});
export type PluginBundledDistroPackageBinary = z.infer<typeof PluginBundledDistroPackageBinarySchema>;

export const PluginBundledBinarySchema = z.discriminatedUnion('kind', [
  PluginBundledArchiveBinarySchema,
  PluginBundledRawBinarySchema,
  PluginBundledDistroPackageBinarySchema,
]);
export type PluginBundledBinary = z.infer<typeof PluginBundledBinarySchema>;

// Directories the plugin owns that go on PATH, relative to the
// per-plugin directory (e.g. 'usr/bin' for a tree extracted from
// .debs with dpkg-deb -x, or 'bin' for an archive extracted at the
// plugin root). Guard rules, enforced here: relative only — no
// absolute paths, no '..' segments (no escaping the plugin dir), no
// empty segments, no backslashes, no empty string.
export const PluginBinDirSchema = z
  .string()
  .min(1)
  .refine(
    (v) =>
      !v.startsWith('/') &&
      !v.includes('\\') &&
      !v.split('/').some((seg) => seg === '' || seg === '..'),
    'binDirs entries must be relative paths with no ".." and no absolute paths',
  );
export type PluginBinDir = z.infer<typeof PluginBinDirSchema>;

// Extra environment variables the plugin's processes (and interactive
// shells) get, on top of PATH. Keys MUST be valid env-var names
// ([A-Za-z_][A-Za-z0-9_]*), enforced below. Values may reference the
// plugin's own directory via the ${PLUGIN_DIR} placeholder, which the
// daemon/shell integration expands to the per-plugin directory
// (e.g. EMACSDATA='${PLUGIN_DIR}/usr/share/emacs/30.1' points at the
// bundled Emacs data tree). Values are otherwise taken literally.
// Hunt #2 S5-10: loader/interpreter injection variables must never be
// settable from a plugin manifest -- they would turn any plugin process
// (or interactive shell that inherits them) into code execution.
const FORBIDDEN_PLUGIN_ENV_KEYS = new Set([
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH', 'PATH', 'NODE_OPTIONS', 'PYTHONPATH',
  'PYTHONSTARTUP', 'RUBYOPT', 'PERL5OPT', 'BASH_ENV', 'ENV', 'ZDOTDIR',
]);
export const PluginEnvSchema = z
  .record(z.string(), z.string())
  .refine(
    (env) => Object.keys(env).every((k) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(k)),
    'env keys must be valid environment variable names ([A-Za-z_][A-Za-z0-9_]*)',
  )
  .refine(
    (env) => Object.keys(env).every((k) => !FORBIDDEN_PLUGIN_ENV_KEYS.has(k)),
    'env must not set loader/interpreter injection variables (LD_PRELOAD, PATH, NODE_OPTIONS, ...)',
  );
export type PluginEnv = z.infer<typeof PluginEnvSchema>;

// Provenance: which repo a plugin definition comes from (Batch 0,
// custom plugin repos design §8.1). Built-in definitions resolve to the
// monorepo today and to the `axonwall/plugins` submodule once Batch 1
// moves them; a custom repo fills in its own name/URL/pinned ref.
// `verification` reserves the per-repo catalog-signature fields (same
// mechanism as the docs bundle: sha256 + detached signature over the
// checksum file, verified against the key pinned at registration). The
// trust model (D2) is decided later — nothing verifies these fields yet,
// and a registered repo is trusted as much as the monorepo itself.
export const OFFICIAL_MONOREPO_SOURCE_REPOS = [
  'Eluvixos/eluvixos',
  'axonwall/axonwall',
] as const;

export const OFFICIAL_PLUGINS_SOURCE_REPOS = [
  'Eluvixos/plugins',
  'axonwall/plugins',
] as const;

export const ALLOWLISTED_OFFICIAL_PLUGIN_REPOS = [
  ...OFFICIAL_MONOREPO_SOURCE_REPOS,
  ...OFFICIAL_PLUGINS_SOURCE_REPOS,
] as const;

const OFFICIAL_MONOREPO_REPOS_LOWER = new Set(
  OFFICIAL_MONOREPO_SOURCE_REPOS.map((repo) => repo.toLowerCase()),
);
const OFFICIAL_PLUGINS_REPOS_LOWER = new Set(
  OFFICIAL_PLUGINS_SOURCE_REPOS.map((repo) => repo.toLowerCase()),
);

export function isAllowlistedOfficialPluginRepo(repo: string): boolean {
  const lower = repo.toLowerCase();
  return OFFICIAL_MONOREPO_REPOS_LOWER.has(lower) || OFFICIAL_PLUGINS_REPOS_LOWER.has(lower);
}

export function areEquivalentOfficialPluginRepos(a: string, b: string): boolean {
  const al = a.toLowerCase();
  const bl = b.toLowerCase();
  if (al === bl) return true;
  if (OFFICIAL_MONOREPO_REPOS_LOWER.has(al) && OFFICIAL_MONOREPO_REPOS_LOWER.has(bl)) return true;
  if (OFFICIAL_PLUGINS_REPOS_LOWER.has(al) && OFFICIAL_PLUGINS_REPOS_LOWER.has(bl)) return true;
  return false;
}

export const PluginSourceSchema = z.object({
  repo: z.string().min(1),
  url: z.string().url().optional(),
  ref: z
    .string()
    .regex(/^[0-9a-f]{40}$|^[0-9a-f]{64}$/, 'source ref must be a pinned commit SHA')
    .optional(),
  // Hunt #2 S5-10: official must be claimed explicitly, never by
  // default, and a non-allowlisted repo claiming it must carry
  // catalog verification fields (checked in the superRefine below).
  official: z.boolean().default(false),
  verification: z
    .object({
      catalogSha256: z
        .string()
        .regex(/^[0-9a-f]{64}$/, 'catalogSha256 must be a 64-char hex digest')
        .optional(),
      signatureAlgorithm: z.string().optional(),
      signingKeyFingerprint: z.string().optional(),
    })
    .optional(),
}).superRefine((source, ctx) => {
  const allowlisted = isAllowlistedOfficialPluginRepo(source.repo);
  if (source.official && !allowlisted) {
    const v = source.verification;
    if (!v?.catalogSha256 || !v?.signatureAlgorithm || !v?.signingKeyFingerprint) {
      ctx.addIssue({
        code: 'custom',
        path: ['official'],
        message:
          'official:true from a non-allowlisted repo requires verification.catalogSha256, verification.signatureAlgorithm and verification.signingKeyFingerprint',
      });
    }
  }
});
export type PluginSource = z.infer<typeof PluginSourceSchema>;

// Capability declaration (capability program slice 1.2, design D5/D6):
// `provides` names capability rows this plugin can fill (directory,
// dns-authority, kerberos, mail, ...); multiple plugins may provide the
// same row -- the lightweight and enterprise tiers. `conflicts` names
// plugin ids this plugin cannot run alongside (e.g. freeipa conflicts
// with directory-ldap); entries need not resolve in this catalog.
// Declarative only: the DesiredState backend enum selects the active
// provider and cross-field validation enforces exclusion; these fields
// make that selection legible and console-visible. Shape matches the
// axonwall/plugins catalog contract exactly (^[a-z0-9-]+$, unique).
export const PluginCapabilityListSchema = z
  .array(z.string().regex(/^[a-z0-9-]+$/, 'provides/conflicts entries must match ^[a-z0-9-]+$'))
  .refine((arr) => new Set(arr).size === arr.length, 'provides/conflicts entries must be unique');

const FORBIDDEN_UKI_KCONFIG_SYMBOLS = new Set([
  'CONFIG_MODULES',
  'CONFIG_KEXEC',
  'CONFIG_DEVMEM',
  'CONFIG_PROC_KCORE',
  'CONFIG_DEVKMEM',
  // Hunt #2 S5-S2: string-valued symbols that smuggle a command line /
  // initramfs / firmware payload past the extraCmdline guardrails.
  'CONFIG_CMDLINE',
  'CONFIG_INITRAMFS_SOURCE',
  'CONFIG_EXTRA_FIRMWARE',
  'CONFIG_SYSTEM_TRUSTED_KEYS',
]);

export const UkiKconfigLineSchema = z
  .string()
  .min(8)
  .refine((line) => {
    const trimmed = line.trim();
    const match = /^(CONFIG_[A-Z0-9_]{2,64})=(y|n|"[a-zA-Z0-9_.,:/ -]*")$/.exec(trimmed);
    if (!match) return false;
    const sym = match[1];
    const val = match[2];
    if (FORBIDDEN_UKI_KCONFIG_SYMBOLS.has(sym) && val !== 'n') return false;
    if (sym === 'CONFIG_EFI_STUB' && val === 'n') return false;
    return true;
  }, 'Invalid or forbidden UKI Kconfig line (loadable modules =m and insecure symbols CONFIG_MODULES=y/CONFIG_KEXEC=y/CONFIG_DEVMEM=y/CONFIG_PROC_KCORE=y are forbidden)');

function isSafeUkiDestPath(destPath: string, allowedPrefixes: string[]): boolean {
  if (!destPath.startsWith('/') || destPath.includes('\\') || destPath.includes('\0')) return false;
  const segs = destPath.split('/').filter(Boolean);
  if (segs.length === 0 || segs.some((s) => s === '.' || s === '..')) return false;
  const base = segs[segs.length - 1];
  if (['sh', 'bash', 'ash', 'dash', 'zsh', 'busybox'].includes(base)) return false;
  return allowedPrefixes.some((p) => destPath.startsWith(p) && destPath.length > p.length);
}

export const PluginEdgeUkiBinarySchema = z.object({
  name: z.string().regex(/^[a-zA-Z0-9._-]+$/, 'binary name must be a plain filename'),
  fromBundledBinary: z.string().regex(/^[a-zA-Z0-9._-]+$/).optional(),
  // Hunt #2 S5-S2: hostPath copies a host file into the UKI; require a
  // clean absolute path outside credential stores, and (superRefine on
  // the object below) a pinned sha256 so the copy is verifiable.
  hostPath: z
    .string()
    .refine(
      (p) =>
        p.startsWith('/') &&
        !p.includes('\\') &&
        !p.split('/').some((s) => s === '..') &&
        !/^\/(etc\/(shadow|gshadow|sudoers)|root|home)\//.test(p) &&
        p !== '/etc/shadow',
      'hostPath must be a clean absolute path outside credential stores (/etc/shadow, /root, /home)',
    )
    .optional(),
  destPath: z
    .string()
    .refine(
      (p) => isSafeUkiDestPath(p, ['/usr/bin/', '/usr/libexec/axonwall/']),
      'destPath must stay under /usr/bin/ or /usr/libexec/axonwall/ and cannot be a shell',
    ),
  sha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/, 'sha256 must be a 64-char hex digest')
    .optional(),
}).superRefine((bin, ctx) => {
  if (bin.hostPath && !bin.sha256) {
    ctx.addIssue({
      code: 'custom',
      path: ['sha256'],
      message: 'sha256 is required when hostPath copies a host file into the UKI',
    });
  }
});
export type PluginEdgeUkiBinary = z.infer<typeof PluginEdgeUkiBinarySchema>;

export const PluginEdgeUkiFileSchema = z
  .object({
    destPath: z
      .string()
      .refine(
        (p) => isSafeUkiDestPath(p, ['/etc/', '/usr/share/']),
        'file destPath must stay under /etc/ or /usr/share/',
      ),
    content: z.string().max(256 * 1024).optional(),
    sourceRelPath: z
      .string()
      .refine(
        (p) => !p.startsWith('/') && !p.includes('\\') && !p.split('/').some((s) => s === '..' || s === ''),
        'sourceRelPath must be relative without ..',
      )
      .optional(),
    // No setuid/setgid/sticky bits and no world-writable files in the UKI.
    mode: z.string().regex(/^0?[0-7][0-7][0145]$/, 'mode must not set setuid/setgid/sticky or world-writable bits').default('0644').optional(),
  })
  .refine(
    (f) => f.content !== undefined || f.sourceRelPath !== undefined,
    'either content or sourceRelPath is required',
  );
export type PluginEdgeUkiFile = z.infer<typeof PluginEdgeUkiFileSchema>;

export const PluginEdgeUkiServiceSchema = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/, 'service id must match ^[a-z0-9][a-z0-9-]{0,63}$'),
  binary: z
    .string()
    .refine(
      (p) => isSafeUkiDestPath(p, ['/usr/bin/', '/usr/libexec/axonwall/']),
      'service binary must reside under /usr/bin/ or /usr/libexec/axonwall/',
    ),
  args: z.array(z.string().max(512)).max(64).default([]).optional(),
  env: PluginEnvSchema.optional(),
  restart: z.enum(['always', 'on-failure', 'never']).default('on-failure').optional(),
  autoStart: z.boolean().default(false).optional(),
});
export type PluginEdgeUkiService = z.infer<typeof PluginEdgeUkiServiceSchema>;

export const PluginEdgeUkiContributionSchema = z.object({
  description: z.string().optional(),
  featurePack: z
    .string()
    .regex(/^[a-z0-9-]+$/)
    .optional(),
  goBuildTag: z
    .string()
    .regex(/^[a-z0-9_]+$/)
    .optional(),
  kconfig: z.array(UkiKconfigLineSchema).default([]).optional(),
  binaries: z.array(PluginEdgeUkiBinarySchema).default([]).optional(),
  files: z.array(PluginEdgeUkiFileSchema).default([]).optional(),
  services: z.array(PluginEdgeUkiServiceSchema).default([]).optional(),
});
export type PluginEdgeUkiContribution = z.infer<typeof PluginEdgeUkiContributionSchema>;

export const UKI_KERNEL_FEATURE_PACKS = [
  'nic-intel-all',
  'nic-realtek',
  'nic-broadcom',
  'nic-usb',
  'storage-nvme-sata',
  'storage-usb',
  'ebpf-btf',
  'watchdog-hw',
  'routing-vlan-bond',
  'threat-harvester',
] as const;
export type UkiKernelFeaturePack = (typeof UKI_KERNEL_FEATURE_PACKS)[number];

export const UkiCustomBuildSpecSchema = z.object({
  name: z
    .string()
    .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/, 'build name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$')
    .default('custom-edge-uki'),
  skuProfile: z
    .enum(['sku-vm-virtio', 'sku-x86-intel-n100-i226', 'sku-x86-enterprise-10g-25g', 'sku-arm64-router'])
    .default('sku-vm-virtio'),
  mode: z.enum(['initramfs-only', 'full-uki']).default('initramfs-only'),
  goamd64: z.enum(['', 'v1', 'v2', 'v3', 'v4']).default('').optional(),
  kcflags: z
    .string()
    .max(256)
    .regex(/^[A-Za-z0-9_+=.,:/ -]*$/, 'kcflags must be plain compiler flags (no shell metacharacters)')
    .refine((v) => !/(^|\s)-{1,2}(o|MF|MT|include|imacros|specs|wrapper|B)\b/.test(v), 'kcflags must not redirect compiler output/includes')
    .optional(),
  features: z.array(z.enum(UKI_KERNEL_FEATURE_PACKS)).default([]),
  customKconfig: z.array(UkiKconfigLineSchema).default([]),
  pluginIds: z.array(z.string().regex(/^[a-z0-9-]+$/)).default([]),
  extraBinaries: z.array(PluginEdgeUkiBinarySchema).default([]).optional(),
  extraFiles: z.array(PluginEdgeUkiFileSchema).default([]).optional(),
  extraServices: z.array(PluginEdgeUkiServiceSchema).default([]).optional(),
  extraCmdline: z
    .string()
    .max(1024)
    .refine(
      (v) => !/[\r\n;"'`$]/.test(v) && !/(^|\s)(init|rdinit|rd\.break|emergency|systemd\.unit)=/.test(v),
      'extraCmdline must not override init/rdinit or break into an emergency shell',
    )
    .optional(),
  hubUrl: z.string().refine(isSafeFetchUrl, { message: 'hubUrl must be https (http only to loopback)' }).optional(),
  signKexec: z.boolean().default(false).optional(),
});
export type UkiCustomBuildSpec = z.infer<typeof UkiCustomBuildSpecSchema>;

export const PluginManifestSchema = z.object({
  id: z.string().regex(/^[a-z0-9-]+$/, 'plugin id must match ^[a-z0-9-]+$'),
  name: z.string().min(1),
  version: z.string().min(1),
  source: PluginSourceSchema.optional(),
  category: PluginCategorySchema.default('extension').optional(),
  defaultEnabled: z.boolean().optional(),
  dependencies: z.array(z.string().regex(/^[a-z0-9-]+$/, 'dependency must be a plugin id')).default([]).optional(),
  provides: PluginCapabilityListSchema.optional(),
  conflicts: PluginCapabilityListSchema.optional(),
  description: z.string().default(''),
  author: z.string().default('EluvixOS Community'),
  systemdUnits: z
    .array(z.string().regex(/^[A-Za-z0-9@_-]+(\.[A-Za-z0-9@_-]+)*$/, 'systemdUnits entries must be plain unit names'))
    .default([]),
  privileges: z
    .array(z.string().regex(/^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$/, 'privileges must be dotted lowercase identifiers'))
    .default([]),
  ldapIntegration: PluginLdapIntegrationSpecSchema.optional(),
  nftHooks: z.array(z.object({
    table: z.string().regex(/^(inet|ip|ip6|arp|bridge|netdev) [a-zA-Z_][a-zA-Z0-9_]*$/, 'nftHooks.table must be "<family> <name>"'),
    chain: z.string().regex(/^[a-zA-Z_][a-zA-Z0-9_]*$/, 'nftHooks.chain must be a plain chain name'),
    priority: z.number().int().min(-1000).max(1000),
  })).optional(),
  menuEntry: z.object({
    title: z.string(),
    path: z
      .string()
      .regex(/^\/[A-Za-z0-9/_-]*$/, 'menuEntry.path must be an absolute in-app path')
      .refine((p) => !p.split('/').some((s) => s === '..'), 'menuEntry.path must not contain ..'),
    icon: z.string().optional(),
  }).optional(),
  packages: z.object({
    debian: z.array(z.string().regex(/^[a-z0-9][a-z0-9+.-]*$/, 'invalid package name')).default([]),
    alpine: z.array(z.string().regex(/^[a-z0-9][a-z0-9+._-]*$/, 'invalid package name')).default([]),
    arch: z.array(z.string().regex(/^[a-z0-9][a-z0-9+._-]*$/, 'invalid package name')).default([]),
  }).optional(),
  cliBinaries: z
    .array(z.string().regex(/^[A-Za-z0-9._-]+$/, 'cliBinaries entries must be plain binary names'))
    .optional(),
  // Bundled binaries shipped with the plugin (downloaded + verified +
  // extracted into the plugin's own directory, never installed into
  // the system). Additive alongside cliBinaries/RequiredBinaries,
  // which keep working as-is.
  binaries: z
    .array(PluginBundledBinarySchema)
    .refine(
      (arr) => new Set(arr.map((b) => b.name)).size === arr.length,
      'binaries entries must have unique names',
    )
    .optional(),
  // Plugin-owned directories (relative to the per-plugin directory)
  // added to PATH for daemon invocations and interactive shells.
  binDirs: z.array(PluginBinDirSchema).optional(),
  // Extra per-plugin environment variables (see PluginEnvSchema).
  env: PluginEnvSchema.optional(),
  // Optional Edge NGFW UKI builder contributions (Kconfig symbols, static binaries,
  // data files, and zero-shell PID 1 companion service specs).
  edgeUki: PluginEdgeUkiContributionSchema.optional(),
}).superRefine((manifest, ctx) => {
  if (manifest.conflicts?.includes(manifest.id)) {
    ctx.addIssue({
      code: 'custom',
      path: ['conflicts'],
      message: "conflicts must not include the plugin's own id",
    });
  }
});
export type PluginManifest = z.infer<typeof PluginManifestSchema>;

export const InstalledPluginRecordSchema = z.object({
  id: z.string(),
  enabled: z.boolean().default(true),
  installedAt: z.string().optional(),
  config: z.record(z.string(), z.any()).optional(),
});
export type InstalledPluginRecord = z.infer<typeof InstalledPluginRecordSchema>;

export const AiProviderTypeSchema = z.enum([
  'antigravity',
  'ollama',
  'claude-code',
  'codex',
  'vllm',
]);
export type AiProviderType = z.infer<typeof AiProviderTypeSchema>;

export const AntigravitySettingsSchema = z.object({
  endpoint: z.string().default('https://generativelanguage.googleapis.com/v1beta'),
  apiKey: z.string().optional(),
  model: z.string().default('gemini-2.5-pro'),
  thinkingBudget: z.number().int().default(1024),
});
export type AntigravitySettings = z.infer<typeof AntigravitySettingsSchema>;

export const OllamaSettingsSchema = z.object({
  endpoint: z.string().default('http://127.0.0.1:11434'),
  model: z.string().default('llama3.3:latest'),
  temperature: z.number().min(0).max(2).default(0.2),
});
export type OllamaSettings = z.infer<typeof OllamaSettingsSchema>;

export const ClaudeCodeSettingsSchema = z.object({
  endpoint: z.string().default('https://api.anthropic.com/v1'),
  apiKey: z.string().optional(),
  model: z.string().default('claude-3-7-sonnet-20250219'),
  extendedThinking: z.boolean().default(true),
});
export type ClaudeCodeSettings = z.infer<typeof ClaudeCodeSettingsSchema>;

export const CodexSettingsSchema = z.object({
  endpoint: z.string().default('https://api.openai.com/v1'),
  apiKey: z.string().optional(),
  model: z.string().default('gpt-4o'),
  temperature: z.number().min(0).max(2).default(0.2),
});
export type CodexSettings = z.infer<typeof CodexSettingsSchema>;

export const VllmSettingsSchema = z.object({
  endpoint: z.string().default('http://127.0.0.1:8000/v1'),
  apiKey: z.string().optional(),
  model: z.string().default('qwen2.5-coder-32b-instruct'),
  maxTokens: z.number().int().default(4096),
});
export type VllmSettings = z.infer<typeof VllmSettingsSchema>;

export const AiConfigSchema = z.object({
  enabled: z.boolean().default(false),
  activeProvider: AiProviderTypeSchema.default('antigravity'),
  systemContextInference: z.boolean().default(true),
  autoAuditOnSave: z.boolean().default(false),
  providers: z.object({
    antigravity: AntigravitySettingsSchema.prefault({}),
    ollama: OllamaSettingsSchema.prefault({}),
    claudeCode: ClaudeCodeSettingsSchema.prefault({}),
    codex: CodexSettingsSchema.prefault({}),
    vllm: VllmSettingsSchema.prefault({}),
  }).prefault({}),
});
export type AiConfig = z.infer<typeof AiConfigSchema>;

export const SATELLITE_SKU_PROFILES = [
  'sku-vm-virtio',
  'sku-x86-intel-n100-i226',
  'sku-x86-mini-pc',
  'sku-x86-enterprise-10g-25g',
  'sku-arm64-router',
  'generic-edge',
] as const;

export const EdgePortForwardSchema = z.object({
  proto: z.enum(['tcp', 'udp']),
  wanPort: z.number().int().min(1).max(65535),
  targetIp: z.string(),
  targetPort: z.number().int().min(1).max(65535),
  destinationIp: z.string().optional(),
  snat: z.boolean().optional(),
  enabled: z.boolean().optional(),
  serviceId: z.string().optional(),
  comment: z.string().optional(),
});
export type EdgePortForward = z.infer<typeof EdgePortForwardSchema>;

export const EdgeVrrpConfigSchema = z.object({
  enabled: z.boolean().default(false),
  vrid: z.number().int().min(1).max(255).default(51),
  interface: z.string().optional(),
  priority: z.number().int().min(1).max(255).default(100),
  nopreempt: z.boolean().optional(),
  advertIntSec: z.number().int().min(1).max(10).default(1).optional(),
  authPassword: z.string().optional(),
  virtualIps: z.array(z.string()).default([]),
});
export type EdgeVrrpConfig = z.infer<typeof EdgeVrrpConfigSchema>;

export const SatelliteNodeSchema = z.object({
  id: z.string().regex(/^[a-zA-Z0-9._-]{1,64}$/, 'Invalid satellite node ID'),
  name: z.string(),
  role: z.enum(['satellite', 'edge-ngfw']).default('satellite').optional(),
  edgePlacement: z.enum(['hosted', 'dedicated']).default('hosted').optional(),
  edgeRole: z.enum(['primary', 'standby', 'break-glass', 'standalone']).optional(),
  haState: z.enum(['active', 'standby', 'standalone']).default('standalone').optional(),
  ipv6Mode: z.enum(['disabled', 'auto', 'static', 'delegated', 'ula-only']).default('auto').optional(),
  wanIpv6Prefix: z.string().optional(),
  disabledIpv6Interfaces: z.array(z.string()).optional(),
  hardwareOffload: z.boolean().default(false).optional(),
  portForwards: z.array(EdgePortForwardSchema).optional(),
  ipv6Allow: z.array(z.object({
    proto: z.enum(['tcp', 'udp', 'ipv6-icmp']),
    dstIp6: z.string(),
    dstPort: z.number().int().min(1).max(65535).optional(),
    comment: z.string().optional(),
  })).optional(),
  zones: z.array(z.object({
    name: z.string(),
    vlanId: z.number().int().min(1).max(4094),
    ipv4Cidr: z.string(),
    ipv6Mode: z.enum(['disabled', 'auto', 'static', 'delegated', 'ula-only']).default('delegated'),
    isolateClients: z.boolean().default(false).optional(),
    allowInternet: z.boolean().default(true).optional(),
  })).optional(),
  skuProfile: z.enum(SATELLITE_SKU_PROFILES).default('sku-vm-virtio').optional(),
  fastpathOffload: z.boolean().default(true).optional(),
  wanInterface: z.string().default('eth0').optional(),
  lanInterface: z.string().default('eth1').optional(),
  syncInterface: z.string().optional(),
  wanAddress: z.string().optional(),
  wanGateway: z.string().optional(),
  lanAddress: z.string().optional(),
  syncAddress: z.string().optional(),
  vrrp: EdgeVrrpConfigSchema.optional(),
  arch: z.enum(['mipsle', 'arm64', 'amd64', 'armv7', 'unknown']).default('unknown'),
  os: z.string().default('Linux'),
  // D16: no invented defaults. A node whose address was never reported
  // persists as unknown (undefined) instead of 127.0.0.1 — the loopback
  // default used to be written to fleet.yaml as if it were the node's
  // real address.
  ip: z.string().optional(),
  lastSeen: z.string().optional(),
  status: z.enum(['online', 'offline', 'enrolling', 'degraded']).default('enrolling'),
  ztpToken: z.string().optional(),
  wireguard: z.object({
    // D16: same — no invented 10.99.0.2/24 default. Tunnel IPs are
    // allocated explicitly (with a collision check) at enrollment time.
    tunnelIp: z.string().optional(),
    publicKey: z.string().optional(),
    endpoint: z.string().optional(),
    connected: z.boolean().default(false),
  }).prefault({}),
  wifi: z.array(z.object({
    radio: z.string(),
    ssid: z.string(),
    channel: z.number().int().optional(),
    security: z.enum(['wpa2-psk', 'wpa3-sae', 'wpa3-enterprise', 'open']).default('wpa3-sae'),
    fastRoaming: z.object({
      enabled: z.boolean().default(false),
      mobilityDomain: z.string().optional(), // 4 hex digits, e.g. "a1b2"
    }).optional(),
    clientsCount: z.number().int().default(0),
    enabled: z.boolean().default(true),
  })).optional(),
  metrics: z.object({
    cpuUsagePercent: z.number().default(0),
    memUsagePercent: z.number().default(0),
    uptimeSeconds: z.number().int().default(0),
    activeConns: z.number().int().default(0),
    offloadedConns: z.number().int().default(0).optional(),
    rxBytesTotal: z.number().int().default(0),
    txBytesTotal: z.number().int().default(0),
    pid1Mode: z.boolean().optional(),
    kernelVersion: z.string().optional(),
    skuProfile: z.enum(SATELLITE_SKU_PROFILES).optional(),
    ukiSlot: z.enum(['A', 'B']).optional(),
    embeddedPlugins: z.array(z.string()).optional(),
    runningCompanions: z.number().int().optional(),
    vrrpState: z.enum(['MASTER', 'BACKUP', 'DISABLED']).optional(),
    vrrpMasterIp: z.string().optional(),
    memTotalBytes: z.number().int().nonnegative().optional(),
    memAvailBytes: z.number().int().nonnegative().optional(),
    cpuTempC: z.number().optional(),
    cpuCores: z.number().int().nonnegative().optional(),
    cpuModel: z.string().optional(),
    boardName: z.string().optional(),
    cidataTotalBytes: z.number().int().nonnegative().optional(),
    cidataFreeBytes: z.number().int().nonnegative().optional(),
    disks: z.array(z.object({
      device: z.string(),
      model: z.string().optional(),
      sizeBytes: z.number().int().nonnegative(),
      rotational: z.boolean().optional(),
    })).optional(),
    nics: z.array(z.object({
      device: z.string(),
      mac: z.string().optional(),
      operState: z.string().optional(),
      speedMbps: z.number().int().nonnegative().optional(),
      driver: z.string().optional(),
      rxBytes: z.number().int().nonnegative(),
      txBytes: z.number().int().nonnegative(),
      rxErrors: z.number().int().nonnegative().optional(),
      txErrors: z.number().int().nonnegative().optional(),
      rxDropped: z.number().int().nonnegative().optional(),
      txDropped: z.number().int().nonnegative().optional(),
    })).optional(),
  }).optional(),
  activePolicyVersion: z.number().int().default(1),
  edgeVault: z.object({
    enabled: z.boolean().default(true),
    maxDiskUsagePercent: z.number().int().min(10).max(98).default(85),
    maxTotalGB: z.number().nonnegative().optional(),
    backupRateLimitMBps: z.number().int().min(1).max(2000).default(32),
    masterRateLimitMBps: z.number().int().min(1).max(2000).default(4),
    pauseBulkOnMaster: z.boolean().default(true),
    requireEncrypted: z.boolean().default(true),
    hubVerifyPubKeyHex: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
    tiers: z.object({
      'control-plane': z.object({ enabled: z.boolean().default(true), maxGB: z.number().nonnegative().optional(), maxObjects: z.number().int().min(0).default(0), retentionHours: z.number().int().min(0).default(0), allowAutoPrune: z.boolean().default(true) }).optional(),
      'audit-ledger': z.object({ enabled: z.boolean().default(true), maxGB: z.number().nonnegative().optional(), maxObjects: z.number().int().min(0).default(0), retentionHours: z.number().int().min(0).default(0), allowAutoPrune: z.boolean().default(true) }).optional(),
      'golden-artifacts': z.object({ enabled: z.boolean().default(true), maxGB: z.number().nonnegative().optional(), maxObjects: z.number().int().min(0).default(0), retentionHours: z.number().int().min(0).default(0), allowAutoPrune: z.boolean().default(true) }).optional(),
      'vm-deltas': z.object({ enabled: z.boolean().default(true), maxGB: z.number().nonnegative().optional(), maxObjects: z.number().int().min(0).default(0), retentionHours: z.number().int().min(0).default(0), allowAutoPrune: z.boolean().default(true) }).optional(),
      'ha-witness': z.object({ enabled: z.boolean().default(true), maxGB: z.number().nonnegative().optional(), maxObjects: z.number().int().min(0).default(0), retentionHours: z.number().int().min(0).default(0), allowAutoPrune: z.boolean().default(false) }).optional(),
    }).strict().optional(),
  }).optional(),
});
export type SatelliteNode = z.infer<typeof SatelliteNodeSchema>;

export const SatelliteFleetConfigSchema = z.object({
  enabled: z.boolean().default(true),
  listenPort: z.number().int().default(2966),
  defaultHeartbeatIntervalSec: z.number().int().default(30),
  watchdogTimeoutSec: z.number().int().default(60),
  nodes: z.array(SatelliteNodeSchema).default([]),
});
export type SatelliteFleetConfig = z.infer<typeof SatelliteFleetConfigSchema>;

export const ZeroTrustAppSchema = z.object({
  id: z.string().uuid().optional(),
  name: z.string().min(1),
  publicHostname: z.string().min(1),
  internalUpstream: z.string().min(1), // e.g. "http://10.0.0.5:8080"
  allowedRoles: z.array(z.string()).default(['admin']),
  // Deliberate open access: any authenticated session may use the app.
  // Distinct from an empty allowedRoles list, which the gateway
  // authorizer treats as admin-only (fail closed, audit B-S3); the
  // previous 'user' default entry was dropped — it is not an
  // appliance role (admin | operator | readonly) and never matched.
  allowAnyAuthenticated: z.boolean().default(false),
  enabled: z.boolean().default(true),
  description: z.string().max(255).default(''),
});
export type ZeroTrustApp = z.infer<typeof ZeroTrustAppSchema>;

export const ZeroTrustConfigSchema = z.object({
  enabled: z.boolean().default(false),
  apps: z.array(ZeroTrustAppSchema).default([]),
});
export type ZeroTrustConfig = z.infer<typeof ZeroTrustConfigSchema>;

export const WELL_KNOWN_KNOCK_SEQUENCE: readonly number[] = [41821, 52913, 38477];

// R5-D-M1: the sequence above is the publicly-known default that used to be
// substituted silently at every layer. It must never be generated or used as
// a fallback again — it is only kept so the compiler/UI can warn when a
// stored sequence still equals it.
export function isWellKnownKnockSequence(sequence: readonly number[] | undefined | null): boolean {
  if (!sequence || sequence.length !== WELL_KNOWN_KNOCK_SEQUENCE.length) return false;
  return WELL_KNOWN_KNOCK_SEQUENCE.every((p, i) => sequence[i] === p);
}

// R5-D-M1: per-box random knock sequence (3 distinct ports, 1024–65535).
// Uses globalThis.crypto so it works in Node and in the browser console.
export function generateRandomKnockSequence(count = 3): number[] {
  const ports = new Set<number>();
  const randomPort = (): number => {
    const buf = new Uint32Array(1);
    globalThis.crypto.getRandomValues(buf);
    return 1024 + (Number(buf[0]) % (65535 - 1024 + 1));
  };
  while (ports.size < count) ports.add(randomPort());
  return [...ports];
}

export const HeadscalePortKnockSchema = z.object({
  enabled: z.boolean().default(false),
  protocol: z.enum(['tcp', 'udp']).default('udp'),
  // R5-D-M1: no default sequence. Absent means "no sequence configured":
  // the compiler disables knocking with a warning instead of substituting
  // the publicly-known constant, and the console generates a random
  // sequence at first enable.
  sequence: z.array(z.number().int().min(1024).max(65535)).min(2).max(5).optional(),
  stepTimeoutSec: z.number().int().min(3).max(60).default(15),
  openDurationSec: z.number().int().min(60).max(86400).default(900),
});
export type HeadscalePortKnock = z.infer<typeof HeadscalePortKnockSchema>;

export const HeadscaleWanInviteSchema = z.object({
  enabled: z.boolean().default(false),
  hostname: z.string().max(253).default(''),
  bindPort: z.number().int().min(1).max(65535).default(8443),
  certName: z.string().max(128).default('hub'),
  autoWindow: z.boolean().default(true),
  requirePin: z.boolean().default(false),
  allowedCidrs: z.array(z.string()).default([]),
  exposeHeadscaleControl: z.boolean().default(false),
  portKnocking: HeadscalePortKnockSchema.optional(),
});
export type HeadscaleWanInvite = z.infer<typeof HeadscaleWanInviteSchema>;

export const HeadscaleConfigSchema = z.object({
  enabled: z.boolean().default(false),
  magicDnsDomain: z.string().default('tailnet.axonwall.local'),
  serverUrl: z.string().optional(),
  portalUrl: z.string().optional(),
  // Audit 2026-12-14 M-14: Headscale mesh self-registration defaults
  // OFF (opt-in per tenant). Previously `z.boolean().optional()` with
  // a `!== false` resolver defaulted an absent value to ON, letting
  // any authenticated console user enrol devices.
  allowSelfRegistration: z.boolean().default(false),
  defaultKeyExpiryHours: z.number().int().min(1).max(720).optional(),
  wanInvite: HeadscaleWanInviteSchema.optional(),
});
export type HeadscaleConfig = z.infer<typeof HeadscaleConfigSchema>;

export const GeoIpModeSchema = z.enum(['block', 'allow']);
export const GeoIpDirectionSchema = z.enum(['in', 'out', 'both']);

export const GeoIpConfigSchema = z.object({
  enabled: z.boolean().default(false),
  mode: GeoIpModeSchema.default('block'),
  direction: GeoIpDirectionSchema.default('in'),
  countries: z.array(z.string().length(2)).default([]),
  excludedSubnets: z.array(z.string()).default(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8']),
  log: z.boolean().default(true),
  description: z.string().max(255).default(''),
});
export type GeoIpConfig = z.infer<typeof GeoIpConfigSchema>;

export const SsoProviderSchema = z.enum(['oidc', 'entra', 'okta', 'google']);

export const SsoRoleMappingSchema = z.object({
  idpGroup: z.string().min(1),
  role: z.enum(['admin', 'operator', 'readonly', 'vpn_user']),
});
export type SsoRoleMapping = z.infer<typeof SsoRoleMappingSchema>;

export const SsoConfigSchema = z.object({
  enabled: z.boolean().default(false),
  provider: SsoProviderSchema.default('oidc'),
  displayName: z.string().default('Enterprise SSO'),
  issuerUrl: z.string().default(''),
  clientId: z.string().default(''),
  clientSecret: z.string().default(''),
  redirectUri: z.string().default(''),
  scopes: z.array(z.string()).default(['openid', 'profile', 'email', 'groups']),
  groupClaim: z.string().default('groups'),
  roleMappings: z.array(SsoRoleMappingSchema).default([
    { idpGroup: 'Axonwall-Admins', role: 'admin' },
    { idpGroup: 'Axonwall-Operators', role: 'operator' },
    { idpGroup: 'Axonwall-Auditors', role: 'readonly' },
  ]),
});
export type SsoConfig = z.infer<typeof SsoConfigSchema>;

// =============================================================================
// Core Appliance Capabilities & Modular Roles (Firewall / NAS / K3s + OpenEBS)
// =============================================================================

export const CoreCapabilitiesSchema = z.object({
  firewallEnabled: z.boolean().default(true),
  nasEnabled: z.boolean().default(false),
  k3sEnabled: z.boolean().default(false),
  virtEnabled: z.boolean().default(false),
  vigilanteEnabled: z.boolean().default(false),
});
export type CoreCapabilities = z.infer<typeof CoreCapabilitiesSchema>;

export const ZfsTopologySchema = z.enum([
  'stripe',
  'mirror',
  'raidz1',
  'raidz2',
  'raidz3',
  'draid1',
  'draid2',
  'draid3',
]);
export type ZfsTopology = z.infer<typeof ZfsTopologySchema>;

export const ZfsCompressionSchema = z.enum(['lz4', 'zstd', 'gzip', 'off']);
export type ZfsCompression = z.infer<typeof ZfsCompressionSchema>;

export const ZfsSpecialSmallBlocksSchema = z.enum([
  '0',
  '4K',
  '8K',
  '16K',
  '32K',
  '64K',
  '128K',
]);
export type ZfsSpecialSmallBlocks = z.infer<typeof ZfsSpecialSmallBlocksSchema>;

export const ZfsPoolSchema = z.object({
  name: z.string().min(1).regex(/^[a-zA-Z][a-zA-Z0-9_-]*$/),
  topology: ZfsTopologySchema.default('mirror'),
  dataDisks: z.array(z.string()).min(1),
  cacheDisks: z.array(z.string()).default([]),
  logDisks: z.array(z.string()).default([]),
  spareDisks: z.array(z.string()).default([]),
  specialDisks: z.array(z.string()).default([]).optional(),
  dedupDisks: z.array(z.string()).default([]).optional(),
  specialSmallBlocks: ZfsSpecialSmallBlocksSchema.default('0').optional(),
  ashift: z.number().int().min(9).max(16).default(12),
  autotrim: z.boolean().default(true),
  trimScheduleCron: z.string().default('0 4 * * 6').optional(),
  compression: ZfsCompressionSchema.default('lz4'),
  scrubScheduleCron: z.string().default('0 2 * * 0'),
  description: z.string().max(255).default(''),
});
export type ZfsPool = z.infer<typeof ZfsPoolSchema>;

export const ZfsDatasetEncryptionObjectSchema = z.object({
  enabled: z.boolean(),
  algorithm: z.string().default('aes-256-gcm'),
  keyFormat: z.enum(['passphrase', 'hex', 'raw']).optional(),
  externalSecretRef: z.string().optional(),
});
export type ZfsDatasetEncryptionObject = z.infer<typeof ZfsDatasetEncryptionObjectSchema>;

export const ZfsAclEntrySchema = z.object({
  tag: z.string().min(1),
  qualifier: z.string().optional(),
  perms: z.string().optional(),
  flags: z.string().optional(),
  type: z.enum(['ALLOW', 'DENY', 'allow', 'deny']).optional(),
});
export type ZfsAclEntry = z.infer<typeof ZfsAclEntrySchema>;

export const NasAclPolicySchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  dataset: z.string().optional(),
  aclMode: z.enum(['passthrough', 'restricted', 'discard', 'groupmask']).default('passthrough'),
  aclType: z.enum(['POSIX', 'NFS4', 'POSIXACL', 'NFSV4', 'OFF']).default('NFS4'),
  entries: z.array(ZfsAclEntrySchema).default([]),
  unmappedSids: z.array(z.string()).default([]),
  builtin: z.boolean().optional(),
});
export type NasAclPolicy = z.infer<typeof NasAclPolicySchema>;

export const ZfsReplicationTaskSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  sourceDatasets: z.array(z.string().min(1)).default([]),
  targetDataset: z.string().min(1),
  transport: z.enum(['SSH', 'LOCAL']).default('SSH'),
  scheduleCron: z.string().default('0 0 * * *'),
  retentionPolicy: z
    .object({
      policy: z.enum(['SOURCE', 'CUSTOM', 'NONE']).default('SOURCE'),
      lifetimeValue: z.number().int().min(0).optional(),
      lifetimeUnit: z.string().optional(),
    })
    .default({ policy: 'SOURCE' }),
  credentialsSecretRef: z.string().optional(),
  recursive: z.boolean().default(true).optional(),
  enabled: z.boolean().default(true),
});
export type ZfsReplicationTask = z.infer<typeof ZfsReplicationTaskSchema>;

export const NvmeofNamespaceSchema = z.object({
  nsid: z.number().int().min(1).default(1),
  devicePath: z.string().min(1),
  deviceType: z.enum(['ZVOL', 'FILE']).default('ZVOL'),
  enabled: z.boolean().default(true),
});
export type NvmeofNamespace = z.infer<typeof NvmeofNamespaceSchema>;

export const NvmeofPortSchema = z.object({
  id: z.string().optional(),
  transport: z.enum(['TCP', 'RDMA', 'FC']).default('TCP'),
  addr: z.string().default('0.0.0.0'),
  port: z.number().int().min(1).max(65535).default(4420),
});
export type NvmeofPort = z.infer<typeof NvmeofPortSchema>;

export const NvmeofSubsystemSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  nqn: z.string().min(1),
  serial: z.string().default(''),
  namespaces: z.array(NvmeofNamespaceSchema).default([]),
  ports: z.array(NvmeofPortSchema).default([]),
  allowedHosts: z.array(z.string()).default([]),
  enabled: z.boolean().default(false),
});
export type NvmeofSubsystem = z.infer<typeof NvmeofSubsystemSchema>;

export const ZfsDatasetSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  pool: z.string().min(1).default('tank'),
  type: z.enum(['filesystem', 'zvol']).default('filesystem'),
  compression: ZfsCompressionSchema.default('lz4'),
  dedup: z.enum(['off', 'on']).default('off'),
  quotaGb: z.number().nonnegative().default(0),
  refQuotaGb: z.number().nonnegative().default(0).optional(),
  refReservationGb: z.number().nonnegative().default(0).optional(),
  recordSize: z.enum(['4K', '16K', '64K', '128K', '512K', '1M']).default('128K'),
  specialSmallBlocks: ZfsSpecialSmallBlocksSchema.optional(),
  atime: z.enum(['on', 'off']).default('off').optional(),
  sync: z.enum(['standard', 'always', 'disabled']).default('standard').optional(),
  volSizeGb: z.number().nonnegative().default(10),
  encryption: z
    .union([
      z.enum([
        'off',
        'aes-256-gcm',
        'aes-256-ccm',
        'aes-128-gcm',
        'aes-128-ccm',
        'aes-192-gcm',
        'aes-192-ccm',
      ]),
      ZfsDatasetEncryptionObjectSchema,
    ])
    .default('off'),
  keyFormat: z.enum(['passphrase', 'hex', 'raw']).default('hex').optional(),
  keyLocation: z
    .string()
    .regex(/^(prompt|file:\/\/\/etc\/(?:eluvixos|axonwall)\/zfs-keys\/[a-zA-Z0-9._-]+)$/, 'Key location must be prompt or file:///etc/eluvixos/zfs-keys/<id>')
    .optional(),
  aclMode: z.enum(['passthrough', 'restricted', 'discard', 'groupmask']).default('passthrough'),
  aclType: z.enum(['POSIX', 'NFS4', 'POSIXACL', 'NFSV4', 'OFF']).optional(),
  replicateToHaPeer: z.boolean().default(true),
  description: z.string().max(255).default(''),
});
export type ZfsDataset = z.infer<typeof ZfsDatasetSchema>;

export const ZfsSnapshotPolicySchema = z.object({
  id: z.string().optional(),
  dataset: z.string().min(1),
  interval: z.enum(['hourly', 'daily', 'weekly']).default('hourly'),
  keepCount: z.number().int().min(1).max(1000).default(24),
  replicateToHaPeer: z.boolean().default(true),
  enabled: z.boolean().default(true),
});
export type ZfsSnapshotPolicy = z.infer<typeof ZfsSnapshotPolicySchema>;

export const SmbShareSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  path: z.string().min(1),
  comment: z.string().max(255).default(''),
  readOnly: z.boolean().default(false),
  guestOk: z.boolean().default(false),
  browseable: z.boolean().default(true),
  timeMachine: z.boolean().default(false),
  shadowCopies: z.boolean().default(true),
  recycleBin: z.boolean().default(false).optional(),
  auditLog: z.boolean().default(false).optional(),
  validUsers: z.array(z.string()).default([]),
  hostsAllow: z.array(z.string()).default([]),
  enabled: z.boolean().default(true),
});
export type SmbShare = z.infer<typeof SmbShareSchema>;

export const NfsExportSchema = z
  .object({
    id: z.string().optional(),
    path: z.string().min(1),
    allowedNetworks: z.array(z.string().min(1)).default(['192.168.1.0/24']),
    readOnly: z.boolean().default(false),
    mapRootUser: z.enum(['root', 'nobody']).default('nobody'),
    secFlavor: z.enum(['sys', 'krb5', 'krb5i', 'krb5p']).default('sys').optional(),
    async: z.boolean().default(false),
    enabled: z.boolean().default(true),
    description: z.string().max(255).default(''),
  })
  .refine((exp) => !exp.enabled || exp.allowedNetworks.length > 0, {
    message: 'Enabled NFS export must specify at least one allowed network CIDR',
    path: ['allowedNetworks'],
  });
export type NfsExport = z.infer<typeof NfsExportSchema>;

export const CloudSyncTaskSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1).regex(/^[a-zA-Z0-9_-]+$/),
  provider: z.enum(['s3', 'b2', 'gcs', 'sftp', 'webdav']).default('s3'),
  direction: z.enum(['push', 'pull']).default('push'),
  transferMode: z.enum(['sync', 'copy']).default('sync'),
  localPath: z.string().regex(/^\/mnt\/[a-zA-Z0-9._/-]+$/, 'localPath must reside under /mnt/<pool>'),
  remoteBucket: z.string().min(1).regex(/^[a-zA-Z0-9._:/-]+$/),
  endpoint: z.string().optional(),
  scheduleCron: z.string().default('0 3 * * *'),
  bandwidthLimitMbps: z.number().int().min(0).default(0),
  clientSideEncrypt: z.boolean().default(true),
  enabled: z.boolean().default(true),
  description: z.string().max(255).default(''),
});
export type CloudSyncTask = z.infer<typeof CloudSyncTaskSchema>;

export const SmartScheduleSchema = z.object({
  enabled: z.boolean().default(true),
  shortTestCron: z.string().default('0 1 * * *'),
  longTestCron: z.string().default('0 3 1 * *'),
  tempWarnCelsius: z.number().int().min(25).max(85).default(45),
  tempCritCelsius: z.number().int().min(30).max(95).default(55),
});
export type SmartSchedule = z.infer<typeof SmartScheduleSchema>;

export const IscsiLunSchema = z.object({
  lunId: z.number().int().min(0).default(0),
  zvolPath: z
    .string()
    .min(1)
    .regex(
      /^\/dev\/zvol\/[a-zA-Z0-9._-]+\/[a-zA-Z0-9._/-]+$/,
      'iSCSI LUN zvolPath must reside under /dev/zvol/<pool>/...',
    )
    .refine((v) => !v.includes('..'), {
      message: 'iSCSI LUN zvolPath must not contain path traversal (..)',
    }),
  blockSize: z.enum(['512', '4096']).default('4096'),
  readOnly: z.boolean().default(false),
});
export type IscsiLun = z.infer<typeof IscsiLunSchema>;

export const IscsiTargetSchema = z.object({
  id: z.string().optional(),
  iqn: z.string().min(1).default('iqn.2026-10.io.axonwall:storage.target0'),
  portalIp: z.string().default('0.0.0.0'),
  portalPort: z.number().int().default(3260),
  allowedInitiators: z.array(z.string()).default([]),
  chapUser: z.string().default(''),
  chapSecret: z.string().default(''),
  luns: z.array(IscsiLunSchema).default([]),
  enabled: z.boolean().default(true),
  description: z.string().max(255).default(''),
});
export type IscsiTarget = z.infer<typeof IscsiTargetSchema>;

export const S3ServerConfigSchema = z.object({
  enabled: z.boolean().default(false),
  listenPort: z.number().int().default(9000),
  consolePort: z.number().int().default(9001),
  rootDataset: z.string().default('/mnt/tank/s3'),
  accessKey: z.string().default('axonwall-admin'),
  secretKey: z.string().default(''),
  buckets: z.array(z.string()).default([]),
});
export type S3ServerConfig = z.infer<typeof S3ServerConfigSchema>;

export const NasConfigSchema = z.object({
  enabled: z.boolean().default(false),
  workgroup: z.string().default('WORKGROUP'),
  serverString: z.string().default('EluvixOS Enterprise ZFS NAS'),
  smbMultichannel: z.boolean().default(true).optional(),
  wsddEnabled: z.boolean().default(true).optional(),
  pools: z.array(ZfsPoolSchema).default([]),
  datasets: z.array(ZfsDatasetSchema).default([]),
  snapshotPolicies: z.array(ZfsSnapshotPolicySchema).default([]),
  smbShares: z.array(SmbShareSchema).default([]),
  nfsExports: z.array(NfsExportSchema).default([]),
  iscsiTargets: z.array(IscsiTargetSchema).default([]),
  s3: S3ServerConfigSchema.optional(),
  cloudSyncTasks: z.array(CloudSyncTaskSchema).default([]).optional(),
  aclPolicies: z.array(NasAclPolicySchema).default([]).optional(),
  replicationTasks: z.array(ZfsReplicationTaskSchema).default([]).optional(),
  nvmeofSubsystems: z.array(NvmeofSubsystemSchema).default([]).optional(),
  smartSchedule: SmartScheduleSchema.optional(),
});
export type NasConfig = z.infer<typeof NasConfigSchema>;

export const OpenEbsConfigSchema = z.object({
  enabled: z.boolean().default(true),
  zfsLocalPvEnabled: z.boolean().default(true),
  zfsLocalPvPool: z.string().default('tank'),
  zfsCompression: ZfsCompressionSchema.default('lz4').optional(),
  replicatedStorageEnabled: z.boolean().default(false),
  mayastorReady: z.boolean().default(false).optional(),
  defaultReplicaCount: z.number().int().min(1).max(5).default(2),
  replicatedBackingPool: z.string().default('tank/openebs-replicated'),
  rwxNfsEnabled: z.boolean().optional(),
  rwxStorageClassName: z.string().optional(),
  rwxBackingSize: z.string().optional(),
});
export type OpenEbsConfig = z.infer<typeof OpenEbsConfigSchema>;

export const K3sWorkloadSpecSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  namespace: z.string().default('default'),
  image: z.string().min(1),
  replicas: z.number().int().min(1).max(32).default(1),
  port: z.number().int().min(1).max(65535).default(80),
  serviceType: z.enum(['ClusterIP', 'NodePort', 'LoadBalancer']).default('ClusterIP').optional(),
  ingressHostname: z.string().regex(/^[a-zA-Z0-9_.-]+$/).optional(),
  exposeViaHaproxy: z.boolean().default(false).optional(),
  bpfTokenProfileId: z.string().regex(/^[a-z0-9][a-z0-9._-]*$/).optional(),
  storageClass: z.enum(['axonwall-replicated-ha', 'axonwall-zfs-local', 'none']).default('axonwall-zfs-local'),
  storageSizeGb: z.number().int().min(1).default(10),
  mountPath: z.string().default('/data'),
  enabled: z.boolean().default(true),
});
export type K3sWorkloadSpec = z.infer<typeof K3sWorkloadSpecSchema>;

// =============================================================================
// Linux 6.9+ BPF_TOKEN_CREATE & bpffs Delegation Schemas (K3s + LXC UserNS)
// =============================================================================

export const FORBIDDEN_RING0_BPF_PROGS = [
  'kprobe',
  'tracepoint',
  'perf_event',
  'raw_tracepoint',
  'raw_tracepoint_writable',
  'tracing',
  'struct_ops',
  'ext',
  'lsm',
  'syscall',
] as const;

export const BpfTokenPresetSchema = z.enum([
  'disabled',
  'socket-observability',
  'network-dataplane',
  'cgroup-microsegmentation',
  'custom',
]);
export type BpfTokenPreset = z.infer<typeof BpfTokenPresetSchema>;

function validateBpfTokenDelegationFields(
  val: {
    enabled?: boolean;
    preset: BpfTokenPreset;
    delegateCmds?: string;
    delegateProgs?: string;
    delegateMaps?: string;
    delegateAttachs?: string;
  },
  ctx: z.RefinementCtx,
): void {
  if (val.enabled === false || val.preset === 'disabled') return;
  if (val.preset === 'custom') {
    for (const field of ['delegateCmds', 'delegateProgs', 'delegateMaps', 'delegateAttachs'] as const) {
      const tokens = (val[field] ?? '')
        .split(':')
        .map((s) => s.trim())
        .filter(Boolean);
      if (tokens.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [field],
          message: `Custom BPF_TOKEN preset requires explicit non-empty ${field}`,
        });
      }
    }
  }
  if (val.delegateProgs) {
    const progs = val.delegateProgs.split(':').map((s) => s.trim().toLowerCase()).filter(Boolean);
    for (const p of progs) {
      if ((FORBIDDEN_RING0_BPF_PROGS as readonly string[]).includes(p) || p === 'any') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['delegateProgs'],
          message: `BPF_TOKEN delegation rejects Ring-0 program type '${p}' (prevents bpf_probe_read_kernel() arbitrary host memory access)`,
        });
      }
    }
  }
  for (const field of ['delegateCmds', 'delegateMaps', 'delegateAttachs'] as const) {
    const v = val[field];
    if (v && v.split(':').some((tok) => tok.trim().toLowerCase() === 'any')) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [field],
        message: `${field} cannot use wildcard 'any'; specify explicit least-privilege bitmasks`,
      });
    }
  }
}

export const BpfTokenDelegationSpecSchema = z
  .object({
    enabled: z.boolean().default(false),
    preset: BpfTokenPresetSchema.default('network-dataplane'),
    delegateCmds: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    delegateProgs: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    delegateMaps: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    delegateAttachs: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    auditViaBpfLsm: z.boolean().default(true),
  })
  .superRefine(validateBpfTokenDelegationFields);
export type BpfTokenDelegationSpec = z.infer<typeof BpfTokenDelegationSpecSchema>;

export const K3sBpfTokenProfileSchema = z
  .object({
    id: z.string().min(2).max(63).regex(/^[a-z0-9][a-z0-9._-]*$/),
    preset: BpfTokenPresetSchema.default('network-dataplane'),
    enabled: z.boolean().default(true),
    delegateCmds: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    delegateProgs: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    delegateMaps: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    delegateAttachs: z.string().regex(/^[a-z0-9_:]*$/).optional(),
    auditViaBpfLsm: z.boolean().default(true),
    description: z.string().max(255).optional(),
  })
  .superRefine(validateBpfTokenDelegationFields);
export type K3sBpfTokenProfile = z.infer<typeof K3sBpfTokenProfileSchema>;

export const K3sServiceLbPoolSchema = z.object({
  name: z.string().min(1).regex(/^[a-z0-9][a-z0-9-]*$/),
  cidr: z.string().refine(isValidCIDR, { message: 'Invalid ServiceLB CIDR pool' }),
  mode: z.enum(['bgp', 'l2-arp', 'both']).default('both'),
  autoAssign: z.boolean().default(true),
});
export type K3sServiceLbPool = z.infer<typeof K3sServiceLbPoolSchema>;

export const K3sEtcdSnapshotConfigSchema = z.object({
  enabled: z.boolean().default(true),
  scheduleCron: z.string().default('0 */6 * * *'),
  retention: z.number().int().min(1).max(365).default(14),
  snapshotDir: z.string().regex(/^\/[a-zA-Z0-9._/-]+$/).default('/var/lib/rancher/k3s/server/db/snapshots'),
  s3Enabled: z.boolean().default(false),
  s3Endpoint: z.string().optional(),
  s3Bucket: z.string().optional(),
  s3Region: z.string().default('us-east-1'),
});
export type K3sEtcdSnapshotConfig = z.infer<typeof K3sEtcdSnapshotConfigSchema>;

export const K3sConfigSchema = z.object({
  enabled: z.boolean().default(false),
  profile: z.enum(['standard', 'barebones-storage']).default('standard').optional(),
  role: z.enum(['server', 'agent']).default('server').optional(),
  serverUrl: z.string().optional(),
  datastore: z.enum(['sqlite', 'etcd']).optional(),
  clusterCidr: z.string().default('10.42.0.0/16'),
  serviceCidr: z.string().default('10.43.0.0/16'),
  nodeIpInterface: z.string().default('lan'),
  cniPlugin: z.enum(['flannel', 'cilium-ebpf']).default('flannel').optional(),
  flannelBackend: z.enum(['wireguard-native', 'vxlan', 'host-gw']).default('wireguard-native'),
  ciliumKubeProxyReplacement: z.boolean().default(true).optional(),
  ciliumHubbleEnabled: z.boolean().default(true).optional(),
  haTopology: z.enum(['embedded-etcd', 'single-server-ha-agent', 'external-datastore']).default('embedded-etcd').optional(),
  externalDatastoreEndpoint: z.string().optional(),
  disableTraefik: z.boolean().default(false),
  disableServiceLb: z.boolean().default(false).optional(),
  disableLocalStorage: z.boolean().default(false).optional(),
  disableMetricsServer: z.boolean().default(false).optional(),
  kubeletEvictionHard: z.string().optional(),
  zfsArcMaxMb: z.number().int().min(0).default(0).optional(),
  autoJoinHaPeer: z.boolean().default(true),
  enableUserNamespaces: z.boolean().default(true),
  gpuRuntimeEnabled: z.boolean().default(false).optional(),
  etcdSnapshots: K3sEtcdSnapshotConfigSchema.optional(),
  serviceLbPools: z.array(K3sServiceLbPoolSchema).default([]).optional(),
  bpfTokenProfiles: z.array(K3sBpfTokenProfileSchema).default([]),
  openEbs: OpenEbsConfigSchema.optional(),
  workloads: z.array(K3sWorkloadSpecSchema).default([]),
});
export type K3sConfig = z.infer<typeof K3sConfigSchema>;

// =============================================================================
// Vigilant Octo Waffle (VOW) — K8s GitOps & App Platform (Requires core-k3s)
// =============================================================================

export const VowCdRunnerSchema = z.enum(['argocd', 'flux', 'both']);
export type VowCdRunner = z.infer<typeof VowCdRunnerSchema>;

export const VowAppOverrideSchema = z.object({
  appId: z.string().min(1),
  namespace: z.string().default('default'),
  storageClass: z.enum(['axonwall-replicated-ha', 'axonwall-zfs-local', 'openebs-hostpath', 'default']).default('axonwall-zfs-local'),
  customValuesYaml: z.string().default(''),
  customSubdomain: z.string().optional(),
});
export type VowAppOverride = z.infer<typeof VowAppOverrideSchema>;

export const VowLdapAuthSchema = z.object({
  enabled: z.boolean().default(true),
  autoBindLocalLdap: z.boolean().default(true),
  allowLocalBreakGlass: z.boolean().default(true),
  autoProvisionPrincipals: z.boolean().default(true),
  syncKeycloakUserFederation: z.boolean().default(true),
  // Audit 2026-12-14 M-15: LDAP defaults are LDAPS (slapd serves
  // ldaps:/// on the loopback interface with a local CA). The same
  // default applies to the Eluvix, NetBox and LibreNMS LDAP schemas
  // below; plaintext ldap:// to a non-loopback host without StartTLS
  // is refused by @eluvixos/lib/ldap.
  url: z.string().default('ldaps://127.0.0.1:636'),
  baseDn: z.string().optional(),
  bindDn: z.string().optional(),
  userSearchBase: z.string().optional(),
  groupSearchBase: z.string().optional(),
  ownerGroups: z.array(z.string()).default(['axonwall-admin']),
  adminGroups: z.array(z.string()).default(['vow-admin']),
  operatorGroups: z.array(z.string()).default(['axonwall-operator', 'vow-operator']),
  viewerGroups: z.array(z.string()).default(['axonwall-readonly', 'vow-readonly']),
  defaultRole: z.enum(['owner', 'admin', 'operator', 'viewer', 'none']).default('viewer'),
});
export type VowLdapAuth = z.infer<typeof VowLdapAuthSchema>;

export const VowConfigSchema = z.object({
  enabled: z.boolean().default(false),
  cdRunner: VowCdRunnerSchema.default('argocd'),
  domain: z.string().default('vow.axonwall.local'),
  gitRepoUrl: z.string().refine((v) => isSafeFetchUrl(v) || /^git@[A-Za-z0-9.-]+:[A-Za-z0-9_./-]+$/.test(v), { message: 'gitRepoUrl must be an https or git@ SSH URL' }).default('https://github.com/DeployCoop/vigilant-octo-waffle.git'),
  gitBranch: z.string().default('main'),
  fluxInterval: z.string().default('5m'),
  localTlsMkcert: z.boolean().default(true),
  syncUnboundDns: z.boolean().default(true),
  authzEnabled: z.boolean().default(true),
  defaultRole: z.enum(['owner', 'admin', 'operator', 'viewer', 'webhook']).default('viewer'),
  ldapAuth: VowLdapAuthSchema.default({
    enabled: true,
    autoBindLocalLdap: true,
    allowLocalBreakGlass: true,
    autoProvisionPrincipals: true,
    syncKeycloakUserFederation: true,
    url: 'ldaps://127.0.0.1:636',
    ownerGroups: ['axonwall-admin'],
    adminGroups: ['vow-admin'],
    operatorGroups: ['axonwall-operator', 'vow-operator'],
    viewerGroups: ['axonwall-readonly', 'vow-readonly'],
    defaultRole: 'viewer',
  }),
  activePreset: z.enum(['minimal', 'storage', 'observability', 'ai', 'collaboration', 'full', 'custom']).default('minimal'),
  activeBlueprint: z.string().optional(),
  enabledApps: z.array(z.string()).default(['argocd', 'certmanager']),
  appOverrides: z.array(VowAppOverrideSchema).default([]),
});
export type VowConfig = z.infer<typeof VowConfigSchema>;

// =============================================================================
// Virtualization, KVM/QEMU VMs, LXC Containers, VFIO & Deduplicated Backups
// =============================================================================

export const VmDiskBusSchema = z.enum(['virtio', 'scsi', 'sata', 'ide', 'nvme']);
export type VmDiskBus = z.infer<typeof VmDiskBusSchema>;

export const VmDiskCacheSchema = z.enum(['none', 'writethrough', 'writeback', 'unsafe']);
export type VmDiskCache = z.infer<typeof VmDiskCacheSchema>;

export const VmDiskSchema = z.object({
  id: z.string().optional(),
  name: z.string().default('disk0'),
  pool: z.string().default('tank'),
  zvol: z
    .string()
    .regex(
      /^\/dev\/zvol\/[a-zA-Z0-9._-]+\/[a-zA-Z0-9._/-]+$/,
      'VM disk zvol must reside under /dev/zvol/<pool>/...',
    )
    .refine((v) => !v.includes('..'), {
      message: 'VM disk zvol must not contain path traversal (..)',
    })
    .optional(),
  sizeGb: z.number().int().min(1).default(32),
  bus: VmDiskBusSchema.default('virtio'),
  cache: VmDiskCacheSchema.default('none'),
  discard: z.boolean().default(true),
  iopsReadLimit: z.number().int().min(0).default(0),
  iopsWriteLimit: z.number().int().min(0).default(0),
  readOnly: z.boolean().default(false),
  backup: z.boolean().default(true),
});
export type VmDisk = z.infer<typeof VmDiskSchema>;

export const VmNicModelSchema = z.enum(['virtio', 'e1000', 'e1000e', 'vmxnet3']);
export type VmNicModel = z.infer<typeof VmNicModelSchema>;

export const VirtioFsShareSchema = z.object({
  id: z.string().optional(),
  tag: z.string().min(1).max(36).regex(/^[a-zA-Z0-9_-]+$/, 'Invalid VirtioFS mount tag'),
  hostPath: z
    .string()
    .regex(/^\/mnt\/[a-zA-Z0-9._-]+\/[a-zA-Z0-9._/-]+$/, 'VirtioFS hostPath must reside strictly under /mnt/<pool>/...')
    .refine((v) => !v.includes('..'), {
      message: 'VirtioFS hostPath must not contain path traversal (..)',
    }),
  cacheMode: z.enum(['auto', 'always', 'none']).default('auto'),
  readOnly: z.boolean().default(false),
});
export type VirtioFsShare = z.infer<typeof VirtioFsShareSchema>;

export const VirtSecurityGroupRuleSchema = z.object({
  id: z.string().optional(),
  direction: z.enum(['in', 'out']).default('in'),
  action: z.enum(['accept', 'drop', 'reject']).default('accept'),
  protocol: z.enum(['any', 'tcp', 'udp', 'icmp', 'ipv6-icmp']).default('tcp'),
  cidr: z.string().refine((v) => v === 'any' || isValidCIDR(v) || isValidIPv4(v) || isValidIPv6(v), {
    message: 'Invalid security group CIDR/IP',
  }).default('any'),
  port: z.string().refine((v) => !v || v === 'any' || isValidPortSpec(v), {
    message: 'Invalid security group port specification',
  }).default(''),
  description: z.string().max(128).default(''),
});
export type VirtSecurityGroupRule = z.infer<typeof VirtSecurityGroupRuleSchema>;

export const VirtSecurityGroupSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1).max(48).regex(/^[a-zA-Z][a-zA-Z0-9_-]*$/, 'Invalid security group name'),
  description: z.string().max(255).default(''),
  rules: z.array(VirtSecurityGroupRuleSchema).default([]),
});
export type VirtSecurityGroup = z.infer<typeof VirtSecurityGroupSchema>;

export const VmNicSchema = z.object({
  id: z.string().optional(),
  mac: z.string().default(''),
  bridge: z.string().default('br0'),
  vlanTag: z.number().int().min(0).max(4094).optional(),
  vnet: z.string().optional(),
  model: VmNicModelSchema.default('virtio'),
  firewall: z.boolean().default(true),
  securityGroups: z.array(z.string().regex(/^[a-zA-Z][a-zA-Z0-9_-]*$/)).default([]).optional(),
  rateLimitMbps: z.number().int().min(0).default(0),
  attachMode: z.enum(['bridge', 'macvtap-passthru', 'vfio']).default('bridge').optional(),
  hostDevice: z.string().optional(),
  queues: z.number().int().min(1).max(16).optional(),
  pciAddr: z.string().optional(),
});
export type VmNic = z.infer<typeof VmNicSchema>;

export const CloudInitConfigSchema = z.object({
  user: z.string().default('axonadmin'),
  password: z.string().optional(),
  sshAuthorizedKeys: z.array(z.string()).default([]),
  ipConfig: z.string().default('dhcp'),
  gateway: z.string().optional(),
  nameservers: z.array(z.string()).default([]),
  searchDomain: z.string().optional(),
  customUserData: z.string().optional(),
});
export type CloudInitConfig = z.infer<typeof CloudInitConfigSchema>;

export const VirtualMachineSchema = z.object({
  id: z.string().optional(),
  vmid: z.number().int().min(100).max(99999),
  runtime: z.enum(['native', 'libvirt']).default('native'),
  name: z.string().min(1).regex(/^[a-zA-Z0-9_.-]+$/),
  description: z.string().max(255).default(''),
  osType: z.enum(['linux', 'windows', 'freebsd', 'other']).default('linux'),
  bios: z.enum(['ovmf', 'seabios']).default('ovmf'),
  secureBoot: z.boolean().default(false),
  tpm2: z.boolean().default(false),
  sockets: z.number().int().min(1).max(8).default(1),
  cores: z.number().int().min(1).max(128).default(2),
  cpuType: z.enum(['host', 'x86-64-v2-AES', 'kvm64', 'qemu64']).default('host'),
  cpuPinning: z.string().regex(/^[0-9,-]*$/, 'Invalid CPU affinity list (e.g. 0-3,8-11)').optional(),
  numaEnabled: z.boolean().default(false).optional(),
  memoryMb: z.number().int().min(128).default(2048),
  hugepages: z.enum(['off', '2M', '1G']).default('off').optional(),
  balloonMinMb: z.number().int().min(0).default(0),
  disks: z.array(VmDiskSchema).default([]),
  virtioFsShares: z.array(VirtioFsShareSchema).default([]).optional(),
  diskless: z.boolean().default(false).optional(),
  kernelPath: z
    .string()
    .regex(
      /^\/(?:var\/lib\/(?:eluvixos|axonwall)\/kernels|boot)\/[a-zA-Z0-9._/-]+$/,
      'VM kernelPath must reside under /var/lib/eluvixos/kernels/ or /boot/',
    )
    .refine((v) => !v.includes('..'), {
      message: 'VM kernelPath must not contain path traversal (..)',
    })
    .optional(),
  initrdPath: z
    .string()
    .regex(
      /^\/(?:var\/lib\/(?:eluvixos|axonwall)\/kernels|boot)\/[a-zA-Z0-9._/-]+$/,
      'VM initrdPath must reside under /var/lib/eluvixos/kernels/ or /boot/',
    )
    .refine((v) => !v.includes('..'), {
      message: 'VM initrdPath must not contain path traversal (..)',
    })
    .optional(),
  kernelArgs: z.string().optional(),
  fwCfg: z
    .array(
      z.object({
        name: z
          .string()
          .min(1)
          .regex(/^[a-zA-Z0-9_./-]+$/, 'Invalid fwCfg name')
          .refine((v) => !v.includes('..'), { message: 'fwCfg name must not contain ..' }),
        file: z
          .string()
          .regex(
            /^\/(?:var\/lib\/(?:eluvixos|axonwall)\/fwcfg|run\/(?:eluvixos|axonwall)\/fwcfg)\/[a-zA-Z0-9._/-]+$/,
            'VM fwCfg file must reside under /var/lib/eluvixos/fwcfg/ or /run/eluvixos/fwcfg/',
          )
          .refine((v) => !v.includes('..'), { message: 'VM fwCfg file must not contain ..' }),
      }),
    )
    .optional(),
  watchdog: z.enum(['none', 'i6300esb', 'ib700']).default('none').optional(),
  nics: z.array(VmNicSchema).default([]),
  iso: z
    .string()
    .regex(
      /^\/(?:var\/lib\/(?:eluvixos|axonwall)\/isos|mnt)\/[a-zA-Z0-9._/-]+$/,
      'VM iso path must reside under /var/lib/eluvixos/isos/ or /mnt/',
    )
    .refine((v) => !v.includes('..'), {
      message: 'VM iso path must not contain path traversal (..)',
    })
    .optional(),
  cloudInit: CloudInitConfigSchema.optional(),
  pciPassthrough: z.array(z.string()).default([]),
  usbPassthrough: z.array(z.string()).default([]),
  isTemplate: z.boolean().default(false).optional(),
  autostart: z.boolean().default(false),
  haManaged: z.boolean().default(false),
  haRestartPolicy: z.enum(['none', 'on-failure', 'always']).default('none').optional(),
  haMaxRestarts: z.number().int().min(1).max(20).default(5).optional(),
  agent: z.boolean().default(true),
  enabled: z.boolean().default(true),
});
export type VirtualMachine = z.infer<typeof VirtualMachineSchema>;

export const VirtBackupScheduleSchema = z.object({
  id: z.string().min(1).max(64),
  name: z.string().min(1).max(128),
  enabled: z.boolean().default(true),
  targetType: z.enum(['vm', 'lxc', 'all']).default('all'),
  targetIds: z.array(z.number().int().min(100).max(99999)).default([]),
  pool: z.string().min(1).default('tank'),
  destType: z.enum(['local', 's3', 'nfs']).default('local'),
  intervalHours: z.number().int().min(1).max(8760).default(24),
  keepLast: z.number().int().min(1).max(365).default(7),
});
export type VirtBackupSchedule = z.infer<typeof VirtBackupScheduleSchema>;

export const LxcMountPointSchema = z.object({
  id: z.string().optional(),
  mountPath: z.string().min(1),
  hostPath: z.string().min(1),
  readOnly: z.boolean().default(false),
});
export type LxcMountPoint = z.infer<typeof LxcMountPointSchema>;

export const LxcContainerSchema = z
  .object({
    id: z.string().optional(),
    ctid: z.number().int().min(100).max(99999),
    hostname: z.string().min(1).regex(/^[a-zA-Z0-9_.-]+$/),
    description: z.string().max(255).default(''),
    template: z.string().min(1).default('debian-12-standard'),
    unprivileged: z.boolean().default(true),
    cores: z.number().int().min(1).max(128).default(1),
    memoryMb: z.number().int().min(256).default(1024),
    swapMb: z.number().int().min(0).default(512),
    rootfsPool: z.string().default('tank'),
    rootfsSizeGb: z.number().int().min(1).default(8),
    mountPoints: z.array(LxcMountPointSchema).default([]),
    nics: z.array(VmNicSchema).default([]),
    dnsServers: z.array(z.string()).default([]),
    searchDomain: z.string().optional(),
    features: z.array(z.enum(['nesting', 'keyctl', 'fuse'])).default(['nesting']),
    bpfToken: BpfTokenDelegationSpecSchema.optional(),
    autostart: z.boolean().default(false),
    haManaged: z.boolean().default(false),
    enabled: z.boolean().default(true),
  })
  .refine(
    (ct) => !(ct.bpfToken?.enabled && ct.bpfToken.preset !== 'disabled' && !ct.unprivileged),
    {
      message:
        'BPF_TOKEN delegation requires an unprivileged User-Namespaced LXC container (unprivileged: true / CLONE_NEWUSER)',
      path: ['bpfToken'],
    },
  );
export type LxcContainer = z.infer<typeof LxcContainerSchema>;

export const IsoImageSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  url: z.string().optional(),
  sha256: z.string().optional(),
  pool: z.string().default('tank'),
  path: z.string().optional(),
  sizeBytes: z.number().nonnegative().default(0),
});
export type IsoImage = z.infer<typeof IsoImageSchema>;

export const PciPassthroughDeviceSchema = z.object({
  id: z.string().optional(),
  bdf: z.string().regex(/^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$/),
  vendorId: z.string().regex(/^[0-9a-fA-F]{4}$/).optional(),
  deviceId: z.string().regex(/^[0-9a-fA-F]{4}$/).optional(),
  deviceClass: z.string().optional(),
  iommuGroup: z.number().int().min(0).default(0),
  driver: z.enum(['vfio-pci', 'host', 'other']).default('vfio-pci'),
  sriovNumVfs: z.number().int().min(0).default(0),
  description: z.string().max(255).default(''),
});
export type PciPassthroughDevice = z.infer<typeof PciPassthroughDeviceSchema>;

export const BackupRetentionSchema = z.object({
  keepLast: z.number().int().min(1).default(5),
  keepDaily: z.number().int().min(0).default(7),
  keepWeekly: z.number().int().min(0).default(4),
  keepMonthly: z.number().int().min(0).default(12),
});
export type BackupRetention = z.infer<typeof BackupRetentionSchema>;

export const WorkloadBackupJobSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  scheduleCron: z.string().default('0 1 * * *'),
  targetType: z.enum(['all', 'selected']).default('all'),
  targetVmids: z.array(z.number().int()).default([]),
  targetCtids: z.array(z.number().int()).default([]),
  storagePool: z.string().default('tank'),
  destinationType: z.enum(['local-zfs', 's3', 'pbs']).default('local-zfs'),
  s3Bucket: z.string().optional(),
  s3Endpoint: z.string().optional(),
  pbsServer: z.string().optional(),
  pbsDatastore: z.string().optional(),
  encryptionKey: z.string().optional(),
  compression: z.enum(['zstd', 'lz4', 'gzip', 'none']).default('zstd'),
  retention: BackupRetentionSchema.default({ keepLast: 5, keepDaily: 7, keepWeekly: 4, keepMonthly: 12 }),
  enabled: z.boolean().default(true),
});
export type WorkloadBackupJob = z.infer<typeof WorkloadBackupJobSchema>;

export const VxlanZoneSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1).regex(/^[a-zA-Z0-9_-]+$/),
  vni: z.number().int().min(1).max(16777215),
  peers: z.array(z.string()).default([]),
  underlayInterface: z.string().default('lan'),
  multicastGroup: z.string().optional(),
  port: z.number().int().default(4789),
  bridge: z.string().default(''),
  mtu: z.number().int().min(1200).max(9000).default(1450),
  enabled: z.boolean().default(true),
  description: z.string().max(255).default(''),
});
export type VxlanZone = z.infer<typeof VxlanZoneSchema>;

export const VirtConfigSchema = z.object({
  enabled: z.boolean().default(false),
  defaultPool: z.string().default('tank'),
  isoPool: z.string().default('tank'),
  exportLibvirtXml: z.boolean().default(true).optional(),
  vms: z.array(VirtualMachineSchema).default([]),
  containers: z.array(LxcContainerSchema).default([]),
  isos: z.array(IsoImageSchema).default([]),
  pciDevices: z.array(PciPassthroughDeviceSchema).default([]),
  backupJobs: z.array(WorkloadBackupJobSchema).default([]),
  vxlanZones: z.array(VxlanZoneSchema).default([]),
  securityGroups: z.array(VirtSecurityGroupSchema).default([]).optional(),
});
export type VirtConfig = z.infer<typeof VirtConfigSchema>;

// =============================================================================
// Vigilante Cyber Defense, SOAR, Deception, Forensics & Modular SOC
// =============================================================================

export const VigilanteModuleIdSchema = z.enum([
  'vigil-soc',
  'vigil-local',
  'opensearch',
  'wazuh',
  'bloodhound',
  'falco',
  'suricata',
  'zeek',
  'zap',
  'flamingo',
  'kctf',
  'openvas',
]);
export type VigilanteModuleId = z.infer<typeof VigilanteModuleIdSchema>;

export const VigilanteModuleConfigSchema = z.object({
  id: VigilanteModuleIdSchema,
  name: z.string().optional(),
  enabled: z.boolean().default(false),
  namespace: z.string().default('vigilante-soc'),
  storageClass: z.enum(['axonwall-replicated-ha', 'axonwall-zfs-local', 'default']).default('axonwall-zfs-local'),
  storageSizeGb: z.number().int().min(1).default(10),
  ingressHostname: z.string().regex(/^[a-zA-Z0-9.-]+$/).optional(),
  customValuesYaml: z.string().default(''),
});
export type VigilanteModuleConfig = z.infer<typeof VigilanteModuleConfigSchema>;

export const VigilanteSoarPolicySchema = z.object({
  autoBlockC2Ips: z.boolean().default(true),
  autoIsolateCompromisedPods: z.boolean().default(true),
  autoFreezeRansomwarePods: z.boolean().default(true),
  ransomwareEntropyDeltaThreshold: z.number().default(2.0),
  warRoomQuorumThreshold: z.number().min(0.5).max(1.0).default(0.75),
  blocklistTimeoutSeconds: z.number().int().min(0).default(86400),
});
export type VigilanteSoarPolicy = z.infer<typeof VigilanteSoarPolicySchema>;

export const McpServerConfigSchema = z.object({
  enabled: z.boolean().default(false),
  disabledReason: z.string().optional(),
});
export type McpServerConfig = z.infer<typeof McpServerConfigSchema>;

// =============================================================================
// Host Malware, Rootkit & Ring-0 ("Ghost in the Ring") Defense Suite
// =============================================================================

export const HostMalwareDefenseConfigSchema = z.object({
  enabled: z.boolean().default(true),
  // Classic Host Malware, Rootkit & File Integrity Scanners
  rkhunterEnabled: z.boolean().default(true),
  chkrootkitEnabled: z.boolean().default(true),
  clamavEnabled: z.boolean().default(false),
  aideEnabled: z.boolean().default(true),
  lynisEnabled: z.boolean().default(true),
  yaraEnabled: z.boolean().default(true),
  unhideEnabled: z.boolean().default(true),
  debsumsEnabled: z.boolean().default(true),
  scheduledScanCron: z.string().regex(
    /^[0-9*,/-]+\s+[0-9*,/-]+\s+[0-9*,/-]+\s+[0-9*,/-]+\s+[0-9*,/-]+$/,
    'Invalid 5-field cron expression',
  ).default('0 3 * * *'),
  // Ghost in the Ring: io_uring Syscall-Less Implant Hardening & Hunting (Curing / RingReaper)
  ioUringDisabledMode: z.enum(['0', '1', '2']).default('1'),
  ioUringAllowedGid: z.number().int().min(0).max(65535).default(994),
  blockIoUringSqpoll: z.boolean().default(true),
  // Ghost in the Ring: Offensive eBPF Rootkit Lockdown & Out-of-Band Detection (TripleCross / Boopkit / Symbiote)
  unprivilegedBpfDisabled: z.boolean().default(true),
  bpfJitHardenMode: z.enum(['0', '1', '2']).default('2'),
  kernelLockdownMode: z.enum(['none', 'integrity', 'confidentiality']).default('confidentiality'),
  bpfLsmGuardEnabled: z.boolean().default(true),
  allowDelegatedBpfTokens: z.boolean().default(true),
  auditDelegatedBpfTokens: z.boolean().default(true),
  trustedBpfLoaderPaths: z.array(
    z.string().regex(/^\/[a-zA-Z0-9._/-]+$/, 'Trusted BPF loader path must be a safe absolute path'),
  ).default([
    '/usr/sbin/bpftool',
    '/usr/bin/bpftool',
    '/usr/sbin/axonwalld',
    '/usr/local/bin/axonwalld',
    '/usr/bin/axonwalld',
    '/usr/lib/systemd/systemd',
    '/lib/systemd/systemd',
    '/var/lib/rancher/k3s/data/current/bin/runc',
    '/var/lib/eluvixos/core-k3s/bin/k3s',
    '/usr/bin/runc',
    '/usr/sbin/runc',
    '/usr/bin/crun',
    '/usr/bin/lxc-start',
    '/usr/sbin/tc',
  ]),
  blockAfAlgAeadCopyfail: z.boolean().default(true),
  trustedAfAlgPaths: z.array(
    z.string().regex(/^\/[a-zA-Z0-9._/-]+$/, 'Trusted AF_ALG path must be a safe absolute path'),
  ).default([
    '/usr/sbin/cryptsetup',
    '/usr/bin/cryptsetup',
  ]),
  progIdrKcoreDiffEnabled: z.boolean().default(true),
  pmuLbrBranchTracingEnabled: z.boolean().default(true),
  autoQuarantineOnCritical: z.boolean().default(true),
});
export type HostMalwareDefenseConfig = z.infer<typeof HostMalwareDefenseConfigSchema>;

// =============================================================================
// EluvixOS Blackbox: Extreme eBPF Threat-LLM Harvester (Opt-In Dataset Engine)
// =============================================================================

export const ThreatTeacherLlmConfigSchema = z.object({
  enabled: z.boolean().default(false),
  endpoint: z.string().default('http://127.0.0.1:4100/v1/chat/completions'),
  model: z.string().default('qwen2.5-14b-instruct'),
  apiKey: z.string().optional(),
  maxCallsPerHour: z.number().int().min(1).max(10000).default(30),
});
export type ThreatTeacherLlmConfig = z.infer<typeof ThreatTeacherLlmConfigSchema>;

export const ThreatFleetShipperConfigSchema = z.object({
  enabled: z.boolean().default(false),
  endpoint: z.string().default(''),
  region: z.string().default('us-east-1'),
  bucket: z.string().default('axonwall-threat-corpus'),
  prefix: z.string().default('nodes/'),
  accessKey: z.string().optional(),
  secretKey: z.string().optional(),
  usePathStyle: z.boolean().default(true),
  lastShippedAt: z.string().optional(),
  lastShippedKey: z.string().optional(),
  lastError: z.string().optional(),
});
export type ThreatFleetShipperConfig = z.infer<typeof ThreatFleetShipperConfigSchema>;

export const ThreatHarvesterConfigSchema = z.object({
  enabled: z.boolean().default(false),
  captureMode: z.enum(['adaptive', 'firehose', 'honeypot_only']).default('adaptive'),
  watchedInterfaces: z.array(z.string()).default([]),
  firehoseInterfaces: z.array(z.string()).default([]),
  firehoseNamespaces: z.array(z.string()).default([]),
  canaryPorts: z
    .array(z.number().int().min(1).max(65535))
    .default([23, 2323, 3389, 4444, 5900, 6379, 9200, 27017]),
  maxPayloadBytes: z.number().int().min(256).max(65536).default(4096),
  correlationWindowSec: z.number().int().min(5).max(300).default(45),
  benignSampleRate: z.number().min(0).max(1).default(0.005),
  spoolDir: legacySpoolDir('/var/lib/eluvixos/threat-corpus'),
  maxSpoolGb: z.number().int().min(1).max(10000).default(10),
  pinGoldEpisodes: z.boolean().default(true),
  enableTlsUprobes: z.boolean().default(false),
  autoHoneypotTlsUprobes: z.boolean().default(true),
  tlsUprobeAllowlist: z.array(z.string()).default([]),
  anonymizeOnExport: z.boolean().default(true),
  anonymizationSalt: z.string().optional(),
  teacherLlm: ThreatTeacherLlmConfigSchema.prefault({}),
  fleetShipper: ThreatFleetShipperConfigSchema.prefault({}),
});
export type ThreatHarvesterConfig = z.infer<typeof ThreatHarvesterConfigSchema>;

export const VigilanteDeceptionConfigSchema = z.object({
  enabled: z.boolean().default(true),
  canaryServiceAccounts: z.array(z.string()).default(['cluster-admin-backup', 'vault-sync-sa']),
  honeytokens: z.array(z.enum(['aws-sts', 'github-pat', 'slack-webhook', 'kubeconfig'])).default(['aws-sts', 'kubeconfig']),
  decoyServices: z.array(z.enum(['smb', 'ssh', 'redis', 'mssql'])).default([]),
  ransomwareCanaryDirs: z.array(z.string()).default(['/mnt/tank/shares']),
});
export type VigilanteDeceptionConfig = z.infer<typeof VigilanteDeceptionConfigSchema>;

export const VigilanteEvidenceVaultConfigSchema = z.object({
  zfsPool: z.string().default('tank'),
  datasetName: z.string().default('vigilante-evidence'),
  dataLakeBackend: z.enum(['sqlite', 'duckdb']).default('sqlite'),
  gpgEnabled: z.boolean().default(false),
  gpgKeyId: z.string().default(''),
  merkleLedgerEnabled: z.boolean().default(true),
});
export type VigilanteEvidenceVaultConfig = z.infer<typeof VigilanteEvidenceVaultConfigSchema>;

export const VigilanteFederationConfigSchema = z.object({
  enabled: z.boolean().default(false),
  nodeName: z.string().default('axonwall-soc-primary'),
  peers: z.array(z.string()).default([]),
  autoIngestPeerBlocks: z.boolean().default(true),
});
export type VigilanteFederationConfig = z.infer<typeof VigilanteFederationConfigSchema>;

export const VigilanteLdapAuthSchema = z.object({
  enabled: z.boolean().default(true),
  autoProvisionPrincipals: z.boolean().default(true),
  allowLocalBreakGlass: z.boolean().default(true),
  defaultRole: z.enum(['owner', 'admin', 'operator', 'viewer']).default('viewer'),
  syncModuleSso: z.boolean().default(true),
});
export type VigilanteLdapAuthConfig = z.infer<typeof VigilanteLdapAuthSchema>;

export const VigilanteConfigSchema = z.object({
  enabled: z.boolean().default(false),
  posture: z.enum(['monitoring', 'hybrid', 'enforcing']).default('hybrid'),
  domain: z.string().regex(/^[a-zA-Z0-9.-]+$/).default('vigilante.local'),
  modules: z.array(VigilanteModuleConfigSchema).default([
    { id: 'vigil-soc', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 20, customValuesYaml: '' },
    { id: 'opensearch', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 50, customValuesYaml: '' },
    { id: 'wazuh', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 30, customValuesYaml: '' },
    { id: 'falco', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 5, customValuesYaml: '' },
    { id: 'suricata', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 10, customValuesYaml: '' },
    { id: 'zeek', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 10, customValuesYaml: '' },
    { id: 'bloodhound', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 15, customValuesYaml: '' },
    { id: 'zap', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 5, customValuesYaml: '' },
    { id: 'flamingo', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 5, customValuesYaml: '' },
    { id: 'kctf', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 20, customValuesYaml: '' },
    { id: 'openvas', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 30, customValuesYaml: '' },
    { id: 'vigil-local', enabled: false, namespace: 'vigilante-soc', storageClass: 'axonwall-zfs-local', storageSizeGb: 5, customValuesYaml: '' },
  ]),
  soar: VigilanteSoarPolicySchema.default({
    autoBlockC2Ips: true,
    autoIsolateCompromisedPods: true,
    autoFreezeRansomwarePods: true,
    ransomwareEntropyDeltaThreshold: 2.0,
    warRoomQuorumThreshold: 0.75,
    blocklistTimeoutSeconds: 86400,
  }),
  deception: VigilanteDeceptionConfigSchema.default({
    enabled: true,
    canaryServiceAccounts: ['cluster-admin-backup', 'vault-sync-sa'],
    honeytokens: ['aws-sts', 'kubeconfig'],
    decoyServices: [],
    ransomwareCanaryDirs: ['/mnt/tank/shares'],
  }),
  evidenceVault: VigilanteEvidenceVaultConfigSchema.default({
    zfsPool: 'tank',
    datasetName: 'vigilante-evidence',
    dataLakeBackend: 'sqlite',
    gpgEnabled: false,
    gpgKeyId: '',
    merkleLedgerEnabled: true,
  }),
  federation: VigilanteFederationConfigSchema.default({
    enabled: false,
    nodeName: 'axonwall-soc-primary',
    peers: [],
    autoIngestPeerBlocks: true,
  }),
  ldapAuth: VigilanteLdapAuthSchema.default({
    enabled: true,
    autoProvisionPrincipals: true,
    allowLocalBreakGlass: true,
    defaultRole: 'viewer',
    syncModuleSso: true,
  }),
});
export type VigilanteConfig = z.infer<typeof VigilanteConfigSchema>;

export const ApplianceRoleSchema = z.enum(['admin', 'operator', 'readonly', 'vpn_user', 'os_only']);
export type ApplianceRole = z.infer<typeof ApplianceRoleSchema>;

export const LocalUserSchema = z.object({
  username: z.string().min(1).max(32).regex(/^[a-z_][a-z0-9_-]{0,31}$/, 'Invalid Linux username'),
  uid: z.number().int().nonnegative(),
  gid: z.number().int().nonnegative(),
  comment: z.string().default(''),
  email: z.string().optional(),
  homeDir: z.string().default(''),
  shell: z.string().default(''),
  groups: z.array(z.string()).default([]),
  primaryGroup: z.string().default(''),
  isSystem: z.boolean().default(false),
  protected: z.boolean().default(false),
  applianceRole: ApplianceRoleSchema.default('os_only'),
  hasSSHKeys: z.boolean().default(false),
  sshKeysCount: z.number().int().default(0),
  sshKeys: z.array(z.string()).optional(),
  hasPassword: z.boolean().default(false),
  passwordLocked: z.boolean().default(false),
});
export type LocalUser = z.infer<typeof LocalUserSchema>;

export const LocalGroupSchema = z.object({
  name: z.string().min(1).max(32),
  gid: z.number().int().nonnegative(),
  members: z.array(z.string()).default([]),
  isSystem: z.boolean().default(false),
  protected: z.boolean().default(false),
});
export type LocalGroup = z.infer<typeof LocalGroupSchema>;

export const CreateLocalUserRequestSchema = z.object({
  username: z.string().min(1).max(32).regex(/^[a-z_][a-z0-9_-]{0,31}$/, 'Invalid Linux username'),
  comment: z.string().optional(),
  email: z.string().optional(),
  password: z.string().optional(),
  shell: z.string().optional(),
  applianceRole: ApplianceRoleSchema.optional(),
  groups: z.array(z.string()).optional(),
  sshKeys: z.array(z.string()).optional(),
});
export type CreateLocalUserRequest = z.infer<typeof CreateLocalUserRequestSchema>;

export const UpdateLocalUserRequestSchema = z.object({
  comment: z.string().optional(),
  email: z.string().optional(),
  password: z.string().optional(),
  shell: z.string().optional(),
  applianceRole: ApplianceRoleSchema.optional(),
  groups: z.array(z.string()).optional(),
  sshKeys: z.array(z.string()).optional(),
  passwordLocked: z.boolean().optional(),
});
export type UpdateLocalUserRequest = z.infer<typeof UpdateLocalUserRequestSchema>;

export const AuthLocalUserRequestSchema = z.object({
  username: z.string().min(1),
  password: z.string().min(1),
});
export type AuthLocalUserRequest = z.infer<typeof AuthLocalUserRequestSchema>;

export const AuthLocalUserResponseSchema = z.object({
  success: z.boolean(),
  username: z.string(),
  applianceRole: ApplianceRoleSchema,
  groups: z.array(z.string()),
  message: z.string().optional(),
});
export type AuthLocalUserResponse = z.infer<typeof AuthLocalUserResponseSchema>;

export const PasswordPolicySchema = z.object({
  minLength: z.number().int().min(8).max(128).default(12),
  maxFailures: z.number().int().min(0).max(50).default(5),
  lockoutDurationSeconds: z.number().int().min(60).max(86400).default(900),
  historyCount: z.number().int().min(0).max(24).default(5),
  maxAgeDays: z.number().int().min(0).max(3650).default(0), // 0 = no expiry
  minAgeHours: z.number().int().min(0).max(720).default(0),
  requireUppercase: z.boolean().default(true),
  requireLowercase: z.boolean().default(true),
  requireDigit: z.boolean().default(true),
  requireSymbol: z.boolean().default(false),
  forceResetOnAdminChange: z.boolean().default(true),
  resetLinkTtlMinutes: z.number().int().min(5).max(1440).default(30),
  decknexusResetLinksEnabled: z.boolean().default(true),
  syncKeycloakPolicy: z.boolean().default(true),
  syncAutheliaPolicy: z.boolean().default(true),
  syncPamPwquality: z.boolean().default(true),
});
export type PasswordPolicy = z.infer<typeof PasswordPolicySchema>;

// ---------------------------------------------------------------------------
// Capability-program naming policy (design D2, plan slice 1.1 / spec 0E).
//
// New identity (a FreeIPA realm, a dns-authority zone) must live under a
// real customer subdomain or the RFC 8375 `home.arpa` fallback -- never
// `.local`, which collides with mDNS and which FreeIPA rejects as a
// realm/domain. Existing `.local` installs stay on the lightweight tier
// (or migrate as a rebuild into a new realm); nothing here rewrites a
// legacy `system.domain`, so legacy DesiredState documents parse
// unchanged. The realm is derived from the domain (upper-cased) and is
// permanent once chosen: an explicitly supplied realm must equal the
// derivation, so the two can never drift apart silently.
// ---------------------------------------------------------------------------

const IDENTITY_LABEL_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;

export function normalizeIdentityDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, '');
}

/** Why `raw` cannot name new identity, or null when it can. */
export function identityDomainProblem(raw: string): string | null {
  const name = normalizeIdentityDomain(raw);
  if (!name || !name.includes('.')) {
    return 'identity domain must be a dotted domain name (a real subdomain or home.arpa)';
  }
  if (name === 'local' || name.endsWith('.local')) {
    return 'identity domain must not be under .local (mDNS collision; use a real subdomain or home.arpa)';
  }
  if (name.length > 253) return 'identity domain is too long';
  for (const label of name.split('.')) {
    if (!IDENTITY_LABEL_RE.test(label) || label.length > 63) {
      return `identity domain has invalid label ${JSON.stringify(label)}`;
    }
  }
  return null;
}

export function isValidIdentityDomain(raw: string): boolean {
  return identityDomainProblem(raw) === null;
}

/** Kerberos realm derivation: the identity domain, upper-cased. */
export function deriveRealm(domain: string): string {
  return normalizeIdentityDomain(domain).toUpperCase();
}

/** LDAP base DN derivation: dc= per domain label. */
export function deriveBaseDn(domain: string): string {
  return normalizeIdentityDomain(domain)
    .split('.')
    .map((label) => `dc=${label}`)
    .join(',');
}

export const IdentityBackendSchema = z.enum(['openldap', 'freeipa']);
export type IdentityBackend = z.infer<typeof IdentityBackendSchema>;

// Super-mode topology (design D3): super mode is DEFINED as a 3-node
// cluster; a 2-node pair may enter only as explicitly labelled degraded
// (2-member etcd loses quorum on either death, 2 FreeIPA replicas leave
// the CA as a single point of failure). `single` is the Phase 4
// single-instance entry point and makes no HA claim at all.
export const IdentityTopologySchema = z.enum(['single', 'degraded-2-node', 'ha-3-node']);
export type IdentityTopology = z.infer<typeof IdentityTopologySchema>;

/**
 * Identity isolation (HA master sync lockdown). Most machines take
 * group-authorized users from the central LDAP replicated across HA
 * masters ('central'). Vaults -- including Beaver log servers -- may
 * instead run a completely separate LDAP ('separate', its own domain
 * and a very small allowed-group list) or take no LDAP participation
 * at all ('none', local break-glass users only). 'single' is the
 * single-node unified deployment: one LDAP on this node serves
 * everything including vaults (Beaver included) -- fully supported,
 * no HA masters involved. Separate/none/single identity is
 * host-local: HA sync scope excludes it, so a central master can
 * never overwrite a vault's identity (or vice versa).
 */
export const IdentityIsolationModeSchema = z.enum(['central', 'separate', 'none', 'single']);
export type IdentityIsolationMode = z.infer<typeof IdentityIsolationModeSchema>;

const IdentityPrincipalNameSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/);

export const IdentityIsolationSchema = z.object({
  mode: IdentityIsolationModeSchema.default('central'),
  // Groups authorized to log in. Central: central-LDAP groups (empty =
  // legacy unrestricted central behavior). Separate: groups in the
  // vault's own LDAP; required non-empty so a separate directory can
  // never silently admit everyone in it. None: must be empty.
  allowedGroups: z.array(IdentityPrincipalNameSchema).max(32).default([]),
  // Local break-glass users (POSIX accounts on this host only, never
  // synced). Required for separate/none so isolation cannot lock the
  // operator out of the vault entirely.
  breakGlassUsers: z.array(IdentityPrincipalNameSchema).max(16).default([]),
  // Separate mode only: the vault directory's own identity domain.
  // Must differ from the central/system domain.
  separateDomain: z
    .string()
    .refine((v) => identityDomainProblem(v) === null, {
      message: 'identity.isolation.separateDomain must be a real subdomain or home.arpa, never .local',
    })
    .optional(),
});
export type IdentityIsolation = z.infer<typeof IdentityIsolationSchema>;

export const IdentityConfigSchema = z.object({
  isolation: IdentityIsolationSchema.prefault({}),
  // Active directory backend (capability program slice 1.1). Defaults to
  // the lightweight host OpenLDAP so legacy documents parse unchanged;
  // 'freeipa' is the enterprise tier and is fenced by the DesiredState
  // cross-field validation below (core-k3s + topology + naming).
  backend: IdentityBackendSchema.default('openldap'),
  // Identity domain for new identity (real subdomain or home.arpa,
  // never .local). Optional on the lightweight tier, where the legacy
  // system.domain still rules; required in effect for FreeIPA (the
  // cross-field validation accepts a valid system.domain instead).
  domain: z
    .string()
    .refine((v) => identityDomainProblem(v) === null, {
      message: 'identity.domain must be a real subdomain or home.arpa, never .local',
    })
    .optional(),
  // Kerberos realm. Derived from the identity domain when omitted; when
  // supplied it must equal the derivation (checked cross-field, where
  // system.domain is visible). Permanent once chosen.
  realm: z.string().min(1).optional(),
  topology: IdentityTopologySchema.optional(),
  // Mode flag (design D5/D6): super mode is a runtime mode + starter
  // pack, not an edition. Only meaningful with a topology that can
  // carry it (ha-3-node, or degraded-2-node explicitly labelled).
  superMode: z.boolean().default(false),
  ldapEnabled: z.boolean().optional(),
  baseDn: z.string().optional(), // Derived from system.domain on first bootstrap
  disableRootSshWhenAdminExists: z.boolean().default(true),
  passwordPolicy: PasswordPolicySchema.default({
    minLength: 12,
    maxFailures: 5,
    lockoutDurationSeconds: 900,
    historyCount: 5,
    maxAgeDays: 0,
    minAgeHours: 0,
    requireUppercase: true,
    requireLowercase: true,
    requireDigit: true,
    requireSymbol: false,
    forceResetOnAdminChange: true,
    resetLinkTtlMinutes: 30,
    decknexusResetLinksEnabled: true,
    syncKeycloakPolicy: true,
    syncAutheliaPolicy: true,
    syncPamPwquality: true,
  }),
});
export type IdentityConfig = z.infer<typeof IdentityConfigSchema>;

// =============================================================================
// Eluvix Sovereign AI Router, Enterprise Tokenomics & Prompt/PII Guard Suite
// =============================================================================

export const EluvixTokenomicsSchema = z.object({
  strategy: z.enum(['cost-complexity', 'prefill-isolation', 'lowest-latency', 'round-robin', 'priority']).default('cost-complexity'),
  semanticCacheEnabled: z.boolean().default(true),
  semanticCacheSimilarityThreshold: z.number().min(0.5).max(1.0).default(0.92),
  semanticCacheBackend: z.enum(['sqlite', 'redis', 'milvus']).default('sqlite'),
  kvPrefixAffinityEnabled: z.boolean().default(true),
  prefillIsolationThresholdTokens: z.number().int().min(128).max(131072).default(1024),
  kvArchitecture: z.enum(['deepseek-mla-fp8', 'gqa-fp8', 'gqa-bf16']).default('deepseek-mla-fp8'),
  rdmaConnector: z.enum(['none', 'vllm-nixl', 'sglang-mooncake']).default('vllm-nixl'),
  monthlyPromptVolumeMillions: z.number().min(0.1).max(100000).default(50),
  localOffloadTargetPct: z.number().min(0).max(100).default(70),
});
export type EluvixTokenomics = z.infer<typeof EluvixTokenomicsSchema>;

export const EluvixPromptGuardSchema = z.object({
  enabled: z.boolean().default(true),
  mode: z.enum(['heuristic', 'classifier', 'llm-guard']).default('heuristic'),
  threshold: z.number().min(0.1).max(1.0).default(0.80),
  enforcementAction: z.enum(['block', 'strip', 'divert', 'warn']).default('block'),
  instructionOverride: z.boolean().default(true),
  danJailbreak: z.boolean().default(true),
  systemPromptLeak: z.boolean().default(true),
  obfuscation: z.boolean().default(true),
  bannedPhrases: z.array(z.string()).default([]),
});
export type EluvixPromptGuard = z.infer<typeof EluvixPromptGuardSchema>;

export const EluvixPrivacyGuardSchema = z.object({
  enabled: z.boolean().default(true),
  action: z.enum(['anonymize', 'block', 'warn']).default('anonymize'),
  redactionStyle: z.enum(['token', 'asterisk', 'hash']).default('token'),
  detectEmail: z.boolean().default(true),
  detectSsn: z.boolean().default(true),
  detectCreditCard: z.boolean().default(true),
  detectApiKey: z.boolean().default(true),
  detectIpAddress: z.boolean().default(false),
  detectPhone: z.boolean().default(true),
  auditLogging: z.boolean().default(true),
  whitelist: z.array(z.string()).default([]),
});
export type EluvixPrivacyGuard = z.infer<typeof EluvixPrivacyGuardSchema>;

export const EluvixHarnessMeshSchema = z.object({
  enabled: z.boolean().default(true),
  defaultHarness: z.enum(['opencode', 'trueforge', 'acp', 'openhands', 'mastra', 'letta', 'a2a', 'hermes']).default('opencode'),
  enabledHarnesses: z.array(
    z.enum(['opencode', 'trueforge', 'acp', 'openhands', 'mastra', 'letta', 'a2a', 'hermes']),
  ).default(['opencode', 'trueforge', 'acp', 'openhands']),
  approvalPolicy: z.enum(['auto-deny', 'auto-approve-readonly', 'read-only', 'surface']).default('auto-approve-readonly'),
  sandboxBackend: z.enum(['docker-local', 'gvisor', 'firecracker']).default('gvisor'),
  memoryEngine: z.enum(['graphiti', 'mem0', 'letta', 'lightrag']).default('graphiti'),
  injectAxonwallMcp: z.boolean().default(true),
});
export type EluvixHarnessMesh = z.infer<typeof EluvixHarnessMeshSchema>;

export const EluvixLdapAuthSchema = z.object({
  enabled: z.boolean().default(true),
  autoBindLocalLdap: z.boolean().default(true),
  allowLocalBreakGlass: z.boolean().default(true),
  url: z.string().default('ldaps://127.0.0.1:636'),
  baseDn: z.string().optional(),
  bindDn: z.string().optional(),
  userSearchBase: z.string().optional(),
  groupSearchBase: z.string().optional(),
  adminGroups: z.array(z.string()).default(['axonwall-admin', 'eluvix-admin']),
  operatorGroups: z.array(z.string()).default(['axonwall-operator', 'eluvix-operator']),
  readonlyGroups: z.array(z.string()).default(['axonwall-readonly', 'eluvix-readonly']),
  defaultRole: z.enum(['admin', 'operator', 'readonly', 'none']).default('readonly'),
});
export type EluvixLdapAuth = z.infer<typeof EluvixLdapAuthSchema>;

const isOptionalHttpUrl = (v: string): boolean => {
  const trimmed = v.trim();
  if (!trimmed) return true;
  if (/[\r\n\0\s]/.test(trimmed)) return false;
  try {
    const u = new URL(trimmed);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
};

export const EluvixBrainConfigSchema = z.object({
  enabled: z.boolean().default(true),
  listenPort: z.number().int().min(1).max(65535).default(3590),
  realtimePort: z.number().int().min(1).max(65535).default(3591),
  enableRealtime: z.boolean().default(true),
  requireWebAuthn: z.boolean().default(true),
  domain: z.string().regex(/^[a-zA-Z0-9.-]+$/).default('brain.axonwall.local'),
  gitRepoUrl: z
    .string()
    .refine((v) => isSafeFetchUrl(v) || /^git@[A-Za-z0-9.-]+:[A-Za-z0-9_./-]+$/.test(v), {
      message: 'gitRepoUrl must be an https or git@ SSH URL',
    })
    .default('https://github.com/Eluvixos/eluvix.git'),
  namespace: z
    .string()
    .regex(/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/)
    .refine((v) => !['kube-system', 'kube-public', 'kube-node-lease'].includes(v), {
      message: 'namespace must not target a Kubernetes system namespace',
    })
    .default('eluvix'),
  storageClass: z
    .string()
    .regex(/^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/)
    .refine((v) => !/(rwx|nfs|cephfs|gluster)/i.test(v), {
      message: 'SQLite WAL persistence requires a ReadWriteOnce block/local StorageClass (never RWX/NFS)',
    })
    .default('axonwall-zfs-local'),
  storageSizeGb: z.number().int().min(1).max(2000).default(10),
  connectVigilanteController: z.boolean().default(true),
  watchtalkTailnetUrl: z
    .string()
    .refine(isOptionalHttpUrl, { message: 'watchtalkTailnetUrl must be an http/https URL or empty' })
    .default(''),
  watchtalkTunnelUrl: z
    .string()
    .refine(isOptionalHttpUrl, { message: 'watchtalkTunnelUrl must be an http/https URL or empty' })
    .default(''),
});
export type EluvixBrainConfig = z.infer<typeof EluvixBrainConfigSchema>;

export const EluvixConfigSchema = z.object({
  enabled: z.boolean().default(false),
  deploymentMode: z.enum(['systemd', 'docker', 'k3s-helm']).default('systemd'),
  listenPort: z.number().int().min(1).max(65535).default(3588),
  switchyardPort: z.number().int().min(1).max(65535).default(8080),
  domain: z.string().regex(/^[a-zA-Z0-9.-]+$/).default('eluvix.axonwall.local'),
  gitRepoUrl: z.string().refine((v) => isSafeFetchUrl(v) || /^git@[A-Za-z0-9.-]+:[A-Za-z0-9_./-]+$/.test(v), { message: 'gitRepoUrl must be an https or git@ SSH URL' }).default('https://github.com/Eluvixos/router.git'),
  brain: EluvixBrainConfigSchema.default({
    enabled: true,
    listenPort: 3590,
    realtimePort: 3591,
    enableRealtime: true,
    requireWebAuthn: true,
    domain: 'brain.axonwall.local',
    gitRepoUrl: 'https://github.com/Eluvixos/eluvix.git',
    namespace: 'eluvix',
    storageClass: 'axonwall-zfs-local',
    storageSizeGb: 10,
    connectVigilanteController: true,
    watchtalkTailnetUrl: '',
    watchtalkTunnelUrl: '',
  }),
  samePortTlsAutoUpgrade: z.boolean().default(true),
  syncUnboundDns: z.boolean().default(true),
  routeAxonwallCopilotThroughEluvix: z.boolean().default(true),
  teePolicy: z.enum(['disabled', 'prefer-tee', 'require-tee', 'require-dual-attestation']).default('prefer-tee'),
  ldapAuth: EluvixLdapAuthSchema.default({
    enabled: true,
    autoBindLocalLdap: true,
    allowLocalBreakGlass: true,
    url: 'ldaps://127.0.0.1:636',
    adminGroups: ['axonwall-admin', 'eluvix-admin'],
    operatorGroups: ['axonwall-operator', 'eluvix-operator'],
    readonlyGroups: ['axonwall-readonly', 'eluvix-readonly'],
    defaultRole: 'readonly',
  }),
  tokenomics: EluvixTokenomicsSchema.default({
    strategy: 'cost-complexity',
    semanticCacheEnabled: true,
    semanticCacheSimilarityThreshold: 0.92,
    semanticCacheBackend: 'sqlite',
    kvPrefixAffinityEnabled: true,
    prefillIsolationThresholdTokens: 1024,
    kvArchitecture: 'deepseek-mla-fp8',
    rdmaConnector: 'vllm-nixl',
    monthlyPromptVolumeMillions: 50,
    localOffloadTargetPct: 70,
  }),
  promptGuard: EluvixPromptGuardSchema.default({
    enabled: true,
    mode: 'heuristic',
    threshold: 0.80,
    enforcementAction: 'block',
    instructionOverride: true,
    danJailbreak: true,
    systemPromptLeak: true,
    obfuscation: true,
    bannedPhrases: [],
  }),
  privacyGuard: EluvixPrivacyGuardSchema.default({
    enabled: true,
    action: 'anonymize',
    redactionStyle: 'token',
    detectEmail: true,
    detectSsn: true,
    detectCreditCard: true,
    detectApiKey: true,
    detectIpAddress: false,
    detectPhone: true,
    auditLogging: true,
    whitelist: [],
  }),
  harnessMesh: EluvixHarnessMeshSchema.default({
    enabled: true,
    defaultHarness: 'opencode',
    enabledHarnesses: ['opencode', 'trueforge', 'acp', 'openhands'],
    approvalPolicy: 'auto-approve-readonly',
    sandboxBackend: 'gvisor',
    memoryEngine: 'graphiti',
    injectAxonwallMcp: true,
  }),
});
export type EluvixConfig = z.infer<typeof EluvixConfigSchema>;

export const NetBoxLdapAuthSchema = z.object({
  enabled: z.boolean().default(true),
  autoBindLocalLdap: z.boolean().default(true),
  url: z.string().default('ldaps://127.0.0.1:636'),
  baseDn: z.string().optional(),
  bindDn: z.string().optional(),
  adminGroups: z.array(z.string()).default(['axonwall-admin', 'netbox-admin']),
  operatorGroups: z.array(z.string()).default(['axonwall-operator', 'netbox-operator']),
  readonlyGroups: z.array(z.string()).default(['axonwall-readonly', 'netbox-readonly']),
  insecureSkipTlsVerify: z.boolean().default(false),
});
export type NetBoxLdapAuth = z.infer<typeof NetBoxLdapAuthSchema>;

export const NetBoxSyncConfigSchema = z.object({
  enabled: z.boolean().default(true),
  autoSyncOnApply: z.boolean().default(false),
  syncInterfaces: z.boolean().default(true),
  syncVlans: z.boolean().default(true),
  syncVrfs: z.boolean().default(true),
  syncPrefixes: z.boolean().default(true),
  syncDhcpLeases: z.boolean().default(true),
  syncVirtualIps: z.boolean().default(true),
  syncVirtualMachines: z.boolean().default(true),
  syncK3sNodes: z.boolean().default(true),
});
export type NetBoxSyncConfig = z.infer<typeof NetBoxSyncConfigSchema>;

export const NetBoxConfigSchema = z.object({
  enabled: z.boolean().default(false),
  namespace: z.string().regex(/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/).default('netbox'),
  domain: z.string().regex(/^[a-zA-Z0-9.-]+$/).default('netbox.axonwall.local'),
  image: z.string().min(1).regex(/^[^\s\r\n]+$/).default('netboxcommunity/netbox:v4.2'),
  postgresImage: z.string().min(1).regex(/^[^\s\r\n]+$/).default('postgres:16-alpine'),
  valkeyImage: z.string().min(1).regex(/^[^\s\r\n]+$/).default('valkey/valkey:8-alpine'),
  storageClass: z.string().regex(/^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/).default('axonwall-zfs-local'),
  postgresStorageGb: z.number().int().min(1).max(2000).default(20),
  mediaStorageGb: z.number().int().min(1).max(2000).default(10),
  replicas: z.number().int().min(1).max(5).default(1),
  workerReplicas: z.number().int().min(1).max(5).default(1),
  servicePort: z.number().int().min(1).max(65535).default(8080),
  ingressEnabled: z.boolean().default(true),
  ingressTls: z.boolean().default(true),
  syncUnboundDns: z.boolean().default(true),
  superuserUsername: z.string().regex(/^[a-zA-Z0-9._-]+$/).default('admin'),
  superuserEmail: z.string().email().default('admin@axonwall.local'),
  superuserPassword: z.string().optional(),
  apiToken: z.string().optional(),
  externalUrl: z
    .string()
    .refine(isOptionalHttpUrl, { message: 'externalUrl must be an http:// or https:// URL' })
    .optional(),
  siteName: z.string().min(1).max(100).default('EluvixOS Appliance'),
  siteSlug: z.string().regex(/^[a-z0-9-]+$/).default('axonwall-appliance'),
  ldapAuth: NetBoxLdapAuthSchema.prefault({}),
  sync: NetBoxSyncConfigSchema.prefault({}),
});
export type NetBoxConfig = z.infer<typeof NetBoxConfigSchema>;

export const LibreNmsLdapAuthSchema = z.object({
  enabled: z.boolean().default(true),
  autoBindLocalLdap: z.boolean().default(true),
  url: z.string().default('ldaps://127.0.0.1:636'),
  baseDn: z.string().optional(),
  bindDn: z.string().optional(),
  adminGroup: z.string().min(1).default('librenms-admin'),
  operatorGroup: z.string().min(1).default('librenms-operator'),
  readonlyGroup: z.string().min(1).default('librenms-readonly'),
  inheritApplianceAdmins: z.boolean().default(true),
});
export type LibreNmsLdapAuth = z.infer<typeof LibreNmsLdapAuthSchema>;

export const LibreNmsSnmpDefaultsSchema = z.object({
  version: z.enum(['v2c', 'v3']).default('v2c'),
  // No shipped default community: 'public' must be an explicit operator choice.
  community: z.string().default(''),
  port: z.number().int().min(1).max(65535).default(161),
  v3AuthLevel: z.enum(['noAuthNoPriv', 'authNoPriv', 'authPriv']).default('authPriv'),
  v3AuthUser: z.string().optional(),
  v3AuthAlgo: z.enum(['SHA', 'SHA-256', 'SHA-512', 'MD5']).default('SHA-256'),
  v3AuthPass: z.string().optional(),
  v3CryptoAlgo: z.enum(['AES', 'AES-256', 'DES']).default('AES'),
  v3CryptoPass: z.string().optional(),
});
export type LibreNmsSnmpDefaults = z.infer<typeof LibreNmsSnmpDefaultsSchema>;

export const LibreNmsDiscoverySubnetSchema = z.object({
  cidr: z.string().min(1),
  label: z.string().default(''),
  enabled: z.boolean().default(true),
});
export type LibreNmsDiscoverySubnet = z.infer<typeof LibreNmsDiscoverySubnetSchema>;

export const LibreNmsSyncConfigSchema = z.object({
  enabled: z.boolean().default(true),
  autoEnrollAxonwallHosts: z.boolean().default(true),
  autoEnrollFleetSatellites: z.boolean().default(true),
  autoEnrollTopologyPeers: z.boolean().default(true),
  syncToNetBox: z.boolean().default(true),
  pollIntervalSec: z.number().int().min(10).max(3600).default(300),
});
export type LibreNmsSyncConfig = z.infer<typeof LibreNmsSyncConfigSchema>;

export const LibreNmsConfigSchema = z.object({
  enabled: z.boolean().default(false),
  mode: z.enum(['k3s', 'external']).default('k3s'),
  namespace: z.string().regex(/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/).default('librenms'),
  domain: z.string().regex(/^[a-zA-Z0-9.-]+$/).default('librenms.axonwall.local'),
  image: z.string().min(1).regex(/^[^\s\r\n]+$/).default('librenms/librenms:25.11.0'),
  rrdcachedImage: z.string().min(1).regex(/^[^\s\r\n]+$/).default('crazymax/rrdcached:1.10.2-r0'),
  dbImage: z.string().min(1).regex(/^[^\s\r\n]+$/).default('mariadb:11.4'),
  valkeyImage: z.string().min(1).regex(/^[^\s\r\n]+$/).default('valkey/valkey:8-alpine'),
  servicePort: z.number().int().min(1).max(65535).default(8000),
  storageClass: z.string().regex(/^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/).default('axonwall-zfs-local'),
  dataVolumeSizeGb: z.number().int().min(5).max(4096).default(20),
  dbVolumeSizeGb: z.number().int().min(5).max(4096).default(15),
  syslogEnabled: z.boolean().default(true),
  snmpTrapEnabled: z.boolean().default(true),
  ingressEnabled: z.boolean().default(true),
  ingressTls: z.boolean().default(true),
  unboundAutoDns: z.boolean().default(true),
  adminUsername: z.string().regex(/^[a-zA-Z0-9._-]+$/).default('admin'),
  adminEmail: z.string().email().default('admin@axonwall.local'),
  adminPassword: z.string().optional(),
  externalUrl: z
    .string()
    .refine(isOptionalHttpUrl, { message: 'externalUrl must be an http:// or https:// URL' })
    .optional(),
  apiToken: z.string().optional(),
  webhookSecret: z.string().optional(),
  timezone: z.string().default('UTC'),
  snmpDefaults: LibreNmsSnmpDefaultsSchema.prefault({}),
  discoverySubnets: z.array(LibreNmsDiscoverySubnetSchema).default([]),
  ldapAuth: LibreNmsLdapAuthSchema.prefault({}),
  sync: LibreNmsSyncConfigSchema.prefault({}),
});
export type LibreNmsConfig = z.infer<typeof LibreNmsConfigSchema>;

export const TopologyLayerSchema = z.enum(['physical', 'l2-l3', 'vpn', 'k3s', 'virt']);
export type TopologyLayer = z.infer<typeof TopologyLayerSchema>;

export const TopologyPortKindSchema = z.enum([
  'physical-nic',
  'sfp',
  'wan-uplink',
  'switch-port',
  'vlan-if',
  'tunnel',
  'ingress',
  'service',
  'storage',
  'virtual-nic',
  'generic',
]);
export type TopologyPortKind = z.infer<typeof TopologyPortKindSchema>;

export const TopologyPortSpecSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: TopologyPortKindSchema.default('physical-nic'),
  speedMbps: z.number().int().min(1).optional(),
  mtu: z.number().int().min(68).max(65535).optional(),
  vlanIds: z.array(z.number().int().min(1).max(4094)).default([]),
  subnetCidr: z.string().optional(),
  planned: z.boolean().default(false),
});
export type TopologyPortSpec = z.infer<typeof TopologyPortSpecSchema>;

export const TopologyLldpConfigSchema = z.object({
  enabled: z.boolean().default(false),
  excludeWan: z.boolean().default(true),
  interfaces: z
    .array(z.string().regex(/^[a-zA-Z0-9_.:*-]+$/, 'Invalid LLDP interface pattern'))
    .default([]),
  systemDescription: z.string().optional(),
});
export type TopologyLldpConfig = z.infer<typeof TopologyLldpConfigSchema>;

export const TopologyPollingConfigSchema = z.object({
  localIntervalSec: z.number().int().min(2).max(300).default(5),
  peerIntervalSec: z.number().int().min(5).max(600).default(10),
  pauseWhenHidden: z.boolean().default(true),
});
export type TopologyPollingConfig = z.infer<typeof TopologyPollingConfigSchema>;

export const TopologyPeerRoleSchema = z.enum([
  'edge-ngfw',
  'k3s-storage',
  'vault',
  'nas',
  'satellite',
  'generic',
]);
export type TopologyPeerRole = z.infer<typeof TopologyPeerRoleSchema>;

export const TopologyPeerHostSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  role: TopologyPeerRoleSchema.default('generic'),
  apiUrl: z.string().min(1),
  apiToken: z.string().optional(),
  tlsCaCert: z.string().optional(),
  tlsCertSha256: z.string().optional(),
  useHaMtls: z.boolean().default(false),
  enabled: z.boolean().default(true),
  site: z.string().optional(),
  rack: z.string().optional(),
});
export type TopologyPeerHost = z.infer<typeof TopologyPeerHostSchema>;

export const TopologyNodeKindSchema = z.enum([
  'wan',
  'switch',
  'patch-panel',
  'edge-ngfw',
  'k3s-node',
  'vault',
  'nas',
  'satellite',
  'generic-host',
  'vlan',
  'bridge-bond',
  'vip',
  'vpn-overlay',
  'haproxy',
  'k3s-ingress',
  'k3s-service',
  'k3s-workload',
  'k3s-pvc',
  'k3s-netpol',
  'k3s-crd',
  'kvm-vm',
  'lxc-container',
]);
export type TopologyNodeKind = z.infer<typeof TopologyNodeKindSchema>;

export const TopologyNetBoxSourceSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  datacenter: z.string().min(1),
  apiUrl: z.string().default(''),
  apiToken: z.string().optional(),
  tlsCaCert: z.string().optional(),
  tlsCertSha256: z.string().optional(),
  siteFilter: z.string().optional(),
  color: z.string().default('#38bdf8'),
  isLocal: z.boolean().default(false),
  enabled: z.boolean().default(true),
});
export type TopologyNetBoxSource = z.infer<typeof TopologyNetBoxSourceSchema>;

export const TopologyCanvasNodeSchema = z.object({
  id: z.string().min(1),
  kind: TopologyNodeKindSchema,
  label: z.string().min(1),
  position: z.object({ x: z.number(), y: z.number() }).default({ x: 0, y: 0 }),
  hostRef: z.string().optional(),
  datacenter: z.string().optional(),
  netboxSourceId: z.string().optional(),
  layer: TopologyLayerSchema.default('physical'),
  managed: z.boolean().default(false),
  ports: z.array(TopologyPortSpecSchema).default([]),
  metadata: z.record(z.string(), z.unknown()).default({}),
});
export type TopologyCanvasNode = z.infer<typeof TopologyCanvasNodeSchema>;

export const TopologyCableMediumSchema = z.enum([
  'rj45-cat6a',
  'sfp-dac',
  'fiber-om4',
  'fiber-os2',
  'ont-coax',
  'vlan-trunk',
  'l3-route',
  'wireguard',
  'headscale',
  'ipsec',
  'k3s-route',
  'k3s-storage',
  'virt-bridge',
]);
export type TopologyCableMedium = z.infer<typeof TopologyCableMediumSchema>;

export const TopologyInterDcLinkSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  sourceDcId: z.string().min(1),
  sourceDevice: z.string().min(1),
  sourceInterface: z.string().default('wg0'),
  targetDcId: z.string().min(1),
  targetDevice: z.string().min(1),
  targetInterface: z.string().default('wg0'),
  medium: TopologyCableMediumSchema.default('wireguard'),
  status: z.enum(['planned', 'installed', 'virtual']).default('installed'),
  subnetCidr: z.string().optional(),
  latencyMs: z.number().min(0).optional(),
  autoDetected: z.boolean().default(false),
  notes: z.string().optional(),
});
export type TopologyInterDcLink = z.infer<typeof TopologyInterDcLinkSchema>;

export const TopologyCableEdgeSchema = z.object({
  id: z.string().min(1),
  sourceNodeId: z.string().min(1),
  sourcePortId: z.string().min(1),
  targetNodeId: z.string().min(1),
  targetPortId: z.string().min(1),
  layer: TopologyLayerSchema.default('physical'),
  medium: TopologyCableMediumSchema.default('rj45-cat6a'),
  status: z.enum(['planned', 'installed', 'virtual']).default('planned'),
  speedMbps: z.number().int().min(1).optional(),
  lengthMeters: z.number().min(0).optional(),
  color: z.string().optional(),
  cableLabel: z.string().optional(),
  vlanIds: z.array(z.number().int().min(1).max(4094)).default([]),
  mtu: z.number().int().min(68).max(65535).optional(),
  notes: z.string().optional(),
  interDc: z.boolean().optional(),
  sourceDcId: z.string().optional(),
  targetDcId: z.string().optional(),
});
export type TopologyCableEdge = z.infer<typeof TopologyCableEdgeSchema>;

export const TopologyScenarioSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  description: z.string().default(''),
  createdAt: z.string(),
  updatedAt: z.string(),
  nodes: z.array(TopologyCanvasNodeSchema).default([]),
  cables: z.array(TopologyCableEdgeSchema).default([]),
});
export type TopologyScenario = z.infer<typeof TopologyScenarioSchema>;

export const TopologyLayerDefaultsSchema = z.object({
  physical: z.boolean().default(true),
  l2L3: z.boolean().default(true),
  vpn: z.boolean().default(true),
  k3s: z.boolean().default(true),
  virt: z.boolean().default(false),
});
export type TopologyLayerDefaults = z.infer<typeof TopologyLayerDefaultsSchema>;

export const TopologyConfigSchema = z.object({
  enabled: z.boolean().default(false),
  lldp: TopologyLldpConfigSchema.prefault({}),
  polling: TopologyPollingConfigSchema.prefault({}),
  peers: z.array(TopologyPeerHostSchema).default([]),
  netboxSources: z.array(TopologyNetBoxSourceSchema).default([]),
  interDcLinks: z.array(TopologyInterDcLinkSchema).default([]),
  nodes: z.array(TopologyCanvasNodeSchema).default([]),
  cables: z.array(TopologyCableEdgeSchema).default([]),
  scenarios: z.array(TopologyScenarioSchema).default([]),
  activeScenarioId: z.string().optional(),
  layerDefaults: TopologyLayerDefaultsSchema.prefault({}),
});
export type TopologyConfig = z.infer<typeof TopologyConfigSchema>;

export const NetFlowListenerProtocolSchema = z.enum(['auto', 'netflow', 'ipfix', 'sflow']);
export type NetFlowListenerProtocol = z.infer<typeof NetFlowListenerProtocolSchema>;

export const NetFlowTlsConfigSchema = z.object({
  useHaPki: z.boolean().default(true),
  requireClientCert: z.boolean().default(true),
  certPath: z.string().default(''),
  keyPath: z.string().default(''),
  caPath: z.string().default(''),
  serverName: z.string().optional(),
  insecureSkipVerify: z.boolean().optional(),
});
export type NetFlowTlsConfig = z.infer<typeof NetFlowTlsConfigSchema>;

export const NetFlowListenerSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  enabled: z.boolean().default(true),
  protocol: NetFlowListenerProtocolSchema.default('auto'),
  transport: z.enum(['udp', 'tcp', 'tls']).default('udp'),
  bindAddress: z.string().min(1).default('0.0.0.0'),
  port: z.number().int().min(1).max(65535).default(2055),
  socketRecvBufferKB: z.number().int().min(64).max(131072).default(8192),
  workers: z.number().int().min(1).max(32).default(4),
  // R5-C-H1: explicit allowlist of exporter IPs/CIDRs. Empty means
  // "allow all for collection" — but collection is not trust: blocking
  // alert actions (xdp_block / vigilante_soar, incl. remote edge
  // mitigation) fire ONLY for exporters on an explicit allowlist, so
  // with an empty allowlist no blocking action can fire. Alert logging
  // is unaffected.
  allowedExporters: z.array(z.string()).default([]),
  dropUnknownTemplates: z.boolean().default(false),
  tls: NetFlowTlsConfigSchema.optional(),
});
export type NetFlowListener = z.infer<typeof NetFlowListenerSchema>;

export const NetFlowExporterVendorSchema = z.enum([
  'axonwall',
  'cisco',
  'juniper',
  'arista',
  'mikrotik',
  'paloalto',
  'fortinet',
  'ubiquiti',
  'linux',
  'other',
]);
export type NetFlowExporterVendor = z.infer<typeof NetFlowExporterVendorSchema>;

export const NetFlowExporterProfileSchema = z.object({
  id: z.string().min(1),
  ip: z.string().min(1),
  name: z.string().min(1),
  site: z.string().optional(),
  vendor: NetFlowExporterVendorSchema.default('other'),
  samplingRateOverride: z.number().int().min(0).max(1000000).default(0),
  ifIndexAliases: z.record(z.string(), z.string()).default({}),
  enabled: z.boolean().default(true),
  expectedFpsMin: z.number().min(0).default(0),
});
export type NetFlowExporterProfile = z.infer<typeof NetFlowExporterProfileSchema>;

export const NetFlowMetadataSyncSchema = z.object({
  enabled: z.boolean().default(false),
  targetUrl: z.string().optional(),
  apiToken: z.string().optional(),
  intervalSec: z.number().int().min(15).max(3600).default(60),
});
export type NetFlowMetadataSync = z.infer<typeof NetFlowMetadataSyncSchema>;

export const NetFlowSelfExportTargetSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  enabled: z.boolean().default(true),
  version: z.enum(['ipfix', 'netflow9', 'netflow5']).default('ipfix'),
  host: z.string().min(1).default('127.0.0.1'),
  port: z.number().int().min(1).max(65535).default(2055),
  transport: z.enum(['udp', 'tcp', 'tls']).default('udp'),
  interfaces: z.array(z.string()).default([]),
  activeTimeoutSec: z.number().int().min(5).max(3600).default(60),
  inactiveTimeoutSec: z.number().int().min(5).max(600).default(15),
  templateRefreshSec: z.number().int().min(30).max(3600).default(300),
  samplingRate: z.number().int().min(1).max(100000).default(1),
  observationDomainId: z.number().int().min(1).max(4294967295).default(1),
  tls: NetFlowTlsConfigSchema.optional(),
});
export type NetFlowSelfExportTarget = z.infer<typeof NetFlowSelfExportTargetSchema>;

export const NetFlowReplicatorProtocolSchema = z.enum(['netflow5', 'netflow9', 'ipfix', 'sflow5']);

export const NetFlowReplicatorTargetSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  enabled: z.boolean().default(true),
  destinationHost: z.string().min(1),
  destinationPort: z.number().int().min(1).max(65535).default(2055),
  spoofSourceIp: z.boolean().default(false),
  filterExporters: z.array(z.string()).default([]),
  filterProtocols: z.array(NetFlowReplicatorProtocolSchema).default([]),
  rateLimitPps: z.number().int().min(0).default(0),
});
export type NetFlowReplicatorTarget = z.infer<typeof NetFlowReplicatorTargetSchema>;

export const NetFlowStorageClickHouseSchema = z.object({
  enabled: z.boolean().default(false),
  url: z.string().default('http://127.0.0.1:8123'),
  database: z.string().default('axonwall'),
  table: z.string().default('netflow_flows'),
  username: z.string().default('admin'),
  password: z.string().optional(),
  batchSize: z.number().int().min(100).max(100000).default(5000),
  ttlDays: z.number().int().min(1).max(3650).default(30),
});

export const NetFlowStorageConfigSchema = z.object({
  mode: z.enum(['local', 'clickhouse', 'hybrid']).default('local'),
  dataDir: z.string().default('/var/lib/eluvixos/netflow'),
  retentionHours: z.number().int().min(1).max(8760).default(168),
  maxDiskMB: z.number().int().min(64).max(1048576).default(4096),
  hotRingSize: z.number().int().min(1000).max(500000).default(50000),
  flushIntervalSec: z.number().int().min(5).max(300).default(15),
  compression: z.enum(['zstd', 'gzip', 'none']).default('zstd'),
  rollupIntervals: z.array(z.enum(['1m', '5m', '1h'])).default(['1m', '5m', '1h']),
  clickhouse: NetFlowStorageClickHouseSchema.prefault({}),
});
export type NetFlowStorageConfig = z.infer<typeof NetFlowStorageConfigSchema>;

export const NetFlowEnrichmentConfigSchema = z.object({
  reverseDns: z.boolean().default(true),
  dnsCacheTtlSec: z.number().int().min(60).max(86400).default(3600),
  keaDhcpLeases: z.boolean().default(true),
  unboundOverrides: z.boolean().default(true),
  librenmsIfNames: z.boolean().default(true),
  netboxInventory: z.boolean().default(true),
  k3sPodServiceTagging: z.boolean().default(true),
  frrBgpLookup: z.boolean().default(true),
  natConntrackCorrelation: z.boolean().default(true),
  geoipAsn: z.boolean().default(true),
  geoipCityDbPath: z.string().default('/var/lib/eluvixos/geoip/GeoLite2-City.mmdb'),
  geoipAsnDbPath: z.string().default('/var/lib/eluvixos/geoip/GeoLite2-ASN.mmdb'),
  geoipAutoUpdate: z.boolean().default(false),
  geoipUpdateIntervalHours: z.number().int().min(1).max(720).default(168),
  geoipCityDownloadUrl: z.string().refine((v) => v === '' || isSafeFetchUrl(v), { message: 'geoipCityDownloadUrl must be https (http only to loopback)' }).default(''),
  geoipAsnDownloadUrl: z.string().refine((v) => v === '' || isSafeFetchUrl(v), { message: 'geoipAsnDownloadUrl must be https (http only to loopback)' }).default(''),
  threatIntelMatch: z.boolean().default(true),
  customPortApps: z.record(z.string(), z.string()).default({}),
  internalCidrs: z
    .array(z.string())
    .default(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']),
});
export type NetFlowEnrichmentConfig = z.infer<typeof NetFlowEnrichmentConfigSchema>;

export const NetFlowAlertRuleKindSchema = z.enum([
  'volumetric_bps',
  'volumetric_pps',
  'port_scan',
  'host_sweep',
  'exfiltration',
  'c2_beacon',
  'syn_flood',
  'threat_ioc',
  'exporter_silent',
  'baseline_zscore',
  'first_seen_pair',
  'custom_fql',
]);
export type NetFlowAlertRuleKind = z.infer<typeof NetFlowAlertRuleKindSchema>;

export const NetFlowReportingConfigSchema = z.object({
  enabled: z.boolean().default(false),
  intervalHours: z.number().int().min(1).max(720).default(24),
  format: z.enum(['json', 'csv', 'markdown']).default('markdown'),
  groupBy: z.enum(['interface', 'exporter', 'vlan', 'subnet']).default('interface'),
  rangeDays: z.number().int().min(1).max(90).default(7),
  retentionCount: z.number().int().min(1).max(365).default(30),
  webhookUrl: z.string().refine((v) => v === '' || isSafeFetchUrl(v), { message: 'webhookUrl must be https (http only to loopback)' }).default(''),
});
export type NetFlowReportingConfig = z.infer<typeof NetFlowReportingConfigSchema>;

export const NetFlowAlertActionSchema = z.enum([
  'alert_log',
  'webhook',
  'vigilante_soar',
  'xdp_block',
]);
export type NetFlowAlertAction = z.infer<typeof NetFlowAlertActionSchema>;

export const NetFlowAlertRuleSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  enabled: z.boolean().default(true),
  kind: NetFlowAlertRuleKindSchema.default('volumetric_bps'),
  severity: z.enum(['info', 'warning', 'high', 'critical']).default('high'),
  fqlFilter: z.string().optional(),
  threshold: z.number().min(0).default(0),
  windowSec: z.number().int().min(10).max(3600).default(60),
  cooldownSec: z.number().int().min(30).max(86400).default(300),
  actions: z.array(NetFlowAlertActionSchema).default(['alert_log']),
  xdpBlockTtlSec: z.number().int().min(60).max(86400).default(900),
  remoteEdgeMitigation: z.boolean().default(false).optional(),
  webhookUrl: z.string().refine((v) => v === '' || isSafeFetchUrl(v), { message: 'webhookUrl must be https (http only to loopback)' }).optional(),
});
export type NetFlowAlertRule = z.infer<typeof NetFlowAlertRuleSchema>;

export const NetFlowSavedViewSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  fql: z.string().default(''),
  range: z.string().default('1h'),
  groupBy: z.string().default('protocol'),
});
export type NetFlowSavedView = z.infer<typeof NetFlowSavedViewSchema>;

const DEFAULT_NETFLOW_LISTENERS: NetFlowListener[] = [
  {
    id: 'default-auto-2055',
    name: 'Primary Multi-Protocol (v5/v9/IPFIX/sFlow)',
    enabled: true,
    protocol: 'auto',
    transport: 'udp',
    bindAddress: '0.0.0.0',
    port: 2055,
    socketRecvBufferKB: 8192,
    workers: 4,
    allowedExporters: [],
    dropUnknownTemplates: false,
  },
];

const DEFAULT_NETFLOW_SELF_TARGETS: NetFlowSelfExportTarget[] = [
  {
    id: 'local-loopback-ipfix',
    name: 'Local EluvixOS Collector (Loopback IPFIX)',
    enabled: true,
    version: 'ipfix',
    host: '127.0.0.1',
    port: 2055,
    transport: 'udp',
    interfaces: [],
    activeTimeoutSec: 60,
    inactiveTimeoutSec: 15,
    templateRefreshSec: 300,
    samplingRate: 1,
    observationDomainId: 1,
  },
];

const DEFAULT_NETFLOW_ALERT_RULES: NetFlowAlertRule[] = [
  {
    id: 'builtin-port-scan',
    name: 'Port Scan (Unique Dst Ports / Source)',
    enabled: true,
    kind: 'port_scan',
    severity: 'high',
    threshold: 40,
    windowSec: 60,
    cooldownSec: 300,
    actions: ['alert_log'],
    xdpBlockTtlSec: 900,
  },
  {
    id: 'builtin-volumetric-spike',
    name: 'Volumetric Spike (>= 500 Mbps per Source)',
    enabled: true,
    kind: 'volumetric_bps',
    severity: 'warning',
    threshold: 500_000_000,
    windowSec: 60,
    cooldownSec: 300,
    actions: ['alert_log'],
    xdpBlockTtlSec: 900,
  },
  {
    id: 'builtin-threat-ioc',
    name: 'Threat Intel / Blocklist IOC Match',
    enabled: true,
    kind: 'threat_ioc',
    severity: 'critical',
    threshold: 1,
    windowSec: 60,
    cooldownSec: 300,
    actions: ['alert_log'],
    xdpBlockTtlSec: 900,
  },
];

export const NetFlowConfigSchema = z.object({
  enabled: z.boolean().default(false),
  mode: z.enum(['collector', 'exporter', 'both']).default('both').optional(),
  nodeId: z.string().max(128).optional(),
  listeners: z.array(NetFlowListenerSchema).default(DEFAULT_NETFLOW_LISTENERS),
  exporterProfiles: z.array(NetFlowExporterProfileSchema).default([]),
  selfExport: z
    .object({
      enabled: z.boolean().default(true),
      targets: z.array(NetFlowSelfExportTargetSchema).default(DEFAULT_NETFLOW_SELF_TARGETS),
      metadataSync: NetFlowMetadataSyncSchema.optional(),
    })
    .default({ enabled: true, targets: DEFAULT_NETFLOW_SELF_TARGETS }),
  replicator: z
    .object({
      enabled: z.boolean().default(false),
      targets: z.array(NetFlowReplicatorTargetSchema).default([]),
    })
    .default({ enabled: false, targets: [] }),
  storage: NetFlowStorageConfigSchema.prefault({}),
  enrichment: NetFlowEnrichmentConfigSchema.prefault({}),
  alerting: z
    .object({
      enabled: z.boolean().default(true),
      rules: z.array(NetFlowAlertRuleSchema).default(DEFAULT_NETFLOW_ALERT_RULES),
    })
    .default({ enabled: true, rules: DEFAULT_NETFLOW_ALERT_RULES }),
  topologyOverlay: z
    .object({
      enabled: z.boolean().default(true),
      windowSec: z.number().int().min(10).max(600).default(60),
    })
    .default({ enabled: true, windowSec: 60 }),
  reporting: NetFlowReportingConfigSchema.prefault({}),
  savedViews: z.array(NetFlowSavedViewSchema).default([]),
});
export type NetFlowConfig = z.infer<typeof NetFlowConfigSchema>;

export const HostedEdgeConfigSchema = z.object({
  enabled: z.boolean().default(false),
  runtime: z.enum(['native', 'libvirt']).default('native'),
  hostname: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/).optional(),
  placement: z.enum(['hosted', 'dedicated']).default('hosted'),
  ukiSlot: z.enum(['A', 'B']).default('A'),
  skuProfile: z.enum(['sku-vm-virtio', 'sku-x86-intel-n100-i226', 'sku-x86-enterprise-10g-25g', 'sku-arm64-router']).default('sku-vm-virtio'),
  ztpToken: z.string().optional(),
  vcpus: z.number().int().min(1).max(64).default(2),
  memoryMiB: z.number().int().min(128).max(65536).default(256),
  wan: z.object({
    hostDevice: z.string().default('eth0'),
    bridgeName: z.string().default('br-wan'),
    attachMode: z.enum(['bridge', 'macvtap-passthru', 'vfio']).default('bridge'),
    macAddress: z.string().optional(),
    ipv4Mode: z.enum(['dhcp', 'static', 'disabled']).default('dhcp'),
    ipv4Address: z.string().optional(),
    ipv4Gateway: z.string().optional(),
    ipv6Mode: z.enum(['disabled', 'auto', 'static']).default('auto'),
    ipv6RequestPrefix: z.number().int().min(48).max(64).default(56),
  }).prefault({}),
  lan: z.object({
    bridgeName: z.string().default('br-lan'),
    hostDevices: z.array(z.string()).optional(),
    edgeAddress: z.string().default('10.0.0.1/24'),
    edgeMgmtAddress: z.string().optional(),
    hostAddress: z
      .string()
      .regex(/^[0-9a-fA-F:.]+(?:\/[0-9]{1,3})?$/, 'hostAddress must be a valid IPv4/IPv6 address or CIDR')
      .default('10.0.0.2/24'),
    ipv6Mode: z.enum(['disabled', 'delegated', 'ula-only', 'static']).default('delegated'),
    ulaPrefix: z.string().optional(),
  }).prefault({}),
  ha: z.object({
    enabled: z.boolean().default(true),
    role: z.enum(['active', 'standby']).default('active'),
    syncVlanId: z.number().int().min(1).max(4094).default(4001),
    wanTransitVlanId: z.number().int().min(1).max(4094).default(4000),
    sharedWanMac: z.string().optional(),
  }).prefault({}),
  portForwards: z.array(EdgePortForwardSchema).default([]),
  ipv6Allow: z.array(z.object({
    proto: z.enum(['tcp', 'udp', 'ipv6-icmp']),
    dstIp6: z.string(),
    dstPort: z.number().int().min(1).max(65535).optional(),
    comment: z.string().optional(),
  })).default([]),
  routes: z.array(z.object({
    destination: z.string().min(1),
    gateway: z.string().min(1),
    device: z.string().optional(),
    comment: z.string().optional(),
  })).default([]),
});
export type HostedEdgeConfig = z.infer<typeof HostedEdgeConfigSchema>;

// Mail backend selection (capability program slice 1.1): the lightweight
// mail-gateway (edge MX filter in both tiers, design D15/D16) or the
// enterprise mailbox stack (Phase 5, chart in k3s). Defaults to the
// gateway so legacy documents parse unchanged.
export const MailBackendSchema = z.enum(['mail-gateway', 'enterprise']);
export type MailBackend = z.infer<typeof MailBackendSchema>;

// Extended mailGateway fields (capability program Phase 3, slices
// 3.1-3.4). Field names/shapes/defaults match the axonwall/plugins
// mail-gateway compiler contract exactly (its config.schema.json is
// the copy of this shape). Secrets never appear here: relaySecretRef
// names a daemon-persisted secret, the DKIM key is daemon-generated
// and persisted (rotation by selector), and the directory binding
// for submission auth_bind comes from the active provider (slice
// 2.2), not DesiredState. No mailboxes (design D15): submission +
// relay + DKIM only, edge MX filter in the enterprise tier (D16).
export const MailSenderLoginSchema = z.object({
  login: z.string().min(1),
  addresses: z.array(z.string().min(1)).default([]),
});
export type MailSenderLogin = z.infer<typeof MailSenderLoginSchema>;

export const MailGatewayConfigSchema = z.object({
  enabled: z.boolean().default(false),
  backend: MailBackendSchema.default('mail-gateway'),
  myhostname: z.string().min(1).default('mail.axonwall.local'),
  mydomain: z.string().min(1).default('axonwall.local'),
  relayDomains: z.array(z.string().min(1)).default([]),
  mynetworks: z.array(z.string().min(1)).default(['127.0.0.0/8', '10.0.0.0/8']),
  rspamdEnabled: z.boolean().default(true),
  // Drives the Postfix master.cf listener AND the nft rule (slice
  // 3.1 latent-bug fix: it used to drive only the nft rule).
  smtpPort: z.number().int().min(1).max(65535).default(25),
  // Authenticated submission (slice 3.2): SASL via auth-only Dovecot
  // auth_bind against the active directory provider; TLS required;
  // senderLogins fences each login to its own addresses
  // (reject_sender_login_mismatch). Empty senderLogins with
  // submission enabled blocks all authenticated sending
  // (fail-closed), it never opens relaying.
  submissionEnabled: z.boolean().default(false),
  submissionPort: z.number().int().min(1).max(65535).default(587),
  smtpsEnabled: z.boolean().default(false),
  smtpsPort: z.number().int().min(1).max(65535).default(465),
  senderLogins: z.array(MailSenderLoginSchema).default([]),
  // DKIM signing via Rspamd (slice 3.3); requires rspamdEnabled
  // (cross-field validation below). Key custody is daemon-side.
  dkimEnabled: z.boolean().default(false),
  dkimSelector: z.string().regex(/^[a-z0-9-]+$/).default('axonwall'),
  // Smart-host relay (slice 3.3). Empty relayhost = direct
  // delivery. A credentialed relay forces outbound TLS encrypt in
  // the compiler; the credential is the daemon-persisted secret
  // named by relaySecretRef, never a DesiredState value.
  relayhost: z.string().default(''),
  relayPort: z.number().int().min(1).max(65535).default(587),
  relayUsername: z.string().default(''),
  relaySecretRef: z.string().default(''),
  // TLS cert/key paths for submission/MX TLS. Empty = daemon ACME
  // wiring supplies the managed paths (slice 3.3).
  tlsCertPath: z.string().default(''),
  tlsKeyPath: z.string().default(''),
  outboundTlsSecurityLevel: z.enum(['may', 'encrypt']).default('may'),
  // Record-declaration values (slice 3.4).
  spfValue: z.string().min(1).default('v=spf1 mx -all'),
  dmarcPolicy: z.enum(['none', 'quarantine', 'reject']).default('none'),
});
export type MailGatewayConfig = z.infer<typeof MailGatewayConfigSchema>;

// Enterprise mail scaffold (capability program Phase 5, slices
// 5.2-5.5). The engine (mailcow vs docker-mailserver) is
// SPIKE-GATED on the 0C spike and deliberately NOT chosen here:
// this section records operator intent only. The compiler emits no
// deployable chart reference until the spike winner lands (5.1);
// enabling describes intent, it does not deploy mailboxes.
export const EnterpriseMailConfigSchema = z.object({
  enabled: z.boolean().default(false),
  namespace: z
    .string()
    .regex(/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/, 'namespace must be a Kubernetes namespace label')
    .default('enterprise-mail'),
  // Mail domain; defaults to mailGateway.mydomain at compile time.
  domain: z.string().optional(),
  mailboxStorageGiB: z.number().int().min(1).max(10000).default(50),
  // DKIM selector for the enterprise stack (gateway edge flip, 5.4).
  dkimSelector: z.string().regex(/^[a-z0-9-]+$/).default('enterprise'),
});
export type EnterpriseMailConfig = z.infer<typeof EnterpriseMailConfigSchema>;

// ---------------------------------------------------------------------------
// DNS authority (capability program slices 1.4-1.6, design D9).
//
// Lightweight tier: BIND9 authoritative-only on a side port (5354);
// Unbound stays the client-facing resolver and forwards internal zones
// here. Enterprise tier: FreeIPA's integrated BIND (backend enum).
// Field names/shapes match the axonwall/plugins dns-authority compiler
// contract exactly (`dnsAuthority` section; its config.schema.json is
// the copy of this shape). The TSIG secret is daemon-generated and
// persisted -- only the key NAME appears here, never the secret.
// Zone names follow the naming policy (D2): a real subdomain or
// home.arpa, never .local.
// ---------------------------------------------------------------------------

export const DnsAuthorityBackendSchema = z.enum(['bind9', 'freeipa']);
export type DnsAuthorityBackend = z.infer<typeof DnsAuthorityBackendSchema>;

export const DnsRecordDeclarationSchema = z.object({
  zone: z.string().min(1).optional(),
  name: z.string().min(1),
  type: z.enum(['A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SRV', 'TXT', 'CAA']),
  value: z.string().min(1),
  ttl: z.number().int().min(60).max(86400).optional(),
  owner: z.string().regex(/^[a-z0-9-]+$/).optional(),
  priority: z.number().int().min(0).max(65535).optional(),
});
export type DnsRecordDeclarationConfig = z.infer<typeof DnsRecordDeclarationSchema>;

const dnsZoneName = z
  .string()
  .min(1)
  .refine((v) => identityDomainProblem(v) === null, {
    message: 'zone name must be a real subdomain or home.arpa, never .local',
  });

export const DnsAuthorityZoneSchema = z.object({
  name: dnsZoneName,
  records: z.array(DnsRecordDeclarationSchema).default([]),
});
export type DnsAuthorityZone = z.infer<typeof DnsAuthorityZoneSchema>;

export const DnsAuthorityConfigSchema = z.object({
  enabled: z.boolean().default(false),
  backend: DnsAuthorityBackendSchema.default('bind9'),
  listenPort: z.number().int().min(1).max(65535).default(5354),
  zones: z.array(DnsAuthorityZoneSchema).default([]),
  // Label of the dynamic subdomain under every static zone for
  // RFC 2136 / Kea D2 lease registrations, journalled separately from
  // static zones. Empty string disables it.
  dynamicSubdomain: z
    .string()
    .regex(/^$|^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/, 'dynamicSubdomain must be a single DNS label or empty')
    .default('dhcp'),
  reverseZones: z.array(dnsZoneName).default([]),
  tsigKeyName: z.string().regex(/^[a-z0-9-]+$/).default('axonwall-ddns'),
  allowQueryNetworks: z.array(z.string().min(1)).default([]),
  secondaryServers: z.array(z.string().min(1)).default([]),
  defaultTtl: z.number().int().min(60).max(86400).default(3600),
  soa: z
    .object({
      mname: z.string().min(1).optional(),
      rname: z.string().min(1).optional(),
      refresh: z.number().int().min(60).default(3600),
      retry: z.number().int().min(60).default(600),
      expire: z.number().int().min(3600).default(604800),
      minimum: z.number().int().min(0).default(300),
    })
    .optional(),
});
export type DnsAuthorityConfig = z.infer<typeof DnsAuthorityConfigSchema>;

// ---------------------------------------------------------------------------
// mkcert quick certs (capability program slices 1.9-1.11).
//
// Lab/internal quick certs from a daemon-custodied mkcert root:
// name-unconstrained, no revocation, long-lived leaves -- explicitly
// NOT the production cert pipeline (ACME/Dogtag/step-ca are that),
// and mkcert cannot sign a FreeIPA external CA (leaf-only issuance,
// root pathlen 0; the daemon refuses CA purposes). SAN policy
// defaults to internal-only (decision N10): the configured internal
// domain + home.arpa + private IPs; widening to unrestricted
// requires an explicit acknowledgement (cross-field validation).
// ---------------------------------------------------------------------------

export const QuickCertsSanPolicySchema = z.enum(['internal', 'unrestricted']);
export type QuickCertsSanPolicy = z.infer<typeof QuickCertsSanPolicySchema>;

export const QuickCertsConfigSchema = z.object({
  enabled: z.boolean().default(false),
  sanPolicy: QuickCertsSanPolicySchema.default('internal'),
  // Internal domain SANs are restricted to under the internal
  // policy (in addition to home.arpa and private IPs).
  internalDomain: z
    .string()
    .refine((v) => identityDomainProblem(v) === null, {
      message: 'quickCerts.internalDomain must be a real subdomain or home.arpa, never .local',
    })
    .optional(),
  // Operator acknowledgement that unrestricted minting lets the
  // name-unconstrained root issue for any name. Required to widen.
  widenedAcknowledged: z.boolean().default(false),
});
export type QuickCertsConfig = z.infer<typeof QuickCertsConfigSchema>;

// ---------------------------------------------------------------------------
// FreeIPA enterprise identity tier (capability program Phase 4, slice
// 4.4, design D1/D3/D7/D10/D18).
//
// FreeIPA runs STRICTLY as a Helm chart in k3s (axonwall/charts
// `freeipa` chart, one release per server); there is no host-package
// shape. This section is the DesiredState half of that contract: the
// HelmChart CR compiler (slice 4.5) renders it into chart values
// exactly as the chart's values.yaml spells them. Secrets never
// appear here -- DM/admin credentials are daemon-generated and
// persisted (or operator-supplied as k8s Secrets); only secret NAMES
// for the operator-supplied CA material appear, as references.
//
// Realm/domain/server FQDNs are PERMANENT (the realm salts every
// Kerberos key; renaming a server is replica replacement). The schema
// fences their shape and mutual consistency; permanence against the
// previously-applied state is `freeIpaPermanenceProblems` below,
// enforced by the console wizard / daemon apply path, which are the
// layers that can see both states.
//
// CA matrix (D10, operator-optional, fail-closed -- validated in
// validateCapabilityBackends): integrated Dogtag (default); external
// subordinate CA signed by a REAL CA (mkcert is refused: leaf-only
// issuance + root pathlen 0, verified -- it cannot sign a sub-CA);
// ca-less operator leaf certs (mkcert-minted leaves ARE acceptable
// there). DNS is orthogonal: integrated BIND for the identity zone,
// or off with EluvixOS publishing SRV records into host BIND.
//
// SPIKE-GATED (D18): the chart's runtime behaviour under
// hostUsers:false on EluvixOS k3s is unverified until the hardware
// spike reads out. This schema describes intent only; nothing here
// claims a live FreeIPA.
// ---------------------------------------------------------------------------

export const FreeIpaModeSchema = z.enum(['single', 'ha']);
export type FreeIpaMode = z.infer<typeof FreeIpaModeSchema>;

export const FreeIpaCaModeSchema = z.enum(['integrated', 'external', 'ca-less']);
export type FreeIpaCaMode = z.infer<typeof FreeIpaCaModeSchema>;

const k8sDnsLabel = z
  .string()
  .min(1)
  .max(63)
  .regex(/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/, 'must be a Kubernetes DNS label');
const k8sSecretNameOrEmpty = z
  .string()
  .max(253)
  .regex(/^$|^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/, 'must be a Kubernetes Secret name or empty')
  .default('');

export const FreeIpaResourcesSchema = z
  .object({
    // Chart sizing from the spike spec: Dogtag installs fail below
    // ~4 GiB, so the memory request floor is 4 GiB, not a suggestion.
    cpuRequest: z.string().regex(/^\d+(\.\d+)?m?$/).default('2'),
    memoryRequestGiB: z.number().int().min(4).max(256).default(4),
    cpuLimit: z.string().regex(/^\d+(\.\d+)?m?$/).default('4'),
    memoryLimitGiB: z.number().int().min(4).max(512).default(8),
  })
  .superRefine((v, ctx) => {
    if (v.memoryLimitGiB < v.memoryRequestGiB) {
      ctx.addIssue({
        code: 'custom',
        path: ['memoryLimitGiB'],
        message: 'freeipa.resources.memoryLimitGiB must be >= memoryRequestGiB',
      });
    }
  });
export type FreeIpaResources = z.infer<typeof FreeIpaResourcesSchema>;

export const FreeIpaExposureSchema = z.object({
  // Host-facing exposure via HAProxy TCP fronting on the VRRP VIP
  // (slice 4.6). Dogtag internal ports (7389/8443/9443) have no
  // toggle: they are never exposed, by construction.
  ldap: z.boolean().default(true),
  ldaps: z.boolean().default(true),
  kerberos: z.boolean().default(true),
  kpasswd: z.boolean().default(true),
  webUi: z.boolean().default(true),
});
export type FreeIpaExposure = z.infer<typeof FreeIpaExposureSchema>;

export const FreeIpaConfigSchema = z.object({
  enabled: z.boolean().default(false),
  namespace: k8sDnsLabel.default('freeipa'),
  // single = Phase 4 entry point, no HA claim. ha = one Helm release
  // per replica (never replicas:N); replica count is fenced against
  // identity.topology cross-field (degraded-2-node = 2, ha-3-node = 3).
  mode: FreeIpaModeSchema.default('single'),
  replicas: z.number().int().min(1).max(5).default(1),
  // Identity domain / realm. Optional here because identity.domain /
  // identity.realm are the canonical selection; when supplied here
  // they must agree with it (cross-field). Permanent once chosen.
  domain: z
    .string()
    .refine((v) => identityDomainProblem(v) === null, {
      message: 'freeipa.domain must be a real subdomain or home.arpa, never .local',
    })
    .optional(),
  realm: z.string().min(1).optional(),
  // Permanent per-server FQDNs, one per replica, under the identity
  // domain. Empty = compiler derives ipa.<domain>, ipa2.<domain>, ...
  // deterministically (stable across applies; the wizard shows them
  // before first install because they cannot be renamed later).
  serverFqdns: z.array(z.string().min(1)).max(5).default([]),
  storageClass: z.string().min(1).default('axonwall-zfs-local'),
  // Chart enforces >=20Gi per server PVC; fence it here too so the
  // failure is a DesiredState error, not a Helm render error.
  pvcSizeGiB: z.number().int().min(20).max(4096).default(20),
  resources: FreeIpaResourcesSchema.prefault({}),
  // Integrated BIND authoritative for the identity zone (default).
  // Off = EluvixOS publishes the SRV records itself (host BIND).
  dnsEnabled: z.boolean().default(true),
  dnsForwarders: z
    .array(
      z.string().refine((v) => isValidIPv4(v) || isValidIPv6(v), {
        message: 'freeipa.dnsForwarders entries must be IP addresses',
      }),
    )
    .default([]),
  caMode: FreeIpaCaModeSchema.default('integrated'),
  // External-CA signer identity, e.g. 'ad-cs', 'step-ca', 'openssl'.
  // 'mkcert' is refused cross-field with the verified explanation.
  caExternalSigner: z.string().default(''),
  // Secret holding ipa-ca.crt + ca-chain.crt (external mode).
  caExternalChainSecretName: k8sSecretNameOrEmpty,
  // Secret holding http/ldap leaf certs + ca.crt (ca-less mode).
  caLessLeafSecretName: k8sSecretNameOrEmpty,
  // Where ca-less leaves come from. mkcert CAN mint leaves (unlike
  // signing a sub-CA); renewal is manual and expiry-monitored.
  caLessLeafSource: z.enum(['operator', 'mkcert']).default('operator'),
  exposure: FreeIpaExposureSchema.prefault({}),
  // Anti-affinity knob (slice 4.11): unset derives from topology;
  // ha-3-node requires 'required' (validated cross-field).
  antiAffinity: z.enum(['preferred', 'required', 'none']).optional(),
  // Backup wiring (slice 4.12). N6 default: disabled until the
  // operator supplies destination + encryption key secret; there
  // is no default destination and no default key.
  // DNS secondary arrangement (slice 4.14): host BIND secondary of
  // the IPA identity zone. Primaries are IPA server IPs; TSIG key
  // NAME only (secret daemon-mediated).
  dnsSecondary: z
    .object({
      enabled: z.boolean().default(false),
      primaryServers: z.array(z.string().min(1)).default([]),
      tsigKeyName: z
        .string()
        .regex(/^[a-z0-9-]+$/)
        .optional(),
    })
    .prefault({}),
  backup: z
    .object({
      enabled: z.boolean().default(false),
      schedule: z.string().min(1).default('17 3 * * *'),
      destination: z.string().optional(),
      encryptionKeySecretName: z.string().optional(),
      retention: z.number().int().min(1).max(365).default(7),
    })
    .prefault({}),
  migration: z
    .object({
      // N8 default: freeze is console-enforced read-only.
      freezeReadOnly: z.boolean().default(true),
      // Rollback window after cutover before directory-ldap disable
      // and slapd port release (slice 4.10).
      rollbackWindowHours: z.number().int().min(1).max(24 * 30).default(72),
    })
    .prefault({}),
});
export type FreeIpaConfig = z.infer<typeof FreeIpaConfigSchema>;

/**
 * Permanence fence (slice 4.4): realm, domain, and already-declared
 * server FQDNs cannot change once a FreeIPA section has been applied
 * enabled. Returns human-readable problems; empty = the transition
 * is allowed. Disabling is always allowed (data is retained);
 * re-enabling with different naming after a disable is still a
 * rename of retained identity data and is refused the same way --
 * the operator path is replica replacement / realm rebuild, never
 * an in-place edit.
 */
export function freeIpaPermanenceProblems(
  prev: Partial<FreeIpaConfig> | null | undefined,
  next: Partial<FreeIpaConfig> | null | undefined,
): string[] {
  if (!prev || !next) return [];
  const problems: string[] = [];
  const norm = (v?: string) => (v ? normalizeIdentityDomain(v) : '');
  if (norm(prev.domain) && norm(next.domain) && norm(prev.domain) !== norm(next.domain)) {
    problems.push(
      `freeipa.domain is permanent (${norm(prev.domain)}); changing it to ${norm(next.domain)} is a realm rebuild, not an edit`,
    );
  }
  if (prev.realm && next.realm && prev.realm !== next.realm) {
    problems.push(
      `freeipa.realm is permanent (${prev.realm}); it salts every Kerberos key and cannot be renamed to ${next.realm}`,
    );
  }
  const prevFqdns = prev.serverFqdns ?? [];
  const nextFqdns = next.serverFqdns ?? [];
  for (let i = 0; i < prevFqdns.length; i++) {
    if (nextFqdns[i] && norm(nextFqdns[i]) !== norm(prevFqdns[i])) {
      problems.push(
        `freeipa.serverFqdns[${i}] is permanent (${norm(prevFqdns[i])}); renaming a FreeIPA server is replica replacement, not an edit`,
      );
    }
  }
  return problems;
}

export const CachingProxyConfigSchema = z.object({
  enabled: z.boolean().default(false),
  listenPort: z.number().int().min(1).max(65535).default(3128),
  transparent: z.boolean().default(false),
  allowedSubnets: z.array(z.string().min(1)).default(['10.0.0.0/8', '192.168.0.0/16']),
  cacheSizeMb: z.number().int().min(64).max(102400).default(1024),
});
export type CachingProxyConfig = z.infer<typeof CachingProxyConfigSchema>;

export const NetbootPxeConfigSchema = z.object({
  enabled: z.boolean().default(false),
  tftpPort: z.number().int().min(1).max(65535).default(69),
  rootDir: z
    .string()
    .min(1)
    .regex(/^\/(?:srv\/tftp|var\/lib\/(?:eluvixos|axonwall)\/tftp)(?:\/[a-zA-Z0-9._-]+)*$/, 'rootDir must reside under /srv/tftp or /var/lib/eluvixos/tftp')
    .refine((val) => !val.split('/').includes('..'), 'rootDir must not contain .. segments')
    .default('/srv/tftp'),
  listenInterface: z.string().regex(/^[a-zA-Z0-9._-]+$/).default('lan'),
});
export type NetbootPxeConfig = z.infer<typeof NetbootPxeConfigSchema>;

export const ReverseProxyWafUpstreamSchema = z.object({
  serverName: z.string().min(1),
  upstreamUrl: z.string().min(1),
  listenPort: z.number().int().min(1).max(65535).default(443),
  ssl: z.boolean().default(true),
  certName: z.string().optional(),
  wafEnabled: z.boolean().default(true),
});

export const ReverseProxyWafConfigSchema = z.object({
  enabled: z.boolean().default(false),
  upstreams: z.array(ReverseProxyWafUpstreamSchema).default([]),
});
export type ReverseProxyWafConfig = z.infer<typeof ReverseProxyWafConfigSchema>;

export const LookingGlassConfigSchema = z.object({
  enabled: z.boolean().optional(),
  publicEnabled: z.boolean().default(false),
  publicDomain: z.string().trim().max(253).optional(),
  siteName: z.string().trim().max(120).optional(),
  asn: z.number().int().min(1).max(4294967295).optional(),
  peeringDbUrl: z.string().trim().max(512).optional(),
  allowProbes: z.boolean().default(true),
  allowPublicProbes: z.boolean().default(false),
  rateLimitPerMinute: z.number().int().min(1).max(300).default(30),
  exposeWanHttps: z.boolean().default(false),
});
export type LookingGlassConfig = z.infer<typeof LookingGlassConfigSchema>;

export const DeckNexusPortKnockStepSchema = z.object({
  port: z.number().int().min(1024).max(65535),
  proto: z.enum(['tcp', 'udp']).default('tcp'),
});
export type DeckNexusPortKnockStep = z.infer<typeof DeckNexusPortKnockStepSchema>;

export const DeckNexusPortKnockSchema = z.object({
  enabled: z.boolean().default(false),
  sequence: z
    .array(DeckNexusPortKnockStepSchema)
    .max(5)
    .default([]),
  stageTimeoutSeconds: z.number().int().min(3).max(60).default(15),
  openDurationSeconds: z.number().int().min(60).max(86400).default(3600),
  allowCidrsBypass: z.array(z.string().regex(/^[0-9a-fA-F:./]+$/)).default([]),
});
export type DeckNexusPortKnock = z.infer<typeof DeckNexusPortKnockSchema>;

export const DeckNexusConfigSchema = z.object({
  enabled: z.boolean().default(false),
  domain: z.string().default('portal.axonwall.local'),
  headscalePublicUrl: z.string().default('https://mesh.axonwall.local'),
  headscaleApiUrl: z.string().default('http://127.0.0.1:8080'),
  listenPort: z.number().int().min(1024).max(65535).default(3100),
  tlsMode: z.enum(['acme', 'origin-cert']).default('acme'),
  tlsCertPath: z.string().default('/etc/caddy/certs/decknexus-origin.crt'),
  tlsKeyPath: z.string().default('/etc/caddy/certs/decknexus-origin.key'),
  allowSignup: z.boolean().default(false),
  allowPasswordReset: z.boolean().default(false),
  allowPasswordChange: z.boolean().default(false),
  allowSshKeyManagement: z.boolean().default(false),
  allowDeviceRegistration: z.boolean().default(true),
  groupCreationPolicy: z.enum(['admins', 'delegated', 'disabled']).default('disabled'),
  maxDevicesPerUser: z.number().int().min(1).max(500).default(10),
  exposeWanHttps: z.boolean().default(false),
  portKnock: DeckNexusPortKnockSchema.optional(),
});
export type DeckNexusConfig = z.infer<typeof DeckNexusConfigSchema>;

// ---------------------------------------------------------------------------
// Capability-program cross-field validation (plan slice 1.1).
//
// The first superRefine on DesiredState: backend enums are only legible
// if illegal combinations are fenced in one place. Rules:
// - FreeIPA backend requires core-k3s enabled (it is strictly a Helm
//   chart in k3s, design D1/D18) and a declared topology (D3: super
//   mode is 3-node; 2-node only as labelled degraded).
// - FreeIPA naming: a valid identity domain (identity.domain, or a
//   system.domain that already satisfies the policy) -- never .local
//   for new identity (D2). A supplied realm must equal the derivation.
// - directory-ldap and FreeIPA never both claim host 389/636: with the
//   FreeIPA backend selected, ldapEnabled and an enabled directory-ldap
//   plugin record are both rejected (the lightweight directory is
//   shadowed, not co-resident).
// - Super mode requires a topology that can carry it.
// - The enterprise mail backend is a k3s chart (Phase 5), so it also
//   requires core-k3s.
// Legacy documents (no backend fields) default to openldap /
// mail-gateway and trip none of these rules.
// ---------------------------------------------------------------------------

interface CapabilityBackendState {
  capabilities?: { k3sEnabled?: boolean };
  system?: { domain?: string };
  identity?: {
    backend?: string;
    domain?: string;
    realm?: string;
    topology?: string;
    superMode?: boolean;
    ldapEnabled?: boolean;
    isolation?: {
      mode?: string;
      allowedGroups?: string[];
      breakGlassUsers?: string[];
      separateDomain?: string;
    };
  };
  k3s?: { enabled?: boolean; haTopology?: string };
  ha?: {
    enabled?: boolean;
    nodeId?: string;
    peerAddress?: string;
    peerIp?: string;
    nodes?: { id: string; address: string; role?: string; vrrpPriority?: number }[];
    fencing?: { enabled?: boolean };
    vrrpInstances?: { virtualIps?: string[] }[];
  };
  virtualIps?: { ip?: string }[];
  mailGateway?: {
    backend?: string;
    enabled?: boolean;
    rspamdEnabled?: boolean;
    dkimEnabled?: boolean;
    smtpPort?: number;
    submissionEnabled?: boolean;
    submissionPort?: number;
    smtpsEnabled?: boolean;
    smtpsPort?: number;
    relayhost?: string;
    relayUsername?: string;
    relaySecretRef?: string;
  };
  dnsAuthority?: { enabled?: boolean; backend?: string; listenPort?: number };
  enterpriseMail?: { enabled?: boolean };
  dns?: { enabled?: boolean; listenPort?: number };
  quickCerts?: { sanPolicy?: string; widenedAcknowledged?: boolean };
  freeipa?: {
    enabled?: boolean;
    mode?: string;
    replicas?: number;
    domain?: string;
    realm?: string;
    serverFqdns?: string[];
    dnsEnabled?: boolean;
    caMode?: string;
    caExternalSigner?: string;
    caExternalChainSecretName?: string;
    caLessLeafSecretName?: string;
    exposure?: { ldap?: boolean; ldaps?: boolean };
    antiAffinity?: string;
    backup?: { enabled?: boolean; destination?: string; encryptionKeySecretName?: string };
    dnsSecondary?: { enabled?: boolean; primaryServers?: string[] };
  };
  plugins?: Array<{ id: string; enabled?: boolean }>;
  interfaces?: Array<{ name: string; device?: string }>;
  aliases?: Array<{ name: string }>;
  rules?: Array<{ id?: string }>;
  virt?: { securityGroups?: Array<{ name: string }> };
  openvpn?: { servers?: Array<{ name: string; cso?: Array<{ commonName: string }> }> };
  beaver?: {
    enabled?: boolean;
    profile?: string;
    ingest?: {
      tlsEnabled?: boolean;
      tlsPort?: number;
      tcpEnabled?: boolean;
      tcpPort?: number;
      udpEnabled?: boolean;
      udpPort?: number;
    };
    loki?: { enabled?: boolean; storage?: string; retentionDays?: number };
    archive?: {
      enabled?: boolean;
      endpoint?: string;
      bucket?: string;
      objectLockEnabled?: boolean;
      objectLockMode?: string;
      retentionDays?: number;
    };
  };
}

export function validateCapabilityBackends(
  state: CapabilityBackendState,
  ctx: z.RefinementCtx,
): void {
  // Hunt #2 S5-7: names that sanitizeIdentifier() maps to the same nft
  // set/chain/file (Foo/foo, lan-1/lan_1) used to collide silently --
  // duplicate set definitions that fail the whole ruleset load, or one
  // alias silently shadowing another. Reject duplicates and collisions
  // at schema time.
  const checkUnique = (
    path: (string | number)[],
    label: string,
    names: Array<string | undefined>,
    sanitize: boolean,
  ): void => {
    const seen = new Map<string, string>();
    for (const raw of names) {
      if (!raw) continue;
      const key = sanitize ? sanitizeIdentifier(raw) : raw;
      const prior = seen.get(key);
      if (prior !== undefined) {
        ctx.addIssue({
          code: 'custom',
          path,
          message:
            prior === raw
              ? `duplicate ${label} '${raw}'`
              : `${label}s '${prior}' and '${raw}' collide after sanitization ('${key}'); rename one`,
        });
      } else {
        seen.set(key, raw);
      }
    }
  };
  checkUnique(['interfaces'], 'interface name', (state.interfaces ?? []).map((i) => i.name), true);
  checkUnique(
    ['interfaces'],
    'interface device',
    (state.interfaces ?? []).map((i) =>
      i.device && i.device.toLowerCase() !== 'none' ? i.device : undefined,
    ),
    false,
  );
  checkUnique(['aliases'], 'alias name', (state.aliases ?? []).map((a) => a.name), true);
  checkUnique(['rules'], 'rule id', (state.rules ?? []).map((r) => r.id), false);
  checkUnique(['plugins'], 'plugin id', (state.plugins ?? []).map((p) => p.id), false);
  checkUnique(
    ['virt', 'securityGroups'],
    'security group name',
    (state.virt?.securityGroups ?? []).map((g) => g.name),
    true,
  );
  checkUnique(
    ['openvpn', 'servers'],
    'OpenVPN server name',
    (state.openvpn?.servers ?? []).map((s) => s.name.replace(/[^a-zA-Z0-9_-]/g, '_')),
    false,
  );
  for (const server of state.openvpn?.servers ?? []) {
    checkUnique(
      ['openvpn', 'servers'],
      `OpenVPN CSO common name (server '${server.name}')`,
      (server.cso ?? []).map((c) => c.commonName.replace(/[^a-zA-Z0-9_.-]/g, '_')),
      false,
    );
  }

  const k3sEnabled = Boolean(state.capabilities?.k3sEnabled ?? state.k3s?.enabled);
  const identity = state.identity;

  // N-node HA model (4.13): declared nodes must form a sound
  // topology. Legacy peerAddress-only shapes are untouched.
  const haNodes = state.ha?.nodes ?? [];
  if (haNodes.length > 0) {
    if (!state.ha?.enabled) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'nodes'],
        message: 'ha.nodes declared but ha.enabled is false: a declared topology that never runs is a silent no-op',
      });
    }
    const ids = new Set<string>();
    const addresses = new Set<string>();
    const priorities = new Set<number>();
    let masters = 0;
    for (const node of haNodes) {
      if (ids.has(node.id)) {
        ctx.addIssue({ code: 'custom', path: ['ha', 'nodes'], message: `duplicate ha node id ${node.id}` });
      }
      ids.add(node.id);
      if (addresses.has(node.address)) {
        ctx.addIssue({ code: 'custom', path: ['ha', 'nodes'], message: `duplicate ha node address ${node.address}` });
      }
      addresses.add(node.address);
      const priority = node.vrrpPriority ?? 100;
      if (priorities.has(priority)) {
        ctx.addIssue({
          code: 'custom',
          path: ['ha', 'nodes'],
          message: `duplicate ha vrrpPriority ${priority}: failover order must be deterministic`,
        });
      }
      priorities.add(priority);
      if (node.role === 'master') masters += 1;
    }
    if (masters !== 1) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'nodes'],
        message: `ha.nodes must declare exactly one master (found ${masters})`,
      });
    }
    if (haNodes.length === 1) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'nodes'],
        message: 'ha.nodes declares a single node: declare at least 2 nodes or omit ha.nodes (single-node HA is not a topology)',
      });
    }
    if (!state.ha?.nodeId) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'nodeId'],
        message: 'ha.nodes declared but ha.nodeId is unset: the local node within the topology is unknown, so role/peer derivation cannot run',
      });
    } else if (!ids.has(state.ha.nodeId)) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'nodeId'],
        message: `ha.nodeId ${state.ha.nodeId} is not one of ha.nodes`,
      });
    }
    const localAddress = haNodes.find((n) => n.id === state.ha?.nodeId)?.address;
    for (const field of ['peerAddress', 'peerIp'] as const) {
      const peer = state.ha?.[field];
      if (!peer) continue;
      if (!addresses.has(peer)) {
        ctx.addIssue({
          code: 'custom',
          path: ['ha', field],
          message: `ha.${field} must be one of ha.nodes addresses in a declared topology`,
        });
      } else if (localAddress && peer === localAddress) {
        ctx.addIssue({
          code: 'custom',
          path: ['ha', field],
          message: `ha.${field} is the local node's own address: a node cannot be its own HA peer`,
        });
      }
    }
    // 2-member embedded etcd is fenced to the degraded label: it
    // may not claim the ha-3-node identity topology.
    if (
      haNodes.length === 2 &&
      state.k3s?.haTopology === 'embedded-etcd' &&
      identity?.topology === 'ha-3-node'
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'nodes'],
        message:
          '2 ha nodes with embedded-etcd cannot satisfy identity.topology ha-3-node (2-member etcd loses quorum on either death); declare degraded-2-node or add a third node',
      });
    }
  }
  // Quorum write fencing fences: fencing a disabled HA, a legacy
  // peerAddress pair, or a single node is a silent no-op (no
  // declared topology to take quorum of), and VIP-centric
  // consumers (F5) have nothing to render without a VRRP VIP.
  if (state.ha?.fencing?.enabled) {
    if (!state.ha?.enabled) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'fencing', 'enabled'],
        message: 'ha.fencing.enabled but ha.enabled is false: fencing that never runs is a silent no-op',
      });
    }
    if (haNodes.length < 2) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'fencing', 'enabled'],
        message:
          'ha.fencing.enabled requires a declared topology (ha.nodes >= 2): quorum is a majority of declared nodes, a legacy pair/single node cannot be fenced',
      });
    }
    const hasVip =
      (state.ha?.vrrpInstances ?? []).some((vi) =>
        (vi.virtualIps ?? []).some((v) => Boolean(v?.trim())),
      ) || (state.virtualIps ?? []).some((v) => Boolean(v.ip?.trim()));
    if (!hasVip) {
      ctx.addIssue({
        code: 'custom',
        path: ['ha', 'fencing', 'enabled'],
        message:
          'ha.fencing.enabled requires a VRRP VIP (ha.vrrpInstances[].virtualIps or virtualIps): fenced consumers render the VIP as the directory endpoint',
      });
    }
  }
  if (state.ha?.nodeId && haNodes.length === 0) {
    ctx.addIssue({
      code: 'custom',
      path: ['ha', 'nodeId'],
      message: 'ha.nodeId set but ha.nodes is empty: a local identity with no declared topology is a silent no-op',
    });
  }
  // D3 fence, independent of whether nodes are declared: a legacy
  // peerAddress pair claiming ha-3-node is exactly the silent
  // 2-member-etcd inheritance the topology model exists to stop.
  if (identity?.topology === 'ha-3-node' && haNodes.length < 3) {
    ctx.addIssue({
      code: 'custom',
      path: ['ha', 'nodes'],
      message: 'identity.topology ha-3-node requires at least 3 ha.nodes',
    });
  }
  const backend = identity?.backend ?? 'openldap';

  if (identity?.superMode && identity.topology !== 'ha-3-node' && identity.topology !== 'degraded-2-node') {
    ctx.addIssue({
      code: 'custom',
      path: ['identity', 'superMode'],
      message:
        'super mode requires identity.topology ha-3-node (or degraded-2-node, explicitly labelled degraded)',
    });
  }

  if (backend === 'freeipa') {
    if (!k3sEnabled) {
      ctx.addIssue({
        code: 'custom',
        path: ['identity', 'backend'],
        message: 'identity.backend freeipa requires core-k3s enabled (FreeIPA runs strictly as a Helm chart in k3s)',
      });
    }
    if (!identity?.topology) {
      ctx.addIssue({
        code: 'custom',
        path: ['identity', 'topology'],
        message:
          'identity.backend freeipa requires identity.topology (single, degraded-2-node, or ha-3-node)',
      });
    }
    const domain = identity?.domain ?? state.system?.domain ?? '';
    const problem = identityDomainProblem(domain);
    if (problem) {
      ctx.addIssue({
        code: 'custom',
        path: ['identity', 'domain'],
        message: `identity.backend freeipa requires a valid identity domain: ${problem}`,
      });
    } else if (identity?.realm && identity.realm !== deriveRealm(domain)) {
      ctx.addIssue({
        code: 'custom',
        path: ['identity', 'realm'],
        message: `identity.realm must equal the realm derived from the identity domain (${deriveRealm(domain)}); the realm is permanent once chosen`,
      });
    }
    if (identity?.ldapEnabled) {
      ctx.addIssue({
        code: 'custom',
        path: ['identity', 'ldapEnabled'],
        message:
          'identity.ldapEnabled (host OpenLDAP) cannot be enabled with identity.backend freeipa: directory-ldap and FreeIPA never both claim host 389/636',
      });
    }
    if (state.plugins?.some((p) => p.id === 'directory-ldap' && p.enabled)) {
      ctx.addIssue({
        code: 'custom',
        path: ['plugins'],
        message:
          'the directory-ldap plugin cannot be enabled with identity.backend freeipa: directory-ldap is shadowed in super mode, not co-resident on host 389/636',
      });
    }
  } else if (identity?.realm && identity?.domain && identity.realm !== deriveRealm(identity.domain)) {
    ctx.addIssue({
      code: 'custom',
      path: ['identity', 'realm'],
      message: `identity.realm must equal the realm derived from identity.domain (${deriveRealm(identity.domain)})`,
    });
  }

  if (state.dnsAuthority?.backend === 'freeipa' && backend !== 'freeipa') {
    ctx.addIssue({
      code: 'custom',
      path: ['dnsAuthority', 'backend'],
      message:
        'dnsAuthority.backend freeipa requires identity.backend freeipa (FreeIPA DNS exists only in the enterprise identity tier)',
    });
  }
  if (
    state.dnsAuthority?.enabled &&
    state.dns?.enabled !== false &&
    state.dnsAuthority.listenPort !== undefined &&
    state.dnsAuthority.listenPort === (state.dns?.listenPort ?? 53)
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['dnsAuthority', 'listenPort'],
      message:
        'dnsAuthority.listenPort must differ from the Unbound resolver port (dns.listenPort): BIND is authoritative-only on a side port',
    });
  }

  if (
    state.quickCerts?.sanPolicy === 'unrestricted' &&
    !state.quickCerts.widenedAcknowledged
  ) {
    ctx.addIssue({
      code: 'custom',
      path: ['quickCerts', 'sanPolicy'],
      message:
        'quickCerts.sanPolicy unrestricted requires quickCerts.widenedAcknowledged: the mkcert root is name-unconstrained and can mint for any name',
    });
  }

  const mail = state.mailGateway;
  if (mail?.enabled && mail.dkimEnabled && mail.rspamdEnabled === false) {
    ctx.addIssue({
      code: 'custom',
      path: ['mailGateway', 'dkimEnabled'],
      message: 'mailGateway.dkimEnabled requires mailGateway.rspamdEnabled (DKIM signing is the Rspamd dkim_signing module)',
    });
  }
  if (mail?.enabled) {
    const listeners: Array<[string, number | undefined]> = [
      ['smtpPort', mail.smtpPort ?? 25],
      ...(mail.submissionEnabled ? [['submissionPort', mail.submissionPort ?? 587] as [string, number]] : []),
      ...(mail.smtpsEnabled ? [['smtpsPort', mail.smtpsPort ?? 465] as [string, number]] : []),
    ];
    const seenPorts = new Map<number, string>();
    for (const [field, port] of listeners) {
      if (port === undefined) continue;
      const prior = seenPorts.get(port);
      if (prior) {
        ctx.addIssue({
          code: 'custom',
          path: ['mailGateway', field],
          message: `mailGateway.${field} (${port}) collides with mailGateway.${prior}: SMTP, submission, and SMTPS listeners must use distinct ports`,
        });
      } else {
        seenPorts.set(port, field);
      }
    }
    if (mail.relayhost && mail.relayUsername && !mail.relaySecretRef) {
      ctx.addIssue({
        code: 'custom',
        path: ['mailGateway', 'relaySecretRef'],
        message: 'mailGateway.relaySecretRef is required when relayhost authentication is configured: it names the daemon-persisted relay secret (never put the credential value in DesiredState)',
      });
    }
  }

  // FreeIPA section (slice 4.4). The CA matrix is fenced whenever the
  // section is present, enabled or not: an illegal combination must
  // never persist into DesiredState to be discovered at install time.
  const ipa = state.freeipa;
  if (ipa) {
    const signer = (ipa.caExternalSigner ?? '').trim().toLowerCase();
    if (signer.includes('mkcert')) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'caExternalSigner'],
        message:
          'mkcert cannot sign a FreeIPA external CA: it issues leaf certificates only and its root has pathlen 0, so it cannot sign a subordinate CA certificate. Use a real CA (AD CS, step-ca, an openssl lab root), integrated Dogtag, or ca-less mode where mkcert-minted leaves are acceptable.',
      });
    }
    if (ipa.caMode === 'external') {
      if (!signer) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'caExternalSigner'],
          message:
            'freeipa.caMode external requires freeipa.caExternalSigner naming the real CA that signs the IPA subordinate CA certificate',
        });
      }
      if (!ipa.caExternalChainSecretName) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'caExternalChainSecretName'],
          message:
            'freeipa.caMode external requires freeipa.caExternalChainSecretName: the Secret holding the signed ipa-ca.crt and ca-chain.crt (fail-closed; install is refused without the chain)',
        });
      }
    }
    if (ipa.caMode === 'ca-less' && !ipa.caLessLeafSecretName) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'caLessLeafSecretName'],
        message:
          'freeipa.caMode ca-less requires freeipa.caLessLeafSecretName: the Secret holding the operator-supplied HTTP/LDAP leaf certificates (fail-closed; install is refused without leafs)',
      });
    }
    const mode = ipa.mode ?? 'single';
    const replicas = ipa.replicas ?? 1;
    if (mode === 'single' && replicas !== 1) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'replicas'],
        message: 'freeipa.mode single requires freeipa.replicas 1 (use mode ha for replicas)',
      });
    }
    if (replicas > 1 && ipa.caMode !== undefined && ipa.caMode !== 'integrated') {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'caMode'],
        message:
          'freeipa.caMode external/ca-less requires a single server (replicas 1): Dogtag replicates to replicas via setupCa, the external chain is master install material, and ca-less has no per-replica leaf certificates. Use integrated CA for HA, or a single server for external/ca-less (fail-closed).',
      });
    }
    if (mode === 'ha' && replicas < 2) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'replicas'],
        message:
          'freeipa.mode ha requires at least 2 replicas (one Helm release per server; HA is application-level multi-master, never replicas:N)',
      });
    }
    const fqdns = (ipa.serverFqdns ?? []).map((f) => normalizeIdentityDomain(f));
    if (new Set(fqdns).size !== fqdns.length) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'serverFqdns'],
        message: 'freeipa.serverFqdns must be unique (each replica has its own permanent FQDN)',
      });
    }
    if (fqdns.length > replicas) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'serverFqdns'],
        message: `freeipa.serverFqdns has ${fqdns.length} entries for ${replicas} replica(s); one permanent FQDN per server`,
      });
    }
    const ipaDomain = ipa.domain ?? identity?.domain ?? state.system?.domain ?? '';
    for (const fqdn of fqdns) {
      const problem = identityDomainProblem(fqdn);
      if (problem) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'serverFqdns'],
          message: `freeipa.serverFqdns entry ${JSON.stringify(fqdn)} is invalid: ${problem}`,
        });
      } else if (
        identityDomainProblem(ipaDomain) === null &&
        fqdn !== normalizeIdentityDomain(ipaDomain) &&
        !fqdn.endsWith(`.${normalizeIdentityDomain(ipaDomain)}`)
      ) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'serverFqdns'],
          message: `freeipa.serverFqdns entry ${fqdn} must be under the identity domain ${normalizeIdentityDomain(ipaDomain)} (permanent server identity lives in the realm domain)`,
        });
      }
    }
    if (ipa.domain && identity?.domain && normalizeIdentityDomain(ipa.domain) !== normalizeIdentityDomain(identity.domain)) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'domain'],
        message:
          'freeipa.domain must equal identity.domain: one identity domain names the realm, permanently',
      });
    }
    if (ipa.realm && identityDomainProblem(ipaDomain) === null && ipa.realm !== deriveRealm(ipaDomain)) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'realm'],
        message: `freeipa.realm must equal the realm derived from the identity domain (${deriveRealm(ipaDomain)}); the realm is permanent once chosen`,
      });
    }
    if (ipa.enabled) {
      if (!k3sEnabled) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'enabled'],
          message:
            'freeipa.enabled requires core-k3s enabled (FreeIPA runs strictly as a Helm chart in k3s; there is no host-package shape)',
        });
      }
      const problem = identityDomainProblem(ipaDomain);
      if (problem) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'domain'],
          message: `freeipa.enabled requires a valid identity domain (freeipa.domain or identity.domain): ${problem}`,
        });
      }
      // Topology consistency (D3): the declared topology and the
      // replica shape must tell the same story. degraded-2-node is
      // labelled degraded, never silently HA.
      const topology = identity?.topology;
      if (topology === 'single' && mode !== 'single') {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'mode'],
          message: 'identity.topology single requires freeipa.mode single',
        });
      }
      if (topology === 'degraded-2-node' && !(mode === 'ha' && replicas === 2)) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'replicas'],
          message:
            'identity.topology degraded-2-node requires freeipa.mode ha with exactly 2 replicas (explicitly labelled degraded: 2-member etcd loses quorum on either death)',
        });
      }
      if (topology === 'ha-3-node' && !(mode === 'ha' && replicas === 3)) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'replicas'],
          message:
            'identity.topology ha-3-node requires freeipa.mode ha with exactly 3 replicas (super mode is defined as 3-node)',
        });
      }
      // Anti-affinity (4.11): ha-3-node hardens to required; an
      // explicit weaker knob would silently co-locate the quorum.
      if (topology === 'ha-3-node' && ipa.antiAffinity && ipa.antiAffinity !== 'required') {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'antiAffinity'],
          message:
            'identity.topology ha-3-node requires freeipa.antiAffinity required: co-located replicas defeat the 3-node quorum definition',
        });
      }
      // Backup fail-closed (4.12/N6): enabled without destination
      // or key secret would silently back up nowhere/unencrypted.
      if (ipa.backup?.enabled && (!ipa.backup.destination || !ipa.backup.encryptionKeySecretName)) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'backup'],
          message:
            'freeipa.backup.enabled requires backup.destination and backup.encryptionKeySecretName (no default destination or key exists)',
        });
      }
      // DNS secondary (4.14) needs IPA DNS authoritative and at
      // least one primary to transfer from.
      if (ipa.dnsSecondary?.enabled && ipa.dnsEnabled === false) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'dnsSecondary'],
          message:
            'freeipa.dnsSecondary requires freeipa.dnsEnabled: host BIND can only be secondary of a zone IPA actually serves',
        });
      }
      if (ipa.dnsSecondary?.enabled && (ipa.dnsSecondary.primaryServers?.length ?? 0) === 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['freeipa', 'dnsSecondary', 'primaryServers'],
          message:
            'freeipa.dnsSecondary.enabled requires at least one primaryServers IP (the IPA BIND primaries to AXFR from)',
        });
      }
      // Note: directory-ldap may stay enabled while FreeIPA installs
      // pre-cutover (migration keeps OpenLDAP frozen-intact for
      // rollback, slice 4.10). The conflicts fence bites at the
      // identity.backend flip above, where co-residence on host
      // 389/636 would actually happen.
    }
    if (backend === 'freeipa' && !ipa.enabled) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'enabled'],
        message:
          'identity.backend freeipa requires freeipa.enabled: the selected backend must have its chart deployed, or consumers are unbound',
      });
    }
    if (backend === 'freeipa' && ipa.exposure && ipa.exposure.ldap === false && ipa.exposure.ldaps === false) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'exposure'],
        message:
          'identity.backend freeipa requires freeipa.exposure ldap or ldaps: host consumers bind through the HAProxy fronting',
      });
    }
    if (state.dnsAuthority?.backend === 'freeipa' && ipa.dnsEnabled === false) {
      ctx.addIssue({
        code: 'custom',
        path: ['freeipa', 'dnsEnabled'],
        message:
          'dnsAuthority.backend freeipa requires freeipa.dnsEnabled (integrated BIND); with FreeIPA DNS off, EluvixOS publishes SRV records into host BIND and dnsAuthority.backend stays bind9',
      });
    }
  }

  if (state.mailGateway?.backend === 'enterprise' && !k3sEnabled) {
    ctx.addIssue({
      code: 'custom',
      path: ['mailGateway', 'backend'],
      message: 'mailGateway.backend enterprise requires core-k3s enabled (the enterprise mail stack is a Helm chart in k3s)',
    });
  }
  // Enterprise mail scaffold wiring (Phase 5): the section and the
  // mail backend enum must tell the same story. The engine itself
  // is spike-gated (0C); these fences keep intent legible until
  // the chart lands.
  if (state.enterpriseMail?.enabled && state.mailGateway?.backend !== 'enterprise') {
    ctx.addIssue({
      code: 'custom',
      path: ['enterpriseMail', 'enabled'],
      message:
        'enterpriseMail.enabled requires mailGateway.backend enterprise (the mail enum selects the enterprise tier; the gateway stays as edge filter)',
    });
  }
  if (state.mailGateway?.backend === 'enterprise' && !state.enterpriseMail?.enabled) {
    ctx.addIssue({
      code: 'custom',
      path: ['enterpriseMail', 'enabled'],
      message:
        'mailGateway.backend enterprise requires enterpriseMail.enabled: the selected backend must have its section declared, or mail is unbound',
    });
  }

  // Identity isolation lockdown, fail-closed: a declared separate or
  // none posture must never silently fall back to central LDAP.
  const isolation = identity?.isolation;
  const isolationMode = isolation?.mode ?? 'central';
  if (isolationMode === 'none') {
    if (identity?.ldapEnabled) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'ldapEnabled'],
        message: 'identity.isolation.mode none forbids identity.ldapEnabled: no LDAP participation means no directory listener or client' });
    }
    if (backend === 'freeipa' || identity?.superMode) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'mode'],
        message: 'identity.isolation.mode none forbids the FreeIPA backend and super mode: the vault takes local break-glass logins only' });
    }
    if (state.plugins?.some((p) => (p.id === 'directory-ldap' || p.id === 'freeipa') && p.enabled)) {
      ctx.addIssue({ code: 'custom', path: ['plugins'],
        message: 'identity.isolation.mode none forbids enabling directory-ldap/freeipa plugins on this host' });
    }
    if ((isolation?.allowedGroups?.length ?? 0) > 0) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'allowedGroups'],
        message: 'identity.isolation.mode none takes no allowedGroups: there is no directory to authorize groups from' });
    }
    if ((isolation?.breakGlassUsers?.length ?? 0) === 0) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'breakGlassUsers'],
        message: 'identity.isolation.mode none requires at least one local break-glass user, or the vault is unloginable' });
    }
  }
  if (isolationMode === 'separate') {
    if (!isolation?.separateDomain) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'separateDomain'],
        message: 'identity.isolation.mode separate requires isolation.separateDomain: the vault directory needs its own identity domain' });
    } else if (
      isolation.separateDomain === (identity?.domain ?? state.system?.domain)
    ) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'separateDomain'],
        message: 'identity.isolation.separateDomain must differ from the central identity domain: same domain is central, not separate' });
    }
    if ((isolation?.allowedGroups?.length ?? 0) === 0) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'allowedGroups'],
        message: 'identity.isolation.mode separate requires allowedGroups: name the very few vault-local groups that may log in' });
    }
    if ((isolation?.breakGlassUsers?.length ?? 0) === 0) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'breakGlassUsers'],
        message: 'identity.isolation.mode separate requires at least one local break-glass user' });
    }
    if (identity?.superMode) {
      ctx.addIssue({ code: 'custom', path: ['identity', 'superMode'],
        message: 'super mode is the central HA identity tier; a separate vault directory cannot also be a super-mode master' });
    }
  }
  if ((isolationMode === 'central' || isolationMode === 'single') && isolation?.separateDomain) {
    ctx.addIssue({ code: 'custom', path: ['identity', 'isolation', 'separateDomain'],
      message: 'identity.isolation.separateDomain is only meaningful with mode separate' });
  }
  if (isolationMode === 'single' && identity?.superMode) {
    ctx.addIssue({ code: 'custom', path: ['identity', 'superMode'],
      message: 'identity.isolation.mode single is one node with one LDAP; super mode is the multi-node HA tier (use central)' });
  }

  // Beaver log server: same capability on every network, defaults
  // differ by profile. Home may run plaintext LAN ingest and local
  // Loki storage; the SLA profile is the strict posture (TLS-only
  // ingest, immutable S3 archive) and is fenced fail-closed so a
  // declared SLA intent can never silently degrade to home defaults.
  const beaver = state.beaver;
  if (beaver?.enabled) {
    const ingest = beaver.ingest ?? {};
    const ports = [
      ingest.tlsEnabled === false ? undefined : (ingest.tlsPort ?? 6514),
      ingest.tcpEnabled === false ? undefined : (ingest.tcpPort ?? 514),
      ingest.udpEnabled ? (ingest.udpPort ?? 514) : undefined,
    ].filter((p): p is number => p !== undefined);
    // TCP and UDP may share 514 (different transports); TLS must not
    // collide with either plaintext listener.
    if (ports.length > 1 && ports[0] !== undefined && ports.slice(1).includes(ports[0])) {
      ctx.addIssue({
        code: 'custom',
        path: ['beaver', 'ingest', 'tlsPort'],
        message: 'beaver.ingest.tlsPort must differ from the plaintext tcp/udp ingest ports',
      });
    }
    if (beaver.loki?.enabled !== false && !k3sEnabled) {
      ctx.addIssue({
        code: 'custom',
        path: ['beaver', 'loki', 'enabled'],
        message:
          'beaver.loki requires core-k3s enabled (Loki runs in k3s); disable beaver.loki for a rsyslog-only ingest node',
      });
    }
    if (beaver.archive?.enabled) {
      if (!beaver.archive.bucket) {
        ctx.addIssue({
          code: 'custom',
          path: ['beaver', 'archive', 'bucket'],
          message: 'beaver.archive.enabled requires archive.bucket (no default bucket exists)',
        });
      }
      if (beaver.loki?.storage === 's3' && !beaver.archive.endpoint) {
        ctx.addIssue({
          code: 'custom',
          path: ['beaver', 'archive', 'endpoint'],
          message: 'beaver.loki.storage s3 requires archive.endpoint (the S3 API endpoint Loki writes chunks to)',
        });
      }
    }
    if (beaver.profile === 'sla') {
      if (ingest.tlsEnabled === false) {
        ctx.addIssue({
          code: 'custom',
          path: ['beaver', 'ingest', 'tlsEnabled'],
          message: 'beaver profile sla requires TLS ingest (ingest.tlsEnabled): plaintext log transport is a home-profile default',
        });
      }
      if (ingest.udpEnabled) {
        ctx.addIssue({
          code: 'custom',
          path: ['beaver', 'ingest', 'udpEnabled'],
          message: 'beaver profile sla forbids UDP ingest (unreliable and unauthenticated); use TLS or TCP',
        });
      }
      if (!beaver.archive?.enabled || !beaver.archive.objectLockEnabled) {
        ctx.addIssue({
          code: 'custom',
          path: ['beaver', 'archive', 'objectLockEnabled'],
          message:
            'beaver profile sla requires archive.enabled with objectLockEnabled: immutable retention is the SLA posture, not an option',
        });
      }
      if (
        beaver.archive?.retentionDays !== undefined &&
        beaver.loki?.retentionDays !== undefined &&
        beaver.archive.retentionDays < beaver.loki.retentionDays
      ) {
        ctx.addIssue({
          code: 'custom',
          path: ['beaver', 'archive', 'retentionDays'],
          message: 'beaver.archive.retentionDays must be at least loki.retentionDays in the sla profile (archive outlives hot storage)',
        });
      }
      if (isolationMode === 'central') {
        ctx.addIssue({
          code: 'custom',
          path: ['identity', 'isolation', 'mode'],
          message:
            'beaver profile sla is a vault: identity.isolation.mode must be separate, none, or single-node unified, never central LDAP',
        });
      }
    }
  }
}

/**
 * Unrefined DesiredState object shape. Cross-field capability
 * validation lives on DesiredStateSchema; this base exists because
 * zod refuses .partial() on refined schemas (cloudinit embeds a
 * partial DesiredState).
 */
export const GatusEndpointSchema = z.object({
  name: z.string().min(1).max(120).regex(/^[^\r\n]+$/),
  group: z.string().min(1).max(64).regex(/^[^\r\n]+$/).default('core'),
  url: z.string().min(1).max(512).regex(/^[^\s\r\n]+$/),
  interval: z.string().regex(/^[0-9]+[smh]$/).default('60s'),
  conditions: z.array(z.string().min(1).max(256).regex(/^[^\r\n]+$/)).default(['[STATUS] == 200']),
  clientInsecure: z.boolean().default(false),
});
export type GatusEndpoint = z.infer<typeof GatusEndpointSchema>;

export const GatusNtfyConfigSchema = z.object({
  enabled: z.boolean().default(false),
  namespace: z.string().min(1).max(63).regex(/^[a-z0-9-]+$/).default('monitoring'),
  gatusHostname: z.string().min(1).max(253).regex(/^[a-zA-Z0-9.-]+$/).default('status.axonwall.local'),
  ntfyHostname: z.string().min(1).max(253).regex(/^[a-zA-Z0-9.-]+$/).default('ntfy.axonwall.local'),
  ntfyTopic: z.string().min(1).max(64).regex(/^[a-zA-Z0-9_-]+$/).default('axonwall-alerts'),
  ingressEnabled: z.boolean().default(false),
  tlsIssuer: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/).default('letsencrypt-prod'),
  probeInterval: z.string().regex(/^[0-9]+[smh]$/).default('60s'),
  certExpiryWarnHours: z.number().int().min(24).max(2160).default(168),
  autoDiscoverFromState: z.boolean().default(true),
  endpoints: z.array(GatusEndpointSchema).default([]),
  discordWebhookUrl: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).optional(),
  slackWebhookUrl: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).optional(),
  matrixHomeserverUrl: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).optional(),
  matrixRoomId: z.string().min(1).max(255).regex(/^![^\s\r\n]+$/).optional(),
  matrixAccessToken: z.string().min(1).max(512).regex(/^[^\s\r\n]+$/).optional(),
  syncUnboundDns: z.boolean().default(true),
});
export type GatusNtfyConfig = z.infer<typeof GatusNtfyConfigSchema>;

export const AlertStackConfigSchema = z.object({
  enabled: z.boolean().default(false),
  namespace: z.string().min(1).max(63).regex(/^[a-z0-9-]+$/).default('monitoring'),
  alertmanagerHostname: z.string().min(1).max(253).regex(/^[a-zA-Z0-9.-]+$/).default('alerts.axonwall.local'),
  ingressEnabled: z.boolean().default(true),
  tlsIssuer: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/).default('letsencrypt-prod'),
  ntfyWebhookUrl: z
    .string()
    .regex(/^https?:\/\/[^\s\r\n"';`$|&<>()]+$/)
    .optional(),
  discordWebhookUrl: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).optional(),
  slackWebhookUrl: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).optional(),
  matrixHomeserverUrl: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).optional(),
  matrixRoomId: z.string().min(1).max(255).regex(/^![^\s\r\n]+$/).optional(),
  matrixAccessToken: z.string().min(1).max(512).regex(/^[^\s\r\n]+$/).optional(),
  enableVmAlert: z.boolean().default(true),
  enableK8sEventWatcher: z.boolean().default(true),
  victoriaMetricsUrl: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).default('http://10.80.0.200:8428'),
  syncUnboundDns: z.boolean().default(true),
});
export type AlertStackConfig = z.infer<typeof AlertStackConfigSchema>;

export const GlitchTipConfigSchema = z.object({
  enabled: z.boolean().default(false),
  namespace: z.string().min(1).max(63).regex(/^[a-z0-9-]+$/).default('monitoring'),
  hostname: z.string().min(1).max(253).regex(/^[a-zA-Z0-9.-]+$/).default('errors.axonwall.local'),
  ingressEnabled: z.boolean().default(true),
  tlsIssuer: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/).default('letsencrypt-prod'),
  storageClass: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/).default('axonwall-zfs-local'),
  postgresStorageSize: z.string().regex(/^[0-9]+(Gi|Mi)$/).default('10Gi'),
  enableRegistration: z.boolean().default(false),
  defaultFromEmail: z.string().email().default('alerts@axonwall.local'),
  syncUnboundDns: z.boolean().default(true),
});
export type GlitchTipConfig = z.infer<typeof GlitchTipConfigSchema>;

/**
 * Beaver log server: centralized syslog ingest (rsyslog/syslog-ng,
 * TLS-first) into Loki, with an immutable S3 archive (object lock)
 * as the final destination alongside monitoring. Beaver is both an
 * installer variant preset (like Vault) and mix-and-match plugins on
 * full EluvixOS; the profile only changes defaults/posture (home vs
 * SLA), never capability. OpenSearch is deliberately not the lean
 * default: Loki is label-indexed and S3-native, matching the
 * immutable-chunk model.
 */
export const BeaverIngestConfigSchema = z.object({
  engine: z.enum(['rsyslog', 'syslog-ng']).default('rsyslog'),
  tlsEnabled: z.boolean().default(true),
  tlsPort: z.number().int().min(1).max(65535).default(6514),
  tcpEnabled: z.boolean().default(true),
  tcpPort: z.number().int().min(1).max(65535).default(514),
  udpEnabled: z.boolean().default(false),
  udpPort: z.number().int().min(1).max(65535).default(514),
  requireClientCert: z.boolean().default(false),
  allowedSources: z.array(z.string().refine(isValidCIDR, { message: 'Invalid source CIDR' })).default([]),
  certFile: z.string().min(1).max(512).regex(/^\/[A-Za-z0-9._\/-]+$/).refine((p) => !p.split('/').includes('..'), 'Invalid filesystem path').default('/etc/eluvixos/certs/hub.crt'),
  keyFile: z.string().min(1).max(512).regex(/^\/[A-Za-z0-9._\/-]+$/).refine((p) => !p.split('/').includes('..'), 'Invalid filesystem path').default('/etc/eluvixos/certs/hub.key'),
  caFile: z.string().min(1).max(512).regex(/^\/[A-Za-z0-9._\/-]+$/).refine((p) => !p.split('/').includes('..'), 'Invalid filesystem path').default('/etc/eluvixos/certs/ca.crt'),
  spoolDir: z.string().min(1).max(512).regex(/^\/[A-Za-z0-9._\/-]+$/).refine((p) => !p.split('/').includes('..'), 'Invalid filesystem path').transform(rewriteLegacyAxonwallVarLibPath).default('/var/lib/eluvixos/beaver/spool'),
  maxMessageSize: z.string().regex(/^[0-9]+[kKmMgG]?$/).default('64k'),
});
export type BeaverIngestConfig = z.infer<typeof BeaverIngestConfigSchema>;

export const BeaverLokiConfigSchema = z.object({
  enabled: z.boolean().default(true),
  hostname: z.string().min(1).max(253).regex(/^[a-zA-Z0-9.-]+$/).default('logs.axonwall.local'),
  ingressEnabled: z.boolean().default(true),
  tlsIssuer: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/).default('letsencrypt-prod'),
  storage: z.enum(['filesystem', 's3']).default('filesystem'),
  storageClass: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/).default('axonwall-zfs-local'),
  storageSize: z.string().regex(/^[0-9]+(Gi|Mi)$/).default('50Gi'),
  retentionDays: z.number().int().min(1).max(3650).default(90),
  image: z.string().min(1).max(256).regex(/^[^\s\r\n]+$/).default('grafana/loki:3.4.2'),
});
export type BeaverLokiConfig = z.infer<typeof BeaverLokiConfigSchema>;

export const BeaverArchiveConfigSchema = z.object({
  enabled: z.boolean().default(false),
  endpoint: z.string().regex(/^https?:\/\/[^\s\r\n]+$/).optional(),
  bucket: z.string().min(3).max(63).regex(/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/).optional(),
  region: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/).default('us-east-1'),
  prefix: z.string().max(256).regex(/^[^\s\r\n]*$/).default('beaver/'),
  objectLockEnabled: z.boolean().default(true),
  objectLockMode: z.enum(['governance', 'compliance']).default('compliance'),
  retentionDays: z.number().int().min(1).max(36500).default(365),
  // Name of the secret holding S3 credentials; secret values never
  // live in DesiredState.
  credentialsSecretName: z.string().min(1).max(128).regex(/^[a-z0-9-]+$/).default('beaver-s3-credentials'),
});
export type BeaverArchiveConfig = z.infer<typeof BeaverArchiveConfigSchema>;

export const BeaverConfigSchema = z.object({
  enabled: z.boolean().default(false),
  profile: z.enum(['home', 'sla']).default('home'),
  namespace: z.string().min(1).max(63).regex(/^[a-z0-9-]+$/).default('monitoring'),
  ingest: BeaverIngestConfigSchema.prefault({}),
  loki: BeaverLokiConfigSchema.prefault({}),
  archive: BeaverArchiveConfigSchema.prefault({}),
  syncUnboundDns: z.boolean().default(true),
});
export type BeaverConfig = z.infer<typeof BeaverConfigSchema>;

// Hunt #2 S5-1: unconditional accept for docker0/br-* container bridges
// bypassed all firewall policy. It is now an explicit opt-in, default
// OFF; enabling it restores the old behaviour (host input + forward
// accept by interface-name pattern, minus EluvixOS-managed bridges).
export const ContainerBridgeTrustConfigSchema = z.object({
  enabled: z.boolean().default(false),
});
export type ContainerBridgeTrustConfig = z.infer<typeof ContainerBridgeTrustConfigSchema>;

export const DesiredStateBaseSchema = z.object({
  version: z.number().int().default(1),
  capabilities: CoreCapabilitiesSchema.optional(),
  system: SystemSettingsSchema.prefault({}),
  interfaces: z.array(InterfaceSchema).default([]),
  vlans: z.array(VlanSchema).default([]),
  bridges: z.array(BridgeSchema).default([]),
  bonds: z.array(BondSchema).default([]),
  virtualIps: z.array(VirtualIpSchema).default([]),
  vrfs: z.array(VrfSchema).default([]),
  aliases: z.array(AliasSchema).default([]),
  rules: z.array(FirewallRuleSchema).default([]),
  nat: z.array(NatRuleSchema).default([]),
  gateways: z.array(GatewaySchema).default([]),
  gatewayGroups: z.array(GatewayGroupSchema).default([]),
  dhcp: DhcpConfigSchema.prefault({ enabled: true, subnets: [] }),
  dns: DnsConfigSchema.prefault({ enabled: true, hostOverrides: [] }),
  mdnsReflector: MdnsReflectorConfigSchema.optional(),
  upnp: UpnpConfigSchema.optional(),
  ddns: DdnsConfigSchema.optional(),
  routes: z.array(StaticRouteSchema).default([]),
  trafficShaper: TrafficShaperConfigSchema.optional(),
  wireguard: WireGuardConfigSchema.optional(),
  rosenpass: RosenpassConfigSchema.optional(),
  ipsec: IpsecConfigSchema.optional(),
  openvpn: OpenVpnConfigSchema.optional(),
  headscale: HeadscaleConfigSchema.optional(),
  frr: FrrConfigSchema.optional(),
  suricata: SuricataConfigSchema.optional(),
  captivePortal: CaptivePortalConfigSchema.optional(),
  acme: AcmeConfigSchema.optional(),
  crowdsec: CrowdSecConfigSchema.optional(),
  fail2ban: Fail2banConfigSchema.optional(),
  geoip: GeoIpConfigSchema.optional(),
  sso: SsoConfigSchema.optional(),
  identity: IdentityConfigSchema.optional(),
  tlsDecryption: TlsDecryptionSchema.optional(),
  ha: HighAvailabilityConfigSchema.optional(),
  observability: ObservabilityConfigSchema.optional(),
  ups: NutUpsConfigSchema.optional(),
  haproxy: HaProxyPluginConfigSchema.optional(),
  freeradius: FreeRadiusPluginConfigSchema.optional(),
  snmp: SnmpPluginConfigSchema.optional(),
  plugins: z.array(InstalledPluginRecordSchema).optional(),
  ai: AiConfigSchema.optional(),
  fleet: SatelliteFleetConfigSchema.optional(),
  zeroTrust: ZeroTrustConfigSchema.optional(),
  nas: NasConfigSchema.optional(),
  k3s: K3sConfigSchema.optional(),
  vow: VowConfigSchema.optional(),
  virt: VirtConfigSchema.optional(),
  hostedEdge: HostedEdgeConfigSchema.optional(),
  vigilante: VigilanteConfigSchema.optional(),
  hostDefense: HostMalwareDefenseConfigSchema.optional(),
  threatHarvester: ThreatHarvesterConfigSchema.optional(),
  eluvix: EluvixConfigSchema.optional(),
  netbox: NetBoxConfigSchema.optional(),
  librenms: LibreNmsConfigSchema.optional(),
  topology: TopologyConfigSchema.optional(),
  netflow: NetFlowConfigSchema.optional(),
  mcp: McpServerConfigSchema.optional(),
  mailGateway: MailGatewayConfigSchema.optional(),
  dnsAuthority: DnsAuthorityConfigSchema.optional(),
  quickCerts: QuickCertsConfigSchema.optional(),
  freeipa: FreeIpaConfigSchema.optional(),
  enterpriseMail: EnterpriseMailConfigSchema.optional(),
  cachingProxy: CachingProxyConfigSchema.optional(),
  netbootPxe: NetbootPxeConfigSchema.optional(),
  reverseProxyWaf: ReverseProxyWafConfigSchema.optional(),
  lookingGlass: LookingGlassConfigSchema.optional(),
  decknexus: DeckNexusConfigSchema.optional(),
  gatusNtfy: GatusNtfyConfigSchema.optional(),
  alertStack: AlertStackConfigSchema.optional(),
  glitchtip: GlitchTipConfigSchema.optional(),
  beaver: BeaverConfigSchema.optional(),
  containerBridgeTrust: ContainerBridgeTrustConfigSchema.optional(),
});

export const DesiredStateSchema =
  DesiredStateBaseSchema.superRefine(validateCapabilityBackends);
export type DesiredState = z.infer<typeof DesiredStateSchema>;




