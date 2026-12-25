import { XMLParser } from 'fast-xml-parser';
import {
  isValidFirewallEndpoint,
  isValidPortSpec,
  HostMalwareDefenseConfigSchema,
  MailGatewayConfigSchema,
  ObservabilityOffloadSchema,
  type DesiredState,
  type Interface,
  type InterfaceRole,
  type Vlan,
  type Alias,
  type FirewallRule,
  type NatRule,
  type DhcpSubnet,
  type DnsHostOverride,
  type WireGuardConfig,
  type WireGuardInstance,
  type WireGuardPeer,
  type OpenVpnConfig,
  type OpenVpnServer,
  type DdnsConfig,
  type DdnsEntry,
  type AcmeConfig,
  type AcmeAccount,
  type AcmeCertificate,
  type ImportedTlsCertificate,
  type HaProxyPluginConfig,
  type HaProxyFrontend,
  type HaProxyBackend,
  type HaProxyBackendServer,
  type HaProxyHostRule,
  type HaProxyPathRule,
} from '../../schemas/index.js';
import { isValidCIDR, isValidIPv4, isValidIPv6, isValidMAC, isValidPortRange } from '../../util/index.js';
import type { ImportReport, ImportReviewItem } from '../types.js';

export type { ImportReport } from '../types.js';

function isXmlFlagSet(val: unknown): boolean {
  return val === '' || val === '1' || val === 1 || val === true || val === 'true' || val === 'yes';
}

function isXmlEnableActive(val: unknown): boolean {
  return val === '' || val === '1' || val === 1 || val === true || val === 'true' || val === 'yes';
}

function asArray<T>(val: T | T[] | undefined | null): T[] {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

function decodeXmlBase64Pem(val: unknown): string {
  if (!val || typeof val !== 'string') return '';
  const clean = val.trim();
  if (!clean) return '';
  try {
    const decoded =
      typeof Buffer !== 'undefined'
        ? Buffer.from(clean, 'base64').toString('utf8').trim()
        : typeof globalThis.atob === 'function'
          ? globalThis.atob(clean).trim()
          : '';
    return decoded.includes('-----BEGIN ') ? decoded : '';
  } catch {
    return '';
  }
}

function unwrapPath(rootNode: any, ...keys: string[]): any[] {
  let nodes = asArray(rootNode);
  for (const key of keys) {
    nodes = nodes.flatMap((n) => (n && typeof n === 'object' ? asArray((n as Record<string, any>)[key]) : []));
  }
  return nodes;
}

function firstString(val: unknown): string {
  if (Array.isArray(val)) {
    for (const item of val) {
      const s = typeof item === 'string' || typeof item === 'number' ? String(item).trim() : '';
      if (s) return s;
    }
    return '';
  }
  return typeof val === 'string' || typeof val === 'number' ? String(val).trim() : '';
}

function sanitizeSafeIdentifier(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, '_');
}

function ipv4ToSubnetCidr(ipStr: string, rawPrefix: unknown): string | null {
  const ip = ipStr.trim();
  if (!isValidIPv4(ip)) return null;
  const parsed = Number.parseInt(String(rawPrefix ?? '24').trim(), 10);
  const prefix = Number.isInteger(parsed) && parsed >= 0 && parsed <= 32 ? parsed : 24;
  const octets = ip.split('.').map((o) => Number.parseInt(o, 10));
  const ipNum = ((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const netNum = (ipNum & mask) >>> 0;
  return `${(netNum >>> 24) & 255}.${(netNum >>> 16) & 255}.${(netNum >>> 8) & 255}.${netNum & 255}/${prefix}`;
}

function ipv6ToSubnetCidr(ipStr: string, rawPrefix: unknown): string | null {
  const cleanIp = ipStr.trim().split('%')[0]!;
  if (!isValidIPv6(cleanIp)) return null;
  const parsed = Number.parseInt(String(rawPrefix ?? '64').trim(), 10);
  const prefix = Number.isInteger(parsed) && parsed >= 0 && parsed <= 128 ? parsed : 64;
  const halves = cleanIp.split('::');
  if (halves.length > 2) return null;
  const expandV4Tail = (parts: string[]): string[] => {
    const out: string[] = [];
    for (const p of parts) {
      if (p.includes('.')) {
        const octets = p.split('.').map((o) => Number.parseInt(o, 10));
        if (octets.length === 4 && octets.every((o) => o >= 0 && o <= 255)) {
          out.push(((octets[0]! << 8) | octets[1]!).toString(16));
          out.push(((octets[2]! << 8) | octets[3]!).toString(16));
        }
      } else {
        out.push(p);
      }
    }
    return out;
  };
  const leftHex = expandV4Tail(halves[0] ? halves[0].split(':').filter(Boolean) : []);
  const rightHex = expandV4Tail(halves[1] ? halves[1].split(':').filter(Boolean) : []);
  const missing = 8 - (leftHex.length + rightHex.length);
  if (missing < 0) return null;
  const groups = [
    ...leftHex.map((h) => Number.parseInt(h, 16)),
    ...Array<number>(missing).fill(0),
    ...rightHex.map((h) => Number.parseInt(h, 16)),
  ];
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g))) return null;
  let val = 0n;
  for (const g of groups) {
    val = (val << 16n) | BigInt(g);
  }
  const hostBits = BigInt(128 - prefix);
  const masked = (val >> hostBits) << hostBits;
  const outGroups: string[] = [];
  for (let i = 7; i >= 0; i -= 1) {
    outGroups.push(Number((masked >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  return `${outGroups.join(':')}/${prefix}`;
}

function defaultPoolRangeForSubnet(subnetCidr: string, ifaceIp?: string): { from: string; to: string } {
  const [netIp, prefixStr] = subnetCidr.split('/');
  const prefix = Number.parseInt(prefixStr ?? '24', 10);
  if (netIp && isValidIPv4(netIp) && Number.isInteger(prefix) && prefix <= 24) {
    const octets = netIp.split('.').map((o) => Number.parseInt(o, 10));
    const base = `${octets[0]}.${octets[1]}.${octets[2]}`;
    const ifaceLast = ifaceIp && isValidIPv4(ifaceIp) ? Number.parseInt(ifaceIp.split('.')[3] ?? '1', 10) : 1;
    if (ifaceLast >= 100 && ifaceLast <= 200) {
      return { from: `${base}.10`, to: `${base}.99` };
    }
    return { from: `${base}.100`, to: `${base}.200` };
  }
  return { from: '192.168.1.100', to: '192.168.1.200' };
}

const OPNSENSE_NAMED_PORTS: Record<string, string> = {
  'ftp-data': '20',
  ftp: '21',
  ssh: '22',
  telnet: '23',
  smtp: '25',
  tacacs: '49',
  domain: '53',
  dns: '53',
  bootps: '67',
  bootpc: '68',
  tftp: '69',
  http: '80',
  kerberos: '88',
  pop3: '110',
  sunrpc: '111',
  nntp: '119',
  ntp: '123',
  epmap: '135',
  'netbios-ns': '137',
  'netbios-dgm': '138',
  'netbios-ssn': '139',
  imap: '143',
  snmp: '161',
  snmptrap: '162',
  bgp: '179',
  ldap: '389',
  https: '443',
  'microsoft-ds': '445',
  smb: '445',
  smtps: '465',
  isakmp: '500',
  syslog: '514',
  rtsp: '554',
  submission: '587',
  ldaps: '636',
  'ftps-data': '989',
  ftps: '990',
  imaps: '993',
  pop3s: '995',
  openvpn: '1194',
  l2tp: '1701',
  pptp: '1723',
  radius: '1812',
  'radius-acct': '1813',
  nfs: '2049',
  mysql: '3306',
  rdp: '3389',
  'ms-wbt-server': '3389',
  'ipsec-nat-t': '4500',
  sip: '5060',
  sips: '5061',
  postgresql: '5432',
  postgres: '5432',
  vnc: '5900',
  redis: '6379',
  'http-alt': '8080',
  'https-alt': '8443',
};

function normalizeXmlPort(raw: unknown, aliasMap: Map<string, string>): string {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  const alias = aliasMap.get(s);
  if (alias) return `$${alias}`;
  const lower = s.toLowerCase();
  if (OPNSENSE_NAMED_PORTS[lower]) return OPNSENSE_NAMED_PORTS[lower]!;
  if (s.includes(':')) {
    const parts = s.split(':').map((part) => {
      const p = part.trim();
      return OPNSENSE_NAMED_PORTS[p.toLowerCase()] ?? p;
    });
    return parts.join('-');
  }
  return s;
}

interface EndpointContext {
  aliasMap: Map<string, string>;
  interfaceSubnets: Map<string, string[]>;
  interfaceIps: Map<string, string>;
  synthesizeNetworkAlias: (ifaceKey: string, cidrs: string[]) => string;
}

const OPNSENSE_BUILTIN_NETWORK_TOKENS = new Set([
  'bogons',
  'bogonsv6',
  'virusprot',
  'sshlockout',
]);

function parseXmlEndpoint(
  endpoint: any,
  ctx: EndpointContext,
  defaultAddr: string,
): { addr: string; port: string; negated: boolean; unresolvedToken?: string } {
  let addr = defaultAddr;
  let port = '';
  let negated = false;
  let unresolvedToken: string | undefined;

  const resolveTokenOrAddress = (rawVal: string): void => {
    const aliasMatch = ctx.aliasMap.get(rawVal);
    if (aliasMatch) {
      addr = `$${aliasMatch}`;
      return;
    }
    if (isValidFirewallEndpoint(rawVal)) {
      addr = rawVal;
      return;
    }
    addr = defaultAddr;
    unresolvedToken = rawVal;
  };

  if (typeof endpoint === 'string') {
    const rawAddr = endpoint.trim();
    if (rawAddr) {
      resolveTokenOrAddress(rawAddr);
    }
    return { addr, port, negated, unresolvedToken };
  }

  if (endpoint && typeof endpoint === 'object') {
    if (isXmlFlagSet(endpoint.any)) {
      addr = defaultAddr;
    } else if (endpoint.network !== undefined && String(endpoint.network).trim() !== '') {
      const rawNet = String(endpoint.network).trim();
      const netLower = rawNet.toLowerCase();
      if (netLower === '(self)' || netLower === 'self') {
        addr = 'self';
      } else if (netLower === 'any') {
        addr = 'any';
      } else if (netLower === 'wanip' || netLower === 'wan_ip') {
        addr = 'wan_ip';
      } else if (netLower === 'lan' || netLower === 'lan_net') {
        addr = 'lan_net';
      } else if (OPNSENSE_BUILTIN_NETWORK_TOKENS.has(netLower) || /^__.*_network$/i.test(rawNet)) {
        addr = 'any';
        unresolvedToken = rawNet;
      } else if (ctx.aliasMap.has(rawNet)) {
        addr = `$${ctx.aliasMap.get(rawNet)!}`;
      } else if (netLower.endsWith('ip') && netLower.length > 2) {
        const baseIf = netLower.slice(0, -2);
        const mappedIp = ctx.interfaceIps.get(baseIf);
        if (baseIf === 'wan') {
          addr = 'wan_ip';
        } else if (mappedIp) {
          addr = mappedIp;
        } else {
          addr = 'any';
          unresolvedToken = rawNet;
        }
      } else if (ctx.interfaceSubnets.has(netLower)) {
        const cidrs = ctx.interfaceSubnets.get(netLower) ?? [];
        if (cidrs.length === 1) {
          addr = cidrs[0]!;
        } else if (cidrs.length > 1) {
          addr = `$${ctx.synthesizeNetworkAlias(netLower, cidrs)}`;
        } else {
          addr = 'any';
          unresolvedToken = rawNet;
        }
      } else {
        addr = 'any';
        unresolvedToken = rawNet;
      }
    } else if (endpoint.address !== undefined && String(endpoint.address).trim() !== '') {
      const rawAddr = String(endpoint.address).trim();
      resolveTokenOrAddress(rawAddr);
    }
    if (isXmlFlagSet(endpoint.not) && addr !== 'any' && addr !== 'wan_ip' && !unresolvedToken) {
      negated = true;
    }
    if (endpoint.port) {
      port = normalizeXmlPort(endpoint.port, ctx.aliasMap);
    }
  }

  return { addr, port, negated, unresolvedToken };
}

export function importOpnsenseConfig(xmlContent: string): ImportReport {
  const warnings: string[] = [];
  const reviewItems: ImportReviewItem[] = [];
  const arrayTags = new Set([
    'alias',
    'rule',
    'staticmap',
    'hosts',
    'host',
    'vlan',
    'tag',
    'server',
    'client',
    'frontend',
    'backend',
    'acl',
    'action',
    'user',
    'group',
    'account',
    'certificate',
    'validation',
    'openvpn-server',
    'dnsserver',
    'dot',
  ]);
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    parseTagValue: false,
    processEntities: false,
    isArray: (name) => arrayTags.has(name),
  });

  let parsed: any;
  try {
    parsed = parser.parse(xmlContent);
  } catch (err: any) {
    throw new Error(`Failed to parse OPNsense XML configuration: ${err.message}`);
  }

  const root = parsed.opnsense || parsed.pfsense;
  if (!root) {
    throw new Error('Unrecognized XML root. Expected <opnsense> or <pfsense> root element.');
  }

  const system = root.system || {};
  const hostname = system.hostname || 'axonwall';
  const domain = system.domain || 'local';
  const dnsServers: string[] = [];
  if (system.dnsserver) {
    for (const s of asArray(system.dnsserver)) {
      const clean = typeof s === 'string' ? s.trim() : '';
      if (clean && (isValidIPv4(clean) || isValidIPv6(clean))) dnsServers.push(clean);
    }
  }

  // Case-insensitive lookup helper for <dhcpd> keyed by OPNsense logical interface name
  const dhcpdMap = new Map<string, any>();
  if (root.dhcpd && typeof root.dhcpd === 'object') {
    for (const [k, v] of Object.entries<any>(root.dhcpd)) {
      if (v && typeof v === 'object') dhcpdMap.set(k.toLowerCase(), v);
    }
  }

  // Track original OPNsense interface metadata for DHCP subnet/router derivation and <network> resolution
  const rawInterfaceMeta = new Map<string, { ipaddr?: string; subnet?: string }>();
  const interfaceSubnets = new Map<string, string[]>();
  const interfaceIps = new Map<string, string>();

  // 1. Interfaces
  const interfaces: Interface[] = [];
  if (root.interfaces) {
    for (const [key, ifData] of Object.entries<any>(root.interfaces)) {
      if (typeof ifData !== 'object' || !ifData) continue;
      const keyLower = key.toLowerCase().trim();
      const device = String(ifData.if || key).trim();
      const descr = String(ifData.descr ?? key.toUpperCase()).trim();

      // Skip loopback and OPNsense virtual tunnel group pseudo-interfaces (openvpn, wireguard)
      if (
        keyLower === 'lo0' ||
        device.toLowerCase() === 'lo0' ||
        device.toLowerCase() === 'openvpn' ||
        device.toLowerCase() === 'wireguard' ||
        (descr.includes('(Group)') && !ifData.ipaddr && !ifData.ipaddrv6)
      ) {
        continue;
      }

      const rawIp4 = ifData.ipaddr ? String(ifData.ipaddr).trim() : '';
      let validSubnet4 = '24';
      let ip4 = '';
      if (rawIp4 && rawIp4 !== 'dhcp' && rawIp4 !== 'none' && isValidIPv4(rawIp4)) {
        const parsedSubnet = Number.parseInt(String(ifData.subnet ?? '24').trim(), 10);
        if (Number.isInteger(parsedSubnet) && parsedSubnet >= 0 && parsedSubnet <= 32) {
          validSubnet4 = String(parsedSubnet);
        } else if (ifData.subnet !== undefined && String(ifData.subnet).trim() !== '') {
          warnings.push(
            `Interface "${keyLower}" had invalid IPv4 subnet prefix "${ifData.subnet}"; defaulted to /24.`,
          );
        }
        ip4 = `${rawIp4}/${validSubnet4}`;
      }

      rawInterfaceMeta.set(keyLower, {
        ipaddr: rawIp4 || undefined,
        subnet: validSubnet4,
      });

      const rawIp6 = ifData.ipaddrv6 ? String(ifData.ipaddrv6).trim() : '';
      let ipv6Mode: Interface['ipv6Mode'];
      let ipv6Address: string | undefined;
      let validSubnet6 = '64';
      if (rawIp6 === 'dhcp6') {
        ipv6Mode = 'auto';
      } else if (rawIp6 === 'track6') {
        ipv6Mode = 'delegated';
      } else if (rawIp6 === 'none') {
        ipv6Mode = 'disabled';
      } else if (rawIp6 && isValidIPv6(rawIp6)) {
        const parsedSubnet6 = Number.parseInt(String(ifData.subnetv6 ?? '64').trim(), 10);
        if (Number.isInteger(parsedSubnet6) && parsedSubnet6 >= 0 && parsedSubnet6 <= 128) {
          validSubnet6 = String(parsedSubnet6);
        } else if (ifData.subnetv6 !== undefined && String(ifData.subnetv6).trim() !== '') {
          warnings.push(
            `Interface "${keyLower}" had invalid IPv6 subnet prefix "${ifData.subnetv6}"; defaulted to /64.`,
          );
        }
        ipv6Mode = 'static';
        ipv6Address = `${rawIp6}/${validSubnet6}`;
      }

      const cidrs: string[] = [];
      if (ip4) {
        interfaceIps.set(keyLower, rawIp4);
        const net4 = ipv4ToSubnetCidr(rawIp4, validSubnet4);
        if (net4) cidrs.push(net4);
      }
      if (ipv6Address && rawIp6) {
        const net6 = ipv6ToSubnetCidr(rawIp6, validSubnet6);
        if (net6) cidrs.push(net6);
      }
      interfaceSubnets.set(keyLower, cidrs);

      let role: InterfaceRole = 'opt';
      if (keyLower === 'wan' || keyLower.startsWith('wan')) {
        role = 'wan';
      } else if (keyLower === 'lan' || keyLower.startsWith('lan')) {
        role = 'lan';
      }

      const dhcpEntry = dhcpdMap.get(keyLower);
      const hasActiveDhcp = Boolean(dhcpEntry && isXmlEnableActive(dhcpEntry.enable));

      let ifType: Interface['type'] = 'static';
      if (rawIp4 === 'dhcp') {
        ifType = 'dhcp';
      } else if (rawIp6 === 'track6' && !ip4) {
        ifType = 'track6';
      }

      const parsedMtu = ifData.mtu ? Number.parseInt(String(ifData.mtu), 10) : 1500;
      const mtu = Number.isInteger(parsedMtu) ? Math.max(576, Math.min(65535, parsedMtu)) : 1500;

      interfaces.push({
        name: keyLower,
        device: device.slice(0, 15),
        role,
        ...(ipv6Mode ? { ipv6Mode } : {}),
        ...(hasActiveDhcp ? { dhcpServer: true } : {}),
        type: ifType,
        enabled: ifData.enable === undefined ? true : isXmlEnableActive(ifData.enable),
        description: (descr || key.toUpperCase()).slice(0, 255),
        ipv4Address: ip4 || undefined,
        ...(ipv6Address ? { ipv6Address } : {}),
        mtu,
      });
    }
  }

  // Pre-register WireGuard and OpenVPN tunnel subnets/IPs so Section 4 rules using network:wireguard or network:openvpn resolve cleanly
  const preWgSection = root.OPNsense?.wireguard;
  if (preWgSection && isXmlEnableActive(preWgSection.general?.enabled)) {
    const wgNetCidrs: string[] = [];
    const wgIps: string[] = [];
    for (const s of unwrapPath(preWgSection, 'server', 'servers', 'server')) {
      if (!s || !isXmlEnableActive(s.enabled)) continue;
      const instNum = Number.parseInt(String(s.instance ?? '0'), 10);
      const instName = Number.isInteger(instNum) && instNum >= 0 ? `wg${instNum}` : 'wg0';
      const instCidrs: string[] = [];
      const instIps: string[] = [];
      for (const rawT of String(s.tunneladdress || '').split(/[\s,]+/).filter(Boolean)) {
        const [ipPart, maskPart] = rawT.split('/');
        if (!ipPart) continue;
        if (isValidIPv4(ipPart)) {
          instIps.push(ipPart);
          wgIps.push(ipPart);
          const net = ipv4ToSubnetCidr(ipPart, maskPart ?? '24');
          if (net) {
            instCidrs.push(net);
            wgNetCidrs.push(net);
          }
        } else if (isValidIPv6(ipPart)) {
          instIps.push(ipPart);
          wgIps.push(ipPart);
          const net6 = ipv6ToSubnetCidr(ipPart, maskPart ?? '64');
          if (net6) {
            instCidrs.push(net6);
            wgNetCidrs.push(net6);
          }
        }
      }
      if (instCidrs.length > 0 && !interfaceSubnets.has(instName)) {
        interfaceSubnets.set(instName, Array.from(new Set(instCidrs)));
      }
      if (instIps[0] && !interfaceIps.has(instName)) {
        interfaceIps.set(instName, instIps[0]);
      }
    }
    if (wgNetCidrs.length > 0 && !interfaceSubnets.has('wireguard')) {
      interfaceSubnets.set('wireguard', Array.from(new Set(wgNetCidrs)));
    }
    if (wgIps[0] && !interfaceIps.has('wireguard')) {
      interfaceIps.set('wireguard', wgIps[0]);
    }
  }
  const preOvpnRaw = asArray(root.openvpn?.['openvpn-server']).filter((s) => s && !isXmlFlagSet(s.disable));
  if (preOvpnRaw.length > 0) {
    const ovpnCidrs: string[] = [];
    for (const s of preOvpnRaw) {
      for (const field of [s.tunnel_network, s.tunnel_networkv6]) {
        const raw = String(field || '').trim();
        if (!raw) continue;
        if (isValidCIDR(raw)) ovpnCidrs.push(raw);
      }
    }
    if (ovpnCidrs.length > 0 && !interfaceSubnets.has('openvpn')) {
      interfaceSubnets.set('openvpn', Array.from(new Set(ovpnCidrs)));
    }
  }

  // 2. VLANs
  const vlans: Vlan[] = [];
  const rawVlanEntries = root.vlans?.vlan || root.vlans?.tag;
  if (rawVlanEntries) {
    const rawTags = asArray(rawVlanEntries);
    for (const t of rawTags) {
      if (!t?.tag) continue;
      const tagNum = Number.parseInt(String(t.tag), 10);
      if (!Number.isInteger(tagNum) || tagNum < 1 || tagNum > 4094) continue;
      const parentIf = String(t.if || 'lan').trim();
      const vlanIf = String(t.vlanif || `${parentIf}.${tagNum}`).trim();
      const parsedPcp = t.pcp !== undefined && t.pcp !== '' ? Number.parseInt(String(t.pcp), 10) : 0;
      const priority = Number.isInteger(parsedPcp) ? Math.max(0, Math.min(7, parsedPcp)) : 0;
      vlans.push({
        tag: tagNum,
        parentInterface: parentIf,
        vlanInterface: vlanIf,
        priority,
        description: (t.descr ? String(t.descr) : `VLAN ${tagNum}`).slice(0, 255),
      });
    }
  }

  // 3. Aliases (both legacy <aliases><alias> and OPNsense MVC <OPNsense><Firewall><Alias><aliases><alias>)
  const aliases: Alias[] = [];
  const aliasMap = new Map<string, string>();
  const aliasEntriesBySafeName = new Map<string, { entries: string[]; type: Alias['type']; enabled: boolean }>();
  const rawLegacyAliases = asArray(root.aliases?.alias);
  const rawMvcAliases = asArray(root.OPNsense?.Firewall?.Alias?.aliases?.alias);
  for (const a of [...rawLegacyAliases, ...rawMvcAliases]) {
    if (!a?.name) continue;
    const origName = String(a.name).trim();
    const safeName = origName.replace(/[^a-zA-Z0-9_]/g, '_');
    if (!safeName) continue;
    aliasMap.set(origName, safeName);
    aliasMap.set(safeName, safeName);

    let rawEntries: string[] = [];
    if (a.address !== undefined && a.address !== null && String(a.address).trim() !== '') {
      rawEntries = String(a.address).split(/[\s,\r\n]+/).filter(Boolean);
    } else if (a.content !== undefined && a.content !== null && String(a.content).trim() !== '') {
      rawEntries = String(a.content).split(/[\s,\r\n]+/).filter(Boolean);
    }

    let aliasType: 'host' | 'network' | 'port' | 'mac' | 'urltable' = 'host';
    const opnType = String(a.type || 'host').toLowerCase();
    if (opnType.includes('net')) aliasType = 'network';
    else if (opnType.includes('port')) aliasType = 'port';
    else if (opnType.includes('mac')) aliasType = 'mac';
    else if (opnType.includes('url') || opnType === 'external') aliasType = 'urltable';

    const entries = aliasType === 'port' ? rawEntries.map((e) => e.replace(/:/g, '-')) : rawEntries;
    let enabled = a.enabled === undefined ? true : isXmlEnableActive(a.enabled);
    if (opnType === 'external' && entries.length === 0) {
      enabled = false;
      warnings.push(
        `External/dynamic OPNsense alias "${origName}" has no static entries in XML and was imported disabled.`,
      );
    }

    const descr = (a.descr ? String(a.descr) : a.description ? String(a.description) : '').slice(0, 255);
    const existingIdx = aliases.findIndex((item) => item.name === safeName);
    const aliasObj: Alias = {
      name: safeName,
      type: aliasType,
      entries,
      description: descr,
      enabled,
    };
    if (existingIdx >= 0) {
      aliases[existingIdx] = aliasObj;
    } else {
      aliases.push(aliasObj);
    }
    aliasEntriesBySafeName.set(safeName, { entries, type: aliasType, enabled });
  }

  const synthesizedNetAliases = new Map<string, string>();
  const endpointCtx: EndpointContext = {
    aliasMap,
    interfaceSubnets,
    interfaceIps,
    synthesizeNetworkAlias: (ifaceKey: string, cidrs: string[]) => {
      const existing = synthesizedNetAliases.get(ifaceKey);
      if (existing) return existing;
      const base = `${ifaceKey.replace(/[^a-zA-Z0-9_]/g, '_')}_net`;
      let candidate = base;
      let suffix = 1;
      while (aliasEntriesBySafeName.has(candidate)) {
        candidate = `${base}_${suffix++}`;
      }
      aliases.push({
        name: candidate,
        type: 'network',
        entries: cidrs,
        description: `Imported ${ifaceKey} interface network`.slice(0, 255),
        enabled: true,
      });
      aliasEntriesBySafeName.set(candidate, { entries: cidrs, type: 'network', enabled: true });
      synthesizedNetAliases.set(ifaceKey, candidate);
      return candidate;
    },
  };

  // 4. Firewall Rules
  const rules: FirewallRule[] = [];
  if (root.filter?.rule) {
    const rawRules = asArray(root.filter.rule);
    let sortOrder = 10;
    for (const r of rawRules) {
      const rawType = String(r.type ?? '').trim().toLowerCase();
      if (rawType === 'match') {
        warnings.push(
          `Skipped non-terminal OPNsense "match" rule${r.descr ? ` ("${r.descr}")` : ''}: queue/tag match rules do not pass or block traffic.`,
        );
        continue;
      }

      const associatedRuleId = String(r['associated-rule-id'] ?? '').trim();
      let action: 'pass' | 'block' | 'reject';
      let hasUnknownType = false;
      if (rawType === 'pass' || (rawType === '' && associatedRuleId !== '')) {
        action = 'pass';
      } else if (rawType === 'block') {
        action = 'block';
      } else if (rawType === 'reject') {
        action = 'reject';
      } else {
        action = 'block';
        hasUnknownType = true;
      }

      const rawProto = String(r.protocol || 'any').toLowerCase();
      const validProtos = new Set(['any', 'tcp', 'udp', 'tcp_udp', 'icmp', 'ipv6-icmp', 'esp', 'ah', 'gre']);
      let proto = rawProto === 'tcp/udp' || rawProto === 'tcp_udp' ? 'tcp_udp' : rawProto === 'icmpv6' ? 'ipv6-icmp' : rawProto;
      if (!validProtos.has(proto)) {
        proto = 'any';
      }
      const descr = r.descr ? String(r.descr) : '';

      // Parse source & destination
      const parsedSrc = parseXmlEndpoint(r.source, endpointCtx, 'any');
      const parsedDst = parseXmlEndpoint(r.destination, endpointCtx, 'any');
      const src = parsedSrc.addr;
      let srcPort = parsedSrc.port;
      const negatedSrc = parsedSrc.negated;
      const dst = parsedDst.addr;
      let dstPort = parsedDst.port;
      const negatedDst = parsedDst.negated;

      const unresolvedTokens: string[] = [];
      if (parsedSrc.unresolvedToken) unresolvedTokens.push(`source "${parsedSrc.unresolvedToken}"`);
      if (parsedDst.unresolvedToken) unresolvedTokens.push(`destination "${parsedDst.unresolvedToken}"`);
      if (srcPort && srcPort !== 'any' && !isValidPortSpec(srcPort)) {
        unresolvedTokens.push(`source port "${srcPort}"`);
        srcPort = '';
      }
      if (dstPort && dstPort !== 'any' && !isValidPortSpec(dstPort)) {
        unresolvedTokens.push(`destination port "${dstPort}"`);
        dstPort = '';
      }

      const hasNegation = negatedSrc || negatedDst;
      const hasUnresolved = unresolvedTokens.length > 0;
      const MAX_IFACES_PER_RULE = 16;
      const MAX_IMPORTED_RULES = 2000;
      const ifaceList = Array.from(
        new Set(
          String(r.interface || 'any')
            .split(',')
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean)
            .filter((s) => /^[a-z0-9_.-]{1,32}$/.test(s)),
        ),
      ).slice(0, MAX_IFACES_PER_RULE);
      const effectiveIfaces = ifaceList.length > 0 ? ifaceList : ['any'];

      for (const singleIface of effectiveIfaces) {
        if (rules.length >= MAX_IMPORTED_RULES) break;
        const ruleIndex = rules.length;
        const reviewPrefixes: string[] = [];
        if (hasUnknownType) reviewPrefixes.push(`Unknown rule type "${rawType || 'missing'}"`);
        if (hasNegation) reviewPrefixes.push('Negated match');
        if (hasUnresolved) reviewPrefixes.push(`Unresolved ${unresolvedTokens.join(', ')}`);
        const finalDescr = (
          reviewPrefixes.length > 0 ? `[REVIEW: ${reviewPrefixes.join('; ')}] ${descr}`.trim() : descr
        ).slice(0, 255);
        const isEnabled = hasNegation || hasUnknownType || hasUnresolved ? false : !isXmlFlagSet(r.disabled);

        if (hasUnknownType) {
          const matchSummary = `TYPE=${rawType || 'missing'} ${proto} from ${src} to ${dst}`;
          const explanation = `OPNsense rule "${descr || sortOrder}" has unrecognized or missing <type> "${rawType || 'missing'}" (${matchSummary}). Imported fail-closed with action: block and enabled: false.`;
          const suggestedResolution = `Verify the intended rule action (pass, block, or reject) in OPNsense before enabling.`;
          warnings.push(explanation + ' ' + suggestedResolution);
          reviewItems.push({
            ruleId: String(r['@_uuid'] || r.uuid || `rule-${ruleIndex + 1}`),
            ruleIndex,
            reason: 'manual_review',
            originalMatchSummary: matchSummary,
            explanation,
            suggestedResolution,
          });
        }

        if (hasUnresolved) {
          const matchSummary = `${action.toUpperCase()} ${proto} unresolved (${unresolvedTokens.join(', ')})`;
          const explanation = `OPNsense rule "${descr || sortOrder}" references built-in or unresolved token (${unresolvedTokens.join(', ')}). Imported with enabled: false to prevent broadening match to "any".`;
          const suggestedResolution = `Replace the OPNsense token with an explicit CIDR, alias, or GeoIP/threat feed before enabling.`;
          warnings.push(explanation + ' ' + suggestedResolution);
          reviewItems.push({
            ruleId: String(r['@_uuid'] || r.uuid || `rule-${ruleIndex + 1}`),
            ruleIndex,
            reason: 'manual_review',
            originalMatchSummary: matchSummary,
            explanation,
            suggestedResolution,
          });
        }

        if (hasNegation) {
          const reason: ImportReviewItem['reason'] =
            negatedSrc && negatedDst
              ? 'negated_both'
              : negatedSrc
                ? 'negated_source'
                : 'negated_destination';
          const matchSummary = `${action.toUpperCase()} ${proto} from ${negatedSrc ? `!${src}` : src} to ${negatedDst ? `!${dst}` : dst}`;
          const explanation = `Rule "${descr || sortOrder}" uses an inverted (NOT) ${reason === 'negated_both' ? 'source and destination' : reason === 'negated_source' ? 'source' : 'destination'} match (${matchSummary}). Imported with enabled: false so it cannot silently activate with inverted semantics.`;
          const suggestedResolution = `Split into an explicit preceding rule matching ${negatedSrc ? src : dst} with the opposite action, followed by a broader rule matching 'any', then enable the reviewed rules.`;
          warnings.push(explanation + ' ' + suggestedResolution);
          reviewItems.push({
            ruleId: String(r['@_uuid'] || r.uuid || `rule-${ruleIndex + 1}`),
            ruleIndex,
            reason,
            originalMatchSummary: matchSummary,
            explanation,
            suggestedResolution,
          });
        }

        const rawDir = String(r.direction || 'in').toLowerCase();
        rules.push({
          action,
          direction: rawDir === 'out' ? 'out' : 'in',
          interface: singleIface,
          quick: r.quick === undefined ? true : isXmlEnableActive(r.quick),
          protocol: (proto as any) || 'any',
          source: src,
          sourcePort: srcPort,
          destination: dst,
          destinationPort: dstPort,
          ...(negatedSrc ? { invertSource: true } : {}),
          ...(negatedDst ? { invertDestination: true } : {}),
          log: isXmlFlagSet(r.log),
          enabled: isEnabled,
          description: finalDescr,
          sortOrder,
        });
        sortOrder += 10;
      }
    }
  }

  // 5. NAT Rules
  const nat: NatRule[] = [];
  if (root.nat?.rule) {
    const rawNat = asArray(root.nat.rule);
    let sortOrder = 10;
    const validNatProtos = new Set(['any', 'tcp', 'udp', 'tcp_udp', 'icmp', 'ipv6-icmp', 'esp', 'ah', 'gre']);
    for (const n of rawNat) {
      const rawNatProto = String(n.protocol || 'tcp').toLowerCase();
      let natProto = rawNatProto === 'tcp/udp' || rawNatProto === 'tcp_udp' ? 'tcp_udp' : rawNatProto === 'icmpv6' ? 'ipv6-icmp' : rawNatProto;
      if (!validNatProtos.has(natProto)) natProto = 'tcp';

      const dnatSrc = parseXmlEndpoint(n.source, endpointCtx, 'any');
      const dnatDst = parseXmlEndpoint(n.destination, endpointCtx, 'wan_ip');
      const isNoRdr = n.nordr !== undefined && isXmlFlagSet(n.nordr);
      const baseNatDescr = n.descr ? String(n.descr) : '';

      const rawTarget = n.target ? String(n.target).trim() : '';
      let resolvedTargetIp = rawTarget;
      let targetAliasUnresolved = false;
      if (rawTarget && !isValidIPv4(rawTarget) && !isValidIPv6(rawTarget) && !isValidCIDR(rawTarget) && rawTarget !== 'wan_ip') {
        const mappedSafeName = aliasMap.get(rawTarget) || aliasMap.get(rawTarget.replace(/^\$/, ''));
        const aliasInfo = mappedSafeName ? aliasEntriesBySafeName.get(mappedSafeName) : undefined;
        const firstValidIp = aliasInfo?.entries.find((e) => isValidIPv4(e) || isValidIPv6(e) || isValidCIDR(e));
        if (firstValidIp) {
          resolvedTargetIp = firstValidIp;
          if ((aliasInfo?.entries.length ?? 0) > 1) {
            warnings.push(
              `OPNsense DNAT rule "${baseNatDescr || sortOrder}" targeted alias "${rawTarget}" with ${aliasInfo?.entries.length} entries; resolved to first IP ${firstValidIp}.`,
            );
          }
        } else {
          resolvedTargetIp = '';
          targetAliasUnresolved = true;
          warnings.push(
            `OPNsense DNAT rule "${baseNatDescr || sortOrder}" target "${rawTarget}" is not a valid IP/CIDR or populated host alias; imported with enabled: false.`,
          );
        }
      }

      const rawLocalPort = n['local-port'] ?? n.local_port ?? '';
      const rawDstPort = n.destination?.port ?? rawLocalPort;

      let resolvedDstPort = normalizeXmlPort(rawDstPort, aliasMap);
      let natPortUnresolved = false;
      if (resolvedDstPort && resolvedDstPort !== 'any' && !isValidPortSpec(resolvedDstPort)) {
        warnings.push(
          `OPNsense DNAT rule "${baseNatDescr || sortOrder}" destination port "${rawDstPort}" is invalid; imported with enabled: false.`,
        );
        resolvedDstPort = '';
        natPortUnresolved = true;
      }

      let resolvedSrcPort = dnatSrc.port;
      if (resolvedSrcPort && resolvedSrcPort !== 'any' && !isValidPortSpec(resolvedSrcPort)) {
        warnings.push(
          `OPNsense DNAT rule "${baseNatDescr || sortOrder}" source port "${resolvedSrcPort}" is invalid; imported with enabled: false.`,
        );
        resolvedSrcPort = '';
        natPortUnresolved = true;
      }

      let resolvedTargetPort = normalizeXmlPort(rawLocalPort, aliasMap);
      let targetPortUnresolved = false;
      if (resolvedTargetPort.startsWith('$')) {
        const aliasSafeName = resolvedTargetPort.slice(1);
        const aliasInfo = aliasEntriesBySafeName.get(aliasSafeName);
        if (aliasInfo?.type === 'port' && aliasInfo.entries.length === 1) {
          const candidate = normalizeXmlPort(aliasInfo.entries[0]!, new Map());
          if (candidate && !candidate.includes(',') && !candidate.startsWith('$') && isValidPortRange(candidate)) {
            resolvedTargetPort = candidate;
          } else {
            resolvedTargetPort = '';
            targetPortUnresolved = true;
          }
        } else {
          resolvedTargetPort = '';
          targetPortUnresolved = true;
        }
      } else if (
        resolvedTargetPort &&
        resolvedTargetPort !== 'any' &&
        (resolvedTargetPort.includes(',') || !isValidPortRange(resolvedTargetPort))
      ) {
        resolvedTargetPort = '';
        targetPortUnresolved = true;
      }

      if (targetPortUnresolved) {
        warnings.push(
          `OPNsense DNAT rule "${baseNatDescr || sortOrder}" <local-port> "${rawLocalPort}" could not resolve to a single valid port or range; imported with targetPort: '' and enabled: false.`,
        );
      }

      const natUnresolvedEndpoint = Boolean(dnatSrc.unresolvedToken || dnatDst.unresolvedToken);
      if (natUnresolvedEndpoint) {
        warnings.push(
          `OPNsense DNAT rule "${baseNatDescr || sortOrder}" references unresolved endpoint (${[dnatSrc.unresolvedToken, dnatDst.unresolvedToken].filter(Boolean).join(', ')}); imported with enabled: false.`,
        );
      }

      const hasNatReview =
        dnatSrc.negated ||
        dnatDst.negated ||
        isNoRdr ||
        targetAliasUnresolved ||
        targetPortUnresolved ||
        natPortUnresolved ||
        natUnresolvedEndpoint;
      if (dnatSrc.negated || dnatDst.negated || isNoRdr) {
        warnings.push(
          `OPNsense DNAT rule "${baseNatDescr || sortOrder}" uses ${isNoRdr ? '<nordr/> exclusion' : 'negated source/destination matching'} which cannot be safely activated as a standard forward; imported with enabled: false.`,
        );
      }

      const reviewReason = isNoRdr
        ? 'No-RDR'
        : targetAliasUnresolved
          ? 'Unresolved Target'
          : targetPortUnresolved
            ? 'Unresolved Target Port'
            : natUnresolvedEndpoint || natPortUnresolved
              ? 'Unresolved Endpoint'
              : 'Negated NAT';

      nat.push({
        type: 'dnat',
        interface: String(n.interface || 'wan').trim().toLowerCase(),
        protocol: natProto as any,
        source: dnatSrc.addr,
        sourcePort: resolvedSrcPort,
        destination: dnatDst.addr,
        destinationPort: resolvedDstPort,
        targetIp: resolvedTargetIp,
        targetPort: resolvedTargetPort,
        log: isXmlFlagSet(n.log),
        enabled: hasNatReview ? false : !isXmlFlagSet(n.disabled),
        description: (
          hasNatReview ? `[REVIEW: ${reviewReason}] ${baseNatDescr}`.trim() : baseNatDescr
        ).slice(0, 255),
        sortOrder,
      });
      sortOrder += 10;
    }
  }

  // 6. DHCP Server (dhcpd)
  const subnets: DhcpSubnet[] = [];
  if (root.dhcpd) {
    for (const [ifKey, dData] of Object.entries<any>(root.dhcpd)) {
      if (typeof dData !== 'object' || !dData || !isXmlEnableActive(dData.enable)) continue;
      const ifLower = ifKey.toLowerCase().trim();
      const ifMeta = rawInterfaceMeta.get(ifLower);
      const derivedSubnet =
        (ifMeta?.ipaddr && ipv4ToSubnetCidr(ifMeta.ipaddr, ifMeta.subnet)) ||
        '192.168.1.0/24';
      const defaultRange = defaultPoolRangeForSubnet(derivedSubnet, ifMeta?.ipaddr);

      const range = dData.range || {};
      const poolStart = range.from && isValidIPv4(String(range.from).trim()) ? String(range.from).trim() : defaultRange.from;
      const poolEnd = range.to && isValidIPv4(String(range.to).trim()) ? String(range.to).trim() : defaultRange.to;

      const staticMappings = [];
      if (dData.staticmap) {
        const rawMap = asArray(dData.staticmap);
        for (const m of rawMap) {
          const mac = m?.mac ? String(m.mac).trim().toLowerCase() : '';
          const ip = m?.ipaddr ? String(m.ipaddr).trim() : '';
          if (mac && ip && isValidMAC(mac) && isValidIPv4(ip)) {
            staticMappings.push({
              mac,
              ip,
              hostname: m.hostname ? String(m.hostname).trim() : '',
              description: (m.descr ? String(m.descr).trim() : '').slice(0, 255),
            });
          }
        }
      }

      const rawGateway = dData.gateway ? String(dData.gateway).trim() : '';
      const routers = rawGateway
        ? [rawGateway]
        : ifMeta?.ipaddr && isValidIPv4(ifMeta.ipaddr)
          ? [ifMeta.ipaddr]
          : [];
      const dhcpDnsServers = asArray(dData.dnsserver)
        .map((d) => String(d ?? '').trim())
        .filter((d) => d && isValidIPv4(d));

      subnets.push({
        interface: ifLower,
        subnet: derivedSubnet,
        poolStart,
        poolEnd,
        routers,
        dnsServers: dhcpDnsServers,
        staticMappings,
        enabled: true,
      });
    }
  }

  // 7. DNS Host Overrides (Unbound legacy + MVC unboundplus + Dnsmasq)
  const hostOverrides: DnsHostOverride[] = [];
  const seenOverrides = new Set<string>();
  const addHostOverride = (hostRaw: unknown, domainRaw: unknown, ipRaw: unknown, descrRaw: unknown) => {
    const h = String(hostRaw ?? '').trim();
    const d = String(domainRaw ?? '').trim();
    const ip = String(ipRaw ?? '').trim();
    if (!h || !d || !ip || (!isValidIPv4(ip) && !isValidIPv6(ip))) return;
    const key = `${h}.${d}`.toLowerCase();
    if (seenOverrides.has(key)) return;
    seenOverrides.add(key);
    hostOverrides.push({
      hostname: h,
      domain: d,
      ip,
      description: String(descrRaw ?? '').trim().slice(0, 255),
    });
  };

  for (const h of asArray(root.unbound?.hosts)) {
    addHostOverride(h?.host, h?.domain, h?.ip, h?.descr);
  }
  for (const hc of asArray(root.OPNsense?.unboundplus?.hosts)) {
    const entries =
      Array.isArray(hc?.host) || (hc?.host && typeof hc.host === 'object') ? asArray(hc.host) : [hc];
    for (const h of entries) {
      if (!h || (h.enabled !== undefined && !isXmlEnableActive(h.enabled))) continue;
      addHostOverride(
        firstString(h?.hostname) || firstString(h?.host),
        firstString(h?.domain),
        firstString(h?.server) || firstString(h?.ip),
        firstString(h?.description) || firstString(h?.descr),
      );
    }
  }
  for (const h of asArray(root.dnsmasq?.hosts)) {
    addHostOverride(h?.host, h?.domain, h?.ip, h?.descr);
  }

  const dnsmasqEnabled = isXmlEnableActive(root.dnsmasq?.enable);
  if (dnsmasqEnabled) {
    warnings.push(
      `OPNsense Dnsmasq was enabled on port ${root.dnsmasq?.port || '53'} (regdhcp=${root.dnsmasq?.regdhcp || '0'}, regdhcpstatic=${root.dnsmasq?.regdhcpstatic || '0'}); host overrides (${asArray(root.dnsmasq?.hosts).length}) were consolidated into Axonwall Unbound on port 53.`,
    );
  }

  const mvcDotServers: string[] = [];
  for (const d of asArray(root.OPNsense?.unboundplus?.dots?.dot)) {
    if (!d || (d.enabled !== undefined && !isXmlEnableActive(d.enabled))) continue;
    const server = firstString(d.server);
    if (!server || (!isValidIPv4(server) && !isValidIPv6(server))) {
      if (server) {
        warnings.push(`Skipped OPNsense Unbound upstream with invalid server IP "${server}".`);
      }
      continue;
    }
    const dotType = firstString(d.type).toLowerCase();
    if (dotType === 'forward') {
      if (!dnsServers.includes(server)) {
        dnsServers.push(server);
      }
      continue;
    }
    const rawPort = firstString(d.port) || '853';
    const parsedDotPort = Number.parseInt(rawPort, 10);
    const port =
      /^\d+$/.test(rawPort) && parsedDotPort >= 1 && parsedDotPort <= 65535 ? String(parsedDotPort) : '853';
    const verify = firstString(d.verify);
    mvcDotServers.push(`${server}@${port}${verify ? `#${verify}` : ''}`);
  }
  const dotEnabled = mvcDotServers.length > 0 || dnsServers.length === 0;
  const dotUpstreams =
    mvcDotServers.length > 0
      ? mvcDotServers
      : dnsServers.length > 0
        ? dnsServers
        : ['1.1.1.1@853#cloudflare-dns.com'];

  // 8. WireGuard (OPNsense MVC wireguard)
  let wireguard: WireGuardConfig | undefined;
  const wgSection = root.OPNsense?.wireguard;
  if (wgSection && isXmlEnableActive(wgSection.general?.enabled)) {
    const clientByUuid = new Map<string, any>();
    for (const c of unwrapPath(wgSection, 'client', 'clients', 'client')) {
      const uuid = c?.['@_uuid'];
      if (uuid && c.enabled !== '0') {
        clientByUuid.set(String(uuid), c);
      }
    }

    const enabledServers = unwrapPath(wgSection, 'server', 'servers', 'server')
      .filter((s) => s && isXmlEnableActive(s.enabled))
      .sort((a, b) => Number.parseInt(String(a.instance ?? '0'), 10) - Number.parseInt(String(b.instance ?? '0'), 10));

    if (enabledServers.length > 0) {
      const parseServerPeers = (srv: any): WireGuardPeer[] => {
        const outPeers: WireGuardPeer[] = [];
        const linkedPeerIds = String(srv.peers || '')
          .split(',')
          .map((id) => id.trim())
          .filter(Boolean);
        for (const peerUuid of linkedPeerIds) {
          const c = clientByUuid.get(peerUuid);
          if (!c) continue;
          const pubKey = String(c.pubkey || '').trim();
          const allowedIps = String(c.tunneladdress || '')
            .split(/[\s,]+/)
            .map((x) => x.trim())
            .filter(Boolean);
          if (pubKey.length < 32 || allowedIps.length === 0) continue;
          const rawPsk = c.psk ? String(c.psk).trim() : '';
          const srvAddr = c.serveraddress ? String(c.serveraddress).trim() : '';
          const srvPortRaw = c.serverport ? String(c.serverport).trim() : '';
          const srvPortNum = Number.parseInt(srvPortRaw, 10);
          const hasValidPort = /^\d+$/.test(srvPortRaw) && srvPortNum >= 1 && srvPortNum <= 65535;
          let endpoint: string | undefined;
          if (srvAddr && hasValidPort) {
            const cleanAddr = srvAddr.replace(/^\[|\]$/g, '');
            endpoint = isValidIPv6(cleanAddr) ? `[${cleanAddr}]:${srvPortNum}` : `${srvAddr}:${srvPortNum}`;
          } else if (srvAddr && !hasValidPort) {
            warnings.push(
              `WireGuard peer "${String(c.name || peerUuid).trim() || peerUuid}" specified endpoint "${srvAddr}" without a valid port; omitted endpoint.`,
            );
          }
          const rawKeepaliveStr = c.keepalive !== undefined ? String(c.keepalive).trim() : '';
          const rawKeepalive = rawKeepaliveStr !== '' ? Number.parseInt(rawKeepaliveStr, 10) : 0;
          const persistentKeepalive = Number.isInteger(rawKeepalive)
            ? Math.max(0, Math.min(3600, rawKeepalive))
            : 0;

          outPeers.push({
            name: String(c.name || peerUuid).trim() || peerUuid,
            publicKey: pubKey,
            ...(rawPsk.length >= 32 ? { presharedKey: rawPsk } : {}),
            allowedIps,
            ...(endpoint ? { endpoint } : {}),
            persistentKeepalive,
            enabled: true,
          });
        }
        return outPeers;
      };

      const parseServerMeta = (srv: any) => {
        const rawTunnels = String(srv.tunneladdress || '10.10.0.1/24')
          .split(/[\s,]+/)
          .map((x) => x.trim())
          .filter(Boolean);
        const primaryAddr = rawTunnels.find((t) => isValidIPv4(t.split('/')[0] || '')) || rawTunnels[0] || '10.10.0.1/24';
        const parsedPort = Number.parseInt(String(srv.port || '51820'), 10);
        const listenPort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 51820;
        const rawPriv = srv.privkey ? String(srv.privkey).trim() : '';
        const privateKey = rawPriv.length >= 32 ? rawPriv : undefined;
        const parsedMtu = srv.mtu ? Number.parseInt(String(srv.mtu).trim(), 10) : NaN;
        const mtu = Number.isInteger(parsedMtu) && parsedMtu >= 576 && parsedMtu <= 9000 ? parsedMtu : undefined;
        return { primaryAddr, listenPort, privateKey, mtu };
      };

      const primary = enabledServers[0]!;
      const primaryMeta = parseServerMeta(primary);
      const primaryPeers = parseServerPeers(primary);
      const usedPeerRoutes = new Set<string>();
      for (const p of primaryPeers) {
        for (const cidr of p.allowedIps) usedPeerRoutes.add(cidr.trim());
      }
      const usedInstNames = new Set<string>(['wg0']);
      const additionalInstances: WireGuardInstance[] = [];

      for (const extraSrv of enabledServers.slice(1)) {
        const extraMeta = parseServerMeta(extraSrv);
        const extraPeers = parseServerPeers(extraSrv);
        const instNum = Number.parseInt(String(extraSrv.instance ?? ''), 10);
        let instName = Number.isInteger(instNum) && instNum >= 1 && instNum <= 99 ? `wg${instNum}` : '';
        if (!instName || usedInstNames.has(instName)) {
          for (let n = 1; n <= 99; n += 1) {
            const candidate = `wg${n}`;
            if (!usedInstNames.has(candidate)) {
              instName = candidate;
              break;
            }
          }
        }
        if (!instName) continue;
        usedInstNames.add(instName);

        const hasRouteOverlap = extraPeers.some((p) => p.allowedIps.some((cidr) => usedPeerRoutes.has(cidr.trim())));
        const tableOff = isXmlEnableActive(extraSrv.disableroutes) || hasRouteOverlap;
        for (const p of extraPeers) {
          for (const cidr of p.allowedIps) usedPeerRoutes.add(cidr.trim());
        }

        additionalInstances.push({
          name: instName,
          ...(extraSrv.name ? { description: String(extraSrv.name).trim() } : {}),
          enabled: true,
          listenPort: extraMeta.listenPort,
          ...(extraMeta.privateKey ? { privateKey: extraMeta.privateKey } : {}),
          address: extraMeta.primaryAddr,
          ...(extraMeta.mtu ? { mtu: extraMeta.mtu } : {}),
          tableOff,
          role: 'server',
          peers: extraPeers,
        });

        if (hasRouteOverlap) {
          warnings.push(
            `WireGuard secondary instance "${instName}" (${extraSrv.name || instName}, port=${extraMeta.listenPort}, tunnel=${extraMeta.primaryAddr}, peers=${extraPeers.length}) shares peer AllowedIPs with an earlier instance; enabled Table = off to avoid wg-quick route collisions.`,
          );
        } else {
          warnings.push(
            `Imported secondary WireGuard instance "${instName}" (${extraSrv.name || instName}, port=${extraMeta.listenPort}, tunnel=${extraMeta.primaryAddr}, peers=${extraPeers.length}).`,
          );
        }
      }

      wireguard = {
        enabled: true,
        listenPort: primaryMeta.listenPort,
        ...(primaryMeta.privateKey ? { privateKey: primaryMeta.privateKey } : {}),
        address: primaryMeta.primaryAddr,
        ...(primaryMeta.mtu ? { mtu: primaryMeta.mtu } : {}),
        tableOff: isXmlEnableActive(primary.disableroutes),
        peers: primaryPeers,
        additionalInstances,
      };
    }
  }

  // 9. OpenVPN (legacy <openvpn><openvpn-server>)
  let openvpn: OpenVpnConfig | undefined;
  const ovpnRaw = asArray(root.openvpn?.['openvpn-server']).filter((s) => s && !isXmlFlagSet(s.disable));
  if (ovpnRaw.length > 0) {
    const servers: OpenVpnServer[] = [];
    for (let i = 0; i < ovpnRaw.length; i += 1) {
      const s = ovpnRaw[i]!;
      const vpnId = String(s.vpnid || i + 1).trim();
      const rawName = String(s.description || `ovpn_server_${vpnId}`)
        .trim()
        .replace(/[^a-zA-Z0-9_.-]/g, '_')
        .slice(0, 64) || `ovpn_server_${vpnId}`;
      const devName = `ovpns${vpnId}`.replace(/[^a-zA-Z0-9_-]/g, '_');
      const tunnelNetwork = String(s.tunnel_network || '10.8.0.0/24').trim();
      if (!isValidCIDR(tunnelNetwork)) continue;
      const localNetwork = s.local_network ? String(s.local_network).trim() : undefined;
      const proto = String(s.protocol || 'UDP').toLowerCase().startsWith('tcp') ? 'tcp' : 'udp';
      const parsedPort = Number.parseInt(String(s.local_port || '1194'), 10);
      const port = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 1194;
      const cipher = String(s.crypto || 'AES-256-GCM').trim();
      const authDigest = String(s.digest || 'SHA256').trim();
      const caRef = String(s.caref || '').trim();
      const certRef = String(s.certref || '').trim();
      const caNode = caRef ? asArray(root.ca).find((c: any) => String(c?.refid || '').trim() === caRef) : undefined;
      const certNode = certRef ? asArray(root.cert).find((c: any) => String(c?.refid || '').trim() === certRef) : undefined;
      const decodeB64 = (v: unknown): string => {
        const s0 = String(v || '').trim();
        if (!s0) return '';
        try { return Buffer.from(s0, 'base64').toString('utf8').trim(); } catch { return ''; }
      };
      const caCert = caNode?.crt ? decodeB64(caNode.crt) : '';
      const serverCert = certNode?.crt ? decodeB64(certNode.crt) : '';
      const serverKey = certNode?.prv ? decodeB64(certNode.prv) : '';
      const tlsStaticKey = s.tls ? decodeB64(s.tls) : '';
      const tlsMode = String(s.tlsmode || 'crypt').trim().toLowerCase();
      servers.push({
        name: rawName,
        enabled: true,
        protocol: proto,
        port,
        deviceType: String(s.dev_mode || 'tun').toLowerCase() === 'tap' ? 'tap' : 'tun',
        devName,
        dcoEnabled: !cipher.toUpperCase().includes('CBC') && String(s.custom_options || '').includes('disable-dco') === false,
        tunnelNetwork,
        ...(localNetwork ? { localNetwork } : {}),
        cipher,
        authDigest,
        ...(caCert ? { caCert } : {}),
        ...(serverCert ? { serverCert } : {}),
        ...(serverKey ? { serverKey } : {}),
        ...(tlsStaticKey && tlsMode === 'auth' ? { tlsAuthKey: tlsStaticKey } : {}),
        ...(tlsStaticKey && tlsMode !== 'auth' ? { tlsCryptKey: tlsStaticKey } : {}),
        clientToClient: isXmlFlagSet(s.client2client),
        duplicateCn: isXmlFlagSet(s.duplicate_cn),
        cso: [],
        description: String(s.description || '').slice(0, 255),
      });
    }
    if (servers.length > 0) {
      openvpn = { enabled: true, servers };
      const missingPkiCount = servers.filter((sv) => !sv.caCert || !sv.serverCert || !sv.serverKey).length;
      if (missingPkiCount > 0) {
        warnings.push(
          `Imported ${servers.length} OpenVPN server definition(s); ${missingPkiCount} server(s) are missing CA/server PKI certificates and must be migrated manually.`,
        );
      }
    }
  }

  // 10. DynDNS (OPNsense MVC DynDNS)
  let ddns: DdnsConfig | undefined;
  const ddnsSection = root.OPNsense?.DynDNS;
  const ddnsGeneralEnabled =
    ddnsSection?.general?.enabled === undefined ? true : isXmlEnableActive(ddnsSection.general.enabled);
  const ddnsAccounts = asArray(ddnsSection?.accounts?.account).filter(
    (a) => a && isXmlEnableActive(a.enabled),
  );
  if (ddnsAccounts.length > 0) {
    const entries: DdnsEntry[] = [];
    for (const acc of ddnsAccounts) {
      let svc = String(acc.service || 'custom').trim().toLowerCase();
      const serverLower = String(acc.server || '').trim().toLowerCase();
      if (svc === 'custom' && serverLower.includes('dedyn.io')) {
        svc = 'desec';
      }
      const knownProviders = new Set(['cloudflare', 'route53', 'duckdns', 'desec', 'linode', 'freemyip']);
      const isKnown = knownProviders.has(svc);
      const provider = (isKnown ? svc : 'custom') as DdnsEntry['provider'];
      const hostList = String(acc.hostnames || '')
        .split(/[\s,]+/)
        .map((h) => h.trim())
        .filter((h) => /^[a-zA-Z0-9_.-]+$/.test(h));
      const rawCheckInterval = acc.checkip_timeout ? Number.parseInt(String(acc.checkip_timeout), 10) : 300;
      const checkIntervalSeconds = Number.isInteger(rawCheckInterval)
        ? Math.max(60, Math.min(86400, rawCheckInterval))
        : 300;
      for (const host of hostList) {
        if (!isKnown) {
          warnings.push(
            `DynDNS account for "${host}" uses unsupported provider "${svc}"; imported as provider "custom" with enabled: false until customUpdateUrl is supplied.`,
          );
        }
        entries.push({
          provider,
          hostname: host,
          ...(acc.zone ? { zone: String(acc.zone).trim() } : {}),
          interface: String(acc.interface || 'wan').trim().toLowerCase(),
          ipVersion: isXmlEnableActive(acc.dynipv6host) ? 'dual' : 'ipv4',
          ...(acc.password ? { apiToken: String(acc.password).trim() } : {}),
          checkIntervalSeconds,
          proxied: false,
          enabled: ddnsGeneralEnabled && isKnown,
        });
      }
    }
    if (entries.length > 0) {
      ddns = { enabled: ddnsGeneralEnabled && entries.some((e) => e.enabled), entries };
    }
  }

  // 11. ACME Client & Certificates (<ca> + <cert> + OPNsense MVC AcmeClient)
  const xmlCasByRefId = new Map<string, { refid: string; descr: string; caref: string; certPem: string }>();
  for (const ca of asArray(root.ca)) {
    const refid = String(ca?.refid || '').trim();
    if (!refid) continue;
    const certPem = decodeXmlBase64Pem(ca.crt);
    xmlCasByRefId.set(refid, {
      refid,
      descr: String(ca.descr || '').trim(),
      caref: String(ca.caref || '').trim(),
      certPem,
    });
  }
  const resolveXmlCaChainPem = (startCaref: string): string => {
    const parts: string[] = [];
    const seen = new Set<string>();
    let cur = startCaref.trim();
    while (cur && !seen.has(cur) && seen.size < 8) {
      seen.add(cur);
      const caEntry = xmlCasByRefId.get(cur);
      if (!caEntry) break;
      if (caEntry.certPem) parts.push(caEntry.certPem);
      cur = caEntry.caref;
    }
    return parts.join('\n');
  };
  const xmlCertsByRefId = new Map<
    string,
    { refid: string; descr: string; certPem: string; keyPem: string; caPem: string }
  >();
  for (const c of asArray(root.cert)) {
    const refid = String(c?.refid || '').trim();
    if (!refid) continue;
    const certPem = decodeXmlBase64Pem(c.crt);
    if (!certPem) continue;
    xmlCertsByRefId.set(refid, {
      refid,
      descr: String(c.descr || '').trim(),
      certPem,
      keyPem: decodeXmlBase64Pem(c.prv),
      caPem: resolveXmlCaChainPem(String(c.caref || '')),
    });
  }

  let acme: AcmeConfig | undefined;
  const importedCertificates: ImportedTlsCertificate[] = [];
  const importedCertNames = new Set<string>();
  const certRefIdToName = new Map<string, string>();
  const registerImportedCert = (name: string, certPem: string, keyPem?: string, caPem?: string) => {
    if (!name || !certPem || importedCertNames.has(name)) return;
    importedCertNames.add(name);
    importedCertificates.push({
      name,
      certPem,
      ...(keyPem ? { keyPem } : {}),
      ...(caPem ? { caPem } : {}),
    });
  };

  const acmeSection = root.OPNsense?.AcmeClient;
  const DOMAIN_RE = /^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const acmeSettingsEnabled =
    acmeSection?.settings?.enabled === undefined
      ? undefined
      : isXmlEnableActive(acmeSection.settings.enabled);
  const parsedChallengePort = acmeSection?.settings?.challengePort
    ? Number.parseInt(String(acmeSection.settings.challengePort).trim(), 10)
    : 43580;
  const http01ListenPort =
    Number.isInteger(parsedChallengePort) && parsedChallengePort >= 1 && parsedChallengePort <= 65535
      ? parsedChallengePort
      : 43580;

  if (acmeSection && (acmeSettingsEnabled === true || acmeSection.certificates?.certificate || acmeSection.accounts?.account)) {
    const validationsByUuid = new Map<string, any>();
    for (const v of asArray(acmeSection.validations?.validation)) {
      if (v?.['@_uuid']) validationsByUuid.set(String(v['@_uuid']), v);
    }

    const accounts: AcmeAccount[] = [];
    const accountNameByUuid = new Map<string, string>();
    for (const a of asArray(acmeSection.accounts?.account)) {
      if (!a || !isXmlEnableActive(a.enabled)) continue;
      const email = String(a.email || '').trim();
      const name = String(a.name || '').trim();
      if (!name || !EMAIL_RE.test(email)) continue;
      if (a['@_uuid']) accountNameByUuid.set(String(a['@_uuid']).trim(), name);
      const caType = String(a.ca || 'letsencrypt').toLowerCase();
      let caDirectoryUrl = 'https://acme-v02.api.letsencrypt.org/directory';
      if (caType === 'letsencrypt_test') {
        caDirectoryUrl = 'https://acme-staging-v02.api.letsencrypt.org/directory';
      } else if (caType === 'zerossl') {
        caDirectoryUrl = 'https://acme.zerossl.com/v2/DV90';
      } else if (caType === 'buypass') {
        caDirectoryUrl = 'https://api.buypass.com/acme/directory';
      } else if (caType === 'custom' && a.custom_ca) {
        caDirectoryUrl = String(a.custom_ca).trim();
      }
      accounts.push({
        name,
        email,
        caDirectoryUrl,
        ...(a.eab_kid ? { eabKid: String(a.eab_kid).trim() } : {}),
        ...(a.eab_hmac ? { eabHmacKey: String(a.eab_hmac).trim() } : {}),
        enabled: true,
      });
    }

    const certificates: AcmeCertificate[] = [];
    for (const c of asArray(acmeSection.certificates?.certificate)) {
      if (!c || !isXmlEnableActive(c.enabled)) continue;
      const domainName = String(c.name || '').trim();
      if (!DOMAIN_RE.test(domainName)) continue;
      const safeCertName = domainName.replace(/[^a-zA-Z0-9_.-]/g, '_');
      const altNames = String(c.altNames || '')
        .split(',')
        .map((x) => x.trim())
        .filter((x) => DOMAIN_RE.test(x) && x !== domainName);
      const valMethod = validationsByUuid.get(String(c.validationMethod || ''));
      const methodRaw = String(valMethod?.method || 'http01').toLowerCase();
      const challengeType: AcmeCertificate['challengeType'] = methodRaw.includes('dns') ? 'dns-01' : 'http-01';
      const renewInterval = c.renewInterval ? Number.parseInt(String(c.renewInterval), 10) : 30;
      const mappedAccount = c.account ? accountNameByUuid.get(String(c.account).trim()) : undefined;
      const certRefId = c.certRefId ? String(c.certRefId).trim() : '';
      if (certRefId) {
        certRefIdToName.set(certRefId, safeCertName);
        const xmlCert = xmlCertsByRefId.get(certRefId);
        if (xmlCert) {
          registerImportedCert(safeCertName, xmlCert.certPem, xmlCert.keyPem, xmlCert.caPem);
        }
      }
      const dnsProvider =
        challengeType === 'dns-01' && valMethod?.dns_service
          ? String(valMethod.dns_service).replace(/^dns_/, '').replace(/[^a-zA-Z0-9_-]/g, '_')
          : undefined;
      let dnsApiToken: string | undefined;
      let dnsZoneDomain: string | undefined;
      if (challengeType === 'dns-01' && dnsProvider) {
        const dpLower = dnsProvider.toLowerCase();
        if ((dpLower === 'cf' || dpLower === 'cloudflare') && valMethod?.dns_cf_token) {
          dnsApiToken = String(valMethod.dns_cf_token).trim();
        } else if (dpLower === 'desec') {
          if (valMethod?.dns_desec_token) dnsApiToken = String(valMethod.dns_desec_token).trim();
          if (valMethod?.dns_desec_name) dnsZoneDomain = String(valMethod.dns_desec_name).trim();
        }
      }
      certificates.push({
        name: safeCertName,
        domain: domainName,
        altNames,
        challengeType,
        ...(dnsProvider ? { dnsProvider } : {}),
        ...(dnsApiToken ? { dnsApiToken } : {}),
        ...(dnsZoneDomain ? { dnsZoneDomain } : {}),
        ...(mappedAccount ? { accountName: mappedAccount } : {}),
        autoRenew: c.autoRenewal === undefined ? true : isXmlEnableActive(c.autoRenewal),
        renewDaysBeforeExpiry: Number.isInteger(renewInterval) && renewInterval > 0 ? renewInterval : 30,
        deployServices: ['haproxy'],
        status: String(c.statusCode || '') === '200' ? 'valid' : 'pending',
      });
    }

    if (accounts.length > 0 || certificates.length > 0) {
      acme = {
        enabled: acmeSettingsEnabled ?? certificates.length > 0,
        http01ListenPort,
        accounts,
        certificates,
        importedCertificates,
        internalCAs: [],
      };
    }
  }

  // 12. HAProxy (OPNsense MVC HAProxy)
  let haproxy: HaProxyPluginConfig | undefined;
  const hapSection = root.OPNsense?.HAProxy;
  if (hapSection && isXmlEnableActive(hapSection.general?.enabled)) {
    const hapUsersByUuid = new Map<string, { username: string; password: string }>();
    for (const u of asArray(hapSection.users?.user)) {
      if (!u?.['@_uuid'] || !isXmlEnableActive(u.enabled)) continue;
      const username = String(u.name || '').trim();
      const password = String(u.password || '').trim();
      if (username && password) {
        hapUsersByUuid.set(String(u['@_uuid']), { username, password });
      }
    }

    const hapGroupsByUuid = new Map<string, Array<{ username: string; password: string }>>();
    for (const g of asArray(hapSection.groups?.group)) {
      if (!g?.['@_uuid'] || !isXmlEnableActive(g.enabled)) continue;
      const members = String(g.members || '')
        .split(',')
        .map((id) => hapUsersByUuid.get(id.trim()))
        .filter((u): u is { username: string; password: string } => Boolean(u));
      hapGroupsByUuid.set(String(g['@_uuid']), members);
    }

    const hapServersByUuid = new Map<string, HaProxyBackendServer>();
    for (const s of asArray(hapSection.servers?.server)) {
      if (!s?.['@_uuid'] || !isXmlEnableActive(s.enabled)) continue;
      const name = sanitizeSafeIdentifier(String(s.name || 'srv').trim()) || 'srv';
      const address = String(s.address || '').trim();
      if (!address) continue;
      const isSsl = isXmlEnableActive(s.ssl);
      const rawPort = Number.parseInt(String(s.port || ''), 10);
      const port = Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : isSsl ? 443 : 80;
      if (!Number.isInteger(rawPort)) {
        warnings.push(`HAProxy server "${name}" (${address}) had no port set; defaulted to ${port}.`);
      }
      hapServersByUuid.set(String(s['@_uuid']), {
        name,
        address,
        port,
        check: false,
        ...(isSsl ? { ssl: true, sslVerify: isXmlEnableActive(s.sslVerify) ? 'required' : 'none' } : {}),
      });
    }

    const hapAclsByUuid = new Map<string, any>();
    for (const a of asArray(hapSection.acls?.acl)) {
      if (a?.['@_uuid']) hapAclsByUuid.set(String(a['@_uuid']), a);
    }

    const hapActionsByUuid = new Map<string, any>();
    for (const a of asArray(hapSection.actions?.action)) {
      if (a?.['@_uuid']) hapActionsByUuid.set(String(a['@_uuid']), a);
    }

    const rawBackends = asArray(hapSection.backends?.backend);
    const beNameByUuid = new Map<string, string>();
    const beRedirectFlagBySafeName = new Map<string, boolean>();
    const beBySafeName = new Map<string, HaProxyBackend>();

    for (const b of rawBackends) {
      if (!b?.['@_uuid'] || !isXmlEnableActive(b.enabled)) continue;
      const safeName = sanitizeSafeIdentifier(String(b.name || '').trim());
      if (!safeName) continue;
      beNameByUuid.set(String(b['@_uuid']), safeName);

      const servers = String(b.linkedServers || '')
        .split(',')
        .map((id) => hapServersByUuid.get(id.trim()))
        .filter((s): s is HaProxyBackendServer => Boolean(s));
      const beDescr = String(b.description || '').toLowerCase();
      const isHttpsEnforcer =
        (safeName.toLowerCase().includes('enforcer') || beDescr.includes('enforce https')) &&
        servers.some((srv) => srv.port === 6080);
      beRedirectFlagBySafeName.set(safeName, isHttpsEnforcer);

      const basicAuthUsers: Array<{ username: string; password: string }> = [];
      if (isXmlEnableActive(b.basicAuthEnabled)) {
        const seenUsernames = new Set<string>();
        for (const uid of String(b.basicAuthUsers || '').split(',')) {
          const u = hapUsersByUuid.get(uid.trim());
          if (u && !seenUsernames.has(u.username)) {
            seenUsernames.add(u.username);
            basicAuthUsers.push(u);
          }
        }
        for (const gid of String(b.basicAuthGroups || '').split(',')) {
          for (const u of hapGroupsByUuid.get(gid.trim()) ?? []) {
            if (!seenUsernames.has(u.username)) {
              seenUsernames.add(u.username);
              basicAuthUsers.push(u);
            }
          }
        }
      }

      const algoRaw = String(b.algorithm || 'roundrobin').toLowerCase();
      const balance: HaProxyBackend['balance'] =
        algoRaw === 'leastconn' ? 'leastconn' : algoRaw === 'source' ? 'source' : 'roundrobin';
      const mode: HaProxyBackend['mode'] = String(b.mode || 'http').toLowerCase() === 'tcp' ? 'tcp' : 'http';

      beBySafeName.set(safeName, {
        name: safeName,
        mode,
        balance,
        ...(basicAuthUsers.length > 0 ? { basicAuthUsers } : {}),
        servers,
      });
    }

    const frontends: HaProxyFrontend[] = [];
    const referencedBackends = new Set<string>();
    const primaryCertName = acme?.certificates?.[0]?.name;
    const RESERVED_CERT_NAMES = new Set(['ca', 'hub', 'release-signing', 'release_signing']);

    const resolveXmlCertRefName = (refId: string): string | undefined => {
      const cleanRef = refId.trim();
      if (!cleanRef) return undefined;
      const mapped = certRefIdToName.get(cleanRef);
      if (mapped) return mapped;
      const xmlCert = xmlCertsByRefId.get(cleanRef);
      if (!xmlCert) return undefined;
      const cleanedDescr = xmlCert.descr.replace(/\s*\(ACME Client\)\s*$/i, '').trim() || cleanRef;
      let candidate = cleanedDescr.replace(/[^a-zA-Z0-9_.-]/g, '_');
      if (!candidate || RESERVED_CERT_NAMES.has(candidate.toLowerCase())) {
        candidate = `cert_${cleanRef.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
      }
      certRefIdToName.set(cleanRef, candidate);
      registerImportedCert(candidate, xmlCert.certPem, xmlCert.keyPem, xmlCert.caPem);
      return candidate;
    };

    for (const fe of asArray(hapSection.frontends?.frontend)) {
      if (!fe || !isXmlEnableActive(fe.enabled)) continue;
      const feName = sanitizeSafeIdentifier(String(fe.name || 'fe').trim()) || 'fe';
      const bindFirst = String(fe.bind || '0.0.0.0:80').split(/[\s,]+/)[0] || '0.0.0.0:80';
      const portMatch = bindFirst.match(/:(\d+)$/);
      const bindPort = portMatch ? Number.parseInt(portMatch[1]!, 10) : 80;
      if (bindPort < 1 || bindPort > 65535) continue;

      const defaultBackend = beNameByUuid.get(String(fe.defaultBackend || '').trim()) || '';
      if (!defaultBackend) continue;
      referencedBackends.add(defaultBackend);

      const isSsl = isXmlEnableActive(fe.ssl_enabled);
      const hostRules: HaProxyHostRule[] = [];
      const pathRules: HaProxyPathRule[] = [];
      const aclGroups: Array<{
        backend: string;
        operator: 'and' | 'or';
        acls: Array<{ expression: 'hdr' | 'hdr_sub' | 'path_beg' | 'path'; value: string; negate?: boolean }>;
      }> = [];
      const skippedActions: string[] = [];

      for (const actId of String(fe.linkedActions || '').split(',').map((s) => s.trim()).filter(Boolean)) {
        const act = hapActionsByUuid.get(actId);
        if (!act || !isXmlEnableActive(act.enabled)) continue;
        if (String(act.type || '') !== 'use_backend') {
          skippedActions.push(String(act.name || actId));
          continue;
        }
        const targetBe = beNameByUuid.get(String(act.use_backend || '').trim());
        if (!targetBe) continue;
        const aclIds = String(act.linkedAcls || '').split(',').map((s) => s.trim()).filter(Boolean);
        if (aclIds.length === 0) {
          skippedActions.push(String(act.name || actId));
          continue;
        }
        const parsedAcls: Array<{ expression: 'hdr' | 'hdr_sub' | 'path_beg' | 'path'; value: string; negate?: boolean }> = [];
        let unsupported = false;
        for (const aclId of aclIds) {
          const acl = hapAclsByUuid.get(aclId);
          if (!acl) {
            unsupported = true;
            break;
          }
          const expr = String(acl.expression || '');
          const negate = isXmlFlagSet(acl.negate);
          if (expr === 'hdr' && acl.hdr) {
            parsedAcls.push({ expression: 'hdr', value: String(acl.hdr).trim(), ...(negate ? { negate: true } : {}) });
          } else if (expr === 'hdr_sub' && acl.hdr_sub) {
            parsedAcls.push({ expression: 'hdr_sub', value: String(acl.hdr_sub).trim(), ...(negate ? { negate: true } : {}) });
          } else if (expr === 'path_beg' && acl.path_beg) {
            parsedAcls.push({ expression: 'path_beg', value: String(acl.path_beg).trim(), ...(negate ? { negate: true } : {}) });
          } else if (expr === 'path' && acl.path) {
            parsedAcls.push({ expression: 'path', value: String(acl.path).trim(), ...(negate ? { negate: true } : {}) });
          } else {
            unsupported = true;
            break;
          }
        }
        if (unsupported || parsedAcls.length === 0) {
          skippedActions.push(String(act.name || actId));
          continue;
        }
        if (parsedAcls.length === 1 && !parsedAcls[0]!.negate && parsedAcls[0]!.expression !== 'hdr_sub') {
          const single = parsedAcls[0]!;
          if (single.expression === 'hdr') {
            hostRules.push({ hostname: single.value, backend: targetBe });
          } else if (single.expression === 'path_beg') {
            pathRules.push({ matchType: 'beg', path: single.value, backend: targetBe });
          } else if (single.expression === 'path') {
            pathRules.push({ matchType: 'exact', path: single.value, backend: targetBe });
          }
        } else {
          const op = String(act.operator || 'or').trim().toLowerCase() === 'and' ? 'and' : 'or';
          aclGroups.push({ backend: targetBe, operator: op, acls: parsedAcls });
        }
        referencedBackends.add(targetBe);
      }

      if (skippedActions.length > 0) {
        warnings.push(
          `HAProxy frontend "${feName}" uses complex/unsupported ACL expressions skipped from auto-rules: ${skippedActions.join(', ')}. Review manually.`,
        );
      }

      let feCertNames: string[] = [];
      if (isSsl) {
        const orderedRefs: string[] = [];
        const defaultRef = String(fe.ssl_default_certificate || '').trim();
        if (defaultRef) orderedRefs.push(defaultRef);
        for (const r of String(fe.ssl_certificates || '').split(',')) {
          const t = r.trim();
          if (t && !orderedRefs.includes(t)) orderedRefs.push(t);
        }
        for (const refId of orderedRefs) {
          const resolved = resolveXmlCertRefName(refId);
          if (resolved && !feCertNames.includes(resolved)) feCertNames.push(resolved);
        }
        if (feCertNames.length === 0 && primaryCertName) {
          feCertNames = [primaryCertName];
        }
      }
      const fePrimaryCert = feCertNames[0];
      const shouldRedirectHttps = !isSsl && bindPort === 80 && Boolean(beRedirectFlagBySafeName.get(defaultBackend));

      frontends.push({
        name: feName,
        bindPort,
        ssl: isSsl,
        ...(isSsl && isXmlEnableActive(fe.ssl_hstsEnabled) ? { hsts: true } : {}),
        ...(shouldRedirectHttps ? { redirectHttpToHttps: true } : {}),
        defaultBackend,
        ...(fePrimaryCert ? { certName: fePrimaryCert } : {}),
        ...(feCertNames.length > 0 ? { certNames: feCertNames } : {}),
        ...(hostRules.length > 0 ? { hostRules } : {}),
        ...(pathRules.length > 0 ? { pathRules } : {}),
        ...(aclGroups.length > 0 ? { aclGroups } : {}),
        ...(isXmlEnableActive(fe.forwardFor) ? { sanitizeProxyHeaders: true } : {}),
      });
    }

    const backends = Array.from(beBySafeName.values()).filter(
      (b) => referencedBackends.has(b.name) || b.servers.length > 0,
    );

    if (frontends.length > 0 || backends.length > 0) {
      haproxy = {
        enabled: true,
        mode: 'http',
        frontends,
        backends,
      };
      if (frontends.some((f) => f.ssl && !f.certName)) {
        warnings.push(
          `HAProxy SSL frontend has no matching ACME/TLS certificate mapped; deploy PEM certificates under /etc/eluvixos/certs/<certName>.pem and set certName.`,
        );
      }
    }
  }

  if (importedCertificates.length > 0 && !acme) {
    acme = {
      enabled: false,
      http01ListenPort,
      accounts: [],
      certificates: [],
      importedCertificates,
      internalCAs: [],
    };
  }

  // Tier 2 OPNsense sections: CrowdSec, ClamAV, NetFlow, Syslog/NodeExporter, SNMP
  let crowdsec: DesiredState['crowdsec'];
  const csGeneral = root.OPNsense?.crowdsec?.general;
  if (csGeneral && (isXmlEnableActive(csGeneral.agent_enabled) || isXmlEnableActive(csGeneral.lapi_enabled) || isXmlEnableActive(csGeneral.firewall_bouncer_enabled))) {
    const lapiPort = Number.parseInt(String(csGeneral.lapi_listen_port || '8080'), 10);
    const port = Number.isInteger(lapiPort) && lapiPort >= 1 && lapiPort <= 65535 ? lapiPort : 8080;
    crowdsec = {
      enabled: isXmlEnableActive(csGeneral.agent_enabled) || isXmlEnableActive(csGeneral.firewall_bouncer_enabled),
      lapiUrl: `http://127.0.0.1:${port}`,
      remediationSetName: 'crowdsec-blacklists',
      action: 'drop',
      logBanned: true,
    };
  }

  let hostDefense: DesiredState['hostDefense'];
  const clamGeneral = root.OPNsense?.clamav?.general;
  if (clamGeneral && isXmlEnableActive(clamGeneral.enabled)) {
    hostDefense = HostMalwareDefenseConfigSchema.parse({
      enabled: true,
      clamavEnabled: true,
    });
  }

  let observability: DesiredState['observability'];
  const nfNode = root.OPNsense?.Netflow;
  const nfTargets = String(nfNode?.capture?.targets || '').split(/[\s,]+/).filter(Boolean);
  const nfFirstTarget = nfTargets[0] || '';
  const [nfHost, nfPortRaw] = nfFirstTarget.split(':');
  const nfPort = Number.parseInt(nfPortRaw || '2055', 10);
  const nfEnabled = Boolean(nfNode && (isXmlEnableActive(nfNode.collect?.enable) || nfTargets.length > 0));
  const nodeExp = root.OPNsense?.NodeExporter;
  const nodeExpEnabled = Boolean(nodeExp && isXmlEnableActive(nodeExp.enabled));
  const nodeExpPort = Number.parseInt(String(nodeExp?.listenport || '9100'), 10);
  if (nfEnabled || nodeExpEnabled) {
    observability = {
      metrics: {
        enabled: true,
        port: 9090,
        retentionDays: 30,
        scrapeIntervalSeconds: 10,
      },
      flowExport: {
        enabled: nfEnabled,
        version: String(nfNode?.capture?.version || '').includes('9') ? 'netflow9' : 'ipfix',
        ...(nfHost ? { collectorHost: nfHost } : {}),
        collectorPort: Number.isInteger(nfPort) && nfPort >= 1 && nfPort <= 65535 ? nfPort : 2055,
        interfaces: String(nfNode?.capture?.interfaces || '').split(',').map((s) => s.trim()).filter(Boolean),
      },
      alerting: { enabled: false, notifyOnFailover: true, notifyOnThreshold: true },
      clickhouse: { enabled: false, url: 'http://127.0.0.1:8123', database: 'axonwall', username: 'admin' },
      ebpfApm: {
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
      },
      ...(nodeExpEnabled ? {
        offload: ObservabilityOffloadSchema.parse({
          metrics: {
            exposeScrape: true,
            scrapeBind: String(nodeExp?.listenaddress || '127.0.0.1').trim() || '127.0.0.1',
            scrapePort: Number.isInteger(nodeExpPort) && nodeExpPort >= 1 && nodeExpPort <= 65535 ? nodeExpPort : 9100,
          },
        }),
      } : {}),
    };
  }

  let snmp: DesiredState['snmp'];
  const snmpdNode = root.snmpd;
  const netsnmpGen = root.OPNsense?.netsnmp?.general;
  if ((snmpdNode && isXmlEnableActive(snmpdNode.enable)) || (netsnmpGen && isXmlEnableActive(netsnmpGen.enabled))) {
    snmp = {
      enabled: true,
      listenPort: 161,
      version: 'v2c',
      community: snmpdNode?.rocommunity ? String(snmpdNode.rocommunity).trim() : 'public',
      sysLocation: String(snmpdNode?.syslocation || 'Axonwall').trim() || 'Axonwall',
      sysContact: String(snmpdNode?.syscontact || 'admin@axonwall.local').trim() || 'admin@axonwall.local',
      v3Users: [],
    };
  }

  // Phase B: Mail Gateway (Postfix/Rspamd), Caching Proxy (Squid), Netboot/PXE (TFTP), Reverse Proxy/WAF (Nginx)
  let mailGateway: DesiredState['mailGateway'];
  const postfixGen = root.OPNsense?.postfix?.general;
  if (postfixGen && isXmlEnableActive(postfixGen.enabled)) {
    // Parse through the schema so Phase 3 extension fields take
    // their contract defaults instead of being hand-filled here.
    mailGateway = MailGatewayConfigSchema.parse({
      enabled: true,
      backend: 'mail-gateway',
      myhostname: String(postfixGen.myhostname || hostname || 'mail.axonwall.local').trim(),
      mydomain: String(postfixGen.mydomain || domain || 'axonwall.local').trim(),
      relayDomains: [],
      mynetworks: String(postfixGen.mynetworks || '127.0.0.0/8').split(/[\s,]+/).filter(Boolean),
      rspamdEnabled: isXmlEnableActive(root.OPNsense?.Rspamd?.general?.enabled),
      smtpPort: 25,
    });
  }

  let cachingProxy: DesiredState['cachingProxy'];
  const squidGen = root.OPNsense?.proxy?.general;
  if (squidGen && isXmlEnableActive(squidGen.enabled)) {
    const squidPort = Number.parseInt(String(squidGen.forward?.port || '3128'), 10);
    cachingProxy = {
      enabled: true,
      listenPort: Number.isInteger(squidPort) && squidPort >= 1 && squidPort <= 65535 ? squidPort : 3128,
      transparent: isXmlEnableActive(squidGen.forward?.sslbump) || isXmlEnableActive(squidGen.forward?.transparentMode),
      allowedSubnets: ['10.0.0.0/8', '192.168.0.0/16'],
      cacheSizeMb: 1024,
    };
  }

  let netbootPxe: DesiredState['netbootPxe'];
  const tftpGen = root.OPNsense?.tftp?.general;
  if (tftpGen && isXmlEnableActive(tftpGen.enabled)) {
    netbootPxe = {
      enabled: true,
      tftpPort: 69,
      rootDir: '/srv/tftp',
      listenInterface: 'lan',
    };
  }

  let reverseProxyWaf: DesiredState['reverseProxyWaf'];
  const nginxGen = root.OPNsense?.Nginx?.general;
  if (nginxGen && isXmlEnableActive(nginxGen.enabled)) {
    reverseProxyWaf = {
      enabled: true,
      upstreams: [],
    };
  }

  const state: DesiredState = {
    version: 1,
    system: {
      hostname,
      domain,
      dnsServers: dnsServers.length > 0 ? dnsServers : ['1.1.1.1'],
      timezone: system.timezone || 'UTC',
      flowtableOffload: true,
      antiLockout: {
        enabled: true,
        interface: 'lan',
        ports: [22, 80, 443, 3000],
      },
    },
    interfaces,
    aliases,
    rules,
    nat,
    gateways: [],
    gatewayGroups: [],
    vlans,
    bridges: [],
    bonds: [],
    virtualIps: [],
    vrfs: [],
    dhcp: {
      enabled: subnets.length > 0,
      subnets,
    },
    dns: {
      enabled: true,
      listenPort: 53,
      dnssec: true,
      dotEnabled,
      dotUpstreams,
      hostOverrides,
    },
    ...(ddns ? { ddns } : {}),
    ...(wireguard ? { wireguard } : {}),
    ...(openvpn ? { openvpn } : {}),
    ...(acme ? { acme } : {}),
    ...(haproxy ? { haproxy } : {}),
    ...(crowdsec ? { crowdsec } : {}),
    ...(hostDefense ? { hostDefense } : {}),
    ...(observability ? { observability } : {}),
    ...(snmp ? { snmp } : {}),
    ...(mailGateway ? { mailGateway } : {}),
    ...(cachingProxy ? { cachingProxy } : {}),
    ...(netbootPxe ? { netbootPxe } : {}),
    ...(reverseProxyWaf ? { reverseProxyWaf } : {}),
    routes: [],
  };

  return {
    success: true,
    vendor: 'opnsense',
    version: root['@_version'] || 'unknown',
    sourceFormat: 'OPNsense XML (config.xml)',
    interfacesCount: interfaces.length,
    vlansCount: vlans.length,
    aliasesCount: aliases.length,
    rulesCount: rules.length,
    natRulesCount: nat.length,
    dhcpSubnetsCount: subnets.length,
    dnsOverridesCount: hostOverrides.length,
    routesCount: 0,
    warnings,
    reviewItems,
    state,
  };
}
