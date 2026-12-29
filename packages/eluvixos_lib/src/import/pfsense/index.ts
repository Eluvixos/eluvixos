import { XMLParser } from 'fast-xml-parser';
import {
  HostMalwareDefenseConfigSchema,
  MailGatewayConfigSchema,
  NetFlowConfigSchema,
  ObservabilityConfigSchema,
  DesiredStateSchema,
  SuricataConfigSchema,
  type AcmeAccount,
  type AcmeCertificate,
  type AcmeConfig,
  type Alias,
  type Bond,
  type BondMode,
  type Bridge,
  type DdnsConfig,
  type DdnsEntry,
  type DesiredState,
  type DhcpSubnet,
  type DnsHostOverride,
  type FirewallRule,
  type Gateway,
  type GatewayGroup,
  type GatewayGroupMember,
  type HaProxyBackend,
  type HaProxyBackendServer,
  type HaProxyFrontend,
  type HaProxyPluginConfig,
  type Interface,
  type NatRule,
  type OpenVpnConfig,
  type OpenVpnServer,
  type SnmpPluginConfig,
  type StaticRoute,
  type VirtualIp,
  type Vlan,
  type WireGuardConfig,
  type WireGuardInstance,
  type WireGuardPeer,
} from '../../schemas/index.js';
import { isValidCIDR, isValidIPv4, isValidIPv6 } from '../../util/index.js';
import type { ImportReport, ImportReviewItem } from '../types.js';
import { isXmlFlagSet, normalizeXmlPort, parseXmlEndpoint, toXmlArray } from '../shared/xml-helpers.js';

const DOMAIN_RE =
  /^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function sanitizeIdent(raw: unknown, fallback: string): string {
  const cleaned = String(raw ?? '')
    .trim()
    .replace(/[^a-zA-Z0-9_.-]/g, '_');
  return cleaned || fallback;
}

function parsePortInt(raw: unknown, fallback: number): number {
  const parsed = Number.parseInt(String(raw ?? '').trim(), 10);
  return Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535 ? parsed : fallback;
}

function parseBoundedInt(raw: unknown, min: number, max: number, fallback: number): number {
  const parsed = Number.parseInt(String(raw ?? '').trim(), 10);
  return Number.isInteger(parsed) && parsed >= min && parsed <= max ? parsed : fallback;
}

function extractCidrList(rawNode: unknown): string[] {
  if (!rawNode) return [];
  if (typeof rawNode === 'string' || typeof rawNode === 'number') {
    return String(rawNode)
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (typeof rawNode === 'object') {
    const rows = toXmlArray((rawNode as any).row);
    const out: string[] = [];
    for (const r of rows) {
      if (typeof r === 'string') {
        if (r.trim()) out.push(r.trim());
        continue;
      }
      const addr = String(r?.address ?? r?.ip ?? '').trim();
      if (!addr) continue;
      if (addr.includes('/')) {
        out.push(addr);
      } else if (r?.mask !== undefined && String(r.mask).trim() !== '') {
        out.push(`${addr}/${String(r.mask).trim()}`);
      } else {
        out.push(addr);
      }
    }
    return out;
  }
  return [];
}

function mapPfsenseBondMode(rawProto: unknown, warnings: string[], name: string): BondMode {
  const proto = String(rawProto ?? '').trim().toLowerCase();
  switch (proto) {
    case 'lacp':
      return '802.3ad';
    case 'failover':
      return 'active-backup';
    case 'loadbalance':
      return 'balance-xor';
    case 'roundrobin':
      return 'balance-rr';
    case 'none':
    case '':
      return 'active-backup';
    default:
      warnings.push(`pfSense LAGG "${name}" uses unrecognized mode "${proto}"; mapped to "active-backup".`);
      return 'active-backup';
  }
}

function mapPfsenseGwTrigger(rawTrigger: unknown): GatewayGroup['trigger'] {
  const t = String(rawTrigger ?? 'down').trim().toLowerCase();
  if (t === 'downlosslatency') return 'both';
  if (t === 'downloss' || t === 'loss') return 'loss';
  if (t === 'downlatency' || t === 'latency') return 'latency';
  return 'down';
}

function mapPfsenseDdnsProvider(rawType: unknown): { provider: DdnsEntry['provider']; isKnown: boolean; isV6: boolean } {
  const raw = String(rawType ?? '').trim().toLowerCase();
  const isV6 = raw.endsWith('-v6') || raw.endsWith('v6');
  const base = raw.replace(/-?v6$/, '');
  const knownProviders = new Set<DdnsEntry['provider']>([
    'cloudflare',
    'route53',
    'duckdns',
    'desec',
    'linode',
    'freemyip',
  ]);
  if (knownProviders.has(base as DdnsEntry['provider'])) {
    return { provider: base as DdnsEntry['provider'], isKnown: true, isV6 };
  }
  return { provider: 'custom', isKnown: false, isV6 };
}

function mapPfsenseAcmeDirectory(rawServer: unknown): string {
  const key = String(rawServer ?? '').trim().toLowerCase();
  if (key.includes('staging') || key.includes('test')) {
    return 'https://acme-staging-v02.api.letsencrypt.org/directory';
  }
  if (key.includes('zerossl')) {
    return 'https://acme.zerossl.com/v2/DV90';
  }
  if (key.includes('buypass')) {
    return 'https://api.buypass.com/acme/directory';
  }
  return 'https://acme-v02.api.letsencrypt.org/directory';
}

function mapNetflowVersion(raw: unknown): 'ipfix' | 'netflow9' | 'netflow5' {
  const v = String(raw ?? '').trim().toLowerCase();
  if (v === '5' || v === 'netflow5' || v === 'v5') return 'netflow5';
  if (v === '9' || v === 'netflow9' || v === 'v9') return 'netflow9';
  return 'ipfix';
}

function compileWireGuard(
  wgTunnels: any[],
  wgPeers: any[],
  warnings: string[],
): WireGuardConfig | undefined {
  if (wgTunnels.length === 0 && wgPeers.length === 0) return undefined;

  const parsePeer = (p: any, idx: number): WireGuardPeer | undefined => {
    const pubKey = String(p?.publickey ?? p?.pubkey ?? '').trim();
    const peerName = String(p?.descr || p?.name || `peer_${idx + 1}`).trim() || `peer_${idx + 1}`;
    if (pubKey.length < 32) {
      warnings.push(`WireGuard peer "${peerName}" skipped: public key missing or shorter than 32 characters.`);
      return undefined;
    }
    const allowedIps = extractCidrList(p?.allowedips);
    if (allowedIps.length === 0) {
      warnings.push(
        `WireGuard peer "${peerName}" has no allowed IPs in pfSense config; imported with allowedIps: [] (no wildcard default) — set explicit allowed IPs before enabling.`,
      );
    }
    const rawEndpoint = String(p?.endpoint ?? '').trim();
    const rawPort = String(p?.port ?? '').trim();
    let endpoint: string | undefined;
    if (rawEndpoint) {
      if (/:\d+$/.test(rawEndpoint)) {
        endpoint = rawEndpoint;
      } else if (rawPort) {
        const portNum = parsePortInt(rawPort, 51820);
        const cleanHost = rawEndpoint.replace(/^\[|\]$/g, '');
        endpoint = isValidIPv6(cleanHost) ? `[${cleanHost}]:${portNum}` : `${rawEndpoint}:${portNum}`;
      }
    }
    const keepalive = parseBoundedInt(p?.persistentkeepalive ?? p?.keepalive, 0, 3600, 25);
    // Security: omit <presharedkey> so raw PSKs are never persisted in DesiredState or reports.
    return {
      name: peerName,
      publicKey: pubKey,
      allowedIps,
      ...(endpoint ? { endpoint } : {}),
      persistentKeepalive: keepalive,
      enabled: false,
    };
  };

  const peersByTunnel = new Map<string, WireGuardPeer[]>();
  const unassignedPeers: WireGuardPeer[] = [];
  wgPeers.forEach((p, idx) => {
    const parsedPeer = parsePeer(p, idx);
    if (!parsedPeer) return;
    const tunRef = String(p?.tun ?? '').trim().toLowerCase();
    if (tunRef) {
      const bucket = peersByTunnel.get(tunRef) ?? [];
      bucket.push(parsedPeer);
      peersByTunnel.set(tunRef, bucket);
    } else {
      unassignedPeers.push(parsedPeer);
    }
  });

  if (wgTunnels.length === 0) {
    if (unassignedPeers.length === 0 && peersByTunnel.size === 0) return undefined;
    const allPeers = [...unassignedPeers, ...Array.from(peersByTunnel.values()).flat()];
    return {
      enabled: false,
      listenPort: 51820,
      address: '10.10.0.1/24',
      peers: allPeers,
    };
  }

  const parseTunnelMeta = (t: any, idx: number) => {
    const tunName = String(t?.name || `tun_wg${idx}`).trim();
    const addresses = extractCidrList(t?.addresses ?? t?.address ?? t?.tunneladdress);
    const primaryAddr =
      addresses.find((a) => isValidIPv4(a.split('/')[0] || '')) || addresses[0] || '10.10.0.1/24';
    const listenPort = parsePortInt(t?.listenport, 51820);
    const mtuRaw = t?.mtu !== undefined && String(t.mtu).trim() !== '' ? Number.parseInt(String(t.mtu), 10) : NaN;
    const mtu = Number.isInteger(mtuRaw) && mtuRaw >= 576 && mtuRaw <= 9000 ? mtuRaw : undefined;
    const matched = peersByTunnel.get(tunName.toLowerCase()) ?? [];
    peersByTunnel.delete(tunName.toLowerCase());
    return { tunName, primaryAddr, listenPort, mtu, peers: idx === 0 ? [...matched, ...unassignedPeers] : matched };
  };

  const primary = parseTunnelMeta(wgTunnels[0], 0);
  const additionalInstances: WireGuardInstance[] = [];
  for (let i = 1; i < wgTunnels.length && i <= 99; i += 1) {
    const meta = parseTunnelMeta(wgTunnels[i], i);
    // Security: omit <privatekey> so cleartext keys are never emitted.
    additionalInstances.push({
      name: `wg${i}`,
      ...(meta.tunName ? { description: meta.tunName } : {}),
      enabled: false,
      listenPort: meta.listenPort,
      address: meta.primaryAddr,
      ...(meta.mtu ? { mtu: meta.mtu } : {}),
      tableOff: false,
      role: 'server',
      peers: meta.peers,
    });
  }

  if (wgTunnels.length > 100) {
    warnings.push(
      `pfSense config has ${wgTunnels.length} WireGuard tunnels; only the first 100 (wg0-wg99) were imported, ${wgTunnels.length - 100} dropped.`,
    );
  }
  if (peersByTunnel.size > 0) {
    const unmatched = Array.from(peersByTunnel.entries())
      .map(([tun, peers]) => `${tun} (${peers.map((peer) => peer.name).join(', ')})`)
      .join('; ');
    warnings.push(`WireGuard peer(s) reference unmatched tunnel name(s) and were dropped: ${unmatched}.`);
  }

  // Security: omit <privatekey>; operator must re-bind private key via secrets store before enabling.
  return {
    enabled: false,
    listenPort: primary.listenPort,
    address: primary.primaryAddr,
    ...(primary.mtu ? { mtu: primary.mtu } : {}),
    peers: primary.peers,
    ...(additionalInstances.length > 0 ? { additionalInstances } : {}),
  };
}

function compileOpenVpn(ovpnServers: any[]): OpenVpnConfig | undefined {
  if (ovpnServers.length === 0) return undefined;
  const usedNames = new Set<string>();
  const servers: OpenVpnServer[] = ovpnServers.map((s, idx) => {
    const vpnId = sanitizeIdent(s?.vpnid || idx + 1, String(idx + 1)).replace(/\./g, '_');
    let name = sanitizeIdent(s?.description || `ovpn_server_${vpnId}`, `ovpn_server_${vpnId}`).slice(0, 64);
    const dedupKey = () => name.replace(/[^a-zA-Z0-9_-]/g, '_');
    if (usedNames.has(dedupKey())) {
      name = `${name.slice(0, 56)}_${idx + 1}`;
    }
    usedNames.add(dedupKey());

    const rawProto = String(s?.protocol || 'UDP4').trim().toLowerCase();
    const protocol: OpenVpnServer['protocol'] = rawProto.startsWith('tcp') ? 'tcp' : 'udp';
    const port = parsePortInt(s?.local_port, 1194);
    const rawTunnel = String(s?.tunnel_network || '').trim();
    const tunnelNetwork = rawTunnel && isValidCIDR(rawTunnel) ? rawTunnel : '10.8.0.0/24';
    const localNetwork = String(s?.local_network || '').trim() || undefined;
    const deviceType: OpenVpnServer['deviceType'] =
      String(s?.dev_mode || 'tun').trim().toLowerCase() === 'tap' ? 'tap' : 'tun';
    const devName = `ovpns${vpnId}`.replace(/[^a-zA-Z0-9_-]/g, '_');

    // Security: omit CA/cert/key/TLS static keys; require secret/PKI re-binding before enabling.
    return {
      name,
      enabled: false,
      protocol,
      port,
      deviceType,
      devName,
      dcoEnabled: false,
      tunnelNetwork,
      ...(localNetwork ? { localNetwork } : {}),
      cipher: String(s?.crypto || 'AES-256-GCM').trim() || 'AES-256-GCM',
      authDigest: String(s?.digest || 'SHA256').trim() || 'SHA256',
      clientToClient: isXmlFlagSet(s?.client2client),
      duplicateCn: isXmlFlagSet(s?.duplicate_cn),
      cso: [],
      description: String(s?.description || '').slice(0, 255),
    };
  });

  return { enabled: false, servers };
}

function compileDdns(dyndnsEntries: any[], warnings: string[]): DdnsConfig | undefined {
  if (dyndnsEntries.length === 0) return undefined;
  const entries: DdnsEntry[] = [];
  for (let idx = 0; idx < dyndnsEntries.length; idx += 1) {
    const d = dyndnsEntries[idx];
    const hostPart = String(d?.host || '').trim();
    const domainPart = String(d?.domainname || '').trim();
    const rawHost =
      hostPart && domainPart
        ? `${hostPart}.${domainPart}`
        : hostPart || domainPart || `record-${idx + 1}.invalid`;
    const cleanHost = rawHost.replace(/[^a-zA-Z0-9_.-]/g, '').replace(/^\.+/, '') || `record-${idx + 1}.invalid`;
    const { provider, isKnown, isV6 } = mapPfsenseDdnsProvider(d?.type);
    if (!isKnown) {
      warnings.push(
        `pfSense DynDNS entry "${cleanHost}" uses unrecognized provider "${String(d?.type ?? '').trim() || 'missing'}"; imported as provider "custom" (disabled) — verify the provider before enabling.`,
      );
    }
    // Security: omit <password>, API tokens, and <username> credentials.
    entries.push({
      provider,
      hostname: cleanHost,
      interface: String(d?.interface || 'wan').trim().toLowerCase() || 'wan',
      ipVersion: isV6 ? 'ipv6' : 'ipv4',
      checkIntervalSeconds: parseBoundedInt(d?.ttl, 60, 86400, 300),
      proxied: false,
      enabled: false,
    });
  }
  return entries.length > 0 ? { enabled: false, entries } : undefined;
}

function compileAcme(
  acmeSection: any,
  cas: any[],
  certs: any[],
  acmeCerts: any[],
): AcmeConfig | undefined {
  const rawAccounts = toXmlArray(acmeSection?.accountkeys?.item);
  if (rawAccounts.length === 0 && acmeCerts.length === 0 && cas.length === 0 && certs.length === 0) {
    return undefined;
  }

  const accounts: AcmeAccount[] = [];
  const accountNames = new Set<string>();
  for (const acc of rawAccounts) {
    const email = String(acc?.email || '').trim();
    const name = String(acc?.name || '').trim();
    if (!name || !EMAIL_RE.test(email)) continue;
    accountNames.add(name);
    // Security: omit account private key / EAB HMAC secrets.
    accounts.push({
      name,
      email,
      caDirectoryUrl: mapPfsenseAcmeDirectory(acc?.acmeserver),
      enabled: false,
    });
  }

  const certificates: AcmeCertificate[] = [];
  for (let idx = 0; idx < acmeCerts.length; idx += 1) {
    const c = acmeCerts[idx];
    const domainItems = toXmlArray(c?.a_domainlist?.item);
    const validDomains = domainItems
      .map((item: any) => String(item?.name || '').trim())
      .filter((d: string) => DOMAIN_RE.test(d));
    const fallbackName = String(c?.domain || c?.name || '').trim();
    const primaryDomain = validDomains[0] || (DOMAIN_RE.test(fallbackName) ? fallbackName : '');
    if (!primaryDomain) continue;

    const altNames = validDomains.slice(1).filter((d) => d !== primaryDomain);
    const firstMethod = String(domainItems[0]?.method || c?.method || '').trim().toLowerCase();
    const challengeType: AcmeCertificate['challengeType'] = firstMethod.includes('dns') ? 'dns-01' : 'http-01';
    const dnsProvider =
      challengeType === 'dns-01' && firstMethod
        ? firstMethod.replace(/^dns_/, '').replace(/[^a-zA-Z0-9_-]/g, '_') || undefined
        : undefined;
    const certName = sanitizeIdent(c?.name || primaryDomain, `acme_cert_${idx + 1}`);
    const accountRef = String(c?.acmeaccount || '').trim();

    // Security: omit all DNS-01 API tokens/credentials.
    certificates.push({
      name: certName,
      domain: primaryDomain,
      altNames,
      challengeType,
      ...(dnsProvider ? { dnsProvider } : {}),
      ...(accountRef && accountNames.has(accountRef) ? { accountName: accountRef } : {}),
      autoRenew: true,
      renewDaysBeforeExpiry: parseBoundedInt(c?.renewafter, 1, 90, 30),
      deployServices: ['webgui'],
      status: 'pending',
    });
  }

  return {
    enabled: false,
    accounts,
    certificates,
    internalCAs: [],
  };
}

function compileHaProxy(haproxyFrontends: any[], haproxyPools: any[]): HaProxyPluginConfig | undefined {
  if (haproxyFrontends.length === 0 && haproxyPools.length === 0) return undefined;

  const backends: HaProxyBackend[] = [];
  for (let idx = 0; idx < haproxyPools.length; idx += 1) {
    const p = haproxyPools[idx];
    const name = sanitizeIdent(p?.name || `pool_${idx + 1}`, `pool_${idx + 1}`);
    const rawAlgo = String(p?.balance || 'roundrobin').trim().toLowerCase();
    const balance: HaProxyBackend['balance'] =
      rawAlgo === 'leastconn' ? 'leastconn' : rawAlgo === 'source' ? 'source' : 'roundrobin';
    const mode: HaProxyBackend['mode'] = String(p?.mode || 'http').trim().toLowerCase() === 'tcp' ? 'tcp' : 'http';
    const servers: HaProxyBackendServer[] = [];
    const rawServers = toXmlArray(p?.ha_servers?.item);
    for (let sIdx = 0; sIdx < rawServers.length; sIdx += 1) {
      const s = rawServers[sIdx];
      const address = String(s?.address || '').trim();
      if (!address) continue;
      const isSsl = isXmlFlagSet(s?.ssl);
      servers.push({
        name: sanitizeIdent(s?.name || `srv_${sIdx + 1}`, `srv_${sIdx + 1}`),
        address,
        port: parsePortInt(s?.port, isSsl ? 443 : 80),
        check: s?.checktype ? String(s.checktype).toLowerCase() !== 'none' : true,
        ...(isSsl ? { ssl: true } : {}),
      });
    }
    backends.push({ name, mode, balance, servers });
  }

  const defaultPoolFallback = backends[0]?.name || 'default';
  const frontends: HaProxyFrontend[] = haproxyFrontends.map((f, idx) => {
    const extAddrs = toXmlArray(f?.a_extaddr?.item);
    const firstExt = extAddrs[0];
    const isSsl =
      isXmlFlagSet(firstExt?.extaddr_ssl) ||
      isXmlFlagSet(f?.ssloffload) ||
      String(firstExt?.extaddr_port || f?.port || '') === '443';
    const bindPort = parsePortInt(firstExt?.extaddr_port ?? f?.port ?? f?.bind_port, isSsl ? 443 : 80);
    const defaultBackend = sanitizeIdent(f?.backend_serverpool || defaultPoolFallback, defaultPoolFallback);
    return {
      name: sanitizeIdent(f?.name || `fe_${idx + 1}`, `fe_${idx + 1}`),
      bindPort,
      ssl: isSsl,
      defaultBackend,
    };
  });

  return {
    enabled: false,
    mode: 'http',
    frontends,
    backends,
  };
}

export function importPfsenseConfig(xmlContent: string): ImportReport {
  const warnings: string[] = [];
  const reviewItems: ImportReviewItem[] = [];
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    parseTagValue: false,
    processEntities: false,
    isArray: (name) => {
      return [
        'alias',
        'rule',
        'staticmap',
        'hosts',
        'tag',
        'vlan',
        'route',
        'gateway_item',
        'dnsserver',
      ].includes(name);
    },
  });

  let parsed: any;
  try {
    parsed = parser.parse(xmlContent);
  } catch (err: any) {
    throw new Error(`Failed to parse pfSense XML configuration: ${err.message}`);
  }

  const root = parsed.pfsense;
  if (!root) {
    throw new Error('Unrecognized XML root. Expected <pfsense> root element.');
  }

  const version = typeof root.version === 'string' || typeof root.version === 'number'
    ? String(root.version)
    : root['@_version'] || '2.x';

  // System
  const system = root.system || {};
  const hostname = system.hostname || 'axonwall';
  const domain = system.domain || 'local';
  const timezone = system.timezone || 'UTC';
  const dnsServers: string[] = [];
  if (system.dnsserver) {
    const rawServers = Array.isArray(system.dnsserver) ? system.dnsserver : [system.dnsserver];
    for (const s of rawServers) {
      if (typeof s === 'string' && s.trim()) dnsServers.push(s.trim());
    }
  }

  // 1. Interfaces
  const interfaces: Interface[] = [];
  if (root.interfaces) {
    for (const [key, ifData] of Object.entries<any>(root.interfaces)) {
      if (typeof ifData !== 'object' || !ifData) continue;
      const device = ifData.if || key;
      const descr = ifData.descr || key.toUpperCase();
      let ip4 = '';
      if (ifData.ipaddr && ifData.ipaddr !== 'dhcp' && ifData.ipaddr !== 'none') {
        const subnet = ifData.subnet || '24';
        ip4 = `${ifData.ipaddr}/${subnet}`;
      }

      // In pfSense, presence of <enable> (even empty string or undefined in core WAN/LAN) denotes enabled
      const isEnabled = ifData.enable === undefined ? true : isXmlFlagSet(ifData.enable);

      let ip6 = '';
      if (ifData.ipaddrv6 && ifData.ipaddrv6 !== 'none' && ifData.ipaddrv6 !== 'track6') {
        const subnetv6 = ifData.subnetv6 || '64';
        ip6 = `${ifData.ipaddrv6}/${subnetv6}`;
      }

      interfaces.push({
        name: key.toLowerCase(),
        device,
        type: ifData.ipaddr === 'dhcp' ? 'dhcp' : 'static',
        enabled: isEnabled,
        description: descr,
        ipv4Address: ip4 || undefined,
        ipv4Gateway: ifData.gateway || undefined,
        ipv6Address: ip6 || undefined,
        mtu: ifData.mtu ? Number.parseInt(String(ifData.mtu), 10) : 1500,
        macAddress: ifData.spoofmac || undefined,
      });
    }
  }

  // 2. VLANs
  const vlans: Vlan[] = [];
  const rawVlanEntries = root.vlans?.vlan || root.vlans?.tag;
  if (rawVlanEntries) {
    const rawTags = Array.isArray(rawVlanEntries) ? rawVlanEntries : [rawVlanEntries];
    for (const t of rawTags) {
      if (!t.tag) continue;
      const tagNum = Number.parseInt(String(t.tag), 10);
      const parentIf = t.if || 'lan';
      const vlanIf = t.vlanif || `${parentIf}.${tagNum}`;
      vlans.push({
        tag: tagNum,
        parentInterface: parentIf,
        vlanInterface: vlanIf,
        priority: 0,
        description: t.descr || `VLAN ${tagNum}`,
      });
    }
  }

  // 3. Aliases
  const aliases: Alias[] = [];
  const aliasMap = new Map<string, string>();
  if (root.aliases?.alias) {
    const rawAliases = Array.isArray(root.aliases.alias) ? root.aliases.alias : [root.aliases.alias];
    for (const a of rawAliases) {
      if (!a.name) continue;
      const origName = String(a.name).trim();
      const safeName = origName.replace(/[^a-zA-Z0-9_]/g, '_');
      aliasMap.set(origName, safeName);
      aliasMap.set(safeName, safeName);

      let rawEntries: string[] = [];
      if (a.address !== undefined && a.address !== null && String(a.address).trim() !== '') {
        rawEntries = String(a.address).split(/[\s,]+/).filter(Boolean);
      } else if (a.content !== undefined && a.content !== null && String(a.content).trim() !== '') {
        rawEntries = String(a.content).split(/[\s,]+/).filter(Boolean);
      }

      let aliasType: 'host' | 'network' | 'port' | 'mac' | 'urltable' = 'host';
      const pType = String(a.type).toLowerCase();
      if (pType.includes('net')) aliasType = 'network';
      else if (pType.includes('port')) aliasType = 'port';
      else if (pType.includes('mac')) aliasType = 'mac';
      else if (pType.includes('url')) aliasType = 'urltable';

      aliases.push({
        name: safeName,
        type: aliasType,
        entries: aliasType === 'port' ? rawEntries.map((e) => e.replace(/:/g, '-')) : rawEntries,
        description: a.descr ? String(a.descr) : '',
        enabled: a.enabled !== '0' && a.enabled !== 0 && a.enabled !== 'no',
      });
    }
  }

  // 4. Firewall Filter Rules
  const rules: FirewallRule[] = [];
  if (root.filter?.rule) {
    const rawRules = Array.isArray(root.filter.rule) ? root.filter.rule : [root.filter.rule];
    let sortOrder = 10;
    for (const r of rawRules) {
      const rawType = String(r.type ?? '').trim().toLowerCase();
      if (rawType === 'match') {
        warnings.push(
          `Skipped non-terminal pfSense "match" rule${r.descr ? ` ("${r.descr}")` : ''}: queue/tag match rules do not pass or block traffic.`,
        );
        continue;
      }
      let action: 'pass' | 'block' | 'reject';
      let hasUnknownType = false;
      if (rawType === 'pass') {
        action = 'pass';
      } else if (rawType === 'block') {
        action = 'block';
      } else if (rawType === 'reject') {
        action = 'reject';
      } else {
        action = 'block';
        hasUnknownType = true;
      }

      let iface = r.interface ? String(r.interface).toLowerCase() : 'any';
      if (r.floating === 'yes' || r.floating === '1') {
        iface = 'any';
      }

      let proto: 'any' | 'tcp' | 'udp' | 'tcp_udp' | 'icmp' | 'esp' = 'any';
      const rawProto = String(r.protocol || 'any').toLowerCase();
      if (rawProto === 'tcp/udp' || rawProto === 'tcp_udp') proto = 'tcp_udp';
      else if (rawProto === 'tcp') proto = 'tcp';
      else if (rawProto === 'udp') proto = 'udp';
      else if (rawProto.includes('icmp')) proto = 'icmp';
      else if (rawProto === 'esp') proto = 'esp';

      // Source & destination parsing
      const parsedSrc = parseXmlEndpoint(r.source, aliasMap, 'any');
      const parsedDst = parseXmlEndpoint(r.destination, aliasMap, 'any');
      const src = parsedSrc.addr;
      const srcPort = parsedSrc.port;
      const negatedSrc = parsedSrc.negated;
      const dst = parsedDst.addr;
      const dstPort = parsedDst.port;
      const negatedDst = parsedDst.negated;

      const hasNegation = negatedSrc || negatedDst;
      const ruleIndex = rules.length;
      const baseDescr = r.descr ? String(r.descr) : '';
      const reviewPrefixes: string[] = [];
      if (hasUnknownType) reviewPrefixes.push(`Unknown rule type "${rawType || 'missing'}"`);
      if (hasNegation) reviewPrefixes.push('Negated match');
      const finalDescr =
        reviewPrefixes.length > 0 ? `[REVIEW: ${reviewPrefixes.join('; ')}] ${baseDescr}`.trim() : baseDescr;
      const isEnabled = hasNegation || hasUnknownType ? false : !isXmlFlagSet(r.disabled);

      if (hasUnknownType) {
        const matchSummary = `TYPE=${rawType || 'missing'} ${proto} from ${src} to ${dst}`;
        const explanation = `pfSense rule "${baseDescr || sortOrder}" has unrecognized or missing <type> "${rawType || 'missing'}" (${matchSummary}). Imported fail-closed with action: block and enabled: false.`;
        const suggestedResolution = `Verify the intended rule action (pass, block, or reject) in pfSense before enabling.`;
        warnings.push(explanation + ' ' + suggestedResolution);
        reviewItems.push({
          ruleId: String(r.tracker || `rule-${ruleIndex + 1}`),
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
        const explanation = `Rule "${baseDescr || sortOrder}" uses an inverted (NOT) ${reason === 'negated_both' ? 'source and destination' : reason === 'negated_source' ? 'source' : 'destination'} match (${matchSummary}). Imported with enabled: false so it cannot silently activate with inverted semantics.`;
        const suggestedResolution = `Split into an explicit preceding rule matching ${negatedSrc ? src : dst} with the opposite action, followed by a broader rule matching 'any', then enable the reviewed rules.`;
        warnings.push(explanation + ' ' + suggestedResolution);
        reviewItems.push({
          ruleId: String(r.tracker || `rule-${ruleIndex + 1}`),
          ruleIndex,
          reason,
          originalMatchSummary: matchSummary,
          explanation,
          suggestedResolution,
        });
      }

      rules.push({
        action,
        direction: r.direction === 'out' ? 'out' : 'in',
        interface: iface,
        quick: r.quick !== 'no' && r.quick !== '0',
        protocol: proto,
        source: src,
        sourcePort: srcPort,
        destination: dst,
        destinationPort: dstPort,
        gateway: r.gateway ? String(r.gateway) : undefined,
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

  // 5. NAT Rules (DNAT / Port Forwards, Outbound SNAT / Masquerade, 1:1 NAT)
  const nat: NatRule[] = [];
  let natSort = 10;

  // Port Forward (DNAT)
  const validNatProtos = new Set(['any', 'tcp', 'udp', 'tcp_udp', 'icmp', 'ipv6-icmp', 'esp', 'ah', 'gre']);
  if (root.nat?.rule) {
    const rawNat = Array.isArray(root.nat.rule) ? root.nat.rule : [root.nat.rule];
    for (const n of rawNat) {
      const iface = (n.interface || 'wan').toLowerCase();
      const localPort = n['local-port'] || n.local_port || n.destination?.port || '';
      const rawNatProto = String(n.protocol || 'tcp').toLowerCase();
      let natProto = rawNatProto === 'tcp/udp' || rawNatProto === 'tcp_udp' ? 'tcp_udp' : rawNatProto === 'icmpv6' ? 'ipv6-icmp' : rawNatProto;
      if (!validNatProtos.has(natProto)) natProto = 'tcp';

      const dnatSrc = parseXmlEndpoint(n.source, aliasMap, 'any');
      const dnatDst = parseXmlEndpoint(n.destination, aliasMap, 'wan_ip', true);
      const isNoRdr = n.nordr !== undefined && isXmlFlagSet(n.nordr);
      const hasNatReview = dnatSrc.negated || dnatDst.negated || isNoRdr;
      const baseNatDescr = n.descr ? String(n.descr) : '';
      if (hasNatReview) {
        warnings.push(
          `pfSense DNAT rule "${baseNatDescr || natSort}" uses ${isNoRdr ? '<nordr/> exclusion' : 'negated source/destination matching'} which cannot be safely activated as a standard forward; imported with enabled: false.`,
        );
      }

      nat.push({
        type: 'dnat',
        interface: iface,
        protocol: natProto as any,
        source: dnatSrc.addr,
        sourcePort: dnatSrc.port,
        destination: dnatDst.addr,
        destinationPort: normalizeXmlPort(n.destination?.port || localPort || '', aliasMap),
        targetIp: n.target ? String(n.target) : '',
        targetPort: normalizeXmlPort(localPort || '', aliasMap),
        log: isXmlFlagSet(n.log),
        enabled: hasNatReview ? false : !isXmlFlagSet(n.disabled),
        description: hasNatReview ? `[REVIEW: ${isNoRdr ? 'No-RDR' : 'Negated NAT'}] ${baseNatDescr}`.trim() : baseNatDescr,
        sortOrder: natSort,
      });
      natSort += 10;
    }
  }

  // Outbound NAT (Masquerade / SNAT)
  if (root.nat?.outbound?.rule) {
    const rawOutbound = Array.isArray(root.nat.outbound.rule) ? root.nat.outbound.rule : [root.nat.outbound.rule];
    for (const o of rawOutbound) {
      const iface = (o.interface || 'wan').toLowerCase();
      const outSrc = parseXmlEndpoint(o.source, aliasMap, 'any');
      const outDst = parseXmlEndpoint(o.destination, aliasMap, 'any');
      const isNoNat = o.nonat !== undefined && isXmlFlagSet(o.nonat);
      const hasOutReview = outSrc.negated || outDst.negated || isNoNat;
      const baseOutDescr = o.descr ? String(o.descr) : 'Outbound NAT';
      if (hasOutReview) {
        warnings.push(
          `pfSense Outbound NAT rule "${baseOutDescr}" uses ${isNoNat ? '<nonat/> exclusion' : 'negated source/destination matching'}; imported with enabled: false.`,
        );
      }

      nat.push({
        type: o.target ? 'snat' : 'masquerade',
        interface: iface,
        protocol: 'any',
        source: outSrc.addr,
        sourcePort: outSrc.port,
        destination: outDst.addr,
        destinationPort: outDst.port,
        targetIp: o.target ? String(o.target) : undefined,
        log: isXmlFlagSet(o.log),
        enabled: hasOutReview ? false : !isXmlFlagSet(o.disabled),
        description: hasOutReview ? `[REVIEW: ${isNoNat ? 'No-NAT' : 'Negated NAT'}] ${baseOutDescr}` : baseOutDescr,
        sortOrder: natSort,
      });
      natSort += 10;
    }
  }

  // 6. DHCP Server
  const subnets: DhcpSubnet[] = [];
  if (root.dhcpd) {
    for (const [ifKey, dData] of Object.entries<any>(root.dhcpd)) {
      if (typeof dData !== 'object' || !dData || !isXmlFlagSet(dData.enable)) continue;
      const range = dData.range || {};
      const staticMappings = [];
      if (dData.staticmap) {
        const rawMap = Array.isArray(dData.staticmap) ? dData.staticmap : [dData.staticmap];
        for (const m of rawMap) {
          if (m.mac && m.ipaddr) {
            staticMappings.push({
              mac: m.mac,
              ip: m.ipaddr,
              hostname: m.hostname || '',
              description: m.descr || '',
            });
          }
        }
      }

      // Try finding corresponding interface subnet
      const iface = interfaces.find((i) => i.name === ifKey.toLowerCase());
      const subnetCIDR = iface?.ipv4Address || '192.168.1.0/24';

      subnets.push({
        interface: ifKey.toLowerCase(),
        subnet: subnetCIDR,
        poolStart: range.from || '192.168.1.100',
        poolEnd: range.to || '192.168.1.200',
        routers: dData.gateway ? [dData.gateway] : iface?.ipv4Address ? [iface.ipv4Address.split('/')[0]] : [],
        dnsServers: dData.dnsserver ? (Array.isArray(dData.dnsserver) ? dData.dnsserver : [dData.dnsserver]) : [],
        staticMappings,
        enabled: true,
      });
    }
  }

  // 7. DNS Overrides (Unbound & Dnsmasq)
  const hostOverrides: DnsHostOverride[] = [];
  const dnsHosts = root.unbound?.hosts || root.dnsmasq?.hosts;
  if (dnsHosts) {
    const rawHosts = Array.isArray(dnsHosts) ? dnsHosts : [dnsHosts];
    for (const h of rawHosts) {
      if (h.host && h.domain && h.ip) {
        hostOverrides.push({
          hostname: h.host,
          domain: h.domain,
          ip: h.ip,
          description: h.descr || '',
        });
      }
    }
  }

  // 8. Static Routes
  const routes: StaticRoute[] = [];
  if (root.staticroutes?.route) {
    const rawRoutes = Array.isArray(root.staticroutes.route) ? root.staticroutes.route : [root.staticroutes.route];
    for (const r of rawRoutes) {
      if (r.network && r.gateway) {
        routes.push({
          network: r.network,
          gateway: r.gateway,
          description: r.descr || '',
          enabled: true,
        });
      }
    }
  }

  // 9. Gateways
  const gateways: Gateway[] = [];
  if (root.gateways?.gateway_item) {
    const rawGw = Array.isArray(root.gateways.gateway_item) ? root.gateways.gateway_item : [root.gateways.gateway_item];
    for (const g of rawGw) {
      if (g.name && g.gateway && String(g.gateway).trim().toLowerCase() !== 'dynamic') {
        gateways.push({
          name: String(g.name),
          interface: (g.interface || 'wan').toLowerCase(),
          gatewayIp: String(g.gateway).trim(),
          monitorIp: g.monitor ? String(g.monitor) : undefined,
          weight: g.weight ? Number.parseInt(String(g.weight), 10) : 1,
          isDefault: isXmlFlagSet(g.defaultgw) || Boolean(g.defaultgw),
          enabled: !isXmlFlagSet(g.disabled),
          description: g.descr ? String(g.descr) : '',
        });
      }
    }
  }

  const addReview = (id: string, summary: string, explanation: string, resolution: string) => {
    reviewItems.push({
      ruleId: id,
      ruleIndex: reviewItems.length,
      reason: 'manual_review',
      originalMatchSummary: summary,
      explanation,
      suggestedResolution: resolution,
    });
  };

  // 9b. Gateway Groups (<gateways><gateway_group>)
  const gatewayGroups: GatewayGroup[] = [];
  toXmlArray(root.gateways?.gateway_group).forEach((g: any, idx: number) => {
    const name = String(g?.name || '').trim();
    if (!name) return;
    const members: GatewayGroupMember[] = [];
    for (const rawItem of toXmlArray(g?.item)) {
      const itemStr = String(rawItem ?? '').trim();
      if (!itemStr) continue;
      const [gwNameRaw, tierRaw, weightRaw] = itemStr.split('|');
      const gatewayName = String(gwNameRaw ?? '').trim();
      if (!gatewayName) continue;
      const parsedTier = tierRaw !== undefined && String(tierRaw).trim() !== '' ? Number.parseInt(String(tierRaw), 10) : 1;
      if (parsedTier === 0) continue; // pfSense tier 0 means "Never" (excluded)
      const tier = Number.isInteger(parsedTier) && parsedTier >= 1 && parsedTier <= 5 ? parsedTier : 1;
      const weight = parseBoundedInt(weightRaw, 1, 30, 1);
      members.push({ gatewayName, tier, weight });
    }
    if (members.length === 0) {
      warnings.push(`pfSense gateway group "${name}" had no active tier >= 1 members; skipped.`);
      return;
    }
    gatewayGroups.push({
      name: name || `gwgroup_${idx + 1}`,
      trigger: mapPfsenseGwTrigger(g?.trigger),
      members,
      description: String(g?.descr || '').slice(0, 255),
    });
  });

  // 9c. Bridges (<bridges><bridged>)
  const bridges: Bridge[] = [];
  toXmlArray(root.bridges?.bridged).forEach((b: any, idx: number) => {
    const name = String(b?.bridgeif || b?.name || `bridge${idx}`).trim();
    if (!name) return;
    const stp = isXmlFlagSet(b?.enablestp) || isXmlFlagSet(b?.stp);
    const memberNames = String(b?.members || '')
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    bridges.push({
      name,
      members: memberNames.map((iface) => ({
        interface: iface,
        stp,
        cost: 100,
        priority: 32,
      })),
      vlanFiltering: true,
      stp,
      description: String(b?.descr || '').slice(0, 255),
    });
  });

  // 9d. LAGGs / Bonds (<laggs><lagg>)
  const bonds: Bond[] = [];
  toXmlArray(root.laggs?.lagg).forEach((l: any, idx: number) => {
    const name = String(l?.laggif || l?.name || `bond${idx}`).trim();
    const members = String(l?.members || '')
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!name || members.length === 0) {
      warnings.push(`pfSense LAGG "${name || idx}" has no member interfaces; skipped.`);
      return;
    }
    bonds.push({
      name,
      members,
      mode: mapPfsenseBondMode(l?.proto, warnings, name),
      lacpRate: 'fast',
      xmitHashPolicy: 'layer2+3',
      miimon: 100,
      description: String(l?.descr || '').slice(0, 255),
    });
  });

  // 9e. Virtual IPs (<vip><vip>)
  const virtualIps: VirtualIp[] = [];
  toXmlArray(root.vip?.vip).forEach((v: any, idx: number) => {
    const rawIp = String(v?.subnet || v?.ip || '').trim();
    if (!rawIp || (!isValidIPv4(rawIp) && !isValidIPv6(rawIp))) {
      warnings.push(`pfSense Virtual IP entry #${idx + 1} has invalid IP address; skipped.`);
      return;
    }
    const rawMode = String(v?.mode || v?.type || 'ipalias').trim().toLowerCase();
    const type: VirtualIp['type'] =
      rawMode === 'carp' ? 'carp' : rawMode === 'proxyarp' ? 'proxyarp' : 'alias';
    const maxBits = isValidIPv6(rawIp) ? 128 : 32;
    const subnetBits = parseBoundedInt(v?.subnet_bits, 1, maxBits, maxBits);
    const vhid =
      type === 'carp' && v?.vhid !== undefined && String(v.vhid).trim() !== ''
        ? parseBoundedInt(v.vhid, 1, 255, 1)
        : undefined;
    const hasSecret = type === 'carp' || (v?.password !== undefined && String(v.password).trim() !== '');
    if (hasSecret) {
      addReview(
        `pfsense-vip-carp-${idx}`,
        `CARP Virtual IP ${rawIp}/${subnetBits} on ${String(v?.interface || 'wan').toLowerCase()}${vhid !== undefined ? ` (VHID ${vhid})` : ''}`,
        'CARP shared password was stripped from the import report for security.',
        'Bind the CARP/VRRP shared secret via the EluvixOS secrets store before enabling HA failover.',
      );
      warnings.push(
        `Scrubbed CARP password for Virtual IP ${rawIp}/${subnetBits}; re-bind secret before enabling HA.`,
      );
    }
    // Security: never copy raw <password> from pfSense VIP entries.
    virtualIps.push({
      interface: String(v?.interface || 'wan').trim().toLowerCase() || 'wan',
      ip: rawIp,
      subnetBits,
      type,
      ...(vhid !== undefined ? { vhid } : {}),
      description: String(v?.descr || '').slice(0, 255),
    });
  });

  // 10. Advanced Subsystems Parity (9 subsystems: WireGuard, OpenVPN, DynDNS,
  // ACME/TLS, HAProxy, Mail Gateway, Host Malware Defense, Observability
  // Offload, Caching/Reverse Proxy). Secret-bearing blocks compile with
  // enabled: false and zero raw credentials; reviewItems prompt re-binding.
  const installed = root.installedpackages || {};

  // 10a. WireGuard (<installedpackages><wireguard>)
  const wgTunnels = toXmlArray(installed.wireguard?.tunnels?.item);
  const wgPeers = toXmlArray(installed.wireguard?.peers?.item);
  const wireguard = compileWireGuard(wgTunnels, wgPeers, warnings);
  if (wgTunnels.length > 0 || wgPeers.length > 0) {
    warnings.push(
      `Imported metadata for ${wgTunnels.length} pfSense WireGuard tunnel(s) and ${wgPeers.length} peer(s); private keys must be rotated or re-supplied.`,
    );
    wgTunnels.forEach((t: any, idx: number) => {
      addReview(
        `pfsense-wg-${idx}`,
        `WireGuard tunnel ${t?.name || `tun_wg${idx}`} (${t?.listenport || '51820'})`,
        'pfSense stores WireGuard tunnel private keys separately; review tunnel addresses, listen port, and peer allowed IPs.',
        'Enable the WireGuard section in DesiredState and supply the tunnel private key via secrets store.',
      );
    });
  }

  // 10b. OpenVPN (<openvpn><openvpn-server> / <openvpn-client>)
  const ovpnServers = toXmlArray(root.openvpn?.['openvpn-server']);
  const ovpnClients = toXmlArray(root.openvpn?.['openvpn-client']);
  const openvpn = compileOpenVpn(ovpnServers);
  if (ovpnServers.length > 0 || ovpnClients.length > 0) {
    warnings.push(
      `Detected ${ovpnServers.length} OpenVPN server(s) and ${ovpnClients.length} OpenVPN client(s); review TLS keys and tunnel CIDRs.`,
    );
    ovpnServers.forEach((s: any, idx: number) => {
      addReview(
        `pfsense-ovpn-srv-${idx}`,
        `OpenVPN server ${s?.description || s?.vpnid || idx} (${s?.protocol || 'UDP4'}:${s?.local_port || '1194'})`,
        'OpenVPN server config requires CA/certificate binding and TLS auth key review.',
        'Map to EluvixOS OpenVPN extension or migrate peers to WireGuard.',
      );
    });
    ovpnClients.forEach((c: any, idx: number) => {
      addReview(
        `pfsense-ovpn-cli-${idx}`,
        `OpenVPN client ${c?.description || c?.vpnid || idx} -> ${c?.server_addr || 'unknown'}:${c?.server_port || '1194'}`,
        'OpenVPN client config requires credentials/certificates before activation.',
        'Import client cert/key into secrets and re-verify tunnel routing.',
      );
    });
  }

  // 10c. DynDNS (<dyndnses><dyndns>)
  const dyndnsEntries = toXmlArray(root.dyndnses?.dyndns);
  const ddns = compileDdns(dyndnsEntries, warnings);
  if (dyndnsEntries.length > 0) {
    warnings.push(`Detected ${dyndnsEntries.length} pfSense DynDNS record(s); API tokens must be re-entered.`);
    dyndnsEntries.forEach((d: any, idx: number) => {
      addReview(
        `pfsense-dyndns-${idx}`,
        `DynDNS ${d?.type || 'unknown'} ${d?.host || ''}${d?.domainname ? `.${d.domainname}` : ''}`.trim(),
        'DynDNS provider passwords/API tokens are not imported automatically for security.',
        'Configure the DynDNS provider credential in EluvixOS secrets and enable the record.',
      );
    });
  }

  // 10d. ACME & TLS Certificates (<ca>, <cert>, <installedpackages><acme>)
  const cas = toXmlArray(root.ca);
  const certs = toXmlArray(root.cert);
  const acmeCerts = toXmlArray(installed.acme?.certificates?.item);
  const acme = compileAcme(installed.acme, cas, certs, acmeCerts);
  if (cas.length > 0 || certs.length > 0 || acmeCerts.length > 0) {
    warnings.push(
      `Detected ${cas.length} CA(s), ${certs.length} certificate(s), and ${acmeCerts.length} ACME certificate entry/entries.`,
    );
    acmeCerts.forEach((a: any, idx: number) => {
      addReview(
        `pfsense-acme-${idx}`,
        `ACME cert ${a?.name || idx} (${a?.status || 'active'})`,
        'ACME challenge credentials (DNS-01 API tokens / account keys) require manual re-binding.',
        'Configure ACME DNS-01/HTTP-01 profile in EluvixOS quick-certs.',
      );
    });
  }

  // 10e. HAProxy (<installedpackages><haproxy>)
  const haproxyFrontends = toXmlArray(installed.haproxy?.ha_backends?.item);
  const haproxyPools = toXmlArray(installed.haproxy?.ha_pools?.item);
  const haproxy = compileHaProxy(haproxyFrontends, haproxyPools);
  if (haproxyFrontends.length > 0 || haproxyPools.length > 0) {
    warnings.push(
      `Detected ${haproxyFrontends.length} HAProxy frontend(s) and ${haproxyPools.length} backend pool(s).`,
    );
    haproxyFrontends.forEach((f: any, idx: number) => {
      addReview(
        `pfsense-haproxy-${idx}`,
        `HAProxy frontend ${f?.name || idx} (${f?.status || 'active'})`,
        'Verify ACL rules, TLS certificate bindings, and health check endpoints after import.',
        'Map frontend/backend definitions to EluvixOS HAProxy config.',
      );
    });
  }

  // 10f. Mail Gateway (<postfix>, <rspamd>)
  let mailGateway: DesiredState['mailGateway'];
  if (installed.postfix || installed.rspamd) {
    mailGateway = MailGatewayConfigSchema.parse({
      enabled: false,
      backend: 'mail-gateway',
      myhostname: String(installed.postfix?.myhostname || hostname || 'mail.axonwall.local').trim() || 'mail.axonwall.local',
      mydomain: String(installed.postfix?.mydomain || domain || 'axonwall.local').trim() || 'axonwall.local',
      relayDomains: [],
      mynetworks: ['127.0.0.0/8'],
      rspamdEnabled: Boolean(installed.rspamd),
      smtpPort: parsePortInt(installed.postfix?.smtp_port, 25),
    });
    warnings.push('Detected pfSense mail gateway package(s) (Postfix/Rspamd); review relay domains and DKIM keys.');
    addReview(
      'pfsense-mail-gateway',
      'Mail Gateway (Postfix/Rspamd)',
      'Mail relay policies, TLS certs, and DKIM private keys require manual review.',
      'Enable the mail-gateway plugin and verify relay/anti-spam rules.',
    );
  }

  // 10g. Host Malware Defense (<clamav>, <snort>, <suricata>)
  let suricata: DesiredState['suricata'];
  let hostDefense: DesiredState['hostDefense'];
  if (installed.clamav || installed.snort || installed.suricata) {
    if (installed.suricata) {
      const suriIfaces = toXmlArray(installed.suricata?.rule?.item)
        .map((item: any) => String(item?.interface || '').trim().toLowerCase())
        .filter(Boolean);
      suricata = SuricataConfigSchema.parse({
        enabled: false,
        mode: 'ids',
        interfaces: suriIfaces.length > 0 ? Array.from(new Set(suriIfaces)) : ['wan'],
        // No rule sources armed by import: schema default would fetch
        // ET Open on enable; operator opts in explicitly.
        ruleSources: [],
      });
    }
    if (installed.clamav) {
      hostDefense = HostMalwareDefenseConfigSchema.parse({
        enabled: false,
        clamavEnabled: true,
        // Schema defaults arm every scanner + auto-quarantine; import
        // only detected ClamAV, so keep the rest off until opted in.
        rkhunterEnabled: false,
        chkrootkitEnabled: false,
        aideEnabled: false,
        lynisEnabled: false,
        yaraEnabled: false,
        unhideEnabled: false,
        debsumsEnabled: false,
        autoQuarantineOnCritical: false,
      });
    }
    const detected = [
      installed.clamav ? 'ClamAV' : null,
      installed.snort ? 'Snort' : null,
      installed.suricata ? 'Suricata' : null,
    ]
      .filter(Boolean)
      .join(', ');
    warnings.push(`Detected host malware/IDS package(s): ${detected}.`);
    addReview(
      'pfsense-malware-ids',
      `Security packages (${detected})`,
      'IDS/IPS rule sets and ClamAV schedules do not translate 1:1 from pfSense XML.',
      'Map Snort/Suricata rules to EluvixOS Suricata/CrowdSec/ClamAV extensions.',
    );
  }

  // 10h. Observability Offload (<syslog>, <snmpd>, <softflowd>)
  const hasSyslog = Boolean(root.syslog && (root.syslog.enable !== undefined || root.syslog.remoteserver));
  const hasSnmp = Boolean(root.snmpd && (root.snmpd.enable !== undefined || root.snmpd.rocommunity));
  const softflowConfigs = toXmlArray(installed.softflowd?.config);
  const hasNetflow = softflowConfigs.length > 0;
  let snmp: SnmpPluginConfig | undefined;
  let netflow: DesiredState['netflow'];
  let observability: DesiredState['observability'];
  if (hasSnmp) {
    // Security: scrub <rocommunity> — never copy cleartext SNMP community strings.
    snmp = {
      enabled: false,
      version: 'v3',
      community: '',
      sysLocation: String(root.snmpd?.syslocation || 'EluvixOS').trim() || 'EluvixOS',
      sysContact: String(root.snmpd?.syscontact || 'admin@axonwall.local').trim() || 'admin@axonwall.local',
      listenPort: parsePortInt(root.snmpd?.pollport, 161),
      v3Users: [],
    };
  }
  if (hasNetflow) {
    const targets = softflowConfigs.map((cfg: any, idx: number) => {
      const host = String(cfg?.host || '').trim() || '127.0.0.1';
      const port = parsePortInt(cfg?.port, 2055);
      const iface = String(cfg?.interface || '').trim();
      const version = mapNetflowVersion(cfg?.version);
      return {
        id: `pfsense-softflowd-${idx}`,
        name: `pfSense softflowd (${iface || 'any'})`,
        enabled: false,
        version,
        host,
        port,
        transport: 'udp' as const,
        interfaces: iface ? [iface] : [],
        activeTimeoutSec: 60,
        inactiveTimeoutSec: 15,
        templateRefreshSec: 300,
        samplingRate: 1,
        observationDomainId: 1,
      };
    });
    netflow = NetFlowConfigSchema.parse({
      enabled: false,
      mode: 'exporter',
      // Schema defaults arm a 0.0.0.0:2055 collector listener plus
      // alerting/topology; pfSense softflowd is export-only.
      listeners: [],
      exporterProfiles: [],
      selfExport: {
        enabled: false,
        targets,
      },
      replicator: { enabled: false, targets: [] },
      alerting: { enabled: false, rules: [] },
      topologyOverlay: { enabled: false, windowSec: 60 },
    });
  }
  if (hasSyslog || hasNetflow) {
    const firstFlow = softflowConfigs[0];
    const flowIfaces = softflowConfigs
      .map((cfg: any) => String(cfg?.interface || '').trim())
      .filter(Boolean);
    observability = ObservabilityConfigSchema.parse({
      metrics: {
        enabled: false,
        port: 9090,
        retentionDays: 30,
        scrapeIntervalSeconds: 10,
      },
      flowExport: {
        enabled: false,
        version: mapNetflowVersion(firstFlow?.version),
        ...(firstFlow?.host ? { collectorHost: String(firstFlow.host).trim() } : {}),
        collectorPort: parsePortInt(firstFlow?.port, 2055),
        interfaces: Array.from(new Set(flowIfaces)),
      },
      alerting: { enabled: false, notifyOnFailover: true, notifyOnThreshold: true },
      clickhouse: { enabled: false, url: 'http://127.0.0.1:8123', database: 'axonwall', username: 'admin' },
      ebpfApm: { enabled: false },
    });
  }
  if (hasSyslog || hasSnmp || hasNetflow) {
    const obs = [
      hasSyslog ? `syslog(${root.syslog?.remoteserver || 'configured'})` : null,
      hasSnmp ? 'snmpd' : null,
      hasNetflow ? 'softflowd(NetFlow)' : null,
    ]
      .filter(Boolean)
      .join(', ');
    warnings.push(`Detected observability offload configuration: ${obs}.`);
    addReview(
      'pfsense-observability',
      `Observability offload (${obs})`,
      'Review remote collector endpoints and SNMP community strings (prefer SNMPv3).',
      'Configure EluvixOS monitoring/syslog/NetFlow offload targets.',
    );
  }

  // 10i. Caching Proxy / Reverse Proxy (<squid>, <nginx>)
  if (installed.squid || installed.nginx) {
    const proxies = [installed.squid ? 'Squid' : null, installed.nginx ? 'Nginx' : null].filter(Boolean).join(', ');
    warnings.push(`Detected proxy package(s): ${proxies}.`);
    addReview(
      'pfsense-proxy',
      `Proxy packages (${proxies})`,
      'Squid ACLs and Nginx reverse-proxy vhosts require manual verification.',
      'Enable caching-proxy and/or reverse-proxy-waf plugins and migrate rules.',
    );
  }

  const state: DesiredState = {
    version: 1,
    system: {
      hostname,
      domain,
      dnsServers: dnsServers.length > 0 ? dnsServers : ['1.1.1.1'],
      timezone,
      flowtableOffload: true,
      antiLockout: {
        enabled: true,
        interface: 'lan',
        ports: [22, 80, 443, 3000, 2966],
      },
    },
    interfaces,
    vlans,
    aliases,
    rules,
    nat,
    gateways,
    gatewayGroups,
    bridges,
    bonds,
    virtualIps,
    vrfs: [],
    dhcp: {
      enabled: subnets.length > 0,
      subnets,
    },
    dns: {
      enabled: true,
      listenPort: 53,
      dnssec: true,
      dotEnabled: true,
      dotUpstreams: ['1.1.1.1@853#cloudflare-dns.com'],
      hostOverrides,
    },
    routes,
    ...(wireguard ? { wireguard } : {}),
    ...(openvpn ? { openvpn } : {}),
    ...(ddns ? { ddns } : {}),
    ...(acme ? { acme } : {}),
    ...(haproxy ? { haproxy } : {}),
    ...(snmp ? { snmp } : {}),
    ...(netflow ? { netflow } : {}),
    ...(observability ? { observability } : {}),
    ...(suricata ? { suricata } : {}),
    ...(hostDefense ? { hostDefense } : {}),
    ...(mailGateway ? { mailGateway } : {}),
  };

  // Dedupe keyed collections (first wins) and re-validate the
  // assembled DesiredState so schema drift surfaces as warnings
  // instead of silently shipping an invalid import.
  const dedupe = <T,>(label: string, items: T[], key: (item: T) => string): T[] => {
    const seen = new Set<string>();
    return items.filter((item) => {
      const k = key(item);
      if (seen.has(k)) {
        warnings.push(`Duplicate ${label} "${k}" in pfSense config; kept first occurrence.`);
        return false;
      }
      seen.add(k);
      return true;
    });
  };
  state.interfaces = dedupe('interface', state.interfaces, (i) => i.name);
  state.vlans = dedupe('VLAN', state.vlans, (v) => `${v.parentInterface}.${v.tag}`);
  state.aliases = dedupe('alias', state.aliases, (a) => a.name);
  state.gateways = dedupe('gateway', state.gateways, (g) => g.name);
  state.gatewayGroups = dedupe('gateway group', state.gatewayGroups, (g) => g.name);
  state.bridges = dedupe('bridge', state.bridges, (b) => b.name);
  state.bonds = dedupe('bond', state.bonds, (b) => b.name);
  state.virtualIps = dedupe('virtual IP', state.virtualIps, (v) => `${v.interface}/${v.ip}/${v.subnetBits}`);
  const validation = DesiredStateSchema.safeParse(state);
  if (!validation.success) {
    for (const issue of validation.error.issues.slice(0, 20)) {
      warnings.push(
        `Imported DesiredState failed schema validation at ${issue.path.join('.') || '(root)'}: ${issue.message}`,
      );
    }
  }

  return {
    success: true,
    vendor: 'pfsense',
    version,
    sourceFormat: 'pfSense XML (config.xml)',
    interfacesCount: state.interfaces.length,
    vlansCount: state.vlans.length,
    aliasesCount: state.aliases.length,
    rulesCount: rules.length,
    natRulesCount: nat.length,
    dhcpSubnetsCount: subnets.length,
    dnsOverridesCount: hostOverrides.length,
    routesCount: routes.length,
    warnings,
    reviewItems,
    state,
  };
}
