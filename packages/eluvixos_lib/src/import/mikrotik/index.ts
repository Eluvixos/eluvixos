import type {
  DesiredState,
  Interface,
  Vlan,
  Alias,
  FirewallRule,
  NatRule,
  DhcpSubnet,
  DnsHostOverride,
  StaticRoute,
} from '../../schemas/index.js';
import type { ImportReport, ImportReviewItem } from '../types.js';

function parseLineKeyValue(line: string): Record<string, string> {
  const result: Record<string, string> = {};
  const len = line.length;
  let i = 0;

  while (i < len) {
    while (i < len && /\s/.test(line[i])) i++;
    const keyStart = i;
    while (i < len && !/\s/.test(line[i]) && line[i] !== '=') i++;

    if (i < len && line[i] === '=' && i > keyStart) {
      const key = line.slice(keyStart, i);
      i++; // skip '='
      let val = '';
      if (i < len && line[i] === '"') {
        const qEnd = line.indexOf('"', i + 1);
        if (qEnd !== -1) {
          val = line.slice(i + 1, qEnd);
          i = qEnd + 1;
        } else {
          const valStart = i;
          while (i < len && !/\s/.test(line[i])) i++;
          val = line.slice(valStart, i);
        }
      } else {
        const valStart = i;
        while (i < len && !/\s/.test(line[i])) i++;
        if (i > valStart) val = line.slice(valStart, i);
        else {
          i++;
          continue;
        }
      }
      result[key] = val;
    } else {
      while (i < len && !/\s/.test(line[i])) i++;
    }
  }

  // Check standalone flags like disabled=yes or action=...
  if (line.includes('disabled=yes')) result.disabled = 'yes';
  return result;
}

export function importMikrotikConfig(rscContent: string): ImportReport {
  const warnings: string[] = [];
  const reviewItems: ImportReviewItem[] = [];
  // Join RouterOS multiline exports ending with a trailing backslash
  const unfoldedContent = rscContent.replace(/\\\r?\n\s*/g, ' ');
  const lines = unfoldedContent.split(/\r?\n/);

  let currentSection = '';
  let hostname = 'axonwall';
  const domain = 'local';
  const dnsServers: string[] = [];

  const rawInterfaces: Record<string, { device: string; address?: string; comment?: string }> = {};
  const vlans: Vlan[] = [];
  const addressLists: Record<string, string[]> = {};
  const rules: FirewallRule[] = [];
  const nat: NatRule[] = [];
  const routes: StaticRoute[] = [];
  const dnsOverrides: DnsHostOverride[] = [];

  // DHCP building blocks
  const pools: Record<string, { start: string; end: string }> = {};
  const dhcpNetworks: Record<string, { gateway?: string; dns?: string[] }> = {};
  const dhcpLeases: Record<string, Array<{ mac: string; ip: string; comment?: string }>> = {};

  let sortOrder = 10;
  let natSort = 10;

  for (let rawLine of lines) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      if (line.includes('RouterOS')) {
        const vMatch = line.match(/RouterOS\s+([0-9.]+)/i);
        if (vMatch) warnings.push(`Detected RouterOS v${vMatch[1]}`);
      }
      continue;
    }

    if (line.startsWith('/')) {
      const parts = line.split(/\s+/);
      const verbIdx = parts.findIndex((p) => p === 'add' || p === 'set');
      if (verbIdx !== -1) {
        currentSection = parts.slice(0, verbIdx).join(' ');
        line = parts.slice(verbIdx).join(' ').trim();
      } else {
        currentSection = line;
        continue;
      }
    }

    const kv = parseLineKeyValue(line);

    // 1. Interfaces & Addresses
    if (currentSection.startsWith('/interface vlan')) {
      if (kv['vlan-id']) {
        const tag = Number.parseInt(kv['vlan-id'], 10);
        if (!Number.isNaN(tag)) {
          const parentIf = kv.interface || 'ether2';
          const vlanIf = kv.name || `${parentIf}.${tag}`;
          vlans.push({
            tag,
            parentInterface: parentIf,
            vlanInterface: vlanIf,
            priority: 0,
            description: kv.name || kv.comment || `VLAN ${tag}`,
          });
        }
      }
    } else if (currentSection.startsWith('/ip address')) {
      if (kv.address && kv.interface) {
        rawInterfaces[kv.interface] = {
          device: kv.interface,
          address: kv.address,
          comment: kv.comment,
        };
      }
    } else if (currentSection.startsWith('/system identity')) {
      if (kv.name) hostname = kv.name;
    }

    // 2. Address Lists (Aliases)
    else if (currentSection.startsWith('/ip firewall address-list')) {
      if (kv.list && kv.address) {
        if (!addressLists[kv.list]) addressLists[kv.list] = [];
        addressLists[kv.list].push(kv.address);
      }
    }

    // 3. Firewall Filter Rules
    else if (currentSection.startsWith('/ip firewall filter')) {
      const rosAction = (kv.action || 'accept').toLowerCase();
      if (['fasttrack-connection', 'log', 'passthrough', 'jump', 'return'].includes(rosAction)) {
        warnings.push(
          `Skipped RouterOS filter rule with action="${rosAction}"${kv.comment ? ` ("${kv.comment}")` : ''}: non-terminal or RouterOS-specific flow control is not translated into an Axonwall block/pass rule.`,
        );
        continue;
      }

      if (kv['connection-state']) {
        const states = kv['connection-state']
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean);
        if (states.length > 0 && !states.includes('new') && !states.includes('invalid')) {
          warnings.push(
            `Skipped RouterOS stateful connection-state="${kv['connection-state']}" rule${kv.comment ? ` ("${kv.comment}")` : ''}: Axonwall automatically emits ct state established,related accept.`,
          );
          continue;
        }
      }

      const action = rosAction === 'accept' ? 'pass' : rosAction === 'reject' ? 'reject' : 'block';
      const rawProto = (kv.protocol || '').trim();
      const negatedProto = rawProto.startsWith('!');
      const normProto = (negatedProto ? rawProto.slice(1) : rawProto).toLowerCase();
      let proto: 'any' | 'tcp' | 'udp' | 'tcp_udp' | 'icmp' = 'any';
      if (normProto === 'tcp') proto = 'tcp';
      else if (normProto === 'udp') proto = 'udp';
      else if (normProto === 'icmp') proto = 'icmp';

      const isOutputChain = (kv.chain || '').toLowerCase() === 'output';
      const direction: 'in' | 'out' = isOutputChain ? 'out' : 'in';

      const rawIface = isOutputChain
        ? (kv['out-interface'] || kv['in-interface'])
        : kv['in-interface'];
      const negatedIface = Boolean(rawIface && rawIface.trim().startsWith('!'));
      const mapMikrotikIface = (rawName?: string): string => {
        if (!rawName) return 'any';
        const cleaned = rawName.trim().startsWith('!') ? rawName.trim().slice(1) : rawName.trim();
        const lower = cleaned.toLowerCase();
        if (lower.includes('wan') || lower.includes('ether1')) return 'wan';
        if (lower.includes('lan') || lower.includes('ether2') || lower.includes('bridge')) return 'lan';
        return lower;
      };

      const iface = mapMikrotikIface(rawIface);
      const negatedSrcPort = Boolean(kv['src-port'] && kv['src-port'].trim().startsWith('!'));
      const negatedDstPort = Boolean(kv['dst-port'] && kv['dst-port'].trim().startsWith('!'));

      let rawSrc = kv['src-address'] || (kv['src-address-list'] ? (kv['src-address-list'].startsWith('!') ? `!$${kv['src-address-list'].slice(1).replace(/[^a-zA-Z0-9_]/g, '_')}` : `$${kv['src-address-list'].replace(/[^a-zA-Z0-9_]/g, '_')}`) : 'any');
      let negatedSrc = false;
      if (rawSrc.startsWith('!')) {
        negatedSrc = true;
        rawSrc = rawSrc.slice(1) || 'any';
      }

      let rawDst = kv['dst-address'] || (kv['dst-address-list'] ? (kv['dst-address-list'].startsWith('!') ? `!$${kv['dst-address-list'].slice(1).replace(/[^a-zA-Z0-9_]/g, '_')}` : `$${kv['dst-address-list'].replace(/[^a-zA-Z0-9_]/g, '_')}`) : 'any');
      let negatedDst = false;
      if (rawDst.startsWith('!')) {
        negatedDst = true;
        rawDst = rawDst.slice(1) || 'any';
      }

      const hasNegation =
        (negatedSrc && rawSrc !== 'any') ||
        (negatedDst && rawDst !== 'any') ||
        negatedProto ||
        negatedIface ||
        negatedSrcPort ||
        negatedDstPort;
      const ruleIndex = rules.length;
      const baseDesc = kv.comment || `RouterOS Rule (${kv.chain || 'filter'})`;
      const finalDesc = hasNegation ? `[REVIEW: Negated match] ${baseDesc}` : baseDesc;
      const isEnabled = hasNegation ? false : kv.disabled !== 'yes';

      if (hasNegation) {
        const reason: ImportReviewItem['reason'] =
          negatedSrc && negatedDst
            ? 'negated_both'
            : negatedSrc
              ? 'negated_source'
              : 'negated_destination';
        const matchSummary = `${action.toUpperCase()} ${proto} from ${negatedSrc ? `!${rawSrc}` : rawSrc} to ${negatedDst ? `!${rawDst}` : rawDst}`;
        const explanation = `RouterOS rule "${baseDesc}" uses an inverted (!) ${reason === 'negated_both' ? 'source and destination' : reason === 'negated_source' ? 'source' : 'destination'} match (${matchSummary}). Imported with enabled: false so it cannot silently activate with inverted semantics.`;
        const suggestedResolution = `Split into an explicit preceding rule matching ${negatedSrc ? rawSrc : rawDst} with the opposite action, followed by a broader rule matching 'any', then enable the reviewed rules.`;
        warnings.push(explanation + ' ' + suggestedResolution);
        reviewItems.push({
          ruleId: `rule-${ruleIndex + 1}`,
          ruleIndex,
          reason,
          originalMatchSummary: matchSummary,
          explanation,
          suggestedResolution,
        });
      }

      rules.push({
        action,
        direction,
        interface: iface,
        quick: true,
        protocol: proto,
        source: rawSrc,
        ...(negatedSrc && rawSrc !== 'any' ? { invertSource: true } : {}),
        sourcePort: kv['src-port'] || '',
        destination: rawDst,
        ...(negatedDst && rawDst !== 'any' ? { invertDestination: true } : {}),
        destinationPort: kv['dst-port'] || '',
        log: kv.log === 'yes',
        enabled: isEnabled,
        description: finalDesc,
        sortOrder,
      });
      sortOrder += 10;
    }

    // 4. NAT Rules
    else if (currentSection.startsWith('/ip firewall nat')) {
      const parseRosEndpoint = (addrVal?: string, listVal?: string, defaultAddr = 'any') => {
        const raw = addrVal || (listVal ? (listVal.startsWith('!') ? `!$${listVal.slice(1).replace(/[^a-zA-Z0-9_]/g, '_')}` : `$${listVal.replace(/[^a-zA-Z0-9_]/g, '_')}`) : defaultAddr);
        if (raw.startsWith('!')) {
          return { value: raw.slice(1) || defaultAddr, negated: true };
        }
        return { value: raw, negated: false };
      };
      const parseRosPort = (portVal?: string) => {
        if (!portVal) return { value: '', negated: false };
        if (portVal.startsWith('!')) {
          return { value: portVal.slice(1).replace(/:/g, '-'), negated: true };
        }
        return { value: portVal.replace(/:/g, '-'), negated: false };
      };
      const validNatProtos = new Set(['any', 'tcp', 'udp', 'tcp_udp', 'icmp', 'ipv6-icmp', 'esp', 'ah', 'gre']);
      const normalizeRosNatProto = (rawProto?: string, fallback: 'any' | 'tcp' = 'tcp') => {
        if (!rawProto) return fallback;
        const p = rawProto.toLowerCase();
        if (p === 'all') return 'any';
        if (p === 'icmpv6') return 'ipv6-icmp';
        if (validNatProtos.has(p)) return p as any;
        return fallback;
      };

      const natSrc = parseRosEndpoint(kv['src-address'], kv['src-address-list'], 'any');
      const natSrcPort = parseRosPort(kv['src-port']);
      const natDstPort = parseRosPort(kv['dst-port']);
      const hasNegatedNat = natSrc.negated || natSrcPort.negated || natDstPort.negated;

      if (kv.action === 'masquerade' || kv.action === 'src-nat') {
        const natDst = parseRosEndpoint(kv['dst-address'], kv['dst-address-list'], 'any');
        const outIface = (kv['out-interface'] || 'wan').toLowerCase();
        const isNegated = hasNegatedNat || natDst.negated;
        const baseDesc = kv.comment || 'RouterOS Masquerade';
        if (isNegated) {
          warnings.push(`RouterOS NAT rule "${baseDesc}" uses negated matching (!) which cannot be represented on NatRule; imported with enabled: false.`);
        }
        nat.push({
          type: kv.action === 'masquerade' ? 'masquerade' : 'snat',
          interface: outIface.includes('ether1') ? 'wan' : outIface,
          protocol: normalizeRosNatProto(kv.protocol, 'any'),
          source: natSrc.value,
          sourcePort: natSrcPort.value,
          destination: natDst.value,
          destinationPort: natDstPort.value,
          targetIp: kv['to-addresses'] || undefined,
          ...(kv['to-ports'] ? { targetPort: kv['to-ports'].replace(/:/g, '-') } : {}),
          log: kv.log === 'yes',
          enabled: isNegated ? false : kv.disabled !== 'yes',
          description: isNegated ? `[REVIEW: Negated NAT] ${baseDesc}` : baseDesc,
          sortOrder: natSort,
        });
        natSort += 10;
      } else if (kv.action === 'dst-nat') {
        const natDst = parseRosEndpoint(kv['dst-address'], kv['dst-address-list'], 'wan_ip');
        const inIface = (kv['in-interface'] || 'wan').toLowerCase();
        const isNegated = hasNegatedNat || natDst.negated;
        const baseDesc = kv.comment || 'RouterOS Port Forward';
        if (isNegated) {
          warnings.push(`RouterOS DNAT rule "${baseDesc}" uses negated matching (!) which cannot be represented on NatRule; imported with enabled: false.`);
        }
        nat.push({
          type: 'dnat',
          interface: inIface.includes('ether1') ? 'wan' : inIface,
          protocol: normalizeRosNatProto(kv.protocol, 'tcp'),
          source: natSrc.value,
          sourcePort: natSrcPort.value,
          destination: natDst.value,
          destinationPort: natDstPort.value,
          targetIp: kv['to-addresses'] || '',
          targetPort: (kv['to-ports'] || natDstPort.value || '').replace(/:/g, '-'),
          log: kv.log === 'yes',
          enabled: isNegated ? false : kv.disabled !== 'yes',
          description: isNegated ? `[REVIEW: Negated NAT] ${baseDesc}` : baseDesc,
          sortOrder: natSort,
        });
        natSort += 10;
      }
    }

    // 5. DHCP Pool & Leases
    else if (currentSection.startsWith('/ip pool')) {
      if (kv.name && kv.ranges) {
        const parts = kv.ranges.split('-');
        pools[kv.name] = {
          start: parts[0] || '192.168.1.100',
          end: parts[1] || parts[0] || '192.168.1.200',
        };
      }
    } else if (currentSection.startsWith('/ip dhcp-server network')) {
      if (kv.address) {
        const dns = kv['dns-server'] ? kv['dns-server'].split(/[\s,]+/).filter(Boolean) : [];
        dhcpNetworks[kv.address] = {
          gateway: kv.gateway,
          dns,
        };
      }
    } else if (currentSection.startsWith('/ip dhcp-server lease')) {
      if (kv.address && kv['mac-address']) {
        const key = kv.server || 'default';
        if (!dhcpLeases[key]) dhcpLeases[key] = [];
        dhcpLeases[key].push({
          mac: kv['mac-address'],
          ip: kv.address,
          comment: kv.comment,
        });
      }
    }

    // 6. DNS
    else if (currentSection.startsWith('/ip dns static')) {
      if (kv.name && kv.address) {
        const nameParts = kv.name.split('.');
        dnsOverrides.push({
          hostname: nameParts[0] || 'host',
          domain: nameParts.slice(1).join('.') || domain,
          ip: kv.address,
          description: kv.comment || '',
        });
      }
    } else if (currentSection.startsWith('/ip dns')) {
      if (kv.servers) {
        dnsServers.push(...kv.servers.split(/[\s,]+/).filter(Boolean));
      }
    }

    // 7. Routes
    else if (currentSection.startsWith('/ip route')) {
      if (kv['dst-address'] && kv.gateway) {
        routes.push({
          network: kv['dst-address'],
          gateway: kv.gateway,
          description: kv.comment || `Route to ${kv['dst-address']}`,
          enabled: true,
        });
      }
    }
  }

  // Convert rawInterfaces to Axonwall Interface list
  const interfaces: Interface[] = [];
  if (Object.keys(rawInterfaces).length === 0) {
    // Default fallback if none detected
    interfaces.push(
      { name: 'wan', device: 'ether1', type: 'dhcp', enabled: true, description: 'WAN', mtu: 1500 },
      { name: 'lan', device: 'ether2', type: 'static', enabled: true, ipv4Address: '192.168.88.1/24', description: 'LAN', mtu: 1500 }
    );
  } else {
    for (const [dev, data] of Object.entries(rawInterfaces)) {
      const lower = dev.toLowerCase();
      let name = lower;
      if (lower.includes('ether1') || lower.includes('wan')) name = 'wan';
      else if (lower.includes('ether2') || lower.includes('lan') || lower.includes('bridge')) name = 'lan';

      interfaces.push({
        name,
        device: dev,
        type: data.address ? 'static' : 'dhcp',
        enabled: true,
        ipv4Address: data.address,
        description: data.comment || dev.toUpperCase(),
        mtu: 1500,
      });
    }
  }

  // Convert addressLists to Aliases
  const aliases: Alias[] = [];
  for (const [listName, entries] of Object.entries(addressLists)) {
    const isNetwork = entries.some((e) => e.includes('/'));
    aliases.push({
      name: listName.replace(/[^a-zA-Z0-9_]/g, '_'),
      type: isNetwork ? 'network' : 'host',
      entries,
      description: `RouterOS Address List ${listName}`,
      enabled: true,
    });
  }

  // Assemble DHCP Subnets (capped, IP-in-CIDR matched per subnet to prevent O(S*L) amplification)
  const MAX_IMPORTED_SUBNETS = 128;
  const MAX_IMPORTED_LEASES = 4096;
  const ipv4ToInt = (ip: string): number | null => {
    const parts = ip.trim().split('.');
    if (parts.length !== 4) return null;
    let out = 0;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p)) return null;
      const n = Number(p);
      if (n < 0 || n > 255) return null;
      out = ((out << 8) | n) >>> 0;
    }
    return out;
  };
  const ipInCidr = (ip: string, cidr: string): boolean => {
    const [base, prefixStr] = cidr.split('/');
    const ipInt = ipv4ToInt(ip);
    const baseInt = ipv4ToInt(base || '');
    const prefix = Number(prefixStr);
    if (ipInt === null || baseInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return ((ipInt & mask) >>> 0) === ((baseInt & mask) >>> 0);
  };
  const subnets: DhcpSubnet[] = [];
  const primaryPool = Object.values(pools)[0] || { start: '192.168.88.100', end: '192.168.88.200' };
  const allStaticLeases = Object.values(dhcpLeases).flat().slice(0, MAX_IMPORTED_LEASES).map((l) => ({
    mac: l.mac,
    ip: l.ip,
    hostname: l.comment ? l.comment.toLowerCase().replace(/[^a-z0-9-]/g, '') : '',
    description: l.comment || '',
  }));

  const netEntries = Object.entries(dhcpNetworks).slice(0, MAX_IMPORTED_SUBNETS);
  let remainingLeaseBudget = MAX_IMPORTED_LEASES;
  if (netEntries.length > 0) {
    for (const [netCidr, netInfo] of netEntries) {
      const seenLeaseIps = new Set<string>();
      const matchedLeases = allStaticLeases.filter((l) => {
        if (remainingLeaseBudget <= 0) return false;
        if (!ipInCidr(l.ip, netCidr)) return false;
        const key = `${l.mac.toLowerCase()}|${l.ip}`;
        if (seenLeaseIps.has(key)) return false;
        seenLeaseIps.add(key);
        remainingLeaseBudget--;
        return true;
      });
      subnets.push({
        interface: 'lan',
        subnet: netCidr,
        poolStart: primaryPool.start,
        poolEnd: primaryPool.end,
        routers: netInfo.gateway ? [netInfo.gateway] : ['192.168.88.1'],
        dnsServers: netInfo.dns && netInfo.dns.length > 0 ? netInfo.dns : ['192.168.88.1'],
        staticMappings: matchedLeases,
        enabled: true,
      });
    }
  } else if (allStaticLeases.length > 0 || Object.keys(pools).length > 0) {
    subnets.push({
      interface: 'lan',
      subnet: '192.168.88.0/24',
      poolStart: primaryPool.start,
      poolEnd: primaryPool.end,
      routers: ['192.168.88.1'],
      dnsServers: ['192.168.88.1'],
      staticMappings: allStaticLeases,
      enabled: true,
    });
  }

  const state: DesiredState = {
    version: 1,
    system: {
      hostname,
      domain,
      dnsServers: dnsServers.length > 0 ? dnsServers : ['1.1.1.1'],
      timezone: 'UTC',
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
    gateways: [],
    gatewayGroups: [],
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
      dotEnabled: true,
      dotUpstreams: ['1.1.1.1@853#cloudflare-dns.com'],
      hostOverrides: dnsOverrides,
    },
    routes,
  };

  return {
    success: true,
    vendor: 'mikrotik',
    version: 'RouterOS',
    sourceFormat: 'MikroTik RouterOS (/export .rsc)',
    interfacesCount: interfaces.length,
    vlansCount: vlans.length,
    aliasesCount: aliases.length,
    rulesCount: rules.length,
    natRulesCount: nat.length,
    dhcpSubnetsCount: subnets.length,
    dnsOverridesCount: dnsOverrides.length,
    routesCount: routes.length,
    warnings,
    reviewItems,
    state,
  };
}
