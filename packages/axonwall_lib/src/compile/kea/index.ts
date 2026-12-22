import {
  type DhcpConfig,
  type DhcpSubnet,
  type Dhcp6Subnet,
  type Interface,
  inferInterfaceRole,
} from '../../schemas/index.js';
import { isValidCIDR, isValidDevice, isValidIPv4, isValidIPv6 } from '../../util/index.js';

export interface KeaCompileOptions {
  logLeases?: boolean;
  lxcEnabled?: boolean;
  /**
   * Kea D2 DDNS (slice 1.6): when dns-authority is enabled, lease
   * hostnames register via kea-dhcp-ddns into the BIND dynamic
   * subdomain. `qualifyingSuffix` is `<dynamicSubdomain>.<zone>`;
   * the TSIG secret itself never appears here -- it lives only in
   * the daemon-written kea-dhcp-ddns.conf.
   */
  ddns?: {
    qualifyingSuffix: string;
    /** D2 daemon port (default 53001, matching compileKeaDdnsConf). */
    d2Port?: number;
  };
}

export interface KeaCompileResult {
  keaDhcp4Config: string;
  keaDhcp6Config?: string;
  radvdConfig?: string;
  /** Bughunt 2026-12-21 F6: subnets dropped by compile-time validation. */
  warnings?: string[];
}

function ipToUint32(ip: string): number | null {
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

function uint32ToIp(val: number): string {
  return `${(val >>> 24) & 255}.${(val >>> 16) & 255}.${(val >>> 8) & 255}.${val & 255}`;
}

export function synthesizeDefaultDhcpSubnet(iface: Interface): DhcpSubnet | null {
  if (!iface.ipv4Address) return null;
  const parts = iface.ipv4Address.trim().split('/');
  const ipStr = parts[0] || '';
  const prefix = parts[1] ? Number.parseInt(parts[1], 10) : 24;
  const ipInt = ipToUint32(ipStr);
  if (ipInt === null || Number.isNaN(prefix) || prefix < 8 || prefix > 30) {
    return null;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const netInt = (ipInt & mask) >>> 0;
  const bcastInt = (netInt | (~mask >>> 0)) >>> 0;
  const firstUsableInt = (netInt + 1) >>> 0;
  const lastUsableInt = (bcastInt - 1) >>> 0;
  const subnetCidr = `${uint32ToIp(netInt)}/${prefix}`;

  let startInt = firstUsableInt;
  let endInt = lastUsableInt;
  if (prefix <= 24) {
    const base24 = (ipInt & 0xffffff00) >>> 0;
    startInt = (base24 + 100) >>> 0;
    endInt = (base24 + 200) >>> 0;
    if (ipInt >= startInt && ipInt <= endInt) {
      startInt = (base24 + 10) >>> 0;
      endInt = (base24 + 99) >>> 0;
    }
  } else if (ipInt === firstUsableInt && firstUsableInt < lastUsableInt) {
    startInt = (firstUsableInt + 1) >>> 0;
  } else if (ipInt === lastUsableInt && lastUsableInt > firstUsableInt) {
    endInt = (lastUsableInt - 1) >>> 0;
  } else if (ipInt > firstUsableInt && ipInt < lastUsableInt) {
    const lowerSpan = ipInt - firstUsableInt;
    const upperSpan = lastUsableInt - ipInt;
    if (upperSpan >= lowerSpan) {
      startInt = (ipInt + 1) >>> 0;
    } else {
      endInt = (ipInt - 1) >>> 0;
    }
  }

  return {
    interface: iface.name,
    subnet: subnetCidr,
    poolStart: uint32ToIp(Math.min(startInt, endInt)),
    poolEnd: uint32ToIp(Math.max(startInt, endInt)),
    routers: [ipStr],
    dnsServers: [ipStr],
    staticMappings: [],
    enabled: true,
  };
}

export function compileKeaDhcp4(
  dhcp: DhcpConfig,
  interfaces: Interface[],
  options?: KeaCompileOptions,
): KeaCompileResult {
  const ifDeviceMap = new Map<string, string>();
  const ifaceByName = new Map<string, Interface>();
  for (const iface of interfaces) {
    ifDeviceMap.set(iface.name, iface.device);
    ifaceByName.set(iface.name, iface);
  }

  const candidateSubnets: DhcpSubnet[] = [...(dhcp.subnets || [])];
  if (dhcp.enabled !== false && options?.lxcEnabled) {
    const hasLxcbr0 = candidateSubnets.some((s) => s.interface === 'lxcbr0');
    if (!hasLxcbr0) {
      candidateSubnets.push({
        interface: 'lxcbr0',
        subnet: '10.0.3.0/24',
        poolStart: '10.0.3.2',
        poolEnd: '10.0.3.254',
        routers: ['10.0.3.1'],
        dnsServers: ['10.0.3.1'],
        staticMappings: [],
        enabled: true,
      });
    }
  }
  if (dhcp.enabled !== false) {
    for (const iface of interfaces) {
      if (!iface.enabled || !isValidDevice(iface.device)) continue;
      if (inferInterfaceRole(iface) === 'wan') continue;
      if (iface.type !== 'static' || iface.dhcpServer !== true || !iface.ipv4Address) continue;
      const alreadyConfigured = candidateSubnets.some((s) => s.interface === iface.name);
      if (!alreadyConfigured) {
        const synthesized = synthesizeDefaultDhcpSubnet(iface);
        if (synthesized) {
          candidateSubnets.push(synthesized);
        }
      }
    }
  }

  const activeSubnets =
    dhcp.enabled === false
      ? []
      : candidateSubnets.filter((s) => {
          if (!s.enabled) return false;
          const iface = ifaceByName.get(s.interface);
          if (iface) {
            if (!iface.enabled || !isValidDevice(iface.device)) return false;
            if (inferInterfaceRole(iface) === 'wan') return false;
            if (iface.type !== 'static') return false;
            if (iface.dhcpServer === false) return false;
          }
          const dev = ifDeviceMap.get(s.interface) || s.interface;
          return isValidDevice(dev);
        });
  // Bughunt 2026-12-21 F6 (compile-time defense in depth; the schema
  // rejects these at parse time, but direct compileKeaDhcp4 callers
  // bypass the schema): drop subnets whose pool is out of order or
  // outside the subnet, or whose reservations fall outside it, and
  // warn instead of emitting a config Kea cannot serve.
  const keaWarnings: string[] = [];
  const validatedSubnets = activeSubnets.filter((s) => {
    const start = ipToUint32(s.poolStart);
    const end = ipToUint32(s.poolEnd);
    if (start === null || end === null || start > end) {
      keaWarnings.push(
        `DHCP subnet ${s.subnet} (${s.interface}) dropped: pool ${s.poolStart} - ${s.poolEnd} is invalid or out of order.`,
      );
      return false;
    }
    const inSubnet = (ip: string): boolean => {
      const slash = s.subnet.indexOf('/');
      if (slash < 0) return false;
      const netInt = ipToUint32(s.subnet.slice(0, slash));
      const prefix = Number.parseInt(s.subnet.slice(slash + 1), 10);
      const ipInt = ipToUint32(ip);
      if (netInt === null || ipInt === null || Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
      return (ipInt & mask) >>> 0 === (netInt & mask) >>> 0;
    };
    if (!inSubnet(s.poolStart) || !inSubnet(s.poolEnd)) {
      keaWarnings.push(
        `DHCP subnet ${s.subnet} (${s.interface}) dropped: pool ${s.poolStart} - ${s.poolEnd} is outside the subnet.`,
      );
      return false;
    }
    const outside = s.staticMappings.filter((m) => !inSubnet(m.ip));
    if (outside.length > 0) {
      keaWarnings.push(
        `DHCP subnet ${s.subnet} (${s.interface}) dropped: reservation(s) ${outside.map((m) => m.ip).join(', ')} are outside the subnet.`,
      );
      return false;
    }
    return true;
  });
  const activeInterfaces = Array.from(
    new Set(validatedSubnets.map((s) => ifDeviceMap.get(s.interface) || s.interface).filter(isValidDevice))
  );

  const enableLogging = Boolean(options?.logLeases ?? dhcp.logLeases);

  const keaConfig = {
    Dhcp4: {
      'interfaces-config': {
        interfaces: activeInterfaces,
        'dhcp-socket-type': 'raw',
        're-detect': true,
        'service-sockets-require-all': false,
        'service-sockets-max-retries': 30,
        'service-sockets-retry-wait-time': 2000,
      },
      'lease-database': {
        type: 'memfile',
        persist: true,
        name: '/var/lib/kea/kea-leases4.csv',
      },
      'valid-lifetime': 7200,
      'renew-timer': 1800,
      'rebind-timer': 3600,
      ...(options?.ddns
        ? {
            // Kea D2 (slice 1.6): send NameChangeRequests to the
            // local kea-dhcp-ddns daemon, which RFC 2136-updates
            // BIND's dynamic subdomain with TSIG. Hostname
            // registration is server-driven (replace-client-name
            // off: the client's hostname is used, sanitised by D2).
            'dhcp-ddns': {
              'enable-updates': true,
              'server-ip': '127.0.0.1',
              'server-port': options.ddns.d2Port ?? 53001,
              'sender-ip': '',
              'sender-port': 0,
              'max-queue-size': 1024,
              'ncr-protocol': 'UDP',
              'ncr-format': 'JSON',
            },
            'ddns-send-updates': true,
            'ddns-override-no-update': false,
            'ddns-override-client-update': false,
            'ddns-replace-client-name': 'never',
            'ddns-generated-prefix': 'host',
            'ddns-qualifying-suffix': options.ddns.qualifyingSuffix,
            'ddns-update-on-renew': true,
            'ddns-use-conflict-resolution': true,
          }
        : {}),
      ...(enableLogging
        ? {
            loggers: [
              {
                name: 'kea-dhcp4',
                severity: 'INFO',
                output_options: [
                  {
                    output: '/var/log/axonwall/kea-dhcp4.log',
                    maxsize: 10485760,
                    maxver: 3,
                  },
                ],
              },
            ],
          }
        : {}),
      'subnet4': validatedSubnets.map((sub, idx) => {
        const optionData: Array<{ name: string; data: string }> = [];

        // Hunt #2 S5-16: only real IPv4 addresses reach Kea option-data;
        // bogus routers/DNS are dropped here and rejected in schema.
        const validRouters = sub.routers.filter((r) => isValidIPv4(r.trim()));
        if (validRouters.length > 0) {
          optionData.push({
            name: 'routers',
            data: validRouters.join(', '),
          });
        }
        const matchedIface = ifaceByName.get(sub.interface);
        const ifaceIp = matchedIface?.ipv4Address ? matchedIface.ipv4Address.split('/')[0].trim() : '';
        const validDnsServers = sub.dnsServers.filter((d) => isValidIPv4(d.trim()));
        const effectiveDnsServers =
          validDnsServers.length > 0
            ? validDnsServers
            : ifaceIp && isValidIPv4(ifaceIp)
              ? [ifaceIp]
              : validRouters.slice(0, 1);
        if (effectiveDnsServers.length > 0) {
          optionData.push({
            name: 'domain-name-servers',
            data: effectiveDnsServers.join(', '),
          });
        }

        return {
          id: idx + 1,
          subnet: sub.subnet,
          interface: ifDeviceMap.get(sub.interface) || sub.interface,
          pools: [
            {
              pool: `${sub.poolStart} - ${sub.poolEnd}`,
            },
          ],
          'option-data': optionData,
          reservations: (() => {
            const seenIps = new Set<string>();
            const seenMacs = new Set<string>();
            const res: Array<{ 'hw-address': string; 'ip-address': string; hostname?: string }> = [];
            for (const m of sub.staticMappings) {
              const mac = m.mac.trim().replace(/-/g, ':').toLowerCase();
              const ip = m.ip.trim();
              if (!mac || !ip || seenIps.has(ip) || seenMacs.has(mac)) continue;
              seenIps.add(ip);
              seenMacs.add(mac);
              res.push({
                'hw-address': mac,
                'ip-address': ip,
                hostname: m.hostname || undefined,
              });
            }
            return res;
          })(),
        };
      }),
    },
  };

  const dhcp6Result = compileKeaDhcp6AndRadvd(dhcp, interfaces);

  return {
    keaDhcp4Config: JSON.stringify(keaConfig, null, 2),
    ...(dhcp6Result.keaDhcp6Config ? { keaDhcp6Config: dhcp6Result.keaDhcp6Config } : {}),
    ...(dhcp6Result.radvdConfig ? { radvdConfig: dhcp6Result.radvdConfig } : {}),
    ...(keaWarnings.length > 0 ? { warnings: keaWarnings } : {}),
  };
}

export function compileKeaDhcp6AndRadvd(
  dhcp: DhcpConfig,
  interfaces: Interface[],
): { keaDhcp6Config?: string; radvdConfig?: string } {
  const subnets6: Dhcp6Subnet[] = (dhcp.subnets6 ?? []).filter((s) => s.enabled !== false);
  if (!dhcp.dhcp6Enabled && subnets6.length === 0) {
    return {};
  }

  const ifDeviceMap = new Map<string, string>();
  const ifaceByName = new Map<string, Interface>();
  for (const iface of interfaces) {
    ifDeviceMap.set(iface.name, iface.device);
    ifaceByName.set(iface.name, iface);
  }

  const activeSubnets6 = subnets6.filter((s) => {
    const iface = ifaceByName.get(s.interface);
    if (iface) {
      if (!iface.enabled || !isValidDevice(iface.device)) return false;
      if (inferInterfaceRole(iface) === 'wan') return false;
    }
    const dev = ifDeviceMap.get(s.interface) || s.interface;
    return isValidDevice(dev);
  });

  const dhcp6Subnets = activeSubnets6.filter(
    (s) => s.raMode === 'managed' || s.raMode === 'assisted' || s.raMode === 'stateless_dhcp',
  );
  const dhcp6Interfaces = Array.from(
    new Set(dhcp6Subnets.map((s) => ifDeviceMap.get(s.interface) || s.interface).filter(isValidDevice)),
  );

  let keaDhcp6Config: string | undefined;
  if (dhcp.dhcp6Enabled || dhcp6Subnets.length > 0) {
    const kea6 = {
      Dhcp6: {
        'interfaces-config': {
          interfaces: dhcp6Interfaces,
          're-detect': true,
          'service-sockets-require-all': false,
          'service-sockets-max-retries': 30,
          'service-sockets-retry-wait-time': 2000,
        },
        'lease-database': {
          type: 'memfile',
          persist: true,
          name: '/var/lib/kea/kea-leases6.csv',
        },
        'preferred-lifetime': 3600,
        'valid-lifetime': 7200,
        'renew-timer': 1000,
        'rebind-timer': 2000,
        subnet6: dhcp6Subnets.map((sub, idx) => {
          const optionData: Array<{ name: string; data: string }> = [];
          const validDns6 = sub.dnsServers.filter((d) => isValidIPv6(d.trim()));
          if (validDns6.length > 0) {
            optionData.push({
              name: 'dns-servers',
              data: validDns6.join(', '),
            });
          }
          if (sub.domainSearchList.length > 0) {
            optionData.push({
              name: 'domain-search',
              data: sub.domainSearchList.join(', '),
            });
          }

          const pdPools: Array<{ prefix: string; 'prefix-len': number; 'delegated-len': number }> = [];
          if (sub.delegatedPrefix && sub.delegatedPrefix.includes('/')) {
            const [pdNet, pdLenStr] = sub.delegatedPrefix.split('/');
            const pdLen = Number.parseInt(pdLenStr || '56', 10);
            if (pdNet && !Number.isNaN(pdLen)) {
              pdPools.push({
                prefix: pdNet,
                'prefix-len': pdLen,
                'delegated-len': sub.delegatedLen ?? 60,
              });
            }
          }

          return {
            id: idx + 1,
            subnet: sub.subnet,
            interface: ifDeviceMap.get(sub.interface) || sub.interface,
            pools:
              sub.raMode !== 'stateless_dhcp' && sub.poolStart && sub.poolEnd
                ? [{ pool: `${sub.poolStart} - ${sub.poolEnd}` }]
                : [],
            ...(pdPools.length > 0 ? { 'pd-pools': pdPools } : {}),
            'option-data': optionData,
            reservations: (sub.staticMappings ?? []).map((m) => ({
              duid: m.duid,
              'ip-addresses': [m.ip6],
              hostname: m.hostname || undefined,
            })),
          };
        }),
      },
    };
    keaDhcp6Config = JSON.stringify(kea6, null, 2);
  }

  const raSubnets = activeSubnets6.filter((s) => s.raMode !== 'disabled');
  let radvdConfig: string | undefined;
  if (raSubnets.length > 0) {
    const lines: string[] = ['# Axonwall Auto-Generated IPv6 Router Advertisement (radvd) Configuration'];
    for (const sub of raSubnets) {
      const dev = ifDeviceMap.get(sub.interface) || sub.interface;
      if (!isValidDevice(dev) || !isValidCIDR(sub.subnet)) continue;
      const managed = sub.raMode === 'managed' || sub.raMode === 'assisted' ? 'on' : 'off';
      const otherCfg =
        sub.raMode === 'managed' || sub.raMode === 'assisted' || sub.raMode === 'stateless_dhcp' ? 'on' : 'off';
      const autonomous = sub.raMode === 'slaac' || sub.raMode === 'assisted' || sub.raMode === 'stateless_dhcp' ? 'on' : 'off';

      lines.push(`interface ${dev} {`);
      lines.push('  AdvSendAdvert on;');
      lines.push('  MinRtrAdvInterval 10;');
      lines.push('  MaxRtrAdvInterval 30;');
      lines.push(`  AdvManagedFlag ${managed};`);
      lines.push(`  AdvOtherConfigFlag ${otherCfg};`);
      lines.push(`  prefix ${sub.subnet} {`);
      lines.push('    AdvOnLink on;');
      lines.push(`    AdvAutonomous ${autonomous};`);
      lines.push('    AdvRouterAddr on;');
      lines.push('  };');
      if (sub.dnsServers.length > 0) {
        const safeDns = sub.dnsServers.filter((d) => isValidIPv6(d.trim()));
        if (safeDns.length > 0) {
          lines.push(`  RDNSS ${safeDns.join(' ')} {`);
          lines.push('    AdvRDNSSLifetime 3600;');
          lines.push('  };');
        }
      }
      if (sub.domainSearchList.length > 0) {
        const safeDomains = sub.domainSearchList.map((d) => d.replace(/[^a-zA-Z0-9.-]/g, '')).filter(Boolean);
        if (safeDomains.length > 0) {
          lines.push(`  DNSSL ${safeDomains.join(' ')} {`);
          lines.push('    AdvDNSSLLifetime 3600;');
          lines.push('  };');
        }
      }
      lines.push('};');
      lines.push('');
    }
    radvdConfig = lines.join('\n');
  }

  return { keaDhcp6Config, radvdConfig };
}
