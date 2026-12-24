import type { FrrConfig, Interface } from '../../schemas/index.js';
import { isValidCIDR, isValidDevice, isValidIPv4, isValidIPv6 } from '../../util/index.js';

function requireNetwork(net: string, label: string): string {
  const clean = net.trim();
  if (!isValidCIDR(clean)) {
    throw new Error(`Invalid FRR ${label} '${net}' (expected a CIDR)`);
  }
  const prefix = Number.parseInt(clean.split('/')[1] ?? '', 10);
  if (prefix <= 0) {
    throw new Error(`Refusing FRR ${label} '${net}': announcing a default route must be explicit, not a network statement`);
  }
  return clean;
}

function requireRouterId(id: string, label: string): string {
  const clean = id.trim();
  if (!isValidIPv4(clean)) {
    throw new Error(`Invalid FRR ${label} router-id '${id}'`);
  }
  return clean;
}

export interface CompiledFrr {
  frrConf: string;
  daemons: Record<string, boolean>;
  daemonsConf: string;
}

/**
 * Compiles FrrConfig into modern FRRouting frr.conf and daemons configuration.
 * Supports BGP, OSPFv2, and BFD.
 */
export function compileFrr(config?: FrrConfig, interfaces: Interface[] = []): CompiledFrr {
  const daemons = {
    zebra: true,
    bgpd: false,
    ospfd: false,
    ospf6d: false,
    bfdd: false,
  };

  if (!config || !config.enabled) {
    return {
      frrConf: '# FRRouting is disabled\n',
      daemons,
      daemonsConf: generateDaemonsConf(daemons),
    };
  }

  const lines: string[] = [
    'frr version 10.0',
    'frr defaults traditional',
    'hostname axonwall',
    'log syslog informational',
    'service integrated-vtysh-config',
    '!',
  ];

  // BGP Section
  if (config.bgp && config.bgp.enabled) {
    daemons.bgpd = true;
    if (!Number.isInteger(config.bgp.asNumber) || config.bgp.asNumber < 1 || config.bgp.asNumber > 4294967295) {
      throw new Error(`Invalid FRR BGP asNumber '${config.bgp.asNumber}'`);
    }
    lines.push(`router bgp ${config.bgp.asNumber}`);
    lines.push(` bgp router-id ${requireRouterId(config.bgp.routerId, 'BGP')}`);
    // Hunt #2 S5-16: ebgp-requires-policy stays at its secure default.
    // The old 'no bgp ebgp-requires-policy' accepted/announced eBGP
    // routes with no route filters at all.

    const v4Nets: string[] = [];
    const v6Nets: string[] = [];
    for (const net of config.bgp.networks) {
      if (!net.trim()) continue;
      const cleanNet = requireNetwork(net, 'BGP network');
      if (cleanNet.includes(':')) v6Nets.push(cleanNet);
      else v4Nets.push(cleanNet);
    }
    for (const net of v4Nets) {
      lines.push(` network ${net}`);
    }

    const v6Neighbors: typeof config.bgp.neighbors = [];
    for (const neighbor of config.bgp.neighbors) {
      const safePeerIp = neighbor.peerIp.trim();
      if (!isValidIPv4(safePeerIp) && !isValidIPv6(safePeerIp)) {
        throw new Error(`Invalid FRR BGP neighbor peerIp '${neighbor.peerIp}'`);
      }
      if (!Number.isInteger(neighbor.remoteAs) || neighbor.remoteAs < 1 || neighbor.remoteAs > 4294967295) {
        throw new Error(`Invalid FRR BGP neighbor remoteAs '${neighbor.remoteAs}'`);
      }
      const isV6 = safePeerIp.includes(':');
      lines.push(` neighbor ${safePeerIp} remote-as ${neighbor.remoteAs}`);
      if (neighbor.description) {
        const safeDesc = neighbor.description.replace(/[\r\n]+/g, ' ').replace(/"/g, "'").trim();
        lines.push(` neighbor ${safePeerIp} description ${safeDesc}`);
      }
      if (neighbor.password) {
        // Hunt #2 S5-16: silently stripping spaces changed the
        // credential. FRR passwords cannot contain whitespace; reject.
        if (/\s/.test(neighbor.password)) {
          throw new Error('FRR BGP neighbor password must not contain whitespace');
        }
        lines.push(` neighbor ${safePeerIp} password ${neighbor.password}`);
      }
      if (neighbor.bfd) {
        daemons.bfdd = true;
        lines.push(` neighbor ${safePeerIp} bfd`);
      }
      if (!isV6) {
        if (neighbor.nextHopSelf) {
          lines.push(` neighbor ${safePeerIp} next-hop-self`);
        }
        if (neighbor.softReconfiguration) {
          lines.push(` neighbor ${safePeerIp} soft-reconfiguration inbound`);
        }
      } else {
        lines.push(` no neighbor ${safePeerIp} activate`);
        v6Neighbors.push(neighbor);
      }
    }

    if (v6Nets.length > 0 || v6Neighbors.length > 0) {
      lines.push(' !');
      lines.push(' address-family ipv6 unicast');
      for (const net of v6Nets) {
        lines.push(`  network ${net}`);
      }
      for (const neighbor of v6Neighbors) {
        const safePeerIp = neighbor.peerIp.trim();
        lines.push(`  neighbor ${safePeerIp} activate`);
        if (neighbor.nextHopSelf) {
          lines.push(`  neighbor ${safePeerIp} next-hop-self`);
        }
        if (neighbor.softReconfiguration) {
          lines.push(`  neighbor ${safePeerIp} soft-reconfiguration inbound`);
        }
      }
      lines.push(' exit-address-family');
    }
    lines.push('!');
  }

  // OSPF Section
  if (config.ospf && config.ospf.enabled) {
    daemons.ospfd = true;

    // Interface-level OSPF configurations
    const ifDeviceMap = new Map<string, string>();
    for (const iface of interfaces) {
      if (iface.name && iface.device) {
        ifDeviceMap.set(iface.name, iface.device);
      }
    }
    const requireAreaId = (areaId: string): string => {
      const clean = areaId.trim();
      if (!isValidIPv4(clean) && !/^\d{1,10}$/.test(clean)) {
        throw new Error(`Invalid FRR OSPF areaId '${areaId}'`);
      }
      return clean;
    };
    for (const area of config.ospf.areas) {
      const safeAreaId = requireAreaId(area.areaId);
      for (const iface of area.interfaces) {
        const resolvedIf = ifDeviceMap.get(iface) || iface;
        if (!isValidDevice(resolvedIf)) {
          throw new Error(`Invalid FRR OSPF interface '${iface}'`);
        }
        lines.push(`interface ${resolvedIf}`);
        lines.push(` ip ospf area ${safeAreaId}`);
        lines.push('!');
      }
    }

    lines.push('router ospf');
    lines.push(` ospf router-id ${requireRouterId(config.ospf.routerId, 'OSPF')}`);

    if (config.ospf.redistributeConnected) {
      lines.push(' redistribute connected');
    }
    if (config.ospf.redistributeDefault) {
      lines.push(' default-information originate');
    }

    for (const area of config.ospf.areas) {
      const safeAreaId = requireAreaId(area.areaId);
      for (const net of area.networks ?? []) {
        lines.push(` network ${requireNetwork(net, 'OSPF network')} area ${safeAreaId}`);
      }
    }
    lines.push('!');
  }

  lines.push('line vty', '!');

  return {
    frrConf: lines.join('\n') + '\n',
    daemons,
    daemonsConf: generateDaemonsConf(daemons),
  };
}

function generateDaemonsConf(daemons: Record<string, boolean>): string {
  return [
    '# FRR daemons configuration',
    `zebra=${daemons.zebra ? 'yes' : 'no'}`,
    `bgpd=${daemons.bgpd ? 'yes' : 'no'}`,
    `ospfd=${daemons.ospfd ? 'yes' : 'no'}`,
    `ospf6d=${daemons.ospf6d ? 'yes' : 'no'}`,
    `bfdd=${daemons.bfdd ? 'yes' : 'no'}`,
    'fabricd=no',
    'vrrpd=no',
    'staticd=yes',
    'vtysh_enable=yes',
    'zebra_options="  -A 127.0.0.1 -s 90000000"',
    '',
  ].join('\n');
}
