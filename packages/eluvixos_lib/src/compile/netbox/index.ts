import {
  NetBoxConfigSchema,
  type DesiredState,
  type NetBoxConfig,
} from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import { directoryShapeFromState, groupDnForShape } from '../../ldap/shape.js';
import {
  buildUnboundLocalDataOverride,
  deriveBaseDn,
  indentMultiline,
  resolveApplianceLanIp,
  rewritePodLdapUrl,
  yamlStr,
} from '../k3s/helpers.js';

export interface NetBoxPlannedVrf {
  name: string;
  rd?: string;
  enforceUnique: boolean;
  description: string;
}

export interface NetBoxPlannedVlan {
  vid: number;
  name: string;
  parentInterface: string;
  description: string;
}

export interface NetBoxPlannedInterface {
  name: string;
  device: string;
  type: string;
  enabled: boolean;
  mtu: number;
  role: string;
  ipv4Address?: string;
  ipv6Address?: string;
  description: string;
}

export interface NetBoxPlannedPrefix {
  prefix: string;
  family: 4 | 6;
  vrf?: string;
  status: 'active';
  description: string;
}

export interface NetBoxPlannedIpAddress {
  address: string;
  vrf?: string;
  interfaceName?: string;
  role?: 'vip' | 'anycast' | 'loopback' | 'secondary';
  status: 'active' | 'dhcp' | 'reserved';
  dnsName?: string;
  description: string;
}

export interface NetBoxPlannedVirtualMachine {
  name: string;
  kind: 'kvm' | 'lxc';
  vcpus: number;
  memoryMb: number;
  diskGb: number;
  status: 'active' | 'offline';
  primaryIp?: string;
  comments: string;
}

export interface NetBoxPlannedExtraDevice {
  name: string;
  role: string;
  primaryIp?: string;
  status: 'active' | 'offline' | 'staged';
  comments: string;
}

export interface NetBoxPlannedCable {
  aDevice: string;
  aInterface: string;
  bDevice: string;
  bInterface: string;
  type: string;
  status: 'connected' | 'planned';
  label: string;
}

export interface NetBoxSyncPlan {
  site: {
    name: string;
    slug: string;
  };
  device: {
    hostname: string;
    domain: string;
    primaryIp?: string;
    siteSlug: string;
  };
  vrfs: NetBoxPlannedVrf[];
  vlans: NetBoxPlannedVlan[];
  interfaces: NetBoxPlannedInterface[];
  prefixes: NetBoxPlannedPrefix[];
  ipAddresses: NetBoxPlannedIpAddress[];
  virtualMachines: NetBoxPlannedVirtualMachine[];
  extraDevices?: NetBoxPlannedExtraDevice[];
  cables?: NetBoxPlannedCable[];
  k3sCluster: {
    enabled: boolean;
    cniPlugin: string;
    clusterCidr: string;
    serviceCidr: string;
    haTopology: string;
  };
  summary: {
    vrfsCount: number;
    vlansCount: number;
    interfacesCount: number;
    prefixesCount: number;
    ipAddressesCount: number;
    virtualMachinesCount: number;
    totalObjects: number;
  };
}

export interface CompiledNetBoxBundle {
  enabled: boolean;
  k3sDependencyMet: boolean;
  config: NetBoxConfig;
  namespace: string;
  domain: string;
  endpointUrl: string;
  internalServiceUrl: string;
  lanIp: string;
  baseDn: string;
  bindDn: string;
  podLdapUrl: string;
  extraPy: string;
  ldapConfigPy: string;
  unboundOverrides: string;
  k3sManifestsYaml: string;
  syncPlan: NetBoxSyncPlan;
}

export function resolveNetBoxConfig(state?: Partial<DesiredState> | null): NetBoxConfig {
  const parsed = NetBoxConfigSchema.parse(state?.netbox ?? {});
  const enabled = isPluginEnabled('netbox', state);
  return {
    ...parsed,
    enabled,
  };
}

function normalizeIpv4Cidr(rawCidr: string): string | null {
  const parts = rawCidr.trim().split('/');
  if (parts.length !== 2) return null;
  const ip = parts[0]!.trim();
  const prefix = Number.parseInt(parts[1]!.trim(), 10);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const octets = ip.split('.').map((o) => Number.parseInt(o, 10));
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return null;
  }
  const ipInt =
    ((octets[0]! << 24) >>> 0) |
    ((octets[1]! << 16) >>> 0) |
    ((octets[2]! << 8) >>> 0) |
    (octets[3]! >>> 0);
  const mask = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1) >>> 0);
  const netInt = (ipInt & mask) >>> 0;
  const netIp = [
    (netInt >>> 24) & 0xff,
    (netInt >>> 16) & 0xff,
    (netInt >>> 8) & 0xff,
    netInt & 0xff,
  ].join('.');
  return `${netIp}/${prefix}`;
}

function normalizePrefix(raw: string): { cidr: string; family: 4 | 6 } | null {
  const trimmed = raw.trim();
  if (!trimmed.includes('/')) return null;
  if (trimmed.includes(':')) {
    const [, lenStr] = trimmed.split('/');
    const len = Number.parseInt(lenStr ?? '', 10);
    if (!Number.isInteger(len) || len < 0 || len > 128) return null;
    return { cidr: trimmed, family: 6 };
  }
  const norm = normalizeIpv4Cidr(trimmed);
  return norm ? { cidr: norm, family: 4 } : null;
}

function ensureHostCidr(rawIp: string, defaultPrefix = 32): string | null {
  const trimmed = rawIp.trim();
  if (!trimmed) return null;
  if (trimmed.includes('/')) return trimmed;
  if (trimmed.includes(':')) return `${trimmed}/128`;
  return `${trimmed}/${defaultPrefix}`;
}

export function buildNetBoxSyncPlan(state: Partial<DesiredState>): NetBoxSyncPlan {
  const config = NetBoxConfigSchema.parse(state.netbox ?? {});
  const syncCfg = config.sync;
  const hostname = state.system?.hostname?.trim() || 'axonwall-fw';
  const domain = state.system?.domain?.trim() || 'axonwall.local';
  const primaryIp = resolveApplianceLanIp(state);

  const vrfs: NetBoxPlannedVrf[] = [];
  if (syncCfg.syncVrfs) {
    for (const vrf of state.vrfs ?? []) {
      vrfs.push({
        name: vrf.name,
        rd: vrf.tableId ? `65000:${vrf.tableId}` : undefined,
        enforceUnique: true,
        description: vrf.description || `Axonwall VRF ${vrf.name}`,
      });
    }
  }

  const vlans: NetBoxPlannedVlan[] = [];
  if (syncCfg.syncVlans) {
    for (const vlan of state.vlans ?? []) {
      vlans.push({
        vid: vlan.tag,
        name: vlan.vlanInterface || `vlan${vlan.tag}`,
        parentInterface: vlan.parentInterface,
        description: vlan.description || `802.1Q VLAN ${vlan.tag} on ${vlan.parentInterface}`,
      });
    }
  }

  const interfaces: NetBoxPlannedInterface[] = [];
  const prefixMap = new Map<string, NetBoxPlannedPrefix>();
  const ipMap = new Map<string, NetBoxPlannedIpAddress>();

  const addPrefix = (raw: string | undefined, description: string, vrf?: string) => {
    if (!syncCfg.syncPrefixes || !raw) return;
    const norm = normalizePrefix(raw);
    if (!norm) return;
    if (!prefixMap.has(norm.cidr)) {
      prefixMap.set(norm.cidr, {
        prefix: norm.cidr,
        family: norm.family,
        vrf,
        status: 'active',
        description,
      });
    }
  };

  const addIp = (entry: NetBoxPlannedIpAddress) => {
    const key = `${entry.address}|${entry.vrf ?? ''}`;
    if (!ipMap.has(key)) {
      ipMap.set(key, entry);
    }
  };

  for (const iface of state.interfaces ?? []) {
    const ip4 = (iface.ipv4Address || (iface as { address?: string }).address || '').trim();
    const ip6 = (iface.ipv6Address || '').trim();
    const devName = iface.device || iface.name;
    if (syncCfg.syncInterfaces) {
      interfaces.push({
        name: devName,
        device: hostname,
        type: 'other',
        enabled: iface.enabled !== false,
        mtu: iface.mtu ?? 1500,
        role: iface.role || 'lan',
        ipv4Address: ip4 || undefined,
        ipv6Address: ip6 || undefined,
        description: iface.description || `Axonwall ${iface.role} (${iface.name})`,
      });
    }
    if (ip4) {
      addPrefix(ip4, `Interface ${iface.name} (${devName}) IPv4 subnet`);
      const addr = ensureHostCidr(ip4, 24);
      if (addr) {
        addIp({
          address: addr,
          interfaceName: devName,
          status: 'active',
          dnsName: iface.role === 'lan' ? `${hostname}.${domain}` : undefined,
          description: `Interface ${iface.name} (${devName})`,
        });
      }
    }
    if (ip6) {
      addPrefix(ip6, `Interface ${iface.name} (${devName}) IPv6 subnet`);
      const addr6 = ensureHostCidr(ip6, 64);
      if (addr6) {
        addIp({
          address: addr6,
          interfaceName: devName,
          status: 'active',
          description: `Interface ${iface.name} (${devName}) IPv6`,
        });
      }
    }
  }

  if (syncCfg.syncInterfaces) {
    for (const vlan of state.vlans ?? []) {
      interfaces.push({
        name: vlan.vlanInterface || `${vlan.parentInterface}.${vlan.tag}`,
        device: hostname,
        type: 'virtual',
        enabled: true,
        mtu: 1500,
        role: 'vlan',
        description: vlan.description || `VLAN ${vlan.tag} (${vlan.vlanInterface})`,
      });
    }
    for (const br of state.bridges ?? []) {
      interfaces.push({
        name: br.name,
        device: hostname,
        type: 'bridge',
        enabled: true,
        mtu: 1500,
        role: 'bridge',
        description: br.description || `Bridge (${(br.members ?? []).map((m) => m.interface).join(', ')})`,
      });
    }
    for (const bond of state.bonds ?? []) {
      interfaces.push({
        name: bond.name,
        device: hostname,
        type: 'lag',
        enabled: true,
        mtu: 1500,
        role: 'bond',
        description: bond.description || `LAG ${bond.mode} (${(bond.members ?? []).join(', ')})`,
      });
    }
  }

  if (state.wireguard?.enabled) {
    if (syncCfg.syncInterfaces) {
      interfaces.push({
        name: 'wg0',
        device: hostname,
        type: 'virtual',
        enabled: true,
        mtu: 1420,
        role: 'vpn',
        ipv4Address: state.wireguard.address,
        description: `WireGuard tunnel (UDP/${state.wireguard.listenPort})`,
      });
    }
    if (state.wireguard.address) {
      addPrefix(state.wireguard.address, 'WireGuard tunnel network');
      const wgAddr = ensureHostCidr(state.wireguard.address, 24);
      if (wgAddr) {
        addIp({
          address: wgAddr,
          interfaceName: 'wg0',
          status: 'active',
          description: 'WireGuard local endpoint',
        });
      }
    }
  }

  for (const sub of state.dhcp?.subnets ?? []) {
    addPrefix(sub.subnet, `Kea DHCPv4 subnet (${sub.interface})`);
    for (const stMap of sub.staticMappings ?? []) {
      const hostCidr = ensureHostCidr(stMap.ip, 32);
      if (hostCidr) {
        addIp({
          address: hostCidr,
          status: 'dhcp',
          dnsName: stMap.hostname ? `${stMap.hostname}.${domain}` : undefined,
          description: `DHCP static reservation (${stMap.mac})`,
        });
      }
    }
  }

  if (syncCfg.syncVirtualIps) {
    for (const vip of state.virtualIps ?? []) {
      const vipAddr = ensureHostCidr(vip.ip, 24);
      if (vipAddr) {
        addIp({
          address: vipAddr,
          interfaceName: vip.interface,
          role: vip.type === 'carp' ? 'vip' : 'secondary',
          status: 'active',
          description: vip.description || `Virtual IP (${vip.type}) on ${vip.interface}`,
        });
      }
    }
    for (const vi of state.ha?.vrrpInstances ?? []) {
      for (const rawVip of vi.virtualIps ?? []) {
        const vipAddr = ensureHostCidr(rawVip, 24);
        if (vipAddr) {
          addIp({
            address: vipAddr,
            interfaceName: vi.interface,
            role: 'vip',
            status: 'active',
            description: `HA VRRP VIP (VRID ${vi.vrid} • ${vi.name})`,
          });
        }
      }
    }
  }

  if (state.k3s?.enabled) {
    addPrefix(state.k3s.clusterCidr, 'K3s Pod Cluster CIDR');
    addPrefix(state.k3s.serviceCidr, 'K3s Service ClusterIP CIDR');
  }

  const virtualMachines: NetBoxPlannedVirtualMachine[] = [];
  if (syncCfg.syncVirtualMachines && state.virt) {
    for (const vm of state.virt.vms ?? []) {
      const totalDiskGb = (vm.disks ?? []).reduce((sum, d) => sum + (d.sizeGb ?? 0), 0) || 32;
      const ipMatch = vm.cloudInit?.ipConfig?.match(/\bip=([^\s,]+)/i);
      virtualMachines.push({
        name: vm.name,
        kind: 'kvm',
        vcpus: vm.cores ?? 2,
        memoryMb: vm.memoryMb ?? 2048,
        diskGb: totalDiskGb,
        status: vm.enabled === false ? 'offline' : 'active',
        primaryIp: ipMatch?.[1] && ipMatch[1].toLowerCase() !== 'dhcp' ? ipMatch[1] : undefined,
        comments: `KVM VM #${vm.vmid} (${vm.osType || 'linux'})`,
      });
    }
    for (const ct of state.virt.containers ?? []) {
      virtualMachines.push({
        name: ct.hostname,
        kind: 'lxc',
        vcpus: ct.cores ?? 2,
        memoryMb: ct.memoryMb ?? 512,
        diskGb: ct.rootfsSizeGb ?? 8,
        status: ct.enabled === false ? 'offline' : 'active',
        comments: `LXC CT #${ct.ctid} (${ct.template})`,
      });
    }
  }

  const extraDevices: NetBoxPlannedExtraDevice[] = [];
  const cables: NetBoxPlannedCable[] = [];
  const sitePrefixSlug = (config.siteSlug || hostname || 'axonwall').toLowerCase();
  const wanUplinkName = `${sitePrefixSlug}-wan-uplink`;
  const enabledIfaces = (state.interfaces ?? []).filter((i) => i.enabled !== false);
  const lanIf = enabledIfaces.find((i) => i.role === 'lan') || enabledIfaces.find((i) => i.role === 'opt');
  const lanDevName = lanIf?.device || lanIf?.name || 'eth0';
  const wanIf = enabledIfaces.find((i) => i.role === 'wan' || i.role === 'wan-delegated');
  const localLanIps = new Set<string>();
  for (const li of enabledIfaces) {
    if (li.role === 'lan' || li.role === 'opt') {
      const bare = (li.ipv4Address || '').split('/')[0]?.trim();
      if (bare) localLanIps.add(bare);
    }
  }
  for (const vi of state.ha?.vrrpInstances ?? []) {
    for (const vip of vi.virtualIps ?? []) {
      const bare = vip.split('/')[0]?.trim();
      if (bare) localLanIps.add(bare);
    }
  }

  const borderFleetEdges = (state.fleet?.nodes ?? []).filter((sat) => {
    if (sat.role !== 'edge-ngfw') return false;
    if (sat.edgePlacement === 'dedicated' || sat.edgePlacement === 'hosted') return true;
    if (sat.portForwards?.some((pf) => localLanIps.has(pf.targetIp?.trim() || ''))) return true;
    return false;
  });

  let addedWanNode = false;
  const ensureWanUplink = () => {
    if (addedWanNode) return;
    addedWanNode = true;
    extraDevices.push({
      name: wanUplinkName,
      role: 'WAN Uplink',
      status: 'active',
      comments: `Auto-detected ISP WAN uplink for ${config.siteName}`,
    });
    interfaces.push({
      name: 'wan0',
      device: wanUplinkName,
      type: 'other',
      enabled: true,
      mtu: 1500,
      role: 'wan',
      description: 'ISP WAN Hand-off',
    });
  };

  for (const edge of borderFleetEdges) {
    ensureWanUplink();
    const edgeName = edge.name || edge.id;
    const edgeWanIf = edge.wanInterface || 'eth1';
    const edgeLanIf = edge.lanInterface || 'eth0';
    const isBreakGlass = edge.edgeRole === 'break-glass';
    extraDevices.push({
      name: edgeName,
      role: 'Edge UKI',
      primaryIp: edge.lanAddress || edge.wanAddress || edge.ip,
      status: isBreakGlass ? 'staged' : 'active',
      comments: `Zero-Shell Edge UKI (${edge.edgePlacement || 'dedicated'}${edge.edgeRole ? ` / ${edge.edgeRole}` : ''})`,
    });
    if (syncCfg.syncInterfaces) {
      interfaces.push(
        {
          name: edgeWanIf,
          device: edgeName,
          type: 'other',
          enabled: true,
          mtu: 1500,
          role: 'wan',
          ipv4Address: edge.wanAddress,
          description: `Edge UKI WAN (${edge.edgeRole || 'border'})`,
        },
        {
          name: edgeLanIf,
          device: edgeName,
          type: 'other',
          enabled: true,
          mtu: 1500,
          role: 'lan',
          ipv4Address: edge.lanAddress,
          description: 'Edge UKI LAN Transit',
        },
      );
      if (edge.syncInterface) {
        interfaces.push({
          name: edge.syncInterface,
          device: edgeName,
          type: 'other',
          enabled: true,
          mtu: 1500,
          role: 'sync',
          ipv4Address: edge.syncAddress,
          description: 'Edge UKI VRRP/Sync',
        });
      }
    }
    cables.push(
      {
        aDevice: wanUplinkName,
        aInterface: 'wan0',
        bDevice: edgeName,
        bInterface: edgeWanIf,
        type: 'smf-os2',
        status: isBreakGlass ? 'planned' : 'connected',
        label: `ISP WAN → ${edgeName}`,
      },
      {
        aDevice: edgeName,
        aInterface: edgeLanIf,
        bDevice: hostname,
        bInterface: lanDevName,
        type: 'cat6a',
        status: isBreakGlass ? 'planned' : 'connected',
        label: `LAN Transit (${edgeName} → ${hostname})`,
      },
    );
  }

  if (state.hostedEdge?.enabled) {
    const heName = state.hostedEdge.hostname?.trim() || `${hostname}-edge`;
    const alreadyAdded = extraDevices.some((d) => d.name.toLowerCase() === heName.toLowerCase());
    if (!alreadyAdded) {
      ensureWanUplink();
      const heWanIf = state.hostedEdge.wan?.bridgeName || state.hostedEdge.wan?.hostDevice || 'br-wan';
      const heLanIf = state.hostedEdge.lan?.bridgeName || 'br-lan';
      extraDevices.push({
        name: heName,
        role: 'Edge UKI',
        primaryIp: state.hostedEdge.lan?.edgeAddress || state.hostedEdge.wan?.ipv4Address,
        status: 'active',
        comments: `Hosted Edge UKI VM (${state.hostedEdge.runtime || 'libvirt'}) on ${hostname}`,
      });
      if (syncCfg.syncInterfaces) {
        interfaces.push(
          {
            name: heWanIf,
            device: heName,
            type: 'bridge',
            enabled: true,
            mtu: 1500,
            role: 'wan',
            ipv4Address: state.hostedEdge.wan?.ipv4Address,
            description: 'Hosted Edge WAN Bridge',
          },
          {
            name: heLanIf,
            device: heName,
            type: 'bridge',
            enabled: true,
            mtu: 1500,
            role: 'lan',
            ipv4Address: state.hostedEdge.lan?.edgeAddress,
            description: 'Hosted Edge LAN Bridge',
          },
        );
      }
      cables.push(
        {
          aDevice: wanUplinkName,
          aInterface: 'wan0',
          bDevice: heName,
          bInterface: heWanIf,
          type: 'smf-os2',
          status: 'connected',
          label: `ISP WAN → ${heName}`,
        },
        {
          aDevice: heName,
          aInterface: heLanIf,
          bDevice: hostname,
          bInterface: lanDevName,
          type: 'cat6a',
          status: 'connected',
          label: `LAN Transit (${heName} → ${hostname})`,
        },
      );
    }
  } else if (borderFleetEdges.length === 0 && wanIf) {
    ensureWanUplink();
    cables.push({
      aDevice: wanUplinkName,
      aInterface: 'wan0',
      bDevice: hostname,
      bInterface: wanIf.device || wanIf.name,
      type: 'smf-os2',
      status: 'connected',
      label: `ISP WAN → ${hostname}`,
    });
  }

  const prefixes = Array.from(prefixMap.values());
  const ipAddresses = Array.from(ipMap.values());
  const totalObjects =
    vrfs.length +
    vlans.length +
    interfaces.length +
    prefixes.length +
    ipAddresses.length +
    virtualMachines.length +
    extraDevices.length +
    cables.length +
    1; // appliance device

  return {
    site: {
      name: config.siteName,
      slug: config.siteSlug,
    },
    device: {
      hostname,
      domain,
      primaryIp: primaryIp || undefined,
      siteSlug: config.siteSlug,
    },
    vrfs,
    vlans,
    interfaces,
    prefixes,
    ipAddresses,
    virtualMachines,
    ...(extraDevices.length > 0 ? { extraDevices } : {}),
    ...(cables.length > 0 ? { cables } : {}),
    k3sCluster: {
      enabled: Boolean(state.k3s?.enabled),
      cniPlugin: state.k3s?.cniPlugin ?? 'flannel',
      clusterCidr: state.k3s?.clusterCidr ?? '10.42.0.0/16',
      serviceCidr: state.k3s?.serviceCidr ?? '10.43.0.0/16',
      haTopology: state.k3s?.haTopology ?? 'embedded-etcd',
    },
    summary: {
      vrfsCount: vrfs.length,
      vlansCount: vlans.length,
      interfacesCount: interfaces.length,
      prefixesCount: prefixes.length,
      ipAddressesCount: ipAddresses.length,
      virtualMachinesCount: virtualMachines.length,
      totalObjects,
    },
  };
}

export function compileNetBoxBundle(state: Partial<DesiredState>): CompiledNetBoxBundle {
  const config = resolveNetBoxConfig(state);
  const k3sDependencyMet = isPluginEnabled('core-k3s', state);
  const enabled = config.enabled && k3sDependencyMet;
  const lanIp = resolveApplianceLanIp(state);
  const namespace = config.namespace || 'netbox';
  const domain = config.domain || 'netbox.axonwall.local';
  const proto = config.ingressTls ? 'https' : 'http';
  const endpointUrl = config.externalUrl?.trim() || `${proto}://${domain}`;
  const internalServiceUrl = `http://netbox.${namespace}.svc.cluster.local:${config.servicePort}`;

  const ldap = config.ldapAuth;
  const baseDn =
    ldap.baseDn?.trim() ||
    state.identity?.baseDn?.trim() ||
    deriveBaseDn(state.system?.domain || 'axonwall.local');
  const shape = directoryShapeFromState({ ...state, identity: { ...state.identity, baseDn } });
  const bindDn = ldap.bindDn?.trim() || `cn=svc-netbox,${shape.serviceAccountBase}`;
  const ldapUrl =
    ldap.url && ldap.url !== 'ldap://127.0.0.1:389' ? ldap.url : shape.uri;
  const podLdapUrl = rewritePodLdapUrl(ldapUrl, lanIp);
  // Fail closed to local auth when the directory URL cannot be made
  // pod-reachable (loopback URL + unknown LAN IP): emitting an LDAP
  // backend pointing at a placeholder/loopback host hangs every
  // authenticated request, including local admin and API tokens.
  const ldapEnabled = ldap.enabled && podLdapUrl !== '';
  const groupTypeClass = shape.groupMemberAttr === 'member' ? 'GroupOfNamesType' : 'PosixGroupType';

  const allowedHosts = Array.from(
    new Set(
      [
        domain,
        'netbox',
        `netbox.${namespace}.svc.cluster.local`,
        'localhost',
        '127.0.0.1',
        ...(lanIp ? [lanIp] : []),
      ].filter(Boolean),
    ),
  );
  const useXForwardedHost = Boolean(
    (config as { trustedProxy?: boolean; useXForwardedHost?: boolean }).trustedProxy ||
      (config as { useXForwardedHost?: boolean }).useXForwardedHost,
  );
  const csrfOrigins = [
    `https://${domain}`,
    `http://${domain}`,
    `http://127.0.0.1:${config.servicePort}`,
    ...(lanIp ? [`https://${lanIp}`, `http://${lanIp}:${config.servicePort}`] : []),
  ];

  const extraPy = [
    '# Axonwall-managed NetBox runtime overrides',
    "BASE_PATH = 'netbox/'",
    "X_FRAME_OPTIONS = 'SAMEORIGIN'",
    `ALLOWED_HOSTS = ${JSON.stringify(allowedHosts)}`,
    `CSRF_TRUSTED_ORIGINS = ${JSON.stringify(csrfOrigins)}`,
    "SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')",
    `USE_X_FORWARDED_HOST = ${useXForwardedHost ? 'True' : 'False'}`,
    'METRICS_ENABLED = True',
    `TIME_ZONE = ${JSON.stringify(state.system?.timezone || 'UTC')}`,
    '',
  ].join('\n');

  const adminGroupDns = (ldap.adminGroups.length ? ldap.adminGroups : ['axonwall-admin', 'netbox-admin']).map((g) =>
    groupDnForShape(shape, g),
  );
  const operatorGroupDns = (
    ldap.operatorGroups.length ? ldap.operatorGroups : ['axonwall-operator', 'netbox-operator']
  ).map((g) => groupDnForShape(shape, g));
  const readonlyGroupDns = (
    ldap.readonlyGroups.length ? ldap.readonlyGroups : ['axonwall-readonly', 'netbox-readonly']
  ).map((g) => groupDnForShape(shape, g));
  const orGroupQuery = (dns: string[]) => {
    const unique = Array.from(new Set(dns.filter(Boolean)));
    if (unique.length === 0) return 'LDAPGroupQuery("")';
    if (unique.length === 1) return `LDAPGroupQuery(${JSON.stringify(unique[0])})`;
    return `(${unique.map((dn) => `LDAPGroupQuery(${JSON.stringify(dn)})`).join(' | ')})`;
  };

  const ldapConfigPy = ldapEnabled
    ? [
        `# Axonwall directory integration (${shape.backend}, cn=svc-netbox)`,
        'import os',
        'import ldap',
        `from django_auth_ldap.config import LDAPGroupQuery, LDAPSearch, ${groupTypeClass}`,
        '',
        `AUTH_LDAP_SERVER_URI = ${JSON.stringify(podLdapUrl)}`,
        `AUTH_LDAP_BIND_DN = ${JSON.stringify(bindDn)}`,
        "AUTH_LDAP_BIND_PASSWORD = os.environ.get('AUTH_LDAP_BIND_PASSWORD', '')",
        ...(podLdapUrl.toLowerCase().startsWith('ldaps://')
          ? (ldap as { insecureSkipTlsVerify?: boolean }).insecureSkipTlsVerify === true
            ? [
                '# WARNING: insecureSkipTlsVerify=true explicitly opted in (break-glass)',
                'ldap.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_NEVER)',
                'AUTH_LDAP_GLOBAL_OPTIONS = {ldap.OPT_X_TLS_REQUIRE_CERT: ldap.OPT_X_TLS_NEVER}',
              ]
            : [
                'ldap.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)',
                'AUTH_LDAP_GLOBAL_OPTIONS = {ldap.OPT_X_TLS_REQUIRE_CERT: ldap.OPT_X_TLS_DEMAND}',
                "_ldap_ca = os.environ.get('AUTH_LDAP_CA_CERT_FILE') or ('/etc/netbox/config/ldap/ca.crt' if os.path.isfile('/etc/netbox/config/ldap/ca.crt') else '')",
                'if _ldap_ca:',
                '    ldap.set_option(ldap.OPT_X_TLS_CACERTFILE, _ldap_ca)',
                '    AUTH_LDAP_GLOBAL_OPTIONS[ldap.OPT_X_TLS_CACERTFILE] = _ldap_ca',
                'ldap.set_option(ldap.OPT_X_TLS_NEWCTX, 0)',
                'AUTH_LDAP_GLOBAL_OPTIONS[ldap.OPT_X_TLS_NEWCTX] = 0',
              ]
          : []),
        'AUTH_LDAP_CONNECTION_OPTIONS = {',
        '    ldap.OPT_REFERRALS: 0,',
        '    ldap.OPT_NETWORK_TIMEOUT: 5,',
        '    ldap.OPT_TIMEOUT: 10,',
        '}',
        `AUTH_LDAP_START_TLS = ${Boolean((ldap as { startTls?: boolean }).startTls) ? 'True' : 'False'}`,
        '',
        'AUTH_LDAP_USER_SEARCH = LDAPSearch(',
        `    ${JSON.stringify(shape.userSearchBase)},`,
        '    ldap.SCOPE_SUBTREE,',
        '    "(uid=%(user)s)",',
        ')',
        'AUTH_LDAP_GROUP_SEARCH = LDAPSearch(',
        `    ${JSON.stringify(shape.groupSearchBase)},`,
        '    ldap.SCOPE_SUBTREE,',
        `    ${JSON.stringify(`(objectClass=${shape.groupObjectClass})`)},`,
        ')',
        `AUTH_LDAP_GROUP_TYPE = ${groupTypeClass}()`,
        '',
        'AUTH_LDAP_USER_ATTR_MAP = {',
        '    "first_name": "givenName",',
        '    "last_name": "sn",',
        '    "email": "mail",',
        '}',
        '',
        'AUTH_LDAP_USER_FLAGS_BY_GROUP = {',
        `    "is_active": ${orGroupQuery([...adminGroupDns, ...operatorGroupDns, ...readonlyGroupDns])},`,
        `    "is_staff": ${orGroupQuery([...adminGroupDns, ...operatorGroupDns])},`,
        `    "is_superuser": ${orGroupQuery(adminGroupDns)},`,
        '}',
        'AUTH_LDAP_ALWAYS_UPDATE_USER = True',
        'AUTH_LDAP_FIND_GROUP_PERMS = True',
        '',
      ].join('\n')
    : '# Directory authentication disabled in /etc/eluvixos/services.yaml\n';

  const unboundOverrides =
    enabled && config.syncUnboundDns && lanIp
      ? buildUnboundLocalDataOverride('Auto-generated by Axonwall NetBox Plugin Compiler', domain, lanIp)
      : '';

  const syncPlan = buildNetBoxSyncPlan(state);

  let k3sManifestsYaml = '';
  if (enabled) {
    const tlsBlock = config.ingressTls
      ? [
          '  tls:',
          '    - hosts:',
          `        - ${yamlStr(domain)}`,
          '      secretName: netbox-tls',
        ].join('\n')
      : '';

    const ingressDoc = config.ingressEnabled
      ? [
          '---',
          'apiVersion: networking.k8s.io/v1',
          'kind: Ingress',
          'metadata:',
          '  name: netbox-ingress',
          `  namespace: ${yamlStr(namespace)}`,
          '  annotations:',
          '    traefik.ingress.kubernetes.io/router.entrypoints: web,websecure',
          'spec:',
          ...(tlsBlock ? [tlsBlock] : []),
          '  rules:',
          `    - host: ${yamlStr(domain)}`,
          '      http:',
          '        paths:',
          '          - path: /',
          '            pathType: Prefix',
          '            backend:',
          '              service:',
          '                name: netbox',
          '                port:',
          `                  number: ${config.servicePort}`,
        ].join('\n')
      : '';

    const sharedNetBoxEnv = [
      '            - name: DB_HOST',
      '              value: "netbox-postgres"',
      '            - name: DB_PORT',
      '              value: "5432"',
      '            - name: DB_NAME',
      '              value: "netbox"',
      '            - name: DB_USER',
      '              value: "netbox"',
      '            - name: DB_PASSWORD',
      '              valueFrom:',
      '                secretKeyRef:',
      '                  name: netbox-secrets',
      '                  key: db_password',
      '            - name: REDIS_HOST',
      '              value: "netbox-valkey"',
      '            - name: REDIS_PORT',
      '              value: "6379"',
      '            - name: REDIS_DATABASE',
      '              value: "0"',
      '            - name: REDIS_PASSWORD',
      '              valueFrom:',
      '                secretKeyRef:',
      '                  name: netbox-secrets',
      '                  key: redis_password',
      '            - name: REDIS_CACHE_HOST',
      '              value: "netbox-valkey"',
      '            - name: REDIS_CACHE_PORT',
      '              value: "6379"',
      '            - name: REDIS_CACHE_DATABASE',
      '              value: "1"',
      '            - name: REDIS_CACHE_PASSWORD',
      '              valueFrom:',
      '                secretKeyRef:',
      '                  name: netbox-secrets',
      '                  key: redis_password',
      '            - name: SECRET_KEY',
      '              valueFrom:',
      '                secretKeyRef:',
      '                  name: netbox-secrets',
      '                  key: secret_key',
      '            - name: SKIP_SUPERUSER',
      '              value: "false"',
      '            - name: SUPERUSER_NAME',
      `              value: ${yamlStr(config.superuserUsername)}`,
      '            - name: SUPERUSER_EMAIL',
      `              value: ${yamlStr(config.superuserEmail)}`,
      '            - name: SUPERUSER_PASSWORD',
      '              valueFrom:',
      '                secretKeyRef:',
      '                  name: netbox-secrets',
      '                  key: superuser_password',
      '            - name: SUPERUSER_API_TOKEN',
      '              valueFrom:',
      '                secretKeyRef:',
      '                  name: netbox-secrets',
      '                  key: superuser_api_token',
      '            - name: REMOTE_AUTH_ENABLED',
      `              value: ${yamlStr(ldapEnabled ? 'True' : 'False')}`,
      ...(ldapEnabled
        ? [
            '            - name: REMOTE_AUTH_BACKEND',
            '              value: "netbox.authentication.LDAPBackend"',
            '            - name: AUTH_LDAP_BIND_PASSWORD',
            '              valueFrom:',
            '                secretKeyRef:',
            '                  name: netbox-secrets',
            '                  key: ldap_bind_password',
          ]
        : []),
    ];

    const sharedNetBoxMounts = [
      '            - name: netbox-media',
      '              mountPath: /opt/netbox/netbox/media',
      '            - name: netbox-extra-config',
      '              mountPath: /etc/netbox/config/extra.py',
      '              subPath: extra.py',
      ...(ldapEnabled
        ? [
            '            - name: netbox-extra-config',
            '              mountPath: /etc/netbox/config/ldap/ldap_config.py',
            '              subPath: ldap_config.py',
          ]
        : []),
    ];

    const docs = [
      [
        '# Auto-generated by Axonwall NetBox Plugin Compiler — do not edit manually',
        'apiVersion: v1',
        'kind: Namespace',
        'metadata:',
        `  name: ${yamlStr(namespace)}`,
        '  labels:',
        '    app.kubernetes.io/managed-by: axonwall',
      ].join('\n'),
      [
        '---',
        'apiVersion: v1',
        'kind: ConfigMap',
        'metadata:',
        '  name: netbox-extra-config',
        `  namespace: ${yamlStr(namespace)}`,
        'data:',
        '  extra.py: |',
        indentMultiline(extraPy.trimEnd(), 4),
        '  ldap_config.py: |',
        indentMultiline(ldapConfigPy.trimEnd(), 4),
      ].join('\n'),
      [
        '---',
        'apiVersion: v1',
        'kind: Secret',
        'metadata:',
        '  name: netbox-secrets',
        `  namespace: ${yamlStr(namespace)}`,
        'type: Opaque',
        'stringData:',
        '  db_password: "__AXONWALL_NETBOX_DB_PASSWORD__"',
        '  redis_password: "__AXONWALL_NETBOX_REDIS_PASSWORD__"',
        '  secret_key: "__AXONWALL_NETBOX_SECRET_KEY__"',
        '  superuser_password: "__AXONWALL_NETBOX_SUPERUSER_PASSWORD__"',
        '  superuser_api_token: "__AXONWALL_NETBOX_API_TOKEN__"',
        '  ldap_bind_password: "__AXONWALL_NETBOX_LDAP_BIND_PASSWORD__"',
      ].join('\n'),
      [
        '---',
        'apiVersion: v1',
        'kind: PersistentVolumeClaim',
        'metadata:',
        '  name: netbox-postgres-data',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        '  accessModes:',
        '    - ReadWriteOnce',
        `  storageClassName: ${yamlStr(config.storageClass)}`,
        '  resources:',
        '    requests:',
        `      storage: ${yamlStr(`${config.postgresStorageGb}Gi`)}`,
      ].join('\n'),
      [
        '---',
        'apiVersion: v1',
        'kind: PersistentVolumeClaim',
        'metadata:',
        '  name: netbox-media',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        '  accessModes:',
        '    - ReadWriteOnce',
        `  storageClassName: ${yamlStr(config.storageClass)}`,
        '  resources:',
        '    requests:',
        `      storage: ${yamlStr(`${config.mediaStorageGb}Gi`)}`,
      ].join('\n'),
      [
        '---',
        'apiVersion: apps/v1',
        'kind: StatefulSet',
        'metadata:',
        '  name: netbox-postgres',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        '  serviceName: netbox-postgres',
        '  replicas: 1',
        '  selector:',
        '    matchLabels:',
        '      app: netbox-postgres',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: netbox-postgres',
        '    spec:',
        '      containers:',
        '        - name: postgres',
        `          image: ${yamlStr(config.postgresImage)}`,
        '          ports:',
        '            - containerPort: 5432',
        '          env:',
        '            - name: POSTGRES_DB',
        '              value: "netbox"',
        '            - name: POSTGRES_USER',
        '              value: "netbox"',
        '            - name: POSTGRES_PASSWORD',
        '              valueFrom:',
        '                secretKeyRef:',
        '                  name: netbox-secrets',
        '                  key: db_password',
        '            - name: PGDATA',
        '              value: "/var/lib/postgresql/data/pgdata"',
        '          readinessProbe:',
        '            exec:',
        '              command: ["pg_isready", "-U", "netbox"]',
        '            initialDelaySeconds: 10',
        '            periodSeconds: 10',
        '          volumeMounts:',
        '            - name: pgdata',
        '              mountPath: /var/lib/postgresql/data',
        '      volumes:',
        '        - name: pgdata',
        '          persistentVolumeClaim:',
        '            claimName: netbox-postgres-data',
      ].join('\n'),
      [
        '---',
        'apiVersion: v1',
        'kind: Service',
        'metadata:',
        '  name: netbox-postgres',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        '  selector:',
        '    app: netbox-postgres',
        '  ports:',
        '    - name: postgres',
        '      port: 5432',
        '      targetPort: 5432',
      ].join('\n'),
      [
        '---',
        'apiVersion: apps/v1',
        'kind: StatefulSet',
        'metadata:',
        '  name: netbox-valkey',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        '  serviceName: netbox-valkey',
        '  replicas: 1',
        '  selector:',
        '    matchLabels:',
        '      app: netbox-valkey',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: netbox-valkey',
        '    spec:',
        '      containers:',
        '        - name: valkey',
        `          image: ${yamlStr(config.valkeyImage)}`,
        '          command:',
        '            - sh',
        '            - -c',
        '            - exec valkey-server --appendonly yes --requirepass "$VALKEY_PASSWORD"',
        '          ports:',
        '            - containerPort: 6379',
        '          env:',
        '            - name: VALKEY_PASSWORD',
        '              valueFrom:',
        '                secretKeyRef:',
        '                  name: netbox-secrets',
        '                  key: redis_password',
      ].join('\n'),
      [
        '---',
        'apiVersion: v1',
        'kind: Service',
        'metadata:',
        '  name: netbox-valkey',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        '  selector:',
        '    app: netbox-valkey',
        '  ports:',
        '    - name: redis',
        '      port: 6379',
        '      targetPort: 6379',
      ].join('\n'),
      [
        '---',
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: netbox',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        `  replicas: ${config.replicas}`,
        '  strategy:',
        '    type: Recreate',
        '  selector:',
        '    matchLabels:',
        '      app: netbox',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: netbox',
        '    spec:',
        '      containers:',
        '        - name: netbox',
        `          image: ${yamlStr(config.image)}`,
        '          ports:',
        '            - containerPort: 8080',
        '          env:',
        ...sharedNetBoxEnv,
        '          readinessProbe:',
        '            httpGet:',
        '              path: /netbox/login/',
        '              port: 8080',
        // Django ALLOWED_HOSTS rejects the pod-IP Host kubelet
        // sends by default; probe as the public domain instead.
        '              httpHeaders:',
        '                - name: Host',
        `                  value: ${yamlStr(domain)}`,
        '            initialDelaySeconds: 45',
        '            periodSeconds: 15',
        '          volumeMounts:',
        ...sharedNetBoxMounts,
        '      volumes:',
        '        - name: netbox-media',
        '          persistentVolumeClaim:',
        '            claimName: netbox-media',
        '        - name: netbox-extra-config',
        '          configMap:',
        '            name: netbox-extra-config',
      ].join('\n'),
      [
        '---',
        'apiVersion: v1',
        'kind: Service',
        'metadata:',
        '  name: netbox',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        '  selector:',
        '    app: netbox',
        '  ports:',
        '    - name: http',
        `      port: ${config.servicePort}`,
        '      targetPort: 8080',
      ].join('\n'),
      [
        '---',
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: netbox-worker',
        `  namespace: ${yamlStr(namespace)}`,
        'spec:',
        `  replicas: ${config.workerReplicas}`,
        '  strategy:',
        '    type: Recreate',
        '  selector:',
        '    matchLabels:',
        '      app: netbox-worker',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: netbox-worker',
        '    spec:',
        // rqworker crashloops on missing tables until the web
        // container finishes first-boot migrations; wait for the
        // schema instead of crashlooping.
        '      initContainers:',
        '        - name: wait-for-migrations',
        `          image: ${yamlStr(config.image)}`,
        '          command:',
        '            - sh',
        '            - -c',
        '            - |',
        '              until /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate --check >/dev/null 2>&1; do',
        '                echo "waiting for NetBox migrations"',
        '                sleep 5',
        '              done',
        '          env:',
        ...sharedNetBoxEnv,
        '          volumeMounts:',
        ...sharedNetBoxMounts,
        '      containers:',
        '        - name: netbox-worker',
        `          image: ${yamlStr(config.image)}`,
        '          command:',
        '            - /opt/netbox/venv/bin/python',
        '            - /opt/netbox/netbox/manage.py',
        '            - rqworker',
        '          env:',
        ...sharedNetBoxEnv,
        '          volumeMounts:',
        ...sharedNetBoxMounts,
        '      volumes:',
        '        - name: netbox-media',
        '          persistentVolumeClaim:',
        '            claimName: netbox-media',
        '        - name: netbox-extra-config',
        '          configMap:',
        '            name: netbox-extra-config',
      ].join('\n'),
    ];

    if (ingressDoc) {
      docs.push(ingressDoc);
    }

    k3sManifestsYaml = `${docs.join('\n')}\n`;
  }

  return {
    enabled,
    k3sDependencyMet,
    config,
    namespace,
    domain,
    endpointUrl,
    internalServiceUrl,
    lanIp,
    baseDn,
    bindDn,
    podLdapUrl,
    extraPy,
    ldapConfigPy,
    unboundOverrides,
    k3sManifestsYaml,
    syncPlan,
  };
}
