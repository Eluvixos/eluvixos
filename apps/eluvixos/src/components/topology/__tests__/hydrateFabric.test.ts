import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '@eluvixos/lib/schemas';
import { evaluateFabricHealth } from '@eluvixos/lib/compile/topology';
import { hydrateFabricGraph } from '../hydrateFabric';
import { computeFocusNeighborhood } from '../types';
import { autoLayoutTopologyNodes } from '../autoLayout';

describe('hydrateFabricGraph Edge UKI & WAN auto-detection', () => {
  it('routes WAN through dedicated fleet Edge UKIs (suzuki, kabuki, sukiyaki) instead of directly to klaxon and lays them out left-to-right', () => {
    const state = DesiredStateSchema.parse({
      system: { hostname: 'klaxon', domain: 'axonwall.local' },
      capabilities: { firewallEnabled: true, k3sEnabled: true },
      interfaces: [
        { name: 'wan', device: 'eth1', role: 'wan', type: 'static', enabled: true, ipv4Address: '148.135.193.202/27' },
        { name: 'lan', device: 'eth0', role: 'lan', type: 'static', enabled: true, ipv4Address: '10.80.0.202/24' },
        { name: 'sync', device: 'eth2', role: 'opt', type: 'static', enabled: true, ipv4Address: '10.0.99.202/24' },
      ],
      ha: {
        enabled: true,
        role: 'master',
        peerAddress: '10.0.99.203',
        syncInterface: 'eth2',
        vrrpInstances: [
          { name: 'VI_LAN', vrid: 52, interface: 'eth0', priority: 150, virtualIps: ['10.80.0.200/24'] },
        ],
      },
      topology: {
        enabled: true,
        peers: [
          { id: 'saxon', name: 'saxon', role: 'edge-ngfw', apiUrl: 'https://10.80.0.203', site: 'kaus', enabled: true },
        ],
      },
      fleet: {
        enabled: true,
        nodes: [
          {
            id: 'suzuki',
            name: 'suzuki',
            role: 'edge-ngfw',
            edgePlacement: 'dedicated',
            edgeRole: 'primary',
            wanInterface: 'eth1',
            lanInterface: 'eth0',
            syncInterface: 'eth2',
            wanAddress: '148.135.193.204/27',
            lanAddress: '10.80.0.204/24',
            syncAddress: '10.0.99.204/24',
            vrrp: { enabled: true, vrid: 51, interface: 'eth1', priority: 200, virtualIps: ['148.135.193.200/27'] },
            portForwards: [{ proto: 'tcp', wanPort: 443, targetIp: '10.80.0.200', targetPort: 443 }],
          },
          {
            id: 'kabuki',
            name: 'kabuki',
            role: 'edge-ngfw',
            edgePlacement: 'dedicated',
            edgeRole: 'standby',
            wanInterface: 'eth1',
            lanInterface: 'eth0',
            syncInterface: 'eth2',
            wanAddress: '148.135.193.205/27',
            lanAddress: '10.80.0.205/24',
            syncAddress: '10.0.99.205/24',
            vrrp: { enabled: true, vrid: 51, interface: 'eth1', priority: 175, virtualIps: ['148.135.193.200/27'] },
          },
          {
            id: 'sukiyaki',
            name: 'sukiyaki',
            role: 'edge-ngfw',
            edgePlacement: 'dedicated',
            edgeRole: 'break-glass',
            wanInterface: 'eth1',
            lanInterface: 'eth0',
            wanAddress: '148.135.193.206/27',
            lanAddress: '10.80.0.206/24',
          },
        ],
      },
    });

    const graph = hydrateFabricGraph(state, null, [], []);

    // WAN must NOT connect directly to klaxon
    expect(graph.cables.some((c) => c.sourceNodeId === 'wan-wan' && c.targetNodeId === 'host-klaxon')).toBe(false);

    // WAN connects to suzuki, kabuki, sukiyaki on eth1
    expect(graph.cables.some((c) => c.sourceNodeId === 'wan-wan' && c.targetNodeId === 'sat-suzuki' && c.targetPortId === 'eth1')).toBe(true);
    expect(graph.cables.some((c) => c.sourceNodeId === 'wan-wan' && c.targetNodeId === 'sat-kabuki' && c.targetPortId === 'eth1')).toBe(true);
    expect(graph.cables.some((c) => c.sourceNodeId === 'wan-wan' && c.targetNodeId === 'sat-sukiyaki' && c.targetPortId === 'eth1')).toBe(true);

    // suzuki and kabuki connect via eth0 LAN transit to klaxon and saxon
    expect(graph.cables.some((c) => c.sourceNodeId === 'sat-suzuki' && c.sourcePortId === 'eth0' && c.targetNodeId === 'host-klaxon' && c.targetPortId === 'eth0')).toBe(true);
    expect(graph.cables.some((c) => c.sourceNodeId === 'sat-suzuki' && c.sourcePortId === 'eth0' && c.targetNodeId === 'peer-saxon')).toBe(true);

    // HA sync cable between klaxon and saxon on eth2
    expect(graph.cables.some((c) => c.sourceNodeId === 'host-klaxon' && c.sourcePortId === 'eth2' && c.targetNodeId === 'peer-saxon' && c.targetPortId === 'eth2')).toBe(true);

    // Tiered layout order: WAN < suzuki < klaxon
    const laidOut = autoLayoutTopologyNodes(graph.nodes);
    const wanX = laidOut.find((n) => n.id === 'wan-wan')!.position.x;
    const suzukiX = laidOut.find((n) => n.id === 'sat-suzuki')!.position.x;
    const klaxonX = laidOut.find((n) => n.id === 'host-klaxon')!.position.x;
    expect(wanX).toBeLessThan(suzukiX);
    expect(suzukiX).toBeLessThan(klaxonX);
  });

  it('auto-detects hostedEdge UKI VM (zeus on ichabod) with wan-delegated interface', () => {
    const state = DesiredStateSchema.parse({
      system: { hostname: 'ichabod', domain: 'oltorf.local' },
      capabilities: { firewallEnabled: true },
      interfaces: [
        { name: 'wan', device: 'enp2s0', role: 'wan-delegated', type: 'dhcp', enabled: true },
        { name: 'lan', device: 'br-lan', role: 'lan', type: 'static', enabled: true, ipv4Address: '10.11.5.2/24' },
      ],
      hostedEdge: {
        enabled: true,
        runtime: 'libvirt',
        hostname: 'zeus',
        placement: 'hosted',
        wan: { hostDevice: 'enp2s0', bridgeName: 'br-wan', attachMode: 'bridge' },
        lan: { bridgeName: 'br-lan', edgeAddress: '10.11.5.1/24', hostAddress: '10.11.5.2/24' },
      },
    });

    const graph = hydrateFabricGraph(state, null, [], []);
    expect(graph.nodes.some((n) => n.id === 'edge-zeus' && n.metadata?.isBorderEdge === true)).toBe(true);
    expect(graph.cables.some((c) => c.sourceNodeId === 'wan-wan' && c.targetNodeId === 'edge-zeus' && c.targetPortId === 'br-wan')).toBe(true);
    expect(graph.cables.some((c) => c.sourceNodeId === 'edge-zeus' && c.sourcePortId === 'br-lan' && c.targetNodeId === 'host-ichabod' && c.targetPortId === 'br-lan')).toBe(true);
    expect(graph.cables.some((c) => c.sourceNodeId === 'wan-wan' && c.targetNodeId === 'host-ichabod')).toBe(false);
  });

  it('connects WAN directly to localHostId when no Edge UKI is configured', () => {
    const state = DesiredStateSchema.parse({
      system: { hostname: 'solo-fw', domain: 'axonwall.local' },
      capabilities: { firewallEnabled: true },
      interfaces: [
        { name: 'wan', device: 'eth1', role: 'wan', type: 'dhcp', enabled: true },
        { name: 'lan', device: 'eth0', role: 'lan', type: 'static', enabled: true, ipv4Address: '192.168.1.1/24' },
      ],
    });

    const graph = hydrateFabricGraph(state, null, [], []);
    expect(graph.cables.some((c) => c.sourceNodeId === 'wan-wan' && c.targetNodeId === 'host-solo-fw' && c.targetPortId === 'eth1')).toBe(true);
  });

  it('hydrates all 3 DCs (Kaus, Oltorf, Hoffman) with zero duplicates, filters ephemeral veth/cni NICs, and wraps tall K3s columns', () => {
    const state = DesiredStateSchema.parse({
      system: { hostname: 'klaxon', domain: 'axonwall.local' },
      capabilities: { firewallEnabled: true, k3sEnabled: true },
      interfaces: [
        { name: 'wan', device: 'eth1', role: 'wan', type: 'static', enabled: true, ipv4Address: '148.135.193.202/27' },
        { name: 'lan', device: 'eth0', role: 'lan', type: 'static', enabled: true, ipv4Address: '10.80.0.202/24' },
      ],
      topology: {
        enabled: true,
        peers: [
          { id: 'saxon', name: 'saxon', role: 'edge-ngfw', apiUrl: 'https://10.80.0.203:2966', site: 'Kaus', enabled: true },
          { id: 'ichabod', name: 'ichabod', role: 'edge-ngfw', apiUrl: 'https://100.64.0.11:2966', site: 'Oltorf', enabled: true },
          { id: 'cosmo', name: 'cosmo', role: 'edge-ngfw', apiUrl: 'https://100.64.0.10:2966', site: 'Hoffman', enabled: true },
        ],
        netboxSources: [
          { id: 'kaus', name: 'Kaus NetBox', datacenter: 'Kaus', apiUrl: 'https://100.64.0.8:2966/netbox', color: '#38bdf8', isLocal: true, enabled: true },
          { id: 'oltorf', name: 'Oltorf NetBox', datacenter: 'Oltorf', apiUrl: 'https://100.64.0.11:2966/netbox', color: '#a78bfa', isLocal: false, enabled: true },
          { id: 'hoffman', name: 'Hoffman NetBox', datacenter: 'Hoffman', apiUrl: 'https://100.64.0.10:2966/netbox', color: '#34d399', isLocal: false, enabled: true },
        ],
        interDcLinks: [
          { id: 'kaus-oltorf', name: 'Kaus ↔ Oltorf', sourceDcId: 'kaus', sourceDevice: 'klaxon', sourceInterface: 'wg2', targetDcId: 'oltorf', targetDevice: 'ichabod', targetInterface: 'wg0', medium: 'wireguard', status: 'installed' },
          { id: 'kaus-hoffman', name: 'Kaus ↔ Hoffman', sourceDcId: 'kaus', sourceDevice: 'klaxon', sourceInterface: 'tailscale0', targetDcId: 'hoffman', targetDevice: 'cosmo', targetInterface: 'tailscale0', medium: 'headscale', status: 'installed' },
        ],
      },
    });

    const fabric = {
      timestamp: new Date().toISOString(),
      local: {
        timestamp: new Date().toISOString(),
        localHostId: 'klaxon',
        nics: [
          { hostId: 'klaxon', device: 'eth0', adminUp: true, carrierUp: true },
          { hostId: 'klaxon', device: 'veth1234abcd', adminUp: true, carrierUp: true },
          { hostId: 'klaxon', device: 'cni0', adminUp: true, carrierUp: true },
          { hostId: 'klaxon', device: 'flannel-wg', adminUp: true, carrierUp: true },
        ],
        tunnels: [],
        transceivers: [],
        vms: [],
        containers: [],
        k3s: {
          available: true,
          nodes: [{ name: 'klaxon', status: 'Ready' }, { name: 'suburban-hello', status: 'Ready', internalIp: '10.80.0.213' }],
          ingresses: [],
          services: Array.from({ length: 9 }, (_, i) => ({
            name: `svc-${i}`,
            namespace: 'default',
            ports: [80],
            readyEndpoints: 1,
          })),
          workloads: [],
          pvcs: [],
          networkPolicies: [],
        },
      },
      peers: [
        {
          peerId: 'ichabod',
          name: 'ichabod',
          role: 'edge-ngfw',
          site: 'Oltorf',
          reachable: true,
          nics: [{ hostId: 'ichabod', device: 'br-lan', adminUp: true, carrierUp: true }, { hostId: 'ichabod', device: 'vnet0', adminUp: true, carrierUp: true }],
          tunnels: [],
          vms: [{ vmid: 100, name: 'axonwall-edge-ngfw', status: 'running' }],
          k3s: {
            available: true,
            nodes: [{ name: 'ichabod', status: 'Ready' }],
            ingresses: [],
            services: [{ name: 'netbox', namespace: 'netbox', ports: [8080], readyEndpoints: 1 }],
            workloads: [{ kind: 'Deployment' as const, name: 'netbox', namespace: 'netbox', readyReplicas: 1, desiredReplicas: 1 }],
            pvcs: [],
            networkPolicies: [],
          },
        },
        {
          peerId: 'cosmo',
          name: 'cosmo',
          role: 'edge-ngfw',
          site: 'Hoffman',
          reachable: true,
          nics: [{ hostId: 'cosmo', device: 'br-lan', adminUp: true, carrierUp: true }],
          tunnels: [],
          vms: [{ vmid: 100, name: 'axonwall-edge-ngfw', status: 'running' }],
        },
      ],
    };

    const multiDc = [
      {
        sourceId: 'kaus',
        name: 'Kaus NetBox',
        datacenter: 'Kaus',
        color: '#38bdf8',
        available: true,
        sites: ['Kaus'],
        devices: [{ name: 'klaxon', role: 'Core Firewall' }, { name: 'saxon', role: 'Core Firewall' }, { name: 'suburban-hello', role: 'K3s Node' }],
        interfaces: [],
        cables: [],
        prefixes: [],
        vlans: [],
      },
      {
        sourceId: 'oltorf',
        name: 'Oltorf NetBox',
        datacenter: 'Oltorf',
        color: '#a78bfa',
        available: true,
        sites: ['Oltorf'],
        devices: [{ name: 'oltorf-wan-uplink', role: 'WAN Uplink' }, { name: 'zeus', role: 'Edge UKI' }, { name: 'ichabod', role: 'Core Firewall' }],
        interfaces: [],
        cables: [
          { aDevice: 'oltorf-wan-uplink', aInterface: 'wan0', bDevice: 'zeus', bInterface: 'br-wan', label: 'WAN -> zeus' },
          { aDevice: 'zeus', aInterface: 'br-lan', bDevice: 'ichabod', bInterface: 'br-lan', label: 'zeus -> ichabod' },
        ],
        prefixes: [],
        vlans: [],
      },
      {
        sourceId: 'hoffman',
        name: 'Hoffman NetBox',
        datacenter: 'Hoffman',
        color: '#34d399',
        available: true,
        sites: ['Hoffman'],
        devices: [{ name: 'hoffman-wan-uplink', role: 'WAN Uplink' }, { name: 'jukiter', role: 'Edge UKI' }, { name: 'cosmo', role: 'Core Firewall' }],
        interfaces: [],
        cables: [
          { aDevice: 'hoffman-wan-uplink', aInterface: 'wan0', bDevice: 'jukiter', bInterface: 'br-wan', label: 'WAN -> jukiter' },
          { aDevice: 'jukiter', aInterface: 'br-lan', bDevice: 'cosmo', bInterface: 'br-lan', label: 'jukiter -> cosmo' },
        ],
        prefixes: [],
        vlans: [],
      },
    ];

    const graph = hydrateFabricGraph(state, fabric, [], [], multiDc);

    // Every node carries a datacenter (zero __unassigned__)
    expect(graph.nodes.every((n) => Boolean(n.datacenter))).toBe(true);

    // Zero duplicate klaxon / ichabod / cosmo / suburban-hello nodes
    expect(graph.nodes.filter((n) => (n.hostRef || '').toLowerCase() === 'klaxon').length).toBe(1);
    expect(graph.nodes.filter((n) => (n.hostRef || '').toLowerCase() === 'ichabod').length).toBe(1);
    expect(graph.nodes.filter((n) => (n.hostRef || '').toLowerCase() === 'cosmo').length).toBe(1);
    expect(graph.nodes.filter((n) => (n.hostRef || '').toLowerCase() === 'suburban-hello').length).toBe(1);

    // Ephemeral virtual NICs filtered out
    const klaxonPorts = graph.nodes.find((n) => n.id === 'host-klaxon')!.ports.map((p) => p.id);
    expect(klaxonPorts).not.toContain('veth1234abcd');
    expect(klaxonPorts).not.toContain('cni0');
    expect(klaxonPorts).not.toContain('flannel-wg');
    const ichabodPorts = graph.nodes.find((n) => n.id === 'peer-ichabod')!.ports.map((p) => p.id);
    expect(ichabodPorts).not.toContain('vnet0');

    // Remote DC K3s nodes hydrated in Oltorf
    expect(graph.nodes.some((n) => n.datacenter === 'Oltorf' && n.kind === 'k3s-service' && n.hostRef === 'netbox')).toBe(true);
    expect(graph.nodes.some((n) => n.datacenter === 'Oltorf' && n.kind === 'k3s-workload' && n.hostRef === 'netbox')).toBe(true);

    // Inter-DC links materialized
    expect(graph.cables.filter((c) => c.interDc).length).toBe(2);

    // Sub-column wrapping: 9 Kaus K3s services must span 2 distinct X columns
    const kausSvcXs = new Set(
      graph.nodes.filter((n) => n.datacenter === 'Kaus' && n.kind === 'k3s-service').map((n) => n.position.x),
    );
    expect(kausSvcXs.size).toBe(2);
  });

  it('propagates kernel NIC rxBps/txBps onto cable health and computes 1-hop/2-hop focus neighborhoods', () => {
    const nodes = [
      { id: 'a', kind: 'wan' as const, label: 'WAN', layer: 'physical' as const, managed: false, position: { x: 0, y: 0 }, ports: [{ id: 'wan0', name: 'wan0', kind: 'wan-uplink' as const, vlanIds: [], planned: false }], metadata: {} },
      { id: 'b', kind: 'edge-ngfw' as const, label: 'klaxon', hostRef: 'klaxon', layer: 'physical' as const, managed: true, position: { x: 200, y: 0 }, ports: [{ id: 'eth1', name: 'eth1', kind: 'wan-uplink' as const, vlanIds: [], planned: false }], metadata: {} },
      { id: 'c', kind: 'k3s-node' as const, label: 'worker', layer: 'k3s' as const, managed: true, position: { x: 400, y: 0 }, ports: [{ id: 'eth0', name: 'eth0', kind: 'physical-nic' as const, vlanIds: [], planned: false }], metadata: {} },
      { id: 'd', kind: 'k3s-service' as const, label: 'svc', layer: 'k3s' as const, managed: true, position: { x: 600, y: 0 }, ports: [{ id: '80', name: '80', kind: 'service' as const, vlanIds: [], planned: false }], metadata: {} },
    ];
    const cables = [
      { id: 'ab', sourceNodeId: 'a', sourcePortId: 'wan0', targetNodeId: 'b', targetPortId: 'eth1', layer: 'physical' as const, medium: 'rj45-cat6a' as const, status: 'installed' as const, vlanIds: [] },
      { id: 'bc', sourceNodeId: 'b', sourcePortId: 'eth1', targetNodeId: 'c', targetPortId: 'eth0', layer: 'k3s' as const, medium: 'k3s-route' as const, status: 'virtual' as const, vlanIds: [] },
      { id: 'cd', sourceNodeId: 'c', sourcePortId: 'eth0', targetNodeId: 'd', targetPortId: '80', layer: 'k3s' as const, medium: 'k3s-route' as const, status: 'virtual' as const, vlanIds: [] },
    ];

    const evalRes = evaluateFabricHealth(nodes, cables, {
      localHostId: 'klaxon',
      nics: [{ hostId: 'klaxon', device: 'eth1', adminUp: true, carrierUp: true, rxBps: 5_000_000, txBps: 2_000_000 }],
      tunnels: [],
      gateways: [],
      peers: [],
    });
    expect(evalRes.portHealth['b:eth1']?.rxBps).toBe(5_000_000);
    expect(evalRes.portHealth['b:eth1']?.txBps).toBe(2_000_000);
    expect(evalRes.cableHealth['ab']?.rxBps).toBe(2_000_000);
    expect(evalRes.cableHealth['ab']?.txBps).toBe(5_000_000);

    const h1 = computeFocusNeighborhood('b', null, cables, 1);
    expect(Array.from(h1.nodes).sort()).toEqual(['a', 'b', 'c']);
    expect(Array.from(h1.cables).sort()).toEqual(['ab', 'bc']);

    const h2 = computeFocusNeighborhood('b', null, cables, 2);
    expect(Array.from(h2.nodes).sort()).toEqual(['a', 'b', 'c', 'd']);
    expect(Array.from(h2.cables).sort()).toEqual(['ab', 'bc', 'cd']);
  });
});
