import { describe, expect, it } from 'vitest';
import {
  partitionCanvasByNetBoxSource,
  stitchMultiDcNetBoxInventories,
  type MultiDcNetBoxInventoryInput,
} from './multidc.js';
import type { TopologyNetBoxSource } from '../../schemas/index.js';

const threeDcs: MultiDcNetBoxInventoryInput[] = [
  {
    sourceId: 'nb-hoffman',
    name: 'Hoffman NetBox',
    datacenter: 'HoffmanDC',
    color: '#38bdf8',
    available: true,
    sites: ['HoffmanDC'],
    devices: [
      { id: 1, name: 'cosmo', role: 'edge-ngfw', primaryIp: '10.46.49.2/24' },
      { id: 2, name: 'sw-core', role: 'switch', primaryIp: '10.46.49.10/24' },
    ],
    interfaces: [
      { deviceName: 'cosmo', name: 'eth1', type: '1000base-t' },
      { deviceName: 'cosmo', name: 'wg0', type: 'virtual', description: 'Tunnel to ichabod OltorfDC' },
      { deviceName: 'sw-core', name: 'gi1', type: '1000base-t' },
    ],
    cables: [
      { id: 10, aDevice: 'cosmo', aInterface: 'eth1', bDevice: 'sw-core', bInterface: 'gi1', type: 'cat6a', status: 'connected' },
    ],
    prefixes: ['10.46.49.0/24', '10.46.48.0/24'],
    vlans: [49],
  },
  {
    sourceId: 'nb-oltorf',
    name: 'Oltorf NetBox',
    datacenter: 'OltorfDC',
    color: '#10b981',
    available: true,
    sites: ['OltorfDC'],
    devices: [
      { id: 1, name: 'ichabod', role: 'edge-ngfw', primaryIp: '10.11.5.2/24' },
      { id: 2, name: 'sw-core', role: 'switch', primaryIp: '10.11.5.10/24' }, // same name as Hoffman!
      { id: 3, name: 'pallando', role: 'k3s-node', primaryIp: '10.11.5.103/24' },
    ],
    interfaces: [
      { deviceName: 'ichabod', name: 'wg0', type: 'virtual' },
      { deviceName: 'pallando', name: 'enp2s0f1', type: '1000base-t' },
    ],
    cables: [
      { id: 20, aDevice: 'ichabod', aInterface: 'eth1', bDevice: 'sw-core', bInterface: 'gi1', type: 'cat6a', status: 'connected' },
    ],
    prefixes: ['10.11.5.0/24', '10.50.0.0/24'],
    vlans: [5],
  },
  {
    sourceId: 'nb-kaus',
    name: 'Kaus NetBox',
    datacenter: 'KausDC',
    color: '#a78bfa',
    available: true,
    sites: ['KausDC'],
    devices: [
      { id: 1, name: 'klaxon', role: 'edge-ngfw', primaryIp: '10.80.0.202/24' },
      { id: 2, name: 'saxon', role: 'k3s-node', primaryIp: '10.80.0.203/24' },
    ],
    interfaces: [
      { deviceName: 'klaxon', name: 'wg2', type: 'virtual' },
    ],
    cables: [],
    prefixes: ['10.80.0.0/24', '10.50.0.0/24'], // shares 10.50.0.0/24 with OltorfDC
    vlans: [80],
  },
];

describe('Multi-DC NetBox topology stitching', () => {
  it('namespaces duplicate device names per DC and auto-stitches cross-DC links', () => {
    const res = stitchMultiDcNetBoxInventories({
      inventories: threeDcs,
    });

    // Two distinct sw-core nodes exist (HoffmanDC and OltorfDC)
    const switches = res.nodes.filter((n) => n.label === 'sw-core');
    expect(switches).toHaveLength(2);
    expect(switches.map((s) => s.datacenter).sort()).toEqual(['HoffmanDC', 'OltorfDC']);
    expect(new Set(switches.map((s) => s.id)).size).toBe(2);

    // Auto-stitched HoffmanDC <-> OltorfDC (description) and OltorfDC <-> KausDC (shared 10.50.0.0/24)
    expect(res.interDcLinks.length).toBeGreaterThanOrEqual(2);
    const interDcEdges = res.cables.filter((c) => c.interDc);
    expect(interDcEdges.length).toBe(res.interDcLinks.length);
    expect(res.interDcLinks.some((l) => l.subnetCidr === '10.50.0.0/24')).toBe(true);
    expect(
      res.interDcLinks.some(
        (l) =>
          (l.sourceDcId === 'nb-hoffman' && l.targetDcId === 'nb-oltorf') ||
          (l.sourceDcId === 'nb-oltorf' && l.targetDcId === 'nb-hoffman'),
      ),
    ).toBe(true);

    // Summaries
    expect(res.dcSummaries).toHaveLength(3);
    expect(res.dcSummaries.find((s) => s.sourceId === 'nb-oltorf')?.devices).toBe(3);
    expect(res.dcSummaries.find((s) => s.sourceId === 'nb-oltorf')?.interDcLinks).toBeGreaterThanOrEqual(2);
  });

  it('partitions nodes and intra-DC cables per NetBox source without leaking inter-DC overlay edges', () => {
    const stitched = stitchMultiDcNetBoxInventories({ inventories: threeDcs });
    const sources: TopologyNetBoxSource[] = threeDcs.map((d) => ({
      id: d.sourceId,
      name: d.name,
      datacenter: d.datacenter,
      apiUrl: `https://${d.datacenter.toLowerCase()}.local`,
      color: d.color || '#38bdf8',
      isLocal: false,
      enabled: true,
    }));

    const parts = partitionCanvasByNetBoxSource(stitched.nodes, stitched.cables, sources);
    expect(parts).toHaveLength(3);

    const hoff = parts.find((p) => p.sourceId === 'nb-hoffman')!;
    expect(hoff.devices).toHaveLength(2);
    expect(hoff.cables).toHaveLength(1);

    const olt = parts.find((p) => p.sourceId === 'nb-oltorf')!;
    expect(olt.devices).toHaveLength(3);
    expect(olt.cables).toHaveLength(1);

    const kaus = parts.find((p) => p.sourceId === 'nb-kaus')!;
    expect(kaus.devices).toHaveLength(2);
    expect(kaus.cables).toHaveLength(0);
  });
});
