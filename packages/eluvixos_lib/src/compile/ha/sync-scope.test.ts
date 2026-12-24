import { describe, expect, it } from 'vitest';
import {
  HOST_SCOPED_PLUGINS,
  HOST_SCOPED_SECTIONS,
  mergeClusterState,
  scopeOfSection,
  vrrpInstancesForSite,
} from './sync-scope.js';

describe('HA Config Master sync-scope registry', () => {
  it('classifies host, gated, and cluster sections accurately', () => {
    for (const sec of HOST_SCOPED_SECTIONS) {
      expect(scopeOfSection(sec)).toBe('host');
    }
    expect(scopeOfSection('interfaces', { interfaces: false })).toBe('host');
    expect(scopeOfSection('interfaces', { interfaces: true })).toBe('gated');
    expect(scopeOfSection('rules', { firewall: true })).toBe('gated');
    expect(scopeOfSection('rules', { firewall: false })).toBe('host');
    expect(scopeOfSection('directory')).toBe('cluster');
  });

  it('merges cluster sections while preserving host identity, host duties, N-peer pointers, and host plugins', () => {
    const local = {
      system: { hostname: 'ichabod-master', domain: 'axonwall.internal', webGuiPort: 2966 },
      interfaces: [{ name: 'wan', device: 'eth1', ipv4Address: '10.20.0.10/24', gateway: '10.20.0.1' }],
      virt: { vms: [{ vmid: 100, name: 'oltorf-edge-uki' }] },
      hostedEdge: { enabled: true, vmid: 100 },
      nas: { pools: [{ name: 'oltorf-zpool' }] },
      k3s: { enabled: true, role: 'server' },
      ups: { enabled: true },
      capabilities: { role: 'full-axon' },
      firewall: { rules: [{ id: 'old-local' }] },
      aliases: [{ name: 'local-only', entries: ['10.20.0.0/24'] }],
      plugins: [
        { id: HOST_SCOPED_PLUGINS[0], enabled: true, config: { node: 'ichabod' } },
        { id: 'headscale', enabled: false },
      ],
      ha: {
        enabled: true,
        role: 'backup',
        nodeRole: 'backup',
        site: 'oltorf',
        maintenanceMode: true,
        peerAddress: '10.0.99.202',
        syncInterface: 'eth2',
        syncSections: { interfaces: false, firewall: true, dns: false },
        sqliteSync: {
          enabled: true,
          peerAddress: '10.0.99.202',
          peerPort: 9876,
          peers: [{ name: 'saxon', address: '10.0.99.203', port: 9876 }],
          liveApply: true,
          syncPlugins: true,
        },
        vrrpInstances: [
          {
            name: 'VI_KAUS_PUB',
            vrid: 51,
            interface: 'eth1',
            priority: 80,
            nopreempt: true,
            virtualIps: ['148.135.193.200/32'],
            site: 'kaus',
          },
        ],
      },
      dns: { forwarders: ['10.20.0.53'] },
    };

    const incoming = {
      system: { hostname: 'klaxon', domain: 'axonwall.internal', webGuiPort: 2967 },
      interfaces: [{ name: 'wan', device: 'eth1', ipv4Address: '148.135.193.202/27', gateway: '148.135.193.193' }],
      virt: { vms: [{ vmid: 999, name: 'klaxon-vm' }] },
      nas: { pools: [{ name: 'klaxon-zpool' }] },
      k3s: { enabled: false },
      firewall: { rules: [{ id: 'master-rule' }] },
      aliases: [{ name: 'admin_nets', entries: ['100.64.0.0/10'] }],
      plugins: [
        { id: HOST_SCOPED_PLUGINS[0], enabled: false },
        { id: 'headscale', enabled: true, config: { baseDomain: 'mesh.axonwall.com' } },
      ],
      ha: {
        enabled: true,
        role: 'master',
        nodeRole: 'master',
        site: 'kaus',
        maintenanceMode: false,
        peerAddress: '10.0.99.203',
        syncInterface: 'eth9',
        syncSections: { interfaces: false, firewall: true, dns: false },
        sqliteSync: {
          enabled: true,
          peerAddress: '10.0.99.203',
          peers: [{ name: 'only-on-master', address: '10.0.99.202' }],
        },
        vrrpInstances: [
          {
            name: 'VI_KAUS_PUB',
            vrid: 51,
            interface: 'eth9',
            priority: 200,
            nopreempt: false,
            virtualIps: ['148.135.193.200/32'],
            site: 'kaus',
          },
        ],
      },
      dns: { forwarders: ['1.1.1.1'] },
    };

    const merged = mergeClusterState(local, incoming);
    expect(merged.system.hostname).toBe('ichabod-master');
    expect(merged.system.webGuiPort).toBe(2967);
    expect(merged.virt.vms[0].name).toBe('oltorf-edge-uki');
    expect(merged.nas.pools[0].name).toBe('oltorf-zpool');
    expect(merged.k3s.role).toBe('server');
    expect(merged.interfaces[0].ipv4Address).toBe('10.20.0.10/24');
    expect(merged.dns.forwarders).toEqual(['10.20.0.53']);
    expect(merged.firewall.rules[0].id).toBe('master-rule');
    expect(merged.aliases[0].name).toBe('admin_nets');

    expect(merged.ha.site).toBe('oltorf');
    expect(merged.ha.role).toBe('backup');
    expect(merged.ha.maintenanceMode).toBe(true);
    expect(merged.ha.sqliteSync.peers).toEqual([{ name: 'saxon', address: '10.0.99.203', port: 9876 }]);
    expect(merged.ha.vrrpInstances[0].priority).toBe(80);
    expect(merged.ha.vrrpInstances[0].interface).toBe('eth1');
    expect(merged.ha.vrrpInstances[0].site).toBe('kaus');
    expect(merged.ha.vrrpInstances[0].virtualIps).toEqual(['148.135.193.200/32']);

    const coreK3s = merged.plugins.find((p: any) => p.id === HOST_SCOPED_PLUGINS[0]);
    const headscale = merged.plugins.find((p: any) => p.id === 'headscale');
    expect(coreK3s.enabled).toBe(true);
    expect(headscale.enabled).toBe(true);
  });

  it('filters site-bound VRRP VIPs fail-closed across sites', () => {
    const vips = [
      { name: 'VI_KAUS_PUB', vrid: 51, virtualIps: ['148.135.193.200/32'], site: 'kaus' },
      { name: 'VI_GLOBAL', vrid: 52, virtualIps: ['10.80.0.1/24'] },
    ];
    expect(vrrpInstancesForSite(vips, 'kaus').map((v) => v.name)).toEqual(['VI_KAUS_PUB', 'VI_GLOBAL']);
    expect(vrrpInstancesForSite(vips, 'oltorf').map((v) => v.name)).toEqual(['VI_GLOBAL']);
    expect(vrrpInstancesForSite(vips, '').map((v) => v.name)).toEqual(['VI_GLOBAL']);
  });
});
