import { describe, it, expect } from 'vitest';
import { mergeFirewallConfigs } from './merge.js';
import type { DesiredState } from '../schemas/index.js';

describe('mergeFirewallConfigs', () => {
  it('selectively merges aliases, rules, and vlans without clobbering existing interfaces', () => {
    const active: DesiredState = {
      version: 1,
      system: { hostname: 'axon-core', domain: 'local', dnsServers: [], timezone: 'UTC', flowtableOffload: true, antiLockout: { enabled: true, interface: 'lan', ports: [80, 443] } },
      interfaces: [{ name: 'lan', device: 'eth0', type: 'static', enabled: true, description: 'LAN', mtu: 1500 }],
      vlans: [{ tag: 10, parentInterface: 'eth0', vlanInterface: 'eth0.10', priority: 0, description: 'Mgmt' }],
      aliases: [{ name: 'Servers', type: 'host', entries: ['192.168.1.10'], description: '', enabled: true }],
      rules: [
        {
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          protocol: 'tcp',
          source: 'any',
          sourcePort: '',
          destination: '$Servers',
          destinationPort: '443',
          enabled: true,
          quick: true,
          log: false,
          description: 'Base HTTPS',
          sortOrder: 1,
        },
      ],
      nat: [],
      gateways: [],
      gatewayGroups: [],
      bridges: [],
      bonds: [],
      virtualIps: [],
      vrfs: [],
      dhcp: { enabled: true, subnets: [] },
      dns: { enabled: true, listenPort: 53, dnssec: true, dotEnabled: true, dotUpstreams: [], hostOverrides: [] },
      routes: [],
    };

    const imported: DesiredState = {
      version: 1,
      system: { hostname: 'imported', domain: 'local', dnsServers: [], timezone: 'UTC', flowtableOffload: true, antiLockout: { enabled: true, interface: 'lan', ports: [80] } },
      interfaces: [{ name: 'dmz', device: 'eth1', type: 'static', enabled: true, description: 'DMZ', mtu: 1500 }],
      vlans: [{ tag: 20, parentInterface: 'eth0', vlanInterface: 'eth0.20', priority: 0, description: 'Guest' }],
      aliases: [
        { name: 'Servers', type: 'host', entries: ['10.0.0.50'], description: 'Imported', enabled: true },
        { name: 'Admins', type: 'host', entries: ['192.168.1.5'], description: 'Imported', enabled: true },
      ],
      rules: [
        {
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          protocol: 'tcp',
          source: '$Admins',
          sourcePort: '',
          destination: '$Servers',
          destinationPort: '22',
          enabled: true,
          quick: true,
          log: false,
          description: 'SSH',
          sortOrder: 1,
        },
      ],
      nat: [],
      gateways: [],
      gatewayGroups: [],
      bridges: [],
      bonds: [],
      virtualIps: [],
      vrfs: [],
      dhcp: { enabled: true, subnets: [] },
      dns: { enabled: true, listenPort: 53, dnssec: true, dotEnabled: true, dotUpstreams: [], hostOverrides: [] },
      routes: [],
    };

    const merged = mergeFirewallConfigs(active, imported, {
      includeInterfaces: true,
      includeAliases: true,
      includeVlans: true,
      includeRules: true,
    });

    // Active interfaces preserved, new dmz interface added
    expect(merged.interfaces.length).toBe(2);
    expect(merged.interfaces[1].name).toBe('dmz');

    // VLANs merged
    expect(merged.vlans.length).toBe(2);
    expect(merged.vlans[1].tag).toBe(20);

    // Collision on alias name 'Servers' renamed to 'Servers_imported'
    expect(merged.aliases.length).toBe(3);
    const renamedAlias = merged.aliases.find((a) => a.name === 'Servers_imported');
    expect(renamedAlias).toBeDefined();

    // Rule source/destination remapped to re-named alias
    expect(merged.rules.length).toBe(2);
    expect(merged.rules[1].destination).toBe('$Servers_imported');
  });

  it('upserts openvpn and haproxy plugins when adopting enabled imported configs', () => {
    const active: DesiredState = {
      version: 1,
      system: { hostname: 'axon-core', domain: 'local', dnsServers: [], timezone: 'UTC', flowtableOffload: true, antiLockout: { enabled: true, interface: 'lan', ports: [80, 443] } },
      interfaces: [{ name: 'lan', device: 'eth0', type: 'static', enabled: true, description: 'LAN', mtu: 1500 }],
      vlans: [],
      aliases: [],
      rules: [],
      nat: [],
      gateways: [],
      gatewayGroups: [],
      bridges: [],
      bonds: [],
      virtualIps: [],
      vrfs: [],
      dhcp: { enabled: true, subnets: [] },
      dns: { enabled: true, listenPort: 53, dnssec: true, dotEnabled: true, dotUpstreams: [], hostOverrides: [] },
      routes: [],
      plugins: [{ id: 'haproxy', enabled: false }],
    };

    const imported: DesiredState = {
      ...active,
      openvpn: {
        enabled: true,
        servers: [{ name: 'ovpn1', enabled: true, protocol: 'udp', port: 1194, deviceType: 'tun', devName: 'ovpns1', dcoEnabled: true, tunnelNetwork: '10.8.0.0/24', cipher: 'AES-256-GCM', authDigest: 'SHA256', clientToClient: false, duplicateCn: false, cso: [], description: '' }],
      },
      haproxy: {
        enabled: true,
        mode: 'http',
        frontends: [],
        backends: [],
      },
    };

    // Service/plugin sections are opt-in only (Hunt2 S2-1): a
    // default merge must NOT adopt imported openvpn/haproxy, so a
    // caller authorized only for firewall rules cannot stage-enable
    // VPN/proxy services.
    const mergedDefault = mergeFirewallConfigs(active, imported, {});
    expect(mergedDefault.openvpn?.enabled).toBeUndefined();
    expect(mergedDefault.haproxy?.enabled).toBeUndefined();
    expect(mergedDefault.plugins?.find((p) => p.id === 'openvpn')).toBeUndefined();
    expect(mergedDefault.plugins?.find((p) => p.id === 'haproxy')?.enabled).toBe(false);

    const merged = mergeFirewallConfigs(active, imported, { includeServiceSections: true });
    expect(merged.openvpn?.enabled).toBe(true);
    expect(merged.haproxy?.enabled).toBe(true);
    expect(merged.plugins?.find((p) => p.id === 'openvpn')?.enabled).toBe(true);
    expect(merged.plugins?.find((p) => p.id === 'haproxy')?.enabled).toBe(true);
  });
});
