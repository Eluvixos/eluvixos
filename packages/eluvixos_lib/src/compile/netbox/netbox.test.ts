import { describe, expect, it } from 'vitest';
import {
  BUILTIN_PLUGINS,
  DesiredStateSchema,
  arePluginDependenciesMet,
  disablePluginWithDependents,
  enablePluginWithDependencies,
  isPluginEnabled,
  serializeDesiredStateToYamlFiles,
  validateYamlConfigFiles,
} from '../../index.js';
import { buildNetBoxSyncPlan, compileNetBoxBundle } from './index.js';
import { compileNftables } from '../nft/index.js';

describe('NetBox DCIM & IPAM Plugin Compiler & Schema', () => {
  it('registers netbox in BUILTIN_PLUGINS with core-k3s dependency and OpenLDAP integration', () => {
    const plugin = BUILTIN_PLUGINS.find((p) => p.id === 'netbox');
    expect(plugin).toBeDefined();
    expect(plugin?.dependencies).toContain('core-k3s');
    expect(plugin?.menuEntry?.path).toBe('/services/netbox');
    expect(plugin?.ldapIntegration?.serviceAccountCn).toBe('svc-netbox');
    expect(plugin?.ldapIntegration?.groups.map((g) => g.cn)).toEqual([
      'netbox-admin',
      'netbox-operator',
      'netbox-readonly',
    ]);
  });

  it('auto-enables core-k3s when enabling netbox and disables netbox when core-k3s is disabled', () => {
    const baseline = DesiredStateSchema.parse({});
    expect(arePluginDependenciesMet('netbox', baseline)).toEqual({
      met: false,
      missing: ['core-k3s'],
    });

    const enabledRes = enablePluginWithDependencies('netbox', baseline);
    expect(enabledRes.autoEnabledDependencies).toContain('core-k3s');
    expect(isPluginEnabled('core-k3s', enabledRes.state)).toBe(true);
    expect(isPluginEnabled('netbox', enabledRes.state)).toBe(true);
    expect(enabledRes.state.netbox?.enabled).toBe(true);

    const disabledRes = disablePluginWithDependents('core-k3s', enabledRes.state);
    expect(disabledRes.autoDisabledDependents).toContain('netbox');
    expect(isPluginEnabled('netbox', disabledRes.state)).toBe(false);
  });

  it('synthesizes NetBoxSyncPlan from interfaces, VLANs, VRFs, DHCP, VIPs, K3s, and KVM/LXC', () => {
    const state = DesiredStateSchema.parse({
      system: { hostname: 'edge-gw-01', domain: 'corp.example.com' },
      interfaces: [
        {
          name: 'lan',
          device: 'eth1',
          type: 'static',
          role: 'lan',
          enabled: true,
          ipv4Address: '10.80.0.1/24',
          mtu: 1500,
        },
        {
          name: 'wan',
          device: 'eth0',
          type: 'dhcp',
          role: 'wan',
          enabled: true,
        },
      ],
      vlans: [
        { tag: 20, vlanInterface: 'eth1.20', parentInterface: 'eth1', description: 'Management VLAN' },
      ],
      vrfs: [
        { name: 'red-vrf', tableId: 100, interfaces: ['eth1.20'], description: 'Isolated VRF' },
      ],
      virtualIps: [
        { interface: 'lan', ip: '10.80.0.200', type: 'carp', vhid: 10, description: 'Cluster VIP' },
      ],
      dhcp: {
        enabled: true,
        subnets: [
          {
            interface: 'lan',
            subnet: '10.80.0.0/24',
            poolStart: '10.80.0.100',
            poolEnd: '10.80.0.199',
            dnsServers: ['10.80.0.1'],
            staticMappings: [
              { mac: 'aa:bb:cc:dd:ee:ff', ip: '10.80.0.50', hostname: 'nas-01' },
            ],
          },
        ],
      },
      k3s: { enabled: true },
      virt: {
        enabled: true,
        vms: [
          {
            vmid: 101,
            name: 'scanner-vm',
            cores: 4,
            memoryMb: 4096,
            disks: [{ name: 'disk0', sizeGb: 40 }],
            osType: 'linux',
          },
        ],
      },
      netbox: { enabled: true, siteName: 'HQ Rack', siteSlug: 'hq-rack' },
    });

    const plan = buildNetBoxSyncPlan(state);
    expect(plan.site).toEqual({ name: 'HQ Rack', slug: 'hq-rack' });
    expect(plan.device.hostname).toBe('edge-gw-01');
    expect(plan.device.primaryIp).toBe('10.80.0.1');
    expect(plan.vrfs).toHaveLength(1);
    expect(plan.vlans).toHaveLength(1);
    expect(plan.interfaces.map((i) => i.name)).toContain('eth1.20');
    expect(plan.prefixes.map((p) => p.prefix)).toEqual(
      expect.arrayContaining(['10.80.0.0/24', '10.42.0.0/16', '10.43.0.0/16']),
    );
    expect(plan.ipAddresses.map((ip) => ip.address)).toEqual(
      expect.arrayContaining(['10.80.0.1/24', '10.80.0.200/24', '10.80.0.50/32']),
    );
    expect(plan.virtualMachines).toHaveLength(1);
    expect(plan.virtualMachines[0]?.name).toBe('scanner-vm');
  });

  it('compiles safe K3s manifests with loopback LDAP rewritten and Unbound override', () => {
    const state = DesiredStateSchema.parse({
      capabilities: { k3sEnabled: true, firewallEnabled: true },
      k3s: { enabled: true },
      dns: { enabled: true, hostOverrides: [] },
      interfaces: [
        { name: 'lan', device: 'eth1', type: 'static', role: 'lan', enabled: true, ipv4Address: '10.80.0.1/24' },
      ],
      netbox: {
        enabled: true,
        domain: 'netbox.axonwall.local',
      },
    });

    const compiled = compileNetBoxBundle(state);
    expect(compiled.enabled).toBe(true);
    expect(compiled.k3sDependencyMet).toBe(true);
    expect(compiled.podLdapUrl).toBe('ldaps://10.80.0.1:636');
    expect(compiled.unboundOverrides).toContain('local-data: "netbox.axonwall.local. IN A 10.80.0.1"');
    expect(compiled.k3sManifestsYaml).toContain('kind: StatefulSet');
    expect(compiled.k3sManifestsYaml).toContain('netboxcommunity/netbox:v4.2');
    expect(compiled.k3sManifestsYaml).toContain('__AXONWALL_NETBOX_DB_PASSWORD__');
    expect(compiled.k3sManifestsYaml).toContain('subPath: ldap_config.py');
    // Security invariant: never emit HelmChart or hostPath or ClusterRole in K3s bundle
    expect(compiled.k3sManifestsYaml).not.toContain('kind: HelmChart');
    expect(compiled.k3sManifestsYaml).not.toContain('hostPath:');
    expect(compiled.k3sManifestsYaml).not.toContain('kind: ClusterRole');

    const nftBundle = compileNftables(state);
    expect(nftBundle.files.some((f) => f.path === '/etc/eluvixos/managed/netbox_config.json')).toBe(true);
    expect(nftBundle.files.some((f) => f.path === '/etc/unbound/unbound.conf.d/netbox.conf')).toBe(true);
  });

  it('never emits placeholder LAN IP, fails LDAP closed to local auth, probes with Host header, and waits for migrations in the worker', () => {
    // No interfaces in state: LAN IP unknown (the pallando case).
    const noLan = compileNetBoxBundle(
      DesiredStateSchema.parse({
        capabilities: { k3sEnabled: true },
        k3s: { enabled: true },
        netbox: { enabled: true, domain: 'netbox.axonwall.local' },
      }),
    );
    expect(noLan.lanIp).toBe('');
    expect(noLan.podLdapUrl).toBe('');
    expect(noLan.extraPy).not.toContain('192.168.1.1');
    expect(noLan.k3sManifestsYaml).not.toContain('192.168.1.1');
    expect(noLan.k3sManifestsYaml).not.toContain('REMOTE_AUTH_BACKEND');
    expect(noLan.k3sManifestsYaml).toContain('name: REMOTE_AUTH_ENABLED');
    expect(noLan.k3sManifestsYaml).toContain('value: "False"');
    expect(noLan.k3sManifestsYaml).not.toContain('subPath: ldap_config.py');
    expect(noLan.unboundOverrides).toBe('');
    // Readiness probe sends the public Host; worker waits for schema.
    expect(noLan.k3sManifestsYaml).toContain('- name: Host');
    expect(noLan.k3sManifestsYaml).toContain('value: "netbox.axonwall.local"');
    expect(noLan.k3sManifestsYaml).toContain('name: wait-for-migrations');
    expect(noLan.k3sManifestsYaml).toContain('migrate --check');

    // Explicitly disabled LDAP: no backend even with a known LAN IP.
    const disabled = compileNetBoxBundle(
      DesiredStateSchema.parse({
        capabilities: { k3sEnabled: true },
        k3s: { enabled: true },
        interfaces: [
          { name: 'lan', device: 'eth1', type: 'static', role: 'lan', enabled: true, ipv4Address: '10.80.0.1/24' },
        ],
        netbox: { enabled: true, ldapAuth: { enabled: false } },
      }),
    );
    expect(disabled.k3sManifestsYaml).not.toContain('REMOTE_AUTH_BACKEND');
    expect(disabled.k3sManifestsYaml).not.toContain('LDAPBackend');
    expect(disabled.extraPy).toContain('"10.80.0.1"');
    expect(disabled.extraPy).toContain('http://10.80.0.1:8080');
  });

  it('round-trips netbox inside services.yaml domain serialization', () => {
    const state = DesiredStateSchema.parse({
      netbox: {
        enabled: true,
        domain: 'ipam.axonwall.local',
        postgresStorageGb: 50,
      },
    });
    const yamlFiles = serializeDesiredStateToYamlFiles(state);
    expect(yamlFiles['services.yaml']).toContain('ipam.axonwall.local');
    const validation = validateYamlConfigFiles(yamlFiles); expect(validation.valid).toBe(true); const parsedBack = validation.state!;
    expect(parsedBack.netbox?.domain).toBe('ipam.axonwall.local');
    expect(parsedBack.netbox?.postgresStorageGb).toBe(50);
  });

  it('omits wildcard * from ALLOWED_HOSTS, sets USE_X_FORWARDED_HOST = False by default, and validates Unbound domains/IPs (SEC-M23)', async () => {
    const state = DesiredStateSchema.parse({
      capabilities: { k3sEnabled: true },
      k3s: { enabled: true },
      interfaces: [
        { name: 'lan', device: 'eth1', type: 'static', role: 'lan', enabled: true, ipv4Address: '10.80.0.1/24' },
      ],
      netbox: {
        enabled: true,
        domain: 'netbox.corp.internal',
      },
    });
    const compiled = compileNetBoxBundle(state);
    expect(compiled.extraPy).toContain('ALLOWED_HOSTS = ["netbox.corp.internal","netbox","netbox.netbox.svc.cluster.local","localhost","127.0.0.1","10.80.0.1"]');
    expect(compiled.extraPy).toContain("BASE_PATH = 'netbox/'");
    expect(compiled.extraPy).toContain("X_FRAME_OPTIONS = 'SAMEORIGIN'");
    expect(compiled.k3sManifestsYaml).toContain('path: /netbox/login/');
    expect(compiled.ldapConfigPy).toContain('from django_auth_ldap.config import LDAPGroupQuery, LDAPSearch, PosixGroupType');
    expect(compiled.ldapConfigPy).toMatch(/"is_active": .*LDAPGroupQuery\("cn=axonwall-admin,ou=groups,dc=axonwall,dc=local"\)/);
    expect(compiled.ldapConfigPy).toMatch(/"is_staff": .*LDAPGroupQuery\("cn=axonwall-admin,ou=groups,dc=axonwall,dc=local"\)/);
    expect(compiled.ldapConfigPy).toMatch(/"is_superuser": .*LDAPGroupQuery\("cn=axonwall-admin,ou=groups,dc=axonwall,dc=local"\)/);
    expect(compiled.extraPy).not.toContain("'*'");
    expect(compiled.extraPy).not.toContain('"*"');
    expect(compiled.extraPy).toContain('USE_X_FORWARDED_HOST = False');

    const { buildUnboundLocalDataOverride } = await import('../k3s/helpers.js');
    expect(() => buildUnboundLocalDataOverride('test', 'bad" domain\nserver:', '10.80.0.1')).toThrow();
    expect(() => buildUnboundLocalDataOverride('test', 'netbox.corp.internal', '10.80.0.1" evil')).toThrow();
    expect(buildUnboundLocalDataOverride('test', 'netbox.corp.internal', 'fd00::10')).toContain(
      'local-data: "netbox.corp.internal. IN AAAA fd00::10"',
    );
  });
});
