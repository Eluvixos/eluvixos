import { describe, expect, it } from 'vitest';
import {
  DesiredStateSchema,
  compileLibreNmsBundle,
  buildLibreNmsEnrollmentPlan,
  enablePluginWithDependencies,
  disablePluginWithDependents,
  isPluginEnabled,
  compileNftables,
} from '../../index.js';
import { serializeDesiredStateToYamlFiles, validateYamlConfigFiles } from '../../yaml/index.js';

describe('LibreNMS K3s Monitoring Plugin & Compiler', () => {
  it('auto-enables core-k3s dependency when enabling librenms and cascades disable from core-k3s', () => {
    const base = DesiredStateSchema.parse({
      capabilities: { firewallEnabled: true, k3sEnabled: false },
    });
    const enabledRes = enablePluginWithDependencies('librenms', base);
    expect(isPluginEnabled('librenms', enabledRes.state)).toBe(true);
    expect(isPluginEnabled('core-k3s', enabledRes.state)).toBe(true);
    expect(enabledRes.autoEnabledDependencies).toContain('core-k3s');

    const disabledRes = disablePluginWithDependents('core-k3s', enabledRes.state);
    expect(isPluginEnabled('core-k3s', disabledRes.state)).toBe(false);
    expect(isPluginEnabled('librenms', disabledRes.state)).toBe(false);
    expect(disabledRes.autoDisabledDependents).toContain('librenms');
  });

  it('compiles safe K3s manifests, OpenLDAP PHP config, discovery PHP config, and Unbound override', () => {
    const state = DesiredStateSchema.parse({
      system: { hostname: 'edge-fw', domain: 'lab.internal', timezone: 'America/Chicago' },
      interfaces: [{ name: 'lan', device: 'eth1', role: 'lan', enabled: true, ipv4Address: '10.20.0.1/24' }],
      dns: { enabled: true, hostOverrides: [] },
      snmp: { enabled: true, community: 'axonwall-ro', listenPort: 161 },
      ha: { enabled: true, role: 'master', peerIp: '10.20.0.2', interface: 'eth2' },
      fleet: {
        nodes: [
          {
            id: 'sat-1',
            name: 'branch-ap',
            role: 'satellite',
            ip: '10.20.50.10',
            status: 'online',
            wireguard: { tunnelIp: '10.99.0.10', connected: true },
          },
        ],
      },
      librenms: {
        enabled: true,
        mode: 'k3s',
        domain: 'nms.lab.internal',
        syslogEnabled: true,
        snmpTrapEnabled: true,
        discoverySubnets: [{ cidr: '10.20.10.0/24', label: 'Mgmt VLAN 10', enabled: true }],
      },
      plugins: [
        { id: 'core-k3s', enabled: true },
        { id: 'librenms', enabled: true },
      ],
    });

    const compiled = compileLibreNmsBundle(state);
    expect(compiled.enabled).toBe(true);
    expect(compiled.k3sDependencyMet).toBe(true);
    expect(compiled.endpointUrl).toBe('https://nms.lab.internal');
    expect(compiled.podLdapUrl).toBe('ldaps://10.20.0.1:636');
    expect(compiled.ldapConfigPhp).toContain("cn=svc-librenms,ou=services,dc=lab,dc=internal");
    expect(compiled.ldapConfigPhp).toContain("'librenms-admin' => ['level' => 10]");
    expect(compiled.discoveryConfigPhp).toContain("10.20.10.0/24");
    expect(compiled.discoveryConfigPhp).toContain("axonwall-ro");
    expect(compiled.unboundOverrides).toContain('local-data: "nms.lab.internal. IN A 10.20.0.1"');

    // Bundle safety checks aligned with bundle_validate.go
    expect(compiled.k3sManifestsYaml).not.toContain('kind: HelmChart');
    expect(compiled.k3sManifestsYaml).not.toContain('kind: PersistentVolume\n');
    expect(compiled.k3sManifestsYaml).not.toContain('kind: ClusterRole');
    expect(compiled.k3sManifestsYaml).not.toContain('kind: Role');
    expect(compiled.k3sManifestsYaml).not.toContain('hostPath:');
    expect(compiled.k3sManifestsYaml).not.toContain('hostNetwork:');
    expect(compiled.k3sManifestsYaml).not.toContain('privileged: true');
    expect(compiled.k3sManifestsYaml).not.toContain('capabilities:');

    expect(compiled.k3sManifestsYaml).toContain('__AXONWALL_LIBRENMS_DB_PASSWORD__');
    expect(compiled.k3sManifestsYaml).toContain('__AXONWALL_LIBRENMS_API_TOKEN__');
    expect(compiled.k3sManifestsYaml).toContain('librenms-mariadb');
    expect(compiled.k3sManifestsYaml).toContain('librenms-valkey');
    expect(compiled.k3sManifestsYaml).toContain('librenms-rrdcached');
    expect(compiled.k3sManifestsYaml).toContain('librenms-dispatcher');
    expect(compiled.k3sManifestsYaml).toContain('librenms-syslogng');
    expect(compiled.k3sManifestsYaml).toContain('librenms-snmptrapd');
    expect(compiled.k3sManifestsYaml).toContain('--requirepass "$VALKEY_PASSWORD"');
    expect(compiled.k3sManifestsYaml).toContain('name: REDIS_PASSWORD');
    expect(compiled.k3sManifestsYaml).toContain('kind: NetworkPolicy');
    expect(compiled.k3sManifestsYaml).toContain('name: librenms-valkey-ingress');

    const plan = buildLibreNmsEnrollmentPlan(state);
    expect(plan.snmpEnabledOnLocal).toBe(true);
    expect(plan.targets.map((t) => t.source)).toEqual(['local', 'ha-peer', 'fleet']);
    expect(plan.discoverySubnets).toEqual([{ cidr: '10.20.10.0/24', label: 'Mgmt VLAN 10' }]);
  });

  it('pins an existing LibreNMS image, uses the crazymax rrdcached contract, and ships no default SNMP community', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [{ name: 'lan', device: 'eth1', role: 'lan', enabled: true, ipv4Address: '10.1.0.1/24' }],
      librenms: { enabled: true, mode: 'k3s' },
      plugins: [
        { id: 'core-k3s', enabled: true },
        { id: 'librenms', enabled: true },
      ],
    });

    const compiled = compileLibreNmsBundle(state);
    // 25.10.0 does not exist on Docker Hub (25.9.1 -> 25.11.0).
    expect(compiled.config.image).toBe('librenms/librenms:25.11.0');
    expect(compiled.k3sManifestsYaml).not.toContain('25.10.0');
    // rrdcached is its own image; the LibreNMS image has no such sidecar.
    expect(compiled.k3sManifestsYaml).toContain('crazymax/rrdcached:1.10.2-r0');
    expect(compiled.k3sManifestsYaml).not.toContain('SIDECAR_RRDCACHED');
    expect(compiled.k3sManifestsYaml).toContain('mountPath: /data/db');
    expect(compiled.k3sManifestsYaml).toContain('subPath: rrd');
    expect(compiled.k3sManifestsYaml).toContain('mountPath: /data/journal');
    expect(compiled.k3sManifestsYaml).toContain('subPath: journal');
    // No shipped 'public' community and no snmpscan without one.
    expect(compiled.config.snmpDefaults.community).toBe('');
    expect(compiled.discoveryConfigPhp).not.toContain("'public'");
    expect(compiled.discoveryConfigPhp).toContain("$config['autodiscovery']['snmpscan'] = false;");
  });

  it('provisions the admin and API token via a one-shot Job instead of unconsumed env on every container', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [{ name: 'lan', device: 'eth1', role: 'lan', enabled: true, ipv4Address: '10.1.0.1/24' }],
      librenms: { enabled: true, mode: 'k3s', adminUsername: 'admin', adminEmail: 'admin@axonwall.local' },
      plugins: [
        { id: 'core-k3s', enabled: true },
        { id: 'librenms', enabled: true },
      ],
    });

    const compiled = compileLibreNmsBundle(state);
    const yaml = compiled.k3sManifestsYaml;
    expect(yaml).toContain('kind: Job');
    expect(yaml).toContain('name: librenms-provision-admin');
    expect(yaml).toContain('ttlSecondsAfterFinished: 3600');
    expect(yaml).toContain('user:add "$LIBRENMS_ADMIN_USER"');
    expect(yaml).toContain('--role=admin');
    expect(yaml).toContain('api_tokens');
    // Admin/token env appears exactly once: on the Job.
    expect(yaml.match(/name: LIBRENMS_ADMIN_PASSWORD/g)).toHaveLength(1);
    expect(yaml.match(/name: LIBRENMS_API_TOKEN/g)).toHaveLength(1);
    const jobDoc = yaml.split('---').find((d) => d.includes('kind: Job')) ?? '';
    expect(jobDoc).toContain('name: LIBRENMS_ADMIN_PASSWORD');
    expect(jobDoc).toContain('name: LIBRENMS_API_TOKEN');
  });

  it('never emits placeholder LAN IP and fails LDAP closed to local auth when LAN IP is unknown', () => {
    const state = DesiredStateSchema.parse({
      librenms: { enabled: true, mode: 'k3s' },
      plugins: [
        { id: 'core-k3s', enabled: true },
        { id: 'librenms', enabled: true },
      ],
    });

    const compiled = compileLibreNmsBundle(state);
    expect(compiled.lanIp).toBe('');
    expect(compiled.podLdapUrl).toBe('');
    expect(compiled.ldapConfigPhp).not.toContain('auth_mechanism');
    expect(compiled.k3sManifestsYaml).not.toContain('192.168.1.1');
    expect(compiled.unboundOverrides).toBe('');
    // No placeholder enrollment target for the local host.
    expect(compiled.enrollmentPlan.targets).toEqual([]);
  });

  it('skips K3s manifests and Unbound overrides in external mode while keeping enrollment plan', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [{ name: 'lan', device: 'eth1', role: 'lan', enabled: true, ipv4Address: '10.1.0.1/24' }],
      librenms: {
        enabled: true,
        mode: 'external',
        externalUrl: 'https://nms.corp.example:8443/',
        apiToken: 'tok-ext-123',
      },
      plugins: [{ id: 'librenms', enabled: true }],
    });

    const compiled = compileLibreNmsBundle(state);
    expect(compiled.enabled).toBe(true);
    expect(compiled.mode).toBe('external');
    expect(compiled.endpointUrl).toBe('https://nms.corp.example:8443');
    expect(compiled.k3sManifestsYaml).toBe('');
    expect(compiled.unboundOverrides).toBe('');
  });

  it('emits managed config and round-trips inside services.yaml', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [{ name: 'lan', device: 'eth1', role: 'lan', enabled: true, ipv4Address: '192.168.10.1/24' }],
      dns: { enabled: true, hostOverrides: [] },
      librenms: {
        enabled: true,
        mode: 'k3s',
        domain: 'monitor.axonwall.local',
        webhookSecret: 'hook-secret',
      },
      plugins: [
        { id: 'core-k3s', enabled: true },
        { id: 'librenms', enabled: true },
      ],
    });

    const compiled = compileNftables(state);
    const managed = compiled.files.find((f) => f.path === '/etc/axonwall/managed/librenms_config.json');
    const unbound = compiled.files.find((f) => f.path === '/etc/unbound/unbound.conf.d/librenms.conf');
    expect(managed).toBeDefined();
    expect(managed?.fileMode).toBe(0o600);
    expect(unbound).toBeDefined();
    expect(unbound?.content).toContain('monitor.axonwall.local');

    const yamlFiles = serializeDesiredStateToYamlFiles(state);
    expect(yamlFiles['services.yaml']).toContain('monitor.axonwall.local');
    const validation = validateYamlConfigFiles(yamlFiles);
    expect(validation.valid).toBe(true);
    expect(validation.state?.librenms?.domain).toBe('monitor.axonwall.local');
  });
});
