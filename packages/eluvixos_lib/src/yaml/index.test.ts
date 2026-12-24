import { describe, it, expect } from 'vitest';
import {
  AXONWALL_YAML_DOMAINS,
  AXONWALL_YAML_FILENAMES,
  buildMissingDomainFallback,
  serializeDesiredStateToYamlFiles,
  serializeDesiredStateToSingleYaml,
  parseDesiredStateFromYamlFiles,
  validateYamlConfigFiles,
} from './index.js';
import { DesiredStateBaseSchema, DesiredStateSchema } from '../schemas/index.js';

describe('Axonwall YAML Configuration Engine (/etc/eluvixos/*.yaml)', () => {
  it('assigns every DesiredState section to exactly one YAML domain file', () => {
    // A section missing from AXONWALL_YAML_DOMAINS is silently dropped
    // by serializeDesiredStateToYamlFiles, so coverage must be total:
    // adding a DesiredState section without a domain entry fails here.
    const assigned = AXONWALL_YAML_DOMAINS.flatMap((d) => d.keys);
    expect([...assigned].sort()).toEqual(Object.keys(DesiredStateBaseSchema.shape).sort());
    expect(new Set(assigned).size).toBe(assigned.length);
  });

  it('round-trips a full DesiredState across all domain YAML files losslessly', () => {
    const initial = DesiredStateSchema.parse({
      version: 1,
      capabilities: {
        firewallEnabled: true,
        nasEnabled: true,
        k3sEnabled: true,
      },
      system: {
        hostname: 'axonwall-edge-01',
        domain: 'corp.axonwall.io',
        dnsServers: ['1.1.1.1', '9.9.9.9'],
        timezone: 'America/Chicago',
        flowtableOffload: true,
        sshEnabled: true,
        sshPort: 2222,
        webGuiPort: 8443,
      },
      interfaces: [
        {
          name: 'wan',
          device: 'eth0',
          type: 'dhcp',
          enabled: true,
          description: 'Primary Fiber WAN',
          mtu: 1500,
        },
        {
          name: 'lan',
          device: 'eth1',
          type: 'static',
          enabled: true,
          ipv4Address: '10.10.1.1/24',
          description: 'Core Trusted LAN',
          mtu: 1500,
        },
      ],
      vlans: [
        {
          tag: 20,
          parentInterface: 'eth1',
          vlanInterface: 'eth1.20',
          priority: 0,
          description: 'IoT VLAN 20',
        },
      ],
      aliases: [
        {
          name: 'rfc1918_nets',
          type: 'network',
          entries: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
          description: 'Private IPv4 ranges',
          enabled: true,
        },
      ],
      rules: [
        {
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          protocol: 'any',
          source: '10.10.1.0/24',
          destination: 'any',
          description: 'Allow LAN to anywhere',
          sortOrder: 10,
        },
      ],
      wireguard: {
        enabled: true,
        listenPort: 51820,
        address: '10.99.0.1/24',
        peers: [
          {
            name: 'roadwarrior-laptop',
            publicKey: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2=',
            allowedIps: ['10.99.0.2/32'],
            persistentKeepalive: 25,
            enabled: true,
          },
        ],
      },
      suricata: {
        enabled: true,
        mode: 'ips',
        interfaces: ['wan'],
        nfqueueFailOpen: true,
        nfqueueBypass: true,
        homeNet: ['10.10.1.0/24'],
      },
      nas: {
        enabled: true,
        workgroup: 'CORP',
        serverString: 'Axonwall ZFS NAS',
        pools: [
          {
            name: 'tank',
            topology: 'mirror',
            dataDisks: ['/dev/nvme0n1', '/dev/nvme1n1'],
            compression: 'zstd',
          },
        ],
      },
      k3s: {
        enabled: true,
        clusterCidr: '10.42.0.0/16',
        serviceCidr: '10.43.0.0/16',
        nodeIpInterface: 'lan',
        flannelBackend: 'wireguard-native',
      },
    });

    const yamlFiles = serializeDesiredStateToYamlFiles(initial);
    expect(Object.keys(yamlFiles)).toEqual(AXONWALL_YAML_FILENAMES);

    for (const filename of AXONWALL_YAML_FILENAMES) {
      expect(yamlFiles[filename]).toContain(`# File: /etc/eluvixos/${filename}`);
      expect(yamlFiles[filename]).toContain('axonwallctl apply');
    }

    const parsed = parseDesiredStateFromYamlFiles(yamlFiles);
    expect(parsed).toEqual(initial);

    const singleYaml = serializeDesiredStateToSingleYaml(initial);
    const parsedFromSingle = parseDesiredStateFromYamlFiles({ 'axonwall.yaml': singleYaml });
    expect(parsedFromSingle).toEqual(initial);
  });

  it('round-trips the capability-program sections through their domain files', () => {
    const initial = DesiredStateSchema.parse({
      capabilities: { k3sEnabled: true },
      identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
      freeipa: { enabled: true, domain: 'id.example.com' },
      quickCerts: { enabled: true, internalDomain: 'id.example.com' },
      dnsAuthority: {
        enabled: true,
        backend: 'bind9',
        zones: [{ name: 'example.com', records: [{ name: 'www', type: 'A', value: '192.0.2.10' }] }],
      },
      mailGateway: { enabled: true, backend: 'enterprise', mydomain: 'example.com' },
      enterpriseMail: { enabled: true, domain: 'example.com' },
      cachingProxy: { enabled: true },
      netbootPxe: { enabled: true },
      reverseProxyWaf: {
        enabled: true,
        upstreams: [{ serverName: 'app.example.com', upstreamUrl: 'http://127.0.0.1:8080' }],
      },
      lookingGlass: { enabled: true },
      decknexus: { enabled: true },
    });

    const yamlFiles = serializeDesiredStateToYamlFiles(initial);
    // Identity-tier sections live with identity/acme; network-service
    // sections live with dns/dhcp.
    expect(yamlFiles['system.yaml']).toContain('freeipa:');
    expect(yamlFiles['system.yaml']).toContain('quickCerts:');
    for (const key of [
      'dnsAuthority',
      'mailGateway',
      'enterpriseMail',
      'cachingProxy',
      'netbootPxe',
      'reverseProxyWaf',
      'lookingGlass',
      'decknexus',
    ]) {
      expect(yamlFiles['services.yaml']).toContain(`${key}:`);
    }

    expect(parseDesiredStateFromYamlFiles(yamlFiles)).toEqual(initial);
  });

  it('reports file and path details when a YAML file has invalid schema values', () => {
    const res = validateYamlConfigFiles({
      'interfaces.yaml': `
interfaces:
  - name: wan
    device: eth0
    type: static
    ipv4Address: "999.999.999.999"
`,
    });

    expect(res.valid).toBe(false);
    expect(res.errors.length).toBeGreaterThan(0);
    expect(res.errors[0].file).toBe('interfaces.yaml');
    expect(res.errors[0].path).toContain('interfaces.0.ipv4Address');
  });

  it('buildMissingDomainFallback populates only missing domain keys and never overrides existing firewall.yaml', () => {
    const fallbackState = DesiredStateSchema.parse({
      version: 1,
      interfaces: [
        { name: 'wan', device: 'eth9', role: 'wan', type: 'dhcp', enabled: true, mtu: 1500 },
      ],
      rules: [
        {
          id: '00000000-0000-4000-8000-000000000001',
          action: 'pass',
          direction: 'in',
          interface: 'lan',
          quick: true,
          protocol: 'any',
          source: 'any',
          destination: 'any',
          enabled: true,
          description: 'Default Allow LAN to Any',
          sortOrder: 100,
        },
      ],
    });

    // Partial YAML with only interfaces.yaml inherits rules from fallbackState while keeping interfaces.yaml
    const partialFiles = {
      'interfaces.yaml': `
interfaces:
  - name: wan
    device: enp1s0
    role: wan
    type: dhcp
    enabled: true
  - name: lan
    device: enp2s0
    role: lan
    type: static
    ipv4Address: 10.46.49.1/24
    dhcpServer: true
    enabled: true
`,
    };
    const partialFallback = buildMissingDomainFallback(partialFiles, fallbackState);
    expect(partialFallback).toBeDefined();
    expect(partialFallback?.interfaces).toBeUndefined();
    expect(partialFallback?.rules).toHaveLength(1);

    const validatedPartial = validateYamlConfigFiles(partialFiles, partialFallback);
    expect(validatedPartial.valid).toBe(true);
    expect(validatedPartial.state?.interfaces.find((i) => i.name === 'wan')?.device).toBe('enp1s0');
    expect(validatedPartial.state?.rules).toHaveLength(1);
    expect(validatedPartial.state?.rules[0]?.description).toBe('Default Allow LAN to Any');

    // Explicit empty rules: [] in an existing firewall.yaml MUST NOT be overridden
    const withEmptyFw = {
      ...partialFiles,
      'firewall.yaml': 'aliases: []\nrules: []\nnat: []\n',
    };
    const emptyFwFallback = buildMissingDomainFallback(withEmptyFw, fallbackState);
    expect(emptyFwFallback?.rules).toBeUndefined();
    const validatedEmptyFw = validateYamlConfigFiles(withEmptyFw, emptyFwFallback);
    expect(validatedEmptyFw.valid).toBe(true);
    expect(validatedEmptyFw.state?.rules).toEqual([]);

    // Legacy monolithic axonwall.yaml disables domain fallback
    expect(
      buildMissingDomainFallback({ 'axonwall.yaml': 'version: 1\n' }, fallbackState)
    ).toBeUndefined();
  });

  it('warns on unknown or mistyped YAML keys stripped by Zod while remaining valid', () => {
    const res = validateYamlConfigFiles({
      'interfaces.yaml': `
interfaces:
  - name: lan
    device: eth1
    role: lan
    type: static
    ipv4Address: 10.46.49.2/24
    gateway: 10.46.49.1
    enabled: true
`,
      'virt.yaml': `
hostedEdge:
  enabled: false
  fooBarTypo: true
`,
    });

    expect(res.valid).toBe(true);
    expect(res.warnings).toBeDefined();
    expect(res.warnings!.length).toBe(2);
    expect(res.warnings!.some((w) => w.file === 'interfaces.yaml' && w.path === 'interfaces[0].gateway' && w.message.includes('ipv4Gateway'))).toBe(true);
    expect(res.warnings!.some((w) => w.file === 'virt.yaml' && w.path === 'hostedEdge.fooBarTypo')).toBe(true);
  });

  it('emits no warnings for canonical valid YAML', () => {
    const res = validateYamlConfigFiles({
      'interfaces.yaml': `
interfaces:
  - name: lan
    device: eth1
    role: lan
    type: static
    ipv4Address: 10.46.49.2/24
    ipv4Gateway: 10.46.49.1
    enabled: true
`,
    });

    expect(res.valid).toBe(true);
    expect(res.warnings).toBeUndefined();
  });
});
