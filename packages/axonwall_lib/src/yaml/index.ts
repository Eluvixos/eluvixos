import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { DesiredStateSchema, type DesiredState } from '../schemas/index.js';

export type AxonwallYamlDomainFile =
  | 'system.yaml'
  | 'interfaces.yaml'
  | 'firewall.yaml'
  | 'routing.yaml'
  | 'services.yaml'
  | 'vpn.yaml'
  | 'security.yaml'
  | 'ha.yaml'
  | 'storage.yaml'
  | 'k3s.yaml'
  | 'virt.yaml'
  | 'vigilante.yaml'
  | 'topology.yaml'
  | 'netflow.yaml';

export interface DomainYamlDefinition {
  filename: AxonwallYamlDomainFile;
  title: string;
  description: string;
  keys: Array<keyof DesiredState>;
}

export const AXONWALL_YAML_DOMAINS: DomainYamlDefinition[] = [
  {
    filename: 'system.yaml',
    title: 'Axonwall System & Appliance Configuration',
    description:
      'Controls appliance hostname, DNS, management ports, hardware capabilities, plugins, AI copilot, Eluvix Sovereign AI Router, MCP guardrails, identity (including the FreeIPA enterprise tier), observability, SNMP, NUT UPS, ACME certificates, and mkcert quick certs.',
    keys: ['version', 'capabilities', 'system', 'identity', 'freeipa', 'mcp', 'plugins', 'ai', 'eluvix', 'observability', 'gatusNtfy', 'alertStack', 'glitchtip', 'beaver', 'snmp', 'ups', 'acme', 'quickCerts'],
  },
  {
    filename: 'interfaces.yaml',
    title: 'Axonwall Network Interfaces & L2/L3 Topology',
    description:
      'Controls physical/logical interface assignments, 802.1Q VLANs, L2 bridges, LACP/bonding groups, CARP/VRRP Virtual IPs, and VRF routing tables.',
    keys: ['interfaces', 'vlans', 'bridges', 'bonds', 'virtualIps', 'vrfs'],
  },
  {
    filename: 'firewall.yaml',
    title: 'Axonwall Stateful Firewall, NAT & Traffic Shaper',
    description:
      'Controls firewall aliases (IP/Port/GeoIP/URL tables), stateful nftables filter rules, SNAT/DNAT/Masquerade/NPTv6 rules, and CAKE/FQ-CoDel QoS queues.',
    keys: ['aliases', 'rules', 'nat', 'trafficShaper', 'containerBridgeTrust'],
  },
  {
    filename: 'routing.yaml',
    title: 'Axonwall Gateways, SD-WAN & Dynamic Routing (FRR)',
    description:
      'Controls upstream gateways, Multi-WAN failover/load-balance groups, static routes, and FRRouting (BGP, OSPF, BFD).',
    keys: ['gateways', 'gatewayGroups', 'routes', 'frr'],
  },
  {
    filename: 'services.yaml',
    title: 'Axonwall Core Network Services (DHCPv4/v6, DNS, DNS Authority, Mail, mDNS, UPnP, DDNS, Captive Portal, HAProxy, RADIUS, NetBox, LibreNMS)',
    description:
      'Controls DHCPv4/DHCPv6 + SLAAC RA pools & reservations, Unbound DNS resolver & DNSBL blocklists, BIND9/FreeIPA DNS authority zones, mail gateway & enterprise mail, mDNS reflector, hardened UPnP/NAT-PMP, Dynamic DNS, Captive Portal zones, HAProxy load balancer, FreeRADIUS, NetBox DCIM/IPAM, LibreNMS SNMP/LLDP monitoring, caching proxy, PXE netboot, reverse-proxy WAF, looking glass, and DeckNexus portal.',
    keys: ['dhcp', 'dns', 'dnsAuthority', 'mailGateway', 'enterpriseMail', 'mdnsReflector', 'upnp', 'ddns', 'captivePortal', 'haproxy', 'freeradius', 'netbox', 'librenms', 'cachingProxy', 'netbootPxe', 'reverseProxyWaf', 'lookingGlass', 'decknexus'],
  },
  {
    filename: 'vpn.yaml',
    title: 'Axonwall Virtual Private Networks (WireGuard, Rosenpass PQ-KEM, IPsec, OpenVPN, Mesh)',
    description:
      'Controls WireGuard kernel tunnels & peers, Rosenpass Hybrid Post-Quantum Dual-KEM (Classic McEliece + ML-KEM), route/policy-based IPsec (strongSwan IKEv2), OpenVPN DCO servers, and Headscale Zero-Config Mesh VPN.',
    keys: ['wireguard', 'rosenpass', 'ipsec', 'openvpn', 'headscale'],
  },
  {
    filename: 'security.yaml',
    title: 'Axonwall Threat Defense & Zero-Trust Security',
    description:
      'Controls Suricata IDS/IPS, CrowdSec Threat Intelligence, GeoIP filtering, Zero-Trust Identity-Aware Proxy (IAP), Enterprise SSO (OIDC/SAML/LDAP), TLS Decryption, and Host Malware / Rootkit / Ghost-in-the-Ring Kernel Defense.',
    keys: ['suricata', 'crowdsec', 'fail2ban', 'geoip', 'zeroTrust', 'sso', 'tlsDecryption', 'hostDefense', 'threatHarvester'],
  },
  {
    filename: 'ha.yaml',
    title: 'Axonwall High Availability & Fleet Management',
    description:
      'Controls active/passive HA state synchronization (VRRP + conntrackd + XML-RPC/gRPC config sync) and multi-site Satellite Fleet management.',
    keys: ['ha', 'fleet'],
  },
  {
    filename: 'storage.yaml',
    title: 'Axonwall Enterprise ZFS NAS & SAN Storage',
    description:
      'Controls ZFS storage pools (Mirror/RAIDZ/dRAID), datasets, ZVOLs, automated snapshots, SMB/CIFS shares, NFS exports, iSCSI targets, and MinIO S3 object storage.',
    keys: ['nas'],
  },
  {
    filename: 'k3s.yaml',
    title: 'Axonwall Embedded K3s Kubernetes, OpenEBS CSI & Vigilant Octo Waffle GitOps',
    description:
      'Controls the embedded K3s Kubernetes cluster, WireGuard flannel CNI, OpenEBS ZFS-LocalPV & Replicated StorageClasses, container workloads, and Vigilant Octo Waffle (VOW) GitOps platform.',
    keys: ['k3s', 'vow'],
  },
  {
    filename: 'virt.yaml',
    title: 'Axonwall Hypervisor, Virtual Machines (KVM/QEMU) & LXC Containers',
    description:
      'Controls KVM virtual machines, Hosted Edge NGFW UKI, Cloud-Init, LXC system containers, ISO images, PCIe VFIO / SR-IOV passthrough, VXLAN SDN zones, and deduplicated backup schedules.',
    keys: ['virt', 'hostedEdge'],
  },
  {
    filename: 'vigilante.yaml',
    title: 'Vigilante Cyber Defense, SOAR, Deception, Forensics & Modular SOC',
    description:
      'Controls autonomous cyber defense operations, SOAR active containment, honeynet deception mesh, embedded security data lake, PCAP forensics, and 12 modular security packages.',
    keys: ['vigilante'],
  },
  {
    filename: 'topology.yaml',
    title: 'Axonwall Topology Studio Fabric, Physical Cables & Peer Hosts',
    description:
      'Controls visual fabric node layout, planned and installed physical cables, remote peer Axonwall hosts (Vault/Storage/Edge), opt-in non-WAN LLDP neighbor discovery, and What-If scenarios.',
    keys: ['topology'],
  },
  {
    filename: 'netflow.yaml',
    title: 'Axonwall NetFlow / IPFIX / sFlow Collector & Analytics Studio',
    description:
      'Controls multi-protocol flow listeners (NetFlow v5/v9, IPFIX, sFlow v5), native kernel/eBPF self-exporter, UDP fan-out replicator, compressed chunk & ClickHouse storage, multi-source enrichment, anomaly detection, and XDP auto-mitigation.',
    keys: ['netflow'],
  },
];

export const AXONWALL_YAML_FILENAMES: AxonwallYamlDomainFile[] = AXONWALL_YAML_DOMAINS.map(
  (d) => d.filename
);

function buildHeaderComment(domain: DomainYamlDefinition): string {
  return [
    `# =============================================================================`,
    `# ${domain.title}`,
    `# File: /etc/axonwall/${domain.filename}`,
    `# =============================================================================`,
    `# ${domain.description}`,
    `#`,
    `# CLI Workflow:`,
    `#   1. Edit this file by hand (e.g., vim /etc/axonwall/${domain.filename})`,
    `#   2. Validate syntax & schema:  axonwallctl validate`,
    `#   3. View pending changes:      axonwallctl diff`,
    `#   4. Apply to live system:      axonwallctl apply`,
    `#`,
    `# Bidirectional Sync: Any edits saved here automatically appear in the Web GUI,`,
    `# and any changes saved in the Web GUI are written back to /etc/axonwall/*.yaml.`,
    `# =============================================================================`,
    ``,
  ].join('\n');
}

/**
 * Serializes a validated DesiredState into the modular /etc/axonwall/*.yaml domain files (AXONWALL_YAML_DOMAINS).
 */
export function serializeDesiredStateToYamlFiles(
  inputState: DesiredState,
  options?: { skipSchemaValidation?: boolean }
): Record<AxonwallYamlDomainFile, string> {
  const state = options?.skipSchemaValidation ? inputState : DesiredStateSchema.parse(inputState);
  const result = {} as Record<AxonwallYamlDomainFile, string>;

  for (const domain of AXONWALL_YAML_DOMAINS) {
    const partialObj: Record<string, unknown> = {};
    for (const key of domain.keys) {
      const value = state[key];
      if (value !== undefined) {
        partialObj[key] = value;
      }
    }
    const yamlBody = stringifyYaml(partialObj, {
      indent: 2,
      lineWidth: 120,
      nullStr: '~',
    });
    result[domain.filename] = `${buildHeaderComment(domain)}${yamlBody}`;
  }

  return result;
}

/**
 * Serializes the entire DesiredState into a single combined YAML string (e.g. for full backup export).
 */
export function serializeDesiredStateToSingleYaml(inputState: DesiredState): string {
  const state = DesiredStateSchema.parse(inputState);
  const header = [
    `# =============================================================================`,
    `# Axonwall Unified Configuration Export (axonwall.yaml)`,
    `# =============================================================================`,
    `# Complete desired state across all Axonwall subsystems.`,
    `# Can be imported via Web GUI (System -> Backup) or split into /etc/axonwall/*.yaml.`,
    `# =============================================================================`,
    ``,
  ].join('\n');
  const body = stringifyYaml(state, {
    indent: 2,
    lineWidth: 120,
  });
  return `${header}${body}`;
}

export interface YamlValidationIssue {
  file: string;
  path: string;
  message: string;
}

export interface YamlValidationResult {
  valid: boolean;
  state?: DesiredState;
  errors: YamlValidationIssue[];
  warnings?: YamlValidationIssue[];
}

const FORBIDDEN_MERGE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(val: unknown): val is Record<string, unknown> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function deepMergeConfig(target: Record<string, unknown>, source: Record<string, unknown>): void {
  for (const [k, v] of Object.entries(source)) {
    if (v === undefined || FORBIDDEN_MERGE_KEYS.has(k)) continue;
    const existing = target[k];
    if (isPlainObject(v) && isPlainObject(existing)) {
      const clone: Record<string, unknown> = { ...existing };
      deepMergeConfig(clone, v);
      target[k] = clone;
    } else if (isPlainObject(v)) {
      const clone: Record<string, unknown> = {};
      deepMergeConfig(clone, v);
      target[k] = clone;
    } else {
      target[k] = v;
    }
  }
}

/**
 * Builds a partial fallback DesiredState containing only the keys owned by
 * domain YAML files that are missing from `files`. Returns `undefined` when
 * `fallbackState` is absent, legacy monolithic `axonwall.yaml` is present, or
 * every domain file is already present.
 */
export function buildMissingDomainFallback(
  files: Record<string, string>,
  fallbackState?: Partial<DesiredState>
): Partial<DesiredState> | undefined {
  if (!fallbackState || 'axonwall.yaml' in files) {
    return undefined;
  }
  const missingDomains = AXONWALL_YAML_DOMAINS.filter((d) => !(d.filename in files));
  if (missingDomains.length === 0) {
    return undefined;
  }
  const source = fallbackState as Record<string, unknown>;
  const partial: Record<string, unknown> = {};
  for (const domain of missingDomains) {
    for (const key of domain.keys) {
      if (source[key] !== undefined) {
        partial[key] = source[key];
      }
    }
  }
  return Object.keys(partial).length > 0 ? (partial as Partial<DesiredState>) : undefined;
}

const UNKNOWN_KEY_HINTS: Record<string, (path: string) => string | undefined> = {
  gateway: (p) => (p.startsWith('interfaces') ? "did you mean 'ipv4Gateway'?" : undefined),
  cidr: (p) => (p.startsWith('interfaces') ? "did you mean 'ipv4Address'?" : undefined),
  name: (p) => (p.startsWith('system') ? "did you mean 'hostname'?" : undefined),
};

function collectStrippedKeys(
  raw: unknown,
  parsed: unknown,
  file: string,
  currentPath: string,
  warnings: YamlValidationIssue[]
): void {
  if (Array.isArray(raw) && Array.isArray(parsed)) {
    const len = Math.min(raw.length, parsed.length);
    for (let i = 0; i < len; i++) {
      collectStrippedKeys(raw[i], parsed[i], file, `${currentPath}[${i}]`, warnings);
    }
    return;
  }
  if (!isPlainObject(raw) || !isPlainObject(parsed)) {
    return;
  }
  for (const [key, rawVal] of Object.entries(raw)) {
    if (rawVal === undefined || FORBIDDEN_MERGE_KEYS.has(key)) continue;
    const nextPath = currentPath ? `${currentPath}.${key}` : key;
    if (!(key in parsed)) {
      const hintFn = UNKNOWN_KEY_HINTS[key];
      const hint = hintFn ? hintFn(currentPath) : undefined;
      warnings.push({
        file,
        path: nextPath,
        message: hint
          ? `Unknown key '${key}' will be ignored (${hint})`
          : `Unknown key '${key}' will be ignored`,
      });
      continue;
    }
    collectStrippedKeys(rawVal, parsed[key], file, nextPath, warnings);
  }
}

function mergeRawYamlConfigFiles(
  files: Record<string, string>,
  fallbackState?: Partial<DesiredState>
): {
  mergedRaw: Record<string, unknown>;
  errors: YamlValidationIssue[];
  keyToSourceFile: Map<string, string>;
  userRawFiles: Array<{ filename: string; data: Record<string, unknown> }>;
} {
  const mergedRaw: Record<string, unknown> = fallbackState ? structuredClone(fallbackState) : {};
  const errors: YamlValidationIssue[] = [];
  const keyToSourceFile = new Map<string, string>();
  const userRawFiles: Array<{ filename: string; data: Record<string, unknown> }> = [];

  // Sort filenames so standard domain files are processed first, followed by conf.d/* or axonwall.yaml overrides
  const sortedEntries = Object.entries(files).sort(([a], [b]) => {
    const aIdx = AXONWALL_YAML_FILENAMES.indexOf(a as AxonwallYamlDomainFile);
    const bIdx = AXONWALL_YAML_FILENAMES.indexOf(b as AxonwallYamlDomainFile);
    if (aIdx !== -1 && bIdx !== -1) return aIdx - bIdx;
    if (aIdx !== -1) return -1;
    if (bIdx !== -1) return 1;
    return a.localeCompare(b);
  });

  for (const [filename, content] of sortedEntries) {
    if (!content || !content.trim()) continue;
    try {
      // Hunt #2 S5-S5: cap input size and alias expansion (billion-
      // laughs) on every domain file, matching the cloud-init caps.
      if (content.length > 10 * 1024 * 1024) {
        throw new Error(`YAML file ${filename} exceeds the 10 MiB limit`);
      }
      const parsed = parseYaml(content, { maxAliasCount: 100 });
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>;
        deepMergeConfig(mergedRaw, rec);
        userRawFiles.push({ filename, data: rec });
        for (const [k, v] of Object.entries(rec)) {
          if (v !== undefined && !FORBIDDEN_MERGE_KEYS.has(k)) {
            keyToSourceFile.set(k, filename);
          }
        }
      } else if (parsed !== null && parsed !== undefined) {
        errors.push({
          file: filename,
          path: 'root',
          message: 'Expected a YAML mapping/object at document root',
        });
      }
    } catch (err: any) {
      errors.push({
        file: filename,
        path: 'syntax',
        message: err?.message || 'Invalid YAML syntax',
      });
    }
  }

  return { mergedRaw, errors, keyToSourceFile, userRawFiles };
}

/**
 * Parses and merges a map of YAML filename -> YAML content into an unvalidated raw object,
 * throwing if any file has invalid YAML syntax. Useful when callers must restore redacted
 * placeholders before DesiredStateSchema validation.
 */
export function parseRawDesiredStateFromYamlFiles(
  files: Record<string, string>,
  fallbackState?: Partial<DesiredState>
): Record<string, unknown> {
  const { mergedRaw, errors } = mergeRawYamlConfigFiles(files, fallbackState);
  if (errors.length > 0) {
    const summary = errors
      .map((e) => `[${e.file}${e.path ? ` -> ${e.path}` : ''}] ${e.message}`)
      .join('; ');
    throw new Error(`Invalid Axonwall YAML configuration: ${summary}`);
  }
  return mergedRaw;
}

/**
 * Parses and merges a map of YAML filename -> YAML content into a validated DesiredState.
 * Supports both the modular domain files and optional conf.d/*.yaml or axonwall.yaml overrides.
 */
export function validateYamlConfigFiles(
  files: Record<string, string>,
  fallbackState?: Partial<DesiredState>
): YamlValidationResult {
  const { mergedRaw, errors, keyToSourceFile, userRawFiles } = mergeRawYamlConfigFiles(files, fallbackState);

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  const parsedResult = DesiredStateSchema.safeParse(mergedRaw);
  if (!parsedResult.success) {
    for (const issue of parsedResult.error.issues) {
      const topKey = String(issue.path[0] || '');
      const sourceFile =
        keyToSourceFile.get(topKey) ||
        AXONWALL_YAML_DOMAINS.find((d) => d.keys.includes(topKey as keyof DesiredState))?.filename ||
        'axonwall.yaml';
      errors.push({
        file: sourceFile,
        path: issue.path.join('.'),
        message: issue.message,
      });
    }
    return { valid: false, errors };
  }

  const warnings: YamlValidationIssue[] = [];
  for (const { filename, data } of userRawFiles) {
    collectStrippedKeys(data, parsedResult.data, filename, '', warnings);
  }

  return {
    valid: true,
    state: parsedResult.data,
    errors: [],
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

/**
 * Parses and merges a map of YAML filename -> YAML content into a validated DesiredState,
 * throwing a detailed Error if validation fails.
 */
export function parseDesiredStateFromYamlFiles(
  files: Record<string, string>,
  fallbackState?: Partial<DesiredState>
): DesiredState {
  const res = validateYamlConfigFiles(files, fallbackState);
  if (!res.valid || !res.state) {
    const summary = res.errors
      .map((e) => `[${e.file}${e.path ? ` -> ${e.path}` : ''}] ${e.message}`)
      .join('; ');
    throw new Error(`Invalid Axonwall YAML configuration: ${summary}`);
  }
  return res.state;
}
