/**
 * HA Config Master sync-scope registry.
 *
 * Every top-level DesiredState section is classified as:
 *   - "cluster": identical on every HA Config Master (synced + applied live)
 *   - "host":    physical identity of one machine (never synced)
 *   - "gated":   cluster-scoped, but can be pinned host-local by the
 *                operator via `ha.syncSections.<group> = false`
 *
 * Sections not listed default to "cluster" so new feature sections sync
 * automatically; anything that must stay per-host has to be added to
 * HOST_SCOPED_SECTIONS explicitly (and is covered by tests).
 *
 * Pure module: no node:* imports (reachable from client bundles).
 */

export type SyncScope = 'cluster' | 'host' | 'gated';

/** Whole sections that describe one physical machine and its local duties. */
export const HOST_SCOPED_SECTIONS = [
  'capabilities',
  'virt', // VMs/CTs this hypervisor runs
  'hostedEdge', // the Edge UKI VM on this box
  'ups', // the UPS physically attached to this box
  'nas', // local pools/shares (storage duty, replicated via ZFS sync instead)
  'k3s', // k3s/storage duty membership
  'vow',
] as const;

/** Physical network sections, synced only when ha.syncSections.interfaces === true. */
export const PHYSICAL_NETWORK_SECTIONS = ['interfaces', 'vlans', 'bridges', 'bonds', 'vrfs'] as const;

/** Operator-toggleable groups (ha.syncSections) -> sections they govern. */
export const SYNC_SECTION_GROUPS: Record<string, readonly string[]> = {
  firewall: ['rules', 'nat', 'trafficShaper', 'geoip', 'crowdsec', 'suricata', 'tlsDecryption', 'captivePortal'],
  aliases: ['aliases'],
  dhcp: ['dhcp'],
  dns: ['dns', 'ddns', 'mdnsReflector'],
  vpn: ['wireguard', 'rosenpass', 'ipsec', 'openvpn', 'headscale'],
};

/** Keys inside `system` that are per-host identity. */
export const HOST_SYSTEM_KEYS = ['hostname'] as const;

/** Keys inside `ha` that are per-host. Everything else in `ha` is cluster-wide. */
export const HOST_HA_KEYS = [
  'role',
  'nodeRole',
  'peerAddress',
  'peerIp',
  'peerPort',
  'syncInterface',
  'mtlsCert',
  'mtlsKey',
  'site',
  'maintenanceMode',
] as const;

/** Keys inside `ha.sqliteSync` that are per-host (who *I* talk to). */
export const HOST_SQLITE_SYNC_KEYS = ['peerAddress', 'peerPort', 'peers', 'localAddress', 'listenPort'] as const;

/** Per-VRRP-instance keys that stay local (priorities decide who wins). */
export const HOST_VRRP_KEYS = ['priority', 'interface', 'nopreempt', 'trackHostedEdgeIp'] as const;

/** Per-interface identity keys preserved when interfaces are synced. */
export const HOST_INTERFACE_KEYS = [
  'device',
  'ipv4Address',
  'ipv6Address',
  'address',
  'gateway',
  'ipv6Gateway',
  'macAddress',
] as const;

/**
 * Plugins whose enablement is a per-host duty (hypervisor, k3s/storage,
 * attached hardware, workstation tooling) and therefore never synced.
 */
export const HOST_SCOPED_PLUGINS = [
  'core-k3s',
  'libvirt',
  'lxc',
  'virt-manager',
  'nut-ups',
  'custom-kernel-studio',
  'cli-workstation',
  'cli-emacs',
  'cli-emacs-doom',
  'cli-emacs-spacemacs',
  'smartmontools',
] as const;

/**
 * Identity isolation lockdown: a vault running separate/no LDAP keeps
 * its identity host-local. If either side declares separate/none, the
 * identity section (and identity plugin records) never syncs -- a
 * central HA master cannot overwrite vault identity, and a vault
 * cannot push its identity onto central masters.
 */
export const IDENTITY_PLUGIN_IDS = ['directory-ldap', 'freeipa'] as const;

export function identityIsolationMode(state: AnyObj | undefined | null): string {
  const mode = state?.identity?.isolation?.mode;
  return typeof mode === 'string' && mode ? mode : 'central';
}

export function identitySyncExcluded(local: AnyObj, incoming: AnyObj): boolean {
  return identityIsolationMode(local) !== 'central' || identityIsolationMode(incoming) !== 'central';
}

export function scopeOfSection(section: string, syncSections?: Record<string, unknown> | null): SyncScope {
  if ((HOST_SCOPED_SECTIONS as readonly string[]).includes(section)) return 'host';
  if ((PHYSICAL_NETWORK_SECTIONS as readonly string[]).includes(section)) {
    return syncSections?.interfaces === true ? 'gated' : 'host';
  }
  for (const [group, sections] of Object.entries(SYNC_SECTION_GROUPS)) {
    if (sections.includes(section)) {
      return syncSections?.[group] === false ? 'host' : 'gated';
    }
  }
  return 'cluster';
}

type AnyObj = Record<string, any>;
const isObj = (v: unknown): v is AnyObj => !!v && typeof v === 'object' && !Array.isArray(v);
const clone = <T>(v: T): T => (v === undefined ? v : JSON.parse(JSON.stringify(v)));

function pickKeys(target: AnyObj, source: AnyObj | undefined, keys: readonly string[]) {
  if (!source) return;
  for (const k of keys) {
    if (k in source) target[k] = clone(source[k]);
    else delete target[k];
  }
}

function mergeInterfaces(localList: unknown, incomingList: unknown): unknown {
  if (!Array.isArray(incomingList)) return clone(localList);
  if (!Array.isArray(localList) || localList.length === 0) return clone(incomingList);
  const byName = new Map<string, AnyObj>();
  const byDev = new Map<string, AnyObj>();
  for (const l of localList) {
    if (!isObj(l)) continue;
    if (l.name) byName.set(String(l.name), l);
    if (l.device) byDev.set(String(l.device), l);
  }
  const out: AnyObj[] = [];
  const matchedLocal = new Set<AnyObj>();
  for (const r of incomingList) {
    if (!isObj(r)) continue;
    const l = (r.name && byName.get(String(r.name))) || (r.device && byDev.get(String(r.device)));
    if (!l) continue; // never adopt a peer-only interface (its IPs/MACs would land here)
    matchedLocal.add(l);
    const merged = clone(r);
    for (const k of HOST_INTERFACE_KEYS) if (k in l) merged[k] = clone(l[k]);
    out.push(merged);
  }
  for (const l of localList) {
    if (isObj(l) && !matchedLocal.has(l)) {
      out.push(clone(l));
    }
  }
  return out;
}

function mergeHa(localHa: AnyObj | undefined, incomingHa: AnyObj | undefined): AnyObj | undefined {
  if (!incomingHa) return clone(localHa);
  const merged = clone(incomingHa);
  pickKeys(merged, localHa, HOST_HA_KEYS);
  if (isObj(merged.sqliteSync) || isObj(localHa?.sqliteSync)) {
    merged.sqliteSync = { ...(merged.sqliteSync || {}) };
    pickKeys(merged.sqliteSync, localHa?.sqliteSync || {}, HOST_SQLITE_SYNC_KEYS);
  }
  if (Array.isArray(merged.vrrpInstances) && Array.isArray(localHa?.vrrpInstances)) {
    merged.vrrpInstances = merged.vrrpInstances.map((vi: AnyObj) => {
      const lv =
        (vi.name && localHa!.vrrpInstances.find((x: AnyObj) => x.name === vi.name)) ||
        (!vi.name && vi.vrid != null ? localHa!.vrrpInstances.find((x: AnyObj) => x.vrid === vi.vrid) : undefined);
      if (!lv) return vi;
      const out = { ...vi };
      for (const k of HOST_VRRP_KEYS) {
        if (k in lv) out[k] = clone(lv[k]);
      }
      return out;
    });
  }
  return merged;
}

/** state.plugins is an array of { id, enabled, config }. Host-scoped plugin records stay local. */
function mergePlugins(localP: unknown, incomingP: unknown, identityExcluded = false): unknown {
  if (!Array.isArray(incomingP)) return clone(localP);
  const hostSet = new Set<string>(HOST_SCOPED_PLUGINS);
  if (identityExcluded) for (const id of IDENTITY_PLUGIN_IDS) hostSet.add(id);
  const fromPeer = incomingP.filter((p: AnyObj) => isObj(p) && !hostSet.has(String(p.id)));
  const fromLocal = Array.isArray(localP)
    ? localP.filter((p: AnyObj) => isObj(p) && hostSet.has(String(p.id)))
    : [];
  return clone([...fromPeer, ...fromLocal]);
}

/**
 * Overlay a peer HA Config Master's desired state onto the local node,
 * keeping every host-scoped field from `local`. Returns a new object.
 */
export function mergeClusterState<T extends AnyObj>(local: T, incoming: AnyObj): T {
  const syncSections = (local?.ha?.syncSections ?? incoming?.ha?.syncSections) as AnyObj | undefined;
  const out: AnyObj = {};
  const keys = new Set([...Object.keys(local || {}), ...Object.keys(incoming || {})]);
  for (const key of keys) {
    if (key === 'system') {
      const sys = clone(isObj(incoming.system) ? incoming.system : local.system) || {};
      pickKeys(sys, local.system, HOST_SYSTEM_KEYS);
      out.system = sys;
      continue;
    }
    if (key === 'ha') {
      out.ha = mergeHa(local.ha, incoming.ha);
      continue;
    }
    if (key === 'identity' && identitySyncExcluded(local, incoming)) {
      if (key in local) out[key] = clone(local[key]);
      continue;
    }
    if (key === 'plugins') {
      out.plugins = mergePlugins(local.plugins, incoming.plugins, identitySyncExcluded(local, incoming));
      continue;
    }
    const scope = scopeOfSection(key, syncSections);
    if (scope === 'host') {
      if (key in local) out[key] = clone(local[key]);
      continue;
    }
    if (key === 'interfaces') {
      out.interfaces = mergeInterfaces(local.interfaces, incoming.interfaces);
      continue;
    }
    out[key] = key in incoming ? clone(incoming[key]) : clone(local[key]);
  }
  return out as T;
}

/** VRRP instances this host should actually bind (site-bound floating VIPs). */
export function vrrpInstancesForSite<V extends { site?: string }>(instances: V[], localSite?: string): V[] {
  const site = (localSite || '').trim().toLowerCase();
  return instances.filter((vi) => {
    const s = (vi.site || '').trim().toLowerCase();
    return !s || (site !== '' && s === site);
  });
}
