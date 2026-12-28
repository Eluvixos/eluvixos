import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export const DEFAULT_ORG_ID = 'default';
export const DEFAULT_SITE_ID = 'default';

export type FleetRole = 'owner' | 'admin' | 'operator' | 'viewer';

export const FLEET_ROLE_RANK: Record<FleetRole, number> = {
  viewer: 1,
  operator: 2,
  admin: 3,
  owner: 4,
};

export const ROLLOUT_RINGS = ['canary', 'pilot', 'fleet'] as const;
export type RolloutRingName = (typeof ROLLOUT_RINGS)[number];

export type FleetDriftStatus = 'IN_SYNC' | 'DRIFTED' | 'STALE_HEARTBEAT' | 'ROLLING_OUT';

export type RolloutStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'PAUSED_MANUAL'
  | 'PAUSED_HEALTH_FAILURE'
  | 'ROLLED_BACK'
  | 'COMPLETED';

export type RolloutRingStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'PROMOTED'
  | 'FAILED'
  | 'ROLLED_BACK'
  | 'SKIPPED';

export interface FleetPrincipal {
  id: string;
  name: string;
  orgId: string;
  siteIds?: string[];
  role: FleetRole;
  isGlobalAdmin?: boolean;
}

export interface FleetScopedTokenRecord {
  token: string;
  id: string;
  name: string;
  orgId: string;
  siteIds?: string[];
  role: FleetRole;
}

export interface FleetOrganization {
  id: string;
  name: string;
  createdAt: string;
}

export interface FleetSite {
  id: string;
  orgId: string;
  name: string;
  clusterIds: string[];
  createdAt: string;
}

export interface FleetNodeScope {
  nodeId: string;
  orgId: string;
  siteId: string;
  clusterId?: string;
  ring?: RolloutRingName;
  activeConfigDigest?: string;
  subsystemHashes?: Record<string, string>;
  activeRevision?: number;
  lastHeartbeatAt?: string;
  health?: 'healthy' | 'degraded' | 'unhealthy' | 'unknown';
}

export interface FleetPairingSession {
  id: string;
  orgId: string;
  siteId: string;
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  revoked: boolean;
  label?: string;
}

export interface FleetDesiredRevision {
  revision: number;
  configDigest: string;
  subsystemHashes: Record<string, string>;
  orgId: string;
  siteId: string;
  nodeId?: string;
  updatedAt: string;
  updatedBy: string;
}

export interface FleetVerifiedRevision {
  revision: number;
  configDigest: string;
  subsystemHashes: Record<string, string>;
  verifiedAt: string;
}

export interface FleetDriftEntry {
  nodeId: string;
  orgId: string;
  siteId: string;
  clusterId?: string;
  ring: RolloutRingName;
  status: FleetDriftStatus;
  desiredRevision: number | null;
  desiredDigest: string | null;
  activeRevision: number | null;
  activeDigest: string | null;
  lastHeartbeatAt: string | null;
  diffSummary: string[];
}

export interface FleetDriftReport {
  timestamp: string;
  orgId: string;
  siteId: string | null;
  staleThresholdMs: number;
  summary: {
    total: number;
    inSync: number;
    drifted: number;
    staleHeartbeat: number;
    rollingOut: number;
  };
  nodes: FleetDriftEntry[];
}

export interface RolloutRingState {
  name: RolloutRingName;
  nodeIds: string[];
  status: RolloutRingStatus;
  dispatchedAt?: string;
  completedAt?: string;
  failedNodeIds: string[];
  failureCount: number;
  failureRatio: number;
  rolledBackNodeIds: string[];
  error?: string;
}

export interface StagedRollout {
  id: string;
  orgId: string;
  siteId: string;
  status: RolloutStatus;
  targetRevision: number;
  targetDigest: string;
  targetSubsystemHashes: Record<string, string>;
  previousVerifiedRevision: number | null;
  previousConfigDigest: string | null;
  previousSubsystemHashes: Record<string, string>;
  healthGateTimeoutMs: number;
  pollIntervalMs: number;
  maxFailureCount: number;
  maxFailureRatio: number;
  currentRing: RolloutRingName | null;
  failedRing: RolloutRingName | null;
  rings: Record<RolloutRingName, RolloutRingState>;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  reason?: string;
}

export interface CreateRolloutInput {
  id?: string;
  orgId?: string;
  siteId?: string;
  targetRevision: number;
  targetDigest: string;
  targetSubsystemHashes?: Record<string, string>;
  previousVerifiedRevision?: number | null;
  previousConfigDigest?: string | null;
  previousSubsystemHashes?: Record<string, string>;
  rings: Partial<Record<RolloutRingName, string[]>>;
  healthGateTimeoutMs?: number;
  pollIntervalMs?: number;
  maxFailureCount?: number;
  maxFailureRatio?: number;
  createdBy?: string;
}

export interface RolloutNodeDispatch {
  nodeId: string;
  revision: number;
  configDigest: string;
  subsystemHashes: Record<string, string>;
  isRollback: boolean;
  rolloutId: string;
  ring: RolloutRingName;
}

export interface RolloutNodeHealth {
  converged: boolean;
  healthy: boolean;
  activeDigest?: string;
  activeRevision?: number;
  error?: string;
}

export interface RolloutCallbacks {
  dispatchRevision: (dispatch: RolloutNodeDispatch) => Promise<{ ok: boolean; error?: string }> | { ok: boolean; error?: string };
  checkNodeHealth: (nodeId: string, targetDigest: string, targetRevision: number) => Promise<RolloutNodeHealth> | RolloutNodeHealth;
}

const SAFE_SCOPE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function normalizeOrgId(raw?: unknown): string {
  if (typeof raw !== 'string') return DEFAULT_ORG_ID;
  const trimmed = raw.trim();
  if (!trimmed) return DEFAULT_ORG_ID;
  return trimmed;
}

export function normalizeSiteId(raw?: unknown): string {
  if (typeof raw !== 'string') return DEFAULT_SITE_ID;
  const trimmed = raw.trim();
  if (!trimmed) return DEFAULT_SITE_ID;
  return trimmed;
}

export function isValidScopeId(raw: string): boolean {
  return SAFE_SCOPE_ID_RE.test(raw);
}

export function isValidFleetRole(raw: unknown): raw is FleetRole {
  return raw === 'owner' || raw === 'admin' || raw === 'operator' || raw === 'viewer';
}

/**
 * Constant-time, byte-length-safe token comparison. Never throws on multibyte mismatch.
 */
export function secureFleetTokenEquals(presented: unknown, expected: unknown): boolean {
  if (typeof presented !== 'string' || typeof expected !== 'string') return false;
  if (!presented || !expected) return false;
  const a = Buffer.from(presented, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export function loadScopedFleetTokens(env: NodeJS.ProcessEnv = process.env, tokenFilePaths: string[] = []): FleetScopedTokenRecord[] {
  const out: FleetScopedTokenRecord[] = [];
  const parseList = (raw: string) => {
    try {
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return;
      for (const entry of parsed) {
        if (
          entry &&
          typeof entry.token === 'string' &&
          entry.token.length > 0 &&
          typeof entry.id === 'string' &&
          entry.id.length > 0 &&
          isValidFleetRole(entry.role)
        ) {
          out.push({
            token: entry.token,
            id: entry.id,
            name: typeof entry.name === 'string' && entry.name.trim() ? entry.name.trim() : entry.id,
            orgId: normalizeOrgId(entry.orgId),
            siteIds: Array.isArray(entry.siteIds)
              ? entry.siteIds.filter((s: unknown): s is string => typeof s === 'string' && s.trim().length > 0).map((s: string) => s.trim())
              : undefined,
            role: entry.role,
          });
        }
      }
    } catch {
      // Ignore malformed token lists; fail closed on auth lookup
    }
  };

  if (env.AXONWALL_FLEET_TOKENS_JSON) {
    parseList(env.AXONWALL_FLEET_TOKENS_JSON);
  }
  for (const fp of tokenFilePaths) {
    try {
      if (fs.existsSync(fp)) {
        parseList(fs.readFileSync(fp, 'utf8'));
      }
    } catch {
      // Ignore unreadable token files
    }
  }
  return out;
}

export function resolveFleetPrincipal(
  presentedToken: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
  tokenFilePaths: string[] = []
): { authenticated: boolean; principal?: FleetPrincipal; status?: number; error?: string } {
  const adminToken = env.AXONWALL_FLEET_ADMIN_TOKEN;
  const scopedTokens = loadScopedFleetTokens(env, tokenFilePaths);

  if (!adminToken && scopedTokens.length === 0) {
    return {
      authenticated: false,
      status: 503,
      error: 'Fleet management authentication unconfigured',
    };
  }

  if (!presentedToken || typeof presentedToken !== 'string') {
    return {
      authenticated: false,
      status: 401,
      error: 'Unauthorized: Valid fleet bearer token required',
    };
  }

  if (adminToken && secureFleetTokenEquals(presentedToken, adminToken)) {
    return {
      authenticated: true,
      principal: {
        id: 'fleet-admin',
        name: 'fleet-admin',
        orgId: DEFAULT_ORG_ID,
        role: 'owner',
        isGlobalAdmin: true,
      },
    };
  }

  for (const rec of scopedTokens) {
    if (secureFleetTokenEquals(presentedToken, rec.token)) {
      return {
        authenticated: true,
        principal: {
          id: rec.id,
          name: rec.name,
          orgId: rec.orgId,
          siteIds: rec.siteIds,
          role: rec.role,
          isGlobalAdmin: false,
        },
      };
    }
  }

  return {
    authenticated: false,
    status: 401,
    error: 'Unauthorized: Valid fleet bearer token required',
  };
}

export function authorizeFleetAccess(
  principal: FleetPrincipal,
  requiredRole: FleetRole,
  targetOrgId: string,
  targetSiteId?: string
): { ok: true } | { ok: false; status: 403; error: string } {
  const normOrg = normalizeOrgId(targetOrgId);
  const normSite = targetSiteId ? normalizeSiteId(targetSiteId) : undefined;

  if (!principal.isGlobalAdmin && principal.orgId !== normOrg) {
    return {
      ok: false,
      status: 403,
      error: `Forbidden: cross-organization access denied (principal org "${principal.orgId}" cannot access org "${normOrg}")`,
    };
  }

  if (
    !principal.isGlobalAdmin &&
    normSite &&
    principal.siteIds &&
    principal.siteIds.length > 0 &&
    !principal.siteIds.includes(normSite)
  ) {
    return {
      ok: false,
      status: 403,
      error: `Forbidden: cross-site access denied (principal cannot access site "${normSite}" in org "${normOrg}")`,
    };
  }

  if (FLEET_ROLE_RANK[principal.role] < FLEET_ROLE_RANK[requiredRole]) {
    return {
      ok: false,
      status: 403,
      error: `Forbidden: role "${principal.role}" is insufficient; requires "${requiredRole}"`,
    };
  }

  return { ok: true };
}

export function migrateLegacyNodeScope(raw: Partial<FleetNodeScope> & { nodeId: string }): FleetNodeScope {
  return {
    nodeId: raw.nodeId,
    orgId: normalizeOrgId(raw.orgId),
    siteId: normalizeSiteId(raw.siteId),
    ...(raw.clusterId ? { clusterId: raw.clusterId } : {}),
    ring: raw.ring && (ROLLOUT_RINGS as readonly string[]).includes(raw.ring) ? raw.ring : 'fleet',
    ...(raw.activeConfigDigest ? { activeConfigDigest: raw.activeConfigDigest } : {}),
    subsystemHashes: raw.subsystemHashes ? { ...raw.subsystemHashes } : {},
    ...(typeof raw.activeRevision === 'number' ? { activeRevision: raw.activeRevision } : {}),
    ...(raw.lastHeartbeatAt ? { lastHeartbeatAt: raw.lastHeartbeatAt } : {}),
    health: raw.health || 'unknown',
  };
}

function siteKey(orgId: string, siteId: string): string {
  return `${normalizeOrgId(orgId)}:${normalizeSiteId(siteId)}`;
}

function desiredScopeKey(orgId: string, siteId: string, nodeId?: string): string {
  return nodeId
    ? `node:${normalizeOrgId(orgId)}:${normalizeSiteId(siteId)}:${nodeId.toLowerCase()}`
    : `site:${normalizeOrgId(orgId)}:${normalizeSiteId(siteId)}`;
}

export interface PersistedFleetCentralState {
  organizations: FleetOrganization[];
  sites: FleetSite[];
  nodeScopes: FleetNodeScope[];
  pairingSessions: FleetPairingSession[];
  desiredRevisions: FleetDesiredRevision[];
  verifiedRevisions: Array<{ nodeId: string } & FleetVerifiedRevision>;
  rollouts: StagedRollout[];
}

export class FleetCentralStore {
  readonly organizations = new Map<string, FleetOrganization>();
  readonly sites = new Map<string, FleetSite>();
  readonly nodeScopes = new Map<string, FleetNodeScope>();
  readonly pairingSessions = new Map<string, FleetPairingSession>();
  readonly desiredRevisions = new Map<string, FleetDesiredRevision>();
  readonly verifiedRevisions = new Map<string, FleetVerifiedRevision>();
  readonly rollouts = new Map<string, StagedRollout>();

  private persistPath: string | null;

  constructor(persistPath?: string | null) {
    this.persistPath = persistPath ?? null;
    this.ensureDefaults();
    if (this.persistPath) {
      this.loadFromDisk();
    }
  }

  private ensureDefaults(): void {
    const now = new Date().toISOString();
    if (!this.organizations.has(DEFAULT_ORG_ID)) {
      this.organizations.set(DEFAULT_ORG_ID, {
        id: DEFAULT_ORG_ID,
        name: 'Default Organization',
        createdAt: now,
      });
    }
    const defSiteKey = siteKey(DEFAULT_ORG_ID, DEFAULT_SITE_ID);
    if (!this.sites.has(defSiteKey)) {
      this.sites.set(defSiteKey, {
        id: DEFAULT_SITE_ID,
        orgId: DEFAULT_ORG_ID,
        name: 'Default Site',
        clusterIds: [],
        createdAt: now,
      });
    }
  }

  private loadFromDisk(): void {
    if (!this.persistPath || !fs.existsSync(this.persistPath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.persistPath, 'utf8')) as Partial<PersistedFleetCentralState>;
      for (const org of raw.organizations ?? []) {
        if (org?.id) this.organizations.set(org.id, org);
      }
      for (const site of raw.sites ?? []) {
        if (site?.id) this.sites.set(siteKey(site.orgId, site.id), { ...site, orgId: normalizeOrgId(site.orgId) });
      }
      for (const node of raw.nodeScopes ?? []) {
        if (node?.nodeId) {
          const migrated = migrateLegacyNodeScope(node);
          this.nodeScopes.set(migrated.nodeId.toLowerCase(), migrated);
        }
      }
      for (const sess of raw.pairingSessions ?? []) {
        if (sess?.id) {
          this.pairingSessions.set(sess.id, {
            ...sess,
            orgId: normalizeOrgId(sess.orgId),
            siteId: normalizeSiteId(sess.siteId),
          });
        }
      }
      for (const rev of raw.desiredRevisions ?? []) {
        if (rev) {
          const orgId = normalizeOrgId(rev.orgId);
          const siteId = normalizeSiteId(rev.siteId);
          this.desiredRevisions.set(desiredScopeKey(orgId, siteId, rev.nodeId), {
            ...rev,
            orgId,
            siteId,
            subsystemHashes: rev.subsystemHashes || {},
          });
        }
      }
      for (const vr of raw.verifiedRevisions ?? []) {
        if (vr?.nodeId) {
          this.verifiedRevisions.set(vr.nodeId.toLowerCase(), {
            revision: vr.revision,
            configDigest: vr.configDigest,
            subsystemHashes: vr.subsystemHashes || {},
            verifiedAt: vr.verifiedAt,
          });
        }
      }
      for (const r of raw.rollouts ?? []) {
        if (r?.id) this.rollouts.set(r.id, r);
      }
      this.ensureDefaults();
    } catch {
      // Keep defaults on unreadable state file
    }
  }

  persist(): void {
    if (!this.persistPath) return;
    try {
      const dir = path.dirname(this.persistPath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const payload: PersistedFleetCentralState = {
        organizations: Array.from(this.organizations.values()),
        sites: Array.from(this.sites.values()),
        nodeScopes: Array.from(this.nodeScopes.values()),
        pairingSessions: Array.from(this.pairingSessions.values()),
        desiredRevisions: Array.from(this.desiredRevisions.values()),
        verifiedRevisions: Array.from(this.verifiedRevisions.entries()).map(([nodeId, vr]) => ({ nodeId, ...vr })),
        rollouts: Array.from(this.rollouts.values()),
      };
      const tmp = `${this.persistPath}.tmp.${process.pid}.${Date.now()}`;
      fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), { mode: 0o600 });
      fs.renameSync(tmp, this.persistPath);
    } catch {
      // Non-fatal in ephemeral test environments
    }
  }

  ensureOrg(orgId: string, name?: string): FleetOrganization {
    const id = normalizeOrgId(orgId);
    const existing = this.organizations.get(id);
    if (existing) return existing;
    const org: FleetOrganization = {
      id,
      name: name?.trim() || id,
      createdAt: new Date().toISOString(),
    };
    this.organizations.set(id, org);
    this.persist();
    return org;
  }

  ensureSite(orgId: string, siteId: string, name?: string): FleetSite {
    const oid = normalizeOrgId(orgId);
    const sid = normalizeSiteId(siteId);
    this.ensureOrg(oid);
    const key = siteKey(oid, sid);
    const existing = this.sites.get(key);
    if (existing) return existing;
    const site: FleetSite = {
      id: sid,
      orgId: oid,
      name: name?.trim() || sid,
      clusterIds: [],
      createdAt: new Date().toISOString(),
    };
    this.sites.set(key, site);
    this.persist();
    return site;
  }

  registerNodeScope(input: Partial<FleetNodeScope> & { nodeId: string }): FleetNodeScope {
    const key = input.nodeId.toLowerCase();
    const existing = this.nodeScopes.get(key);
    const orgId = normalizeOrgId(input.orgId ?? existing?.orgId);
    const siteId = normalizeSiteId(input.siteId ?? existing?.siteId);
    const site = this.ensureSite(orgId, siteId);
    if (input.clusterId && !site.clusterIds.includes(input.clusterId)) {
      site.clusterIds.push(input.clusterId);
    }
    const merged: FleetNodeScope = {
      nodeId: input.nodeId,
      orgId,
      siteId,
      clusterId: input.clusterId ?? existing?.clusterId,
      ring: input.ring ?? existing?.ring ?? 'fleet',
      activeConfigDigest: input.activeConfigDigest ?? existing?.activeConfigDigest,
      subsystemHashes: input.subsystemHashes
        ? { ...(existing?.subsystemHashes || {}), ...input.subsystemHashes }
        : { ...(existing?.subsystemHashes || {}) },
      activeRevision: input.activeRevision ?? existing?.activeRevision,
      lastHeartbeatAt: input.lastHeartbeatAt ?? existing?.lastHeartbeatAt ?? new Date().toISOString(),
      health: input.health ?? existing?.health ?? 'unknown',
    };
    this.nodeScopes.set(key, merged);
    this.persist();
    return merged;
  }

  getNodeScope(nodeId: string): FleetNodeScope | undefined {
    return this.nodeScopes.get(nodeId.toLowerCase());
  }

  listNodes(filter: { orgId?: string; siteId?: string } = {}): FleetNodeScope[] {
    const orgFilter = filter.orgId ? normalizeOrgId(filter.orgId) : undefined;
    const siteFilter = filter.siteId ? normalizeSiteId(filter.siteId) : undefined;
    return Array.from(this.nodeScopes.values()).filter((n) => {
      if (orgFilter && n.orgId !== orgFilter) return false;
      if (siteFilter && n.siteId !== siteFilter) return false;
      return true;
    });
  }

  createPairingSession(input: {
    orgId?: string;
    siteId?: string;
    createdBy: string;
    ttlSeconds?: number;
    label?: string;
  }): FleetPairingSession {
    const orgId = normalizeOrgId(input.orgId);
    const siteId = normalizeSiteId(input.siteId);
    this.ensureSite(orgId, siteId);
    const now = Date.now();
    const ttlMs = Math.max(60, Math.min(86400, input.ttlSeconds ?? 3600)) * 1000;
    const session: FleetPairingSession = {
      id: `pair_${crypto.randomBytes(8).toString('hex')}`,
      orgId,
      siteId,
      createdBy: input.createdBy,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttlMs).toISOString(),
      revoked: false,
      ...(input.label ? { label: input.label } : {}),
    };
    this.pairingSessions.set(session.id, session);
    this.persist();
    return session;
  }

  listPairingSessions(filter: { orgId?: string; siteId?: string } = {}): FleetPairingSession[] {
    const orgFilter = filter.orgId ? normalizeOrgId(filter.orgId) : undefined;
    const siteFilter = filter.siteId ? normalizeSiteId(filter.siteId) : undefined;
    return Array.from(this.pairingSessions.values()).filter((s) => {
      if (orgFilter && s.orgId !== orgFilter) return false;
      if (siteFilter && s.siteId !== siteFilter) return false;
      return true;
    });
  }

  setDesiredRevision(input: {
    orgId?: string;
    siteId?: string;
    nodeId?: string;
    revision: number;
    configDigest: string;
    subsystemHashes?: Record<string, string>;
    updatedBy: string;
  }): FleetDesiredRevision {
    const orgId = normalizeOrgId(input.orgId);
    const siteId = normalizeSiteId(input.siteId);
    this.ensureSite(orgId, siteId);
    const rec: FleetDesiredRevision = {
      revision: input.revision,
      configDigest: input.configDigest,
      subsystemHashes: { ...(input.subsystemHashes || {}) },
      orgId,
      siteId,
      ...(input.nodeId ? { nodeId: input.nodeId } : {}),
      updatedAt: new Date().toISOString(),
      updatedBy: input.updatedBy,
    };
    this.desiredRevisions.set(desiredScopeKey(orgId, siteId, input.nodeId), rec);
    this.persist();
    return rec;
  }

  getEffectiveDesiredRevision(orgId: string, siteId: string, nodeId?: string): FleetDesiredRevision | undefined {
    if (nodeId) {
      const nodeRev = this.desiredRevisions.get(desiredScopeKey(orgId, siteId, nodeId));
      if (nodeRev) return nodeRev;
    }
    const siteRev = this.desiredRevisions.get(desiredScopeKey(orgId, siteId));
    if (siteRev) return siteRev;
    const orgDefRev = this.desiredRevisions.get(desiredScopeKey(orgId, DEFAULT_SITE_ID));
    if (orgDefRev) return orgDefRev;
    return this.desiredRevisions.get(desiredScopeKey(DEFAULT_ORG_ID, DEFAULT_SITE_ID));
  }

  recordVerifiedRevision(nodeId: string, rev: Omit<FleetVerifiedRevision, 'verifiedAt'>): FleetVerifiedRevision {
    const rec: FleetVerifiedRevision = {
      revision: rev.revision,
      configDigest: rev.configDigest,
      subsystemHashes: { ...rev.subsystemHashes },
      verifiedAt: new Date().toISOString(),
    };
    this.verifiedRevisions.set(nodeId.toLowerCase(), rec);
    this.persist();
    return rec;
  }

  getVerifiedRevision(nodeId: string): FleetVerifiedRevision | undefined {
    return this.verifiedRevisions.get(nodeId.toLowerCase());
  }

  getActiveRolloutNodeIds(): Set<string> {
    const active = new Set<string>();
    for (const r of this.rollouts.values()) {
      if (r.status === 'RUNNING') {
        for (const ringName of ROLLOUT_RINGS) {
          if (r.rings[ringName].status === 'RUNNING') {
            for (const nid of r.rings[ringName].nodeIds) {
              active.add(nid.toLowerCase());
            }
          }
        }
      }
    }
    return active;
  }

  computeFleetDrift(opts: {
    orgId?: string;
    siteId?: string;
    allowedSiteIds?: string[];
    staleThresholdMs?: number;
    nowMs?: number;
  } = {}): FleetDriftReport {
    const orgId = normalizeOrgId(opts.orgId);
    const siteId = opts.siteId ? normalizeSiteId(opts.siteId) : null;
    const allowedSites = opts.allowedSiteIds?.length
      ? new Set(opts.allowedSiteIds.map((s) => normalizeSiteId(s)))
      : null;
    const staleThresholdMs = opts.staleThresholdMs ?? 5 * 60 * 1000;
    const nowMs = opts.nowMs ?? Date.now();
    const activeRolloutNodes = this.getActiveRolloutNodeIds();

    const scopedNodes = this.listNodes({ orgId, siteId: siteId ?? undefined }).filter(
      (n) => !allowedSites || allowedSites.has(n.siteId),
    );
    const entries: FleetDriftEntry[] = [];
    let inSync = 0;
    let drifted = 0;
    let staleHeartbeat = 0;
    let rollingOut = 0;

    for (const node of scopedNodes) {
      const desired = this.getEffectiveDesiredRevision(node.orgId, node.siteId, node.nodeId);
      const diffSummary: string[] = [];
      let status: FleetDriftStatus = 'IN_SYNC';

      if (activeRolloutNodes.has(node.nodeId.toLowerCase())) {
        status = 'ROLLING_OUT';
        rollingOut++;
      } else {
        const hbMs = node.lastHeartbeatAt ? Date.parse(node.lastHeartbeatAt) : NaN;
        const isStale = !Number.isFinite(hbMs) || nowMs - hbMs > staleThresholdMs;
        if (isStale) {
          status = 'STALE_HEARTBEAT';
          diffSummary.push(
            node.lastHeartbeatAt
              ? `heartbeat stale (${Math.round((nowMs - hbMs) / 1000)}s > ${Math.round(staleThresholdMs / 1000)}s)`
              : 'heartbeat missing'
          );
          staleHeartbeat++;
        } else if (desired) {
          if (desired.configDigest && node.activeConfigDigest !== desired.configDigest) {
            diffSummary.push(
              `digest: desired=${desired.configDigest} actual=${node.activeConfigDigest ?? 'none'}`
            );
          }
          const actualSubs = node.subsystemHashes || {};
          for (const [subKey, desiredHash] of Object.entries(desired.subsystemHashes || {})) {
            if (actualSubs[subKey] !== desiredHash) {
              diffSummary.push(
                `subsystem.${subKey}: desired=${desiredHash} actual=${actualSubs[subKey] ?? 'missing'}`
              );
            }
          }
          if (diffSummary.length > 0) {
            status = 'DRIFTED';
            drifted++;
          } else {
            status = 'IN_SYNC';
            inSync++;
          }
        } else {
          status = 'IN_SYNC';
          inSync++;
        }
      }

      entries.push({
        nodeId: node.nodeId,
        orgId: node.orgId,
        siteId: node.siteId,
        ...(node.clusterId ? { clusterId: node.clusterId } : {}),
        ring: node.ring || 'fleet',
        status,
        desiredRevision: desired?.revision ?? null,
        desiredDigest: desired?.configDigest ?? null,
        activeRevision: node.activeRevision ?? null,
        activeDigest: node.activeConfigDigest ?? null,
        lastHeartbeatAt: node.lastHeartbeatAt ?? null,
        diffSummary,
      });
    }

    entries.sort((a, b) => a.nodeId.localeCompare(b.nodeId));

    return {
      timestamp: new Date(nowMs).toISOString(),
      orgId,
      siteId,
      staleThresholdMs,
      summary: {
        total: entries.length,
        inSync,
        drifted,
        staleHeartbeat,
        rollingOut,
      },
      nodes: entries,
    };
  }
}

export class StagedRolloutEngine {
  constructor(
    private readonly store: FleetCentralStore,
    private readonly callbacks: RolloutCallbacks
  ) {}

  createRollout(input: CreateRolloutInput): StagedRollout {
    const orgId = normalizeOrgId(input.orgId);
    const siteId = normalizeSiteId(input.siteId);
    this.store.ensureSite(orgId, siteId);

    const makeRing = (name: RolloutRingName): RolloutRingState => ({
      name,
      nodeIds: Array.from(new Set((input.rings[name] ?? []).map((id) => id.trim()).filter(Boolean))),
      status: 'PENDING',
      failedNodeIds: [],
      failureCount: 0,
      failureRatio: 0,
      rolledBackNodeIds: [],
    });

    const now = new Date().toISOString();
    const rollout: StagedRollout = {
      id: input.id?.trim() || `rollout_${crypto.randomBytes(8).toString('hex')}`,
      orgId,
      siteId,
      status: 'PENDING',
      targetRevision: input.targetRevision,
      targetDigest: input.targetDigest,
      targetSubsystemHashes: { ...(input.targetSubsystemHashes || {}) },
      previousVerifiedRevision: input.previousVerifiedRevision ?? null,
      previousConfigDigest: input.previousConfigDigest ?? null,
      previousSubsystemHashes: { ...(input.previousSubsystemHashes || {}) },
      healthGateTimeoutMs: Math.max(50, input.healthGateTimeoutMs ?? 30_000),
      pollIntervalMs: Math.max(10, input.pollIntervalMs ?? 50),
      maxFailureCount: Math.max(0, input.maxFailureCount ?? 0),
      maxFailureRatio: Math.max(0, Math.min(1, input.maxFailureRatio ?? 0.25)),
      currentRing: null,
      failedRing: null,
      rings: {
        canary: makeRing('canary'),
        pilot: makeRing('pilot'),
        fleet: makeRing('fleet'),
      },
      createdBy: input.createdBy || 'fleet-admin',
      createdAt: now,
      updatedAt: now,
    };

    this.store.rollouts.set(rollout.id, rollout);
    this.store.persist();
    return rollout;
  }

  getRollout(rolloutId: string): StagedRollout | undefined {
    return this.store.rollouts.get(rolloutId);
  }

  listRollouts(filter: { orgId?: string; siteId?: string } = {}): StagedRollout[] {
    const orgFilter = filter.orgId ? normalizeOrgId(filter.orgId) : undefined;
    const siteFilter = filter.siteId ? normalizeSiteId(filter.siteId) : undefined;
    return Array.from(this.store.rollouts.values()).filter((r) => {
      if (orgFilter && r.orgId !== orgFilter) return false;
      if (siteFilter && r.siteId !== siteFilter) return false;
      return true;
    });
  }

  private async rollbackNodes(rollout: StagedRollout, ring: RolloutRingState, nodeIds: string[]): Promise<void> {
    if (rollout.previousVerifiedRevision === null && !rollout.previousConfigDigest) {
      return;
    }
    const rev = rollout.previousVerifiedRevision ?? 0;
    const digest = rollout.previousConfigDigest ?? '';
    for (const nodeId of nodeIds) {
      try {
        await this.callbacks.dispatchRevision({
          nodeId,
          revision: rev,
          configDigest: digest,
          subsystemHashes: rollout.previousSubsystemHashes,
          isRollback: true,
          rolloutId: rollout.id,
          ring: ring.name,
        });
        if (!ring.rolledBackNodeIds.includes(nodeId)) {
          ring.rolledBackNodeIds.push(nodeId);
        }
      } catch {
        // Record best-effort rollback even if individual socket fails
      }
    }
  }

  async runRollout(rolloutId: string): Promise<StagedRollout> {
    const rollout = this.store.rollouts.get(rolloutId);
    if (!rollout) {
      throw new Error(`Rollout "${rolloutId}" not found`);
    }
    if (rollout.status === 'PAUSED_MANUAL' || rollout.status === 'ROLLED_BACK') {
      return rollout;
    }

    rollout.status = 'RUNNING';
    rollout.updatedAt = new Date().toISOString();
    const dispatchedHistory: Array<{ ring: RolloutRingState; nodeIds: string[] }> = [];

    for (let rIdx = 0; rIdx < ROLLOUT_RINGS.length; rIdx++) {
      const ringName = ROLLOUT_RINGS[rIdx];
      const ring = rollout.rings[ringName];

      // Respect manual pause between rings
      if ((rollout.status as RolloutStatus) === 'PAUSED_MANUAL' || (rollout.status as RolloutStatus) === 'ROLLED_BACK') {
        for (let j = rIdx; j < ROLLOUT_RINGS.length; j++) {
          if (rollout.rings[ROLLOUT_RINGS[j]].status === 'PENDING') {
            rollout.rings[ROLLOUT_RINGS[j]].status = 'SKIPPED';
          }
        }
        break;
      }

      if (ring.nodeIds.length === 0) {
        ring.status = 'SKIPPED';
        continue;
      }

      rollout.currentRing = ringName;
      ring.status = 'RUNNING';
      ring.dispatchedAt = new Date().toISOString();
      ring.failedNodeIds = [];
      ring.rolledBackNodeIds = [];
      this.store.persist();

      const dispatchedInRing: string[] = [];
      const failedSet = new Set<string>();

      for (const nodeId of ring.nodeIds) {
        try {
          const dispRes = await this.callbacks.dispatchRevision({
            nodeId,
            revision: rollout.targetRevision,
            configDigest: rollout.targetDigest,
            subsystemHashes: rollout.targetSubsystemHashes,
            isRollback: false,
            rolloutId: rollout.id,
            ring: ringName,
          });
          dispatchedInRing.push(nodeId);
          if (!dispRes.ok) {
            failedSet.add(nodeId);
          }
        } catch {
          dispatchedInRing.push(nodeId);
          failedSet.add(nodeId);
        }
      }
      dispatchedHistory.push({ ring, nodeIds: dispatchedInRing });

      // Poll health + convergence gate
      const deadline = Date.now() + rollout.healthGateTimeoutMs;
      const convergedSet = new Set<string>();

      while (true) {
        if ((rollout.status as RolloutStatus) === 'PAUSED_MANUAL' || (rollout.status as RolloutStatus) === 'ROLLED_BACK') {
          break;
        }
        let allDone = true;
        for (const nodeId of ring.nodeIds) {
          if (failedSet.has(nodeId) || convergedSet.has(nodeId)) continue;
          try {
            const h = await this.callbacks.checkNodeHealth(nodeId, rollout.targetDigest, rollout.targetRevision);
            if (!h.healthy) {
              failedSet.add(nodeId);
            } else if (h.converged) {
              convergedSet.add(nodeId);
            } else {
              allDone = false;
            }
          } catch {
            failedSet.add(nodeId);
          }
        }
        if (allDone || Date.now() >= deadline) {
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, rollout.pollIntervalMs));
      }

      if ((rollout.status as RolloutStatus) === 'PAUSED_MANUAL' || (rollout.status as RolloutStatus) === 'ROLLED_BACK') {
        break;
      }

      // Any node that did not converge by deadline counts as a failure
      for (const nodeId of ring.nodeIds) {
        if (!convergedSet.has(nodeId)) {
          failedSet.add(nodeId);
        }
      }

      ring.failedNodeIds = Array.from(failedSet);
      ring.failureCount = ring.failedNodeIds.length;
      ring.failureRatio = ring.nodeIds.length > 0 ? ring.failureCount / ring.nodeIds.length : 0;
      ring.completedAt = new Date().toISOString();

      const exceeded =
        ring.failureCount > rollout.maxFailureCount ||
        (ring.failureCount > 0 && ring.failureRatio > rollout.maxFailureRatio);

      if (exceeded) {
        ring.status = 'FAILED';
        ring.error = `Ring "${ringName}" failed health gate: ${ring.failureCount}/${ring.nodeIds.length} nodes failed (maxCount=${rollout.maxFailureCount}, maxRatio=${rollout.maxFailureRatio})`;
        rollout.status = 'PAUSED_HEALTH_FAILURE';
        rollout.failedRing = ringName;
        rollout.reason = ring.error;

        // Atomic rollback for failed ring (and leave downstream rings completely untouched)
        await this.rollbackNodes(rollout, ring, dispatchedInRing);
        ring.status = 'ROLLED_BACK';

        // Mark all downstream rings SKIPPED so they remain untouched
        for (let j = rIdx + 1; j < ROLLOUT_RINGS.length; j++) {
          rollout.rings[ROLLOUT_RINGS[j]].status = 'SKIPPED';
        }
        rollout.updatedAt = new Date().toISOString();
        this.store.persist();
        return rollout;
      }

      // Ring converged cleanly — record verified revision for promoted nodes
      for (const nodeId of ring.nodeIds) {
        if (!failedSet.has(nodeId)) {
          this.store.recordVerifiedRevision(nodeId, {
            revision: rollout.targetRevision,
            configDigest: rollout.targetDigest,
            subsystemHashes: rollout.targetSubsystemHashes,
          });
        }
      }
      ring.status = 'PROMOTED';
      this.store.persist();
    }

    if (rollout.status === 'RUNNING') {
      rollout.status = 'COMPLETED';
      rollout.currentRing = null;
      this.store.setDesiredRevision({
        orgId: rollout.orgId,
        siteId: rollout.siteId,
        revision: rollout.targetRevision,
        configDigest: rollout.targetDigest,
        subsystemHashes: rollout.targetSubsystemHashes,
        updatedBy: rollout.createdBy,
      });
    }
    rollout.updatedAt = new Date().toISOString();
    this.store.persist();
    return rollout;
  }

  pauseRollout(rolloutId: string, reason?: string): StagedRollout | undefined {
    const rollout = this.store.rollouts.get(rolloutId);
    if (!rollout) return undefined;
    if (rollout.status === 'PENDING' || rollout.status === 'RUNNING') {
      rollout.status = 'PAUSED_MANUAL';
      rollout.reason = reason || 'Paused by operator';
      rollout.updatedAt = new Date().toISOString();
      this.store.persist();
    }
    return rollout;
  }

  async abortAndRollbackRollout(rolloutId: string, reason?: string): Promise<StagedRollout | undefined> {
    const rollout = this.store.rollouts.get(rolloutId);
    if (!rollout) return undefined;
    rollout.status = 'ROLLED_BACK';
    rollout.reason = reason || 'Aborted and rolled back by operator';
    for (const ringName of ROLLOUT_RINGS) {
      const ring = rollout.rings[ringName];
      if (ring.status === 'RUNNING' || ring.status === 'PROMOTED' || ring.status === 'FAILED') {
        await this.rollbackNodes(rollout, ring, ring.nodeIds);
        ring.status = 'ROLLED_BACK';
      } else if (ring.status === 'PENDING') {
        ring.status = 'SKIPPED';
      }
    }
    rollout.updatedAt = new Date().toISOString();
    this.store.persist();
    return rollout;
  }
}
