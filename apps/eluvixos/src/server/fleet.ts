'use server';

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as tls from 'node:tls';
import * as path from 'node:path';
import { getSession } from './auth';
import { assertActionPermitted } from './auth-guard';
import { callAgentApiDetailed, getAgentToken } from './agent-client';
import { getEtcConfigDir, getPersistConfigDir, getStateDir, getStateJsonPath } from './dev-paths';
import { getDesiredStateInternal } from './desired-state-internal';
import { assertPluginEnabled } from './plugin-guard';
import { assertSafeOutboundUrl, createPinnedLookup } from './ssrf-guard';

const MAX_FLEET_RESPONSE_BYTES = 10 * 1024 * 1024;

export interface LiveFleetSatellite {
  id: string;
  role?: 'satellite' | 'edge-ngfw';
  skuProfile?: string;
  wanInterface?: string;
  lanInterface?: string;
  fastpathOffload?: boolean;
  ip?: string;
  arch?: string;
  tunnelIp?: string;
  wireguard?: { tunnelIp: string };
  connectedAt?: string;
  lastSeen?: string;
  disconnectedAt?: string;
  lastApplyError?: string;
  metrics?: {
    uptimeSeconds: number;
    cpuUsagePercent: number;
    memUsagePercent: number;
    activeConns: number;
    rxBytesTotal: number;
    txBytesTotal: number;
    pid1Mode?: boolean;
    kernelVersion?: string;
    skuProfile?: string;
    vrrpState?: 'MASTER' | 'BACKUP' | 'DISABLED';
    vrrpMasterIp?: string;
  };
}

export interface FleetApiEnvelope<T> {
  reachable: boolean;
  status?: number;
  error?: string;
  data?: T;
}

function readFleetAdminTokenFromDisk(): string | undefined {
  const candidates = Array.from(
    new Set([
      path.join(getEtcConfigDir(), 'fleet-admin.token'),
      path.join(getStateDir(), 'etc-axonwall', 'fleet-admin.token'),
      '/etc/eluvixos/fleet-admin.token',
    ])
  );
  for (const filePath of candidates) {
    try {
      if (!fs.existsSync(filePath)) continue;
      const val = fs.readFileSync(filePath, 'utf8').trim();
      if (val) return val;
    } catch {}
  }
  return undefined;
}

async function resolveControllerConnection(): Promise<{ baseUrl: string; token: string }> {
  const envUrl = process.env.CONTROLLER_URL?.trim();
  const state = envUrl ? null : await getDesiredStateInternal().catch(() => null);
  const port = state?.fleet?.listenPort ?? 2966;
  const baseUrl = (envUrl || `https://127.0.0.1:${port}`).replace(/\/+$/, '');
  const token =
    process.env.AXONWALL_FLEET_ADMIN_TOKEN?.trim() ||
    readFleetAdminTokenFromDisk() ||
    process.env.AXONWALL_FLEET_TOKEN?.trim() ||
    getAgentToken() ||
    '';
  return { baseUrl, token };
}

// Audit 2026-12-14 M-04: the old code silently disabled TLS verification
// (rejectUnauthorized: false) for loopback HTTPS controllers when no CA
// was configured, letting a local attacker impersonate the controller
// and harvest the fleet-admin Bearer token. There is no unverified
// fallback any more: an HTTPS controller connection requires either
// the appliance CA or an explicitly pinned leaf SHA-256 fingerprint
// (AXONWALL_FLEET_CONTROLLER_PIN, as in topology.go). Otherwise the
// request is refused before anything is sent.
function normalizeTlsPin(raw: string | undefined): string | undefined {
  const clean = (raw || '').trim().toLowerCase().replace(/^sha256:/, '').replace(/:/g, '');
  return /^[0-9a-f]{64}$/.test(clean) ? clean : undefined;
}

function resolveFleetControllerPin(): { pin?: string; error?: string } {
  const raw = process.env.AXONWALL_FLEET_CONTROLLER_PIN?.trim();
  if (!raw) return {};
  const pin = normalizeTlsPin(raw);
  if (!pin) {
    return {
      error:
        'AXONWALL_FLEET_CONTROLLER_PIN is set but is not a valid SHA-256 leaf fingerprint (64 hex chars, optional sha256: prefix)',
    };
  }
  return { pin };
}

function peerCertificateFingerprintMatches(socket: tls.TLSSocket, pin: string): boolean {
  try {
    const cert = socket.getPeerCertificate();
    const fp = String((cert as { fingerprint256?: unknown } | null)?.fingerprint256 || '')
      .replace(/:/g, '')
      .toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(fp)) return false;
    const a = Buffer.from(fp, 'hex');
    const b = Buffer.from(pin, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function readFirstExistingFile(candidates: Array<string | undefined>): Buffer | undefined {
  for (const candidate of candidates) {
    const filePath = candidate?.trim();
    if (!filePath) continue;
    try {
      if (fs.existsSync(filePath)) {
        const data = fs.readFileSync(filePath);
        if (data.length > 0) return data;
      }
    } catch {}
  }
  return undefined;
}

function loadFleetMtlsOptions(): { cert?: Buffer; key?: Buffer; ca?: Buffer } {
  const etcCerts = path.join(getEtcConfigDir(), 'certs');
  const stateEtcCerts = path.join(getStateDir(), 'etc-axonwall', 'certs');
  const cert = readFirstExistingFile([
    process.env.AXONWALL_FLEET_CLIENT_CERT,
    path.join(etcCerts, 'ui-client.crt'),
    path.join(stateEtcCerts, 'ui-client.crt'),
    '/etc/eluvixos/certs/ui-client.crt',
  ]);
  const key = readFirstExistingFile([
    process.env.AXONWALL_FLEET_CLIENT_KEY,
    path.join(etcCerts, 'ui-client.key'),
    path.join(stateEtcCerts, 'ui-client.key'),
    '/etc/eluvixos/certs/ui-client.key',
  ]);
  const ca = readFirstExistingFile([
    process.env.AXONWALL_FLEET_CA_CERT,
    path.join(etcCerts, 'ca.crt'),
    path.join(stateEtcCerts, 'ca.crt'),
    '/etc/eluvixos/certs/ca.crt',
  ]);
  return {
    ...(cert && key ? { cert, key } : {}),
    ...(ca ? { ca } : {}),
  };
}

async function requestControllerJson<T>(
  baseUrl: string,
  token: string,
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  reqPath: string,
  body?: unknown,
  timeoutMs = 4000
): Promise<FleetApiEnvelope<T>> {
  let parsed: URL;
  let addresses: Array<{ address: string; family: number }>;
  try {
    const resolved = await assertSafeOutboundUrl(`${baseUrl}${reqPath}`, {
      allowHttp: true,
      allowPrivate: true,
    });
    parsed = resolved.url;
    addresses = resolved.addresses;
  } catch (err: any) {
    return { reachable: false, error: err?.message || 'Invalid controller URL' };
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (env: FleetApiEnvelope<T>) => {
      if (settled) return;
      settled = true;
      resolve(env);
    };

    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const isHttps = parsed.protocol === 'https:';
    const headers: Record<string, string | number> = {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(payload
        ? {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(payload),
          }
        : {}),
    };

    const transport = isHttps ? https : http;
    const mtlsOpts = isHttps ? loadFleetMtlsOptions() : {};
    // Audit 2026-12-14 M-04: fail closed when no CA and no pin are
    // available — never send the fleet-admin token over an unverified
    // TLS connection, loopback included.
    const { pin, error: pinError } = isHttps ? resolveFleetControllerPin() : {};
    if (isHttps && pinError) {
      finish({ reachable: false, error: pinError });
      return;
    }
    if (isHttps && !mtlsOpts.ca && !pin) {
      finish({
        reachable: false,
        error:
          'Controller TLS verification unavailable: no appliance CA certificate (AXONWALL_FLEET_CA_CERT or certs/ca.crt) and no pinned controller leaf fingerprint (AXONWALL_FLEET_CONTROLLER_PIN) are configured; refusing to send the fleet-admin token over an unverified TLS connection',
      });
      return;
    }

    const handleResponse = (req: http.ClientRequest, res: http.IncomingMessage) => {
      const status = res.statusCode ?? 500;
      if (status >= 300 && status < 400) {
        res.resume();
        finish({ reachable: false, status, error: `Controller redirect (${status}) blocked by SSRF policy` });
        return;
      }
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      res.on('data', (chunk: Buffer) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > MAX_FLEET_RESPONSE_BYTES) {
          res.destroy();
          req.destroy();
          finish({ reachable: false, error: 'Controller response exceeded maximum allowed size' });
          return;
        }
        chunks.push(buf);
      });
      res.on('error', (err: any) => {
        finish({ reachable: false, error: err?.message || 'Controller response stream failed' });
      });
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let json: any = null;
        try {
          json = raw ? JSON.parse(raw) : null;
        } catch {
          json = null;
        }
        if (status >= 200 && status < 300) {
          finish({ reachable: true, status, data: json as T });
        } else {
          finish({
            reachable: true,
            status,
            error: json?.error || json?.message || `Controller HTTP ${status}`,
            data: json as T,
          });
        }
      });
    };

    const doRequest = (extraOpts: Record<string, unknown> = {}) => {
      // `req` is assigned synchronously, before any response can arrive,
      // so the callback's closure over it is safe.
      let req: http.ClientRequest;
      req = transport.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || (isHttps ? 443 : 80),
          path: `${parsed.pathname}${parsed.search}`,
          method,
          headers,
          timeout: timeoutMs,
          lookup: createPinnedLookup(addresses),
          ...(isHttps ? mtlsOpts : {}),
          ...extraOpts,
        },
        (res) => handleResponse(req, res)
      );
      // handleResponse needs the request for the oversize destroy; bind it.
      req.on('timeout', () => {
        req.destroy();
        finish({ reachable: false, error: 'Controller request timed out' });
      });
      req.on('error', (err: any) => {
        finish({ reachable: false, error: err?.message || 'Controller unreachable' });
      });
      if (payload) {
        req.write(payload);
      }
      req.end();
      return req;
    };

    if (isHttps && pin && !mtlsOpts.ca) {
      // Pinned-leaf verification (topology.go pattern): open the TLS
      // connection first and check the presented leaf SHA-256
      // fingerprint against the pin. No request bytes — in particular
      // no fleet-admin Bearer token — are sent until the pin matches;
      // on mismatch the socket is destroyed without a request.
      // (A checkServerIdentity callback cannot enforce this: with
      // rejectUnauthorized: false its error is ignored, and with
      // rejectUnauthorized: true the chain check fails before it runs
      // for a self-signed leaf.)
      const port = Number(parsed.port) || 443;
      const socket = tls.connect({
        host: parsed.hostname,
        port,
        // SNI only for DNS names (Node warns for IP literals).
        ...(net.isIP(parsed.hostname) ? {} : { servername: parsed.hostname }),
        rejectUnauthorized: false,
        lookup: createPinnedLookup(addresses),
      });
      socket.setTimeout(timeoutMs, () => {
        socket.destroy();
        finish({ reachable: false, error: 'Controller request timed out' });
      });
      socket.once('secureConnect', () => {
        if (!peerCertificateFingerprintMatches(socket, pin)) {
          socket.destroy();
          finish({
            reachable: false,
            error: 'Controller TLS leaf fingerprint mismatch; refusing unverified connection',
          });
          return;
        }
        doRequest({ createConnection: () => socket });
      });
      socket.once('error', (err: any) => {
        finish({ reachable: false, error: err?.message || 'Controller unreachable' });
      });
      return;
    }

    doRequest();
  });
}

export async function getLiveFleetSatellitesAction(): Promise<
  FleetApiEnvelope<{ satellites: LiveFleetSatellite[] }>
> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  const res = await requestControllerJson<LiveFleetSatellite[] | { satellites?: LiveFleetSatellite[] }>(
    baseUrl,
    token,
    'GET',
    '/api/v1/fleet/satellites'
  );
  if (!res.reachable || (res.status && res.status >= 400)) {
    return { reachable: res.reachable, status: res.status, error: res.error };
  }
  const satellites = Array.isArray(res.data)
    ? res.data
    : Array.isArray(res.data?.satellites)
      ? res.data.satellites
      : [];
  return { reachable: true, status: res.status, data: { satellites } };
}

export async function getLiveFleetFlowsAction(): Promise<FleetApiEnvelope<Record<string, unknown>>> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<Record<string, unknown>>(
    baseUrl,
    token,
    'GET',
    '/api/v1/fleet/flows'
  );
}

const MAC_TARGET_RE = /^([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})$/;

// Audit 2026-12-14 M-19 (#218): the controller enforces a monotonically
// increasing `revision` on non-empty fleet-sync bodies (missing -> 400,
// stale -> 409). The UI is the in-repo sync caller, so it persists the
// last sent revision next to state.json, increments it per sync, and
// always sends a non-empty body — the old empty-body re-sync is no
// longer used for state-changing syncs. A revision is consumed
// (persisted) even if the request then fails: gaps are safe, the
// controller only rejects revision <= applied, and re-sending an
// already-applied revision would 409.
function fleetSyncRevisionPath(): string {
  // Resolved lazily: AXONWALL_STATE_JSON_PATH / AXONWALL_STATE_DIR are
  // honoured at call time, not module load.
  return path.join(path.dirname(getStateJsonPath()), 'fleet-sync-revision.json');
}

function readLastFleetSyncRevision(): { revision: number } | { error: string } {
  const filePath = fleetSyncRevisionPath();
  try {
    if (!fs.existsSync(filePath)) return { revision: 0 };
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    const rev = (parsed as { revision?: unknown } | null)?.revision;
    if (typeof rev !== 'number' || !Number.isSafeInteger(rev) || rev < 0) {
      return {
        error: `Fleet sync revision state at ${filePath} is corrupt (expected { "revision": <non-negative integer> }); refusing to sync rather than risk a stale replay`,
      };
    }
    return { revision: rev };
  } catch (err: any) {
    return {
      error: `Cannot read fleet sync revision state at ${filePath} (${err?.message || err}); refusing to sync`,
    };
  }
}

function persistFleetSyncRevision(revision: number): boolean {
  const filePath = fleetSyncRevisionPath();
  try {
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
    const tmpPath = path.join(
      dir,
      `.fleet-sync-revision.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
    );
    fs.writeFileSync(
      tmpPath,
      `${JSON.stringify({ revision, updatedAt: new Date().toISOString() }, null, 2)}\n`,
      { mode: 0o600 }
    );
    fs.renameSync(tmpPath, filePath);
    return true;
  } catch (err: any) {
    console.error(`[fleet-sync] Failed to persist fleet sync revision ${revision}: ${err?.message || err}`);
    return false;
  }
}

// getDesiredStateInternal() synthesises (and persists) factory-default
// state when no config exists at all; sending that as a sync body
// would overwrite every satellite with defaults. Only sync when real
// local config exists.
function hasLocalDesiredStateFiles(): boolean {
  try {
    if (fs.existsSync(getStateJsonPath())) return true;
  } catch {}
  for (const dir of [getPersistConfigDir(), getEtcConfigDir()]) {
    try {
      for (const name of fs.readdirSync(dir)) {
        if (/\.ya?ml$/i.test(name)) return true;
      }
    } catch {}
  }
  return false;
}

export async function triggerFleetSyncAction(
  _nodeId?: string
): Promise<FleetApiEnvelope<{ syncedCount?: number; syncedSatellites?: number; message?: string }>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  if (!hasLocalDesiredStateFiles()) {
    return {
      reachable: false,
      error:
        'No local DesiredState on disk; refusing to sync factory defaults to the fleet. Configure the appliance state first.',
    };
  }
  let desired: Awaited<ReturnType<typeof getDesiredStateInternal>>;
  try {
    desired = await getDesiredStateInternal();
  } catch (err: any) {
    return { reachable: false, error: `Cannot load local DesiredState for fleet sync: ${err?.message || err}` };
  }
  const last = readLastFleetSyncRevision();
  if ('error' in last) {
    return { reachable: false, error: last.error };
  }
  const revision = last.revision + 1;
  if (!persistFleetSyncRevision(revision)) {
    return {
      reachable: false,
      error: 'Cannot persist the fleet sync revision; refusing to sync without a durable revision counter',
    };
  }
  const res = await requestControllerJson<{
    syncedCount?: number;
    syncedSatellites?: number;
    message?: string;
  }>(baseUrl, token, 'POST', '/api/v1/fleet/sync', { ...desired, revision });
  if (res.status === 409) {
    // The controller has already applied a newer revision than ours
    // (e.g. another sync source advanced it, or our revision file was
    // lost). Do not auto-bump past an unknown newer revision — that
    // would defeat the stale-replay protection. Surface the
    // controller's error; an operator must reconcile the revision
    // state before syncing again.
    console.error(`[fleet-sync] Stale fleet sync revision ${revision} rejected by controller: ${res.error || ''}`);
  }
  if (res.data) {
    const count = res.data.syncedCount ?? res.data.syncedSatellites;
    res.data = {
      ...res.data,
      ...(typeof count === 'number' ? { syncedCount: count, syncedSatellites: count } : {}),
    };
  }
  return res;
}

export async function blockFleetTargetAction(
  target: string,
  ttlSeconds = 300,
  reason = 'Fleet Operator XDP/NFT Block'
): Promise<FleetApiEnvelope<{ blockedCount?: number; message?: string }>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const cleanTarget = target.trim();
  const isMac = MAC_TARGET_RE.test(cleanTarget);
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<{ blockedCount?: number; message?: string }>(
    baseUrl,
    token,
    'POST',
    '/api/v1/fleet/block',
    { target: cleanTarget, ...(isMac ? { isMac: true } : {}), ttlSeconds, reason }
  );
}

export async function unblockFleetTargetAction(
  target: string,
  reason = 'Fleet Operator Unblock'
): Promise<FleetApiEnvelope<{ unblockedCount?: number; message?: string }>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const cleanTarget = target.trim();
  const isMac = MAC_TARGET_RE.test(cleanTarget);
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<{ unblockedCount?: number; message?: string }>(
    baseUrl,
    token,
    'POST',
    '/api/v1/fleet/unblock',
    { target: cleanTarget, ...(isMac ? { isMac: true } : {}), reason }
  );
}

export async function fetchControllerMcpAudit(limit = 100): Promise<
  FleetApiEnvelope<{
    entries: Array<Record<string, unknown>>;
    integrity: {
      valid: boolean;
      totalEntries: number;
      brokenAtIndex?: number;
      brokenEntryId?: string;
      keyError?: string;
      headHash: string;
    };
  }>
> {
  const session = await getSession();
  assertActionPermitted(session);
  const safeLimit = Number.isFinite(limit) ? Math.min(1000, Math.max(1, Math.floor(limit))) : 100;
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson(
    baseUrl,
    token,
    'GET',
    `/api/v1/mcp/audit?limit=${safeLimit}`
  );
}

export interface FleetPairSessionView {
  id: string;
  code: string;
  edgeRole: 'primary' | 'standby' | 'break-glass' | 'standalone';
  nodeId?: string;
  skuProfile: string;
  ukiBuildId?: string;
  status: string;
  createdAt: string;
  expiresAt: string;
  ttlRemainingSeconds: number;
  failedAttempts: number;
  maxAttempts: number;
  allowRemoteSource: boolean;
  tlsSas: string;
  tlsFingerprints: string[];
  hubUrl: string;
  wanInterface: string;
  lanInterface: string;
  syncInterface?: string;
  vrrp?: {
    enabled: boolean;
    vrid: number;
    interface?: string;
    priority: number;
    nopreempt?: boolean;
    advertIntSec?: number;
    virtualIps: string[];
  };
  clonePortForwardsFrom?: string;
  redeemedByHostname?: string;
  redeemedByIp?: string;
  redeemedAt?: string;
}

export interface CreateFleetPairSessionInput {
  edgeRole: 'primary' | 'standby' | 'break-glass' | 'standalone';
  nodeId?: string;
  skuProfile?: string;
  ukiBuildId?: string;
  hubUrl?: string;
  wanInterface?: string;
  lanInterface?: string;
  syncInterface?: string;
  wanAddress?: string;
  wanGateway?: string;
  lanAddress?: string;
  syncAddress?: string;
  vrrp?: {
    enabled: boolean;
    vrid: number;
    interface?: string;
    priority: number;
    nopreempt?: boolean;
    advertIntSec?: number;
    virtualIps: string[];
  };
  clonePortForwardsFrom?: string;
  ttlSeconds?: number;
  allowRemoteSource?: boolean;
}

function extractAgentErr(res: { kind: string; message?: string }, fallback: string): string {
  return res.kind === 'http_error' && res.message ? res.message : fallback;
}

export async function listFleetPairSessionsAction(): Promise<FleetPairSessionView[]> {
  const session = await getSession();
  // Audit 2026-12-24 #1: pairing sessions are admin-only (create/revoke
  // already were); readonly/operator must not enumerate them.
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const res = await callAgentApiDetailed<{ sessions?: FleetPairSessionView[] }>(
    '/v1/fleet/pair/sessions',
    'GET',
    undefined,
    8_000
  );
  if (res.kind !== 'ok') {
    throw new Error(extractAgentErr(res, 'Failed to load Edge UKI pairing sessions'));
  }
  // Defense in depth: never hand a pending (redeemable) code to the
  // browser from a list, even if an older daemon still returns one.
  // The create action is the only reveal.
  return (res.data.sessions ?? []).map((s) => ({ ...s, code: '•••-•••' }));
}

export async function createFleetPairSessionAction(
  input: CreateFleetPairSessionInput
): Promise<FleetPairSessionView> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const res = await callAgentApiDetailed<{ session?: FleetPairSessionView; error?: string }>(
    '/v1/fleet/pair/sessions',
    'POST',
    { ...input, requestedBy: session?.username || 'admin' },
    10_000
  );
  if (res.kind !== 'ok' || !res.data.session) {
    throw new Error(
      res.kind === 'ok'
        ? res.data.error || 'Pairing creation failed'
        : extractAgentErr(res, 'Pairing creation failed')
    );
  }
  return res.data.session;
}

export async function revokeFleetPairSessionAction(id: string): Promise<FleetPairSessionView> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const res = await callAgentApiDetailed<{ session?: FleetPairSessionView }>(
    `/v1/fleet/pair/sessions?id=${encodeURIComponent(id)}`,
    'DELETE',
    undefined,
    8_000
  );
  if (res.kind !== 'ok' || !res.data.session) {
    throw new Error(res.kind === 'ok' ? 'Failed to revoke pairing session' : extractAgentErr(res, 'Failed to revoke pairing session'));
  }
  return res.data.session;
}

export async function invokeUkiApiAction(payload: {
  satelliteId?: string;
  targetUrl?: string;
  bearerToken?: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  body?: unknown;
}): Promise<FleetApiEnvelope<Record<string, unknown>>> {
  const session = await getSession();
  const isDirectMode = Boolean(payload.targetUrl || payload.bearerToken);
  const isReadOrCompile =
    !isDirectMode &&
    Boolean(payload.satelliteId) &&
    (payload.method === 'GET' || (payload.method === 'POST' && payload.path === '/api/v1/config/compile'));
  assertActionPermitted(session, isReadOrCompile ? 'operator' : 'admin');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<Record<string, unknown>>(
    baseUrl,
    token,
    'POST',
    '/api/v1/fleet/uki-api',
    payload,
  );
}

export async function translateCurrentStateToUkiConfigAction(satelliteId?: string) {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('fleet-controller');
  const { translateDesiredStateToUkiConfig } = await import('@eluvixos/lib/uki-api');
  const state = await getDesiredStateInternal();
  return translateDesiredStateToUkiConfig(state, {
    satelliteId: satelliteId || undefined,
    confirmTimeoutSec: 60,
  });
}

export async function getEdgeVaultAction(satelliteId: string): Promise<FleetApiEnvelope<Record<string, unknown>>> {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<Record<string, unknown>>(
    baseUrl,
    token,
    'GET',
    `/api/v1/fleet/edge-vault?satelliteId=${encodeURIComponent(satelliteId)}`,
  );
}

export async function updateEdgeVaultPolicyAction(payload: {
  satelliteId: string;
  policy: Record<string, unknown>;
}): Promise<FleetApiEnvelope<Record<string, unknown>>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<Record<string, unknown>>(
    baseUrl,
    token,
    'PUT',
    '/api/v1/fleet/edge-vault/policy',
    payload,
  );
}

export async function invokeEdgeVaultAction(
  action: 'push' | 'pull' | 'witness',
  payload: Record<string, unknown>,
): Promise<FleetApiEnvelope<Record<string, unknown>>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<Record<string, unknown>>(
    baseUrl,
    token,
    'POST',
    `/api/v1/fleet/edge-vault/${action}`,
    payload,
  );
}

export interface ImmutableVaultAttestationSummary {
  healthy: boolean;
  checkedAt: string;
  applianceVersion?: string;
  wormBucket?: string;
  wormMode?: string;
  retentionDays?: number;
  s3EndpointUp?: boolean;
  pbsS3Bucket?: string;
  pbsEnabled?: boolean;
  pbsDatastore?: string;
  pbsAuthId?: string;
  zfsPool?: string;
  zfsHoldCount?: number;
  zfsNewestSnapshot?: string;
  day0Sealed?: boolean;
  mgmtSubnets?: string;
  ingestSubnets?: string;
  attestationSha256?: string;
  error?: string;
}

export interface ImmutableVaultTargetRecord {
  id: string;
  name: string;
  orgId: string;
  siteId: string;
  endpointUrl: string;
  tlsFingerprintSha256: string;
  tokenHint: string;
  createdAt: string;
  createdBy: string;
  lastPolledAt?: string;
  lastAttestation?: ImmutableVaultAttestationSummary;
}

export async function listImmutableVaultsAction(filter?: {
  org?: string;
  site?: string;
}): Promise<FleetApiEnvelope<{ vaults: ImmutableVaultTargetRecord[] }>> {
  const session = await getSession();
  assertActionPermitted(session, 'readonly');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  const params = new URLSearchParams();
  if (filter?.org) params.set('org', filter.org);
  if (filter?.site) params.set('site', filter.site);
  const qs = params.toString();
  return await requestControllerJson<{ vaults: ImmutableVaultTargetRecord[] }>(
    baseUrl,
    token,
    'GET',
    `/api/v1/fleet/immutable-vaults${qs ? `?${qs}` : ''}`,
  );
}

export async function registerImmutableVaultAction(payload: {
  id?: string;
  name: string;
  orgId?: string;
  siteId?: string;
  endpointUrl: string;
  tlsFingerprintSha256: string;
  attestToken: string;
}): Promise<FleetApiEnvelope<{ success: boolean; vault: ImmutableVaultTargetRecord }>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<{ success: boolean; vault: ImmutableVaultTargetRecord }>(
    baseUrl,
    token,
    'POST',
    '/api/v1/fleet/immutable-vaults',
    payload,
  );
}

export async function deleteImmutableVaultAction(
  id: string,
): Promise<FleetApiEnvelope<{ success: boolean; removedId: string }>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<{ success: boolean; removedId: string }>(
    baseUrl,
    token,
    'DELETE',
    `/api/v1/fleet/immutable-vaults?id=${encodeURIComponent(id)}`,
  );
}

export async function pollImmutableVaultAction(
  id: string,
): Promise<FleetApiEnvelope<{ success: boolean; vault: ImmutableVaultTargetRecord }>> {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  return await requestControllerJson<{ success: boolean; vault: ImmutableVaultTargetRecord }>(
    baseUrl,
    token,
    'POST',
    '/api/v1/fleet/immutable-vaults/poll',
    { id },
  );
}
