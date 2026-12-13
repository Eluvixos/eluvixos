'use server';

import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as path from 'node:path';
import { getSession } from './auth';
import { assertActionPermitted } from './auth-guard';
import { callAgentApiDetailed, getAgentToken } from './agent-client';
import { getEtcConfigDir, getStateDir } from './dev-paths';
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
      '/etc/axonwall/fleet-admin.token',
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

function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1';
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
    '/etc/axonwall/certs/ui-client.crt',
  ]);
  const key = readFirstExistingFile([
    process.env.AXONWALL_FLEET_CLIENT_KEY,
    path.join(etcCerts, 'ui-client.key'),
    path.join(stateEtcCerts, 'ui-client.key'),
    '/etc/axonwall/certs/ui-client.key',
  ]);
  const ca = readFirstExistingFile([
    process.env.AXONWALL_FLEET_CA_CERT,
    path.join(etcCerts, 'ca.crt'),
    path.join(stateEtcCerts, 'ca.crt'),
    '/etc/axonwall/certs/ca.crt',
  ]);
  return {
    ...(cert && key ? { cert, key } : {}),
    ...(ca ? { ca } : {}),
  };
}

async function requestControllerJson<T>(
  baseUrl: string,
  token: string,
  method: 'GET' | 'POST',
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
    const req = transport.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers,
        timeout: timeoutMs,
        lookup: createPinnedLookup(addresses),
        ...(isHttps ? mtlsOpts : {}),
        ...(isHttps && isLoopbackHost(parsed.hostname) && !mtlsOpts.ca
          ? { rejectUnauthorized: false }
          : {}),
      },
      (res) => {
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
      }
    );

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

export async function triggerFleetSyncAction(
  _nodeId?: string
): Promise<FleetApiEnvelope<{ syncedCount?: number; syncedSatellites?: number; message?: string }>> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const { baseUrl, token } = await resolveControllerConnection();
  // Controller /api/v1/fleet/sync expects an empty body to re-sync from on-disk /etc/axonwall/state.json.
  const res = await requestControllerJson<{
    syncedCount?: number;
    syncedSatellites?: number;
    message?: string;
  }>(baseUrl, token, 'POST', '/api/v1/fleet/sync');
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
  assertActionPermitted(session);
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
  return res.data.sessions ?? [];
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
