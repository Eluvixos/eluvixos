import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export type ZeroIdleState = 'IDLE_AVAILABLE' | 'PAUSED_LOCAL_PREEMPTION' | 'CLAIMING' | 'DRAINING';

export interface ProviderAgentConfig {
  billamaApiUrl: string;
  billamaNodeId: string;
  billamaNodeToken: string;
  telemetrySigningKey: string;
  routerHealthUrl: string;
  daemonStatusUrl: string;
  lastKvPort: number;
  gpuVendor: 'nvidia' | 'amd' | 'cpu';
  preemptActiveRequestsMax: number;
  preemptLoadThreshold: number;
  pollIntervalMs: number;
  resumeCooldownMs: number;
  requestTimeoutMs: number;
}

export interface LocalUtilization {
  activeRequests: number;
  gpuUtilization: number;
  cpuUtilization: number;
  busy: boolean;
  routerReachable: boolean;
  daemonReachable: boolean;
}

export interface TelemetryPayload {
  nodeId: string;
  timestamp: string;
  zeroIdleState: ZeroIdleState;
  jobId: string | null;
  outputDigest: string | null;
}

export interface SignedTelemetryEnvelope {
  algorithm: 'ed25519' | 'hmac-sha256';
  canonicalPayload: string;
  signature: string;
  payload: TelemetryPayload;
}

export interface ProviderAgentOptions {
  config: ProviderAgentConfig;
  fetchImpl?: typeof fetch;
  now?: () => number;
  logger?: Pick<Console, 'info' | 'warn' | 'error'>;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

function parseRatio(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseFloat(raw);
  return Number.isFinite(parsed) && parsed > 0 && parsed <= 1 ? parsed : fallback;
}

function parseGpuVendor(raw: string | undefined): 'nvidia' | 'amd' | 'cpu' {
  const normalized = (raw || '').trim().toLowerCase();
  if (normalized === 'nvidia') return 'nvidia';
  if (normalized === 'amd') return 'amd';
  return 'cpu';
}

export function loadProviderAgentConfig(env: NodeJS.ProcessEnv = process.env): ProviderAgentConfig {
  return {
    billamaApiUrl: (env.BILLAMA_API_URL || '').trim().replace(/\/+$/, ''),
    billamaNodeId: (env.BILLAMA_NODE_ID || '').trim(),
    billamaNodeToken: (env.BILLAMA_NODE_TOKEN || '').trim(),
    telemetrySigningKey: env.BILLAMA_TELEMETRY_SIGNING_KEY || '',
    routerHealthUrl: (env.ELUVIX_ROUTER_HEALTH_URL || 'http://127.0.0.1:3588/health').trim(),
    daemonStatusUrl: (env.ELUVIX_DAEMON_SOCKET_OR_URL || 'http://127.0.0.1:9440/api/v1/status').trim(),
    lastKvPort: parsePositiveInt(env.ELUVIX_LASTKV_PORT, 8008),
    gpuVendor: parseGpuVendor(env.ELUVIX_GPU_VENDOR),
    preemptActiveRequestsMax: parsePositiveInt(env.ELUVIX_PREEMPT_ACTIVE_REQUESTS_MAX, 1),
    preemptLoadThreshold: parseRatio(env.ELUVIX_PREEMPT_LOAD_THRESHOLD, 0.85),
    pollIntervalMs: parsePositiveInt(env.ELUVIX_POLL_INTERVAL_MS, 5000),
    resumeCooldownMs: parsePositiveInt(env.ELUVIX_RESUME_COOLDOWN_MS, 15000),
    requestTimeoutMs: parsePositiveInt(env.ELUVIX_REQUEST_TIMEOUT_MS, 3000),
  };
}

export async function probeLocalLastKvWorker(
  fetchImpl: typeof fetch = globalThis.fetch,
  port = 8008,
  timeoutMs = 1500,
): Promise<boolean> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const res = await fetchImpl(`http://127.0.0.1:${port}/health`, {
      method: 'GET',
      signal: controller.signal,
    });
    return res.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export function buildHeartbeatCapabilities(
  gpuVendor: 'nvidia' | 'amd' | 'cpu',
  lastKvHealthy: boolean,
): string[] {
  if (gpuVendor === 'nvidia' && lastKvHealthy) {
    return ['lastkv-1l', 'ctx-256k'];
  }
  return [];
}

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonValue);
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortJsonValue((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

export function canonicalJsonStringify(value: unknown): string {
  return JSON.stringify(sortJsonValue(value));
}

function isPemPrivateKey(key: string): boolean {
  return key.includes('BEGIN') && key.includes('PRIVATE KEY');
}

export function signProviderTelemetry(
  payload: TelemetryPayload,
  signingKey: string,
): SignedTelemetryEnvelope {
  const canonicalPayload = canonicalJsonStringify({
    jobId: payload.jobId ?? null,
    nodeId: payload.nodeId,
    outputDigest: payload.outputDigest ?? null,
    timestamp: payload.timestamp,
    zeroIdleState: payload.zeroIdleState,
  });

  if (isPemPrivateKey(signingKey)) {
    const signature = crypto
      .sign(null, Buffer.from(canonicalPayload, 'utf8'), signingKey)
      .toString('base64');
    return {
      algorithm: 'ed25519',
      canonicalPayload,
      signature,
      payload,
    };
  }

  const signature = crypto
    .createHmac('sha256', signingKey)
    .update(canonicalPayload, 'utf8')
    .digest('base64');
  return {
    algorithm: 'hmac-sha256',
    canonicalPayload,
    signature,
    payload,
  };
}

export function verifyProviderTelemetry(
  envelope: SignedTelemetryEnvelope,
  keyOrPublicKey: string,
): boolean {
  if (envelope.algorithm === 'ed25519') {
    return crypto.verify(
      null,
      Buffer.from(envelope.canonicalPayload, 'utf8'),
      keyOrPublicKey,
      Buffer.from(envelope.signature, 'base64'),
    );
  }
  const expected = crypto
    .createHmac('sha256', keyOrPublicKey)
    .update(envelope.canonicalPayload, 'utf8')
    .digest();
  const actual = Buffer.from(envelope.signature, 'base64');
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function extractNumber(obj: Record<string, unknown>, keys: string[]): number {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val)) return val;
  }
  return 0;
}

function normalizeRatio(val: number): number {
  if (val > 1) return Math.min(1, val / 100);
  if (val < 0) return 0;
  return val;
}

async function fetchJsonWithTimeout(
  fetchImpl: typeof fetch,
  url: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<Record<string, unknown> | null> {
  if (!/^https?:\/\//i.test(url)) return null;
  const controller = new AbortController();
  const onParentAbort = () => controller.abort();
  signal?.addEventListener('abort', onParentAbort, { once: true });
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data && typeof data === 'object' ? (data as Record<string, unknown>) : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onParentAbort);
  }
}

export class ProviderAgent {
  private readonly config: ProviderAgentConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly logger: Pick<Console, 'info' | 'warn' | 'error'>;

  private state: ZeroIdleState = 'IDLE_AVAILABLE';
  private lastBusyAtMs = 0;
  private running = false;
  private stopping = false;
  private timer: NodeJS.Timeout | null = null;
  private claimAbortController: AbortController | null = null;
  private activeTick: Promise<void> | null = null;

  constructor(options: ProviderAgentOptions) {
    this.config = options.config;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.now = options.now ?? (() => Date.now());
    this.logger = options.logger ?? console;
  }

  getState(): ZeroIdleState {
    return this.state;
  }

  private async pollLocalUtilization(): Promise<LocalUtilization> {
    const [routerData, daemonData] = await Promise.all([
      fetchJsonWithTimeout(this.fetchImpl, this.config.routerHealthUrl, this.config.requestTimeoutMs),
      fetchJsonWithTimeout(this.fetchImpl, this.config.daemonStatusUrl, this.config.requestTimeoutMs),
    ]);

    const routerActive = routerData
      ? extractNumber(routerData, ['activeRequests', 'active_requests', 'inFlight', 'in_flight'])
      : 0;
    const daemonActive = daemonData
      ? extractNumber(daemonData, ['activeRequests', 'active_requests', 'localActiveRequests'])
      : 0;
    const activeRequests = Math.max(routerActive, daemonActive);

    const gpuUtilization = normalizeRatio(
      Math.max(
        routerData ? extractNumber(routerData, ['gpuUtilization', 'gpu_utilization', 'gpuLoad']) : 0,
        daemonData ? extractNumber(daemonData, ['gpuUtilization', 'gpu_utilization', 'gpuLoad']) : 0,
      ),
    );
    const cpuUtilization = normalizeRatio(
      Math.max(
        routerData ? extractNumber(routerData, ['cpuUtilization', 'cpu_utilization', 'cpuLoad']) : 0,
        daemonData ? extractNumber(daemonData, ['cpuUtilization', 'cpu_utilization', 'cpuLoad']) : 0,
      ),
    );

    const busyFlag =
      Boolean(routerData?.busy) ||
      Boolean(routerData?.preempt) ||
      Boolean(daemonData?.busy) ||
      Boolean(daemonData?.preempt);

    const busy =
      busyFlag ||
      activeRequests >= this.config.preemptActiveRequestsMax ||
      gpuUtilization >= this.config.preemptLoadThreshold ||
      cpuUtilization >= this.config.preemptLoadThreshold;

    return {
      activeRequests,
      gpuUtilization,
      cpuUtilization,
      busy,
      routerReachable: routerData !== null,
      daemonReachable: daemonData !== null,
    };
  }

  private abortExternalClaimPolling(): void {
    if (this.claimAbortController) {
      this.claimAbortController.abort();
      this.claimAbortController = null;
    }
  }

  async sendHeartbeat(
    state: ZeroIdleState = this.state,
    jobId: string | null = null,
    outputDigest: string | null = null,
  ): Promise<boolean> {
    if (!this.config.billamaApiUrl || !this.config.billamaNodeId) {
      return false;
    }
    const payload: TelemetryPayload = {
      nodeId: this.config.billamaNodeId,
      timestamp: new Date(this.now()).toISOString(),
      zeroIdleState: state,
      jobId,
      outputDigest,
    };
    const signed = this.config.telemetrySigningKey
      ? signProviderTelemetry(payload, this.config.telemetrySigningKey)
      : null;

    const lastKvHealthy =
      this.config.gpuVendor === 'nvidia'
        ? await probeLocalLastKvWorker(
            this.fetchImpl,
            this.config.lastKvPort,
            Math.min(this.config.requestTimeoutMs, 1500),
          )
        : false;
    const capabilities = buildHeartbeatCapabilities(this.config.gpuVendor, lastKvHealthy);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.requestTimeoutMs);
    timer.unref?.();
    try {
      const headers: Record<string, string> = {
        'content-type': 'application/json',
      };
      if (this.config.billamaNodeToken) {
        headers.authorization = `Bearer ${this.config.billamaNodeToken}`;
      }
      if (signed) {
        headers['x-billama-pot-alg'] = signed.algorithm;
        headers['x-billama-pot-sig'] = signed.signature;
      }
      const res = await this.fetchImpl(`${this.config.billamaApiUrl}/api/v1/nodes/heartbeat`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          ...payload,
          capabilities,
          ...(signed ? { telemetry: signed } : {}),
        }),
        signal: controller.signal,
      });
      return res.ok;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  private async pollGridClaim(): Promise<void> {
    if (this.stopping || this.state !== 'IDLE_AVAILABLE') return;
    if (!this.config.billamaApiUrl || !this.config.billamaNodeId) return;

    this.abortExternalClaimPolling();
    const controller = new AbortController();
    this.claimAbortController = controller;
    const timer = setTimeout(() => controller.abort(), this.config.requestTimeoutMs);
    timer.unref?.();
    try {
      const headers: Record<string, string> = {
        'content-type': 'application/json',
      };
      if (this.config.billamaNodeToken) {
        headers.authorization = `Bearer ${this.config.billamaNodeToken}`;
      }
      await this.fetchImpl(`${this.config.billamaApiUrl}/api/v1/nodes/claim`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          nodeId: this.config.billamaNodeId,
          zeroIdleState: this.state,
        }),
        signal: controller.signal,
      });
    } catch {
      // Aborted by local preemption, shutdown, or transient network error.
    } finally {
      clearTimeout(timer);
      if (this.claimAbortController === controller) {
        this.claimAbortController = null;
      }
    }
  }

  async runTick(): Promise<ZeroIdleState> {
    if (this.stopping) {
      return this.state;
    }
    const nowMs = this.now();
    const util = await this.pollLocalUtilization();

    if (util.busy) {
      const wasPaused = this.state === 'PAUSED_LOCAL_PREEMPTION';
      this.lastBusyAtMs = nowMs;
      this.state = 'PAUSED_LOCAL_PREEMPTION';
      this.abortExternalClaimPolling();
      await this.sendHeartbeat('PAUSED_LOCAL_PREEMPTION');
      if (!wasPaused) {
        this.logger.info('[provider-agent] Local inference demand detected; paused external grid claims.');
      }
      return this.state;
    }

    if (this.state === 'PAUSED_LOCAL_PREEMPTION') {
      const elapsed = nowMs - this.lastBusyAtMs;
      if (elapsed < this.config.resumeCooldownMs) {
        await this.sendHeartbeat('PAUSED_LOCAL_PREEMPTION');
        return this.state;
      }
      this.state = 'IDLE_AVAILABLE';
      this.logger.info('[provider-agent] Cooldown complete; resumed IDLE_AVAILABLE.');
    }

    await this.sendHeartbeat(this.state);
    await this.pollGridClaim();
    return this.state;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.stopping = false;

    const scheduleNext = () => {
      if (this.stopping || !this.running) return;
      this.timer = setTimeout(() => {
        this.activeTick = this.runTick()
          .then(() => {})
          .catch((err) => {
            this.logger.error('[provider-agent] Tick error:', err instanceof Error ? err.message : String(err));
          })
          .finally(() => {
            this.activeTick = null;
            scheduleNext();
          });
      }, this.config.pollIntervalMs);
      this.timer.unref?.();
    };

    this.activeTick = this.runTick()
      .then(() => {})
      .catch((err) => {
        this.logger.error('[provider-agent] Initial tick error:', err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        this.activeTick = null;
        scheduleNext();
      });
  }

  async stop(reason: 'SIGTERM' | 'SIGINT' | 'MANUAL' = 'MANUAL'): Promise<void> {
    if (this.stopping && !this.running) return;
    this.stopping = true;
    this.running = false;
    this.state = 'DRAINING';
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.abortExternalClaimPolling();
    if (this.activeTick) {
      await this.activeTick.catch(() => {});
    }
    await this.sendHeartbeat('DRAINING');
    this.logger.info(`[provider-agent] Shutdown complete (${reason}).`);
  }
}

export async function runProviderAgentCli(env: NodeJS.ProcessEnv = process.env): Promise<ProviderAgent> {
  const config = loadProviderAgentConfig(env);
  const agent = new ProviderAgent({ config });

  const shutdown = (signal: 'SIGTERM' | 'SIGINT') => {
    void agent.stop(signal).finally(() => {
      process.exitCode = 0;
    });
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));

  agent.start();
  return agent;
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    const resolved = fs.realpathSync(entry);
    return import.meta.url === pathToFileURL(resolved).href;
  } catch {
    return import.meta.url === pathToFileURL(entry).href;
  }
}

if (isDirectExecution()) {
  void runProviderAgentCli();
}
