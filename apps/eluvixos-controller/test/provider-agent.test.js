import test from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import {
  ProviderAgent,
  buildHeartbeatCapabilities,
  canonicalJsonStringify,
  loadProviderAgentConfig,
  probeLocalLastKvWorker,
  signProviderTelemetry,
  verifyProviderTelemetry,
} from '../dist/provider-agent.mjs';

function makeResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

test('signProviderTelemetry verifies with Ed25519 key pair and canonical JSON ordering', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  const payload = {
    nodeId: 'node-rack-01',
    timestamp: '2026-12-28T04:00:00.000Z',
    zeroIdleState: 'IDLE_AVAILABLE',
    jobId: 'job-123',
    outputDigest: 'sha256:abcdef',
  };

  const envelope = signProviderTelemetry(payload, privateKey);
  assert.equal(envelope.algorithm, 'ed25519');
  assert.equal(
    envelope.canonicalPayload,
    canonicalJsonStringify({
      zeroIdleState: payload.zeroIdleState,
      outputDigest: payload.outputDigest,
      timestamp: payload.timestamp,
      nodeId: payload.nodeId,
      jobId: payload.jobId,
    }),
  );
  assert.equal(verifyProviderTelemetry(envelope, publicKey), true);

  const tampered = {
    ...envelope,
    canonicalPayload: envelope.canonicalPayload.replace('job-123', 'job-999'),
  };
  assert.equal(verifyProviderTelemetry(tampered, publicKey), false);
});

test('signProviderTelemetry falls back to HMAC-SHA256 for non-PEM secret', () => {
  const secret = 'test-hmac-secret-value';
  const payload = {
    nodeId: 'node-rack-02',
    timestamp: '2026-12-28T04:00:00.000Z',
    zeroIdleState: 'PAUSED_LOCAL_PREEMPTION',
    jobId: null,
    outputDigest: null,
  };

  const envelope = signProviderTelemetry(payload, secret);
  assert.equal(envelope.algorithm, 'hmac-sha256');
  assert.equal(verifyProviderTelemetry(envelope, secret), true);
  assert.equal(verifyProviderTelemetry(envelope, 'wrong-secret'), false);
});

test('local :3588 busy immediately transitions to PAUSED_LOCAL_PREEMPTION and waits for cooldown before resuming IDLE_AVAILABLE', async () => {
  let nowMs = 1_700_000_000_000;
  let routerActive = 2;
  const heartbeats = [];
  let claimCalls = 0;

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  const config = loadProviderAgentConfig({
    BILLAMA_API_URL: 'https://billama.test',
    BILLAMA_NODE_ID: 'node-preempt-1',
    BILLAMA_NODE_TOKEN: 'tok-test',
    BILLAMA_TELEMETRY_SIGNING_KEY: privateKey,
    ELUVIX_ROUTER_HEALTH_URL: 'http://127.0.0.1:3588/health',
    ELUVIX_DAEMON_SOCKET_OR_URL: 'http://127.0.0.1:9440/api/v1/status',
    ELUVIX_PREEMPT_ACTIVE_REQUESTS_MAX: '1',
    ELUVIX_RESUME_COOLDOWN_MS: '15000',
    ELUVIX_POLL_INTERVAL_MS: '5000',
  });

  const fetchImpl = async (url, init = {}) => {
    const target = String(url);
    if (target.startsWith('http://127.0.0.1:3588/health')) {
      return makeResponse({ activeRequests: routerActive, gpuUtilization: routerActive > 0 ? 0.92 : 0.05 });
    }
    if (target.startsWith('http://127.0.0.1:9440/api/v1/status')) {
      return makeResponse({ activeRequests: 0, cpuUtilization: 0.1 });
    }
    if (target === 'https://billama.test/api/v1/nodes/heartbeat') {
      const parsed = JSON.parse(String(init.body));
      heartbeats.push({ parsed, headers: init.headers });
      return makeResponse({ ok: true });
    }
    if (target === 'https://billama.test/api/v1/nodes/claim') {
      claimCalls += 1;
      return makeResponse({ job: null });
    }
    return makeResponse({ error: 'unexpected' }, 404);
  };

  const silentLogger = { info() {}, warn() {}, error() {} };
  const agent = new ProviderAgent({
    config,
    fetchImpl,
    now: () => nowMs,
    logger: silentLogger,
  });

  // Tick 1: local :3588 has 2 active requests -> immediate pause, no claim poll.
  assert.equal(await agent.runTick(), 'PAUSED_LOCAL_PREEMPTION');
  assert.equal(claimCalls, 0);
  assert.equal(heartbeats.length, 1);
  assert.equal(heartbeats[0].parsed.zeroIdleState, 'PAUSED_LOCAL_PREEMPTION');
  assert.equal(verifyProviderTelemetry(heartbeats[0].parsed.telemetry, publicKey), true);

  // Tick 2: local :3588 becomes idle, but only 10s elapsed (< 15s cooldown).
  routerActive = 0;
  nowMs += 10_000;
  assert.equal(await agent.runTick(), 'PAUSED_LOCAL_PREEMPTION');
  assert.equal(claimCalls, 0);
  assert.equal(heartbeats[1].parsed.zeroIdleState, 'PAUSED_LOCAL_PREEMPTION');

  // Tick 3: 15s cooldown elapsed -> resumes IDLE_AVAILABLE and polls claim.
  nowMs += 5_000;
  assert.equal(await agent.runTick(), 'IDLE_AVAILABLE');
  assert.equal(claimCalls, 1);
  assert.equal(heartbeats[2].parsed.zeroIdleState, 'IDLE_AVAILABLE');
  assert.equal(verifyProviderTelemetry(heartbeats[2].parsed.telemetry, publicKey), true);
});

test('graceful SIGTERM stop aborts polling and emits DRAINING heartbeat', async () => {
  const states = [];
  const config = loadProviderAgentConfig({
    BILLAMA_API_URL: 'https://billama.test',
    BILLAMA_NODE_ID: 'node-stop-1',
    BILLAMA_TELEMETRY_SIGNING_KEY: 'stop-secret',
    ELUVIX_POLL_INTERVAL_MS: '60000',
  });

  const fetchImpl = async (url, init = {}) => {
    const target = String(url);
    if (target === 'https://billama.test/api/v1/nodes/heartbeat') {
      const parsed = JSON.parse(String(init.body));
      states.push(parsed.zeroIdleState);
      return makeResponse({ ok: true });
    }
    return makeResponse({ activeRequests: 0 });
  };

  const agent = new ProviderAgent({
    config,
    fetchImpl,
    logger: { info() {}, warn() {}, error() {} },
  });

  agent.start();
  await new Promise((r) => setTimeout(r, 20));
  await agent.stop('SIGTERM');

  assert.equal(agent.getState(), 'DRAINING');
  assert.ok(states.includes('DRAINING'));
});

test('LastKV probe advertises lastkv-1l and ctx-256k only on healthy NVIDIA hosts', async () => {
  assert.deepEqual(buildHeartbeatCapabilities('nvidia', true), ['lastkv-1l', 'ctx-256k']);
  assert.deepEqual(buildHeartbeatCapabilities('nvidia', false), []);
  assert.deepEqual(buildHeartbeatCapabilities('amd', true), []);
  assert.deepEqual(buildHeartbeatCapabilities('cpu', true), []);

  const okProbe = await probeLocalLastKvWorker(async (url) => {
    assert.equal(String(url), 'http://127.0.0.1:8008/health');
    return makeResponse({ ok: true });
  });
  assert.equal(okProbe, true);

  const downProbe = await probeLocalLastKvWorker(async () => {
    throw new Error('ECONNREFUSED');
  });
  assert.equal(downProbe, false);

  const nvidiaHeartbeats = [];
  const nvidiaAgent = new ProviderAgent({
    config: loadProviderAgentConfig({
      BILLAMA_API_URL: 'https://billama.test',
      BILLAMA_NODE_ID: 'node-nv-1',
      ELUVIX_GPU_VENDOR: 'nvidia',
      ELUVIX_LASTKV_PORT: '8008',
    }),
    fetchImpl: async (url, init = {}) => {
      const target = String(url);
      if (target === 'http://127.0.0.1:8008/health') return makeResponse({ ok: true });
      if (target === 'https://billama.test/api/v1/nodes/heartbeat') {
        nvidiaHeartbeats.push(JSON.parse(String(init.body)));
        return makeResponse({ ok: true });
      }
      return makeResponse({ ok: true });
    },
    logger: { info() {}, warn() {}, error() {} },
  });
  assert.equal(await nvidiaAgent.sendHeartbeat('IDLE_AVAILABLE'), true);
  assert.deepEqual(nvidiaHeartbeats[0].capabilities, ['lastkv-1l', 'ctx-256k']);

  const amdHeartbeats = [];
  let amdProbed = false;
  const amdAgent = new ProviderAgent({
    config: loadProviderAgentConfig({
      BILLAMA_API_URL: 'https://billama.test',
      BILLAMA_NODE_ID: 'node-amd-1',
      ELUVIX_GPU_VENDOR: 'amd',
      ELUVIX_LASTKV_PORT: '8008',
    }),
    fetchImpl: async (url, init = {}) => {
      const target = String(url);
      if (target === 'http://127.0.0.1:8008/health') {
        amdProbed = true;
        return makeResponse({ ok: true });
      }
      if (target === 'https://billama.test/api/v1/nodes/heartbeat') {
        amdHeartbeats.push(JSON.parse(String(init.body)));
        return makeResponse({ ok: true });
      }
      return makeResponse({ ok: true });
    },
    logger: { info() {}, warn() {}, error() {} },
  });
  assert.equal(await amdAgent.sendHeartbeat('IDLE_AVAILABLE'), true);
  assert.equal(amdProbed, false);
  assert.deepEqual(amdHeartbeats[0].capabilities, []);
});
