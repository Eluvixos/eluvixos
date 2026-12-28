import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { FleetCentralStore, startControllerServer } from '../dist/index.js';

const execFileAsync = promisify(execFile);

test('D26 drift detection classifies IN_SYNC, DRIFTED, STALE_HEARTBEAT, and ROLLING_OUT', () => {
  const store = new FleetCentralStore(null);
  const nowMs = Date.parse('2026-12-28T04:00:00Z');
  const freshIso = new Date(nowMs - 10_000).toISOString();
  const staleIso = new Date(nowMs - 600_000).toISOString();

  store.setDesiredRevision({
    orgId: 'org-1',
    siteId: 'dc-west',
    revision: 5,
    configDigest: 'sha256:desired',
    subsystemHashes: { nftables: 'h-nft-1', routes: 'h-rt-1' },
    updatedBy: 'admin',
  });

  store.registerNodeScope({
    nodeId: 'n-sync',
    orgId: 'org-1',
    siteId: 'dc-west',
    activeRevision: 5,
    activeConfigDigest: 'sha256:desired',
    subsystemHashes: { nftables: 'h-nft-1', routes: 'h-rt-1' },
    lastHeartbeatAt: freshIso,
  });

  store.registerNodeScope({
    nodeId: 'n-drifted',
    orgId: 'org-1',
    siteId: 'dc-west',
    activeRevision: 4,
    activeConfigDigest: 'sha256:old',
    subsystemHashes: { nftables: 'h-nft-old', routes: 'h-rt-1' },
    lastHeartbeatAt: freshIso,
  });

  store.registerNodeScope({
    nodeId: 'n-stale',
    orgId: 'org-1',
    siteId: 'dc-west',
    activeRevision: 5,
    activeConfigDigest: 'sha256:desired',
    subsystemHashes: { nftables: 'h-nft-1', routes: 'h-rt-1' },
    lastHeartbeatAt: staleIso,
  });

  store.registerNodeScope({
    nodeId: 'n-roll',
    orgId: 'org-1',
    siteId: 'dc-west',
    activeRevision: 4,
    activeConfigDigest: 'sha256:old',
    subsystemHashes: {},
    lastHeartbeatAt: freshIso,
  });

  store.rollouts.set('r-active', {
    id: 'r-active',
    orgId: 'org-1',
    siteId: 'dc-west',
    status: 'RUNNING',
    targetRevision: 6,
    targetDigest: 'sha256:next',
    targetSubsystemHashes: {},
    previousVerifiedRevision: 5,
    previousConfigDigest: 'sha256:desired',
    previousSubsystemHashes: {},
    healthGateTimeoutMs: 1000,
    pollIntervalMs: 50,
    maxFailureCount: 0,
    maxFailureRatio: 0,
    currentRing: 'canary',
    failedRing: null,
    rings: {
      canary: { name: 'canary', nodeIds: ['n-roll'], status: 'RUNNING', failedNodeIds: [], failureCount: 0, failureRatio: 0, rolledBackNodeIds: [] },
      pilot: { name: 'pilot', nodeIds: [], status: 'PENDING', failedNodeIds: [], failureCount: 0, failureRatio: 0, rolledBackNodeIds: [] },
      fleet: { name: 'fleet', nodeIds: [], status: 'PENDING', failedNodeIds: [], failureCount: 0, failureRatio: 0, rolledBackNodeIds: [] },
    },
    createdBy: 'admin',
    createdAt: freshIso,
    updatedAt: freshIso,
  });

  const report = store.computeFleetDrift({
    orgId: 'org-1',
    siteId: 'dc-west',
    staleThresholdMs: 300_000,
    nowMs,
  });

  assert.equal(report.summary.total, 4);
  assert.equal(report.summary.inSync, 1);
  assert.equal(report.summary.drifted, 1);
  assert.equal(report.summary.staleHeartbeat, 1);
  assert.equal(report.summary.rollingOut, 1);

  const byId = Object.fromEntries(report.nodes.map((n) => [n.nodeId, n]));
  assert.equal(byId['n-sync'].status, 'IN_SYNC');
  assert.equal(byId['n-drifted'].status, 'DRIFTED');
  assert.ok(byId['n-drifted'].diffSummary.some((s) => s.includes('subsystem.nftables')));
  assert.equal(byId['n-stale'].status, 'STALE_HEARTBEAT');
  assert.equal(byId['n-roll'].status, 'ROLLING_OUT');
});

test('D26 CLI: eluvixctl fleet drift --format json returns structured drift report from controller', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-fleet-cli-'));
  const etcDir = path.join(root, 'etc');
  const varDir = path.join(root, 'var');
  fs.mkdirSync(etcDir, { recursive: true });
  fs.mkdirSync(varDir, { recursive: true });

  const prev = {
    AXONWALL_ETC_DIR: process.env.AXONWALL_ETC_DIR,
    AXONWALL_VAR_DIR: process.env.AXONWALL_VAR_DIR,
    AXONWALL_STATE_DIR: process.env.AXONWALL_STATE_DIR,
    AXONWALL_INSECURE_HTTP: process.env.AXONWALL_INSECURE_HTTP,
    AXONWALL_FLEET_ADMIN_TOKEN: process.env.AXONWALL_FLEET_ADMIN_TOKEN,
    AXONWALL_TLS_CERT: process.env.AXONWALL_TLS_CERT,
    AXONWALL_TLS_KEY: process.env.AXONWALL_TLS_KEY,
    NODE_ENV: process.env.NODE_ENV,
  };

  process.env.AXONWALL_ETC_DIR = etcDir;
  process.env.AXONWALL_VAR_DIR = varDir;
  process.env.AXONWALL_STATE_DIR = varDir;
  process.env.AXONWALL_INSECURE_HTTP = '1';
  process.env.AXONWALL_TLS_CERT = path.join(root, 'none.crt');
  process.env.AXONWALL_TLS_KEY = path.join(root, 'none.key');
  process.env.NODE_ENV = 'test';
  process.env.AXONWALL_FLEET_ENABLED = 'true';
  process.env.AXONWALL_FLEET_ADMIN_TOKEN = 'cli-test-token';

  const handle = await startControllerServer({ port: 0, host: '127.0.0.1' });
  const base = `http://127.0.0.1:${handle.port}`;
  try {
    await fetch(`${base}/api/fleet/revisions`, {
      method: 'POST',
      headers: { Authorization: 'Bearer cli-test-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ orgId: 'default', siteId: 'default', revision: 7, configDigest: 'sha256:rev7' }),
    });
    await fetch(`${base}/api/fleet/nodes`, {
      method: 'POST',
      headers: { Authorization: 'Bearer cli-test-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ nodeId: 'gw-drift-1', orgId: 'default', siteId: 'default', activeRevision: 6, activeConfigDigest: 'sha256:rev6', lastHeartbeatAt: new Date().toISOString() }),
    });

    const cliPath = path.resolve(import.meta.dirname, '../dist/eluvixctl.js');
    const { stdout } = await execFileAsync(
      process.execPath,
      [cliPath, 'fleet', 'drift', '--org', 'default', '--site', 'default', '--format', 'json', '--url', base],
      { env: { ...process.env, AXONWALL_FLEET_TOKEN: 'cli-test-token' } }
    );
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.summary.total, 1);
    assert.equal(parsed.summary.drifted, 1);
    assert.equal(parsed.nodes[0].nodeId, 'gw-drift-1');
    assert.equal(parsed.nodes[0].status, 'DRIFTED');
  } finally {
    await handle.close();
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(root, { recursive: true, force: true });
  }
});
