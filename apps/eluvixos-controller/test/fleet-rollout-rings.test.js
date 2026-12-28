import test from 'node:test';
import assert from 'node:assert/strict';
import { FleetCentralStore, StagedRolloutEngine } from '../dist/index.js';

test('D26 staged rollouts: promotes canary -> pilot -> fleet deterministically when healthy', async () => {
  const store = new FleetCentralStore(null);
  const dispatches = [];
  const activeDigest = new Map();

  const engine = new StagedRolloutEngine(store, {
    dispatchRevision: async (d) => {
      dispatches.push(d);
      if (!d.isRollback) {
        activeDigest.set(d.nodeId, d.configDigest);
      }
      return { ok: true };
    },
    checkNodeHealth: async (nodeId, targetDigest) => ({
      healthy: true,
      converged: activeDigest.get(nodeId) === targetDigest,
      activeDigest: activeDigest.get(nodeId),
    }),
  });

  const rollout = engine.createRollout({
    orgId: 'org-prod',
    siteId: 'us-east',
    targetRevision: 10,
    targetDigest: 'sha256:rev10',
    previousVerifiedRevision: 9,
    previousConfigDigest: 'sha256:rev9',
    rings: {
      canary: ['c1'],
      pilot: ['p1', 'p2'],
      fleet: ['f1', 'f2', 'f3'],
    },
    healthGateTimeoutMs: 500,
    pollIntervalMs: 10,
    maxFailureCount: 0,
    maxFailureRatio: 0,
  });

  const result = await engine.runRollout(rollout.id);
  assert.equal(result.status, 'COMPLETED');
  assert.equal(result.rings.canary.status, 'PROMOTED');
  assert.equal(result.rings.pilot.status, 'PROMOTED');
  assert.equal(result.rings.fleet.status, 'PROMOTED');
  assert.deepEqual(
    dispatches.map((d) => `${d.ring}:${d.nodeId}`),
    ['canary:c1', 'pilot:p1', 'pilot:p2', 'fleet:f1', 'fleet:f2', 'fleet:f3']
  );
  assert.equal(store.getVerifiedRevision('f3')?.revision, 10);
});

test('D26 staged rollouts: canary failure auto-pauses, rolls back canary, and leaves pilot/fleet untouched', async () => {
  const store = new FleetCentralStore(null);
  const dispatches = [];

  const engine = new StagedRolloutEngine(store, {
    dispatchRevision: async (d) => {
      dispatches.push(d);
      return { ok: true };
    },
    checkNodeHealth: async (nodeId) => {
      if (nodeId === 'c-bad') {
        return { healthy: false, converged: false, error: 'nftables reload failed' };
      }
      return { healthy: true, converged: true, activeDigest: 'sha256:rev11' };
    },
  });

  const rollout = engine.createRollout({
    orgId: 'org-prod',
    siteId: 'us-east',
    targetRevision: 11,
    targetDigest: 'sha256:rev11',
    previousVerifiedRevision: 10,
    previousConfigDigest: 'sha256:rev10',
    rings: {
      canary: ['c-ok', 'c-bad'],
      pilot: ['p1'],
      fleet: ['f1', 'f2'],
    },
    healthGateTimeoutMs: 200,
    pollIntervalMs: 10,
    maxFailureCount: 0,
    maxFailureRatio: 0,
  });

  const result = await engine.runRollout(rollout.id);
  assert.equal(result.status, 'PAUSED_HEALTH_FAILURE');
  assert.equal(result.failedRing, 'canary');
  assert.equal(result.rings.canary.status, 'ROLLED_BACK');
  assert.deepEqual(result.rings.canary.failedNodeIds, ['c-bad']);
  assert.deepEqual(result.rings.canary.rolledBackNodeIds.sort(), ['c-bad', 'c-ok']);

  // Downstream rings MUST remain completely untouched
  assert.equal(result.rings.pilot.status, 'SKIPPED');
  assert.equal(result.rings.fleet.status, 'SKIPPED');

  const touchedNodes = new Set(dispatches.map((d) => d.nodeId));
  assert.equal(touchedNodes.has('p1'), false);
  assert.equal(touchedNodes.has('f1'), false);
  assert.equal(touchedNodes.has('f2'), false);

  const rollbacks = dispatches.filter((d) => d.isRollback);
  assert.equal(rollbacks.length, 2);
  assert.ok(rollbacks.every((d) => d.revision === 10 && d.configDigest === 'sha256:rev10'));
});

test('D26 staged rollouts: manual pause and abort rollback work deterministically', async () => {
  const store = new FleetCentralStore(null);
  const rollbacks = [];
  const engine = new StagedRolloutEngine(store, {
    dispatchRevision: async (d) => {
      if (d.isRollback) rollbacks.push(d);
      return { ok: true };
    },
    checkNodeHealth: async () => ({ healthy: true, converged: true, activeDigest: 'sha256:rev12' }),
  });

  const r = engine.createRollout({
    orgId: 'org-prod',
    siteId: 'eu-west',
    targetRevision: 12,
    targetDigest: 'sha256:rev12',
    previousVerifiedRevision: 11,
    previousConfigDigest: 'sha256:rev11',
    rings: { canary: ['c1'], pilot: ['p1'], fleet: ['f1'] },
  });

  const paused = engine.pauseRollout(r.id, 'change freeze');
  assert.equal(paused?.status, 'PAUSED_MANUAL');

  const aborted = await engine.abortAndRollbackRollout(r.id, 'abort');
  assert.equal(aborted?.status, 'ROLLED_BACK');
  assert.equal(aborted?.rings.canary.status, 'SKIPPED');
  assert.equal(rollbacks.length, 0);
});
