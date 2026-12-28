import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  DEFAULT_ORG_ID,
  DEFAULT_SITE_ID,
  FleetCentralStore,
  authorizeFleetAccess,
  migrateLegacyNodeScope,
  resolveFleetPrincipal,
  startControllerServer,
} from '../dist/index.js';

function makeTempDirs() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-fleet-rbac-'));
  return { root, etcDir: path.join(root, 'etc'), varDir: path.join(root, 'var') };
}

test('D26 RBAC: legacy nodes migrate to default org/site and enforce cross-org 403 + viewer read-only', () => {
  const migrated = migrateLegacyNodeScope({ nodeId: 'edge-legacy-1' });
  assert.equal(migrated.orgId, DEFAULT_ORG_ID);
  assert.equal(migrated.siteId, DEFAULT_SITE_ID);
  assert.equal(migrated.ring, 'fleet');

  const env = {
    AXONWALL_FLEET_ADMIN_TOKEN: 'global-admin-secret',
    AXONWALL_FLEET_TOKENS_JSON: JSON.stringify([
      { token: 'org-a-owner-tok', id: 'u-a-owner', name: 'OrgA Owner', orgId: 'org-a', role: 'owner' },
      { token: 'org-a-viewer-tok', id: 'u-a-view', name: 'OrgA Viewer', orgId: 'org-a', siteIds: ['site-1'], role: 'viewer' },
      { token: 'org-b-admin-tok', id: 'u-b-admin', name: 'OrgB Admin', orgId: 'org-b', role: 'admin' },
    ]),
  };

  const pAViewer = resolveFleetPrincipal('org-a-viewer-tok', env);
  assert.equal(pAViewer.authenticated, true);
  assert.equal(pAViewer.principal.orgId, 'org-a');
  assert.equal(pAViewer.principal.role, 'viewer');

  // Same-org, allowed-site read succeeds
  assert.equal(authorizeFleetAccess(pAViewer.principal, 'viewer', 'org-a', 'site-1').ok, true);
  // Cross-org read returns 403
  const crossOrgRead = authorizeFleetAccess(pAViewer.principal, 'viewer', 'org-b', 'site-1');
  assert.equal(crossOrgRead.ok, false);
  assert.equal(crossOrgRead.status, 403);
  // Cross-site read returns 403
  const crossSiteRead = authorizeFleetAccess(pAViewer.principal, 'viewer', 'org-a', 'site-2');
  assert.equal(crossSiteRead.ok, false);
  assert.equal(crossSiteRead.status, 403);
  // Viewer mutation returns 403
  const viewerMut = authorizeFleetAccess(pAViewer.principal, 'operator', 'org-a', 'site-1');
  assert.equal(viewerMut.ok, false);
  assert.equal(viewerMut.status, 403);

  // Store defaults contain default org and default site
  const store = new FleetCentralStore(null);
  assert.ok(store.organizations.has(DEFAULT_ORG_ID));
  assert.ok(store.sites.has(`${DEFAULT_ORG_ID}:${DEFAULT_SITE_ID}`));
});

test('D26 HTTP RBAC: cross-org reads/writes return 403 and viewer tokens cannot mutate pairings or rollouts', async () => {
  const { root, etcDir, varDir } = makeTempDirs();
  fs.mkdirSync(etcDir, { recursive: true });
  fs.mkdirSync(varDir, { recursive: true });

  const prev = {
    AXONWALL_ETC_DIR: process.env.AXONWALL_ETC_DIR,
    AXONWALL_VAR_DIR: process.env.AXONWALL_VAR_DIR,
    AXONWALL_STATE_DIR: process.env.AXONWALL_STATE_DIR,
    AXONWALL_INSECURE_HTTP: process.env.AXONWALL_INSECURE_HTTP,
    AXONWALL_FLEET_ADMIN_TOKEN: process.env.AXONWALL_FLEET_ADMIN_TOKEN,
    AXONWALL_FLEET_TOKENS_JSON: process.env.AXONWALL_FLEET_TOKENS_JSON,
    AXONWALL_TLS_CERT: process.env.AXONWALL_TLS_CERT,
    AXONWALL_TLS_KEY: process.env.AXONWALL_TLS_KEY,
    NODE_ENV: process.env.NODE_ENV,
  };

  process.env.AXONWALL_ETC_DIR = etcDir;
  process.env.AXONWALL_VAR_DIR = varDir;
  process.env.AXONWALL_STATE_DIR = varDir;
  process.env.AXONWALL_INSECURE_HTTP = '1';
  process.env.AXONWALL_TLS_CERT = path.join(root, 'nonexistent.crt');
  process.env.AXONWALL_TLS_KEY = path.join(root, 'nonexistent.key');
  process.env.NODE_ENV = 'test';
  process.env.AXONWALL_FLEET_ENABLED = 'true';
  process.env.AXONWALL_FLEET_ADMIN_TOKEN = 'global-admin-tok';
  process.env.AXONWALL_FLEET_TOKENS_JSON = JSON.stringify([
    { token: 'tok-a-admin', id: 'a-admin', name: 'A Admin', orgId: 'org-a', role: 'admin' },
    { token: 'tok-a-viewer', id: 'a-viewer', name: 'A Viewer', orgId: 'org-a', role: 'viewer' },
    { token: 'tok-a-site1', id: 'a-site1', name: 'A Site1 Viewer', orgId: 'org-a', siteIds: ['site-1'], role: 'viewer' },
    { token: 'tok-b-admin', id: 'b-admin', name: 'B Admin', orgId: 'org-b', role: 'admin' },
  ]);

  const handle = await startControllerServer({ port: 0, host: '127.0.0.1' });
  const base = `http://127.0.0.1:${handle.port}`;
  try {
    // Global owner seeds org-a and org-b
    let r = await fetch(`${base}/api/fleet/orgs`, {
      method: 'POST',
      headers: { Authorization: 'Bearer global-admin-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'org-a', name: 'Org A' }),
    });
    assert.equal(r.status, 201);

    r = await fetch(`${base}/api/fleet/orgs`, {
      method: 'POST',
      headers: { Authorization: 'Bearer global-admin-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'org-b', name: 'Org B' }),
    });
    assert.equal(r.status, 201);

    // Org A admin creates node in org-a
    r = await fetch(`${base}/api/fleet/nodes`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-a-admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ nodeId: 'node-a1', orgId: 'org-a', siteId: 'hq', activeConfigDigest: 'sha256:aaa' }),
    });
    assert.equal(r.status, 200);

    // Org B admin tries to read Org A nodes -> 403
    r = await fetch(`${base}/api/fleet/nodes?org=org-a`, {
      headers: { Authorization: 'Bearer tok-b-admin' },
    });
    assert.equal(r.status, 403);

    // Org B admin tries to overwrite node-a1 in Org A -> 403
    r = await fetch(`${base}/api/fleet/nodes`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-b-admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ nodeId: 'node-a1', orgId: 'org-b', siteId: 'evil' }),
    });
    assert.equal(r.status, 403);

    // Org A viewer CAN read drift in Org A -> 200
    r = await fetch(`${base}/api/fleet/drift?org=org-a`, {
      headers: { Authorization: 'Bearer tok-a-viewer' },
    });
    assert.equal(r.status, 200);

    // Org A viewer CANNOT create pairing session -> 403
    r = await fetch(`${base}/api/fleet/pairings`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-a-viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ orgId: 'org-a', siteId: 'hq' }),
    });
    assert.equal(r.status, 403);

    // Org A viewer CANNOT trigger rollout -> 403
    r = await fetch(`${base}/api/fleet/rollouts`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-a-viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ orgId: 'org-a', siteId: 'hq', targetRevision: 2, targetDigest: 'sha256:2', rings: { canary: ['node-a1'] } }),
    });
    assert.equal(r.status, 403);

    // Org A viewer CANNOT update desired revision -> 403
    r = await fetch(`${base}/api/fleet/revisions`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-a-viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ orgId: 'org-a', siteId: 'hq', revision: 2, configDigest: 'sha256:2' }),
    });
    assert.equal(r.status, 403);

    // Seed site-1 and site-2 nodes, pairings, revisions, and rollouts in org-a
    for (const [siteId, nodeId, digest] of [
      ['site-1', 'node-s1', 'sha256:s1'],
      ['site-2', 'node-s2', 'sha256:s2'],
    ]) {
      r = await fetch(`${base}/api/fleet/nodes`, {
        method: 'POST',
        headers: { Authorization: 'Bearer tok-a-admin', 'Content-Type': 'application/json' },
        body: JSON.stringify({ nodeId, orgId: 'org-a', siteId, activeConfigDigest: digest }),
      });
      assert.equal(r.status, 200);
      r = await fetch(`${base}/api/fleet/pairings`, {
        method: 'POST',
        headers: { Authorization: 'Bearer tok-a-admin', 'Content-Type': 'application/json' },
        body: JSON.stringify({ orgId: 'org-a', siteId }),
      });
      assert.equal(r.status, 201);
      r = await fetch(`${base}/api/fleet/revisions`, {
        method: 'POST',
        headers: { Authorization: 'Bearer tok-a-admin', 'Content-Type': 'application/json' },
        body: JSON.stringify({ orgId: 'org-a', siteId, revision: 1, configDigest: digest }),
      });
      assert.equal(r.status, 200);
      r = await fetch(`${base}/api/fleet/rollouts`, {
        method: 'POST',
        headers: { Authorization: 'Bearer tok-a-admin', 'Content-Type': 'application/json' },
        body: JSON.stringify({ orgId: 'org-a', siteId, targetRevision: 1, targetDigest: digest, rings: { canary: [nodeId] } }),
      });
      assert.equal(r.status, 200);
    }

    // Site-restricted principal omitting ?site= sees ONLY site-1 across pairings/drift/rollouts/revisions
    r = await fetch(`${base}/api/fleet/pairings`, {
      headers: { Authorization: 'Bearer tok-a-site1' },
    });
    assert.equal(r.status, 200);
    const pairingsBody = await r.json();
    assert.ok(pairingsBody.pairings.length >= 1);
    assert.ok(pairingsBody.pairings.every((p) => p.siteId === 'site-1'));

    r = await fetch(`${base}/api/fleet/drift`, {
      headers: { Authorization: 'Bearer tok-a-site1' },
    });
    assert.equal(r.status, 200);
    const driftBody = await r.json();
    assert.equal(driftBody.summary.total, 1);
    assert.equal(driftBody.nodes[0].siteId, 'site-1');

    r = await fetch(`${base}/api/fleet/rollouts`, {
      headers: { Authorization: 'Bearer tok-a-site1' },
    });
    assert.equal(r.status, 200);
    const rolloutsBody = await r.json();
    assert.ok(rolloutsBody.rollouts.length >= 1);
    assert.ok(rolloutsBody.rollouts.every((ro) => ro.siteId === 'site-1'));

    r = await fetch(`${base}/api/fleet/revisions`, {
      headers: { Authorization: 'Bearer tok-a-site1' },
    });
    assert.equal(r.status, 200);
    const revBody = await r.json();
    assert.equal(revBody.desired.siteId, 'site-1');
    assert.equal(revBody.desired.configDigest, 'sha256:s1');
  } finally {
    await handle.close();
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(root, { recursive: true, force: true });
  }
});
