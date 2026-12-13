import test from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { WebSocket } from 'ws';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-audit-fups-'));
const etcDir = path.join(tmpRoot, 'etc');
const varDir = path.join(tmpRoot, 'var');
const persistDir = path.join(tmpRoot, 'var-etc');
const stateFile = path.join(varDir, 'state.json');
const auditPath = path.join(varDir, 'mcp-audit.jsonl');
const keysPath = path.join(varDir, 'mcp-keys.json');
const revPath = path.join(varDir, 'fleet-sync-revisions.json');
const haStatePath = path.join(varDir, 'active-ha-edge.json');
const syncedRoutesPath = path.join(varDir, 'synced-routes.json');

for (const d of [etcDir, varDir, persistDir, path.join(etcDir, 'certs')]) {
  fs.mkdirSync(d, { recursive: true });
}

fs.writeFileSync(
  stateFile,
  JSON.stringify({
    version: 1,
    interfaces: [
      { name: 'wan', device: 'eth0', role: 'wan', type: 'dhcp', enabled: true },
      { name: 'lan', device: 'eth1', role: 'lan', type: 'static', ipv4Address: '10.77.0.1/24', enabled: true },
    ],
    rules: [],
    aliases: [],
    plugins: [
      { id: 'fleet-controller', enabled: true },
      { id: 'mcp-ai-control', enabled: true },
    ],
    mcp: { enabled: true },
  })
);

process.env.AXONWALL_ETC_DIR = etcDir;
process.env.AXONWALL_VAR_DIR = varDir;
process.env.AXONWALL_PERSIST_YAML_DIR = persistDir;
process.env.AXONWALL_STATE_FILE = stateFile;
process.env.AXONWALL_STATE_JSON_PATH = stateFile;
process.env.AXONWALL_MCP_AUDIT_PATH = auditPath;
process.env.AXONWALL_MCP_KEYS_PATH = keysPath;
process.env.AXONWALL_FLEET_SYNC_REVISIONS_PATH = revPath;
process.env.AXONWALL_HA_STATE_PATH = haStatePath;
process.env.AXONWALL_SYNCED_ROUTES_PATH = syncedRoutesPath;
process.env.AXONWALL_MCP_ENABLED = 'true';
process.env.AXONWALL_FLEET_ENABLED = 'true';
process.env.AXONWALL_ZTP_TOKEN = 'ztp_followup_test_token';
process.env.AXONWALL_FLEET_ADMIN_TOKEN = 'fleet_admin_followup_test_token';

const {
  startControllerServer,
  buildSatelliteCommandEnvelope,
  assertConfigFileSafe,
  readCanonicalConfig,
  verifyMcpAuditChain,
  queryMcpAuditEntries,
  recordMcpAuditEntry,
  reanchorLegacySha256AuditLog,
} = await import('../dist/index.js');

test.after(() => {
  try {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  } catch {}
});

function connectWs(url, opts) {
  return new Promise((resolve) => {
    const ws = new WebSocket(url, opts);
    const messages = [];
    let settled = false;
    ws.on('message', (data) => {
      try {
        messages.push(JSON.parse(data.toString()));
      } catch {}
    });
    ws.on('open', () => {
      if (!settled) {
        settled = true;
        resolve({ ok: true, ws, messages });
      }
    });
    ws.on('unexpected-response', (_req, res) => {
      if (!settled) {
        settled = true;
        res.resume();
        resolve({ ok: false, statusCode: res.statusCode });
      }
    });
    ws.on('error', (err) => {
      if (!settled) {
        settled = true;
        resolve({ ok: false, error: err });
      }
    });
  });
}

async function waitForMessage(messages, predicate, timeoutMs = 2500) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const found = messages.find(predicate);
    if (found) return found;
    await new Promise((r) => setTimeout(r, 20));
  }
  return undefined;
}

function httpsJsonRequest(port, reqPath, method, headers = {}, body = undefined) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined;
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method,
        rejectUnauthorized: false,
        headers: {
          ...headers,
          ...(payload !== undefined
            ? {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload),
              }
            : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = raw ? JSON.parse(raw) : null;
          } catch {}
          resolve({ status: res.statusCode, json, raw });
        });
      }
    );
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

test('#205 reanchorLegacySha256AuditLog migrates unkeyed SHA-256 log cleanly into verified HMAC chain', () => {
  const legacyPath = path.join(varDir, 'legacy-audit.jsonl');
  const entryPartial = {
    id: 'mcp_aud_legacy1',
    timestamp: '2026-11-15T00:00:00.000Z',
    keyId: 'key_1',
    keyName: 'legacy',
    agentType: 'soar',
    clientIp: '127.0.0.1',
    toolName: 'mcp_query_flows',
    requiredScope: 'mcp:telemetry:read',
    decision: 'allowed',
    paramsSummary: { limit: 10 },
    prevHash: '0'.repeat(64),
  };
  const canonical = JSON.stringify({
    id: entryPartial.id,
    timestamp: entryPartial.timestamp,
    keyId: entryPartial.keyId,
    keyName: entryPartial.keyName,
    agentType: entryPartial.agentType,
    clientIp: entryPartial.clientIp,
    toolName: entryPartial.toolName,
    requiredScope: entryPartial.requiredScope,
    decision: entryPartial.decision,
    denialReason: null,
    paramsSummary: entryPartial.paramsSummary,
    auditMetadata: null,
    leaseId: null,
    prevHash: entryPartial.prevHash,
  });
  const legacyHash = crypto.createHash('sha256').update(canonical).digest('hex');
  fs.writeFileSync(legacyPath, JSON.stringify({ ...entryPartial, entryHash: legacyHash }) + '\n', { mode: 0o600 });

  const prevPath = process.env.AXONWALL_MCP_AUDIT_PATH;
  process.env.AXONWALL_MCP_AUDIT_PATH = legacyPath;
  try {
    // Before re-anchor: unkeyed SHA-256 fails HMAC verification at index 0
    assert.equal(verifyMcpAuditChain().valid, false);

    const res = reanchorLegacySha256AuditLog(legacyPath);
    assert.equal(res.reanchored, true);
    assert.equal(res.legacyChainValid, true);
    assert.equal(res.legacyHeadHash, legacyHash);
    assert.ok(res.archivedTo && fs.existsSync(res.archivedTo));
    // Archived outside `.1..N` pattern so verifyAndCollectAuditEntries doesn't HMAC-fail on legacy archive
    assert.ok(path.basename(res.archivedTo).startsWith('mcp-audit.legacy-sha256.'));
    assert.equal(fs.existsSync(`${legacyPath}.1`), false);

    // After re-anchor: new HMAC chain + checkpoint verify cleanly, and new entries append cleanly
    assert.equal(verifyMcpAuditChain().valid, true);
    const appended = recordMcpAuditEntry({
      keyId: 'key_2',
      keyName: 'new',
      agentType: 'soar',
      clientIp: '127.0.0.1',
      toolName: 'mcp_query_flows',
      requiredScope: 'mcp:telemetry:read',
      decision: 'allowed',
      paramsSummary: { ok: true },
    });
    assert.equal(appended.recorded, true);
    const q = queryMcpAuditEntries(10);
    assert.equal(q.integrity.valid, true);
    assert.equal(q.entries.length, 1);
  } finally {
    process.env.AXONWALL_MCP_AUDIT_PATH = prevPath;
  }
});

test('#173, #205, #218 e2e: non-mTLS 409 takeover guard, /api/v1/mcp/audit, monotonic seq, and revision ACK latching', async (t) => {
  const ctrl = await startControllerServer({ port: 0, host: '127.0.0.1' });
  t.after(async () => {
    await ctrl.close();
  });

  // 1. #218 unit envelope check preserves 3-arg compatibility and emits seq/revision when provided
  const compatEnv = JSON.parse(buildSatelliteCommandEnvelope('SYNC_ROUTES', { routes: [] }, 'cmd_1'));
  assert.equal(compatEnv.seq, undefined);
  const seqEnv = JSON.parse(buildSatelliteCommandEnvelope('SYNC_NFTABLES', { script: '' }, 'cmd_2', 7, 12));
  assert.equal(seqEnv.seq, 7);
  assert.equal(seqEnv.revision, 12);

  // 2. Connect satellite sat-seq in non-mTLS bootstrap mode
  const sat1 = await connectWs(`wss://127.0.0.1:${ctrl.port}/ws/satellite`, {
    rejectUnauthorized: false,
    headers: {
      'x-axonwall-satellite-id': 'sat-seq',
      'x-axonwall-ztp-token': process.env.AXONWALL_ZTP_TOKEN,
    },
  });
  assert.equal(sat1.ok, true);
  t.after(() => { try { sat1.ws?.terminate(); } catch {} });

  // Wait for initial SYNC_NFTABLES so seq numbers advance monotonically
  const initNft = await waitForMessage(sat1.messages, (m) => m.type === 'SYNC_NFTABLES');
  assert.ok(initNft?.commandId);
  assert.ok(typeof initNft.seq === 'number' && initNft.seq >= 1);

  // 3. #173: second non-mTLS claimant claiming same open satId must be rejected 409 without dropping sat1
  const hijack = await connectWs(`wss://127.0.0.1:${ctrl.port}/ws/satellite`, {
    rejectUnauthorized: false,
    headers: {
      'x-axonwall-satellite-id': 'sat-seq',
      'x-axonwall-ztp-token': process.env.AXONWALL_ZTP_TOKEN,
    },
  });
  assert.equal(hijack.ok, false);
  assert.equal(hijack.statusCode, 409);
  assert.equal(sat1.ws.readyState, WebSocket.OPEN);

  // Ack initial SYNC_NFTABLES
  sat1.ws.send(
    JSON.stringify({
      type: 'COMMAND_ACK',
      payload: { command: 'SYNC_NFTABLES', commandId: initNft.commandId, success: true },
    })
  );
  const confirm1 = await waitForMessage(sat1.messages, (m) => m.type === 'CONFIRM_NFTABLES');
  assert.ok(confirm1 && confirm1.seq > initNft.seq);

  // 4. #218: Dispatch revision 10, respond with failed COMMAND_ACK -> retry of revision 10 MUST NOT 409!
  const authHeaders = { Authorization: `Bearer ${process.env.AXONWALL_FLEET_ADMIN_TOKEN}` };
  const push10Fail = await httpsJsonRequest(ctrl.port, '/api/v1/fleet/sync', 'POST', authHeaders, {
    revision: 10,
    version: 1,
    interfaces: [],
  });
  assert.equal(push10Fail.status, 200);
  const rev10Cmd1 = await waitForMessage(
    sat1.messages,
    (m) => m.type === 'SYNC_NFTABLES' && m.revision === 10
  );
  assert.ok(rev10Cmd1);
  assert.ok(rev10Cmd1.seq > confirm1.seq);

  sat1.ws.send(
    JSON.stringify({
      type: 'COMMAND_ACK',
      payload: {
        command: 'SYNC_NFTABLES',
        commandId: rev10Cmd1.commandId,
        success: false,
        error: 'nft check failed',
      },
    })
  );
  await new Promise((r) => setTimeout(r, 40));

  // Retry revision 10 after failure -> must succeed (200), NOT 409
  const push10Retry = await httpsJsonRequest(ctrl.port, '/api/v1/fleet/sync', 'POST', authHeaders, {
    revision: 10,
    version: 1,
    interfaces: [],
  });
  assert.equal(push10Retry.status, 200);
  assert.equal(push10Retry.json?.syncedSatellites, 1);
  const rev10Cmd2 = await waitForMessage(
    sat1.messages,
    (m) => m.type === 'SYNC_NFTABLES' && m.revision === 10 && m.commandId !== rev10Cmd1.commandId
  );
  assert.ok(rev10Cmd2);
  assert.ok(rev10Cmd2.seq > rev10Cmd1.seq);

  // Ack rev10Cmd2 success -> latches revision 10
  sat1.ws.send(
    JSON.stringify({
      type: 'COMMAND_ACK',
      payload: { command: 'SYNC_NFTABLES', commandId: rev10Cmd2.commandId, success: true },
    })
  );
  await new Promise((r) => setTimeout(r, 40));

  // Replay revision 10 or older revision 9 -> 409 Conflict
  const replay10 = await httpsJsonRequest(ctrl.port, '/api/v1/fleet/sync', 'POST', authHeaders, {
    revision: 10,
    version: 1,
    interfaces: [],
  });
  assert.equal(replay10.status, 409);

  // Empty-body disk sync must NOT silently roll back a satellite at revision 10 -> 409 Conflict
  const emptyRollback = await httpsJsonRequest(ctrl.port, '/api/v1/fleet/sync', 'POST', authHeaders, '');
  assert.equal(emptyRollback.status, 409);

  // 5. #205: /api/v1/mcp/audit requires fleet admin auth and returns HMAC-verified chain
  const unauthAudit = await httpsJsonRequest(ctrl.port, '/api/v1/mcp/audit?limit=10', 'GET');
  assert.equal(unauthAudit.status, 401);
  const authAudit = await httpsJsonRequest(ctrl.port, '/api/v1/mcp/audit?limit=10', 'GET', authHeaders);
  assert.equal(authAudit.status, 200);
  assert.equal(authAudit.json?.integrity?.valid, true);

  // 6. C-01 regression: assertConfigFileSafe / readCanonicalConfig enforce regular non-symlink files even with allowSharedGroup
  const symlinkPath = path.join(tmpRoot, 'symlink-state.json');
  fs.symlinkSync(stateFile, symlinkPath);
  assert.throws(() => assertConfigFileSafe(symlinkPath, 'state.json', 'axonwall-api'), /symlink/i);
  assert.throws(() => assertConfigFileSafe(varDir, 'state.json', 'axonwall-api'), /non-regular/i);
  const loadedState = readCanonicalConfig({
    canonicalPath: stateFile,
    mirrorPaths: [],
    parse: (raw) => JSON.parse(raw),
    label: 'state.json',
    mode: 0o660,
    allowSharedGroup: 'axonwall-api',
  });
  assert.equal(loadedState?.mcp?.enabled, true);
});
