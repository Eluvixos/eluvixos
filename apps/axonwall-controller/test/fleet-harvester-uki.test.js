import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { execSync } from 'node:child_process';
import { WebSocket } from 'ws';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-harvester-uki-'));
const etcDir = path.join(tmpRoot, 'etc');
const varDir = path.join(tmpRoot, 'var');
const persistDir = path.join(tmpRoot, 'var-etc');
const stateFile = path.join(varDir, 'state.json');
const certsDir = path.join(etcDir, 'certs');
const adminToken = 'fleet_admin_harvester_test_token_123456';
const ztpToken = 'ztp_harvester_test_secret_token';

for (const d of [etcDir, varDir, persistDir, certsDir]) {
  fs.mkdirSync(d, { recursive: true });
}

fs.writeFileSync(
  stateFile,
  JSON.stringify(
    {
      version: 1,
      interfaces: [
        { name: 'wan', device: 'eth0', role: 'wan', type: 'dhcp', enabled: true },
        { name: 'lan', device: 'eth1', role: 'lan', type: 'static', ipv4Address: '10.88.0.1/24', enabled: true },
      ],
      hostedEdge: {
        enabled: true,
        lan: { edgeAddress: '10.88.0.1/24' },
      },
      fleet: {
        nodes: [
          { id: 'zeus', name: 'zeus', role: 'edge-ngfw' },
          { id: 'zeus-h', name: 'zeus-h', role: 'edge-ngfw' },
        ],
      },
      rules: [],
      aliases: [],
      plugins: [{ id: 'fleet-controller', enabled: true }],
    },
    null,
    2,
  ),
);

process.env.AXONWALL_ETC_DIR = etcDir;
process.env.AXONWALL_VAR_DIR = varDir;
process.env.AXONWALL_PERSIST_YAML_DIR = persistDir;
process.env.AXONWALL_STATE_FILE = stateFile;
process.env.AXONWALL_STATE_JSON_PATH = stateFile;
process.env.AXONWALL_FLEET_ENABLED = 'true';
process.env.AXONWALL_ZTP_TOKEN = ztpToken;
process.env.AXONWALL_FLEET_ADMIN_TOKEN = adminToken;
process.env.AXONWALL_AGENT_API_SOCK = path.join(tmpRoot, 'agent-api.sock');

const { startControllerServer } = await import('../dist/index.js');

function generateTestCerts(dir) {
  const caKey = path.join(dir, 'fleet-ca.key');
  const caCrt = path.join(dir, 'fleet-ca.crt');
  execSync(
    `openssl req -x509 -newkey rsa:2048 -keyout "${caKey}" -out "${caCrt}" -days 30 -nodes -subj "/CN=Axonwall-Test-CA"`,
    { stdio: 'ignore' },
  );
  const issue = (name, subj, san, eku) => {
    const key = path.join(dir, `${name}.key`);
    const csr = path.join(dir, `${name}.csr`);
    const ext = path.join(dir, `${name}.ext`);
    const crt = path.join(dir, `${name}.crt`);
    execSync(`openssl req -newkey rsa:2048 -keyout "${key}" -out "${csr}" -nodes -subj "${subj}"`, { stdio: 'ignore' });
    fs.writeFileSync(
      ext,
      `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=${eku}\n${san ? `subjectAltName=${san}\n` : ''}`,
    );
    execSync(
      `openssl x509 -req -in "${csr}" -CA "${caCrt}" -CAkey "${caKey}" -CAcreateserial -out "${crt}" -days 30 -sha256 -extfile "${ext}"`,
      { stdio: 'ignore' },
    );
    return { key, crt };
  };
  const hub = issue('hub', '/CN=hub.axonwall.local', 'DNS:localhost,IP:127.0.0.1', 'serverAuth,clientAuth');
  const zeus = issue('zeus', '/CN=zeus', 'DNS:zeus', 'clientAuth');
  const zeusH = issue('zeus-h', '/CN=zeus-h', 'DNS:zeus-h', 'clientAuth');
  return { caCrt, hub, zeus, zeusH };
}

function httpsRequest({ port, method, reqPath, headers = {}, body }) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers,
        rejectUnauthorized: false,
      },
      (res) => {
        let raw = '';
        res.on('data', (c) => { raw += c.toString(); });
        res.on('end', () => {
          let json = null;
          try { json = JSON.parse(raw); } catch {}
          resolve({ status: res.statusCode, body: raw, json });
        });
      },
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function connectSatellite(port, satId, cert, caCrt, telemetryPayload, diagResponse) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`wss://127.0.0.1:${port}/ws/satellite`, {
      ca: fs.readFileSync(caCrt),
      cert: fs.readFileSync(cert.crt),
      key: fs.readFileSync(cert.key),
      rejectUnauthorized: false,
      headers: {
        'X-Axonwall-Satellite-ID': satId,
        'X-Axonwall-ZTP-Token': ztpToken,
      },
    });
    ws.on('message', (data) => {
      try {
        const env = JSON.parse(data.toString());
        if (env.type === 'DIAGNOSE_EDGE' && env.commandId) {
          ws.send(
            JSON.stringify({
              type: 'COMMAND_ACK',
              payload: {
                command: 'DIAGNOSE_EDGE',
                commandId: env.commandId,
                success: true,
                data: diagResponse,
              },
            }),
          );
        }
      } catch {}
    });
    ws.on('open', () => {
      ws.send(JSON.stringify({ type: 'TELEMETRY_REPORT', payload: telemetryPayload }));
      setTimeout(() => resolve(ws), 50);
    });
    ws.on('error', reject);
  });
}

test('Feature 005: harvester ingest auth & subordinate diagnose capability', async (t) => {
  const certs = generateTestCerts(certsDir);
  const { server } = await startControllerServer({
    port: 0,
    host: '127.0.0.1',
    tlsKeyPath: certs.hub.key,
    tlsCertPath: certs.hub.crt,
    fleetCaPath: certs.caCrt,
  });
  const port = server.address().port;
  const sockets = [];

  t.after(async () => {
    for (const ws of sockets) {
      try { ws.close(); } catch {}
    }
    await new Promise((r) => server.close(() => r()));
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  });

  await t.test('rejects unauthenticated POST /api/v1/fleet/harvester/ingest with 401', async () => {
    const res = await httpsRequest({
      port,
      method: 'POST',
      reqPath: '/api/v1/fleet/harvester/ingest',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ events: [] }),
    });
    assert.equal(res.status, 401);
    assert.deepEqual(res.json, {
      error: 'Unauthorized: valid fleet mTLS client certificate required',
    });
  });

  await t.test('slim UKI reports harvesterSupported=false while remaining healthy=true', async () => {
    const ws = await connectSatellite(
      port,
      'zeus',
      certs.zeus,
      certs.caCrt,
      {
        satelliteId: 'zeus',
        harvesterSupported: false,
        harvesterActive: false,
        metrics: { pid1Mode: true, uptimeSec: 42 },
      },
      {
        nftActive: true,
        nftConfirmed: true,
        healthy: true,
        harvesterSupported: false,
        harvesterActive: false,
      },
    );
    sockets.push(ws);

    const res = await httpsRequest({
      port,
      method: 'GET',
      reqPath: '/api/v1/fleet/subordinate/diagnose?satelliteId=zeus',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.success, true);
    assert.equal(res.json.satelliteId, 'zeus');
    assert.equal(res.json.harvesterSupported, false);
    assert.equal(res.json.harvesterActive, false);
    assert.equal(res.json.diagnostics.nftActive, true);
    assert.equal(res.json.diagnostics.nftConfirmed, true);
    assert.equal(res.json.diagnostics.healthy, true);
  });

  await t.test('harvester-enabled UKI reports harvesterSupported=true and harvesterActive=true', async () => {
    const ws = await connectSatellite(
      port,
      'zeus-h',
      certs.zeusH,
      certs.caCrt,
      {
        satelliteId: 'zeus-h',
        capabilities: ['threat-harvester'],
        harvesterSupported: true,
        harvesterActive: true,
        metrics: { pid1Mode: true, uptimeSec: 42 },
      },
      {
        nftActive: true,
        nftConfirmed: true,
        healthy: true,
        harvesterSupported: true,
        harvesterActive: true,
      },
    );
    sockets.push(ws);

    const res = await httpsRequest({
      port,
      method: 'GET',
      reqPath: '/api/v1/fleet/subordinate/diagnose?satelliteId=zeus-h',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.success, true);
    assert.equal(res.json.satelliteId, 'zeus-h');
    assert.equal(res.json.harvesterSupported, true);
    assert.equal(res.json.harvesterActive, true);
    assert.equal(res.json.diagnostics.healthy, true);
  });
});
