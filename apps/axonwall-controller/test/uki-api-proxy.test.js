import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { execSync } from 'node:child_process';
import { WebSocket } from 'ws';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-uki-api-proxy-'));
const etcDir = path.join(tmpRoot, 'etc');
const varDir = path.join(tmpRoot, 'var');
const persistDir = path.join(tmpRoot, 'var-etc');
const stateFile = path.join(varDir, 'state.json');
const certsDir = path.join(etcDir, 'certs');
const adminToken = 'fleet_admin_uki_api_test_token_123456';
const ztpToken = 'ztp_uki_api_test_secret_token';

for (const d of [etcDir, varDir, persistDir, certsDir]) {
  fs.mkdirSync(d, { recursive: true });
}

fs.writeFileSync(
  stateFile,
  JSON.stringify({
    version: 1,
    interfaces: [
      { name: 'wan', device: 'eth0', role: 'wan', type: 'dhcp', enabled: true },
      { name: 'lan', device: 'eth1', role: 'lan', type: 'static', ipv4Address: '10.88.0.1/24', enabled: true },
    ],
    hostedEdge: { enabled: true, lan: { edgeAddress: '10.88.0.1/24' } },
    fleet: { nodes: [{ id: 'zeus', name: 'zeus', role: 'edge-ngfw' }] },
    plugins: [{ id: 'fleet-controller', enabled: true }],
  }),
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
  execSync(`openssl req -x509 -newkey rsa:2048 -keyout "${caKey}" -out "${caCrt}" -days 30 -nodes -subj "/CN=Axonwall-Test-CA"`, { stdio: 'ignore' });
  const issue = (name, subj, san, eku) => {
    const key = path.join(dir, `${name}.key`);
    const csr = path.join(dir, `${name}.csr`);
    const ext = path.join(dir, `${name}.ext`);
    const crt = path.join(dir, `${name}.crt`);
    execSync(`openssl req -newkey rsa:2048 -keyout "${key}" -out "${csr}" -nodes -subj "${subj}"`, { stdio: 'ignore' });
    fs.writeFileSync(ext, `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=${eku}\n${san ? `subjectAltName=${san}\n` : ''}`);
    execSync(`openssl x509 -req -in "${csr}" -CA "${caCrt}" -CAkey "${caKey}" -CAcreateserial -out "${crt}" -days 30 -sha256 -extfile "${ext}"`, { stdio: 'ignore' });
    return { key, crt };
  };
  const hub = issue('hub', '/CN=hub.axonwall.local', 'DNS:localhost,IP:127.0.0.1', 'serverAuth,clientAuth');
  const zeus = issue('zeus', '/CN=zeus', 'DNS:zeus', 'clientAuth');
  return { caCrt, hub, zeus };
}

function postJson(port, reqPath, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const raw = JSON.stringify(body);
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(raw), ...headers },
        rejectUnauthorized: false,
      },
      (res) => {
        let out = '';
        res.on('data', (c) => { out += c.toString(); });
        res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(out || '{}') }));
      },
    );
    req.on('error', reject);
    req.write(raw);
    req.end();
  });
}

test('Feature 006: POST /api/v1/fleet/uki-api tunnel proxy & path guard', async (t) => {
  const certs = generateTestCerts(certsDir);
  const { server } = await startControllerServer({
    port: 0,
    host: '127.0.0.1',
    tlsKeyPath: certs.hub.key,
    tlsCertPath: certs.hub.crt,
    fleetCaPath: certs.caCrt,
  });
  const port = server.address().port;
  let ws;

  t.after(async () => {
    try { ws?.close(); } catch {}
    await new Promise((r) => server.close(() => r()));
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
  });

  await t.test('rejects unauthenticated requests with 401', async () => {
    const res = await postJson(port, '/api/v1/fleet/uki-api', { satelliteId: 'zeus', method: 'GET', path: '/api/v1/status' });
    assert.equal(res.status, 401);
  });

  await t.test('rejects traversal or non-v1 paths with 400', async () => {
    const res = await postJson(
      port,
      '/api/v1/fleet/uki-api',
      { satelliteId: 'zeus', method: 'GET', path: '/api/v1/../etc/shadow' },
      { Authorization: `Bearer ${adminToken}` },
    );
    assert.equal(res.status, 400);
  });

  await t.test('proxies UKI_API_REQUEST over mTLS WebSocket tunnel', async () => {
    ws = new WebSocket(`wss://127.0.0.1:${port}/ws/satellite`, {
      ca: fs.readFileSync(certs.caCrt),
      cert: fs.readFileSync(certs.zeus.crt),
      key: fs.readFileSync(certs.zeus.key),
      rejectUnauthorized: false,
      headers: { 'X-Axonwall-Satellite-ID': 'zeus', 'X-Axonwall-ZTP-Token': ztpToken },
    });
    await new Promise((resolve, reject) => {
      ws.on('open', () => setTimeout(resolve, 50));
      ws.on('error', reject);
      ws.on('message', (data) => {
        const env = JSON.parse(data.toString());
        if (env.type === 'UKI_API_REQUEST') {
          ws.send(JSON.stringify({
            type: 'COMMAND_ACK',
            payload: {
              command: 'UKI_API_REQUEST',
              commandId: env.commandId,
              success: true,
              data: { status: 200, body: { nodeId: 'zeus', companions: [] } },
            },
          }));
        }
      });
    });

    const res = await postJson(
      port,
      '/api/v1/fleet/uki-api',
      { satelliteId: 'zeus', method: 'GET', path: '/api/v1/status' },
      { Authorization: `Bearer ${adminToken}` },
    );
    assert.equal(res.status, 200);
    assert.equal(res.json.success, true);
    assert.equal(res.json.mode, 'tunnel');
    assert.equal(res.json.body.nodeId, 'zeus');
  });
});
