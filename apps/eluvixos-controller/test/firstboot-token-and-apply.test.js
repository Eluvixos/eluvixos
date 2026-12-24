import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { spawn } from 'node:child_process';
import { readAgentTokenValidated, validateAgentTokenStat } from '../dist/index.js';

const cliPath = path.resolve(import.meta.dirname, '../dist/axonwallctl.js');

test('B31/B-12: readAgentTokenValidated accepts 0600 and trusted-group 0640, rejects permissive modes and symlinks', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-tok-val-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const tokFile = path.join(tmpDir, 'agent.token');
  const linkFile = path.join(tmpDir, 'agent.token.link');
  const dirs = {
    devMode: false,
    etcDir: tmpDir,
    persistYamlDir: tmpDir,
    varDir: tmpDir,
    logDir: tmpDir,
    runDir: tmpDir,
    stateFile: path.join(tmpDir, 'state.json'),
    gitopsDir: path.join(tmpDir, 'gitops'),
    agentSock: path.join(tmpDir, 'agent-api.sock'),
    agentTokenPaths: [tokFile],
    certPath: path.join(tmpDir, 'hub.crt'),
    keyPath: path.join(tmpDir, 'hub.key'),
    caPath: path.join(tmpDir, 'ca.crt'),
    haStatePaths: [],
    syncedRoutesStatePaths: [],
    desiredStateCandidates: [],
  };

  const prevEnvTok = process.env.AXONWALL_AGENT_TOKEN;
  const prevSockGrp = process.env.AXONWALL_SOCKET_GROUP;
  delete process.env.AXONWALL_AGENT_TOKEN;
  process.env.AXONWALL_SOCKET_GROUP = String(process.getgid?.() ?? 0);
  t.after(() => {
    if (prevEnvTok !== undefined) process.env.AXONWALL_AGENT_TOKEN = prevEnvTok;
    else delete process.env.AXONWALL_AGENT_TOKEN;
    if (prevSockGrp !== undefined) process.env.AXONWALL_SOCKET_GROUP = prevSockGrp;
    else delete process.env.AXONWALL_SOCKET_GROUP;
  });

  fs.writeFileSync(tokFile, 'secret-tok-123\n', { mode: 0o600 });
  assert.equal(readAgentTokenValidated(dirs), 'secret-tok-123', '0600 token must be accepted');

  fs.chmodSync(tokFile, 0o640);
  assert.equal(readAgentTokenValidated(dirs), 'secret-tok-123', '0640 token owned by trusted group must be accepted');

  for (const badMode of [0o660, 0o644, 0o700]) {
    fs.chmodSync(tokFile, badMode);
    assert.equal(
      readAgentTokenValidated(dirs),
      undefined,
      `mode 0${badMode.toString(8)} must be refused`,
    );
  }

  fs.chmodSync(tokFile, 0o600);
  fs.symlinkSync(tokFile, linkFile);
  assert.equal(
    readAgentTokenValidated({ ...dirs, agentTokenPaths: [linkFile] }),
    undefined,
    'symlinked token file must be refused',
  );

  // Direct check for 0640 with an untrusted GID
  const uid = process.getuid?.() ?? 0;
  const st = fs.statSync(tokFile);
  const fakeUntrustedStat = Object.assign(Object.create(Object.getPrototypeOf(st)), st, {
    uid,
    gid: 999999,
    mode: 0o100640,
  });
  assert.equal(
    validateAgentTokenStat(tokFile, fakeUntrustedStat, uid, new Set([0, process.getgid?.() ?? 0])),
    false,
    '0640 with untrusted gid must be refused',
  );
});

test('firstboot/CLI: axonwallctl apply reads 0640 agent.token and sends clean protojson reloadServices + confirmTimeoutSeconds', async (t) => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-firstboot-apply-'));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const etcDir = path.join(tmpRoot, 'etc');
  const persistDir = path.join(tmpRoot, 'var-etc');
  const varDir = path.join(tmpRoot, 'var');
  const gitopsDir = path.join(tmpRoot, 'gitops');
  const sockPath = path.join(tmpRoot, 'agent-api.sock');
  const tokPath = path.join(etcDir, 'agent.token');
  for (const d of [etcDir, persistDir, varDir, gitopsDir]) {
    fs.mkdirSync(d, { recursive: true });
  }

  const expectedToken = 'test-firstboot-token-abc123';
  fs.writeFileSync(tokPath, `${expectedToken}\n`, { mode: 0o640 });
  fs.chmodSync(tokPath, 0o640);

  fs.writeFileSync(
    path.join(etcDir, 'interfaces.yaml'),
    `version: 1
interfaces:
  - name: wan
    role: wan
    device: enp2s0
    type: dhcp
    enabled: true
  - name: lan
    role: lan
    device: enp3s0
    type: static
    ipv4Address: 10.11.5.1/24
    enabled: true
`,
  );
  fs.writeFileSync(
    path.join(etcDir, 'services.yaml'),
    `version: 1
dhcp:
  enabled: true
  subnets:
    - id: 0e06c403-8b05-4040-a095-82a466ad194c
      interface: lan
      subnet: 10.11.5.0/24
      poolStart: 10.11.5.100
      poolEnd: 10.11.5.200
      routers:
        - 10.11.5.1
      dnsServers:
        - 10.11.5.1
      staticMappings: []
      enabled: true
dns:
  enabled: true
  listenPort: 53
  dnssec: true
`,
  );

  let capturedApply = null;
  let confirmCount = 0;
  const fakeDaemon = http.createServer((req, res) => {
    const hdrTok = req.headers['x-axonwall-agent-token'];
    if (hdrTok !== expectedToken) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized: valid X-Axonwall-Agent-Token required' }));
      return;
    }
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/v1/apply' && req.method === 'POST') {
        capturedApply = JSON.parse(body);
        res.end(JSON.stringify({ success: true, message: 'applied' }));
        return;
      }
      if (req.url === '/v1/confirm' && req.method === 'POST') {
        confirmCount += 1;
        res.end(JSON.stringify({ success: true, message: 'confirmed' }));
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });

  await new Promise((resolve) => fakeDaemon.listen(sockPath, resolve));
  t.after(() => { try { fakeDaemon.close(); } catch {} });

  const env = {
    ...process.env,
    AXONWALL_ETC_DIR: etcDir,
    AXONWALL_PERSIST_YAML_DIR: persistDir,
    AXONWALL_VAR_DIR: varDir,
    AXONWALL_STATE_FILE: path.join(varDir, 'state.json'),
    AXONWALL_GITOPS_DIR: gitopsDir,
    AXONWALL_AGENT_API_SOCK: sockPath,
    AXONWALL_AGENT_TOKEN_FILE: tokPath,
    AXONWALL_SOCKET_GROUP: String(process.getgid?.() ?? 0),
    AXONWALL_APPLY_TIMEOUT_MS: '5000',
  };
  delete env.AXONWALL_AGENT_TOKEN;

  const res = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, 'apply'], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });

  assert.equal(res.status, 0, `axonwallctl apply failed: stdout=${res.stdout}\nstderr=${res.stderr}`);
  assert.ok(capturedApply, 'fakeDaemon must have received /v1/apply');
  assert.equal(confirmCount, 1, 'fakeDaemon must have received /v1/confirm');
  assert.equal(capturedApply.confirmTimeoutSeconds, 120);
  assert.ok(Array.isArray(capturedApply.reloadServices));
  assert.ok(capturedApply.reloadServices.includes('kea-dhcp4-server'), `reloadServices=${JSON.stringify(capturedApply.reloadServices)}`);
  assert.ok(capturedApply.reloadServices.includes('unbound'), `reloadServices=${JSON.stringify(capturedApply.reloadServices)}`);
  assert.ok(Array.isArray(capturedApply.files) && capturedApply.files.length > 0);
  for (const f of capturedApply.files) {
    assert.equal('file_mode' in f, false, `file ${f.path} must not duplicate file_mode alongside fileMode`);
    assert.equal(typeof f.fileMode, 'number', `file ${f.path} must carry numeric fileMode`);
  }
});
