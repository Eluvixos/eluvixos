import test from 'node:test';
import assert from 'node:assert/strict';
import * as child_process from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import {
  ImmutableVaultRegistry,
  assertSafeVaultTargetIp,
  normalizeSha256Fingerprint,
  normalizeVaultEndpointUrl,
} from '../dist/immutable-vault-registry.js';

function generateCertPair(cn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'permafrost-cert-'));
  const keyPath = path.join(dir, 'leaf.key');
  const certPath = path.join(dir, 'leaf.crt');
  child_process.execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-subj',
      `/CN=${cn}`,
      '-addext',
      'subjectAltName=DNS:localhost,IP:127.0.0.1',
    ],
    { stdio: 'ignore' },
  );
  const key = fs.readFileSync(keyPath);
  const cert = fs.readFileSync(certPath);
  const x509 = new crypto.X509Certificate(cert);
  const sha256 = crypto
    .createHash('sha256')
    .update(x509.raw)
    .digest('hex')
    .toUpperCase()
    .match(/.{1,2}/g)
    .join(':');
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert, sha256 };
}

test('normalizeSha256Fingerprint and SSRF IP policy enforce strict Spec 007 boundaries', () => {
  const rawHex = '066108cdcb37686669a6557abfb620b5d086ffad92ec0dbddf24b4e312454bf3';
  const formatted = normalizeSha256Fingerprint(`sha256:${rawHex}`);
  assert.equal(
    formatted,
    '06:61:08:CD:CB:37:68:66:69:A6:55:7A:BF:B6:20:B5:D0:86:FF:AD:92:EC:0D:BD:DF:24:B4:E3:12:45:4B:F3',
  );
  assert.throws(() => normalizeSha256Fingerprint('deadbeef'), /64-character hex/);

  // Non-HTTPS and embedded credentials rejected
  assert.throws(() => normalizeVaultEndpointUrl('http://10.80.0.50:8443'), /must use https/);
  assert.throws(() => normalizeVaultEndpointUrl('https://user:pass@10.80.0.50:8443'), /credentials/);

  // Loopback, unspecified, cloud metadata, and IPv4-mapped metadata blocked by default
  assert.throws(() => assertSafeVaultTargetIp('127.0.0.1', false), /loopback/);
  assert.throws(() => assertSafeVaultTargetIp('::1', false), /loopback/);
  assert.throws(() => assertSafeVaultTargetIp('0.0.0.0', true), /unspecified/);
  assert.throws(() => assertSafeVaultTargetIp('169.254.169.254', true), /cloud-metadata/);
  assert.throws(() => assertSafeVaultTargetIp('::ffff:169.254.169.254', true), /cloud-metadata/);
  assert.throws(() => assertSafeVaultTargetIp('fe80::1', true), /link-local/);
  assert.throws(() => assertSafeVaultTargetIp('224.0.0.1', true), /multicast/);

  // Private DC backup VLANs (RFC1918 & ULA) allowed
  assert.doesNotThrow(() => assertSafeVaultTargetIp('10.80.0.214', false));
  assert.doesNotThrow(() => assertSafeVaultTargetIp('fd00:80::214', false));
});

test('TLS pin mismatch aborts on secureConnect BEFORE sending Authorization Bearer token', async () => {
  const expectedCert = generateCertPair('permafrost-real');
  const mitmCert = generateCertPair('permafrost-rogue-mitm');
  assert.notEqual(expectedCert.sha256, mitmCert.sha256);

  let plaintextBytesObservedByMitm = 0;
  const mitmServer = tls.createServer({ key: mitmCert.key, cert: mitmCert.cert }, (tlsSock) => {
    tlsSock.on('data', (chunk) => {
      plaintextBytesObservedByMitm += chunk.length;
    });
  });

  await new Promise((resolve) => mitmServer.listen(0, '127.0.0.1', resolve));
  const addr = mitmServer.address();
  const varDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-reg-mitm-'));

  try {
    const reg = new ImmutableVaultRegistry(varDir);
    const secretToken = 'elx_attest_SUPER_SECRET_NEVER_LEAK_TO_MITM_998877';
    const target = reg.registerTarget(
      {
        id: 'dc1-permafrost',
        name: 'DC1 Permafrost Vault',
        orgId: 'org-austin',
        siteId: 'site-dc1',
        endpointUrl: `https://127.0.0.1:${addr.port}`,
        tlsFingerprintSha256: expectedCert.sha256,
        attestToken: secretToken,
        createdBy: 'josh',
      },
      { allowLoopback: true },
    );
    assert.ok(!JSON.stringify(target).includes(secretToken), 'public target record must redact attestToken');

    const polled = await reg.pollTarget('dc1-permafrost', { allowLoopback: true, timeoutMs: 4000 });
    assert.equal(polled.lastAttestation?.healthy, false);
    assert.match(polled.lastAttestation?.error || '', /TLS_PIN_MISMATCH/);
    assert.equal(
      plaintextBytesObservedByMitm,
      0,
      'zero HTTP bytes / Bearer headers may be sent when leaf SHA-256 fingerprint mismatches',
    );
  } finally {
    mitmServer.close();
    fs.rmSync(varDir, { recursive: true, force: true });
  }
});

test('Valid pinned TLS poll fetches Spec 007 attestation, persists atomically, and filters by siteIds', async () => {
  const realCert = generateCertPair('permafrost-dc1');
  const expectedToken = 'elx_attest_VALID_PINNED_READONLY_TOKEN_12345678';
  let observedAuthHeader = '';

  const vaultServer = https.createServer({ key: realCert.key, cert: realCert.cert }, (req, res) => {
    observedAuthHeader = String(req.headers.authorization || '');
    if (req.url === '/api/v1/vault/attestation' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          attestationSha256: '9f4c8e2a17b0d5413e88c21b04a7d96f5e31c8a04d2b6f1e8c73a9105d4e2b1c',
          snapshot: {
            version: '0.37.0',
            s3EndpointUp: true,
            wormBucket: 'backups',
            wormMode: 'COMPLIANCE',
            retentionDays: 90,
            pbsS3Bucket: 'pbs-chunks',
            pbsEnabled: true,
            pbsDatastore: 'vault',
            pbsAuthId: 'pve-writer@pbs!ingest',
            zfsPool: 'vaultdata',
            zfsHoldCount: 31,
            zfsNewestSnapshot: 'vaultdata@vault-worm-20261230',
            day0Sealed: true,
            mgmtSubnets: '10.99.0.0/24 (:22, :8443)',
            ingestSubnets: '10.80.0.0/24 (:8333, :8007)',
          },
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => vaultServer.listen(0, '127.0.0.1', resolve));
  const addr = vaultServer.address();
  const varDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-reg-ok-'));

  try {
    const reg = new ImmutableVaultRegistry(varDir);
    reg.registerTarget(
      {
        id: 'austin-permafrost-01',
        name: 'Austin Permafrost 01',
        orgId: 'org-eluvix',
        siteId: 'site-austin',
        endpointUrl: `https://127.0.0.1:${addr.port}`,
        tlsFingerprintSha256: realCert.sha256,
        attestToken: expectedToken,
        createdBy: 'josh',
      },
      { allowLoopback: true },
    );
    reg.registerTarget(
      {
        id: 'dallas-permafrost-02',
        name: 'Dallas Permafrost 02',
        orgId: 'org-eluvix',
        siteId: 'site-dallas',
        endpointUrl: `https://127.0.0.1:${addr.port}`,
        tlsFingerprintSha256: realCert.sha256,
        attestToken: expectedToken,
        createdBy: 'josh',
      },
      { allowLoopback: true },
    );

    const polled = await reg.pollTarget('austin-permafrost-01', { allowLoopback: true });
    assert.equal(observedAuthHeader, `Bearer ${expectedToken}`);
    assert.equal(polled.lastAttestation?.healthy, true);
    assert.equal(polled.lastAttestation?.retentionDays, 90);
    assert.equal(polled.lastAttestation?.pbsEnabled, true);
    assert.equal(polled.lastAttestation?.zfsHoldCount, 31);
    assert.equal(polled.lastAttestation?.day0Sealed, true);
    assert.equal(
      polled.lastAttestation?.attestationSha256,
      '9f4c8e2a17b0d5413e88c21b04a7d96f5e31c8a04d2b6f1e8c73a9105d4e2b1c',
    );

    // Reload from disk and verify siteIds RBAC scoping + 0600 file permissions + zero token leak
    const stat = fs.statSync(path.join(varDir, 'immutable-vault-targets.json'));
    assert.equal(stat.mode & 0o777, 0o600);

    const reloaded = new ImmutableVaultRegistry(varDir);
    const scopedAustin = reloaded.listTargets({
      orgId: 'org-eluvix',
      allowedSiteIds: ['site-austin'],
    });
    assert.equal(scopedAustin.length, 1);
    assert.equal(scopedAustin[0].id, 'austin-permafrost-01');
    assert.equal(scopedAustin[0].lastAttestation?.retentionDays, 90);
    assert.ok(!JSON.stringify(scopedAustin).includes(expectedToken));
  } finally {
    vaultServer.close();
    fs.rmSync(varDir, { recursive: true, force: true });
  }
});
