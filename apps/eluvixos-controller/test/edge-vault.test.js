import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  casWitnessOnVault,
  ensureHubVaultKeyring,
  normalizeVaultPolicyForNode,
  pullDecryptedBundleFromVault,
  pushEncryptedBundleToVault,
} from '../dist/index.js';
import { decryptEdgeVaultPayload } from '@eluvixos/lib/edge-vault';

test('Edge Vault Hub keyring, policy normalization, encrypted chunked push/pull, and witness CAS', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-edge-vault-test-'));
  try {
    const keyring = ensureHubVaultKeyring(tmpDir);
    assert.equal(keyring.masterKey.length, 32);
    assert.match(keyring.verifyPubKeyHex, /^[0-9a-f]{64}$/);

    // Reload returns identical keys.
    const keyring2 = ensureHubVaultKeyring(tmpDir);
    assert.equal(keyring2.verifyPubKeyHex, keyring.verifyPubKeyHex);
    assert.equal(keyring2.masterKey.equals(keyring.masterKey), true);

    const policy = normalizeVaultPolicyForNode(
      { maxDiskUsagePercent: 80, backupRateLimitMBps: 25, tiers: { 'vm-deltas': { enabled: true, maxGB: 1000, maxObjects: 10 } } },
      keyring.verifyPubKeyHex,
    );
    assert.equal(policy.hubVerifyPubKeyHex, keyring.verifyPubKeyHex);
    assert.equal(policy.tiers['vm-deltas'].maxBytes, 1000 * 1024 * 1024 * 1024);

    // Mock UKI vault tunnel transport enforcing encrypted-only chunked storage.
    const objects = new Map();
    const uploads = new Map();
    let witness = { epoch: 0 };
    const transport = async (method, apiPath, body) => {
      if (method === 'POST' && apiPath === '/api/v1/vault/upload/init') {
        assert.equal(body.encryption, 'aes-256-gcm');
        assert.ok(body.signatureHex);
        const uploadId = `u_${uploads.size + 1}`;
        uploads.set(uploadId, { meta: body, chunks: [] });
        return { status: 200, body: { uploadId } };
      }
      if (method === 'PUT' && apiPath === '/api/v1/vault/upload/chunk') {
        uploads.get(body.uploadId).chunks.push(Buffer.from(body.dataBase64, 'base64'));
        return { status: 200, body: { uploadId: body.uploadId } };
      }
      if (method === 'POST' && apiPath === '/api/v1/vault/upload/complete') {
        const u = uploads.get(body.uploadId);
        const ct = Buffer.concat(u.chunks);
        objects.set(u.meta.id, { meta: u.meta, ct });
        return { status: 200, body: { success: true, object: u.meta } };
      }
      if (method === 'GET' && apiPath.startsWith('/api/v1/vault/objects/chunk?')) {
        const qs = new URLSearchParams(apiPath.split('?')[1]);
        const id = qs.get('id');
        const offset = Number(qs.get('offset') || 0);
        const length = Number(qs.get('length') || 262144);
        const rec = objects.get(id);
        const slice = rec.ct.subarray(offset, offset + length);
        return {
          status: 200,
          body: {
            ...rec.meta,
            totalBytes: rec.ct.length,
            dataBase64: slice.toString('base64'),
            eof: offset + slice.length >= rec.ct.length,
          },
        };
      }
      if (method === 'POST' && apiPath === '/api/v1/vault/witness') {
        if (witness.epoch !== body.expectedEpoch) return { status: 409, body: { witness } };
        witness = body.witness;
        return { status: 200, body: { success: true, witness } };
      }
      return { status: 404, body: { error: `unexpected ${method} ${apiPath}` } };
    };

    const plaintext = Buffer.alloc(600 * 1024, 0x7a); // > 256 KiB chunks
    const { manifest } = await pushEncryptedBundleToVault(transport, keyring, {
      id: 'cp-big-1',
      tier: 'control-plane',
      streamKey: 'eluvixos-hub',
      plaintext,
    });
    assert.ok(!objects.get('cp-big-1').ct.equals(plaintext));

    const pulled = await pullDecryptedBundleFromVault(transport, keyring, manifest.id);
    assert.equal(pulled.plaintext.equals(plaintext), true);
    assert.equal(decryptEdgeVaultPayload(keyring.masterKey, manifest, objects.get('cp-big-1').ct).equals(plaintext), true);

    const wRes = await casWitnessOnVault(transport, keyring, { expectedEpoch: 0, epoch: 1, holder: 'hub-a' });
    assert.equal(wRes.status, 200);
    assert.equal(wRes.body.witness.epoch, 1);
    const conflict = await casWitnessOnVault(transport, keyring, { expectedEpoch: 0, epoch: 2, holder: 'hub-b' });
    assert.equal(conflict.status, 409);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
