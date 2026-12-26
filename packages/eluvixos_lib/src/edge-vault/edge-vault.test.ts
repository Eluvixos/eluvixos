import { describe, expect, it } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';
import {
  decryptEdgeVaultPayload,
  encryptEdgeVaultPayload,
  rawEd25519PublicKeyHex,
  verifyEdgeVaultManifest,
} from './index.js';
import { translateDesiredStateToUkiConfig } from '../uki-api/index.js';

describe('edge-vault host-side AES-256-GCM + HKDF + Ed25519', () => {
  it('encrypts, signs, verifies, and decrypts deterministically', () => {
    const masterKey = Buffer.alloc(32, 0x42);
    const nonce = Buffer.alloc(12, 0x11);
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const plaintext = Buffer.from('secret control-plane snapshot payload', 'utf8');
    const { manifest, ciphertext } = encryptEdgeVaultPayload(masterKey, {
      id: 'cp-001',
      tier: 'control-plane',
      streamKey: 'eluvixos-hub',
      generation: 1,
      plaintext,
      nonce,
      signingPrivateKeyPem: privPem,
    });

    expect(rawEd25519PublicKeyHex(pubPem)).toMatch(/^[0-9a-f]{64}$/);
    expect(manifest.ciphertextSha256).toBe('4e7c31722a09c9c7598193250d5ed1204a61d61332e782dc1c9363171ebcd74a');
    expect(verifyEdgeVaultManifest(manifest, pubPem)).toBe(true);
    expect(ciphertext.equals(plaintext)).toBe(false);
    expect(decryptEdgeVaultPayload(masterKey, manifest, ciphertext).equals(plaintext)).toBe(true);

    // Tampered ciphertext fails closed.
    const bad = Buffer.from(ciphertext);
    bad[0] ^= 0xff;
    expect(() => decryptEdgeVaultPayload(masterKey, manifest, bad)).toThrow(/SHA-256 mismatch/);
  });

  it('propagates per-node edgeVault policy in translateDesiredStateToUkiConfig', () => {
    const cfg = translateDesiredStateToUkiConfig(
      {
        fleet: {
          enabled: true,
          listenPort: 2966,
          defaultHeartbeatIntervalSec: 30,
          watchdogTimeoutSec: 60,
          nodes: [
            {
              id: 'cosmo',
              name: 'cosmo',
              role: 'edge-ngfw',
              edgeVault: {
                enabled: true,
                maxDiskUsagePercent: 85,
                backupRateLimitMBps: 40,
                masterRateLimitMBps: 4,
                pauseBulkOnMaster: true,
                requireEncrypted: true,
                tiers: {
                  'control-plane': { enabled: true, maxObjects: 32, retentionHours: 2160, allowAutoPrune: true },
                  'vm-deltas': { enabled: true, maxGB: 1200, maxObjects: 14, retentionHours: 720, allowAutoPrune: true },
                },
              },
            } as any,
          ],
        },
      },
      { satelliteId: 'cosmo' },
    );

    expect(cfg.edgeVault?.enabled).toBe(true);
    expect(cfg.edgeVault?.backupRateLimitMBps).toBe(40);
    expect(cfg.edgeVault?.tiers?.['vm-deltas']?.maxBytes).toBe(1200 * 1024 * 1024 * 1024);
  });
});
