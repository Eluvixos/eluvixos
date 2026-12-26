import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  EDGE_VAULT_TIERS,
  EdgeVaultClient,
  encryptEdgeVaultPayload,
  rawEd25519PublicKeyHex,
  signWitnessRecord,
  type EdgeVaultTier,
  type VaultTransportFn,
} from '@eluvixos/lib/edge-vault';

export interface HubVaultKeyring {
  masterKey: Buffer;
  signingPrivateKeyPem: string;
  signingPublicKeyPem: string;
  verifyPubKeyHex: string;
}

/**
 * Loads or generates mode-0600 Hub-only Edge Vault keys.
 * The Edge UKI NEVER receives masterKey or signingPrivateKeyPem — only verifyPubKeyHex.
 */
export function ensureHubVaultKeyring(varDir: string): HubVaultKeyring {
  const secDir = path.join(varDir, 'secrets');
  fs.mkdirSync(secDir, { recursive: true, mode: 0o700 });
  const masterPath = path.join(secDir, 'edge-vault-master.key');
  const privPath = path.join(secDir, 'edge-vault-signing.key');
  const pubPath = path.join(secDir, 'edge-vault-signing.pub');

  let masterKey: Buffer;
  if (fs.existsSync(masterPath)) {
    masterKey = fs.readFileSync(masterPath);
    if (masterKey.length !== 32) {
      throw new Error(`Invalid Edge Vault master key length at ${masterPath}: expected 32 bytes`);
    }
  } else {
    masterKey = randomBytes(32);
    fs.writeFileSync(masterPath, masterKey, { mode: 0o600 });
  }

  let signingPrivateKeyPem: string;
  let signingPublicKeyPem: string;
  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    signingPrivateKeyPem = fs.readFileSync(privPath, 'utf8');
    signingPublicKeyPem = fs.readFileSync(pubPath, 'utf8');
  } else {
    const pair = generateKeyPairSync('ed25519');
    signingPrivateKeyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    signingPublicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    fs.writeFileSync(privPath, signingPrivateKeyPem, { mode: 0o600 });
    fs.writeFileSync(pubPath, signingPublicKeyPem, { mode: 0o644 });
  }

  return {
    masterKey,
    signingPrivateKeyPem,
    signingPublicKeyPem,
    verifyPubKeyHex: rawEd25519PublicKeyHex(signingPublicKeyPem),
  };
}

export function normalizeVaultPolicyForNode(raw: any, verifyPubKeyHex: string): Record<string, unknown> {
  const tiersIn = raw?.tiers && typeof raw.tiers === 'object' ? raw.tiers : {};
  const tiers: Record<string, unknown> = {};
  for (const tier of EDGE_VAULT_TIERS) {
    const t = tiersIn[tier] || {};
    const maxBytes = t.maxBytes !== undefined
      ? Number(t.maxBytes)
      : t.maxGB !== undefined && Number(t.maxGB) > 0
        ? Math.round(Number(t.maxGB) * 1024 * 1024 * 1024)
        : 0;
    tiers[tier] = {
      enabled: t.enabled !== false,
      ...(maxBytes > 0 ? { maxBytes } : {}),
      maxObjects: Number(t.maxObjects ?? (tier === 'ha-witness' ? 1 : tier === 'control-plane' ? 32 : 16)),
      retentionHours: Number(t.retentionHours ?? 0),
      allowAutoPrune: t.allowAutoPrune !== false && tier !== 'ha-witness',
    };
  }
  const maxTotalBytes = raw?.maxTotalBytes !== undefined
    ? Number(raw.maxTotalBytes)
    : raw?.maxTotalGB !== undefined && Number(raw.maxTotalGB) > 0
      ? Math.round(Number(raw.maxTotalGB) * 1024 * 1024 * 1024)
      : 0;
  return {
    enabled: raw?.enabled !== false,
    maxDiskUsagePercent: Math.min(98, Math.max(10, Number(raw?.maxDiskUsagePercent ?? 85))),
    ...(maxTotalBytes > 0 ? { maxTotalBytes } : {}),
    backupRateLimitMBps: Math.max(1, Number(raw?.backupRateLimitMBps ?? 32)),
    masterRateLimitMBps: Math.max(1, Number(raw?.masterRateLimitMBps ?? 4)),
    pauseBulkOnMaster: raw?.pauseBulkOnMaster !== false,
    requireEncrypted: raw?.requireEncrypted !== false,
    hubVerifyPubKeyHex: raw?.hubVerifyPubKeyHex || verifyPubKeyHex,
    tiers,
  };
}

export async function pushEncryptedBundleToVault(
  transport: VaultTransportFn,
  keyring: HubVaultKeyring,
  opts: {
    id: string;
    tier: EdgeVaultTier;
    streamKey?: string;
    generation?: number;
    plaintext: Buffer;
    contentType?: string;
    pinned?: boolean;
  },
) {
  const client = new EdgeVaultClient(transport);
  const { manifest, ciphertext } = encryptEdgeVaultPayload(keyring.masterKey, {
    id: opts.id,
    tier: opts.tier,
    streamKey: opts.streamKey,
    generation: opts.generation ?? Math.floor(Date.now() / 1000),
    plaintext: opts.plaintext,
    contentType: opts.contentType || 'application/octet-stream',
    pinned: opts.pinned,
    signingPrivateKeyPem: keyring.signingPrivateKeyPem,
  });
  const committed = await client.pushEncryptedStream(manifest, ciphertext);
  return { manifest, committed };
}

export async function pullDecryptedBundleFromVault(
  transport: VaultTransportFn,
  keyring: HubVaultKeyring,
  id: string,
) {
  const client = new EdgeVaultClient(transport);
  return client.pullDecryptedObject(keyring.masterKey, id);
}

export async function casWitnessOnVault(
  transport: VaultTransportFn,
  keyring: HubVaultKeyring,
  opts: { expectedEpoch: number; epoch: number; holder: string; termUnix?: number; payload?: string },
) {
  const client = new EdgeVaultClient(transport);
  const termUnix = opts.termUnix ?? Math.floor(Date.now() / 1000) + 60;
  const payloadHash = createHash('sha256').update(String(opts.payload || `${opts.holder}:${opts.epoch}`), 'utf8').digest('hex');
  const witness = {
    epoch: opts.epoch,
    holder: opts.holder,
    termUnix,
    payloadHash,
    signatureHex: '',
  };
  witness.signatureHex = signWitnessRecord(witness, keyring.signingPrivateKeyPem);
  return client.acquireWitnessLease(opts.expectedEpoch, witness);
}
