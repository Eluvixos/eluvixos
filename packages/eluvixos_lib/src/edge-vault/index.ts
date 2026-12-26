import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  randomBytes,
  sign,
  verify,
} from 'node:crypto';

export const EDGE_VAULT_TIERS = [
  'control-plane',
  'audit-ledger',
  'golden-artifacts',
  'vm-deltas',
  'ha-witness',
] as const;

export type EdgeVaultTier = (typeof EDGE_VAULT_TIERS)[number];

export interface EdgeVaultObjectManifest {
  id: string;
  tier: EdgeVaultTier;
  streamKey?: string;
  generation: number;
  sizeBytes: number;
  ciphertextSha256: string;
  encryption: 'aes-256-gcm' | 'none+sha256';
  nonceHex?: string;
  signatureHex?: string;
  contentType?: string;
  pinned?: boolean;
}

export interface EdgeVaultWitnessPayload {
  epoch: number;
  holder: string;
  termUnix: number;
  payloadHash: string;
  signatureHex?: string;
}

export function deriveEdgeVaultSubkey(masterKey: Buffer, objectId: string, nonce: Buffer): Buffer {
  if (masterKey.length !== 32) {
    throw new Error('Edge Vault master key must be exactly 32 bytes');
  }
  const info = Buffer.from(`axonwall-edge-vault-key-v1|${objectId}`, 'utf8');
  return Buffer.from(hkdfSync('sha256', masterKey, nonce, info, 32));
}

export function buildEdgeVaultAAD(meta: {
  tier: string;
  id: string;
  streamKey?: string;
  generation: number;
}): Buffer {
  return Buffer.from(
    `axonwall-edge-vault-v1|${meta.tier}|${meta.id}|${meta.streamKey || ''}|${meta.generation}`,
    'utf8',
  );
}

export function canonicalVaultManifestMessage(meta: EdgeVaultObjectManifest): Buffer {
  return Buffer.from(
    [
      meta.tier,
      meta.id,
      meta.streamKey || '',
      String(meta.generation),
      String(meta.sizeBytes),
      meta.ciphertextSha256.toLowerCase(),
      meta.encryption.toLowerCase(),
      (meta.nonceHex || '').toLowerCase(),
    ].join('|'),
    'utf8',
  );
}

export function canonicalWitnessMessage(w: EdgeVaultWitnessPayload): Buffer {
  return Buffer.from(
    ['ha-witness', String(w.epoch), w.holder, String(w.termUnix), w.payloadHash.toLowerCase()].join('|'),
    'utf8',
  );
}

export function encryptEdgeVaultPayload(
  masterKey: Buffer,
  opts: {
    id: string;
    tier: EdgeVaultTier;
    streamKey?: string;
    generation: number;
    plaintext: Buffer;
    contentType?: string;
    pinned?: boolean;
    nonce?: Buffer;
    signingPrivateKeyPem?: string;
  },
): { manifest: EdgeVaultObjectManifest; ciphertext: Buffer } {
  const nonce = opts.nonce ?? randomBytes(12);
  if (nonce.length !== 12) {
    throw new Error('AES-256-GCM nonce must be 12 bytes');
  }
  const subkey = deriveEdgeVaultSubkey(masterKey, opts.id, nonce);
  const cipher = createCipheriv('aes-256-gcm', subkey, nonce);
  cipher.setAAD(buildEdgeVaultAAD(opts));
  const ct = Buffer.concat([cipher.update(opts.plaintext), cipher.final(), cipher.getAuthTag()]);
  const sha = createHash('sha256').update(ct).digest('hex');

  const manifest: EdgeVaultObjectManifest = {
    id: opts.id,
    tier: opts.tier,
    ...(opts.streamKey ? { streamKey: opts.streamKey } : {}),
    generation: opts.generation,
    sizeBytes: ct.length,
    ciphertextSha256: sha,
    encryption: 'aes-256-gcm',
    nonceHex: nonce.toString('hex'),
    ...(opts.contentType ? { contentType: opts.contentType } : {}),
    ...(opts.pinned ? { pinned: true } : {}),
  };
  if (opts.signingPrivateKeyPem) {
    manifest.signatureHex = signEdgeVaultManifest(manifest, opts.signingPrivateKeyPem);
  }
  return { manifest, ciphertext: ct };
}

export function decryptEdgeVaultPayload(
  masterKey: Buffer,
  manifest: EdgeVaultObjectManifest,
  ciphertext: Buffer,
): Buffer {
  const gotSha = createHash('sha256').update(ciphertext).digest('hex');
  if (gotSha.toLowerCase() !== manifest.ciphertextSha256.toLowerCase()) {
    throw new Error(`Ciphertext SHA-256 mismatch for ${manifest.id}`);
  }
  if (manifest.encryption === 'none+sha256') {
    return ciphertext;
  }
  if (!manifest.nonceHex) {
    throw new Error(`Missing nonceHex for encrypted object ${manifest.id}`);
  }
  const nonce = Buffer.from(manifest.nonceHex, 'hex');
  if (nonce.length !== 12 || ciphertext.length < 16) {
    throw new Error(`Invalid nonce or truncated ciphertext for ${manifest.id}`);
  }
  const subkey = deriveEdgeVaultSubkey(masterKey, manifest.id, nonce);
  const tag = ciphertext.subarray(ciphertext.length - 16);
  const body = ciphertext.subarray(0, ciphertext.length - 16);
  const decipher = createDecipheriv('aes-256-gcm', subkey, nonce);
  decipher.setAAD(buildEdgeVaultAAD(manifest));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

export function signEdgeVaultManifest(meta: EdgeVaultObjectManifest, privateKeyPem: string): string {
  const key = createPrivateKey(privateKeyPem);
  return sign(null, canonicalVaultManifestMessage(meta), key).toString('hex');
}

export function verifyEdgeVaultManifest(meta: EdgeVaultObjectManifest, publicKeyPem: string): boolean {
  if (!meta.signatureHex) return false;
  const key = createPublicKey(publicKeyPem);
  return verify(null, canonicalVaultManifestMessage(meta), key, Buffer.from(meta.signatureHex, 'hex'));
}

export function signWitnessRecord(w: EdgeVaultWitnessPayload, privateKeyPem: string): string {
  const key = createPrivateKey(privateKeyPem);
  return sign(null, canonicalWitnessMessage(w), key).toString('hex');
}

export function rawEd25519PublicKeyHex(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' }) as Buffer;
  return der.subarray(der.length - 32).toString('hex');
}

export type VaultTransportFn = (
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
) => Promise<{ status: number; body: any }>;

export class EdgeVaultClient {
  constructor(private readonly transport: VaultTransportFn, private readonly chunkBytes = 256 * 1024) {}

  async status() {
    return this.transport('GET', '/api/v1/vault/status');
  }

  async setPolicy(policy: Record<string, unknown>) {
    return this.transport('PUT', '/api/v1/vault/policy', policy);
  }

  async listObjects(tier?: string, streamKey?: string) {
    const qs = new URLSearchParams();
    if (tier) qs.set('tier', tier);
    if (streamKey) qs.set('streamKey', streamKey);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.transport('GET', `/api/v1/vault/objects${suffix}`);
  }

  async pushEncryptedStream(manifest: EdgeVaultObjectManifest, ciphertext: Buffer) {
    const init = await this.transport('POST', '/api/v1/vault/upload/init', {
      id: manifest.id,
      tier: manifest.tier,
      streamKey: manifest.streamKey,
      generation: manifest.generation,
      totalBytes: manifest.sizeBytes,
      ciphertextSha256: manifest.ciphertextSha256,
      encryption: manifest.encryption,
      nonceHex: manifest.nonceHex,
      signatureHex: manifest.signatureHex,
      contentType: manifest.contentType,
      pinned: manifest.pinned,
    });
    if (init.status < 200 || init.status >= 300 || !init.body?.uploadId) {
      throw new Error(`vault upload/init failed (${init.status}): ${JSON.stringify(init.body)}`);
    }
    const uploadId = String(init.body.uploadId);
    try {
      for (let off = 0; off < ciphertext.length; off += this.chunkBytes) {
        const slice = ciphertext.subarray(off, Math.min(off + this.chunkBytes, ciphertext.length));
        const cr = await this.transport('PUT', '/api/v1/vault/upload/chunk', {
          uploadId,
          offset: off,
          dataBase64: slice.toString('base64'),
        });
        if (cr.status < 200 || cr.status >= 300) {
          throw new Error(`vault upload/chunk failed (${cr.status}): ${JSON.stringify(cr.body)}`);
        }
      }
      const done = await this.transport('POST', '/api/v1/vault/upload/complete', {
        uploadId,
        signatureHex: manifest.signatureHex,
      });
      if (done.status < 200 || done.status >= 300) {
        throw new Error(`vault upload/complete failed (${done.status}): ${JSON.stringify(done.body)}`);
      }
      return done.body;
    } catch (err) {
      await this.transport('POST', '/api/v1/vault/upload/abort', { uploadId }).catch(() => {});
      throw err;
    }
  }

  async pullDecryptedObject(masterKey: Buffer, id: string): Promise<{ manifest: EdgeVaultObjectManifest; plaintext: Buffer }> {
    const chunks: Buffer[] = [];
    let offset = 0;
    let manifest: EdgeVaultObjectManifest | null = null;
    while (true) {
      const res = await this.transport(
        'GET',
        `/api/v1/vault/objects/chunk?id=${encodeURIComponent(id)}&offset=${offset}&length=${this.chunkBytes}`,
      );
      if (res.status < 200 || res.status >= 300) {
        throw new Error(`vault object chunk read failed (${res.status}): ${JSON.stringify(res.body)}`);
      }
      const b = res.body;
      if (!manifest) {
        manifest = {
          id: b.id,
          tier: b.tier,
          streamKey: b.streamKey,
          generation: Number(b.generation || 0),
          sizeBytes: Number(b.totalBytes || 0),
          ciphertextSha256: b.ciphertextSha256,
          encryption: b.encryption,
          nonceHex: b.nonceHex,
          signatureHex: b.signatureHex,
        };
      }
      const buf = Buffer.from(String(b.dataBase64 || ''), 'base64');
      chunks.push(buf);
      offset += buf.length;
      if (b.eof || buf.length === 0) break;
    }
    const ct = Buffer.concat(chunks);
    const plaintext = decryptEdgeVaultPayload(masterKey, manifest!, ct);
    return { manifest: manifest!, plaintext };
  }

  async acquireWitnessLease(expectedEpoch: number, witness: EdgeVaultWitnessPayload) {
    return this.transport('POST', '/api/v1/vault/witness', { expectedEpoch, witness });
  }
}
