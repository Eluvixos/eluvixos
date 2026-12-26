import crypto from 'crypto';
import path from 'node:path';
import util from 'node:util';
import { z } from 'zod';
import { DesiredStateSchema, type DesiredState } from '@eluvixos/lib/schemas';
import { getSession } from './auth';
import { assertActionPermitted, assertInteractiveSession } from './auth-guard';
import { redactDesiredStateSecrets } from './redact-secrets';

const BACKUP_MAGIC = Buffer.from('AXB1'); // Axonwall Encrypted Backup Version 1 (PBKDF2 100k)
const BACKUP_MAGIC_V2 = Buffer.from('AXB2'); // Version 2 (PBKDF2 600k, current OWASP guidance)
const PBKDF2_ITERATIONS_V1 = 100000;
const PBKDF2_ITERATIONS = 600000;
const pbkdf2Async = util.promisify(crypto.pbkdf2);

export function sanitizeBackupId(rawId: unknown): string {
  const base = typeof rawId === 'string' ? path.posix.basename(rawId.replace(/\\/g, '/')).trim() : '';
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '');
  return cleaned || 'axonwall-backup';
}

export const BackupMetadataSchema = z.object({
  id: z.string().min(1).transform(sanitizeBackupId).default('axonwall-backup'),
  timestamp: z.string().default(''),
  version: z.number().int().default(1),
  hostname: z.string().default('axonwall'),
  rulesCount: z.number().int().nonnegative().default(0),
  interfacesCount: z.number().int().nonnegative().default(0),
  encrypted: z.boolean().default(true),
});

export interface BackupMetadata {
  id: string;
  timestamp: string;
  version: number;
  hostname: string;
  rulesCount: number;
  interfacesCount: number;
  encrypted: boolean;
}

/**
 * Creates an enterprise-grade AES-256-GCM encrypted backup archive of the firewall configuration.
 */
export async function createEncryptedBackup(
  state: DesiredState,
  passphrase: string
): Promise<{ id: string; buffer: Buffer; metadata: BackupMetadata }> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');

  // Hunt S1B-9: match the 12-char password policy — the archive
  // protects the full DesiredState including secrets. Restore is
  // deliberately NOT raised: existing archives with 8-11 char
  // passphrases must remain restorable.
  if (!passphrase || passphrase.length < 12) {
    throw new Error('Passphrase must be at least 12 characters long for AES-256-GCM encryption');
  }

  const backupId = `axonwall-backup-${new Date().toISOString().replace(/[:.]/g, '-')}`;
  const metadata: BackupMetadata = {
    id: backupId,
    timestamp: new Date().toISOString(),
    version: state.version,
    hostname: state.system.hostname,
    rulesCount: state.rules.length,
    interfacesCount: state.interfaces.length,
    encrypted: true,
  };

  const payload = JSON.stringify({ metadata, state }, null, 2);

  // Derive 256-bit key from passphrase using PBKDF2 with 600,000
  // iterations (audit B-16; version 1 backups used 100,000, see the
  // magic-based dispatch in restoreEncryptedBackup).
  const salt = crypto.randomBytes(16);
  const key = await pbkdf2Async(passphrase, salt, PBKDF2_ITERATIONS, 32, 'sha256');
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  // File Layout: [MAGIC: 4B][SALT: 16B][IV: 12B][TAG: 16B][CIPHERTEXT: N B]
  const buffer = Buffer.concat([BACKUP_MAGIC_V2, salt, iv, tag, encrypted]);

  return { id: backupId, buffer, metadata };
}

/**
 * Decrypts and verifies an AES-256-GCM encrypted backup archive.
 */
export async function restoreEncryptedBackup(
  buffer: Buffer,
  passphrase: string
): Promise<{
  metadata: BackupMetadata;
  state: DesiredState;
  wasV1?: boolean;
  reencryptedBuffer?: Buffer;
  reencryptedBackupId?: string;
  /**
   * Audit 2026-12-14 L-29: set on every v1 restore. The stored v1
   * copy is still the weak 100k-PBKDF2 archive until the operator
   * saves the returned v2 archive and deletes the v1 copy; clients
   * surface this flag as a persistent warning until then.
   */
  legacyV1Warning?: boolean;
}> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');

  if (buffer.length < 48) {
    throw new Error('Invalid backup file: file truncated or too small');
  }
  if (buffer.length > 10 * 1024 * 1024) {
    throw new Error('Backup file exceeds maximum allowed size (10 MB)');
  }

  const magic = buffer.subarray(0, 4);
  const isV1 = magic.equals(BACKUP_MAGIC);
  let iterations: number;
  if (magic.equals(BACKUP_MAGIC_V2)) {
    iterations = PBKDF2_ITERATIONS;
  } else if (isV1) {
    iterations = PBKDF2_ITERATIONS_V1;
  } else {
    throw new Error('Invalid backup header: unrecognized magic bytes. Expected AXB1 or AXB2.');
  }

  const salt = buffer.subarray(4, 20);
  const iv = buffer.subarray(20, 32);
  const tag = buffer.subarray(32, 48);
  const ciphertext = buffer.subarray(48);

  const key = await pbkdf2Async(passphrase, salt, iterations, 32, 'sha256');

  let validatedState: DesiredState;
  let safeMetadata: BackupMetadata;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(decrypted.toString('utf8'));
    validatedState = DesiredStateSchema.parse(parsed.state);
    const parsedMeta = BackupMetadataSchema.safeParse(
      parsed && typeof parsed.metadata === 'object' && parsed.metadata !== null ? parsed.metadata : {}
    );
    safeMetadata = parsedMeta.success
      ? parsedMeta.data
      : {
          id: 'axonwall-backup',
          timestamp: new Date().toISOString(),
          version: validatedState.version,
          hostname: validatedState.system.hostname,
          rulesCount: validatedState.rules.length,
          interfacesCount: validatedState.interfaces.length,
          encrypted: true,
        };
  } catch (err: any) {
    if (err?.name === 'ZodError') {
      throw new Error(`Corrupted backup archive: state failed schema validation (${err.message})`);
    }
    throw new Error('Decryption failed: incorrect passphrase or corrupted backup archive');
  }

  if (isV1) {
    // Audit A8 (#196) / audit 2026-12-14 L-29: v1 archives still
    // derive their key with only 100k PBKDF2 iterations (v2 uses
    // 600k). A v1 restore with a <8-char passphrase is REFUSED
    // outright — re-encrypting under a weak passphrase would return
    // a v2 archive that is no stronger than the v1 it replaces, and
    // silently applying the weak archive leaves it in use. The
    // operator must re-export from a v2 backup created with a
    // strong (≥8-char) passphrase instead. This check runs outside
    // the decryption try/catch so a short legacy passphrase never
    // reports as "Decryption failed".
    console.warn(
      '[backup] Restoring a v1 (AXB1) backup — 100k PBKDF2 iterations are deprecated.'
    );
    if (passphrase.length < 8) {
      throw new Error(
        'Legacy v1 backup passphrase is shorter than 8 characters; restore refused. Create a new v2 backup with a passphrase of at least 12 characters and restore that instead.'
      );
    }
    if (passphrase.length < 12) {
      // Hunt S1B-9: an 8-11 char legacy passphrase still restores, but
      // re-encryption now requires 12+ — return the state with the
      // legacy warning and no re-encrypted copy rather than failing
      // the restore or minting a weak v2 archive.
      console.warn(
        '[backup] v1 passphrase is under 12 characters; skipping re-encryption. Export a fresh backup with a 12+ character passphrase.'
      );
      return {
        metadata: safeMetadata,
        state: validatedState,
        wasV1: true,
        legacyV1Warning: true,
      };
    }
    const reencrypted = await createEncryptedBackup(validatedState, passphrase);
    return {
      metadata: safeMetadata,
      state: validatedState,
      wasV1: true,
      reencryptedBuffer: reencrypted.buffer,
      reencryptedBackupId: sanitizeBackupId(reencrypted.id),
      legacyV1Warning: true,
    };
  }

  return {
    metadata: safeMetadata,
    state: validatedState,
  };
}

/**
 * Formats a clean human-readable GitOps YAML snapshot for automated version control.
 */
export function generateGitOpsSnapshot(state: DesiredState): { filename: string; content: string } {
  const timestamp = new Date().toISOString();
  // Audit D1: redact a clone before serializing — the snapshot is
  // config-only; a rollback cannot restore secrets from it.
  const redacted = redactDesiredStateSecrets(state);
  const content = `# EluvixOS GitOps Firewall State Snapshot
# Generated: ${timestamp}
# Hostname: ${state.system.hostname}.${state.system.domain}
# Version: ${state.version}
# NOTE: secrets are redacted (Audit D1) — this snapshot is config-only
# and cannot restore credentials on rollback.

${JSON.stringify(redacted, null, 2)}
`;
  return {
    filename: `axonwall-state-${state.system.hostname}.json`,
    content,
  };
}
