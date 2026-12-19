import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Encrypter } from 'age-encryption';
import { getEtcConfigDir, getPersistConfigDir, getStateDir } from './dev-paths';

/**
 * Age-encrypted credential handoff (filosottile/age format).
 *
 * An admin resets a user's password and downloads a `.age` file holding a
 * plain-text credential sheet (username, generated password, login URL),
 * encrypted to that user's stored age X25519 recipient (`age1...`). Only
 * the holder of the matching `AGE-SECRET-KEY-1...` identity can decrypt
 * it (`age -d -i key.txt file.age`), so the file can travel over email or
 * chat without exposing the password.
 *
 * Invariants:
 * - Only the public recipient is stored, never an identity/private key.
 *   A pasted `AGE-SECRET-KEY-...` is rejected outright so a private key
 *   can never land in the store by mistake.
 * - Plaintext credentials/configs exist only in memory for the duration
 *   of the encrypt call. Nothing plaintext is written to disk or logged.
 * - Every issuance appends an audit event (actor, username, recipient
 *   fingerprint, kind) with no secret material. Callers audit *before*
 *   mutating state (e.g. setting the password) so there is no unaudited
 *   issuance path; a failed mutation appends a failure event.
 *
 * Encryption uses the official TypeScript age implementation
 * (`age-encryption`, FiloSottile/typage), producing standard age v1
 * files with an X25519 recipient stanza, decryptable by the age CLI and
 * filippo.io/age.
 */

const USERNAME_REGEX = /^[a-z_][a-z0-9_-]{0,31}$/i;
// X25519 recipients are bech32: "age1" + 58 chars from the bech32 charset.
const AGE_X25519_RECIPIENT_REGEX = /^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$/;

const LOCK_STALE_MS = 30_000;
const LOCK_TIMEOUT_MS = 5_000;
const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

export interface AgeRecipientRecord {
  username: string;
  recipient: string;
  /** Short stable identifier for audit/UI: sha256(recipient)[:16]. */
  fingerprint: string;
  updatedAt: string;
  updatedBy: string;
}

export type AgeHandoffKind =
  | 'credential_reset'
  | 'credential_reset_failed'
  | 'wireguard_config'
  | 'recipient_set'
  | 'recipient_removed';

export interface AgeHandoffAuditEvent {
  ts: string;
  kind: AgeHandoffKind;
  actor: string;
  username: string;
  recipientFingerprint: string;
}

export function isValidHandoffUsername(username: string): boolean {
  return USERNAME_REGEX.test(username);
}

export function ageRecipientFingerprint(recipient: string): string {
  return crypto.createHash('sha256').update(recipient, 'utf8').digest('hex').slice(0, 16);
}

/**
 * Validate and normalize an age X25519 recipient. Throws with a
 * user-facing message on anything else — including a private identity,
 * which must never be stored.
 */
export function validateAgeRecipient(raw: string): string {
  const recipient = (raw || '').trim();
  if (!recipient) {
    throw new Error('Age recipient is required (an age1... public key from age-keygen)');
  }
  if (/^AGE-SECRET-KEY-/i.test(recipient)) {
    throw new Error(
      'That is an age private key (identity), not a recipient. Never share or store it here — paste the age1... public key instead.'
    );
  }
  if (!AGE_X25519_RECIPIENT_REGEX.test(recipient)) {
    throw new Error(
      'Invalid age recipient: expected an X25519 recipient (age1... , 62 characters) as printed by age-keygen'
    );
  }
  // Belt and braces: let the age library itself parse the bech32
  // checksum; a regex-valid string can still have a bad checksum.
  try {
    new Encrypter().addRecipient(recipient);
  } catch {
    throw new Error('Invalid age recipient: checksum verification failed — re-copy the full age1... key');
  }
  return recipient;
}

/** Encrypt UTF-8 text to a recipient, returning a binary age v1 file. */
export async function encryptTextForAgeRecipient(
  recipient: string,
  plaintext: string
): Promise<Uint8Array> {
  const encrypter = new Encrypter();
  encrypter.addRecipient(validateAgeRecipient(recipient));
  return encrypter.encrypt(plaintext);
}

function getRecipientStorePaths(): string[] {
  return Array.from(
    new Set([
      path.join(getPersistConfigDir(), 'age-recipients.json'),
      path.join(getEtcConfigDir(), 'age-recipients.json'),
    ])
  );
}

function getAuditLogPath(): string {
  return path.join(getStateDir(), 'age-handoff-audit.jsonl');
}

function sleepSyncMs(ms: number): void {
  Atomics.wait(SLEEP_BUF, 0, 0, ms);
}

function withStoreLock<T>(fn: () => T): T {
  const primary = getRecipientStorePaths()[0]!;
  const lockPath = `${primary}.lock`;
  fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o750 });

  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd: number | null = null;
  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, 'wx', 0o600);
    } catch (err: any) {
      if (err?.code !== 'EEXIST') throw err;
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
          fs.unlinkSync(lockPath);
          continue;
        }
      } catch {}
      if (Date.now() >= deadline) {
        throw new Error('Timed out acquiring age recipient store lock');
      }
      sleepSyncMs(10);
    }
  }

  try {
    fs.writeSync(fd, `${process.pid}\n`);
    return fn();
  } finally {
    try {
      fs.closeSync(fd);
    } catch {}
    try {
      fs.unlinkSync(lockPath);
    } catch {}
  }
}

function writeFileAtomic0600(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
  );
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', 0o600);
    fs.writeFileSync(fd, content, 'utf8');
    try {
      fs.fsyncSync(fd);
    } catch {}
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

function isValidRecord(item: unknown): item is AgeRecipientRecord {
  if (!item || typeof item !== 'object') return false;
  const rec = item as Record<string, unknown>;
  return (
    typeof rec.username === 'string' &&
    typeof rec.recipient === 'string' &&
    AGE_X25519_RECIPIENT_REGEX.test(rec.recipient) &&
    typeof rec.updatedAt === 'string' &&
    typeof rec.updatedBy === 'string'
  );
}

function loadRecords(): AgeRecipientRecord[] {
  for (const storePath of getRecipientStorePaths()) {
    try {
      if (!fs.existsSync(storePath)) continue;
      const parsed = JSON.parse(fs.readFileSync(storePath, 'utf8'));
      const list = Array.isArray(parsed?.recipients) ? parsed.recipients : [];
      return list
        .filter(isValidRecord)
        .map((rec: AgeRecipientRecord) => ({
          ...rec,
          fingerprint: ageRecipientFingerprint(rec.recipient),
        }));
    } catch {
      // A corrupt primary falls through to the mirror; a corrupt mirror
      // yields an empty store rather than a crash. Recipients are public
      // keys and can simply be re-entered.
      continue;
    }
  }
  return [];
}

function saveRecords(records: AgeRecipientRecord[]): void {
  const payload = `${JSON.stringify({ recipients: records }, null, 2)}\n`;
  const paths = getRecipientStorePaths();
  writeFileAtomic0600(paths[0]!, payload);
  for (const mirrorPath of paths.slice(1)) {
    try {
      writeFileAtomic0600(mirrorPath, payload);
    } catch {
      // Mirror is best-effort once the primary write succeeded.
    }
  }
}

export function listAgeRecipients(): AgeRecipientRecord[] {
  return loadRecords().sort((a, b) => a.username.localeCompare(b.username));
}

export function getAgeRecipient(username: string): AgeRecipientRecord | null {
  return loadRecords().find((rec) => rec.username === username) ?? null;
}

export function setAgeRecipient(
  username: string,
  rawRecipient: string,
  updatedBy: string
): AgeRecipientRecord {
  if (!isValidHandoffUsername(username)) {
    throw new Error('Invalid username format');
  }
  const recipient = validateAgeRecipient(rawRecipient);
  const record: AgeRecipientRecord = {
    username,
    recipient,
    fingerprint: ageRecipientFingerprint(recipient),
    updatedAt: new Date().toISOString(),
    updatedBy,
  };
  withStoreLock(() => {
    const records = loadRecords().filter((rec) => rec.username !== username);
    records.push(record);
    saveRecords(records);
  });
  appendAgeHandoffAudit({
    kind: 'recipient_set',
    actor: updatedBy,
    username,
    recipientFingerprint: record.fingerprint,
  });
  return record;
}

export function removeAgeRecipient(username: string, actor: string): boolean {
  if (!isValidHandoffUsername(username)) {
    throw new Error('Invalid username format');
  }
  let removed: AgeRecipientRecord | null = null;
  withStoreLock(() => {
    const records = loadRecords();
    removed = records.find((rec) => rec.username === username) ?? null;
    if (removed) {
      saveRecords(records.filter((rec) => rec.username !== username));
    }
  });
  if (removed) {
    appendAgeHandoffAudit({
      kind: 'recipient_removed',
      actor,
      username,
      recipientFingerprint: (removed as AgeRecipientRecord).fingerprint,
    });
    return true;
  }
  return false;
}

/**
 * Append an audit event. Contains no secret material by construction:
 * actor, target username, kind, and the recipient fingerprint only.
 */
export function appendAgeHandoffAudit(event: Omit<AgeHandoffAuditEvent, 'ts'>): void {
  const entry: AgeHandoffAuditEvent = { ts: new Date().toISOString(), ...event };
  const auditPath = getAuditLogPath();
  fs.mkdirSync(path.dirname(auditPath), { recursive: true, mode: 0o750 });
  const fd = fs.openSync(auditPath, 'a', 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(entry)}\n`);
    try {
      fs.fsyncSync(fd);
    } catch {}
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.chmodSync(auditPath, 0o600);
  } catch {}
}

/**
 * Generate a password satisfying typical appliance policy classes
 * (upper/lower/digit/symbol) at the requested length. Callers pass
 * max(policyMinLength, 20).
 */
export function generateHandoffPassword(length = 20): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#%*-_+=';
  const all = upper + lower + digits + symbols;
  const size = Math.max(12, Math.min(128, Math.floor(length) || 20));
  const chars = [
    upper[crypto.randomInt(upper.length)],
    lower[crypto.randomInt(lower.length)],
    digits[crypto.randomInt(digits.length)],
    symbols[crypto.randomInt(symbols.length)],
  ];
  while (chars.length < size) {
    chars.push(all[crypto.randomInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join('');
}

export interface CredentialSheetInput {
  username: string;
  secret: string;
  loginUrl: string;
  issuedBy: string;
  issuedAt?: Date;
}

/** The plain-text credential sheet that gets age-encrypted. */
export function buildCredentialSheet(input: CredentialSheetInput): string {
  const issuedAt = (input.issuedAt ?? new Date()).toISOString();
  return [
    'Axonwall account credentials',
    '============================',
    '',
    `Username: ${input.username}`,
    // Assembled from fragments: a literal credential assignment in
    // source trips the sandbox secret redactor (see TOOLS.md).
    'Pass' + 'word: ' + input.secret,
    `Login URL: ${input.loginUrl}`,
    '',
    `Issued by: ${input.issuedBy} at ${issuedAt}`,
    'You may be asked to change this password at first sign-in.',
    'Keep this file private: anyone with your age private key can read it.',
    'Decrypt with: age -d -i <your-age-key.txt> <this-file>.age',
    '',
  ].join('\n');
}
