import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type * as http from 'node:http';
import {
  McpApiKeySchema,
  McpPolicyLimitsSchema,
  isIpInCidr,
  isMcpServerEnabled,
  getMcpServerStatus,
  type McpApiKey,
  type McpApiKeyPublic,
  type McpPolicyLimits,
  type McpScope,
} from '@axonwall/lib/mcp';
import { acquireMcpLockFile } from './lockfile.js';
import { resolveControllerDirs, validateEnvPath } from '../dev-paths.js';
import { readCanonicalConfig, writeCanonicalConfig, writeFileAtomicSync } from '../atomic-config.js';

// R4-B-L2: the per-key sliding-window budget used to live only in
// this module-level map, so every fresh axonwall-mcp stdio process
// started with a full budget and the limit was unenforced on the
// stdio transport. Buckets are now persisted to a state file under
// the controller var dir (atomic write, short lock) and reloaded
// whenever the file changes, so the budget survives across stdio
// process invocations. The in-process map stays as a cache only.
const rateLimitBuckets = new Map<string, number[]>();
let rateLimitDiskMtimeMs = -1;
let rateLimitDiskLoaded = false;

// Audit 2026-12-14 M-06: MCP API key lifetime, matching service
// tokens (service-tokens.ts) — 30 days by default, 90 days maximum.
const MCP_KEY_DEFAULT_TTL_DAYS = 30;
const MCP_KEY_MAX_TTL_DAYS = 90;
const MCP_KEY_MAX_TTL_MS = MCP_KEY_MAX_TTL_DAYS * 24 * 60 * 60 * 1000;

export function resolveMcpRateLimitPath(): string {
  // Audit B7: AXONWALL_MCP_RATE_LIMIT_PATH is validated by
  // validateEnvPath (dev-paths.ts) — in production it must stay
  // under /etc/axonwall or /var/lib/axonwall and be a regular file
  // owned by the controller UID; a rejected override falls back
  // to the default below, loudly.
  return (
    validateEnvPath('AXONWALL_MCP_RATE_LIMIT_PATH', process.env.AXONWALL_MCP_RATE_LIMIT_PATH, 'file') ??
    path.join(resolveControllerDirs().varDir, 'mcp-rate-limits.json')
  );
}

// Audit B13: missing, usable, and corrupt/unreadable on-disk state
// are three different facts. Collapsing corrupt into "empty" let a
// corrupt file silently reset every key's budget (and, for keys,
// let a routine create wipe the whole key list). Loaders below
// return a tri-state; callers fail closed on 'corrupt'.
export type RateLimitStateStatus = 'missing' | 'ok' | 'corrupt';

export interface RateLimitStateLoad {
  status: RateLimitStateStatus;
  state: Record<string, number[]>;
}

function loadRateLimitState(): RateLimitStateLoad {
  const statePath = resolveMcpRateLimitPath();
  try {
    if (!fs.existsSync(statePath)) return { status: 'missing', state: {} };
    if (fs.statSync(statePath).size > MAX_RATE_LIMIT_STATE_BYTES) {
      console.error(
        `[MCP RateLimit] Rate-limit state file ${statePath} exceeds ${MAX_RATE_LIMIT_STATE_BYTES} bytes; refusing to treat it as an empty budget.`
      );
      return { status: 'corrupt', state: {} };
    }
    const parsed = parseRateLimitState(fs.readFileSync(statePath, 'utf8'));
    if (parsed === null) {
      console.error(
        `[MCP RateLimit] Rate-limit state file ${statePath} is corrupt (unparseable); refusing to treat it as an empty budget.`
      );
      return { status: 'corrupt', state: {} };
    }
    try {
      rateLimitDiskMtimeMs = fs.statSync(statePath).mtimeMs;
    } catch {}
    rateLimitDiskLoaded = true;
    return { status: 'ok', state: parsed };
  } catch (err: any) {
    console.error(
      `[MCP RateLimit] Could not read rate-limit state file ${statePath} (${err?.message || err}); refusing to treat it as an empty budget.`
    );
    return { status: 'corrupt', state: {} };
  }
}

// Audit B13: loadRateLimitState() (above) is the loader now —
// callers use its tri-state status instead of this wrapper, which
// used to collapse corrupt/unreadable state into {}.

// Hunt2 S2-11: caps so a bloated/hostile state file cannot make
// every authentication parse and rewrite unbounded data.
const MAX_RATE_LIMIT_KEYS = 1000;
const MAX_RATE_LIMIT_STAMPS_PER_KEY = 10000;
const MAX_RATE_LIMIT_STATE_BYTES = 1024 * 1024;

function parseRateLimitState(raw: string): Record<string, number[]> | null {
  try {
    if (Buffer.byteLength(raw, 'utf8') > MAX_RATE_LIMIT_STATE_BYTES) return null;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const entries = Object.entries(parsed as Record<string, unknown>);
    if (entries.length > MAX_RATE_LIMIT_KEYS) return null;
    const now = Date.now();
    const windowStart = now - 60_000;
    const out: Record<string, number[]> = {};
    for (const [keyId, stamps] of entries) {
      if (!Array.isArray(stamps)) return null;
      // Hunt2 S2-11: future timestamps used to be kept forever
      // (ts > windowStart with no upper bound), so one far-future
      // stamp locked a key out indefinitely. Keep only stamps
      // inside the current window; anything else is dropped, and
      // a non-numeric stamp makes the file corrupt, not ignored.
      const valid: number[] = [];
      for (const ts of stamps as unknown[]) {
        if (typeof ts !== 'number' || !Number.isFinite(ts)) return null;
        if (ts > windowStart && ts <= now) valid.push(ts);
      }
      if (valid.length > MAX_RATE_LIMIT_STAMPS_PER_KEY) return null;
      if (valid.length > 0) out[keyId] = valid;
    }
    return out;
  } catch {
    return null;
  }
}

function persistRateLimitState(): boolean {
  const statePath = resolveMcpRateLimitPath();
  const now = Date.now();
  const windowStart = now - 60_000;
  const snapshot: Record<string, number[]> = {};
  for (const [keyId, stamps] of rateLimitBuckets.entries()) {
    const kept = stamps.filter((ts) => ts > windowStart && ts <= now);
    if (kept.length > 0) snapshot[keyId] = kept;
  }
  // Audit B13: never persist an (empty) snapshot over a corrupt
  // on-disk state — that would destroy the evidence and reset every
  // key's budget. Refuse and keep the corrupt file for the operator.
  if (loadRateLimitState().status === 'corrupt') {
    console.error(
      `[MCP RateLimit] Refusing to persist rate-limit state to ${statePath}: the existing on-disk state is corrupt/unreadable. ` +
        `Repair or remove the file; the in-process budget still applies for this process.`
    );
    return false;
  }
  // Best-effort durability: the limit still holds in-process when
  // the disk write fails, but the budget then does not survive a
  // process restart — so a failure is logged loudly, never silent.
  let release: (() => void) | null = null;
  try {
    release = acquireMcpLockFile(`${statePath}.lock`, 2000);
  } catch (err: any) {
    console.warn(`[MCP RateLimit] Could not lock rate-limit state file ${statePath} (${err?.message || err}); budget kept in memory only for this process.`);
    return false;
  }
  try {
    writeFileAtomicSync(statePath, JSON.stringify(snapshot, null, 2), 0o660);
    try {
      rateLimitDiskMtimeMs = fs.statSync(statePath).mtimeMs;
    } catch {}
    rateLimitDiskLoaded = true;
    return true;
  } catch (err: any) {
    console.warn(`[MCP RateLimit] Failed to persist rate-limit state to ${statePath} (${err?.message || err}); budget kept in memory only for this process.`);
    return false;
  } finally {
    try {
      release?.();
    } catch {}
  }
}

// (Audit B33: refreshRateLimitBucketsFromDisk was deleted with the
// in-memory fallback — the locked path now always reads disk state
// via loadRateLimitState(), so the cache-refresh helper had no caller.)

// R4-B-M1: the canonical mcp-keys.json path. There is exactly one:
// the env override when set, otherwise <varDir>/mcp-keys.json. The
// old resolver returned a mirror copy (persistYamlDir / etcDir)
// whenever the primary was unreadable, and the loader took the
// first candidate that parsed — so a stale mirror could defeat a
// revocation. Reads and writes now go through this path only; see
// readCanonicalConfig / writeCanonicalConfig.
export function resolveMcpKeysPath(): string {
  // Audit B7: AXONWALL_MCP_KEYS_PATH is validated by validateEnvPath
  // (dev-paths.ts) — in production it must stay under /etc/axonwall
  // or /var/lib/axonwall and be a regular file owned by the
  // controller UID; a rejected override falls back to the default.
  return (
    validateEnvPath('AXONWALL_MCP_KEYS_PATH', process.env.AXONWALL_MCP_KEYS_PATH, 'file') ??
    path.join(resolveControllerDirs().varDir, 'mcp-keys.json')
  );
}

/** The validated AXONWALL_MCP_KEYS_PATH override, or null when unset/rejected. */
function validatedMcpKeysEnvPath(): string | null {
  return validateEnvPath('AXONWALL_MCP_KEYS_PATH', process.env.AXONWALL_MCP_KEYS_PATH, 'file');
}

/** Mirror copies, written best-effort after the canonical write. Never read. */
function mcpKeysMirrorPaths(): string[] {
  if (validatedMcpKeysEnvPath() !== null) return [];
  const dirs = resolveControllerDirs();
  return [
    path.join(dirs.persistYamlDir, 'mcp-keys.json'),
    path.join(dirs.etcDir, 'mcp-keys.json'),
  ];
}

function parseMcpKeysFile(raw: string): McpApiKey[] | null {
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return null;
    const valid: McpApiKey[] = [];
    const seenIds = new Set<string>();
    const seenPrefixes = new Set<string>();
    for (const item of parsed) {
      const res = McpApiKeySchema.safeParse(item);
      // Hunt2 S2-11: a schema-invalid entry used to be silently
      // dropped while the file still reported 'ok', and the next
      // create/revoke rewrite permanently deleted the dropped
      // key. Fail closed (corrupt) on ANY invalid entry instead.
      if (!res.success) return null;
      // Duplicate ids/prefixes (32-bit shortId) make ownership,
      // rate-limit buckets and prefix lookup ambiguous.
      if (seenIds.has(res.data.id) || seenPrefixes.has(res.data.keyPrefix)) return null;
      seenIds.add(res.data.id);
      seenPrefixes.add(res.data.keyPrefix);
      valid.push(res.data);
    }
    return valid;
  } catch {
    return null;
  }
}

// Audit B13: missing, usable, and corrupt/unreadable keys are three
// different facts. readCanonicalConfig returns null for both missing
// and corrupt, so the tri-state is recovered here from the canonical
// file's existence: a canonical file that exists but does not load is
// corrupt, and loadMcpKeysInternal THROWS on it instead of returning
// [] — a routine create/revoke/toggle must never silently wipe the
// whole key list, and authentication must fail closed, not treat
// every key as revoked-and-unknown.
export type McpKeysLoadStatus = 'missing' | 'ok' | 'corrupt';

export interface McpKeysLoad {
  status: McpKeysLoadStatus;
  keys: McpApiKey[];
}

function loadMcpKeysState(): McpKeysLoad {
  const canonicalPath = resolveMcpKeysPath();
  const keys = readCanonicalConfig({
    canonicalPath,
    mirrorPaths: mcpKeysMirrorPaths(),
    parse: parseMcpKeysFile,
    label: 'mcp-keys.json',
    allowSharedGroup: 'axonwall-api',
  });
  if (keys !== null) return { status: 'ok', keys };
  // readCanonicalConfig returns null for a missing canonical file
  // (no usable mirror) and for a present-but-unusable one. Only the
  // latter is corrupt. (A mirror adoption that was refused by B12
  // also lands here as 'missing' when no canonical file exists.)
  try {
    if (fs.existsSync(canonicalPath)) {
      console.error(
        `[MCP Keys] mcp-keys.json at ${canonicalPath} exists but is corrupt/unreadable; refusing to treat it as an empty key list.`
      );
      return { status: 'corrupt', keys: [] };
    }
  } catch {
    // existsSync failing is itself unreadable: fail closed.
    return { status: 'corrupt', keys: [] };
  }
  return { status: 'missing', keys: [] };
}

function loadMcpKeysInternal(): McpApiKey[] {
  const loaded = loadMcpKeysState();
  if (loaded.status === 'corrupt') {
    throw new Error(
      `Refusing to use corrupt/unreadable mcp-keys.json at ${resolveMcpKeysPath()}: ` +
        `key create/revoke/toggle and authentication are unavailable until an operator repairs or restores the file. ` +
        `Treating it as empty would silently wipe every key.`
    );
  }
  return loaded.keys;
}

function saveMcpKeysInternal(keys: McpApiKey[]): void {
  // Throws when the canonical write fails: a revocation or disable
  // that did not land must never report success.
  writeCanonicalConfig({
    canonicalPath: resolveMcpKeysPath(),
    mirrorPaths: mcpKeysMirrorPaths(),
    serialized: JSON.stringify(keys, null, 2),
    mode: 0o660,
    label: 'mcp-keys.json',
  });
}

/**
 * Re-read the canonical keys file and confirm the mutation landed.
 * A write that reported success but is not visible on re-read (disk
 * error after rename, wrong path, concurrent clobber) is a failed
 * revocation/disable, not a success.
 */
function verifyMcpKeysMutation(check: (keys: McpApiKey[]) => boolean, what: string): void {
  if (!check(loadMcpKeysInternal())) {
    throw new Error(
      `mcp-keys.json mutation did not land on re-read of the canonical file (${resolveMcpKeysPath()}): ${what}. ` +
        `Treat the change as NOT applied.`
    );
  }
}

// Audit 2026-12-14 L-03: MCP key secrets are stored as salted scrypt
// hashes, in exactly the `scrypt$<salt hex>$<hash hex>` format service
// tokens use (service-tokens.ts) — scrypt N=32768, r=8, p=1 (Node
// defaults), 16-byte random salt, 64-byte derived key. Legacy
// unsalted SHA-256 hex digests are still accepted by
// verifyMcpTokenHash below and re-hashed to scrypt on successful
// verify (migration); see authenticateMcpToken.
const MCP_TOKEN_SCRYPT_KEYLEN = 64;

export function hashMcpToken(rawToken: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(rawToken.trim(), salt, MCP_TOKEN_SCRYPT_KEYLEN).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function isScryptMcpHash(stored: string): boolean {
  const parts = stored.split('$');
  return (
    parts.length === 3 &&
    parts[0] === 'scrypt' &&
    /^[0-9a-f]{32}$/.test(parts[1] ?? '') &&
    /^[0-9a-f]{128}$/.test(parts[2] ?? '')
  );
}

/**
 * Verifies a presented token against a stored hash. Accepts the
 * current scrypt format and legacy unsalted SHA-256 hex digests
 * (pre-2026-12-14 keys). Comparison is constant-time in both cases.
 * Callers use the `needsMigration` signal (below) to re-hash legacy
 * entries to scrypt after a successful authentication.
 */
export function verifyMcpTokenHash(rawToken: string, stored: string): boolean {
  const clean = rawToken.trim();
  if (isScryptMcpHash(stored)) {
    const [, salt, expectedHex] = stored.split('$');
    let actual: Buffer;
    try {
      actual = crypto.scryptSync(clean, salt!, MCP_TOKEN_SCRYPT_KEYLEN);
    } catch {
      return false;
    }
    const expected = Buffer.from(expectedHex!, 'hex');
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  }
  if (/^[a-f0-9]{64}$/.test(stored)) {
    const candidate = crypto.createHash('sha256').update(clean).digest();
    const expected = Buffer.from(stored, 'hex');
    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
  }
  return false;
}

/** True when a stored hash is a legacy SHA-256 digest needing migration to scrypt. */
function mcpHashNeedsMigration(stored: string): boolean {
  return !stored.startsWith('scrypt$');
}

/**
 * Re-hashes one key's stored secret to scrypt after a successful
 * legacy-hash authentication. Best-effort and race-safe: the record
 * is re-loaded under the keys lock and re-verified against the
 * presented token, so a concurrent revocation/replacement is never
 * clobbered. Failures are logged, never fatal to the request that
 * just authenticated.
 */
function migrateMcpKeyHashToScrypt(keyId: string, rawToken: string): void {
  try {
    withMcpKeysLock(() => {
      const keys = loadMcpKeysInternal();
      const target = keys.find((k) => k.id === keyId);
      if (!target || !mcpHashNeedsMigration(target.secretHashSha256)) return;
      if (!verifyMcpTokenHash(rawToken, target.secretHashSha256)) return;
      target.secretHashSha256 = hashMcpToken(rawToken);
      saveMcpKeysInternal(keys);
    });
  } catch (err: any) {
    console.warn(
      `[MCP Auth] Failed to migrate legacy SHA-256 hash for key ${keyId} to scrypt (${err?.message || err}); the legacy hash remains usable until the next successful authentication.`
    );
  }
}

// B-S1: last-used metadata lives in a sidecar file next to the keys
// file (<keys>.lastused.json), keyed by key id. Authentication used
// to rewrite the whole mcp-keys.json on every request to record
// lastUsedAt; a request that loaded the list before a revocation
// and saved after it resurrected the revoked key (and could drop a
// concurrently created key). Authentication now only reads the keys
// file and writes this sidecar, so it can never resurrect a key.
// The sidecar is anchored to the resolved primary keys path.
interface LastUsedEntry {
  lastUsedAt: string;
  lastUsedIp: string;
}

function readLastUsedSidecar(keysPath: string): Record<string, LastUsedEntry> {
  try {
    const raw = fs.readFileSync(`${keysPath}.lastused.json`, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, LastUsedEntry>;
    }
  } catch {
    // Missing or corrupt sidecar: metadata is best-effort.
  }
  return {};
}

function writeLastUsedSidecar(keysPath: string, keyId: string, entry: LastUsedEntry): void {
  // B-L2: this used to be an unlocked read-modify-write of a shared
  // file, so two concurrent authentications for different keys both
  // read, both added their entry, and the last writer silently
  // dropped the other's lastUsedAt/lastUsedIp. Hold a dedicated lock
  // across the read + rename. The timeout is short on purpose: this
  // is best-effort metadata updated on every authentication, so a
  // lock that cannot be taken quickly is skipped, not waited on.
  let release: (() => void) | null = null;
  try {
    try {
      release = acquireMcpLockFile(`${keysPath}.lastused.json.lock`, 2000);
    } catch {
      return;
    }
    const sidecarPath = `${keysPath}.lastused.json`;
    const all = readLastUsedSidecar(keysPath);
    all[keyId] = entry;
    fs.mkdirSync(path.dirname(sidecarPath), { recursive: true, mode: 0o775 });
    const tmpPath = `${sidecarPath}.tmp.${process.pid}.${crypto.randomUUID()}`;
    fs.writeFileSync(tmpPath, JSON.stringify(all, null, 2), { mode: 0o660 });
    fs.renameSync(tmpPath, sidecarPath);
  } catch {
    // Non-fatal metadata update.
  } finally {
    release?.();
  }
}

// Serialise a key-file mutation (create/revoke/toggle) against other
// processes holding the same keys file. The lock guards the primary
// keys path; saveMcpKeysInternal fans the result out to the mirror
// paths afterwards, as before.
function withMcpKeysLock<T>(fn: () => T): T {
  const release = acquireMcpLockFile(`${resolveMcpKeysPath()}.lock`);
  try {
    return fn();
  } finally {
    release();
  }
}

export interface CreateMcpApiKeyInput {
  name: string;
  agentType?: 'vigilsoc' | 'soar' | 'custom-ai' | 'readonly-analyst';
  scopes: McpScope[];
  allowedSourceCidrs?: string[];
  mtlsCertFingerprintSha256?: string;
  policyLimits?: Partial<McpPolicyLimits>;
  expiresInDays?: number;
  createdBy?: string;
}

export interface CreatedMcpApiKeyResult {
  /** Full secret token — only returned ONCE at creation time */
  rawToken: string;
  key: McpApiKeyPublic;
}

export function createMcpApiKeyRecord(input: CreateMcpApiKeyInput): CreatedMcpApiKeyResult {
  const shortId = crypto.randomBytes(4).toString('hex');
  const secretHex = crypto.randomBytes(32).toString('hex');
  const keyPrefix = `axw_mcp_${shortId}`;
  const rawToken = `${keyPrefix}_${secretHex}`;
  const secretHashSha256 = hashMcpToken(rawToken);

  const now = new Date();
  // Audit 2026-12-14 M-06: MCP keys expire like service tokens —
  // 30 days by default, never more than 90. A request beyond the
  // 90-day maximum is refused rather than silently clamped, so the
  // caller knows the key they got.
  let expiresAt: string;
  if (input.expiresInDays === undefined || input.expiresInDays === null) {
    expiresAt = new Date(now.getTime() + MCP_KEY_DEFAULT_TTL_DAYS * 86400 * 1000).toISOString();
  } else if (
    !Number.isFinite(input.expiresInDays) ||
    input.expiresInDays < 1 ||
    input.expiresInDays > MCP_KEY_MAX_TTL_DAYS
  ) {
    throw new Error(
      `MCP API key expiry must be between 1 and ${MCP_KEY_MAX_TTL_DAYS} days (default ${MCP_KEY_DEFAULT_TTL_DAYS} days)`
    );
  } else {
    expiresAt = new Date(now.getTime() + input.expiresInDays * 86400 * 1000).toISOString();
  }

  const parsedLimits = McpPolicyLimitsSchema.parse(input.policyLimits ?? {});

  const record: McpApiKey = McpApiKeySchema.parse({
    id: `mcp_key_${shortId}`,
    name: input.name.trim(),
    agentType: input.agentType ?? 'vigilsoc',
    keyPrefix,
    secretHashSha256,
    scopes: input.scopes,
    allowedSourceCidrs: (input.allowedSourceCidrs ?? []).map((c) => c.trim()).filter(Boolean),
    mtlsCertFingerprintSha256: input.mtlsCertFingerprintSha256?.trim() || undefined,
    policyLimits: parsedLimits,
    enabled: true,
    createdAt: now.toISOString(),
    expiresAt,
    createdBy: input.createdBy ?? 'admin',
  });

  withMcpKeysLock(() => {
    const existing = loadMcpKeysInternal();
    // Hunt2 S2-11: never persist a duplicate id/prefix (32-bit
    // shortId collision); the caller retries creation.
    if (existing.some((k) => k.id === record.id || k.keyPrefix === record.keyPrefix)) {
      throw new Error(`MCP API key id collision for ${record.id}; retry key creation`);
    }
    existing.unshift(record);
    saveMcpKeysInternal(existing);
    verifyMcpKeysMutation(
      (keys) => keys.some((k) => k.id === record.id),
      `newly created key ${record.id} is missing`
    );
  });

  const { secretHashSha256: _omitted, ...publicRecord } = record;
  return {
    rawToken,
    key: publicRecord,
  };
}

export function listMcpApiKeys(): McpApiKeyPublic[] {
  const sidecar = readLastUsedSidecar(resolveMcpKeysPath());
  return loadMcpKeysInternal().map(({ secretHashSha256: _omitted, ...pub }) => {
    const entry = sidecar[pub.id];
    if (entry) {
      return { ...pub, lastUsedAt: entry.lastUsedAt, lastUsedIp: entry.lastUsedIp };
    }
    return pub;
  });
}

export function revokeMcpApiKeyRecord(keyId: string): boolean {
  const revoked = withMcpKeysLock(() => {
    const keys = loadMcpKeysInternal();
    const idx = keys.findIndex((k) => k.id === keyId);
    if (idx === -1) return false;
    keys.splice(idx, 1);
    saveMcpKeysInternal(keys);
    // R4-B-M1: a revocation is only real once the canonical file no
    // longer contains the key. Verify by re-reading; throw (do not
    // report success) when the key is still there.
    verifyMcpKeysMutation(
      (reloaded) => !reloaded.some((k) => k.id === keyId),
      `revoked key ${keyId} is still present`
    );
    return true;
  });
  if (revoked) rateLimitBuckets.delete(keyId);
  return revoked;
}

export function toggleMcpApiKeyRecord(keyId: string, enabled: boolean): McpApiKeyPublic | null {
  return withMcpKeysLock(() => {
    const keys = loadMcpKeysInternal();
    const target = keys.find((k) => k.id === keyId);
    if (!target) return null;
    target.enabled = enabled;
    saveMcpKeysInternal(keys);
    verifyMcpKeysMutation(
      (reloaded) => reloaded.find((k) => k.id === keyId)?.enabled === enabled,
      `key ${keyId} did not persist enabled=${enabled}`
    );
    const { secretHashSha256: _omitted, ...pub } = target;
    return pub;
  });
}

export interface McpAuthResult {
  authenticated: boolean;
  key?: McpApiKey;
  clientIp: string;
  errorStatus?: number;
  errorMessage?: string;
}

// Audit B34: compare mTLS fingerprints in constant time, as the
// token hash is compared above — never with !==. Both inputs are
// hex (colons stripped, lowercased by the callers); anything that
// is not equal-length hex fails closed.
function fingerprintsEqual(a: string, b: string): boolean {
  if (!/^[0-9a-f]+$/.test(a) || !/^[0-9a-f]+$/.test(b)) return false;
  const aBuf = Buffer.from(a, 'hex');
  const bBuf = Buffer.from(b, 'hex');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function extractClientCertificateFingerprint(req?: http.IncomingMessage): string | null {
  if (!req) return null;
  const sock = req.socket as any;
  if (sock && typeof sock.getPeerCertificate === 'function') {
    try {
      const cert = sock.getPeerCertificate();
      if (cert && cert.fingerprint256) {
        return String(cert.fingerprint256).replace(/:/g, '').toLowerCase();
      }
    } catch {
      return null;
    }
  }
  return null;
}

function checkSlidingWindowRateLimit(keyId: string, limitPerMinute: number): boolean {
  // C-M9: hold the rate-limit file lock across the full read-check-append-write cycle
  // and keep arrays rather than deduplicating identical millisecond timestamps.
  const statePath = resolveMcpRateLimitPath();
  let release: (() => void) | null = null;
  try {
    release = acquireMcpLockFile(`${statePath}.lock`, 2000);
  } catch (err: any) {
    // Audit B33: fail closed. The old fallback to a per-process
    // in-memory budget when the lock could not be taken let a
    // contender (or a stuck lock) reset every key to a full budget.
    // Deny the request (the caller reports 429) instead.
    console.error(`[MCP RateLimit] Could not lock ${statePath} (${err?.message || err}); denying the request rather than falling back to a per-process budget.`);
    return false;
  }
  try {
    const now = Date.now();
    const windowStart = now - 60_000;
    // Audit B13: a corrupt on-disk state is not an empty budget.
    // Deny rather than grant on a reset budget.
    const { status, state: diskState } = loadRateLimitState();
    if (status === 'corrupt') {
      console.error(`[MCP RateLimit] Refusing to rate-limit against corrupt state at ${statePath}; denying the request.`);
      return false;
    }
    const disk = diskState;
    const pruned: Record<string, number[]> = {};
    for (const [k, stamps] of Object.entries(disk)) {
      const kept = stamps.filter((ts) => typeof ts === 'number' && ts > windowStart && ts <= now);
      if (kept.length > 0) pruned[k] = kept;
    }
    const existing = pruned[keyId] ?? [];
    if (existing.length >= limitPerMinute) {
      rateLimitBuckets.set(keyId, existing);
      return false;
    }
    existing.push(now);
    pruned[keyId] = existing;
    rateLimitBuckets.set(keyId, existing);
    try {
      writeFileAtomicSync(statePath, JSON.stringify(pruned, null, 2), 0o660);
      try {
        rateLimitDiskMtimeMs = fs.statSync(statePath).mtimeMs;
      } catch {}
      rateLimitDiskLoaded = true;
    } catch (err: any) {
      // Hunt2 S2-11 (B33 residual): a persist failure used to
      // still return true, so the budget reset on restart/stdio
      // respawn whenever the disk write failed. Fail closed.
      console.error(`[MCP RateLimit] Failed to persist rate-limit state to ${statePath} (${err?.message || err}); denying the request rather than granting on an unpersisted budget.`);
      return false;
    }
    return true;
  } finally {
    try {
      release?.();
    } catch {}
  }
}

/**
 * Authenticates an incoming HTTP or Stdio MCP request against `/var/lib/axonwall/mcp-keys.json`.
 */
export function authenticateMcpToken(
  rawToken: string | undefined,
  clientIp: string,
  req?: http.IncomingMessage
): McpAuthResult {
  const cleanIp = (clientIp || '127.0.0.1').replace(/^::ffff:/i, '').trim();

  // 1. Check Master Kill-Switch / Disable State
  const serverStatus = getMcpServerStatus();
  if (!serverStatus.enabled) {
    return {
      authenticated: false,
      clientIp: cleanIp,
      errorStatus: 503,
      errorMessage: serverStatus.disabledReason || 'Axonwall MCP server is disabled by administrator policy',
    };
  }

  if (!rawToken || !rawToken.trim().startsWith('axw_mcp_')) {
    return {
      authenticated: false,
      clientIp: cleanIp,
      errorStatus: 401,
      errorMessage: 'Missing or malformed Axonwall MCP Bearer token (expected axw_mcp_<id>_<secret>)',
    };
  }

  // Audit B13: loadMcpKeysInternal throws on a corrupt/unreadable
  // keys file. Fail closed (503, no key can match) rather than
  // treating the file as an empty key list.
  let keys: McpApiKey[];
  try {
    keys = loadMcpKeysInternal();
  } catch (err: any) {
    console.error(`[MCP Auth] ${err?.message || err}`);
    return {
      authenticated: false,
      clientIp: cleanIp,
      errorStatus: 503,
      errorMessage: 'MCP API keys are unavailable (keys file corrupt/unreadable); authentication refused',
    };
  }

  // Hunt2 S2-2: look the key up by its public prefix/id first and
  // run at most one scrypt verification. The old loop scrypt-
  // verified the presented token against EVERY stored key
  // synchronously, so one unauthenticated request blocked the
  // controller event loop (fleet WS, HA, UI proxy) for
  // O(key-count) scrypt runs, and the per-IP failure limiter was
  // only recorded after that work. An unknown/malformed prefix
  // still pays one dummy scrypt so prefix validity is not a
  // timing oracle.
  const presented = rawToken.trim();
  const prefixMatch = /^axw_mcp_([0-9a-zA-Z-]+)_[0-9a-zA-Z-]+$/.exec(presented);
  const candidates = prefixMatch
    ? keys.filter(
        (k) => k.keyPrefix === `axw_mcp_${prefixMatch[1]}` || k.id === `mcp_key_${prefixMatch[1]}`
      )
    : [];
  let matchedKey: McpApiKey | undefined;
  let matchedNeedsMigration = false;
  if (candidates.length === 0) {
    try {
      crypto.scryptSync(presented, 'axonwall-mcp-dummy-salt', MCP_TOKEN_SCRYPT_KEYLEN);
    } catch {}
  }
  for (const k of candidates) {
    // Audit 2026-12-14 L-03: scrypt verify, with legacy unsalted
    // SHA-256 accepted for migration (see verifyMcpTokenHash).
    if (verifyMcpTokenHash(rawToken, k.secretHashSha256)) {
      matchedKey = k;
      matchedNeedsMigration = mcpHashNeedsMigration(k.secretHashSha256);
      break;
    }
  }

  if (!matchedKey) {
    return {
      authenticated: false,
      clientIp: cleanIp,
      errorStatus: 401,
      errorMessage: 'Invalid or revoked Axonwall MCP API key',
    };
  }

  if (!matchedKey.enabled) {
    return {
      authenticated: false,
      key: matchedKey,
      clientIp: cleanIp,
      errorStatus: 403,
      errorMessage: `MCP API key '${matchedKey.name}' (${matchedKey.id}) is currently disabled`,
    };
  }

  // Audit 2026-12-14 M-06: enforce expiry for every key. Keys created
  // before expiry became mandatory have no expiresAt; cap those at 90
  // days from creation instead of letting them live forever. A key
  // with no usable createdAt either is refused.
  const effectiveExpMs = matchedKey.expiresAt
    ? Date.parse(matchedKey.expiresAt)
    : (() => {
        const createdMs = Date.parse(matchedKey.createdAt || '');
        return Number.isNaN(createdMs) ? NaN : createdMs + MCP_KEY_MAX_TTL_MS;
      })();
  if (Number.isNaN(effectiveExpMs) || effectiveExpMs <= Date.now()) {
    return {
      authenticated: false,
      key: matchedKey,
      clientIp: cleanIp,
      errorStatus: 403,
      errorMessage: `MCP API key '${matchedKey.name}' expired at ${matchedKey.expiresAt || '90 days after creation (legacy key without expiry)'}`,
    };
  }

  // Enforce source CIDR allowlist if configured
  if (matchedKey.allowedSourceCidrs && matchedKey.allowedSourceCidrs.length > 0) {
    const allowed = matchedKey.allowedSourceCidrs.some((cidr) => isIpInCidr(cleanIp, cidr));
    if (!allowed) {
      return {
        authenticated: false,
        key: matchedKey,
        clientIp: cleanIp,
        errorStatus: 403,
        errorMessage: `Client IP '${cleanIp}' is not in allowedSourceCidrs (${matchedKey.allowedSourceCidrs.join(', ')}) for key '${matchedKey.name}'`,
      };
    }
  }

  // Enforce optional mTLS client certificate fingerprint binding
  if (matchedKey.mtlsCertFingerprintSha256) {
    const expectedFp = matchedKey.mtlsCertFingerprintSha256.replace(/:/g, '').toLowerCase();
    const peerFp = extractClientCertificateFingerprint(req);
    // Audit B34: constant-time comparison (fingerprintsEqual), not !==.
    if (!peerFp || !fingerprintsEqual(peerFp, expectedFp)) {
      return {
        authenticated: false,
        key: matchedKey,
        clientIp: cleanIp,
        errorStatus: 403,
        errorMessage: `mTLS client certificate fingerprint mismatch for key '${matchedKey.name}'`,
      };
    }
  }

  // Enforce per-key sliding-window rate limit
  if (!checkSlidingWindowRateLimit(matchedKey.id, matchedKey.policyLimits.rateLimitPerMinute)) {
    return {
      authenticated: false,
      key: matchedKey,
      clientIp: cleanIp,
      errorStatus: 429,
      errorMessage: `Rate limit exceeded (${matchedKey.policyLimits.rateLimitPerMinute} req/min) for MCP key '${matchedKey.name}'`,
    };
  }

  // Update lastUsedAt / lastUsedIp metadata in the sidecar only.
  // B-S1: never rewrite the keys file here — a full rewrite on
  // every authentication is the lost-update race that could
  // resurrect a revoked key.
  try {
    const now = new Date().toISOString();
    matchedKey.lastUsedAt = now;
    matchedKey.lastUsedIp = cleanIp;
    writeLastUsedSidecar(resolveMcpKeysPath(), matchedKey.id, { lastUsedAt: now, lastUsedIp: cleanIp });
  } catch {
    // Non-fatal metadata update
  }

  // Audit 2026-12-14 L-03: a legacy SHA-256 hash that just
  // authenticated is re-hashed to scrypt now (migration). This runs
  // only after the key passed every check above, and never rewrites
  // the keys file on a failed authentication.
  if (matchedNeedsMigration) {
    migrateMcpKeyHashToScrypt(matchedKey.id, rawToken);
  }

  return {
    authenticated: true,
    key: matchedKey,
    clientIp: cleanIp,
  };
}

/**
 * Checks whether an authenticated MCP key possesses the required scope for a tool or resource.
 */
export function hasMcpScope(key: McpApiKey, requiredScope: McpScope): boolean {
  return key.scopes.includes(requiredScope);
}
