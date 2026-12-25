import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { McpAuditLogEntry, McpAuditMetadata } from '@eluvixos/lib/mcp';
import { acquireMcpLockFile } from './lockfile.js';
import { resolveControllerDirs, validateEnvPath } from '../dev-paths.js';

const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
const MAX_PARAMS_SUMMARY_BYTES = 4096;
const MAX_DENIAL_REASON_CHARS = 2048;
const MAX_FIELD_CHARS = 256;
const DEFAULT_MAX_AUDIT_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_AUDIT_ARCHIVES = 10;
const STREAM_CHUNK_BYTES = 64 * 1024;

interface AuditCheckpointMeta {
  version: number;
  anchorHash: string;
  checkpointEntryHash: string;
  rotatedTo: string;
  rotatedAt: string;
  // Hunt2 S2-8: HMAC over the fields above. The meta used to be
  // unsigned, so anyone who could write it could re-anchor a
  // truncated/rolled-back chain. Absent on pre-fix metas (legacy,
  // accepted once and re-signed on the next rotation).
  metaHmac?: string;
}

function computeCheckpointMetaHmac(meta: Omit<AuditCheckpointMeta, 'metaHmac'>): string {
  return crypto
    .createHmac('sha256', loadAuditHmacKey())
    .update(
      JSON.stringify({
        version: meta.version,
        anchorHash: meta.anchorHash,
        checkpointEntryHash: meta.checkpointEntryHash,
        rotatedTo: meta.rotatedTo,
        rotatedAt: meta.rotatedAt,
      })
    )
    .digest('hex');
}

function signCheckpointMeta(meta: Omit<AuditCheckpointMeta, 'metaHmac'>): AuditCheckpointMeta {
  return { ...meta, metaHmac: computeCheckpointMetaHmac(meta) };
}

function resolveAuditMaxBytes(): number {
  const raw = process.env.AXONWALL_MCP_AUDIT_MAX_BYTES;
  if (raw) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed >= 256) {
      return Math.floor(parsed);
    }
  }
  return DEFAULT_MAX_AUDIT_BYTES;
}

function resolveAuditMaxArchives(): number {
  const raw = process.env.AXONWALL_MCP_AUDIT_MAX_ARCHIVES;
  if (raw) {
    const parsed = Number(raw);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 100) {
      return parsed;
    }
  }
  return DEFAULT_MAX_AUDIT_ARCHIVES;
}

function checkpointFilePath(auditPath: string): string {
  return `${auditPath}.checkpoint.json`;
}

function assertNotSymlink(filePath: string): void {
  if (!fs.existsSync(filePath)) return;
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlinked MCP audit file: ${filePath}`);
  }
}

// Audit B8: an audit path is only usable as a regular file owned by
// the controller UID with mode 0600 or 0660. /dev/null (a character
// device), a directory, a FIFO, a symlink, a file owned by someone
// else, or a world/group-writable file is refused — the old code
// only rejected symlinks, so AXONWALL_MCP_AUDIT_PATH=/dev/null
// silently discarded every audit entry while reporting recorded:true.
// A missing file is allowed: it is created by the append below and
// then re-checked with fstat before anything is written.
export function assertAuditFileIsRegularOwned(filePath: string): void {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(filePath);
  } catch (err: any) {
    if (err && err.code === 'ENOENT') return;
    throw new Error(`Cannot inspect MCP audit file ${filePath}: ${err?.message || err}`);
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlinked MCP audit file: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(
      `Refusing non-regular MCP audit file ${filePath} (not a regular file — e.g. /dev/null or a directory); audit entries would be discarded or misdirected`
    );
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`Refusing MCP audit file ${filePath}: not owned by the controller UID`);
  }
  const mode = st.mode & 0o777;
  if (mode !== 0o600 && mode !== 0o660) {
    throw new Error(
      `Refusing MCP audit file ${filePath}: mode ${mode.toString(8)} is not 0600 or 0660`
    );
  }
}

// Audit B11: the audit hash chain is HMAC-SHA256, not unkeyed
// SHA-256 (see computeEntryHash). The key lives in a 0600 file
// owned only by the controller UID. In production the path is the
// constant below (/etc/eluvixos/mcp-audit-hmac.key); in test/dev
// mode it is <etcDir>/mcp-audit-hmac.key so dev/test do not need
// (or touch) the production key file. The file must contain either
// 64 hex chars (32 bytes) or at least 32 raw bytes. It is loaded
// once per process and cached; rotate it by replacing the file and
// restarting the controller.
// MIGRATION (B11 / #205): existing unkeyed-SHA-256 chains will NOT verify
// under HMAC — verification of an old entry recomputes a different
// hash and reports the chain broken at index 0. Do NOT silently
// accept old hashes as valid, and do NOT move the legacy unkeyed log
// to `${auditPath}.1` (verifyAndCollectAuditEntries HMAC-verifies all
// `.1..N` archives!). Instead run `reanchorLegacySha256AuditLog()`
// (or `axonwallctl mcp reanchor-audit`), which verifies the legacy log
// offline under unkeyed SHA-256, moves it to
// `mcp-audit.legacy-sha256.<ts>.jsonl`, and anchors its head hash in
// an HMAC-signed checkpoint.
const AUDIT_HMAC_KEY_PATH = '/etc/eluvixos/mcp-audit-hmac.key';
const AUDIT_HMAC_KEY_FILE_NAME = 'mcp-audit-hmac.key';

function resolveAuditHmacKeyPath(): string {
  if (process.env.NODE_ENV === 'test' || resolveControllerDirs().devMode) {
    return path.join(resolveControllerDirs().etcDir, AUDIT_HMAC_KEY_FILE_NAME);
  }
  return AUDIT_HMAC_KEY_PATH;
}

let cachedAuditHmacKey: Buffer | null = null;

function loadAuditHmacKey(): Buffer {
  if (cachedAuditHmacKey) return cachedAuditHmacKey;
  const keyPath = resolveAuditHmacKeyPath();
  let st: fs.Stats;
  try {
    st = fs.lstatSync(keyPath);
  } catch (err: any) {
    // Audit 2026-12-14 L-01: the deterministic test key is a
    // publicly-known string (it is in the public source), so it must
    // never be usable by merely setting NODE_ENV=test outside a test
    // run. It now requires an explicit separate opt-in flag IN
    // ADDITION to NODE_ENV=test; anything else fails closed.
    if (process.env.NODE_ENV === 'test' && process.env.AXONWALL_ALLOW_TEST_AUDIT_KEY === '1') {
      cachedAuditHmacKey = crypto.createHash('sha256').update('axonwall-test-audit-hmac-key').digest();
      return cachedAuditHmacKey;
    }
    throw new Error(
      `MCP audit HMAC key file ${keyPath} is missing (${err?.message || err}); refusing to record audit entries. ` +
        `Create it with 0600, controller-owner-only, containing 64 hex chars (32 random bytes).`
    );
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlinked MCP audit HMAC key file: ${keyPath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Refusing non-regular MCP audit HMAC key file: ${keyPath}`);
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`Refusing MCP audit HMAC key file ${keyPath}: not owned by the controller UID`);
  }
  if ((st.mode & 0o777) !== 0o600) {
    throw new Error(
      `Refusing MCP audit HMAC key file ${keyPath}: mode ${(st.mode & 0o777).toString(8)} is not 0600`
    );
  }
  const raw = fs.readFileSync(keyPath);
  const trimmed = raw.toString('utf8').trim();
  let key: Buffer;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    key = Buffer.from(trimmed, 'hex');
  } else if (raw.length >= 32) {
    // Raw key bytes (trailing newline stripped only when the file is
    // text-like; a binary key of >=32 bytes is used as-is).
    key = trimmed.length >= 32 ? Buffer.from(trimmed, 'utf8') : raw;
  } else {
    throw new Error(
      `Refusing MCP audit HMAC key file ${keyPath}: it must contain 64 hex chars or at least 32 raw bytes`
    );
  }
  cachedAuditHmacKey = key;
  return key;
}

// Audit B29: no SENSITIVE_AUDIT_KEY_RE existed in audit.ts at this
// commit (the regex the audit cites lives in server.ts, which is
// out of scope here — it still needs broadening there). This is the
// defence-in-depth copy for audit.ts: substring matching, not
// exact-match, so bearerToken, agentToken, clientSecret and friends
// are caught. Applied to paramsSummary and auditMetadata inside
// buildAuditEntry (below), before the entry is hashed. keyId /
// keyName are identifiers, not secrets, and are never redacted.
const SENSITIVE_AUDIT_KEY_RE =
  /(?:token|secret|password|passwd|passphrase|pwd|bearer|authorization|credential|cookie|private[-_]?key|client[-_]?secret|api[-_]?key|session|jwt|psk|key[-_]?material)/i;

// Hunt2 S2-14: key-name matching alone stored value-embedded
// secrets verbatim (args: ["--password", "x"], credential URLs,
// free-text reasons). Scrub recognizable secret shapes out of
// string values as defence in depth.
export function scrubAuditString(value: string): string {
  return value
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s:]+:[^/@\s]+@/gi, '$1[redacted]@')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\baxw_mcp_[0-9a-zA-Z-]+_[0-9a-zA-Z-]+\b/g, '[redacted]')
    .replace(/\beyJ[0-9a-zA-Z_-]+\.[0-9a-zA-Z_-]+\.[0-9a-zA-Z_-]+\b/g, '[redacted]')
    .replace(
      /(--(?:password|passwd|passphrase|token|secret|psk|jwt|api[-_]?key)[=\s]+)\S+/gi,
      '$1[redacted]'
    );
}

const SENSITIVE_FLAG_RE = /^--(?:password|passwd|passphrase|token|secret|psk|jwt|api[-_]?key)$/i;

function isSensitiveAuditKey(key: string): boolean {
  const lower = key.toLowerCase();
  if (/^key(id|name)$/.test(lower)) return false;
  if (SENSITIVE_AUDIT_KEY_RE.test(key)) return true;
  // Bare "auth" (or auth_*/auth-*) is sensitive; "author" is not —
  // substring matching must not redact ordinary words.
  if (lower === 'auth' || lower.startsWith('auth_') || lower.startsWith('auth-')) return true;
  // A key that merely ends in "key" (preAuthKey, encryptionKey) is
  // secret material; "keyId"/"keyName" are excluded above.
  return /(?:^|[-_.])key$/.test(lower) || lower.endsWith('key');
}

// Shape-preserving redaction: objects come back as objects, arrays as
// arrays, primitives unchanged (sensitive values replaced by the
// '[redacted]' marker). The `as T` casts below are sound for that
// contract — the top-level value always keeps its input shape; only
// nested values may be replaced by the marker string.
function redactSensitiveAuditValue<T>(value: T, depth = 0): T {
  if (depth > 10) return '[redacted]' as T;
  if (typeof value === 'string') return scrubAuditString(value) as T;
  if (Array.isArray(value)) {
    // ["--password", "x"]: the value after a sensitive flag is a
    // secret even though its own key name says nothing.
    return value.map((v, i) =>
      i > 0 && typeof value[i - 1] === 'string' && SENSITIVE_FLAG_RE.test(value[i - 1] as string)
        ? '[redacted]'
        : redactSensitiveAuditValue(v, depth + 1)
    ) as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = isSensitiveAuditKey(k) ? '[redacted]' : redactSensitiveAuditValue(v, depth + 1);
    }
    return out as T;
  }
  return value;
}

export function resolveMcpAuditPath(): string {
  // Audit B7: AXONWALL_MCP_AUDIT_PATH is validated by validateEnvPath
  // (dev-paths.ts) — in production it must stay under /etc/eluvixos
  // or /var/lib/eluvixos and be a regular file owned by the
  // controller UID; a rejected override falls through to the
  // defaults below, loudly. Audit B8: whichever path is chosen, an
  // existing file must pass assertAuditFileIsRegularOwned — a
  // /dev/null (or other non-regular file) is refused here, not
  // silently used.
  const envOverride = validateEnvPath('AXONWALL_MCP_AUDIT_PATH', process.env.AXONWALL_MCP_AUDIT_PATH, 'file');
  if (envOverride) {
    assertAuditFileIsRegularOwned(envOverride);
    return envOverride;
  }
  const dirs = resolveControllerDirs();
  for (const dir of Array.from(new Set([dirs.varDir, dirs.logDir]))) {
    const file = path.join(dir, 'mcp-audit.jsonl');
    try {
      if (fs.existsSync(file)) {
        // Audit B8: a tampered/non-regular existing audit file must
        // fail closed here, not silently fall through to the next
        // directory (which would hide the tampering and split the log).
        assertAuditFileIsRegularOwned(file);
        fs.accessSync(file, fs.constants.W_OK);
        return file;
      }
      fs.mkdirSync(dir, { recursive: true, mode: 0o775 });
      fs.accessSync(dir, fs.constants.W_OK);
      return file;
    } catch (err: any) {
      if (
        err &&
        typeof err.message === 'string' &&
        (err.message.startsWith('Refusing') || err.message.startsWith('Cannot inspect'))
      ) {
        throw err;
      }
      // try next candidate
    }
  }
  // Never fall back to predictable /tmp/axonwall paths: use a 0700 directory
  // under /run/eluvixos (or devRoot/run in devMode), or fail closed.
  const runAuditDir = path.join(dirs.runDir, 'mcp-audit');
  try {
    fs.mkdirSync(runAuditDir, { recursive: true, mode: 0o700 });
    const st = fs.lstatSync(runAuditDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Invalid audit directory ${runAuditDir}`);
    }
    if (typeof process.getuid === 'function' && st.uid === process.getuid() && (st.mode & 0o077) !== 0) {
      fs.chmodSync(runAuditDir, 0o700);
    }
    fs.accessSync(runAuditDir, fs.constants.W_OK);
    const file = path.join(runAuditDir, 'mcp-audit.jsonl');
    assertAuditFileIsRegularOwned(file);
    return file;
  } catch (err: any) {
    throw new Error(
      `No writable secure MCP audit directory available (checked varDir, logDir, and 0700 ${runAuditDir}; refusing /tmp fallback): ${err?.message || err}`
    );
  }
}

function truncateStringToJsonBytes(str: string, maxJsonBytes: number): string {
  if (maxJsonBytes <= 2) return '';
  let lo = 0;
  let hi = str.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const candidate = str.slice(0, mid);
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= maxJsonBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  if (lo > 0 && lo < str.length) {
    const code = str.charCodeAt(lo - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      lo -= 1;
    }
  }
  return str.slice(0, lo);
}

function sanitizeAndCapParamsSummary(raw: unknown): Record<string, unknown> {
  const input = raw === undefined ? {} : raw;
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(input);
  } catch {
    serialized = undefined;
  }
  if (serialized !== undefined && Buffer.byteLength(serialized, 'utf8') <= MAX_PARAMS_SUMMARY_BYTES) {
    return input as Record<string, unknown>;
  }
  const originalBytes = serialized ? Buffer.byteLength(serialized, 'utf8') : -1;
  const out: Record<string, unknown> = {
    _truncated: true,
    _originalBytes: originalBytes,
  };
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (k === '_truncated' || k === '_originalBytes') continue;
      const safeKey = k.length > 64 ? k.slice(0, 64) : k;
      let valJson: string;
      try {
        valJson = JSON.stringify(v) ?? String(v);
      } catch {
        valJson = '[unserializable]';
      }
      const candidateWhole = { ...out, [safeKey]: v };
      try {
        if (Buffer.byteLength(JSON.stringify(candidateWhole), 'utf8') <= MAX_PARAMS_SUMMARY_BYTES) {
          out[safeKey] = v;
          continue;
        }
      } catch {
        // fall through to string preview
      }
      const currentBytes = Buffer.byteLength(JSON.stringify(out), 'utf8');
      const keyOverhead = Buffer.byteLength(JSON.stringify(safeKey), 'utf8') + 6;
      const suffix = '...[truncated]';
      const budget = MAX_PARAMS_SUMMARY_BYTES - currentBytes - keyOverhead - suffix.length;
      if (budget > 16) {
        const preview = `${truncateStringToJsonBytes(valJson, budget)}${suffix}`;
        const candidatePreview = { ...out, [safeKey]: preview };
        if (Buffer.byteLength(JSON.stringify(candidatePreview), 'utf8') <= MAX_PARAMS_SUMMARY_BYTES) {
          out[safeKey] = preview;
        }
      }
      if (Buffer.byteLength(JSON.stringify(out), 'utf8') >= MAX_PARAMS_SUMMARY_BYTES - 48) {
        break;
      }
    }
  } else if (serialized) {
    const baseBytes = Buffer.byteLength(JSON.stringify(out), 'utf8');
    const suffix = '...[truncated]';
    const budget = MAX_PARAMS_SUMMARY_BYTES - baseBytes - 24 - suffix.length;
    if (budget > 16) {
      const preview = `${truncateStringToJsonBytes(serialized, budget)}${suffix}`;
      const candidate = { ...out, preview };
      if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= MAX_PARAMS_SUMMARY_BYTES) {
        out.preview = preview;
      }
    }
  }
  return out;
}

function capField(val: string, maxLen: number): string {
  if (val.length <= maxLen) return val;
  return `${val.slice(0, Math.max(0, maxLen - 14))}...[truncated]`;
}

const AUDIT_ENTRY_KNOWN_FIELDS = new Set([
  'id', 'timestamp', 'keyId', 'keyName', 'agentType', 'clientIp',
  'toolName', 'requiredScope', 'decision', 'denialReason',
  'paramsSummary', 'auditMetadata', 'leaseId', 'prevHash', 'entryHash',
]);

function computeEntryHash(entryWithoutHash: Omit<McpAuditLogEntry, 'entryHash'>): string {
  // Hunt2 S2-8: only the named fields used to be hashed, so extra
  // fields injected into a stored entry verified as valid and were
  // returned by query. Hash any extra fields too (sorted, under
  // _extra). Entries without extras hash exactly as before, so
  // existing chains still verify.
  const extra: Record<string, unknown> = {};
  for (const key of Object.keys(entryWithoutHash).sort()) {
    if (!AUDIT_ENTRY_KNOWN_FIELDS.has(key)) {
      extra[key] = (entryWithoutHash as Record<string, unknown>)[key];
    }
  }
  const canonical = JSON.stringify({
    ...(Object.keys(extra).length > 0 ? { _extra: extra } : {}),
    id: entryWithoutHash.id,
    timestamp: entryWithoutHash.timestamp,
    keyId: entryWithoutHash.keyId,
    keyName: entryWithoutHash.keyName,
    agentType: entryWithoutHash.agentType,
    clientIp: entryWithoutHash.clientIp,
    toolName: entryWithoutHash.toolName,
    requiredScope: entryWithoutHash.requiredScope,
    decision: entryWithoutHash.decision,
    denialReason: entryWithoutHash.denialReason ?? null,
    paramsSummary: entryWithoutHash.paramsSummary,
    auditMetadata: entryWithoutHash.auditMetadata ?? null,
    leaseId: entryWithoutHash.leaseId ?? null,
    prevHash: entryWithoutHash.prevHash,
  });
  // Audit B11: HMAC-SHA256 with the key from loadAuditHmacKey(),
  // not unkeyed SHA-256 — anyone who can write the (group-writable)
  // audit file could otherwise forge a valid chain. Throws when the
  // key file is missing or has the wrong owner/mode: recording and
  // verification then fail closed. MIGRATION: old unkeyed chains do
  // NOT verify under HMAC; see the note at AUDIT_HMAC_KEY_PATH.
  return crypto.createHmac('sha256', loadAuditHmacKey()).update(canonical).digest('hex');
}

function isWhitespaceByte(b: number): boolean {
  return b === 0x0a || b === 0x0d || b === 0x20 || b === 0x09;
}

function getLastHash(auditPath: string): string {
  if (!fs.existsSync(auditPath)) {
    if (fs.existsSync(checkpointFilePath(auditPath))) {
      throw new Error(`Audit log ${auditPath} is missing while rotation checkpoint exists`);
    }
    return GENESIS_HASH;
  }
  assertNotSymlink(auditPath);
  const fd = fs.openSync(auditPath, 'r');
  try {
    const stat = fs.fstatSync(fd);
    // Audit B8: the fd must be a regular file — /dev/null and other
    // devices have size 0 and would otherwise return GENESIS_HASH
    // as if the log were legitimately empty.
    if (!stat.isFile()) {
      throw new Error(`Refusing non-regular MCP audit file ${auditPath}`);
    }
    if (stat.size <= 0) {
      if (fs.existsSync(checkpointFilePath(auditPath))) {
        throw new Error(`Audit log ${auditPath} is empty while rotation checkpoint exists`);
      }
      return GENESIS_HASH;
    }

    // 1. Scan backwards in chunks to skip trailing whitespace/newlines at EOF.
    const chunkBuf = Buffer.allocUnsafe(STREAM_CHUNK_BYTES);
    let endPos = stat.size;
    while (endPos > 0) {
      const readSize = Math.min(STREAM_CHUNK_BYTES, endPos);
      const startOffset = endPos - readSize;
      const bytesRead = fs.readSync(fd, chunkBuf, 0, readSize, startOffset);
      let idx = bytesRead - 1;
      while (idx >= 0 && isWhitespaceByte(chunkBuf[idx]!)) {
        idx--;
      }
      if (idx >= 0) {
        endPos = startOffset + idx + 1;
        break;
      }
      endPos = startOffset;
    }

    if (endPos === 0) {
      throw new Error(`Non-empty audit log ${auditPath} contains only whitespace with no valid entryHash`);
    }

    // 2. Scan backwards in chunks from endPos until the preceding '\n' or byte 0.
    const lineChunks: Buffer[] = [];
    let scanPos = endPos;
    while (scanPos > 0) {
      const readSize = Math.min(STREAM_CHUNK_BYTES, scanPos);
      const startOffset = scanPos - readSize;
      const chunk = Buffer.allocUnsafe(readSize);
      const bytesRead = fs.readSync(fd, chunk, 0, readSize, startOffset);
      const slice = chunk.subarray(0, bytesRead);
      const nlIdx = slice.lastIndexOf(0x0a);
      if (nlIdx >= 0) {
        lineChunks.unshift(slice.subarray(nlIdx + 1));
        break;
      }
      lineChunks.unshift(slice);
      scanPos = startOffset;
    }

    const lastLine = Buffer.concat(lineChunks).toString('utf8').trim();
    if (!lastLine) {
      throw new Error(`Failed to extract final entry from non-empty audit log ${auditPath}`);
    }
    const parsed = JSON.parse(lastLine) as McpAuditLogEntry;
    if (!parsed || typeof parsed.entryHash !== 'string' || !/^[a-f0-9]{64}$/.test(parsed.entryHash)) {
      throw new Error(`Final entry in ${auditPath} lacks a valid 64-hex entryHash`);
    }
    return parsed.entryHash;
  } finally {
    fs.closeSync(fd);
  }
}

export interface RecordAuditInput {
  keyId: string;
  keyName: string;
  agentType: string;
  clientIp: string;
  toolName: string;
  requiredScope: string;
  decision: 'allowed' | 'denied' | 'failed';
  denialReason?: string;
  paramsSummary: Record<string, unknown>;
  auditMetadata?: McpAuditMetadata;
  leaseId?: string;
}

function buildAuditPartial(input: RecordAuditInput, prevHash: string): Omit<McpAuditLogEntry, 'entryHash'> {
  return {
    id: `mcp_aud_${crypto.randomBytes(6).toString('hex')}`,
    timestamp: new Date().toISOString(),
    keyId: capField(String(input.keyId || ''), MAX_FIELD_CHARS),
    keyName: capField(scrubAuditString(String(input.keyName || '')), MAX_FIELD_CHARS),
    agentType: capField(String(input.agentType || ''), MAX_FIELD_CHARS),
    clientIp: capField(String(input.clientIp || ''), MAX_FIELD_CHARS),
    toolName: capField(String(input.toolName || ''), MAX_FIELD_CHARS),
    requiredScope: capField(String(input.requiredScope || ''), MAX_FIELD_CHARS),
    decision: input.decision,
    denialReason:
      input.denialReason !== undefined
        ? capField(scrubAuditString(String(input.denialReason)), MAX_DENIAL_REASON_CHARS)
        : undefined,
    paramsSummary: sanitizeAndCapParamsSummary(redactSensitiveAuditValue(input.paramsSummary)),
    auditMetadata:
      input.auditMetadata === undefined
        ? undefined
        : redactSensitiveAuditValue(input.auditMetadata),
    leaseId: input.leaseId !== undefined ? capField(String(input.leaseId), MAX_FIELD_CHARS) : undefined,
    prevHash,
  };
}

function buildAuditEntry(input: RecordAuditInput, prevHash: string): McpAuditLogEntry {
  const partial = buildAuditPartial(input, prevHash);
  const entryHash = computeEntryHash(partial);
  return {
    ...partial,
    entryHash,
  };
}

function buildUnrecordedAuditEntry(input: RecordAuditInput, prevHash: string): RecordedMcpAuditEntry {
  try {
    return { ...buildAuditEntry(input, prevHash), recorded: false };
  } catch (err) {
    console.error('[MCP Audit] Failed to sign unrecorded audit entry:', err);
    return { ...buildAuditPartial(input, prevHash), entryHash: '', recorded: false };
  }
}

export function assertMcpAuditWritable(): void {
  const auditPath = resolveMcpAuditPath();
  loadAuditHmacKey();
  const auditDir = path.dirname(auditPath);
  fs.mkdirSync(auditDir, { recursive: true, mode: 0o775 });
  fs.accessSync(auditDir, fs.constants.W_OK);
  assertAuditFileIsRegularOwned(auditPath);

  const lockPath = `${auditPath}.lock`;
  try {
    const lockStat = fs.lstatSync(lockPath);
    if (lockStat.isSymbolicLink() || !lockStat.isFile()) {
      throw new Error(`Refusing non-regular MCP audit lockfile: ${lockPath}`);
    }
  } catch (err: any) {
    if (err?.code !== 'ENOENT') throw err;
  }

  try {
    fs.lstatSync(auditPath);
    fs.accessSync(auditPath, fs.constants.W_OK);
  } catch (err: any) {
    if (err?.code !== 'ENOENT') throw err;
  }
}

function writeFileAtomicSync(filePath: string, data: string, mode = 0o600): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o775 });
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomUUID()}`;
  try {
    fs.writeFileSync(tmpPath, data, { mode });
    try {
      fs.chmodSync(tmpPath, mode);
    } catch {}
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

function isCheckpointEntry(entry: McpAuditLogEntry): boolean {
  return (
    entry.toolName === 'audit:checkpoint' &&
    typeof entry.paramsSummary === 'object' &&
    entry.paramsSummary !== null &&
    (entry.paramsSummary as Record<string, unknown>)._checkpoint === true
  );
}

function rotateAuditLogIfNeeded(auditPath: string, maxBytes: number): string | null {
  if (!fs.existsSync(auditPath)) return null;
  assertNotSymlink(auditPath);
  // Audit B8: never rotate (or read the tail of) a non-regular file.
  assertAuditFileIsRegularOwned(auditPath);
  const stat = fs.statSync(auditPath);
  if (stat.size < maxBytes) return null;

  const prevHeadHash = getLastHash(auditPath);
  const maxArchives = resolveAuditMaxArchives();
  for (let i = maxArchives; i >= 2; i--) {
    const src = `${auditPath}.${i - 1}`;
    const dst = `${auditPath}.${i}`;
    if (fs.existsSync(src)) {
      assertNotSymlink(src);
      fs.renameSync(src, dst);
    }
  }
  const firstArchive = `${auditPath}.1`;
  fs.renameSync(auditPath, firstArchive);
  try {
    fs.chmodSync(firstArchive, 0o600);
  } catch {}

  const rotatedAt = new Date().toISOString();
  const checkpointEntry = buildAuditEntry(
    {
      keyId: 'system',
      keyName: 'audit-rotation',
      agentType: 'system',
      clientIp: '127.0.0.1',
      toolName: 'audit:checkpoint',
      requiredScope: 'mcp:audit',
      decision: 'allowed',
      paramsSummary: {
        _checkpoint: true,
        anchorPrevHash: prevHeadHash,
        rotatedTo: path.basename(firstArchive),
        rotatedAt,
      },
    },
    prevHeadHash
  );

  writeFileAtomicSync(auditPath, JSON.stringify(checkpointEntry) + '\n', 0o600);
  const meta: AuditCheckpointMeta = {
    version: 1,
    anchorHash: prevHeadHash,
    checkpointEntryHash: checkpointEntry.entryHash,
    rotatedTo: path.basename(firstArchive),
    rotatedAt,
  };
  writeFileAtomicSync(checkpointFilePath(auditPath), JSON.stringify(signCheckpointMeta(meta), null, 2), 0o600);
  return checkpointEntry.entryHash;
}

export type RecordedMcpAuditEntry = McpAuditLogEntry & { recorded: boolean };

export function recordMcpAuditEntry(input: RecordAuditInput): RecordedMcpAuditEntry {
  let auditPath: string;
  try {
    auditPath = resolveMcpAuditPath();
  } catch (err) {
    console.error('[MCP Audit] Failed to resolve secure audit path; entry not recorded:', err);
    return buildUnrecordedAuditEntry(input, GENESIS_HASH);
  }

  // B-S2: appending is read-last-hash + append, and at least two
  // processes write this log (HTTP controller and stdio MCP server).
  // Without serialisation, two writers that read the same tail hash
  // both append entries chaining to it, forking the chain and
  // failing every later verification. Hold an exclusive lockfile
  // across the read-tail + append so the chain stays linear.
  let release: (() => void) | null = null;
  try {
    release = acquireMcpLockFile(`${auditPath}.lock`);
  } catch (err: any) {
    // A lock that cannot be acquired must not fork the chain: skip
    // the append (the entry is returned unrecorded) rather than
    // writing an entry chained to a stale tail hash.
    // B2-L6: mark the entry unrecorded. Callers used to embed
    // entryHash in success responses unconditionally, handing out a
    // hash that does not exist in the log.
    console.error('[MCP Audit] Failed to acquire audit lock; entry not recorded:', err);
    let tailHash = GENESIS_HASH;
    try {
      tailHash = getLastHash(auditPath);
    } catch {
      tailHash = GENESIS_HASH;
    }
    return buildUnrecordedAuditEntry(input, tailHash);
  }

  try {
    let prevHash: string;
    try {
      const rotatedHead = rotateAuditLogIfNeeded(auditPath, resolveAuditMaxBytes());
      prevHash = rotatedHead ?? getLastHash(auditPath);
    } catch (err) {
      console.error('[MCP Audit] Cannot read tail hash / rotate non-empty audit log; entry not recorded:', err);
      return buildUnrecordedAuditEntry(input, GENESIS_HASH);
    }
    let fullEntry: McpAuditLogEntry;
    try {
      fullEntry = buildAuditEntry(input, prevHash);
    } catch (err) {
      console.error('[MCP Audit] Failed to build/sign audit entry; entry not recorded:', err);
      return { ...buildAuditPartial(input, prevHash), entryHash: '', recorded: false };
    }
    try {
      fs.mkdirSync(path.dirname(auditPath), { recursive: true, mode: 0o775 });
      // Audit B8: re-validate the path (lstat) and then the opened
      // fd (fstat) before writing. /dev/null passes appendFileSync
      // and reports recorded:true; here it is refused instead.
      assertAuditFileIsRegularOwned(auditPath);
      const fd = fs.openSync(auditPath, 'a', 0o600);
      try {
        const fdStat = fs.fstatSync(fd);
        if (!fdStat.isFile()) {
          throw new Error(`Refusing non-regular MCP audit file ${auditPath}`);
        }
        // Hunt2 S2-8: write the whole line (writeSync may write
        // partially) and fsync before reporting recorded:true — a
        // torn/lost tail entry on crash used to be invisible.
        const line = Buffer.from(JSON.stringify(fullEntry) + '\n', 'utf8');
        let written = 0;
        while (written < line.length) {
          written += fs.writeSync(fd, line, written, line.length - written);
        }
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      try {
        fs.chmodSync(auditPath, 0o600);
      } catch {}
    } catch (err) {
      // B2-L6: an append failure (disk full, perms) used to return
      // the entry as if recorded, with a verifiable-looking hash.
      console.error('[MCP Audit] Failed to append audit entry:', err);
      return { ...fullEntry, recorded: false };
    }
    return { ...fullEntry, recorded: true };
  } finally {
    release();
  }
}

export interface AuditChainVerification {
  valid: boolean;
  totalEntries: number;
  brokenAtIndex?: number;
  brokenEntryId?: string;
  keyError?: string;
  headHash: string;
}

function forEachLineSync(filePath: string, onLine: (line: string) => void): void {
  assertNotSymlink(filePath);
  const fd = fs.openSync(filePath, 'r');
  // Audit B8: verification must not read a device/FIFO as if it
  // were the audit log.
  if (!fs.fstatSync(fd).isFile()) {
    fs.closeSync(fd);
    throw new Error(`Refusing non-regular MCP audit file ${filePath}`);
  }
  const buf = Buffer.allocUnsafe(STREAM_CHUNK_BYTES);
  let leftover: Buffer<ArrayBufferLike> = Buffer.alloc(0);
  try {
    for (;;) {
      const bytesRead = fs.readSync(fd, buf, 0, STREAM_CHUNK_BYTES, null);
      if (bytesRead === 0) break;
      const slice = buf.subarray(0, bytesRead);
      let start = 0;
      let nlIdx = slice.indexOf(0x0a, start);
      while (nlIdx !== -1) {
        const part = slice.subarray(start, nlIdx);
        const lineBuf = leftover.length > 0 ? Buffer.concat([leftover, part]) : part;
        leftover = Buffer.alloc(0);
        const lineStr = lineBuf.toString('utf8').trim();
        if (lineStr.length > 0) {
          onLine(lineStr);
        }
        start = nlIdx + 1;
        nlIdx = slice.indexOf(0x0a, start);
      }
      if (start < slice.length) {
        const rem = slice.subarray(start);
        leftover = leftover.length > 0 ? Buffer.concat([leftover, rem]) : Buffer.from(rem);
      }
    }
    if (leftover.length > 0) {
      const lineStr = leftover.toString('utf8').trim();
      if (lineStr.length > 0) {
        onLine(lineStr);
      }
    }
  } finally {
    fs.closeSync(fd);
  }
}

function readCheckpointMetaSafe(auditPath: string): { present: boolean; meta: AuditCheckpointMeta | null } {
  const cpPath = checkpointFilePath(auditPath);
  if (!fs.existsSync(cpPath)) return { present: false, meta: null };
  try {
    assertAuditFileIsRegularOwned(cpPath);
    const stat = fs.lstatSync(cpPath);
    if (!stat.isFile() || stat.size > 65536 || (stat.mode & 0o777) !== 0o600) {
      return { present: true, meta: null };
    }
    const parsed = JSON.parse(fs.readFileSync(cpPath, 'utf8')) as Partial<AuditCheckpointMeta>;
    if (
      parsed &&
      parsed.version === 1 &&
      typeof parsed.anchorHash === 'string' &&
      /^[a-f0-9]{64}$/.test(parsed.anchorHash) &&
      typeof parsed.checkpointEntryHash === 'string' &&
      /^[a-f0-9]{64}$/.test(parsed.checkpointEntryHash)
    ) {
      if (typeof parsed.metaHmac !== 'string' || !/^[a-f0-9]{64}$/.test(parsed.metaHmac)) {
        return { present: true, meta: null };
      }
      const expected = computeCheckpointMetaHmac(parsed as AuditCheckpointMeta);
      const a = Buffer.from(parsed.metaHmac, 'hex');
      const b = Buffer.from(expected, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return { present: true, meta: null };
      }
      return { present: true, meta: parsed as AuditCheckpointMeta };
    }
  } catch {
    // malformed checkpoint
  }
  return { present: true, meta: null };
}

function verifyAndCollectAuditEntries(collectLimit: number): {
  entries: McpAuditLogEntry[];
  integrity: AuditChainVerification;
} {
  let auditPath: string;
  try {
    auditPath = resolveMcpAuditPath();
  } catch {
    return {
      entries: [],
      integrity: { valid: false, totalEntries: 0, headHash: '' },
    };
  }

  const maxArchives = resolveAuditMaxArchives();
  let highestArchive = 0;
  for (let i = maxArchives; i >= 1; i--) {
    if (fs.existsSync(`${auditPath}.${i}`)) {
      highestArchive = i;
      break;
    }
  }
  const archiveFiles: string[] = [];
  let missingArchiveGap = false;
  for (let i = highestArchive; i >= 1; i--) {
    const candidate = `${auditPath}.${i}`;
    if (!fs.existsSync(candidate)) {
      missingArchiveGap = true;
    } else {
      archiveFiles.push(candidate);
    }
  }

  const cpState = readCheckpointMetaSafe(auditPath);
  const activeExists = fs.existsSync(auditPath);
  let keyLoadError: string | undefined;
  try {
    loadAuditHmacKey();
  } catch (err: any) {
    keyLoadError = err?.message || String(err);
  }
  if (!activeExists && archiveFiles.length === 0 && !cpState.present) {
    if (keyLoadError) {
      return {
        entries: [],
        integrity: { valid: false, totalEntries: 0, keyError: keyLoadError, headHash: GENESIS_HASH },
      };
    }
    return {
      entries: [],
      integrity: { valid: true, totalEntries: 0, headHash: GENESIS_HASH },
    };
  }

  if (keyLoadError) {
    return {
      entries: [],
      integrity: { valid: false, totalEntries: 0, brokenAtIndex: 0, keyError: keyLoadError, headHash: '' },
    };
  }

  if (!activeExists || missingArchiveGap || (cpState.present && !cpState.meta)) {
    return {
      entries: [],
      integrity: { valid: false, totalEntries: 0, brokenAtIndex: 0, headHash: '' },
    };
  }

  const filesToStream = [...archiveFiles, auditPath];
  let totalEntries = 0;
  let expectedPrev = GENESIS_HASH;
  let firstBreak: { index: number; id?: string; headHash: string } | null = null;
  let activeFileFirstEntryVerified = false;
  let activeFileHasLines = false;
  const ring: McpAuditLogEntry[] = [];

  for (let fIdx = 0; fIdx < filesToStream.length; fIdx++) {
    const file = filesToStream[fIdx]!;
    const isActiveFile = fIdx === filesToStream.length - 1;
    let firstInFile = true;

    try {
      forEachLineSync(file, (line) => {
        const currentIndex = totalEntries;
        totalEntries++;
        if (isActiveFile) activeFileHasLines = true;

        let entry: McpAuditLogEntry;
        try {
          entry = JSON.parse(line) as McpAuditLogEntry;
        } catch {
          if (!firstBreak) {
            firstBreak = { index: currentIndex, headHash: expectedPrev };
          }
          firstInFile = false;
          return;
        }

        const checkpoint = isCheckpointEntry(entry);
        // Hunt2 S2-8: entries are collected into the query ring
        // only AFTER they verify (below). The old code collected
        // every parsed entry, so entries after the break point —
        // forged or injected — were returned alongside valid:false.

        if (!firstBreak) {
          if (fIdx === 0 && firstInFile && checkpoint) {
            const anchorPrev = (entry.paramsSummary as Record<string, unknown>).anchorPrevHash;
            const anchorValid = typeof anchorPrev === 'string' && /^[a-f0-9]{64}$/.test(anchorPrev);
            // If no rotated archives exist on disk, an active file starting at a checkpoint
            // must be corroborated by the checkpoint metadata file to prevent genesis spoofing.
            const metaValid =
              archiveFiles.length > 0 ||
              (cpState.meta !== null &&
                cpState.meta.anchorHash === entry.prevHash &&
                cpState.meta.checkpointEntryHash === entry.entryHash);
            if (!anchorValid || !metaValid || entry.prevHash !== anchorPrev) {
              firstBreak = { index: currentIndex, id: entry.id, headHash: entry.entryHash || '' };
              firstInFile = false;
              return;
            }
            expectedPrev = entry.prevHash;
          } else if (fIdx > 0 && firstInFile) {
            if (!checkpoint) {
              firstBreak = { index: currentIndex, id: entry.id, headHash: entry.entryHash || '' };
              firstInFile = false;
              return;
            }
            const anchorPrev = (entry.paramsSummary as Record<string, unknown>).anchorPrevHash;
            if (anchorPrev !== expectedPrev) {
              firstBreak = { index: currentIndex, id: entry.id, headHash: entry.entryHash || '' };
              firstInFile = false;
              return;
            }
          }

          if (isActiveFile && firstInFile) {
            activeFileFirstEntryVerified = true;
            if (cpState.meta) {
              if (
                !checkpoint ||
                entry.prevHash !== cpState.meta.anchorHash ||
                entry.entryHash !== cpState.meta.checkpointEntryHash
              ) {
                firstBreak = { index: currentIndex, id: entry.id, headHash: entry.entryHash || '' };
                firstInFile = false;
                return;
              }
            }
          }

          if (entry.prevHash !== expectedPrev) {
            firstBreak = { index: currentIndex, id: entry.id, headHash: entry.entryHash || '' };
            firstInFile = false;
            return;
          }

          const recomputed = computeEntryHash(entry);
          if (recomputed !== entry.entryHash) {
            firstBreak = { index: currentIndex, id: entry.id, headHash: entry.entryHash || '' };
            firstInFile = false;
            return;
          }

          expectedPrev = entry.entryHash;
          if (collectLimit > 0 && !checkpoint) {
            ring.push(entry);
            if (ring.length > collectLimit) ring.shift();
          }
        }
        firstInFile = false;
      });
    } catch {
      if (!firstBreak) {
        firstBreak = { index: totalEntries, headHash: expectedPrev };
      }
    }
  }

  if (totalEntries === 0 && (archiveFiles.length > 0 || cpState.present)) {
    return {
      entries: [],
      integrity: { valid: false, totalEntries: 0, brokenAtIndex: 0, headHash: '' },
    };
  }

  if (!activeFileHasLines && (archiveFiles.length > 0 || cpState.present)) {
    return {
      entries: ring.reverse(),
      integrity: { valid: false, totalEntries, brokenAtIndex: totalEntries, headHash: expectedPrev },
    };
  }

  if (cpState.present && !activeFileFirstEntryVerified && !firstBreak) {
    firstBreak = { index: totalEntries, headHash: expectedPrev };
  }

  if (firstBreak) {
    return {
      entries: ring.reverse(),
      integrity: {
        valid: false,
        totalEntries,
        brokenAtIndex: firstBreak.index,
        ...(firstBreak.id ? { brokenEntryId: firstBreak.id } : {}),
        headHash: firstBreak.headHash,
      },
    };
  }

  return {
    entries: ring.reverse(),
    integrity: {
      valid: true,
      totalEntries,
      headHash: expectedPrev,
    },
  };
}

export function verifyMcpAuditChain(): AuditChainVerification {
  return verifyAndCollectAuditEntries(0).integrity;
}

export function queryMcpAuditEntries(limit = 100): {
  entries: McpAuditLogEntry[];
  integrity: AuditChainVerification;
} {
  const safeLimit = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 100;
  return verifyAndCollectAuditEntries(safeLimit);
}

function computeLegacySha256EntryHash(entryWithoutHash: Omit<McpAuditLogEntry, 'entryHash'>): string {
  const canonical = JSON.stringify({
    id: entryWithoutHash.id,
    timestamp: entryWithoutHash.timestamp,
    keyId: entryWithoutHash.keyId,
    keyName: entryWithoutHash.keyName,
    agentType: entryWithoutHash.agentType,
    clientIp: entryWithoutHash.clientIp,
    toolName: entryWithoutHash.toolName,
    requiredScope: entryWithoutHash.requiredScope,
    decision: entryWithoutHash.decision,
    denialReason: entryWithoutHash.denialReason ?? null,
    paramsSummary: entryWithoutHash.paramsSummary,
    auditMetadata: entryWithoutHash.auditMetadata ?? null,
    leaseId: entryWithoutHash.leaseId ?? null,
    prevHash: entryWithoutHash.prevHash,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export interface LegacyReanchorResult {
  reanchored: boolean;
  auditPath: string;
  archivedTo?: string;
  legacyEntryCount: number;
  legacyChainValid: boolean;
  legacyHeadHash: string;
  checkpointEntryHash?: string;
  reason?: string;
}

/**
 * Audit #205 (B11): one-time migration helper for upgrades carrying an old
 * unkeyed-SHA-256 mcp-audit.jsonl. Verifies the legacy log offline using
 * unkeyed SHA-256, moves it outside the `.1..N` HMAC archive glob to
 * `mcp-audit.legacy-sha256.<stamp>.jsonl`, and anchors its final hash into a
 * fresh HMAC-SHA256 chain starting with an `audit:checkpoint` entry.
 */
export function reanchorLegacySha256AuditLog(auditPathOverride?: string): LegacyReanchorResult {
  loadAuditHmacKey();
  const auditPath = auditPathOverride ? path.resolve(auditPathOverride) : resolveMcpAuditPath();
  if (!fs.existsSync(auditPath)) {
    return {
      reanchored: false,
      auditPath,
      legacyEntryCount: 0,
      legacyChainValid: true,
      legacyHeadHash: GENESIS_HASH,
      reason: 'No audit log exists yet; fresh HMAC chain will start automatically.',
    };
  }
  assertAuditFileIsRegularOwned(auditPath);

  // Hunt2 suspected: hold the audit lock across read + verify +
  // rename. Reading before taking the lock let concurrent appends
  // land between the read and the rename and be archived
  // uncounted (or lost from the anchored head).
  const release = acquireMcpLockFile(`${auditPath}.lock`);
  try {
  const rawLines = fs
    .readFileSync(auditPath, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (rawLines.length === 0) {
    return {
      reanchored: false,
      auditPath,
      legacyEntryCount: 0,
      legacyChainValid: true,
      legacyHeadHash: GENESIS_HASH,
      reason: 'Audit log is empty.',
    };
  }

  let firstEntry: McpAuditLogEntry;
  try {
    firstEntry = JSON.parse(rawLines[0]!) as McpAuditLogEntry;
  } catch {
    throw new Error(`Cannot re-anchor ${auditPath}: line 1 is not valid JSON`);
  }
  if (computeEntryHash(firstEntry) === firstEntry.entryHash) {
    return {
      reanchored: false,
      auditPath,
      legacyEntryCount: rawLines.length,
      legacyChainValid: true,
      legacyHeadHash: GENESIS_HASH,
      reason: 'Audit log already uses the configured HMAC-SHA256 key.',
    };
  }

  let expectedPrev = GENESIS_HASH;
  let legacyValid = true;
  let lastValidHash = GENESIS_HASH;
  for (const line of rawLines) {
    try {
      const parsed = JSON.parse(line) as McpAuditLogEntry;
      if (parsed.prevHash !== expectedPrev || computeLegacySha256EntryHash(parsed) !== parsed.entryHash) {
        legacyValid = false;
      }
      if (typeof parsed.entryHash === 'string' && /^[a-f0-9]{64}$/.test(parsed.entryHash)) {
        lastValidHash = parsed.entryHash;
        expectedPrev = parsed.entryHash;
      }
    } catch {
      legacyValid = false;
    }
  }

  // Hunt2 suspected: never anchor a legacy chain that does not
  // verify — that laundered a forged legacy log into an
  // HMAC-anchored valid:true chain. Refuse and leave the file
  // untouched for operator investigation.
  if (!legacyValid) {
    return {
      reanchored: false,
      auditPath,
      legacyEntryCount: rawLines.length,
      legacyChainValid: false,
      legacyHeadHash: lastValidHash,
      reason:
        'Legacy SHA-256 audit chain does NOT verify; refusing to re-anchor it. ' +
        'Investigate the log (possible tampering) before any migration.',
    };
  }

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const archivedTo = path.join(path.dirname(auditPath), `mcp-audit.legacy-sha256.${stamp}.jsonl`);
  {
    fs.renameSync(auditPath, archivedTo);
    try {
      fs.chmodSync(archivedTo, 0o600);
    } catch {}

    const rotatedAt = new Date().toISOString();
    const checkpointEntry = buildAuditEntry(
      {
        keyId: 'system',
        keyName: 'legacy-sha256-reanchor',
        agentType: 'system',
        clientIp: '127.0.0.1',
        toolName: 'audit:checkpoint',
        requiredScope: 'mcp:audit',
        decision: 'allowed',
        paramsSummary: {
          _checkpoint: true,
          anchorPrevHash: lastValidHash,
          legacySha256Reanchored: true,
          legacyChainValid: legacyValid,
          legacyEntryCount: rawLines.length,
          rotatedTo: path.basename(archivedTo),
          rotatedAt,
        },
      },
      lastValidHash
    );
    writeFileAtomicSync(auditPath, JSON.stringify(checkpointEntry) + '\n', 0o600);
    const meta: AuditCheckpointMeta = {
      version: 1,
      anchorHash: lastValidHash,
      checkpointEntryHash: checkpointEntry.entryHash,
      rotatedTo: path.basename(archivedTo),
      rotatedAt,
    };
    writeFileAtomicSync(checkpointFilePath(auditPath), JSON.stringify(signCheckpointMeta(meta), null, 2), 0o600);

    return {
      reanchored: true,
      auditPath,
      archivedTo,
      legacyEntryCount: rawLines.length,
      legacyChainValid: legacyValid,
      legacyHeadHash: lastValidHash,
      checkpointEntryHash: checkpointEntry.entryHash,
    };
  }
  } finally {
    release();
  }
}
