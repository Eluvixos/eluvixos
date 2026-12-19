import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import * as util from 'node:util';

import {
  authenticateLdap,
  authenticateLocalAdmin,
  type LdapConfig,
  type AuthResult,
} from '@axonwall/lib/ldap';
import { type UserSession, DEFAULT_ROLES } from '@axonwall/lib/rbac';
import { callAgentApi } from './agent-client';
import {
  ensureDevRuntimeBootstrapped,
  getEtcConfigDir,
  getPersistConfigDir,
  getStateDir,
  isDevRuntime,
} from './dev-paths';
import { passwordChangeRequiredNow } from './auth-guard';
import { stampSessionEpoch } from './session-revocation';

// Audit 2026-12-14 M-15: LDAP must not default to plaintext. The
// default URL is LDAPS on the loopback slapd listener (slapd serves
// ldaps:/// with a local CA; see EnsureStandaloneSlapdTLS), and the
// client verifies the server against that CA when it can be read.
// An operator pointing LDAP_URL at a remote plaintext ldap:// host
// is refused by @axonwall/lib/ldap unless StartTLS is explicitly
// enabled (LDAP_STARTTLS=1).
function loadLdapTlsCa(): { ca: Buffer } | undefined {
  const candidates = [
    process.env.LDAP_CA_CERT?.trim() || undefined,
    path.join(getStateDir(), 'ldap', 'tls', 'ca.crt'),
    '/var/lib/axonwall/ldap/tls/ca.crt',
    path.join(getEtcConfigDir(), 'ldap', 'tls', 'ca.crt'),
  ];
  for (const candidate of candidates) {
    if (!candidate) continue;
    try {
      if (fs.existsSync(candidate)) {
        const data = fs.readFileSync(candidate);
        if (data.length > 0) return { ca: data };
      }
    } catch {}
  }
  return undefined;
}

export const LDAP_CONFIG: LdapConfig = {
  url: process.env.LDAP_URL || 'ldaps://127.0.0.1:636',
  baseDn: process.env.LDAP_BASE_DN || 'dc=axonwall,dc=local',
  bindDn: process.env.LDAP_BIND_DN || 'cn=admin,dc=axonwall,dc=local',
  bindPassword: process.env.LDAP_BIND_PASSWORD || '',
  startTls: process.env.LDAP_STARTTLS === '1' || process.env.LDAP_STARTTLS === 'true',
  tlsOptions: loadLdapTlsCa(),
  userSearchFilter: process.env.LDAP_USER_FILTER || '(&(objectClass=inetOrgPerson)(uid={{username}}))',
  groupSearchFilter: process.env.LDAP_GROUP_FILTER || '(&(objectClass=groupOfNames)(member={{userDn}}))',
  groupRoleMap: {
    admins: 'admin',
    operators: 'operator',
    auditors: 'readonly',
    'axonwall-admin': 'admin',
    'axonwall-operator': 'operator',
    'axonwall-readonly': 'readonly',
    'axonwall-vpn': 'vpn_user',
    vpn: 'vpn_user',
  },
};

function getMfaEnvPaths(): string[] {
  return Array.from(
    new Set([path.join(getPersistConfigDir(), 'mfa.env'), path.join(getEtcConfigDir(), 'mfa.env')])
  );
}

export function writeAuthFileSafe(filePath: string, content: string, mode = 0o600): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o775 });
  }
  const base = path.basename(filePath);
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', mode);
    fs.writeFileSync(fd, content, 'utf8');
    try {
      fs.fsyncSync(fd);
    } catch {}
    fs.closeSync(fd);
    fd = null;
    try {
      fs.chmodSync(tmpPath, mode);
    } catch {}
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {}
    throw err;
  }
}

export function readMfaEnv(): Map<string, string> {
  const values = new Map<string, string>();
  for (const mfaPath of getMfaEnvPaths()) {
    try {
      if (!fs.existsSync(mfaPath)) continue;
      for (const line of fs.readFileSync(mfaPath, 'utf-8').split('\n')) {
        const trimmed = line.trim();
        const eq = trimmed.indexOf('=');
        if (eq > 0 && !values.has(trimmed.substring(0, eq))) {
          values.set(trimmed.substring(0, eq), trimmed.substring(eq + 1));
        }
      }
    } catch {}
  }
  return values;
}

function normalizeIpLiteral(raw: string | null | undefined): string {
  if (!raw) return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  const stripped =
    trimmed.startsWith('::ffff:') && net.isIPv4(trimmed.slice(7)) ? trimmed.slice(7) : trimmed;
  return net.isIP(stripped) ? stripped : '';
}

// Audit 2026-12-14 L-08: session/OIDC cookies must be Secure whenever
// the request arrived over HTTPS — in any environment, not only
// NODE_ENV=production — and must never be set over plain HTTP in
// production (fail closed). HTTPS is detected from the forwarded
// proto (when a proxy sets it), or from an https: Origin/Referer.
// Trusting x-forwarded-proto=https is safe in the only direction an
// attacker can push it: forging "https" merely marks the cookie
// Secure, which can only restrict where the browser sends it.
// Hunt S1B-5: the "http" direction is NOT safe ungated — forging it
// refused cookie issuance in production (login DoS behind a proxy
// that forwards client headers) and minted non-Secure cookies
// outside production. Honor proto=http only behind a trusted proxy.
export function isHttpsRequest(reqHeaders: Pick<Headers, 'get'>): boolean {
  const proto = reqHeaders.get('x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase();
  if (proto === 'https') return true;
  const trustProxy =
    process.env.AXONWALL_TRUST_PROXY === '1' || process.env.AXONWALL_TRUST_PROXY === 'true';
  if (proto === 'http' && trustProxy) return false;
  const origin = reqHeaders.get('origin') || reqHeaders.get('referer') || '';
  return origin.toLowerCase().startsWith('https://');
}

export interface SessionCookieSecurity {
  /** Set Secure=true on the cookie. */
  secure: boolean;
  /** True when the cookie must not be set at all (plain HTTP in production). */
  refuse: boolean;
}

export function resolveSessionCookieSecurity(
  reqHeaders: Pick<Headers, 'get'>
): SessionCookieSecurity {
  if (isHttpsRequest(reqHeaders)) return { secure: true, refuse: false };
  if (process.env.NODE_ENV === 'production') {
    return { secure: false, refuse: true };
  }
  return { secure: false, refuse: false };
}

/**
 * Extracts a client IP from request headers only when behind an explicitly
 * trusted reverse proxy (`AXONWALL_TRUST_PROXY=1` or `true`), mirroring the
 * proxy gate in `middleware.ts` and `oidc.ts`.
 */
export function extractClientIpFromHeaders(reqHeaders: Pick<Headers, 'get'>): string | undefined {
  const trustProxy =
    process.env.AXONWALL_TRUST_PROXY === '1' || process.env.AXONWALL_TRUST_PROXY === 'true';
  if (!trustProxy) {
    return undefined;
  }
  const rawXff = reqHeaders.get('x-forwarded-for');
  if (rawXff) {
    const parts = rawXff
      .split(',')
      .map((p) => normalizeIpLiteral(p))
      .filter(Boolean);
    const rightmost = parts[parts.length - 1];
    if (rightmost) return rightmost;
  }
  const realIp = normalizeIpLiteral(reqHeaders.get('x-real-ip'));
  if (realIp) return realIp;
  return undefined;
}

/**
 * Hunt S1B-1: bucket key for logins whose client IP cannot be
 * resolved (no trusted proxy headers, no socket peer exposed by the
 * runtime). All such attempts share one per-IP lockout record with a
 * higher threshold (LOGIN_SHARED_IP_MAX_FAILURES) so password
 * spraying is still throttled in direct-to-appliance deployments
 * without letting a handful of failures lock out every login.
 */
export const SHARED_LOGIN_IP_BUCKET = 'shared:no-peer';

/**
 * Hunt S1B-1: resolve the client IP for the per-IP login lockout
 * from the request itself. Forwarding headers are honored only
 * behind a trusted proxy (AXONWALL_TRUST_PROXY) or when the socket
 * peer is loopback (a local reverse proxy, mirroring
 * headscale-network resolveClientIp); otherwise the socket peer
 * address is used when the runtime exposes it. Returns undefined
 * when neither is available — callers fall back to
 * SHARED_LOGIN_IP_BUCKET so the per-IP counter still engages.
 */
export function extractClientIp(req: Request): string | undefined {
  const rawPeer =
    (req as { ip?: string }).ip ??
    (req as { socket?: { remoteAddress?: string } }).socket?.remoteAddress;
  const peerIp = normalizeIpLiteral(rawPeer);
  const trustProxy =
    process.env.AXONWALL_TRUST_PROXY === '1' ||
    process.env.AXONWALL_TRUST_PROXY === 'true' ||
    peerIp === '127.0.0.1' ||
    peerIp === '::1';
  if (trustProxy) {
    const rawXff = req.headers.get('x-forwarded-for');
    if (rawXff) {
      const parts = rawXff
        .split(',')
        .map((p) => normalizeIpLiteral(p))
        .filter(Boolean);
      const rightmost = parts[parts.length - 1];
      if (rightmost) return rightmost;
    }
    const realIp = normalizeIpLiteral(req.headers.get('x-real-ip'));
    if (realIp) return realIp;
  }
  return peerIp || undefined;
}

/**
 * Resolves the local admin TOTP secret, always preferring on-disk mfa.env
 * over process.env. An explicit LOCAL_ADMIN_MFA_DISABLED=1 marker in mfa.env
 * suppresses process.env.LOCAL_ADMIN_MFA_SECRET (without being tripped by
 * per-user MFA_SECRET_LOCAL_* / MFA_SECRET_LDAP_* or LAST_STEP entries).
 */
export function getMfaSecret(): string | undefined {
  const mfaEnv = readMfaEnv();
  const disabled = mfaEnv.get('LOCAL_ADMIN_MFA_DISABLED')?.trim().toLowerCase();
  if (disabled === '1' || disabled === 'true') {
    return undefined;
  }
  const diskSecret = mfaEnv.get('LOCAL_ADMIN_MFA_SECRET')?.trim();
  if (diskSecret) {
    return diskSecret;
  }
  return process.env.LOCAL_ADMIN_MFA_SECRET?.trim() || undefined;
}

export function writeMfaEnv(updates: Record<string, string | undefined>): void {
  const values = readMfaEnv();
  for (const [k, v] of Object.entries(updates)) {
    if (v === undefined) values.delete(k);
    else values.set(k, v);
  }
  const entries = [...values.entries()].map(([k, v]) => `${k}=${v}`);
  const content = entries.length > 0 ? entries.join('\n') + '\n' : '';
  let written = 0;
  let lastErr: unknown;
  for (const mfaPath of getMfaEnvPaths()) {
    try {
      writeAuthFileSafe(mfaPath, content, 0o600);
      written += 1;
    } catch (err) {
      lastErr = err;
    }
  }
  if (written === 0) {
    throw lastErr instanceof Error
      ? lastErr
      : new Error('Unable to persist mfa.env to any configured axonwall directory');
  }
}

export function disableLocalAdminMfa(): void {
  writeMfaEnv({
    LOCAL_ADMIN_MFA_DISABLED: '1',
    LOCAL_ADMIN_MFA_SECRET: undefined,
    LOCAL_ADMIN_MFA_LAST_STEP: undefined,
  });
}

export function totpPlugins() {
  const { NobleCryptoPlugin, ScureBase32Plugin } = require('otplib');
  return { crypto: new NobleCryptoPlugin(), base32: new ScureBase32Plugin() };
}

// Audit A3: per-user MFA secrets for 'local' and 'ldap' accounts, stored
// in mfa.env alongside the break-glass admin's LOCAL_ADMIN_MFA_SECRET.
// Keys encode the normalized lowercase username bijectively in uppercase hex
// so usernames differing only in punctuation (e.g. alice-bob vs alice_bob vs
// alice.bob) never collide.
function userMfaKey(username: string, source: string, kind: 'SECRET' | 'LAST_STEP'): string {
  const norm = username.trim().toLowerCase();
  const hexUser = Buffer.from(norm, 'utf8').toString('hex').toUpperCase();
  const safeSource = source.trim().toUpperCase().replace(/[^A-Z0-9]/g, '_');
  return `MFA_${kind}_${safeSource}_${hexUser}`;
}

export function userMfaLastStepKey(username: string, source: string): string {
  return userMfaKey(username, source, 'LAST_STEP');
}

export function getUserMfaSecret(username: string, source: string): string | undefined {
  if (source === 'local_admin') return getMfaSecret();
  const secret = readMfaEnv().get(userMfaKey(username, source, 'SECRET'));
  return secret && secret.trim() ? secret.trim() : undefined;
}

export function writeUserMfaSecret(username: string, source: string, secret: string): void {
  const cleanSecret = secret.trim();
  if (source === 'local_admin') {
    if (!cleanSecret) {
      disableLocalAdminMfa();
      return;
    }
    writeMfaEnv({
      LOCAL_ADMIN_MFA_SECRET: cleanSecret,
      LOCAL_ADMIN_MFA_LAST_STEP: '0',
      LOCAL_ADMIN_MFA_DISABLED: undefined,
    });
    return;
  }
  if (!cleanSecret) {
    writeMfaEnv({
      [userMfaKey(username, source, 'SECRET')]: undefined,
      [userMfaKey(username, source, 'LAST_STEP')]: undefined,
    });
    return;
  }
  writeMfaEnv({
    [userMfaKey(username, source, 'SECRET')]: cleanSecret,
    [userMfaKey(username, source, 'LAST_STEP')]: '0',
  });
}

export async function verifyTotpCode(
  secret: string,
  token: string,
  lastStepKey = 'LOCAL_ADMIN_MFA_LAST_STEP'
): Promise<boolean> {
  const { verify } = require('otplib');
  const lastStep = Number(readMfaEnv().get(lastStepKey) || 0);
  const options: Record<string, unknown> = { secret, token, ...totpPlugins(), epochTolerance: 30 };
  if (lastStep > 0) options.afterTimeStep = lastStep;
  const result = await verify(options);
  if (!result.valid) return false;
  if (typeof result.timeStep === 'number' && result.timeStep > lastStep) {
    // Hunt S1B-6: re-read the persisted step and write the new one
    // with no await in between, so two concurrent logins in this
    // process cannot both spend the same code. A failed write fails
    // closed — previously the error was swallowed and the code
    // stayed replayable for its whole window.
    const persistedStep = Number(readMfaEnv().get(lastStepKey) || 0);
    if (result.timeStep <= persistedStep) return false;
    try {
      writeMfaEnv({ [lastStepKey]: String(result.timeStep) });
    } catch {
      return false;
    }
  }
  return true;
}

// Audit A7: shared password-strength rule for the break-glass admin
// (auth.ts) and self-service directory passwords (mesh/self/password).
// Minimum 12 characters, at least 3 of 4 character classes, never the
// current password again, never containing the default 'axonwall'.
// Audit A7 (history, #192): reuse is additionally checked against a
// history of the last PASSWORD_HISTORY_LENGTH passwords below —
// validateStrongPassword still covers the current password, and
// checkPasswordHistory covers the older ones.
export function validateStrongPassword(password: string, currentPassword?: string): string | null {
  if (typeof password !== 'string' || password.length < 12) {
    return 'New password must be at least 12 characters long';
  }
  if (/[\r\n\x00]/.test(password)) {
    return 'Password contains invalid control characters';
  }
  const classes = [
    /[a-z]/.test(password),
    /[A-Z]/.test(password),
    /[0-9]/.test(password),
    /[^a-zA-Z0-9]/.test(password),
  ].filter(Boolean).length;
  if (classes < 3) {
    return 'New password must use at least 3 of: lowercase, uppercase, digits, symbols';
  }
  if (password.toLowerCase().includes('axonwall')) {
    return 'You cannot reuse the default password';
  }
  if (currentPassword && password === currentPassword) {
    return 'New password must be different from the current password';
  }
  return null;
}

// Audit A7 (history, #192): password-history store.
//
// validateStrongPassword above rejects only the *current* password, so
// a user could previously cycle new -> old -> new and defeat the reuse
// rule. The history below keeps the last PASSWORD_HISTORY_LENGTH
// scrypt hashes per user and rejects any new password matching one of
// them. History is additive: the 12-char / complexity /
// current-password checks are unchanged and still run first.
//
// Storage mirrors the file's other file-backed auth state
// (login-failures.json): one `password-history.json` in the state dir
// and one in the etc config dir, written atomically via
// writeAuthFileSafe with mode 0o600 — the entries are password hashes,
// so they get the same treatment as admin.env / mfa.env, not the
// 0o660 of the lockout counters. File shape (newest first per user):
//   { "version": 1, "users": { "<source>:<lowercase username>": ["scrypt$<salt hex>$<hash hex>", ...] } }
// The key format mirrors session userIds (`local:<username>`); JSON
// object keys take any punctuation, so unlike the mfa.env keys no hex
// encoding is needed, and usernames differing only in case deliberately
// collide, matching login keying (`username.toLowerCase()`).
//
// Hash format is exactly the one changeAdminPasswordAction already
// wrote to admin.env: scrypt N=16384, r=8, p=1, keyLen=64, 16-byte
// random salt, `scrypt$<salt hex>$<hash hex>`. The salt is stored and
// reused as the hex *string* (not raw bytes) in both hash and verify,
// matching the original `crypto.scryptSync(password, saltHex, 64)` call.
//
// Callers must check history only AFTER the current password has been
// verified (see auth.ts), so history membership cannot be probed
// without knowing the current password, and must rotate the history
// only AFTER the new password has been persisted, so a failed change
// never records a password that is not in effect.
export const PASSWORD_HISTORY_LENGTH = 5;
const PASSWORD_HISTORY_MAX_USERS = 2000;

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SCRYPT_SALT_BYTES = 16;

const scryptPromise = util.promisify(
  (
    password: crypto.BinaryLike,
    salt: crypto.BinaryLike,
    keylen: number,
    options: crypto.ScryptOptions,
    cb: (err: Error | null, derivedKey: Buffer) => void
  ) => crypto.scrypt(password, salt, keylen, options, cb)
);

async function scryptHashAsync(password: string, saltHex: string): Promise<string> {
  // Options passed explicitly (never rely on scrypt defaults):
  // N=16384, r=8, p=1, keyLen=64 — the parameters auth.ts has used
  // for admin.env since PR #241. Avoids blocking the Node event loop.
  const buf = await scryptPromise(password, saltHex, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return buf.toString('hex');
}

export async function hashPasswordScrypt(password: string): Promise<string> {
  const salt = crypto.randomBytes(SCRYPT_SALT_BYTES).toString('hex');
  return `scrypt$${salt}$${await scryptHashAsync(password, salt)}`;
}

export function isScryptPasswordHash(value: string): boolean {
  if (typeof value !== 'string') return false;
  const parts = value.split('$');
  return (
    parts.length === 3 &&
    parts[0] === 'scrypt' &&
    /^[0-9a-f]+$/.test(parts[1]) &&
    parts[1].length === SCRYPT_SALT_BYTES * 2 &&
    /^[0-9a-f]+$/.test(parts[2]) &&
    parts[2].length === SCRYPT_KEYLEN * 2
  );
}

export async function verifyPasswordAgainstScryptHash(
  password: string,
  storedHash: string
): Promise<boolean> {
  if (!isScryptPasswordHash(storedHash)) return false;
  const [, saltHex, expectedHex] = storedHash.split('$');
  let actual: Buffer;
  try {
    actual = Buffer.from(await scryptHashAsync(password, saltHex), 'hex');
  } catch {
    return false;
  }
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function passwordHistoryKey(username: string, source: string): string {
  const user = typeof username === 'string' ? username.trim().toLowerCase() : '';
  const src = typeof source === 'string' ? source.trim().toLowerCase() : '';
  if (!user || !src) return '';
  return `${src}:${user}`;
}

function getPasswordHistoryPaths(): string[] {
  return Array.from(
    new Set([
      path.join(getStateDir(), 'password-history.json'),
      path.join(getEtcConfigDir(), 'password-history.json'),
    ])
  );
}

type PasswordHistoryFile = {
  version?: number;
  updatedAt?: number;
  users?: Record<string, string[]>;
};

let passwordHistoryChain: Promise<void> = Promise.resolve();
function withPasswordHistoryLock<T>(fn: () => Promise<T> | T): Promise<T> {
  const run = passwordHistoryChain.then(fn, fn);
  passwordHistoryChain = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

function loadPasswordHistory(): Map<string, string[]> {
  const candidates: Array<{ updatedAt: number; users: Record<string, string[]> }> = [];
  for (const p of getPasswordHistoryPaths()) {
    try {
      if (!fs.existsSync(p)) continue;
      const st = fs.statSync(p);
      const parsed = JSON.parse(fs.readFileSync(p, 'utf-8')) as PasswordHistoryFile;
      if (!parsed || typeof parsed !== 'object' || typeof parsed.users !== 'object' || !parsed.users) {
        continue;
      }
      const updatedAt =
        typeof parsed.updatedAt === 'number' && Number.isFinite(parsed.updatedAt)
          ? parsed.updatedAt
          : st.mtimeMs;
      candidates.push({ updatedAt, users: parsed.users });
    } catch {}
  }
  // Merge newest file first so a stale mirror after a partial write failure
  // never truncates newer entries written to the surviving location.
  candidates.sort((a, b) => b.updatedAt - a.updatedAt);

  const history = new Map<string, string[]>();
  for (const c of candidates) {
    for (const [key, entries] of Object.entries(c.users)) {
      if (!Array.isArray(entries)) continue;
      const clean = entries.filter((e) => isScryptPasswordHash(e));
      if (clean.length === 0) continue;
      const existing = history.get(key) ?? [];
      for (const entry of clean) {
        if (!existing.includes(entry)) existing.push(entry);
      }
      history.set(key, existing.slice(0, PASSWORD_HISTORY_LENGTH));
    }
  }
  return history;
}

function persistPasswordHistory(history: Map<string, string[]>): boolean {
  // Evict the least-recently-touched users first (Map keeps insertion
  // order; callers re-set the touched key so it sorts last).
  while (history.size > PASSWORD_HISTORY_MAX_USERS) {
    const oldest = history.keys().next().value;
    if (oldest === undefined) break;
    history.delete(oldest);
  }
  const payload =
    JSON.stringify(
      { version: 1, updatedAt: Date.now(), users: Object.fromEntries(history) },
      null,
      2
    ) + '\n';
  let written = 0;
  for (const p of getPasswordHistoryPaths()) {
    try {
      writeAuthFileSafe(p, payload, 0o600);
      written++;
    } catch (err) {
      console.error(`Failed to persist password history to ${p}: ${err}`);
    }
  }
  if (written === 0) {
    console.error('[auth-internal] CRITICAL: Failed to persist password history to any configured path');
    return false;
  }
  return true;
}

export function getPasswordHistory(username: string, source: string): string[] {
  const key = passwordHistoryKey(username, source);
  if (!key) return [];
  return [...(loadPasswordHistory().get(key) ?? [])];
}

export async function isPasswordInHistory(
  password: string,
  username: string,
  source: string
): Promise<boolean> {
  if (typeof password !== 'string' || !password) return false;
  for (const entry of getPasswordHistory(username, source)) {
    if (await verifyPasswordAgainstScryptHash(password, entry)) return true;
  }
  return false;
}

export async function checkPasswordHistory(
  password: string,
  username: string,
  source: string
): Promise<string | null> {
  if (await isPasswordInHistory(password, username, source)) {
    return `New password must not match any of your last ${PASSWORD_HISTORY_LENGTH} passwords`;
  }
  return null;
}

// Prepend the previous password's stored hash to the user's history
// (newest first, capped at PASSWORD_HISTORY_LENGTH). The entry is
// stored verbatim — it is already a scrypt hash in the canonical
// format. Never throws: a history-write failure is logged by
// persistPasswordHistory and must not fail a password change that
// already succeeded.
export async function recordPasswordHistoryHash(
  username: string,
  source: string,
  previousHash: string
): Promise<void> {
  if (!isScryptPasswordHash(previousHash)) return;
  const key = passwordHistoryKey(username, source);
  if (!key) return;
  await withPasswordHistoryLock(() => {
    try {
      const history = loadPasswordHistory();
      const entries = (history.get(key) ?? []).filter((e) => e !== previousHash);
      entries.unshift(previousHash);
      history.delete(key);
      history.set(key, entries.slice(0, PASSWORD_HISTORY_LENGTH));
      persistPasswordHistory(history);
    } catch {}
  });
}

// Same rotation, for callers that do not hold the previous stored hash
// (e.g. directory users whose password lives in the daemon/LDAP, not
// in admin.env): the just-verified current plaintext is hashed first
// with the same parameters/format, then recorded.
export async function recordPasswordHistoryPassword(
  username: string,
  source: string,
  previousPlaintext: string
): Promise<void> {
  if (typeof previousPlaintext !== 'string' || !previousPlaintext) return;
  const hashed = await hashPasswordScrypt(previousPlaintext);
  await recordPasswordHistoryHash(username, source, hashed);
}

export async function clearPasswordHistory(username: string, source: string): Promise<void> {
  const key = passwordHistoryKey(username, source);
  if (!key) return;
  await withPasswordHistoryLock(() => {
    try {
      const history = loadPasswordHistory();
      if (!history.delete(key)) return;
      persistPasswordHistory(history);
    } catch {}
  });
}

const PASSWORD_CHANGE_MAX_ATTEMPTS = 10;
const PASSWORD_CHANGE_WINDOW_MS = 5 * 60 * 1000;
const passwordChangeAttempts = new Map<string, { count: number; resetAt: number }>();

export function resetPasswordChangeRateLimitsForTests(): void {
  passwordChangeAttempts.clear();
}

export function checkPasswordChangeThrottle(username: string, clientIp?: string): string | null {
  const now = Date.now();
  for (const [k, rec] of passwordChangeAttempts.entries()) {
    if (rec.resetAt <= now) passwordChangeAttempts.delete(k);
  }
  const keys = [
    username ? `user:${username.trim().toLowerCase()}` : '',
    clientIp ? `ip:${clientIp.trim().toLowerCase()}` : '',
  ].filter(Boolean);

  for (const k of keys) {
    const rec = passwordChangeAttempts.get(k);
    if (rec && rec.resetAt > now && rec.count >= PASSWORD_CHANGE_MAX_ATTEMPTS) {
      return 'Too many password change attempts; please try again later';
    }
  }
  for (const k of keys) {
    const rec = passwordChangeAttempts.get(k);
    if (!rec || rec.resetAt <= now) {
      passwordChangeAttempts.set(k, { count: 1, resetAt: now + PASSWORD_CHANGE_WINDOW_MS });
    } else {
      rec.count++;
    }
  }
  return null;
}

const LOGIN_MAX_FAILURES = 5;
// Hunt S1B-1: higher cap for the shared no-peer bucket — it aggregates
// every unresolvable client, so the per-IP threshold of 5 would be a
// trivial global login DoS; 50/5min still throttles spraying.
const LOGIN_SHARED_IP_MAX_FAILURES = 50;
const LOGIN_LOCKOUT_MS = 5 * 60 * 1000;
const LOGIN_FAILURE_MAX_ENTRIES = 2000;
const loginFailures = new Map<string, { count: number; lockedUntil: number; lastAttemptAt: number }>();
const loginChains = new Map<string, Promise<void>>();
const loginInFlightCounts = new Map<string, number>();

// Audit A4: the same counter, keyed by client IP. A per-username lockout
// alone lets an attacker spray one password across thousands of
// usernames (and lets anyone lock the break-glass admin out at will);
// a per-IP lockout throttles the spray itself. The IP is supplied by
// extractClientIpFromHeaders (when AXONWALL_TRUST_PROXY=1/true).
const loginIpFailures = new Map<string, { count: number; lockedUntil: number; lastAttemptAt: number }>();
const loginIpInFlightCounts = new Map<string, number>();

export type AuthAttemptResult = AuthResult & { statusCode?: number };

export function resetLoginFailuresForTests(): void {
  loginFailures.clear();
  loginIpFailures.clear();
  loginInFlightCounts.clear();
  loginIpInFlightCounts.clear();
  loginChains.clear();
}

function pruneExpiredLoginFailures(now: number) {
  for (const [k, rec] of loginFailures) {
    const expiredLockout = rec.lockedUntil > 0 && rec.lockedUntil <= now;
    const staleUnlocked = rec.lockedUntil === 0 && now - rec.lastAttemptAt >= LOGIN_LOCKOUT_MS;
    if (expiredLockout || staleUnlocked) {
      loginFailures.delete(k);
    }
  }
  for (const [k, rec] of loginIpFailures) {
    const expiredLockout = rec.lockedUntil > 0 && rec.lockedUntil <= now;
    const staleUnlocked = rec.lockedUntil === 0 && now - rec.lastAttemptAt >= LOGIN_LOCKOUT_MS;
    if (expiredLockout || staleUnlocked) {
      loginIpFailures.delete(k);
    }
  }
}

// Audit A4: lockout state used to live only in a process-local Map, so
// a restart cleared every lockout. Persist it (best-effort) to the
// same state/etc dirs as the session-epoch files, mirroring the
// appliance's other file-backed auth state. A disk failure must never
// break login itself, so all of this swallows errors.
type LoginFailureRecord = { count: number; lockedUntil: number; lastAttemptAt: number };

function getLoginFailurePaths(): string[] {
  return Array.from(
    new Set([
      path.join(getStateDir(), 'login-failures.json'),
      path.join(getEtcConfigDir(), 'login-failures.json'),
    ])
  );
}

function loadLoginFailuresFromDisk(): void {
  const now = Date.now();
  for (const p of getLoginFailurePaths()) {
    try {
      const parsed = JSON.parse(fs.readFileSync(p, 'utf-8')) as {
        users?: Record<string, LoginFailureRecord>;
        ips?: Record<string, LoginFailureRecord>;
      };
      if (!parsed || typeof parsed !== 'object') continue;
      for (const [mapName, target] of [
        ['users', loginFailures],
        ['ips', loginIpFailures],
      ] as const) {
        const records = parsed[mapName];
        if (!records || typeof records !== 'object') continue;
        let loaded = 0;
        for (const [k, rec] of Object.entries(records)) {
          // Hunt S1B-7: sanity-cap persisted records on load. A planted
          // or corrupt file must not lock an account for years, carry
          // absurd counts, or bloat the in-memory map without bound.
          if (loaded >= LOGIN_FAILURE_MAX_ENTRIES) break;
          if (!rec || typeof rec.count !== 'number' || typeof rec.lockedUntil !== 'number') continue;
          if (!Number.isFinite(rec.count) || rec.count < 0 || rec.count > 1000) continue;
          if (!Number.isFinite(rec.lockedUntil) || rec.lockedUntil < 0) continue;
          if (rec.lockedUntil > now + LOGIN_LOCKOUT_MS) continue;
          if (rec.lockedUntil > 0 && rec.lockedUntil <= now) continue;
          loaded += 1;
          const existing = target.get(k);
          if (!existing || rec.lockedUntil > existing.lockedUntil || rec.count > existing.count) {
            target.set(k, {
              count: rec.count,
              lockedUntil: rec.lockedUntil,
              lastAttemptAt: rec.lastAttemptAt || now,
            });
          }
        }
      }
    } catch {}
  }
  pruneExpiredLoginFailures(now);
}

function persistLoginFailures(): void {
  try {
    pruneExpiredLoginFailures(Date.now());
    const payload =
      JSON.stringify({
        users: Object.fromEntries(loginFailures),
        ips: Object.fromEntries(loginIpFailures),
      }) + '\n';
    for (const p of getLoginFailurePaths()) {
      try {
        writeAuthFileSafe(p, payload, 0o600);
      } catch {}
    }
  } catch {}
}

async function withSerializedAuthKey<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const prev = loginChains.get(key) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = prev.then(
    () => gate,
    () => gate
  );
  loginChains.set(key, tail);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (loginChains.get(key) === tail) {
      loginChains.delete(key);
    }
  }
}

export async function performAuthentication(
  username: string,
  password: string,
  totpCode?: string,
  // Audit A4: client IP for the per-IP lockout (login route supplies
  // it; server actions pass undefined). Never trust it for identity —
  // it only throttles guessing.
  clientIp?: string
): Promise<AuthAttemptResult> {
  if (typeof username !== 'string' || typeof password !== 'string') {
    return { success: false, error: 'Username and password are required' };
  }
  const key = username.toLowerCase();
  const ipKey = typeof clientIp === 'string' && clientIp.trim() ? clientIp.trim() : undefined;
  const ipMaxFailures =
    ipKey === SHARED_LOGIN_IP_BUCKET ? LOGIN_SHARED_IP_MAX_FAILURES : LOGIN_MAX_FAILURES;
  const now = Date.now();
  // Audit A4: reload persisted lockouts so a restart does not clear them.
  loadLoginFailuresFromDisk();
  pruneExpiredLoginFailures(now);

  const initialRecord = loginFailures.get(key);
  if (initialRecord && initialRecord.lockedUntil > now) {
    return {
      success: false,
      statusCode: 429,
      error: 'Too many failed sign-in attempts. Try again in a few minutes.',
    };
  }
  // Audit A4: per-IP lockout, checked alongside the per-username one.
  const initialIpRecord = ipKey ? loginIpFailures.get(ipKey) : undefined;
  if (initialIpRecord && initialIpRecord.lockedUntil > now) {
    return {
      success: false,
      statusCode: 429,
      error: 'Too many failed sign-in attempts. Try again in a few minutes.',
    };
  }
  if (!initialRecord && loginFailures.size >= LOGIN_FAILURE_MAX_ENTRIES) {
    return {
      success: false,
      statusCode: 429,
      error: 'Too many authentication attempts. Try again in a few minutes.',
    };
  }
  if (ipKey && !initialIpRecord && loginIpFailures.size >= LOGIN_FAILURE_MAX_ENTRIES) {
    return {
      success: false,
      statusCode: 429,
      error: 'Too many authentication attempts. Try again in a few minutes.',
    };
  }

  const activeCount = initialRecord && initialRecord.lockedUntil === 0 ? initialRecord.count : 0;
  const inFlight = loginInFlightCounts.get(key) ?? 0;
  if (!loginInFlightCounts.has(key) && loginInFlightCounts.size >= LOGIN_FAILURE_MAX_ENTRIES) {
    return {
      success: false,
      statusCode: 429,
      error: 'Too many authentication attempts. Try again in a few minutes.',
    };
  }
  if (activeCount + inFlight >= LOGIN_MAX_FAILURES) {
    return {
      success: false,
      statusCode: 429,
      error: 'Too many failed sign-in attempts. Try again in a few minutes.',
    };
  }

  const ipActiveCount = initialIpRecord && initialIpRecord.lockedUntil === 0 ? initialIpRecord.count : 0;
  const ipInFlight = ipKey ? (loginIpInFlightCounts.get(ipKey) ?? 0) : 0;
  if (ipKey) {
    if (!loginIpInFlightCounts.has(ipKey) && loginIpInFlightCounts.size >= LOGIN_FAILURE_MAX_ENTRIES) {
      return {
        success: false,
        statusCode: 429,
        error: 'Too many authentication attempts. Try again in a few minutes.',
      };
    }
    if (ipActiveCount + ipInFlight >= ipMaxFailures) {
      return {
        success: false,
        statusCode: 429,
        error: 'Too many failed sign-in attempts. Try again in a few minutes.',
      };
    }
  }

  loginInFlightCounts.set(key, inFlight + 1);
  if (ipKey) {
    loginIpInFlightCounts.set(ipKey, ipInFlight + 1);
  }
  try {
    return await withSerializedAuthKey(key, async () => {
      const preNow = Date.now();
      pruneExpiredLoginFailures(preNow);
      const currentRec = loginFailures.get(key);
      if (currentRec && currentRec.lockedUntil > preNow) {
        return {
          success: false,
          statusCode: 429,
          error: 'Too many failed sign-in attempts. Try again in a few minutes.',
        };
      }
      const currentIpRec = ipKey ? loginIpFailures.get(ipKey) : undefined;
      if (currentIpRec && currentIpRec.lockedUntil > preNow) {
        return {
          success: false,
          statusCode: 429,
          error: 'Too many failed sign-in attempts. Try again in a few minutes.',
        };
      }
      if (!currentRec && loginFailures.size >= LOGIN_FAILURE_MAX_ENTRIES) {
        return {
          success: false,
          statusCode: 429,
          error: 'Too many authentication attempts. Try again in a few minutes.',
        };
      }
      if (ipKey && !currentIpRec && loginIpFailures.size >= LOGIN_FAILURE_MAX_ENTRIES) {
        return {
          success: false,
          statusCode: 429,
          error: 'Too many authentication attempts. Try again in a few minutes.',
        };
      }

      const result = await performAuthenticationInner(username, password, totpCode);
      const postNow = Date.now();
      const latestRecord = loginFailures.get(key);
      if (latestRecord && latestRecord.lockedUntil > postNow) {
        return {
          success: false,
          statusCode: 429,
          error: 'Too many failed sign-in attempts. Try again in a few minutes.',
        };
      }
      const latestIpRecord = ipKey ? loginIpFailures.get(ipKey) : undefined;
      if (latestIpRecord && latestIpRecord.lockedUntil > postNow) {
        return {
          success: false,
          statusCode: 429,
          error: 'Too many failed sign-in attempts. Try again in a few minutes.',
        };
      }
      if (result.success) {
        loginFailures.delete(key);
        // Audit A4: a success clears the username lockout (existing
        // behaviour) and persists that clearing; the per-IP record is
        // deliberately NOT cleared — one valid login must not reset
        // the spray throttle for every other username from that IP.
        persistLoginFailures();
      } else {
        pruneExpiredLoginFailures(postNow);
        if (!loginFailures.has(key) && loginFailures.size >= LOGIN_FAILURE_MAX_ENTRIES) {
          return {
            success: false,
            statusCode: 429,
            error: 'Too many authentication attempts. Try again in a few minutes.',
          };
        }
        if (ipKey && !loginIpFailures.has(ipKey) && loginIpFailures.size >= LOGIN_FAILURE_MAX_ENTRIES) {
          return {
            success: false,
            statusCode: 429,
            error: 'Too many authentication attempts. Try again in a few minutes.',
          };
        }
        // W-M4: once a prior lockout expires (lockedUntil > 0 && lockedUntil <= postNow),
        // reset the failure counter instead of immediately re-locking on the next typo.
        const freshLatest = loginFailures.get(key);
        const activeUnexpiredCount =
          freshLatest && freshLatest.lockedUntil === 0 ? freshLatest.count : 0;
        const count = activeUnexpiredCount + 1;
        loginFailures.delete(key);
        loginFailures.set(key, {
          count,
          lockedUntil: count >= LOGIN_MAX_FAILURES ? postNow + LOGIN_LOCKOUT_MS : 0,
          lastAttemptAt: postNow,
        });
        // Audit A4: the same failure counts against the client IP, so
        // spraying many usernames from one IP trips the IP lockout
        // even though no single username reaches 5 failures.
        if (ipKey) {
          const ipLatest = loginIpFailures.get(ipKey);
          const ipStillLocked = Boolean(ipLatest && ipLatest.lockedUntil > postNow);
          const ipActiveCountNow =
            ipLatest && (ipLatest.lockedUntil === 0 || ipStillLocked) ? ipLatest.count : 0;
          const ipCount = ipActiveCountNow + 1;
          const computedLockUntil = ipCount >= ipMaxFailures ? postNow + LOGIN_LOCKOUT_MS : 0;
          const lockedUntil = ipStillLocked
            ? Math.max(ipLatest!.lockedUntil, computedLockUntil)
            : computedLockUntil;
          loginIpFailures.delete(ipKey);
          loginIpFailures.set(ipKey, {
            count: ipCount,
            lockedUntil,
            lastAttemptAt: postNow,
          });
        }
        persistLoginFailures();
      }
      return result;
    });
  } finally {
    const remaining = (loginInFlightCounts.get(key) ?? 1) - 1;
    if (remaining <= 0) {
      loginInFlightCounts.delete(key);
    } else {
      loginInFlightCounts.set(key, remaining);
    }
    if (ipKey) {
      const ipRemaining = (loginIpInFlightCounts.get(ipKey) ?? 1) - 1;
      if (ipRemaining <= 0) {
        loginIpInFlightCounts.delete(ipKey);
      } else {
        loginIpInFlightCounts.set(ipKey, ipRemaining);
      }
    }
  }
}

async function performAuthenticationInner(
  username: string,
  password: string,
  totpCode?: string
): Promise<AuthResult> {
  if (!username || !password) {
    return { success: false, error: 'Username and password are required' };
  }

  if (isDevRuntime()) {
    ensureDevRuntimeBootstrapped();
  }

  let localAdminUser = process.env.LOCAL_ADMIN_USER || 'admin';
  let localAdminPass = process.env.LOCAL_ADMIN_PASSWORD || '';

  const adminEnvPaths = Array.from(
    new Set([path.join(getPersistConfigDir(), 'admin.env'), path.join(getEtcConfigDir(), 'admin.env')])
  );
  for (const adminEnvPath of adminEnvPaths) {
    try {
      if (fs.existsSync(adminEnvPath)) {
        const content = fs.readFileSync(adminEnvPath, 'utf-8');
        for (const line of content.split('\n')) {
          const trimmed = line.trim();
          if (trimmed.startsWith('LOCAL_ADMIN_USER=')) {
            localAdminUser = trimmed.substring('LOCAL_ADMIN_USER='.length);
          } else if (trimmed.startsWith('LOCAL_ADMIN_PASSWORD=')) {
            localAdminPass = trimmed.substring('LOCAL_ADMIN_PASSWORD='.length);
          }
        }
        if (localAdminPass) break;
      }
    } catch {}
  }

  if (username === localAdminUser) {
    if (!localAdminPass) {
      return { success: false, error: 'Local administrator account is not configured' };
    }
    const authRes = authenticateLocalAdmin(username, password, localAdminUser, localAdminPass);
    if (!authRes.success) {
      return { success: false, error: 'Invalid username or password' };
    }

    const mfaSecret = getMfaSecret();
    if (mfaSecret && authRes.success) {
      if (!totpCode) {
        return { success: false, error: 'MFA Code (TOTP) is required for this account' };
      }
      if (!(await verifyTotpCode(mfaSecret, totpCode))) {
        return { success: false, error: 'Invalid MFA Code' };
      }
    }
    if (authRes.session) {
      authRes.session.passwordChangeRequired = passwordChangeRequiredNow();
      stampSessionEpoch(authRes.session);
    }
    return authRes;
  }

  try {
    const localUserAuth = await callAgentApi<{
      success: boolean;
      username: string;
      applianceRole: 'admin' | 'operator' | 'readonly' | 'vpn_user' | 'os_only';
      groups: string[];
      mustChangePassword?: boolean;
      message?: string;
    }>('/v1/system/users/auth', 'POST', { username, password }, 2500);

    if (localUserAuth && localUserAuth.success) {
      const role = localUserAuth.applianceRole;
      if (role === 'os_only') {
        return { success: false, error: 'Local Linux user does not have Web Console administrative privileges' };
      }
      // Audit A3: MFA used to be checked only for the break-glass
      // admin. Directory (daemon-local) accounts with an enrolled
      // per-user TOTP secret must present it; accounts with no
      // enrolment are unaffected until they enrol. Hunt S1B-4: this
      // applies to every role — a user enrolled as operator and later
      // downgraded to readonly/vpn_user previously kept the secret
      // but logged in password-only.
      {
        const userMfaSecret = getUserMfaSecret(username, 'local');
        if (userMfaSecret) {
          if (!totpCode) {
            return { success: false, error: 'MFA Code (TOTP) is required for this account' };
          }
          if (!(await verifyTotpCode(userMfaSecret, totpCode, userMfaLastStepKey(username, 'local')))) {
            return { success: false, error: 'Invalid MFA Code' };
          }
        }
      }
      const roleDef = DEFAULT_ROLES[role];
      const privileges = roleDef ? Array.from(roleDef.privileges) : [];
      const session: UserSession = {
        userId: `local:${username}`,
        username,
        displayName: username,
        source: 'local',
        roles: [role],
        privileges,
        passwordChangeRequired: Boolean(localUserAuth.mustChangePassword),
        exp: Math.floor(Date.now() / 1000) + 8 * 3600,
      };
      stampSessionEpoch(session);
      return { success: true, session };
    }
  } catch {
    // Daemon auth check failed or timed out, continue to LDAP fallback
  }

  const isLdapEnabled =
    process.env.LDAP_ENABLED === 'true' ||
    (process.env.LDAP_URL ? !process.env.LDAP_URL.includes('127.0.0.1:389') : false);

  if (isLdapEnabled) {
    if (!LDAP_CONFIG.bindPassword) {
      return { success: false, error: 'LDAP is enabled but LDAP_BIND_PASSWORD is not configured on this appliance' };
    }
    try {
      const ldapRes = await authenticateLdap(LDAP_CONFIG, username, password);
      if (ldapRes.session) {
        // Audit A3: same per-user MFA rule as daemon-local accounts —
        // LDAP accounts with an enrolled TOTP secret must present it
        // whatever their role (hunt S1B-4: role downgrade must not
        // silently drop the second factor); unenrolled accounts are
        // unaffected until enrolment.
        {
          const userMfaSecret = getUserMfaSecret(username, 'ldap');
          if (userMfaSecret) {
            if (!totpCode) {
              return { success: false, error: 'MFA Code (TOTP) is required for this account' };
            }
            if (
              !(await verifyTotpCode(userMfaSecret, totpCode, userMfaLastStepKey(username, 'ldap')))
            ) {
              return { success: false, error: 'Invalid MFA Code' };
            }
          }
        }
        stampSessionEpoch(ldapRes.session);
      }
      return ldapRes;
    } catch (err: any) {
      // Audit A5: never echo directory internals to the client — the
      // specific reason is a server-side log line only.
      console.error(`LDAP authentication failed for ${username}: ${err?.message || err}`);
      return { success: false, error: 'Invalid username or password' };
    }
  }

  return { success: false, error: 'Invalid username or password' };
}
