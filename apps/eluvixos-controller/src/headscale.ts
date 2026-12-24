import { execFile } from 'child_process';
import * as crypto from 'node:crypto';
import fs from 'fs';
import * as path from 'node:path';
import { isValidCIDR } from '@eluvixos/lib';

function assertSafeIdentifier(val: string | number, paramName: string): string {
  const str = String(val).trim();
  if (!str) {
    throw new Error(`${paramName} is required`);
  }
  if (str.startsWith('-')) {
    throw new Error(`${paramName} cannot start with a hyphen`);
  }
  if (!/^[a-zA-Z0-9_.-]+$/.test(str)) {
    throw new Error(`${paramName} contains invalid characters`);
  }
  return str;
}

function assertSafeMachineKey(val: string): string {
  const str = String(val).trim();
  if (!str) {
    throw new Error('Machine key is required');
  }
  if (str.startsWith('-')) {
    throw new Error('Machine key cannot start with a hyphen');
  }
  // Legacy Headscale machine keys carry a `mkey:` or `nodekey:` prefix containing `:`.
  if (!/^[a-zA-Z0-9_.:-]+$/.test(str)) {
    throw new Error('Machine key contains invalid characters');
  }
  return str;
}

const HEADSCALE_SOCKET_PATH = process.env.HEADSCALE_SOCKET_PATH || '/run/headscale/headscale.sock';

// B32: HEADSCALE_BIN / HEADSCALE_CONFIG_PATH must be absolute paths.
// A bare name would fall back to a PATH lookup an attacker could
// influence, and a relative path depends on the caller's cwd.
function resolveAbsoluteEnvPath(raw: string | undefined, fallback: string, name: string): string {
  const value = (raw || '').trim() || fallback;
  if (!path.isAbsolute(value)) {
    throw new Error(`${name} must be an absolute path: ${value}`);
  }
  return path.normalize(value);
}

const HEADSCALE_CONFIG_PATH = resolveAbsoluteEnvPath(
  process.env.HEADSCALE_CONFIG_PATH,
  '/etc/headscale/config.yaml',
  'HEADSCALE_CONFIG_PATH',
);

const HEADSCALE_BIN = resolveAbsoluteEnvPath(process.env.HEADSCALE_BIN, '/usr/sbin/headscale', 'HEADSCALE_BIN');

// B-L4: headscale CLI `-o json` timestamps are not one shape. The
// current CLI (v0.29 line) marshals its generated API types with
// encoding/json, so timestamps are camelCase RFC3339 strings
// (`createdAt`, `expiration`, `lastSeen` — a time.Time field). Older
// protobuf-shaped output used snake_case `{seconds}` objects, and a
// numeric epoch is accepted too. Parsing only `.seconds` off a
// snake_case key collapsed every timestamp: a created key's
// expiration became epoch 1970 (already expired), and user
// creation times fell back to "now". This helper accepts all three
// shapes, and callers pass both key spellings.
export function parseHeadscaleTimestamp(value: unknown): string | undefined {
  if (value === null || value === undefined) return undefined;
  if (typeof value === 'string') {
    const ms = Date.parse(value);
    return Number.isNaN(ms) ? undefined : new Date(ms).toISOString();
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    // Epoch seconds (small) vs milliseconds (large); the boundary
    // is far from any real timestamp in either unit.
    const ms = value > 1e12 ? value : value * 1000;
    return new Date(ms).toISOString();
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    if (typeof obj.seconds === 'number') {
      return new Date(obj.seconds * 1000).toISOString();
    }
    if (typeof obj.seconds === 'string' && obj.seconds !== '') {
      const s = Number(obj.seconds);
      if (Number.isFinite(s)) return new Date(s * 1000).toISOString();
    }
  }
  return undefined;
}

function headscaleTimestamp(record: any, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const parsed = parseHeadscaleTimestamp(record?.[key]);
    if (parsed !== undefined) return parsed;
  }
  return undefined;
}

// B32: the headscale binary must be a regular file owned by root.
// Never fall back to a bare 'headscale' PATH lookup. A symlink is
// refused even if it points at a root-owned file, so the exact file
// executed is the one that was checked.
function getHeadscaleBin(): string {
  const testBin = process.env.HEADSCALE_BIN || process.env.AXONWALL_HEADSCALE_BIN;
  if (process.env.NODE_ENV === 'test' && testBin && fs.existsSync(testBin)) {
    return testBin;
  }
  if (typeof process.getuid !== 'function') {
    throw new Error('Cannot verify headscale binary ownership: process.getuid is unavailable');
  }
  for (const candidate of [HEADSCALE_BIN, '/usr/local/bin/headscale']) {
    let st: ReturnType<typeof fs.lstatSync> | null = null;
    try {
      st = fs.lstatSync(candidate);
    } catch {
      continue;
    }
    if (!st || st.isSymbolicLink() || !st.isFile()) continue;
    if (st.uid !== 0) continue;
    return candidate;
  }
  throw new Error('No trusted headscale binary found: expected a root-owned regular file at /usr/sbin/headscale or /usr/local/bin/headscale');
}

function runHeadscale(args: string[]): Promise<any> {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(HEADSCALE_SOCKET_PATH)) {
      return reject(
        new Error(`Headscale service is not running (${HEADSCALE_SOCKET_PATH} not found). Ensure the headscale service is started.`)
      );
    }

    const bin = getHeadscaleBin();

    // B32: only pass --config for a real config file (a symlink to a
    // regular file is accepted here; the binary check above is the
    // strict one, since the config is data, not code executed).
    let configArgs: string[] = [];
    try {
      if (fs.statSync(HEADSCALE_CONFIG_PATH).isFile()) {
        configArgs = ['--config', HEADSCALE_CONFIG_PATH];
      }
    } catch {
      configArgs = [];
    }
    const fullArgs = [...configArgs, ...args];

    execFile(bin, fullArgs, { timeout: 10000 }, (err, stdout, stderr) => {
      if (err) {
        return reject(new Error(stderr?.trim() || err.message));
      }
      const trimmed = stdout.trim();
      if (!trimmed || trimmed === 'null') {
        return resolve(null);
      }
      try {
        resolve(JSON.parse(trimmed));
      } catch {
        resolve(trimmed);
      }
    });
  });
}

// -----------------------------------------------------------------------------
// Users
// -----------------------------------------------------------------------------

export async function listUsers() {
  const data = await runHeadscale(['users', 'list', '-o', 'json']);
  if (!Array.isArray(data)) return [];
  return data.map((u: any) => ({
    id: u.id,
    name: u.name,
    // B-L5: a missing/unparsable timestamp used to fall back to
    // "now", so a user created months ago showed up as just created.
    // Leave it undefined instead of inventing a creation time (cf.
    // listPreAuthKeys, which already does this).
    createdAt: headscaleTimestamp(u, 'createdAt', 'created_at'),
  }));
}

export async function createUser(name: string) {
  const safeName = assertSafeIdentifier(name, 'User name');
  const data = await runHeadscale(['users', 'create', safeName, '-o', 'json']);
  return {
    id: data?.id,
    name: data?.name || safeName,
    // B-L5: as in listUsers — no invented creation time.
    createdAt: headscaleTimestamp(data, 'createdAt', 'created_at'),
  };
}

export async function deleteUser(nameOrId: string | number) {
  const raw = String(nameOrId).trim();
  if (!raw) throw new Error('User name or ID is required');
  let targetId: string | number | undefined = /^\d+$/.test(raw) ? raw : undefined;
  let safeName: string | undefined;
  if (targetId === undefined) {
    safeName = assertSafeIdentifier(raw, 'User name');
    const users = await listUsers();
    const found = users.find((u: any) => u.name === safeName);
    if (found?.id !== undefined && found?.id !== null) {
      targetId = found.id;
    }
  }
  if (targetId !== undefined) {
    try {
      return await runHeadscale(['users', 'destroy', '-i', String(targetId), '--force']);
    } catch (err: any) {
      const msg = String(err?.message || '').toLowerCase();
      if (!safeName || (!msg.includes('unknown') && !msg.includes('shorthand') && !msg.includes('flag'))) {
        throw err;
      }
    }
  }
  return runHeadscale(['users', 'destroy', safeName ?? assertSafeIdentifier(raw, 'User name'), '--force']);
}

// -----------------------------------------------------------------------------
// PreAuthKeys
// -----------------------------------------------------------------------------

export async function createPreAuthKey(user: string | number, reusable: boolean, ephemeral: boolean, expiration?: string) {
  let userId: string | number = user;
  if (typeof user === 'string' && !/^\d+$/.test(user.trim())) {
    const safeUserName = assertSafeIdentifier(user, 'User name');
    const users = await listUsers();
    const found = users.find((u: any) => u.name === safeUserName);
    if (found) {
      userId = found.id;
    } else {
      const created = await createUser(safeUserName);
      userId = created.id;
    }
  }

  const safeUserId = typeof userId === 'number' ? userId : assertSafeIdentifier(userId, 'User ID');
  const args = ['preauthkeys', 'create', '--user', String(safeUserId), '-o', 'json'];
  if (reusable) args.push('--reusable');
  if (ephemeral) args.push('--ephemeral');
  if (expiration !== undefined && expiration !== '') {
    const parsedTime = new Date(expiration).getTime();
    if (Number.isNaN(parsedTime)) {
      throw new Error('Invalid expiration timestamp');
    }
    const ms = parsedTime - Date.now();
    if (ms <= 0) {
      throw new Error('Expiration timestamp must be in the future');
    }
    // B-L8: the expiry used to be rounded to whole hours (89 minutes
    // became 1h — 29 minutes early; 30 minutes became 1h — 30 late).
    // Headscale parses Go durations, so pass exact seconds (rounded
    // up so the key never expires before the requested timestamp).
    const seconds = Math.ceil(ms / 1000);
    args.push('--expiration', `${seconds}s`);
  }

  const data = await runHeadscale(args);
  return {
    id: data?.id,
    key: data?.key,
    reusable: data?.reusable,
    ephemeral: data?.ephemeral,
    expiration: headscaleTimestamp(data, 'expiration'),
    user: data?.user || { id: safeUserId, name: String(user) },
  };
}

// B30: a truncated SHA-256 fingerprint lets an operator recognise a
// key without the listing itself being usable to enrol a node.
function preAuthKeyFingerprint(key: unknown): string | undefined {
  if (typeof key !== 'string' || !key) return undefined;
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 12);
}

export async function listPreAuthKeys(user?: string) {
  const data = await runHeadscale(['preauthkeys', 'list', '-o', 'json']);
  if (!Array.isArray(data)) return [];
  const keys = data.map((k: any) => ({
    id: k.id,
    // B30: list output must not return live pre-auth key material.
    // createPreAuthKey still returns the full key once at creation.
    keyFingerprint: preAuthKeyFingerprint(k.key),
    reusable: k.reusable,
    ephemeral: k.ephemeral,
    used: k.used,
    expiration: headscaleTimestamp(k, 'expiration'),
    createdAt: headscaleTimestamp(k, 'createdAt', 'created_at'),
    user: k.user,
  }));
  if (user) {
    const safeUser = assertSafeIdentifier(user, 'User');
    return keys.filter((k: any) => k.user?.name === safeUser || String(k.user?.id) === safeUser);
  }
  return keys;
}

export async function expirePreAuthKey(user: string, keyOrId: string | number, keyId?: string | number) {
  const numericId =
    keyId !== undefined && keyId !== '' && /^\d+$/.test(String(keyId).trim())
      ? String(keyId).trim()
      : /^\d+$/.test(String(keyOrId).trim())
        ? String(keyOrId).trim()
        : undefined;

  if (numericId) {
    try {
      return await runHeadscale(['preauthkeys', 'expire', '--id', numericId]);
    } catch (err: any) {
      const msg = String(err?.message || '').toLowerCase();
      if (!msg.includes('unknown') && !msg.includes('flag')) {
        throw err;
      }
    }
  }

  const safeKey = assertSafeIdentifier(keyOrId, 'Preauth key');
  const args = ['preauthkeys', 'expire', safeKey];
  if (user && String(user).trim()) {
    const safeUser = assertSafeIdentifier(user, 'User');
    args.push('--user', safeUser);
  }
  return runHeadscale(args);
}

// -----------------------------------------------------------------------------
// Machines / Nodes
// -----------------------------------------------------------------------------

export async function listMachines(user?: string) {
  const data = await runHeadscale(['nodes', 'list', '-o', 'json']);
  if (!Array.isArray(data)) return [];
  const nodes = data.map((n: any) => ({
    id: n.id,
    name: n.given_name || n.name,
    ipAddresses: n.ip_addresses || [],
    user: n.user,
    lastSeen: headscaleTimestamp(n, 'lastSeen', 'last_seen') ?? null,
    online: n.online ?? false,
    routes: n.approved_routes || [],
  }));
  if (user) {
    const safeUser = assertSafeIdentifier(user, 'User');
    return nodes.filter((n: any) => n.user?.name === safeUser || String(n.user?.id) === safeUser);
  }
  return nodes;
}

export async function registerMachine(user: string, rawKeyOrCommand: string) {
  const safeUser = assertSafeIdentifier(user, 'User name');
  const trimmed = String(rawKeyOrCommand || '').trim();
  const authMatch = trimmed.match(/--auth[-_]?id(?:=|\s+)([^\s"']+)/i) || trimmed.match(/\b(hskey-authreq-[a-zA-Z0-9_.:-]{4,})\b/);
  const legacyMatch = trimmed.match(/(?:--key|-k)(?:=|\s+)([^\s"']+)/i) || trimmed.match(/\b((?:mkey|nodekey):[a-zA-Z0-9_.:-]{6,})\b/);
  if (authMatch) {
    const token = assertSafeIdentifier(authMatch[1], 'Auth ID');
    return runHeadscale(['auth', 'register', '--user', safeUser, '--auth-id', token, '-o', 'json']);
  }
  const keyToken = assertSafeMachineKey(legacyMatch ? legacyMatch[1] : trimmed);
  return runHeadscale(['nodes', 'register', '--user', safeUser, '--key', keyToken, '-o', 'json']);
}

export async function deleteMachine(machineId: string | number) {
  const safeId = assertSafeIdentifier(machineId, 'Machine ID');
  return runHeadscale(['nodes', 'delete', '-i', safeId, '--force']);
}

export async function renameMachine(machineId: string | number, newName: string) {
  const safeId = assertSafeIdentifier(machineId, 'Machine ID');
  const safeName = assertSafeIdentifier(newName, 'New machine name');
  return runHeadscale(['nodes', 'rename', safeName, '-i', safeId]);
}

export async function expireMachine(machineId: string | number) {
  const safeId = assertSafeIdentifier(machineId, 'Machine ID');
  return runHeadscale(['nodes', 'expire', '-i', safeId]);
}

// -----------------------------------------------------------------------------
// Routes
// -----------------------------------------------------------------------------

export async function getMachineRoutes(machineId: string | number) {
  const safeId = assertSafeIdentifier(machineId, 'Machine ID');
  const data = await runHeadscale(['nodes', 'list-routes', '-i', safeId, '-o', 'json']);
  return Array.isArray(data) ? data : [];
}

export async function enableMachineRoutes(machineId: string | number, routes: string[]) {
  const safeId = assertSafeIdentifier(machineId, 'Machine ID');
  if (!Array.isArray(routes)) {
    throw new Error('Routes must be an array of CIDR strings');
  }
  const sanitizedRoutes: string[] = [];
  for (const r of routes) {
    const trimmed = typeof r === 'string' ? r.trim() : '';
    if (!trimmed || trimmed.startsWith('-') || !isValidCIDR(trimmed)) {
      throw new Error(`Invalid CIDR route: "${r}"`);
    }
    sanitizedRoutes.push(trimmed);
  }
  return runHeadscale(['nodes', 'approve-routes', '-i', safeId, '--routes', sanitizedRoutes.join(',')]);
}
