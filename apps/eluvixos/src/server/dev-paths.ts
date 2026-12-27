import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

export interface HostOSInfo {
  id: string;
  idLike: string;
  prettyName: string;
  family: 'arch' | 'alpine' | 'debian' | 'linux';
  kernelVersion: string;
}

const VIRTUAL_NETDEV_PREFIXES = [
  'lo',
  'veth',
  'docker',
  'br-',
  'cni',
  'flannel',
  'virbr',
  'tun',
  'tap',
  'wg',
  'tailscale',
  'kube',
  'cali',
  'dummy',
];

export function isApplianceRuntime(): boolean {
  try {
    return fs.existsSync('/etc/eluvixos/.axonwall-os');
  } catch {
    return false;
  }
}

export function isDevRuntime(): boolean {
  // Audit 2026-12-14 L-35: default to production paths. Dev mode is
  // only entered by explicit opt-in (AXONWALL_DEV=1 /
  // AXONWALL_DEV_MODE=1 / AXONWALL_DEV_DIR); an unset NODE_ENV must
  // NOT imply dev — a container without the appliance marker and
  // without NODE_ENV=production used to silently take dev paths.
  // The appliance-marker exemption is kept: a real appliance is
  // never a dev runtime.
  if (isApplianceRuntime()) {
    return false;
  }
  if (
    process.env.AXONWALL_DEV === '1' ||
    process.env.AXONWALL_DEV_MODE === '1' ||
    Boolean(process.env.AXONWALL_DEV_DIR)
  ) {
    return true;
  }
  return false;
}

export function resolveDevRootDir(): string {
  const explicit = process.env.AXONWALL_DEV_DIR;
  if (explicit && explicit.trim()) {
    return path.resolve(explicit.trim());
  }
  let cur = process.cwd();
  for (;;) {
    if (fs.existsSync(path.join(cur, 'pnpm-workspace.yaml')) || fs.existsSync(path.join(cur, '.git'))) {
      return path.join(cur, '.axonwall-dev');
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }
  return path.resolve('.axonwall-dev');
}

function parseEnvValue(filePath: string, key: string): string | undefined {
  try {
    if (!fs.existsSync(filePath)) return undefined;
    const { parseEnv } = require('node:util');
    return parseEnv(fs.readFileSync(filePath, 'utf8'))[key];
  } catch {}
  return undefined;
}

export function ensureDevRuntimeBootstrapped(): {
  etcDir: string;
  stateDir: string;
  persistDir: string;
  runDir: string;
} {
  const devRoot = resolveDevRootDir();
  const etcDir = path.join(devRoot, 'etc');
  const stateDir = path.join(devRoot, 'var');
  const persistDir = path.join(stateDir, 'etc-axonwall');
  const runDir = path.join(devRoot, 'run');

  if (!isDevRuntime()) {
    return { etcDir, stateDir, persistDir, runDir };
  }

  for (const dir of [devRoot, etcDir, stateDir, persistDir, runDir]) {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
  }

  const envFile = path.join(etcDir, 'axonwall.env');
  let jwtSecret = parseEnvValue(envFile, 'JWT_SECRET');
  if (!jwtSecret) {
    jwtSecret = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(envFile, `JWT_SECRET=${jwtSecret}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(envFile, 0o600);
    } catch {}
  }
  if (!process.env.JWT_SECRET) {
    process.env.JWT_SECRET = jwtSecret;
  }

  const adminEnvFile = path.join(etcDir, 'admin.env');
  if (!fs.existsSync(adminEnvFile)) {
    const adminUser = process.env.LOCAL_ADMIN_USER || 'admin';
    // Audit D4: the dev runtime used to default the break-glass admin
    // password to 'axonwall' when LOCAL_ADMIN_PASSWORD was unset — the
    // same well-known default as production. Never do that: with no
    // password supplied, generate a random one, store only its scrypt
    // hash in admin.env, and write the plaintext once to
    // initial-admin-password (mode 0600) so the developer can log in
    // and change it. The change handler deletes that file and writes
    // the .password_changed marker.
    let rawPass = process.env.LOCAL_ADMIN_PASSWORD;
    let generatedPassword: string | undefined;
    if (!rawPass) {
      generatedPassword = crypto.randomBytes(16).toString('base64url');
      rawPass = generatedPassword;
    }
    const storedSecret = rawPass.startsWith('scrypt$')
      ? rawPass
      : (() => {
          const salt = crypto.randomBytes(16).toString('hex');
          const hash = crypto.scryptSync(rawPass, salt, 64).toString('hex');
          return `scrypt$${salt}$${hash}`;
        })();
    fs.writeFileSync(
      adminEnvFile,
      `LOCAL_ADMIN_USER=${adminUser}\nLOCAL_ADMIN_PASSWORD=${storedSecret}\n`,
      { mode: 0o600 }
    );
    try {
      fs.chmodSync(adminEnvFile, 0o600);
    } catch {}
    if (generatedPassword) {
      // Audit D4: one-time plaintext copy of the generated password,
      // same convention as the appliance's initial-admin-password
      // file. It is deleted by the password-change handler.
      const initialPasswordFile = path.join(etcDir, 'initial-admin-password');
      try {
        fs.writeFileSync(initialPasswordFile, `${generatedPassword}\n`, { mode: 0o600 });
        fs.chmodSync(initialPasswordFile, 0o600);
      } catch {}
      console.log(
        `[dev-runtime] Generated break-glass admin password (user: ${adminUser}) — ` +
          `see ${initialPasswordFile}. Change it on first login; it will not be shown again.`
      );
    }
  }

  // Audit D4: the dev bootstrap used to plant .password_changed
  // automatically ("dev-auto-bootstrapped"), which told the rest of
  // the app the default password had been changed when it had not.
  // The marker is now written only by the password-change handler.
  // Until it exists, passwordChangeRequiredNow() returns true in
  // every environment (see auth-guard.ts).

  return { etcDir, stateDir, persistDir, runDir };
}

export function getEtcConfigDir(): string {
  const override = process.env.AXONWALL_CONFIG_DIR || process.env.AXONWALL_ETC_DIR;
  if (override && override.trim()) return override.trim();
  if (isDevRuntime()) {
    return ensureDevRuntimeBootstrapped().etcDir;
  }
  return '/etc/eluvixos';
}

export function getStateDir(): string {
  const override = process.env.AXONWALL_STATE_DIR;
  if (override && override.trim()) return override.trim();
  if (isDevRuntime()) {
    return ensureDevRuntimeBootstrapped().stateDir;
  }
  return '/var/lib/eluvixos';
}

export function getPersistConfigDir(): string {
  const override = process.env.AXONWALL_PERSIST_YAML_DIR;
  if (override && override.trim()) return override.trim();
  if (isDevRuntime()) {
    return ensureDevRuntimeBootstrapped().persistDir;
  }
  return '/var/lib/eluvixos/etc-axonwall';
}

export function getStateJsonPath(): string {
  const override = process.env.AXONWALL_STATE_FILE || process.env.AXONWALL_STATE_JSON_PATH;
  if (override && override.trim()) return override.trim();
  return path.join(getStateDir(), 'state.json');
}

const warnedLegacyUiSockets = new Set<string>();
const warnedRejectedUiSockets = new Set<string>();

function isUiTestHarnessRuntime(): boolean {
  return (
    process.env.NODE_ENV === 'test' &&
    (process.env.VITEST === 'true' ||
      process.env.JEST_WORKER_ID !== undefined ||
      process.env.NODE_TEST_CONTEXT !== undefined ||
      process.env.AXONWALL_ALLOW_TEST_PATHS === '1')
  );
}

function resolveExplicitUiAgentSocket(envName: string, rawValue: string): string | null {
  const trimmed = rawValue.trim();
  if (!trimmed) return null;
  let candidate = path.resolve(trimmed);
  const posixNorm = path.posix.normalize(trimmed);
  if (posixNorm.startsWith('/run/axonwall/') || posixNorm.startsWith('/run/eluvixosd/')) {
    const remapped = path.posix.join('/run/eluvixos', path.posix.basename(posixNorm));
    if (!warnedLegacyUiSockets.has(envName)) {
      warnedLegacyUiSockets.add(envName);
      console.warn(`[Migration] Remapping legacy ${envName}=${trimmed} -> ${remapped}`);
    }
    candidate = remapped;
  }
  if (isDevRuntime() || isUiTestHarnessRuntime()) {
    return candidate;
  }
  const reject = (reason: string): null => {
    if (!warnedRejectedUiSockets.has(envName)) {
      warnedRejectedUiSockets.add(envName);
      console.error(
        `[Security B7] Ignoring ${envName}=${trimmed}: ${reason}; using /run/eluvixos/agent-api.sock instead.`
      );
    }
    return null;
  };
  const allowedPrefix = '/run/eluvixos';
  if (candidate !== allowedPrefix && !candidate.startsWith(`${allowedPrefix}${path.sep}`)) {
    return reject(`it is outside ${allowedPrefix}`);
  }
  try {
    let ancestor = candidate;
    while (!fs.existsSync(ancestor)) {
      const parent = path.dirname(ancestor);
      if (parent === ancestor) break;
      ancestor = parent;
    }
    const realAncestor = fs.realpathSync(ancestor);
    let realAllowed = allowedPrefix;
    try {
      realAllowed = fs.realpathSync(allowedPrefix);
    } catch {}
    if (realAncestor !== realAllowed && !realAncestor.startsWith(`${realAllowed}${path.sep}`)) {
      return reject('its real path escapes /run/eluvixos');
    }
  } catch (err: any) {
    return reject(`its real path cannot be inspected (${err?.message || err})`);
  }
  try {
    const st = fs.lstatSync(candidate);
    if (st.isSymbolicLink()) return reject('it is a symlink');
  } catch (err: any) {
    if (err && err.code !== 'ENOENT') {
      return reject(`it cannot be inspected (${err?.message || err})`);
    }
  }
  return candidate;
}

export function getAgentApiSocketPath(): string {
  const envName = process.env.AGENT_API_SOCKET ? 'AGENT_API_SOCKET' : 'AXONWALL_AGENT_API_SOCK';
  const rawExplicit = process.env.AGENT_API_SOCKET || process.env.AXONWALL_AGENT_API_SOCK;
  if (rawExplicit && rawExplicit.trim()) {
    const validated = resolveExplicitUiAgentSocket(envName, rawExplicit);
    if (validated) return validated;
  }
  if (isDevRuntime()) {
    const devSock = path.join(ensureDevRuntimeBootstrapped().runDir, 'agent-api.sock');
    if (fs.existsSync(devSock)) {
      return devSock;
    }
    const prodSock = '/run/eluvixos/agent-api.sock';
    try {
      if (fs.existsSync(prodSock)) {
        fs.accessSync(prodSock, fs.constants.R_OK | fs.constants.W_OK);
        return prodSock;
      }
    } catch {}
    return devSock;
  }
  return '/run/eluvixos/agent-api.sock';
}

export function getAgentTokenCandidatePaths(): string[] {
  const paths: string[] = [];
  if (process.env.AXONWALL_AGENT_TOKEN_FILE) {
    paths.push(process.env.AXONWALL_AGENT_TOKEN_FILE);
  }
  if (isDevRuntime()) {
    const { etcDir, runDir } = ensureDevRuntimeBootstrapped();
    paths.push(path.join(etcDir, 'agent.token'), path.join(runDir, 'agent.token'));
  }
  paths.push('/etc/eluvixos/agent.token', '/var/lib/eluvixos/etc-axonwall/agent.token', '/run/eluvixos/agent.token');
  return Array.from(new Set(paths));
}

export function readHostOSRelease(): HostOSInfo {
  let id = 'linux';
  let idLike = '';
  let prettyName = 'Linux';
  try {
    if (fs.existsSync('/etc/os-release')) {
      const raw = fs.readFileSync('/etc/os-release', 'utf8');
      for (const rawLine of raw.split('\n')) {
        const line = rawLine.trim();
        if (line.startsWith('ID=')) {
          id = line.slice(3).replace(/^["']|["']$/g, '').toLowerCase() || 'linux';
        } else if (line.startsWith('ID_LIKE=')) {
          idLike = line.slice(8).replace(/^["']|["']$/g, '').toLowerCase();
        } else if (line.startsWith('PRETTY_NAME=')) {
          prettyName = line.slice(12).replace(/^["']|["']$/g, '') || prettyName;
        }
      }
    }
  } catch {}

  const tokens = new Set([id, ...idLike.split(/\s+/).filter(Boolean)]);
  let family: HostOSInfo['family'] = 'linux';
  if (
    tokens.has('arch') ||
    tokens.has('omarchy') ||
    tokens.has('manjaro') ||
    tokens.has('endeavouros') ||
    tokens.has('cachyos')
  ) {
    family = 'arch';
  } else if (tokens.has('alpine') || fs.existsSync('/etc/alpine-release')) {
    family = 'alpine';
  } else if (tokens.has('debian') || tokens.has('ubuntu')) {
    family = 'debian';
  }

  return {
    id,
    idLike,
    prettyName,
    family,
    kernelVersion: os.release() || 'Linux',
  };
}

export function isVirtualOrLoopbackInterface(name: string): boolean {
  if (!name || name === 'lo') return true;
  return VIRTUAL_NETDEV_PREFIXES.some((pfx) => name === pfx || name.startsWith(pfx));
}

export function discoverHostPrimaryDevices(): string[] {
  const physical: string[] = [];
  try {
    if (fs.existsSync('/sys/class/net')) {
      const entries = fs.readdirSync('/sys/class/net').sort();
      for (const name of entries) {
        if (isVirtualOrLoopbackInterface(name)) continue;
        // Prefer entries backed by a hardware device symlink when available
        if (fs.existsSync(path.join('/sys/class/net', name, 'device'))) {
          physical.push(name);
        }
      }
      if (physical.length > 0) return physical;
      for (const name of entries) {
        if (!isVirtualOrLoopbackInterface(name)) {
          physical.push(name);
        }
      }
      if (physical.length > 0) return physical;
    }
  } catch {}

  const netIfaces = os.networkInterfaces();
  for (const name of Object.keys(netIfaces).sort()) {
    if (!isVirtualOrLoopbackInterface(name)) {
      physical.push(name);
    }
  }
  return physical;
}
