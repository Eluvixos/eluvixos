import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface ControllerDirs {
  devMode: boolean;
  etcDir: string;
  persistYamlDir: string;
  varDir: string;
  logDir: string;
  runDir: string;
  stateFile: string;
  gitopsDir: string;
  agentSock: string;
  agentTokenPaths: string[];
  certPath: string;
  keyPath: string;
  caPath: string;
  haStatePaths: string[];
  syncedRoutesStatePaths: string[];
  desiredStateCandidates: string[];
}

// R4-B-L5: dev-mode path resolution must not depend on the process
// working directory. The anchor is this module's own file: walk up
// from it looking for pnpm-workspace.yaml. The cwd walk stays only
// as a fallback (e.g. a test harness loading the module from a
// copied location). When the two disagree, the module anchor wins
// and a loud warning names both roots, so two controller processes
// started from different directories never silently use different
// state roots, keys, and locks. Warned once per process.
let warnedWorkspaceRootMismatch = false;
let warnedSystemAgentSocket = false;

// Audit B7: env vars must not redirect security-critical paths to
// attacker-chosen locations in production. In test mode, or in
// explicitly opted-in dev mode (AXONWALL_DEV=1, see B26), an override
// is honoured as-is. Otherwise the resolved path must live under
// /etc/eluvixos or /var/lib/eluvixos, and an existing target must be
// a real file/directory (never a symlink) owned by this process's
// UID. A rejected override falls back to the default and is logged
// loudly, once per env var per process. This validator is shared by
// authz.ts / audit.ts, which import it from here.
const SECURE_ENV_PATH_ALLOWLIST = [
  '/etc/eluvixos',
  '/var/lib/eluvixos',
  '/etc/axonwall',
  '/var/lib/axonwall',
];

function pickHostDir(primary: string, legacy: string): string {
  try {
    if (!fs.existsSync(primary) && fs.existsSync(legacy)) {
      return legacy;
    }
  } catch {}
  return primary;
}
const warnedRejectedEnvPaths = new Set<string>();

export function isPathUnderSecureAllowlist(resolved: string): boolean {
  return SECURE_ENV_PATH_ALLOWLIST.some(
    (prefix) => resolved === prefix || resolved.startsWith(`${prefix}${path.sep}`)
  );
}

/**
 * Validate one env path override. Returns the resolved path when it
 * is allowed, or null when the var is unset or the override is
 * rejected (fail closed: callers fall back to their default).
 */
// Hunt2 S2-12: NODE_ENV=test alone used to disable path
// validation entirely. The bypass now also requires a real test
// harness signal (vitest/jest/node:test) or an explicit opt-in, so
// setting NODE_ENV=test on a production controller does not
// silently un-guard every env path override.
function isTestHarnessRuntime(): boolean {
  return (
    process.env.NODE_ENV === 'test' &&
    (process.env.VITEST === 'true' ||
      process.env.JEST_WORKER_ID !== undefined ||
      process.env.NODE_TEST_CONTEXT !== undefined ||
      process.env.AXONWALL_ALLOW_TEST_PATHS === '1')
  );
}

export function validateEnvPath(
  envName: string,
  rawValue: string | undefined,
  kind: 'file' | 'dir' | 'any' = 'file',
  extraAllowlistPrefixes: string[] = []
): string | null {
  if (!rawValue || !rawValue.trim()) return null;
  const resolved = path.resolve(rawValue.trim());
  const reject = (reason: string): null => {
    if (!warnedRejectedEnvPaths.has(envName)) {
      warnedRejectedEnvPaths.add(envName);
      console.error(
        `[Security B7] Ignoring ${envName}=${rawValue}: ${reason}; using the default path instead.`
      );
    }
    return null;
  };
  // Test-harness and explicitly opted-in dev runtimes may use
  // arbitrary paths (see isTestHarnessRuntime, Hunt2 S2-12).
  if (isTestHarnessRuntime() || isControllerDevRuntime()) return resolved;
  const allowlist = [...SECURE_ENV_PATH_ALLOWLIST, ...extraAllowlistPrefixes];
  const underAllowlist = (candidate: string): boolean =>
    allowlist.some((prefix) => candidate === prefix || candidate.startsWith(`${prefix}${path.sep}`));
  if (!underAllowlist(resolved)) {
    return reject(
      `it is outside the allowed production paths (${allowlist.join(', ')})`
    );
  }
  // Hunt2 S2-12: the allowlist check used to be purely lexical, so
  // a symlinked parent component under /etc/eluvixos/… escaped it.
  // Resolve the nearest existing ancestor with realpath and require
  // the real location to stay under the (realpathed) allowlist.
  try {
    let ancestor = resolved;
    while (!fs.existsSync(ancestor)) {
      const parent = path.dirname(ancestor);
      if (parent === ancestor) break;
      ancestor = parent;
    }
    const realAncestor = fs.realpathSync(ancestor);
    const realAllowlist = allowlist.map((prefix) => {
      try {
        return fs.realpathSync(prefix);
      } catch {
        return prefix;
      }
    });
    const realUnder = realAllowlist.some(
      (prefix) => realAncestor === prefix || realAncestor.startsWith(`${prefix}${path.sep}`)
    );
    if (!realUnder) {
      return reject('its real path (through symlinked parents) escapes the allowed production paths');
    }
  } catch (err: any) {
    return reject(`its real path cannot be inspected (${err?.message || err})`);
  }
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink()) return reject('it is a symlink');
    if (kind === 'file' && !st.isFile()) return reject('it is not a regular file');
    if (kind === 'dir' && !st.isDirectory()) return reject('it is not a directory');
    if (
      typeof process.getuid === 'function' &&
      st.uid !== process.getuid() &&
      !(kind === 'any' && st.uid === 0)
    ) {
      return reject('it is not owned by the controller UID');
    }
  } catch (err: any) {
    if (err && err.code !== 'ENOENT') return reject(`it cannot be inspected (${err?.message || err})`);
    // ENOENT: not created yet; the allowlist + realpath checks above are the guard.
  }
  return resolved;
}

/** validateEnvPath with a fallback: rejected/unset overrides use `fallback`. */
export function resolveValidatedEnvPath(
  envName: string,
  rawValue: string | undefined,
  fallback: string,
  kind: 'file' | 'dir' | 'any' = 'file',
  extraAllowlistPrefixes: string[] = []
): string {
  return validateEnvPath(envName, rawValue, kind, extraAllowlistPrefixes) ?? fallback;
}

function findWorkspaceRootFromModule(): string | null {
  let cur = path.dirname(fileURLToPath(import.meta.url));
  for (;;) {
    if (fs.existsSync(path.join(cur, 'pnpm-workspace.yaml'))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      return null;
    }
    cur = parent;
  }
}

function findWorkspaceRootFromCwd(): string | null {
  let cur = process.cwd();
  for (;;) {
    if (fs.existsSync(path.join(cur, 'pnpm-workspace.yaml'))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      return null;
    }
    cur = parent;
  }
}

export function findWorkspaceRoot(): string | null {
  const fromModule = findWorkspaceRootFromModule();
  const fromCwd = findWorkspaceRootFromCwd();
  if (fromModule && fromCwd && fromModule !== fromCwd && !warnedWorkspaceRootMismatch) {
    warnedWorkspaceRootMismatch = true;
    console.warn(
      `[Dev Paths] Working directory resolves to a different workspace root (${fromCwd}) than this module's own location (${fromModule}). ` +
        `Using the module-anchored root so every controller process shares one dev state root regardless of where it was started.`
    );
  }
  return fromModule ?? fromCwd;
}

export function resolveDevRootDir(): string {
  // Audit B7/B26: AXONWALL_DEV_DIR is only consulted in dev mode
  // (resolveControllerDirs calls this only when isControllerDevRuntime()
  // is true), so a stray DEV_DIR can no longer redirect a production
  // controller's state root. In dev mode the explicit dir is honoured.
  const explicit = process.env.AXONWALL_DEV_DIR;
  if (explicit && explicit.trim()) {
    return path.resolve(explicit.trim());
  }
  const wsRoot = findWorkspaceRoot();
  return wsRoot ? path.join(wsRoot, '.axonwall-dev') : path.resolve('.axonwall-dev');
}

export function isControllerDevRuntime(): boolean {
  try {
    if (fs.existsSync('/etc/eluvixos/.axonwall-os')) {
      return false;
    }
  } catch {
    return false;
  }
  // Audit B26: dev mode now requires an explicit opt-in
  // (AXONWALL_DEV=1 or AXONWALL_DEV_MODE=1). It is no longer
  // inferred from AXONWALL_DEV_DIR, from a .axonwall-dev directory
  // existing in the workspace, or from /etc/eluvixos being absent —
  // that inference let a plain checkout (or a missing system dir)
  // silently run as a dev controller against production paths.
  // Without the opt-in this is a production runtime, even on a dev
  // machine: set AXONWALL_DEV=1 explicitly to get dev paths.
  if (process.env.AXONWALL_DEV === '1' || process.env.AXONWALL_DEV_MODE === '1') {
    return true;
  }
  return false;
}

export function detectHostOSFamily(): 'arch' | 'alpine' | 'debian' | 'linux' {
  let id = '';
  let idLike = '';
  try {
    if (fs.existsSync('/etc/os-release')) {
      const raw = fs.readFileSync('/etc/os-release', 'utf8');
      for (const rawLine of raw.split('\n')) {
        const line = rawLine.trim();
        if (line.startsWith('ID=')) {
          id = line.slice(3).replace(/^["']|["']$/g, '').toLowerCase();
        } else if (line.startsWith('ID_LIKE=')) {
          idLike = line.slice(8).replace(/^["']|["']$/g, '').toLowerCase();
        }
      }
    }
  } catch {}
  const combined = `${id} ${idLike}`;
  if (combined.includes('arch') || combined.includes('omarchy')) return 'arch';
  if (combined.includes('alpine')) return 'alpine';
  if (combined.includes('debian') || combined.includes('ubuntu') || combined.includes('axonwall')) {
    return 'debian';
  }
  return 'linux';
}

const warnedLegacyAgentSocketPaths = new Set<string>();

function normalizeLegacyAgentSocketEnv(
  envName: string,
  rawValue: string | undefined
): string | undefined {
  if (!rawValue || !rawValue.trim()) return rawValue;
  const trimmed = rawValue.trim();
  const posixNorm = path.posix.normalize(trimmed);
  if (posixNorm.startsWith('/run/axonwall/') || posixNorm.startsWith('/run/eluvixosd/')) {
    const remapped = path.posix.join('/run/eluvixos', path.posix.basename(posixNorm));
    if (!warnedLegacyAgentSocketPaths.has(envName)) {
      warnedLegacyAgentSocketPaths.add(envName);
      console.warn(`[Migration] Remapping legacy ${envName}=${trimmed} -> ${remapped}`);
    }
    return remapped;
  }
  return rawValue;
}

function resolveAgentSocket(runDir: string, devMode: boolean): string {
  // Hunt2 S2-12: the agent token is sent to this socket, so an env
  // override must stay under the production run/state dirs (the
  // socket-ownership check at connect time is in mcp/server.ts).
  const sockEnvName = process.env.AXONWALL_AGENT_API_SOCK
    ? 'AXONWALL_AGENT_API_SOCK'
    : 'AGENT_API_SOCKET';
  const sockRaw = normalizeLegacyAgentSocketEnv(
    sockEnvName,
    process.env.AXONWALL_AGENT_API_SOCK || process.env.AGENT_API_SOCKET
  );
  const explicit = validateEnvPath(
    sockEnvName,
    sockRaw,
    'any',
    ['/run/eluvixos']
  );
  if (explicit) {
    return explicit;
  }
  const primarySock = path.join(runDir, 'agent-api.sock');
  if (devMode) {
    if (fs.existsSync(primarySock)) {
      return primarySock;
    }
    // Audit B26: the fallback to the live production daemon socket
    // now requires an explicit opt-in (AXONWALL_ALLOW_SYSTEM_SOCKET=1).
    // Without it a dev controller whose dev daemon is not running
    // silently drives prod; the old loud warning was not consent.
    if (process.env.AXONWALL_ALLOW_SYSTEM_SOCKET !== '1') {
      return primarySock;
    }
    const systemSock = '/run/eluvixos/agent-api.sock';
    try {
      if (fs.existsSync(systemSock)) {
        fs.accessSync(systemSock, fs.constants.R_OK | fs.constants.W_OK);
        // R4-B-L5 sharp edge: a dev controller silently driving the
        // live production daemon through the system socket (with dev
        // DesiredState) is deliberate convenience, but it must not
        // happen without the operator knowing. Warn loudly, once.
        // (Now gated on AXONWALL_ALLOW_SYSTEM_SOCKET=1, see B26.)
        if (!warnedSystemAgentSocket) {
          warnedSystemAgentSocket = true;
          console.warn(
            `[Dev Paths] No dev daemon socket at ${primarySock}; falling back to the SYSTEM daemon socket ${systemSock} (AXONWALL_ALLOW_SYSTEM_SOCKET=1). ` +
              `This dev controller will talk to the live production daemon — intended only when the dev daemon is deliberately not running.`
          );
        }
        return systemSock;
      }
    } catch {}
  }
  return primarySock;
}

export function resolveControllerDirs(): ControllerDirs {
  const devMode = isControllerDevRuntime();
  const devRoot = devMode ? resolveDevRootDir() : '';

  // Audit B7: AXONWALL_ETC_DIR / AXONWALL_CONFIG_DIR and
  // AXONWALL_STATE_DIR are validated by resolveValidatedEnvPath —
  // in production they must stay under /etc/eluvixos or
  // /var/lib/eluvixos and be owned by the controller UID; a rejected
  // override falls back to the default below, loudly.
  const etcEnvKey =
    process.env.ELUVIXOS_ETC_DIR ? 'ELUVIXOS_ETC_DIR' :
    process.env.ELUVIXOS_CONFIG_DIR ? 'ELUVIXOS_CONFIG_DIR' :
    process.env.AXONWALL_ETC_DIR ? 'AXONWALL_ETC_DIR' : 'AXONWALL_CONFIG_DIR';
  const etcEnvVal =
    process.env.ELUVIXOS_ETC_DIR ||
    process.env.ELUVIXOS_CONFIG_DIR ||
    process.env.AXONWALL_ETC_DIR ||
    process.env.AXONWALL_CONFIG_DIR;
  const etcDir = resolveValidatedEnvPath(
    etcEnvKey,
    etcEnvVal,
    devMode ? path.join(devRoot, 'etc') : pickHostDir('/etc/eluvixos', '/etc/axonwall'),
    'dir'
  );
  const stateEnvKey = process.env.ELUVIXOS_STATE_DIR ? 'ELUVIXOS_STATE_DIR' : 'AXONWALL_STATE_DIR';
  const stateEnvVal = process.env.ELUVIXOS_STATE_DIR || process.env.AXONWALL_STATE_DIR;
  const varDir = resolveValidatedEnvPath(
    stateEnvKey,
    stateEnvVal,
    devMode ? path.join(devRoot, 'var') : pickHostDir('/var/lib/eluvixos', '/var/lib/axonwall'),
    'dir'
  );
  // Hunt2 S2-12: every env path override below goes through
  // validateEnvPath (production allowlist + realpath check); a
  // rejected override falls back to the default, loudly. These
  // used to be honoured verbatim in production.
  const persistYamlDir = resolveValidatedEnvPath(
    'AXONWALL_PERSIST_YAML_DIR',
    process.env.AXONWALL_PERSIST_YAML_DIR,
    path.join(varDir, 'etc-axonwall'),
    'dir'
  );
  const logDir = resolveValidatedEnvPath(
    'AXONWALL_LOG_DIR',
    process.env.AXONWALL_LOG_DIR,
    devMode ? path.join(varDir, 'log') : pickHostDir('/var/log/eluvixos', '/var/log/axonwall'),
    'dir',
    ['/var/log/eluvixos', '/var/log/axonwall']
  );
  const runDir = devMode ? path.join(devRoot, 'run') : pickHostDir('/run/eluvixos', '/run/axonwall');

  const stateFile =
    validateEnvPath('AXONWALL_STATE_FILE', process.env.AXONWALL_STATE_FILE, 'file') ??
    validateEnvPath('AXONWALL_STATE_JSON_PATH', process.env.AXONWALL_STATE_JSON_PATH, 'file') ??
    path.join(varDir, 'state.json');
  const gitopsDir = resolveValidatedEnvPath(
    'AXONWALL_GITOPS_DIR',
    process.env.AXONWALL_GITOPS_DIR,
    path.join(varDir, 'gitops'),
    'dir'
  );
  const agentSock = resolveAgentSocket(runDir, devMode);

  const validatedAgentTokenFile = validateEnvPath(
    'AXONWALL_AGENT_TOKEN_FILE',
    process.env.AXONWALL_AGENT_TOKEN_FILE,
    'file'
  );
  const agentTokenPaths = validatedAgentTokenFile
    ? [validatedAgentTokenFile]
    : Array.from(
        new Set([
          path.join(etcDir, 'agent.token'),
          path.join(persistYamlDir, 'agent.token'),
          path.join(runDir, 'agent.token'),
          ...(!devMode || agentSock === '/run/eluvixos/agent-api.sock'
            ? ['/etc/eluvixos/agent.token', '/var/lib/eluvixos/etc-axonwall/agent.token', '/run/eluvixos/agent.token']
            : []),
        ]),
      );

  const validatedHaStatePath = validateEnvPath(
    'AXONWALL_HA_STATE_PATH',
    process.env.AXONWALL_HA_STATE_PATH,
    'file'
  );
  const haStatePaths = validatedHaStatePath
    ? [validatedHaStatePath]
    : Array.from(
        new Set([path.join(varDir, 'active-ha-edge.json'), path.join(etcDir, 'active-ha-edge.json')]),
      );

  const validatedSyncedRoutesPath = validateEnvPath(
    'AXONWALL_SYNCED_ROUTES_PATH',
    process.env.AXONWALL_SYNCED_ROUTES_PATH,
    'file'
  );
  const syncedRoutesStatePaths = validatedSyncedRoutesPath
    ? [validatedSyncedRoutesPath]
    : Array.from(
        new Set([path.join(varDir, 'synced-routes.json'), path.join(etcDir, 'synced-routes.json')]),
      );

  const customState =
    validateEnvPath('AXONWALL_STATE_JSON_PATH', process.env.AXONWALL_STATE_JSON_PATH, 'file') ??
    validateEnvPath('AXONWALL_STATE_FILE', process.env.AXONWALL_STATE_FILE, 'file');
  const desiredStateCandidates = Array.from(
    new Set([
      ...(customState ? [customState] : []),
      path.join(etcDir, 'state.json'),
      path.join(varDir, 'state.json'),
    ]),
  );

  return {
    devMode,
    etcDir,
    persistYamlDir,
    varDir,
    logDir,
    runDir,
    stateFile,
    gitopsDir,
    agentSock,
    agentTokenPaths,
    certPath: path.join(etcDir, 'certs', 'hub.crt'),
    keyPath: path.join(etcDir, 'certs', 'hub.key'),
    caPath: path.join(etcDir, 'certs', 'ca.crt'),
    haStatePaths,
    syncedRoutesStatePaths,
    desiredStateCandidates,
  };
}

export function resolveTrustedAgentTokenGids(devMode = false): Set<number> {
  const gids = new Set<number>([0]);
  const controllerUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  if (controllerUid !== 0) {
    if (typeof process.getgid === 'function') {
      const gid = process.getgid();
      if (gid >= 0) gids.add(gid);
    }
    if (typeof process.getgroups === 'function') {
      for (const gid of process.getgroups()) {
        if (Number.isInteger(gid) && gid >= 0) gids.add(gid);
      }
    }
  }

  const wantedNames = new Set<string>(['axonwall-api', 'axonwall']);
  const envGroup = process.env.AXONWALL_SOCKET_GROUP?.trim();
  if (envGroup) {
    if (/^\d+$/.test(envGroup)) {
      gids.add(Number(envGroup));
    } else {
      wantedNames.add(envGroup);
    }
  }
  if (devMode) {
    wantedNames.add('wheel');
    wantedNames.add('sudo');
  }

  try {
    if (fs.existsSync('/etc/group')) {
      const raw = fs.readFileSync('/etc/group', 'utf8');
      for (const line of raw.split(/\r?\n/)) {
        if (!line || line.startsWith('#')) continue;
        const parts = line.split(':');
        if (parts.length < 3) continue;
        const [name, , gidStr] = parts;
        if (!wantedNames.has(name)) continue;
        const gid = Number(gidStr);
        if (Number.isInteger(gid) && gid >= 0) {
          gids.add(gid);
        }
      }
    }
  } catch {
    // Best-effort /etc/group lookup.
  }

  return gids;
}

export function validateAgentTokenStat(
  candidate: string,
  st: fs.Stats,
  controllerUid: number,
  trustedGids: Set<number>,
): boolean {
  if (st.uid !== 0 && st.uid !== controllerUid) {
    console.warn(`[EluvixOS Controller] Refusing agent token file ${candidate}: owned by uid ${st.uid}, not root or the controller uid (${controllerUid})`);
    return false;
  }
  // Allow up to 0640 (owner rw, trusted-group r, no exec, no group-write, no world bits).
  if ((st.mode & 0o137) !== 0) {
    console.warn(`[EluvixOS Controller] Refusing agent token file ${candidate}: permissions 0${(st.mode & 0o777).toString(8)} are more permissive than 0640`);
    return false;
  }
  if ((st.mode & 0o040) !== 0 && !trustedGids.has(st.gid)) {
    console.warn(`[EluvixOS Controller] Refusing group-readable agent token file ${candidate}: group gid ${st.gid} is not a trusted EluvixOS API group`);
    return false;
  }
  return true;
}

export function readAgentToken(dirs: ControllerDirs = resolveControllerDirs()): string | undefined {
  if (process.env.AXONWALL_AGENT_TOKEN) {
    return process.env.AXONWALL_AGENT_TOKEN.trim() || undefined;
  }
  const controllerUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const trustedGids = resolveTrustedAgentTokenGids(dirs.devMode);
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  for (const candidate of dirs.agentTokenPaths) {
    try {
      const lstat = fs.lstatSync(candidate);
      if (lstat.isSymbolicLink()) {
        console.warn(`[EluvixOS Controller] Refusing symlinked agent token file: ${candidate}`);
        continue;
      }
      if (!lstat.isFile()) continue;
      if (!validateAgentTokenStat(candidate, lstat, controllerUid, trustedGids)) {
        continue;
      }
      const fd = fs.openSync(candidate, openFlags);
      try {
        const fstat = fs.fstatSync(fd);
        if (!fstat.isFile()) continue;
        if (!validateAgentTokenStat(candidate, fstat, controllerUid, trustedGids)) {
          continue;
        }
        const token = fs.readFileSync(fd, 'utf8').trim();
        if (token) return token;
      } finally {
        fs.closeSync(fd);
      }
    } catch {
      // Missing/unreadable/symlink candidate: try the next one.
    }
  }
  return undefined;
}

function readFirstNonEmptyFile(candidates: string[]): string | undefined {
  for (const p of Array.from(new Set(candidates))) {
    try {
      if (!fs.existsSync(p)) continue;
      const val = fs.readFileSync(p, 'utf8').trim();
      if (val) return val;
    } catch {}
  }
  return undefined;
}

function readEnvVarFromFiles(candidates: string[], key: string): string | undefined {
  for (const envPath of Array.from(new Set(candidates))) {
    try {
      if (!fs.existsSync(envPath)) continue;
      const raw = fs.readFileSync(envPath, 'utf8');
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const clean = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
        if (!clean.startsWith(`${key}=`)) continue;
        const val = clean
          .slice(`${key}=`.length)
          .trim()
          .replace(/^(['"])(.*)\1$/, '$2')
          .trim();
        if (val) return val;
      }
    } catch {}
  }
  return undefined;
}

export function resolveHostedEdgeCompileOptions(
  dirs: ControllerDirs = resolveControllerDirs(),
): { hostedEdgeZtpToken?: string; hostedEdgeCaCertPem?: string } {
  const ztpToken =
    process.env.AXONWALL_ZTP_TOKEN?.trim() ||
    readFirstNonEmptyFile([
      path.join(dirs.etcDir, 'ztp.token'),
      path.join(dirs.persistYamlDir, 'ztp.token'),
    ]) ||
    readEnvVarFromFiles(
      [
        path.join(dirs.etcDir, 'controller.env'),
        path.join(dirs.persistYamlDir, 'controller.env'),
      ],
      'AXONWALL_ZTP_TOKEN',
    );
  const caCertPem = readFirstNonEmptyFile([
    dirs.caPath,
    path.join(dirs.persistYamlDir, 'certs', 'ca.crt'),
  ]);
  return {
    ...(ztpToken ? { hostedEdgeZtpToken: ztpToken } : {}),
    ...(caCertPem ? { hostedEdgeCaCertPem: caCertPem } : {}),
  };
}
