import {
  DesiredStateSchema,
  InterfaceSchema,
  inferInterfaceRole,
  isInterfaceAuthoritativeDhcp,
  type DesiredState,
  type InterfaceRole,
} from '@eluvixos/lib/schemas';
import { isValidDevice, isValidIPv4, isValidIPv6 } from '@eluvixos/lib/util';
import {
  AXONWALL_YAML_FILENAMES,
  buildMissingDomainFallback,
  parseDesiredStateFromYamlFiles,
  serializeDesiredStateToYamlFiles,
} from '@eluvixos/lib/yaml';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  discoverHostPrimaryDevices,
  getEtcConfigDir,
  getPersistConfigDir,
  getStateJsonPath,
  isApplianceRuntime,
  readHostOSRelease,
} from './dev-paths';

export const ETC_CONFIG_DIR = getEtcConfigDir();
export const PERSIST_CONFIG_DIR = getPersistConfigDir();
export const YAML_CONFIG_DIRS = Array.from(new Set([PERSIST_CONFIG_DIR, ETC_CONFIG_DIR]));

function getYamlConfigDirs(): string[] {
  return Array.from(new Set([getPersistConfigDir(), getEtcConfigDir()]));
}
const DESIRED_STATE_LOCK_STALE_MS = 30_000;
const DESIRED_STATE_LOCK_TIMEOUT_MS = 5_000;
// R4-B-L6 (follow-up): heartbeat interval, mirroring
// apps/eluvixos-controller/src/mcp/lockfile.ts (stale threshold / 3,
// clamped to [250ms, 2s]). NOTE: persistDesiredStateToDisk is fully
// synchronous, so the event loop is blocked while the lock is held
// and this timer cannot fire mid-persist today. It is ported for
// parity with the controller and for any future yielding holder;
// the operative protection in the synchronous path is the waiter's
// pid veto below, not the heartbeat.
const DESIRED_STATE_LOCK_HEARTBEAT_MS = Math.max(
  250,
  Math.min(2000, Math.floor(DESIRED_STATE_LOCK_STALE_MS / 3))
);
const DESIRED_STATE_LOCK_MAX_BYTES = 65536;
const DESIRED_STATE_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

type DesiredStateLockContent = {
  pid: number;
  createdAt: string;
  token: string;
};

// Mirrors readLockContentSafe in apps/eluvixos-controller/src/mcp/lockfile.ts:
// a symlinked lockfile is refused (fail closed) instead of followed.
function readDesiredStateLockContentSafe(lockPath: string): { raw: string; stat: fs.Stats } {
  const stat = fs.lstatSync(lockPath);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing symlinked lockfile ${lockPath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Lockfile ${lockPath} is not a regular file`);
  }
  if (stat.size > DESIRED_STATE_LOCK_MAX_BYTES) {
    throw new Error(`Lockfile ${lockPath} exceeds maximum size (${stat.size} bytes)`);
  }
  return { raw: fs.readFileSync(lockPath, 'utf8'), stat };
}

// Mirrors the controller's liveness probe: ESRCH means the holder is
// gone; any other error (e.g. EPERM — the process exists but cannot
// be signalled) means it is alive. Our own pid is always alive:
// breaking our own lock would admit a second holder in this process.
function isDesiredStateLockHolderAlive(pid: number): boolean {
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: any) {
    if (err?.code === 'ESRCH') return false;
    return true;
  }
}

// Extracts the holder pid from a lock file's parsed content: the
// JSON {pid, ...} shape both writers use, or the pre-fix UI format,
// a bare pid (`${pid}\n`) — which JSON.parse yields as a number.
// Deliberate strengthening over the controller (which treats a bare
// number as pid-less and breaks it on mtime alone): the controller
// never wrote that format, but the UI did, so the UI parses its own
// legacy format and applies the same live-pid veto to it.
function desiredStateLockParsedPid(parsed: unknown): number | null {
  if (typeof parsed === 'number') return parsed;
  if (parsed !== null && typeof parsed === 'object') {
    const pid = (parsed as { pid?: unknown }).pid;
    return typeof pid === 'number' ? pid : null;
  }
  return null;
}

function withDesiredStateLock<T>(fn: () => T): T {
  return withFileLock(`${getStateJsonPath()}.lock`, fn, 'desired-state persistence lock', 0o600);
}

export function withFileLock<T>(
  lockPath: string,
  fn: () => T,
  label = 'file lock',
  mode = 0o660
): T {
  const dir = path.dirname(lockPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o775 });
  }
  // R4-B-L6: refuse a symlinked lockfile up front. openSync('wx')
  // follows a dangling symlink and would create/write the target,
  // so the EEXIST-path check alone cannot catch it.
  try {
    if (fs.lstatSync(lockPath).isSymbolicLink()) {
      throw new Error(`Refusing symlinked lockfile ${lockPath}`);
    }
  } catch (err: any) {
    if (err?.message?.startsWith('Refusing symlinked lockfile')) throw err;
    // ENOENT (no lock yet): proceed to acquire.
  }
  const deadline = Date.now() + DESIRED_STATE_LOCK_TIMEOUT_MS;
  let fd: number | null = null;
  let token: string | null = null;
  let heartbeat: ReturnType<typeof setInterval> | null = null;
  let warnedLiveHolder = false;
  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, 'wx', mode);
      try {
        fs.chmodSync(lockPath, mode);
      } catch {}
      // Same lock-file format as the controller's acquireMcpLockFile —
      // JSON {pid, createdAt, token} — so the two writers interoperate
      // on the shared state.json.lock path: each parses the other's
      // pid/token and vetoes on a live pid. The pre-fix plain-pid
      // format (`${process.pid}\n`) is gone: the controller's
      // JSON.parse throws on it, so a UI lock in that format could
      // never be broken by the controller even when dead.
      token = `${process.pid}:${Date.now()}:${crypto.randomBytes(8).toString('hex')}`;
      try {
        fs.writeSync(
          fd,
          JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString(), token } satisfies DesiredStateLockContent)
        );
      } catch {
        // Lock content is diagnostic only.
      }
      // R4-B-L6: heartbeat — refresh the lockfile mtime while holding
      // (stopping if the on-disk token no longer matches, i.e. we no
      // longer own the lock), so a live holder never looks stale.
      // Unref'd so it cannot keep a Next.js server process alive.
      heartbeat = setInterval(() => {
        try {
          const { raw } = readDesiredStateLockContentSafe(lockPath);
          if (JSON.parse(raw)?.token !== token) {
            if (heartbeat) clearInterval(heartbeat);
            return;
          }
          fs.utimesSync(lockPath, new Date(), new Date());
        } catch {
          // A failed beat must never throw out of the holder; the
          // next beat retries, and the waiter still needs the pid
          // to be dead before breaking (see below).
        }
      }, DESIRED_STATE_LOCK_HEARTBEAT_MS);
      if (
        typeof heartbeat === 'object' &&
        heartbeat !== null &&
        typeof (heartbeat as any).unref === 'function'
      ) {
        (heartbeat as any).unref();
      }
    } catch (err: any) {
      if (err?.code !== 'EEXIST') throw err;
      // Fail closed if an existing lockPath is a symlink rather than a regular lockfile.
      try {
        if (fs.lstatSync(lockPath).isSymbolicLink()) {
          throw new Error(`Refusing symlinked lockfile ${lockPath}`);
        }
      } catch (lstatErr: any) {
        if (lstatErr?.message?.startsWith('Refusing symlinked lockfile')) {
          throw lstatErr;
        }
      }
      // Lock is held. Break it only when the holder is actually
      // gone: R4-B-L6 — mtime staleness alone is NOT enough, because
      // a live-but-slow holder has a stale mtime while still holding
      // the lock. A live holder pid vetoes the break; the waiter
      // keeps waiting until its own deadline and then fails closed
      // (timeout) instead of admitting a second holder. An empty
      // lock file (no pid to check) still breaks on mtime alone.
      // A non-empty, non-JSON lock (genuinely unparseable content)
      // fails closed: without a pid we cannot confirm the holder is
      // dead, so the waiter spins until its deadline. Remove such a
      // stale lockfile by hand if one is ever left behind.
      let stale = false;
      let holderPid: number | null = null;
      let holderPidAlive: boolean | null = null;
      let observedMtimeMs = 0;
      try {
        const { raw, stat } = readDesiredStateLockContentSafe(lockPath);
        observedMtimeMs = stat.mtimeMs;
        const mtimeStale = Date.now() - stat.mtimeMs > DESIRED_STATE_LOCK_STALE_MS;
        if (stat.size > 0) {
          const parsed = JSON.parse(raw);
          const pid = desiredStateLockParsedPid(parsed);
          if (typeof pid === 'number' && pid > 0) {
            holderPid = pid;
            holderPidAlive = isDesiredStateLockHolderAlive(pid);
          }
        }
        // Break immediately when a holder PID is confirmed dead
        // (ESRCH); keep mtimeStale for empty lockfiles (and for
        // JSON locks with no usable pid) without a holder PID.
        stale =
          (holderPid !== null && holderPidAlive === false) ||
          (mtimeStale && holderPid === null);
        if (mtimeStale && holderPid !== null && holderPidAlive === true && !warnedLiveHolder) {
          warnedLiveHolder = true;
          console.warn(
            `[${label}] Lock ${lockPath} looks mtime-stale (${Math.round((Date.now() - observedMtimeMs) / 1000)}s old) but holder pid ${holderPid} is still alive; not breaking it.`
          );
        }
      } catch {
        // Lock vanished, unreadable, or unparseable between attempts; retry below.
      }
      if (stale) {
        // Re-verify the lock is still the same stale one before
        // breaking it — a fresh holder may have acquired it since
        // we read it. Re-check the pid liveness too: a holder that
        // came alive (or a new holder with a live pid) since the
        // first read vetoes the break.
        let stillStale = true;
        try {
          const { raw, stat: restat } = readDesiredStateLockContentSafe(lockPath);
          if (restat.mtimeMs !== observedMtimeMs) stillStale = false;
          if (stillStale && holderPid !== null && restat.size > 0) {
            const parsed = JSON.parse(raw);
            const pid = desiredStateLockParsedPid(parsed);
            if (pid !== holderPid) stillStale = false;
            if (stillStale && typeof pid === 'number' && pid > 0) {
              if (isDesiredStateLockHolderAlive(pid)) stillStale = false;
            }
          }
        } catch {
          // Lock vanished; retry below.
          stillStale = false;
        }
        if (stillStale) {
          try {
            fs.unlinkSync(lockPath);
          } catch {}
        }
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`Timed out acquiring ${label}`);
      }
      Atomics.wait(DESIRED_STATE_SLEEP_BUF, 0, 0, 10);
    }
  }
  try {
    return fn();
  } finally {
    try {
      if (heartbeat) clearInterval(heartbeat);
    } catch {}
    try {
      fs.closeSync(fd);
    } catch {}
    try {
      // Compare-and-delete: unlink only if the file on disk still
      // carries our token. A slow holder past the stale threshold
      // used to unlink the lock a second holder had just acquired,
      // admitting two holders at once.
      const { raw } = readDesiredStateLockContentSafe(lockPath);
      if (JSON.parse(raw)?.token === token) {
        fs.unlinkSync(lockPath);
      } else {
        console.warn(
          `[${label}] Not unlinking ${lockPath}: lock is now held by another owner (expected our token, found a different one).`
        );
      }
    } catch {
      // Lock already gone, or unreadable: nothing to unlink.
    }
  }
}

export type OnDiskConfigSnapshotEntry = {
  path: string;
  existed: boolean;
  content: string | null;
};

export function ipToUint32(ipStr: string): number | null {
  const octets = ipStr.trim().split('.').map((n) => parseInt(n, 10));
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
}

export function uint32ToIp(val: number): string {
  return `${(val >>> 24) & 255}.${(val >>> 16) & 255}.${(val >>> 8) & 255}.${val & 255}`;
}

export function computeSubnetAndDefaultPool(ipv4Cidr?: string): {
  routerIp: string;
  subnetCidr: string;
  poolStart: string;
  poolEnd: string;
  firstUsableInt: number;
  lastUsableInt: number;
} | null {
  if (!ipv4Cidr) return null;
  const parts = ipv4Cidr.trim().split('/');
  const ipStr = parts[0] || '';
  const prefix = parts[1] ? parseInt(parts[1], 10) : 24;
  const ipInt = ipToUint32(ipStr);
  if (ipInt === null || Number.isNaN(prefix) || prefix < 8 || prefix > 30) {
    return null;
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const netInt = (ipInt & mask) >>> 0;
  const bcastInt = (netInt | (~mask >>> 0)) >>> 0;
  const firstUsableInt = (netInt + 1) >>> 0;
  const lastUsableInt = (bcastInt - 1) >>> 0;

  const subnetCidr = `${uint32ToIp(netInt)}/${prefix}`;
  if (prefix <= 24) {
    const base24 = (ipInt & 0xffffff00) >>> 0;
    let startInt = (base24 + 100) >>> 0;
    let endInt = (base24 + 200) >>> 0;
    if (ipInt >= startInt && ipInt <= endInt) {
      startInt = (base24 + 10) >>> 0;
      endInt = (base24 + 99) >>> 0;
    }
    return {
      routerIp: ipStr,
      subnetCidr,
      poolStart: uint32ToIp(startInt),
      poolEnd: uint32ToIp(endInt),
      firstUsableInt,
      lastUsableInt,
    };
  }
  let startInt = firstUsableInt;
  let endInt = lastUsableInt;
  if (ipInt === firstUsableInt && firstUsableInt < lastUsableInt) {
    startInt = (firstUsableInt + 1) >>> 0;
  } else if (ipInt === lastUsableInt && lastUsableInt > firstUsableInt) {
    endInt = (lastUsableInt - 1) >>> 0;
  } else if (ipInt > firstUsableInt && ipInt < lastUsableInt) {
    const lowerSpan = ipInt - firstUsableInt;
    const upperSpan = lastUsableInt - ipInt;
    if (upperSpan >= lowerSpan) {
      startInt = (ipInt + 1) >>> 0;
    } else {
      endInt = (ipInt - 1) >>> 0;
    }
  }
  return {
    routerIp: ipStr,
    subnetCidr,
    poolStart: uint32ToIp(Math.min(startInt, endInt)),
    poolEnd: uint32ToIp(Math.max(startInt, endInt)),
    firstUsableInt,
    lastUsableInt,
  };
}

function isMinimalEditionHost(): boolean {
  try {
    const etcDir = getEtcConfigDir();
    if (fs.existsSync(path.join(etcDir, '.minimal-edition'))) {
      return true;
    }
    const edPath = path.join(etcDir, 'edition');
    if (fs.existsSync(edPath)) {
      return fs.readFileSync(edPath, 'utf8').trim() === 'minimal';
    }
  } catch {}
  return false;
}

function isBeaverEditionHost(): boolean {
  try {
    const etcDir = getEtcConfigDir();
    if (fs.existsSync(path.join(etcDir, '.beaver-edition'))) {
      return true;
    }
    const edPath = path.join(etcDir, 'edition');
    if (fs.existsSync(edPath)) {
      return fs.readFileSync(edPath, 'utf8').trim() === 'beaver';
    }
  } catch {}
  return false;
}

function readSystemHostname(fallback: string): string {
  try {
    if (fs.existsSync('/etc/hostname')) {
      const hn = fs.readFileSync('/etc/hostname', 'utf8').trim();
      if (hn) return hn;
    }
  } catch {}
  return fallback;
}

function buildBaselineState(): DesiredState {
  const hostDevices = !isApplianceRuntime() ? discoverHostPrimaryDevices() : [];
  let wanDev = hostDevices[0] || 'eth0';
  let wanMode: 'dhcp' | 'static' = 'dhcp';
  let wanIp: string | undefined;
  let wanGw: string | undefined;
  let lanDev = hostDevices.length >= 2 ? hostDevices[1] : isApplianceRuntime() || hostDevices.length === 0 ? 'eth1' : '';
  let lanMode: 'dhcp' | 'static' = 'static';
  let lanIp = '192.168.1.1/24';
  let opt1Dev = '';
  let opt1Mode: 'dhcp' | 'static' = 'dhcp';
  let opt1Ip: string | undefined;
  let opt2Dev = '';
  let opt2Mode: 'dhcp' | 'static' = 'dhcp';
  let opt2Ip: string | undefined;

  try {
    const confPath = path.join(getEtcConfigDir(), 'interfaces.conf');
    if (fs.existsSync(confPath)) {
      const conf = fs.readFileSync(confPath, 'utf8');
      for (const rawLine of conf.split('\n')) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || !line.includes('=')) continue;
        const idx = line.indexOf('=');
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k === 'WAN_INTERFACE') wanDev = isValidDevice(v) ? v : '';
        else if (k === 'WAN_MODE' && (v === 'dhcp' || v === 'static')) wanMode = v;
        else if (k === 'WAN_IPV4_ADDRESS' && v) wanIp = v;
        else if (k === 'WAN_IPV4_GATEWAY' && v) wanGw = v;
        else if (k === 'LAN_INTERFACE') lanDev = isValidDevice(v) ? v : '';
        else if (k === 'LAN_MODE' && (v === 'dhcp' || v === 'static')) lanMode = v;
        else if (k === 'LAN_IPV4_ADDRESS' && v) lanIp = v;
        else if (k === 'OPT1_INTERFACE') opt1Dev = isValidDevice(v) ? v : '';
        else if (k === 'OPT1_MODE' && (v === 'dhcp' || v === 'static')) opt1Mode = v;
        else if (k === 'OPT1_IPV4_ADDRESS' && v) opt1Ip = v;
        else if (k === 'OPT2_INTERFACE') opt2Dev = isValidDevice(v) ? v : '';
        else if (k === 'OPT2_MODE' && (v === 'dhcp' || v === 'static')) opt2Mode = v;
        else if (k === 'OPT2_IPV4_ADDRESS' && v) opt2Ip = v;
      }
    }
  } catch {}

  const antiLockoutIfaces = ['lan'];
  if (opt1Dev) antiLockoutIfaces.push('opt1');
  if (opt2Dev) antiLockoutIfaces.push('opt2');

  const isMinimal = isMinimalEditionHost();
  const isBeaver = !isMinimal && isBeaverEditionHost();
  const hostname = isMinimal
    ? readSystemHostname('axonwall-minimal')
    : isBeaver
      ? readSystemHostname('axonwall-beaver')
      : 'axonwall-core';

  return DesiredStateSchema.parse({
    version: 1,
    ...(isMinimal
      ? {
          capabilities: {
            firewallEnabled: false,
            nasEnabled: false,
            k3sEnabled: false,
            virtEnabled: false,
            vigilanteEnabled: false,
          },
          plugins: [
            { id: 'core-firewall', enabled: false },
            { id: 'core-nas', enabled: false },
            { id: 'core-k3s', enabled: false },
            { id: 'core-virt', enabled: false },
            { id: 'core-vigilante', enabled: false },
            { id: 'cli-workstation', enabled: false },
            { id: 'host-malware-rootkit', enabled: false },
            { id: 'coroot-ebpf-apm', enabled: false },
          ],
        }
      : {}),
    ...(isBeaver
      ? {
          // Beaver variant preset: full Axonwall plus the log-server
          // pack seeded. Home profile defaults; flip beaver.profile
          // to 'sla' for TLS-only ingest + immutable archive posture.
          capabilities: {
            firewallEnabled: true,
            nasEnabled: false,
            k3sEnabled: true,
            virtEnabled: false,
            vigilanteEnabled: false,
          },
          beaver: { enabled: true, profile: 'home' as const },
          plugins: [
            { id: 'core-k3s', enabled: true },
            { id: 'beaver-log-ingest', enabled: true },
            { id: 'beaver-loki', enabled: true },
            { id: 'alert-stack', enabled: true },
          ],
        }
      : {}),
    system: {
      hostname,
      domain: 'axonwall.local',
      dnsServers: ['1.1.1.1', '8.8.8.8'],
      timezone: 'UTC',
      flowtableOffload: true,
      antiLockout: {
        enabled: true,
        interface: 'lan',
        interfaces: antiLockoutIfaces,
        ports: [22, 80, 443, 2966, 3000],
      },
    },
    interfaces: [
      {
        name: 'wan',
        role: 'wan',
        device: wanDev || 'none',
        type: wanMode,
        enabled: Boolean(wanDev),
        dhcpServer: false,
        ...(wanMode === 'static' && wanIp ? { ipv4Address: wanIp } : {}),
        ...(wanMode === 'static' && wanGw ? { ipv4Gateway: wanGw } : {}),
        mtu: 1500,
        description: 'WAN Gateway',
      },
      {
        name: 'lan',
        role: 'lan',
        device: lanDev || 'none',
        type: lanMode,
        enabled: Boolean(lanDev),
        dhcpServer: !isMinimal && lanMode === 'static',
        ...(lanMode === 'static' && lanIp ? { ipv4Address: lanIp } : {}),
        mtu: 1500,
        description: 'LAN Network',
      },
      ...(opt1Dev
        ? [
            {
              name: 'opt1',
              role: 'lan' as const,
              device: opt1Dev,
              type: opt1Mode,
              enabled: true,
              dhcpServer: false,
              ...(opt1Mode === 'static' && opt1Ip ? { ipv4Address: opt1Ip } : {}),
              mtu: 1500,
              description: 'OPT1 (Attached Network / Non-authoritative)',
            },
          ]
        : []),
      ...(opt2Dev
        ? [
            {
              name: 'opt2',
              role: 'lan' as const,
              device: opt2Dev,
              type: opt2Mode,
              enabled: true,
              dhcpServer: false,
              ...(opt2Mode === 'static' && opt2Ip ? { ipv4Address: opt2Ip } : {}),
              mtu: 1500,
              description: 'OPT2 (Attached Network / Non-authoritative)',
            },
          ]
        : []),
    ],
    aliases: [],
    rules: isMinimal
      ? []
      : [
          {
            id: '00000000-0000-4000-8000-000000000001',
            action: 'pass',
            direction: 'in',
            interface: 'lan',
            quick: true,
            protocol: 'any',
            source: 'any',
            sourcePort: '',
            destination: 'any',
            destinationPort: '',
            log: false,
            enabled: true,
            description: 'Default Allow LAN to Any',
            sortOrder: 100,
          },
        ],
    nat: [],
    gateways: [],
    gatewayGroups: [],
    vlans: [],
    bridges: [],
    bonds: [],
    virtualIps: [],
    vrfs: [],
    dhcp: { enabled: !isMinimal, subnets: [] },
    dns: {
      enabled: !isMinimal,
      listenPort: 53,
      dnssec: true,
      dotEnabled: !isMinimal,
      dotUpstreams: [],
      hostOverrides: [],
    },
    routes: [],
  });
}

export const BASELINE_STATE: DesiredState = buildBaselineState();

let cachedDesiredState: DesiredState | null = null;
let lastLoadedFingerprint = '';

export function invalidateDesiredStateCacheInternal(): void {
  cachedDesiredState = null;
  lastLoadedFingerprint = '';
}

export function readAllYamlConfigFiles(): {
  files: Record<string, string>;
  fingerprint: string;
} {
  const files: Record<string, string> = {};

  for (const dir of getYamlConfigDirs()) {
    if (!fs.existsSync(dir)) continue;
    for (const filename of AXONWALL_YAML_FILENAMES) {
      const fullPath = path.join(dir, filename);
      if (fs.existsSync(fullPath)) {
        try {
          files[filename] = fs.readFileSync(fullPath, 'utf8');
        } catch {}
      }
    }
    const singlePath = path.join(dir, 'axonwall.yaml');
    if (fs.existsSync(singlePath)) {
      try {
        files['axonwall.yaml'] = fs.readFileSync(singlePath, 'utf8');
      } catch {}
    }
    const confD = path.join(dir, 'conf.d');
    if (fs.existsSync(confD)) {
      try {
        for (const entry of fs.readdirSync(confD).sort()) {
          if (entry.endsWith('.yaml') || entry.endsWith('.yml')) {
            const entryPath = path.join(confD, entry);
            files[`conf.d/${entry}`] = fs.readFileSync(entryPath, 'utf8');
          }
        }
      } catch {}
    }
  }

  const hash = crypto.createHash('sha256');
  for (const [k, v] of Object.entries(files).sort()) {
    hash.update(`${k}:${v}\n`);
  }

  return { files, fingerprint: hash.digest('hex') };
}

/**
 * Bughunt 2026-12-21 DI-10: newest mtime of the on-disk YAML config
 * files (same set readAllYamlConfigFiles hashes), or null when no
 * config exists yet. Backup restore compares this against the backup
 * metadata timestamp to refuse (until explicitly confirmed) a restore
 * that would silently roll the live configuration backwards.
 */
export function getLiveConfigModifiedAt(): Date | null {
  let newestMs = 0;
  for (const dir of getYamlConfigDirs()) {
    if (!fs.existsSync(dir)) continue;
    const candidates: string[] = [
      ...AXONWALL_YAML_FILENAMES.map((f) => path.join(dir, f)),
      path.join(dir, 'axonwall.yaml'),
    ];
    const confD = path.join(dir, 'conf.d');
    try {
      if (fs.existsSync(confD)) {
        for (const entry of fs.readdirSync(confD)) {
          if (entry.endsWith('.yaml') || entry.endsWith('.yml')) {
            candidates.push(path.join(confD, entry));
          }
        }
      }
    } catch {}
    for (const candidate of candidates) {
      try {
        if (fs.existsSync(candidate)) {
          newestMs = Math.max(newestMs, fs.statSync(candidate).mtimeMs);
        }
      } catch {}
    }
  }
  return newestMs > 0 ? new Date(newestMs) : null;
}

export function writeConfigFileSafe(targetPath: string, content: string, mode = 0o660): boolean {
  const parent = path.dirname(targetPath);
  const base = path.basename(targetPath);
  const tmpPath = path.join(parent, `.${base}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  let fd: number | null = null;
  try {
    if (!fs.existsSync(parent)) {
      fs.mkdirSync(parent, { recursive: true, mode: 0o775 });
    }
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
    fs.renameSync(tmpPath, targetPath);
    return true;
  } catch {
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
    return false;
  }
}

export type LiveKernelIpv4Addr = {
  device: string;
  cidr: string;
};

function parseIpv4CidrRange(cidr?: string): { netInt: number; bcastInt: number; subnetCidr: string } | null {
  if (!cidr) return null;
  const parts = cidr.trim().split('/');
  const ipStr = parts[0] || '';
  const prefix = parts[1] !== undefined && parts[1] !== '' ? parseInt(parts[1], 10) : 24;
  const ipInt = ipToUint32(ipStr);
  if (ipInt === null || Number.isNaN(prefix) || prefix < 1 || prefix > 32) {
    return null;
  }
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  const netInt = (ipInt & mask) >>> 0;
  const bcastInt = (netInt | (~mask >>> 0)) >>> 0;
  return {
    netInt,
    bcastInt,
    subnetCidr: `${uint32ToIp(netInt)}/${prefix}`,
  };
}

/**
 * Checks whether assigning `candidateCidr` overlaps any other enabled static
 * interface (any role) or any live kernel IPv4 address (including DHCP leases)
 * on another physical device.
 */
export function findOverlappingSubnet(
  candidateCidr: string,
  configuredInterfaces: DesiredState['interfaces'] | undefined,
  liveKernelAddrs: LiveKernelIpv4Addr[],
  options?: { excludeNames?: string[]; excludeDevices?: string[] }
): { source: string; cidr: string } | null {
  const candidate = parseIpv4CidrRange(candidateCidr);
  if (!candidate) return null;

  const excludedNames = new Set(
    (options?.excludeNames || []).map((n) => n.trim().toLowerCase()).filter(Boolean)
  );
  const excludedDevices = new Set(
    (options?.excludeDevices || []).map((d) => d.trim().toLowerCase()).filter(Boolean)
  );

  for (const other of configuredInterfaces || []) {
    if (!other.enabled) continue;
    const otherName = (other.name || '').trim().toLowerCase();
    const otherDev = (other.device || '').trim().toLowerCase();
    if (otherName && excludedNames.has(otherName)) continue;
    if (otherDev && otherDev !== 'none' && excludedDevices.has(otherDev)) continue;
    if (other.type !== 'static' || !other.ipv4Address) continue;

    const otherRange = parseIpv4CidrRange(other.ipv4Address);
    if (!otherRange) continue;
    if (candidate.netInt <= otherRange.bcastInt && otherRange.netInt <= candidate.bcastInt) {
      return {
        source: `interface '${other.name}'${other.device && other.device !== 'none' ? ` (${other.device})` : ''}`,
        cidr: otherRange.subnetCidr,
      };
    }
  }

  for (const live of liveKernelAddrs || []) {
    const liveDev = (live.device || '').trim();
    const liveDevLower = liveDev.toLowerCase();
    if (!liveDev || liveDevLower === 'lo' || excludedDevices.has(liveDevLower)) continue;
    const bareIp = (live.cidr || '').trim().split('/')[0] || '';
    if (bareIp.startsWith('169.254.') || bareIp.startsWith('127.')) continue;

    const liveRange = parseIpv4CidrRange(live.cidr);
    if (!liveRange) continue;
    if (candidate.netInt <= liveRange.bcastInt && liveRange.netInt <= candidate.bcastInt) {
      const matched = (configuredInterfaces || []).find(
        (i) => (i.device || '').trim().toLowerCase() === liveDevLower
      );
      return {
        source: matched
          ? `live interface '${matched.name}' (${liveDev}, ${matched.type.toUpperCase()})`
          : `live device '${liveDev}'`,
        cidr: live.cidr,
      };
    }
  }

  return null;
}

/**
 * Reads active global IPv4 CIDRs from the Linux kernel via `ip -j -4 addr show`.
 * Returns an empty array cleanly if `ip` is unavailable or fails.
 */
export function readLiveKernelIpv4Addrs(): LiveKernelIpv4Addr[] {
  try {
    const out = execFileSync('ip', ['-j', '-4', 'addr', 'show'], {
      encoding: 'utf8',
      timeout: 2000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    if (!out || !out.trim()) return [];
    const parsed = JSON.parse(out) as Array<{
      ifname?: string;
      addr_info?: Array<{
        family?: string;
        local?: string;
        prefixlen?: number;
        scope?: string;
      }>;
    }>;
    if (!Array.isArray(parsed)) return [];
    const results: LiveKernelIpv4Addr[] = [];
    for (const devEntry of parsed) {
      const device = (devEntry?.ifname || '').trim();
      if (!device || device === 'lo') continue;
      for (const addr of devEntry.addr_info || []) {
        if (addr.family !== 'inet' || !addr.local) continue;
        if (addr.scope === 'host' || addr.scope === 'link') continue;
        const prefix = typeof addr.prefixlen === 'number' ? addr.prefixlen : 24;
        results.push({ device, cidr: `${addr.local}/${prefix}` });
      }
    }
    return results;
  } catch {
    return [];
  }
}

export function buildNetworkInterfacesFilesContent(state: DesiredState): {
  ifacesContent: string;
  confContent: string;
} {
  const wanIface =
    state.interfaces?.find((i) => i.name === 'wan') ||
    state.interfaces?.find((i) => inferInterfaceRole(i) === 'wan' && i.enabled);
  const lanIface =
    state.interfaces?.find((i) => i.name === 'lan') ||
    state.interfaces?.find((i) => inferInterfaceRole(i) === 'lan' && i.enabled);
  const opt1Iface = state.interfaces?.find((i) => i.name === 'opt1');
  const opt2Iface = state.interfaces?.find((i) => i.name === 'opt2');

  const cleanDev = (iface?: typeof wanIface): string => {
    if (!iface || !iface.enabled || !isValidDevice(iface.device)) return '';
    return iface.device;
  };

  const safeIpv4 = (val?: string | null): string => {
    const trimmed = typeof val === 'string' ? val.trim() : '';
    return trimmed && isValidIPv4(trimmed) ? trimmed : '';
  };
  const validDnsServers = (state.system?.dnsServers || [])
    .map((s) => (typeof s === 'string' ? s.trim() : ''))
    .filter((s) => s.length > 0 && (isValidIPv4(s) || isValidIPv6(s)));

  const allIfaces = state.interfaces || [];
  const hasDelegatedWan =
    Boolean(state.hostedEdge?.enabled) ||
    allIfaces.some((i) => i.enabled && i.role === 'wan-delegated');
  const bridgedOrVirtualDevs = new Set<string>();
  for (const br of state.bridges || []) {
    if (br?.name) bridgedOrVirtualDevs.add(br.name.trim());
    for (const member of br?.members || []) {
      const m = typeof member === 'string' ? member : member?.interface;
      if (m) bridgedOrVirtualDevs.add(m.trim());
    }
  }
  if (state.hostedEdge?.enabled) {
    if (state.hostedEdge.wan?.hostDevice) bridgedOrVirtualDevs.add(state.hostedEdge.wan.hostDevice.trim());
    bridgedOrVirtualDevs.add((state.hostedEdge.wan?.bridgeName || 'br-wan').trim());
    bridgedOrVirtualDevs.add((state.hostedEdge.lan?.bridgeName || 'br-lan').trim());
    for (const dev of state.hostedEdge.lan?.hostDevices || []) {
      if (dev) bridgedOrVirtualDevs.add(dev.trim());
    }
  }

  const confLines = [
    `WAN_INTERFACE=${cleanDev(wanIface)}`,
    `WAN_ROLE=${wanIface?.role === 'wan-delegated' ? 'wan-delegated' : 'wan'}`,
    `WAN_MODE=${wanIface?.type || 'dhcp'}`,
    `WAN_IPV4_ADDRESS=${wanIface?.ipv4Address || ''}`,
    `WAN_IPV4_GATEWAY=${safeIpv4(wanIface?.ipv4Gateway)}`,
    `WAN_DNS1=${validDnsServers[0] || '1.1.1.1'}`,
    `WAN_DNS2=${validDnsServers[1] || '8.8.8.8'}`,
    `LAN_INTERFACE=${cleanDev(lanIface)}`,
    `LAN_MODE=${lanIface?.type || 'static'}`,
    `LAN_IPV4_ADDRESS=${lanIface?.ipv4Address || '192.168.1.1/24'}`,
    `LAN_IPV4_GATEWAY=${safeIpv4(lanIface?.ipv4Gateway)}`,
    `LAN_DHCP_ENABLED=${Boolean(cleanDev(lanIface)) && isInterfaceAuthoritativeDhcp(lanIface || { name: 'lan', type: 'static' }, state.dhcp)}`,
    `OPT1_INTERFACE=${cleanDev(opt1Iface)}`,
    `OPT1_MODE=${opt1Iface?.type || 'dhcp'}`,
    `OPT1_IPV4_ADDRESS=${opt1Iface?.ipv4Address || ''}`,
    `OPT2_INTERFACE=${cleanDev(opt2Iface)}`,
    `OPT2_MODE=${opt2Iface?.type || 'dhcp'}`,
    `OPT2_IPV4_ADDRESS=${opt2Iface?.ipv4Address || ''}`,
  ];

  const activeNames = allIfaces.filter((i) => Boolean(cleanDev(i))).map((i) => i.name);
  confLines.push(`AXONWALL_INTERFACES=${activeNames.join(',')}`);
  for (const iface of allIfaces) {
    const dev = cleanDev(iface);
    if (!dev) continue;
    const keyPrefix = `IFACE_${iface.name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
    const role = inferInterfaceRole(iface);
    const serializedRole = iface.role === 'wan-delegated' ? 'wan-delegated' : role;
    const authDhcp = isInterfaceAuthoritativeDhcp(iface, state.dhcp);
    confLines.push(`${keyPrefix}_NAME=${iface.name}`);
    confLines.push(`${keyPrefix}_DEVICE=${dev}`);
    confLines.push(`${keyPrefix}_ROLE=${serializedRole}`);
    confLines.push(`${keyPrefix}_MODE=${iface.type}`);
    confLines.push(`${keyPrefix}_IPV4_ADDRESS=${iface.ipv4Address || ''}`);
    confLines.push(`${keyPrefix}_IPV4_GATEWAY=${serializedRole === 'wan' || hasDelegatedWan ? safeIpv4(iface.ipv4Gateway) : ''}`);
    confLines.push(`${keyPrefix}_DHCP_SERVER=${authDhcp ? 'true' : 'false'}`);
  }

  const confContent = confLines.join('\n') + '\n';

  const cidrToNetmask = (cidr: number): string => {
    const mask = [];
    for (let i = 0; i < 4; i++) {
      const bits = Math.max(0, Math.min(8, cidr - i * 8));
      mask.push(256 - Math.pow(2, 8 - bits));
    }
    return mask.join('.');
  };

  const routes = (state.routes || []).filter((r) => r.enabled ?? true);

  const renderIfaceStanza = (label: string, ifaceObj?: typeof wanIface) => {
    if (!ifaceObj || !ifaceObj.device || !ifaceObj.enabled || !isValidDevice(ifaceObj.device)) return '';
    const inferredRole = inferInterfaceRole(ifaceObj);
    const roleLabel = inferredRole.toUpperCase();
    let s = `# ${label} (${roleLabel}) Interface\nauto ${ifaceObj.device}\n`;
    if (ifaceObj.type === 'static' && ifaceObj.ipv4Address) {
      const parts = ifaceObj.ipv4Address.split('/');
      const ip = parts[0];
      const cidr = parts[1] ? parseInt(parts[1], 10) : 24;
      s += `iface ${ifaceObj.device} inet static\n`;
      s += `    address ${ip}\n`;
      s += `    netmask ${cidrToNetmask(cidr)}\n`;
      // Only WAN interfaces should ever carry a default gateway in /etc/network/interfaces.
      if (inferredRole === 'wan') {
        const gw = safeIpv4(ifaceObj.ipv4Gateway);
        if (gw) {
          s += `    gateway ${gw}\n`;
        }
      }
      if (validDnsServers.length > 0) {
        s += `    dns-nameservers ${validDnsServers.join(' ')}\n`;
      }
    } else {
      s += `iface ${ifaceObj.device} inet dhcp\n`;
    }

    const ifaceRoutes = routes.filter((r) => {
      const iface = (r.interface || '').toLowerCase().trim();
      return iface === label.toLowerCase() || iface === ifaceObj.name?.toLowerCase() || iface === ifaceObj.device.toLowerCase();
    });

    for (const r of ifaceRoutes) {
      if (r.network && r.gateway) {
        s += `    up ip route replace ${r.network} via ${r.gateway} dev ${ifaceObj.device} proto static || true\n`;
        s += `    down ip route del ${r.network} proto static || true\n`;
      }
    }

    return s + '\n';
  };

  let ifaces = '# /etc/network/interfaces -- Generated by Axonwall\n';
  ifaces += '# This file is managed by Axonwall. Manual changes will be overwritten.\n\n';
  ifaces += 'auto lo\niface lo inet loopback\n\n';

  const seenDevices = new Set<string>();
  for (const ifaceObj of allIfaces) {
    if (!ifaceObj || !ifaceObj.device || !ifaceObj.enabled || !isValidDevice(ifaceObj.device)) continue;
    if (ifaceObj.role === 'wan-delegated' || bridgedOrVirtualDevs.has(ifaceObj.device) || ifaceObj.device.startsWith('br-')) {
      continue;
    }
    if (seenDevices.has(ifaceObj.device)) continue;
    seenDevices.add(ifaceObj.device);
    ifaces += renderIfaceStanza(ifaceObj.name.toUpperCase(), ifaceObj);
  }

  const unboundRoutes = routes.filter((r) => {
    const iface = (r.interface || '').toLowerCase().trim();
    return !iface || iface === 'auto';
  });

  if (unboundRoutes.length > 0) {
    ifaces += '# System-wide Static Routes\n';
    for (const r of unboundRoutes) {
      if (r.network && r.gateway) {
        ifaces += `# Route ${r.network} via ${r.gateway}\n`;
      }
    }
  }

  return { ifacesContent: ifaces, confContent };
}

export function syncNetworkInterfacesFiles(state: DesiredState): { ifacesContent: string; confContent: string } {
  const { ifacesContent, confContent } = buildNetworkInterfacesFilesContent(state);

  for (const dir of getYamlConfigDirs()) {
    writeConfigFileSafe(path.join(dir, 'interfaces.conf'), confContent, 0o664);
  }

  if (isApplianceRuntime() && readHostOSRelease().family === 'debian') {
    try {
      if (!fs.existsSync('/etc/network')) {
        fs.mkdirSync('/etc/network', { recursive: true });
      }
      writeConfigFileSafe('/etc/network/interfaces', ifacesContent, 0o644);
      if (fs.existsSync('/etc/network/interfaces.d/axonwall')) {
        try {
          fs.unlinkSync('/etc/network/interfaces.d/axonwall');
        } catch {}
      }
    } catch {}
  }

  return { ifacesContent, confContent };
}

/**
 * Normalizes `state`, synthesizes missing authoritative Kea subnets, and builds
 * all daemon bundle file payloads purely in memory without touching disk.
 */
export function prepareDesiredStateBundle(state: DesiredState): {
  normalizedState: DesiredState;
  yamlDaemonFiles: Record<string, string>;
  confContent: string;
  ifacesContent: string;
} {
  const normalized = DesiredStateSchema.parse(state);

  if (normalized.dhcp?.enabled !== false) {
    if (!normalized.dhcp) {
      normalized.dhcp = { enabled: true, subnets: [] };
    }
    for (const iface of normalized.interfaces || []) {
      if (!iface.enabled || !isValidDevice(iface.device)) continue;
      if (inferInterfaceRole(iface) === 'wan') continue;
      if (iface.type !== 'static' || iface.dhcpServer !== true || !iface.ipv4Address) continue;
      const hasSubnet = (normalized.dhcp.subnets || []).some((s) => s.interface === iface.name);
      if (!hasSubnet) {
        const subnetInfo = computeSubnetAndDefaultPool(iface.ipv4Address);
        if (subnetInfo) {
          normalized.dhcp.subnets.push({
            id: crypto.randomUUID(),
            interface: iface.name,
            subnet: subnetInfo.subnetCidr,
            poolStart: subnetInfo.poolStart,
            poolEnd: subnetInfo.poolEnd,
            routers: [subnetInfo.routerIp],
            dnsServers: [subnetInfo.routerIp],
            staticMappings: [],
            enabled: true,
          });
        }
      }
    }
  }

  const yamlFiles = serializeDesiredStateToYamlFiles(normalized);
  const yamlDaemonFiles: Record<string, string> = {};
  for (const [filename, content] of Object.entries(yamlFiles)) {
    yamlDaemonFiles[`/etc/eluvixos/${filename}`] = content;
  }

  const { ifacesContent, confContent } = buildNetworkInterfacesFilesContent(normalized);
  return {
    normalizedState: normalized,
    yamlDaemonFiles,
    confContent,
    ifacesContent,
  };
}

export function persistDesiredStateToDisk(state: DesiredState): Record<string, string> {
  const { normalizedState: normalized, yamlDaemonFiles } = prepareDesiredStateBundle(state);
  const daemonFileMap: Record<string, string> = { ...yamlDaemonFiles };

  withDesiredStateLock(() => {
    const failedTargets: string[] = [];
    let yamlDirsSucceeded = 0;

    for (const dir of getYamlConfigDirs()) {
      let dirFailed = false;
      try {
        if (!fs.existsSync(dir)) {
          fs.mkdirSync(dir, { recursive: true, mode: 0o775 });
        }
        for (const [daemonPath, content] of Object.entries(yamlDaemonFiles)) {
          const filename = daemonPath.replace(/^\/etc\/(?:eluvixos|axonwall)\//, '');
          const targetPath = path.join(dir, filename);
          if (!writeConfigFileSafe(targetPath, content, 0o660)) {
            dirFailed = true;
            failedTargets.push(targetPath);
          }
        }
        const legacyMonolithic = path.join(dir, 'axonwall.yaml');
        if (fs.existsSync(legacyMonolithic)) {
          try {
            fs.unlinkSync(legacyMonolithic);
          } catch {}
        }
      } catch {
        dirFailed = true;
        failedTargets.push(dir);
      }
      if (!dirFailed) {
        yamlDirsSucceeded += 1;
      }
    }

    const jsonSerialized = JSON.stringify(normalized, null, 2);
    let jsonSucceeded = 0;
    const jsonPaths = Array.from(
      new Set([
        getStateJsonPath(),
        path.join(getPersistConfigDir(), 'state.json'),
        path.join(getEtcConfigDir(), 'state.json'),
      ])
    );
    for (const jsonPath of jsonPaths) {
      if (writeConfigFileSafe(jsonPath, jsonSerialized, 0o660)) {
        jsonSucceeded += 1;
      } else {
        failedTargets.push(jsonPath);
      }
    }

    if (yamlDirsSucceeded === 0 || jsonSucceeded === 0 || failedTargets.length > 0) {
      throw new Error(
        `Failed to atomically persist Axonwall configuration to disk (${failedTargets.join(', ')})`
      );
    }

    const { confContent } = syncNetworkInterfacesFiles(normalized);
    daemonFileMap['/etc/eluvixos/interfaces.conf'] = confContent;

    cachedDesiredState = normalized;
    const { fingerprint } = readAllYamlConfigFiles();
    lastLoadedFingerprint = fingerprint;
  });

  return daemonFileMap;
}

function reconcileStateWithInterfacesConf(state: DesiredState): boolean {
  let rawConf = '';
  let activeConfPath = '';
  for (const confPath of getYamlConfigDirs().map((dir) => path.join(dir, 'interfaces.conf'))) {
    try {
      if (fs.existsSync(confPath)) {
        const text = fs.readFileSync(confPath, 'utf8');
        if (text && text.includes('AXONWALL_INTERFACES=')) {
          rawConf = text;
          activeConfPath = confPath;
          break;
        }
        if (!rawConf && text) {
          rawConf = text;
          activeConfPath = confPath;
        }
      }
    } catch {}
  }
  if (!rawConf) return false;

  try {
    if (activeConfPath && fs.existsSync(activeConfPath) && Array.isArray(state.interfaces) && state.interfaces.length > 0) {
      const confMtimeMs = fs.statSync(activeConfPath).mtimeMs;
      for (const yamlPath of Array.from(
        new Set([path.join(getEtcConfigDir(), 'interfaces.yaml'), path.join(getPersistConfigDir(), 'interfaces.yaml')])
      )) {
        if (fs.existsSync(yamlPath)) {
          const yamlMtimeMs = fs.statSync(yamlPath).mtimeMs;
          if (yamlMtimeMs > confMtimeMs + 2000) {
            return false;
          }
        }
      }
    }
  } catch {}

  const kv: Record<string, string> = {};
  for (const line of rawConf.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || !trimmed.includes('=')) continue;
    const idx = trimmed.indexOf('=');
    kv[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim();
  }

  if (!('AXONWALL_INTERFACES' in kv)) return false;

  const activeNames = (kv.AXONWALL_INTERFACES || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (activeNames.length === 0) return false;

  let changed = false;
  if (!Array.isArray(state.interfaces)) {
    state.interfaces = [];
  }

  for (const name of activeNames) {
    const keyPrefix = `IFACE_${name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
    const dev = (kv[`${keyPrefix}_DEVICE`] || '').trim();
    if (!isValidDevice(dev)) continue;

    const rawRole = (kv[`${keyPrefix}_ROLE`] || '').trim().toLowerCase();
    const role: InterfaceRole =
      rawRole === 'wan-delegated'
        ? 'wan-delegated'
        : rawRole === 'wan'
          ? 'wan'
          : rawRole === 'lan'
            ? 'lan'
            : name.startsWith('wan')
              ? 'wan'
              : 'lan';
    const rawMode = (kv[`${keyPrefix}_MODE`] || '').trim().toLowerCase();
    const mode: 'dhcp' | 'static' = rawMode === 'static' ? 'static' : 'dhcp';
    const ipv4Address = (kv[`${keyPrefix}_IPV4_ADDRESS`] || '').trim() || undefined;
    const ipv4Gateway = (kv[`${keyPrefix}_IPV4_GATEWAY`] || '').trim() || undefined;
    const dhcpServer = role === 'lan' && mode === 'static' && (kv[`${keyPrefix}_DHCP_SERVER`] || '').trim().toLowerCase() === 'true';

    const existingIdx = state.interfaces.findIndex((i) => i.name.toLowerCase() === name);
    const devUsedElsewhere = state.interfaces.some(
      (i, idx) => idx !== existingIdx && i.enabled && i.device === dev,
    );
    if (devUsedElsewhere) continue;

    const defaultDesc =
      role === 'wan'
        ? `${name.toUpperCase()} WAN Uplink`
        : dhcpServer
          ? `${name.toUpperCase()} LAN (Authoritative DHCP)`
          : `${name.toUpperCase()} LAN (Joined Network)`;

    if (existingIdx < 0) {
      state.interfaces.push(
        InterfaceSchema.parse({
          name,
          role,
          device: dev,
          enabled: true,
          type: mode,
          dhcpServer,
          ipv4Address: mode === 'static' ? ipv4Address : undefined,
          ipv4Gateway: mode === 'static' ? ipv4Gateway : undefined,
          description: defaultDesc,
          mtu: 1500,
        }),
      );
      changed = true;
    } else {
      const cur = state.interfaces[existingIdx];
      if (!cur.enabled || !isValidDevice(cur.device)) {
        state.interfaces[existingIdx] = InterfaceSchema.parse({
          ...cur,
          name,
          role: cur.role === 'wan-delegated' ? 'wan-delegated' : role,
          device: dev,
          enabled: true,
          type: mode,
          dhcpServer,
          ipv4Address: mode === 'static' ? ipv4Address || cur.ipv4Address : undefined,
          ipv4Gateway: mode === 'static' ? ipv4Gateway || cur.ipv4Gateway : undefined,
          description: cur.description || defaultDesc,
          mtu: cur.mtu || 1500,
        });
        changed = true;
      }
    }

    if (role === 'lan' && mode === 'static' && dhcpServer && ipv4Address) {
      if (!state.dhcp) {
        state.dhcp = { enabled: true, subnets: [] };
      }
      const hasSubnet = (state.dhcp.subnets || []).some((s) => s.interface === name);
      if (!hasSubnet) {
        const subnetInfo = computeSubnetAndDefaultPool(ipv4Address);
        if (subnetInfo) {
          state.dhcp.subnets.push({
            id: crypto.randomUUID(),
            interface: name,
            subnet: subnetInfo.subnetCidr,
            poolStart: subnetInfo.poolStart,
            poolEnd: subnetInfo.poolEnd,
            routers: [subnetInfo.routerIp],
            dnsServers: [subnetInfo.routerIp],
            staticMappings: [],
            enabled: true,
          });
          state.dhcp.enabled = true;
          changed = true;
        }
      }
    }
  }

  if (changed && state.system?.antiLockout) {
    const lanNames = state.interfaces
      .filter((i) => inferInterfaceRole(i) === 'lan' && i.enabled && isValidDevice(i.device))
      .map((i) => i.name);
    if (lanNames.length > 0) {
      state.system.antiLockout.interfaces = Array.from(new Set(lanNames));
      state.system.antiLockout.interface = lanNames[0] || 'lan';
    }
  }

  return changed;
}

function loadFallbackStateForMissingDomains(): DesiredState {
  for (const jsonPath of Array.from(
    new Set([getStateJsonPath(), path.join(getEtcConfigDir(), 'state.json'), './state.json'])
  )) {
    try {
      if (fs.existsSync(jsonPath)) {
        const raw = fs.readFileSync(jsonPath, 'utf8');
        const parsed = DesiredStateSchema.safeParse(JSON.parse(raw));
        if (parsed.success) return parsed.data;
      }
    } catch {}
  }
  return buildBaselineState();
}

/**
 * Internal server-only unredacted desired state loader (never put `'use server'` in this file).
 * Callers must validate session/RBAC before accessing secrets.
 */
export async function getDesiredStateInternal(): Promise<DesiredState> {
  const { files, fingerprint } = readAllYamlConfigFiles();
  const hadExistingConfigFiles = Object.keys(files).length > 0;
  let lastParseError: any = null;

  if (hadExistingConfigFiles) {
    if (cachedDesiredState && fingerprint === lastLoadedFingerprint) {
      return structuredClone(cachedDesiredState);
    }
    try {
      const hasMissingDomain =
        !('axonwall.yaml' in files) && AXONWALL_YAML_FILENAMES.some((f) => !(f in files));
      const missingFallback = hasMissingDomain
        ? buildMissingDomainFallback(files, loadFallbackStateForMissingDomains())
        : undefined;
      const parsed = parseDesiredStateFromYamlFiles(files, missingFallback);
      if (reconcileStateWithInterfacesConf(parsed)) {
        persistDesiredStateToDisk(parsed);
      } else if (missingFallback) {
        try {
          persistDesiredStateToDisk(parsed);
        } catch {
          cachedDesiredState = parsed;
          lastLoadedFingerprint = fingerprint;
        }
      } else {
        cachedDesiredState = parsed;
        lastLoadedFingerprint = fingerprint;
      }
      return structuredClone(cachedDesiredState!);
    } catch (err: any) {
      lastParseError = err;
      console.error('[axonwall] Failed to parse YAML files:', err?.message || err);
      // Bughunt 2026-12-21 F-02: fail closed. Previously this fell
      // through to the stale in-memory cache below, so a hand-edited
      // YAML typo left the console silently serving the old state with
      // no error anywhere. The on-disk files changed (new fingerprint)
      // and cannot be parsed: refuse to serve the stale cache.
      // Callers that tolerate absence already .catch(() => null);
      // everyone else gets a visible error instead of stale data.
      // The data plane is unaffected (the daemon holds its own copy).
      throw new Error(
        `On-disk Axonwall configuration changed but failed to parse; refusing to serve stale cached state: ${err?.message || err}`,
      );
    }
  }

  if (cachedDesiredState) {
    return structuredClone(cachedDesiredState);
  }

  let hadExistingStateJson = false;
  for (const jsonPath of Array.from(
    new Set([getStateJsonPath(), path.join(getEtcConfigDir(), 'state.json'), './state.json'])
  )) {
    try {
      if (fs.existsSync(jsonPath)) {
        hadExistingStateJson = true;
        const raw = fs.readFileSync(jsonPath, 'utf8');
        const parsed = DesiredStateSchema.parse(JSON.parse(raw));
        persistDesiredStateToDisk(parsed);
        return structuredClone(parsed);
      }
    } catch (err: any) {
      lastParseError = lastParseError || err;
    }
  }

  if (hadExistingConfigFiles || hadExistingStateJson) {
    throw new Error(
      `Refusing to overwrite existing Axonwall configuration with factory defaults after parse failure: ${
        lastParseError?.message || 'corrupt or unreadable configuration'
      }`
    );
  }

  const baseline = buildBaselineState();
  persistDesiredStateToDisk(baseline);
  return structuredClone(baseline);
}

export function snapshotDesiredStateOnDisk(): OnDiskConfigSnapshotEntry[] {
  const paths = new Set<string>();
  for (const dir of getYamlConfigDirs()) {
    for (const filename of AXONWALL_YAML_FILENAMES) {
      paths.add(path.join(dir, filename));
    }
    paths.add(path.join(dir, 'interfaces.conf'));
  }
  for (const jsonPath of [
    getStateJsonPath(),
    path.join(getPersistConfigDir(), 'state.json'),
    path.join(getEtcConfigDir(), 'state.json'),
    ...(isApplianceRuntime() && readHostOSRelease().family === 'debian' ? ['/etc/network/interfaces'] : []),
  ]) {
    paths.add(jsonPath);
  }
  const snapshot: OnDiskConfigSnapshotEntry[] = [];
  for (const filePath of paths) {
    try {
      if (fs.existsSync(filePath)) {
        snapshot.push({ path: filePath, existed: true, content: fs.readFileSync(filePath, 'utf8') });
      } else {
        snapshot.push({ path: filePath, existed: false, content: null });
      }
    } catch (err: any) {
      // Never record an unreadable file as existed: false, otherwise restoreDesiredStateSnapshot would unlink it.
      console.warn(`[axonwall] Skipping unreadable config path during snapshot (${filePath}): ${err?.message || err}`);
    }
  }
  return snapshot;
}

export function restoreDesiredStateSnapshot(snapshot: OnDiskConfigSnapshotEntry[]): boolean {
  let ok = true;
  for (const entry of snapshot) {
    try {
      if (entry.existed && entry.content !== null) {
        if (!writeConfigFileSafe(entry.path, entry.content, 0o660)) {
          ok = false;
        }
      } else if (fs.existsSync(entry.path)) {
        fs.unlinkSync(entry.path);
      }
    } catch {
      ok = false;
    }
  }
  return ok;
}
