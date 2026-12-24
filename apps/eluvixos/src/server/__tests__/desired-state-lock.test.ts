// R4-B-L6 (UI-server follow-up) regression tests.
//
// The UI server's withDesiredStateLock used to break state.json.lock
// on mtime staleness alone: a lock planted with a LIVE holder pid and
// a 60 s-old mtime was broken in ~62 ms while the holder was still
// alive. The two writers share the same state.json.lock path, so the
// UI server's mtime-only break could also break a live CONTROLLER
// holder after 30 s. The fix ports the controller's treatment
// (apps/eluvixos-controller/src/mcp/lockfile.ts): JSON lock
// {pid, createdAt, token}, heartbeat while holding, pid veto on
// break, re-verify before breaking, symlink refusal, and
// compare-and-delete on release.
//
// withDesiredStateLock is module-private, so the tests drive it
// through its only caller, persistDesiredStateToDisk, with the lock
// planted by hand — mirroring the controller's two-process live-holder
// test (apps/eluvixos-controller/test/round4-batch2.test.js), except
// the holder here is a spawned `sleep` process whose pid is planted
// in the lock file (the follow-up batch's exact repro), rather than a
// holder that acquires the lock itself: the lock file is the whole
// interface between the two processes, and planting it exercises the
// waiter's parse/veto path directly.
import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '@eluvixos/lib/schemas';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-desired-state-lock-'));
const etcDir = path.join(root, 'etc');
const stateDir = path.join(root, 'var');
const persistDir = path.join(root, 'var-etc');
for (const d of [etcDir, stateDir, persistDir]) {
  fs.mkdirSync(d, { recursive: true });
}
const statePath = path.join(stateDir, 'state.json');
const lockPath = `${statePath}.lock`;

// Env must be set before importing desired-state-internal: its
// module top level resolves the config dirs, and getStateJsonPath()
// (which yields the lock path) reads these on every call.
process.env.AXONWALL_ETC_DIR = etcDir;
process.env.AXONWALL_STATE_DIR = stateDir;
process.env.AXONWALL_PERSIST_YAML_DIR = persistDir;
process.env.AXONWALL_STATE_JSON_PATH = statePath;

const { persistDesiredStateToDisk } = await import('../desired-state-internal');

afterAll(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

// Every test starts with no lock and no state.json, so the
// "persist never ran" assertions are order-independent.
beforeEach(() => {
  for (const p of [lockPath, statePath]) {
    try {
      fs.unlinkSync(p);
    } catch {}
  }
});

function buildState() {
  return DesiredStateSchema.parse({
    version: 1,
    interfaces: [
      { name: 'wan', role: 'wan', device: 'enp3s0', type: 'dhcp', enabled: true },
      { name: 'lan', role: 'lan', device: 'enp5s0', type: 'static', ipv4Address: '10.60.0.1/24', dhcpServer: true, enabled: true },
    ],
    system: { hostname: 'lock-test', domain: 'local', dnsServers: ['1.1.1.1'] },
  });
}

// Plant a lock file exactly as the CONTROLLER writes it
// (acquireMcpLockFile: JSON {pid, createdAt, token}, token
// `${pid}:${Date.now()}:${randomHex}`), with a 60 s-old mtime.
function plantControllerFormatLock(pid: number, token?: string): string {
  const tok = token ?? `${pid}:${Date.now()}:${crypto.randomBytes(8).toString('hex')}`;
  fs.writeFileSync(
    lockPath,
    JSON.stringify({ pid, createdAt: new Date(Date.now() - 60000).toISOString(), token: tok })
  );
  const old = new Date(Date.now() - 60000);
  fs.utimesSync(lockPath, old, old);
  return tok;
}

// Plant a lock file exactly as the UI writer emits it: the same
// JSON.stringify({pid, createdAt, token}) shape and the same token
// template. A controller waiter parses this identically to its own
// lock, which is what makes the two writers interoperate on the
// shared path (the controller's existing R4-B-L6 live-holder test
// covers the controller-waiter side for this shape).
function plantUiFormatLock(pid: number): string {
  return plantControllerFormatLock(
    pid,
    `${pid}:${Date.now()}:${crypto.randomBytes(8).toString('hex')}`
  );
}

function plantStaleMtime(filePath: string, content: string): void {
  fs.writeFileSync(filePath, content);
  const old = new Date(Date.now() - 60000);
  fs.utimesSync(filePath, old, old);
}

// Spawn a live holder process and return it; the caller owns killing it.
function spawnLiveHolder(): ChildProcess {
  const child = spawn('sleep', ['120'], { stdio: 'ignore' });
  if (typeof child.pid !== 'number') throw new Error('sleep holder did not start');
  return child;
}

async function killHolder(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill('SIGKILL');
  await new Promise<void>((resolve) => {
    child.on('close', () => resolve());
    setTimeout(resolve, 5000);
  });
}

// A pid that is certainly dead: a process spawned and reaped already.
async function deadPid(): Promise<number> {
  const proc = spawn(process.execPath, ['--eval', ''], { stdio: 'ignore' });
  const pid = proc.pid;
  if (typeof pid !== 'number') throw new Error('dead-pid probe did not start');
  await new Promise<void>((resolve) => {
    proc.on('close', () => resolve());
  });
  return pid;
}

describe('R4-B-L6 (UI): desired-state lock is never broken under a live holder', () => {
  it('a live CONTROLLER-format holder past the stale threshold is NOT broken (waiter times out)', async () => {
    const holder = spawnLiveHolder();
    try {
      const token = plantControllerFormatLock(holder.pid as number);
      const t0 = Date.now();
      expect(() => persistDesiredStateToDisk(buildState())).toThrow(
        /Timed out acquiring desired-state persistence lock/
      );
      const dt = Date.now() - t0;
      expect(dt).toBeGreaterThanOrEqual(4500);
      // The lock must be untouched: still there, still the holder's.
      expect(fs.existsSync(lockPath)).toBe(true);
      const after = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
      expect(after.pid).toBe(holder.pid);
      expect(after.token).toBe(token);
      // The persist never ran: no state.json was written.
      expect(fs.existsSync(statePath)).toBe(false);
    } finally {
      await killHolder(holder);
      try {
        fs.unlinkSync(lockPath);
      } catch {}
    }
  }, 20000);

  it('a live UI-format holder past the stale threshold is NOT broken (waiter times out)', async () => {
    const holder = spawnLiveHolder();
    try {
      const token = plantUiFormatLock(holder.pid as number);
      const t0 = Date.now();
      expect(() => persistDesiredStateToDisk(buildState())).toThrow(
        /Timed out acquiring desired-state persistence lock/
      );
      const dt = Date.now() - t0;
      expect(dt).toBeGreaterThanOrEqual(4500);
      const after = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
      expect(after.pid).toBe(holder.pid);
      expect(after.token).toBe(token);
      expect(fs.existsSync(statePath)).toBe(false);
    } finally {
      await killHolder(holder);
      try {
        fs.unlinkSync(lockPath);
      } catch {}
    }
  }, 20000);

  it('a dead holder lock is still broken promptly', async () => {
    const pid = await deadPid();
    plantUiFormatLock(pid);
    const t0 = Date.now();
    persistDesiredStateToDisk(buildState());
    const dt = Date.now() - t0;
    expect(dt).toBeLessThan(3000);
    expect(fs.existsSync(lockPath)).toBe(false);
    expect(JSON.parse(fs.readFileSync(statePath, 'utf8')).system.hostname).toBe('lock-test');
  });

  it('an empty lock file breaks on mtime alone', async () => {
    plantStaleMtime(lockPath, '');
    const t0 = Date.now();
    persistDesiredStateToDisk(buildState());
    expect(Date.now() - t0).toBeLessThan(3000);
    expect(fs.existsSync(lockPath)).toBe(false);
    expect(fs.existsSync(statePath)).toBe(true);
  });

  it('normal acquire/release still works and removes the lockfile', () => {
    expect(fs.existsSync(lockPath)).toBe(false);
    persistDesiredStateToDisk(buildState());
    expect(fs.existsSync(lockPath)).toBe(false);
    expect(JSON.parse(fs.readFileSync(statePath, 'utf8')).system.hostname).toBe('lock-test');
  });

  it('a symlinked lockfile is refused, never followed', () => {
    const target = path.join(root, 'symlink-target');
    fs.writeFileSync(target, 'do not touch\n');
    fs.symlinkSync(target, lockPath);
    try {
      expect(() => persistDesiredStateToDisk(buildState())).toThrow(/Refusing symlinked lockfile/);
      expect(fs.readFileSync(target, 'utf8')).toBe('do not touch\n');
      expect(fs.existsSync(statePath)).toBe(false);
    } finally {
      try {
        fs.unlinkSync(lockPath);
      } catch {}
    }
  });

  it('a leftover pre-fix plain-pid lock with a LIVE holder fails closed (never broken)', async () => {
    // The pre-fix format (`${pid}\n`) is a bare number, which
    // JSON.parse yields as a number — not an object with a pid field.
    // The UI port extracts that bare pid and applies the same
    // live-pid veto (the controller treats it as pid-less and would
    // break it on mtime alone, but the controller never wrote this
    // format). A stale pre-fix lock whose holder is dead is broken
    // promptly on the same parse. Genuinely unparseable (non-JSON)
    // lock content still fails closed on both writers.
    const holder = spawnLiveHolder();
    try {
      plantStaleMtime(lockPath, `${holder.pid}\n`);
      const t0 = Date.now();
      expect(() => persistDesiredStateToDisk(buildState())).toThrow(
        /Timed out acquiring desired-state persistence lock/
      );
      expect(Date.now() - t0).toBeGreaterThanOrEqual(4500);
      expect(fs.readFileSync(lockPath, 'utf8')).toBe(`${holder.pid}\n`);
      expect(fs.existsSync(statePath)).toBe(false);
    } finally {
      await killHolder(holder);
      try {
        fs.unlinkSync(lockPath);
      } catch {}
    }
  }, 20000);
});
