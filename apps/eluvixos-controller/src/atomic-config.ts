import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

// R4-B-M1: one canonical path per config. Several controller configs
// (mcp-keys.json, mcp-settings.json, state.json, synced-routes.json)
// used to exist as mirrors in two or three directories, with reads
// taking the first file that parsed and writes fanning out with a
// silent catch per path. A failed primary write (or a missing/corrupt
// primary) let a stale mirror defeat a revocation, a disable, or a
// state load while the operator's command reported success.
//
// The rules, implemented here and used by every reader/writer:
//   - ONE canonical path per config (env override wins when set).
//     All reads and writes go through it.
//   - Writes are atomic (write-temp + rename) and THROW when the
//     canonical write fails. Mirrors are written best-effort AFTER
//     the canonical write succeeds, and a failed mirror write is
//     logged loudly, never swallowed.
//   - Reads never prefer a mirror over the canonical file. The one
//     exception is migration: when the canonical file does not exist
//     at all, the newest parseable mirror MAY be adopted INTO the
//     canonical path (atomic write, loud warning) so pre-existing
//     installs whose only copy lives on a mirror do not lose their
//     keys/state on upgrade — but only after the mirror passes the
//     same lstat checks as the canonical file (regular file, no
//     symlink, controller-owned; audit B12) AND an operator confirms
//     the adoption via opts.onMirrorAdoption. With no confirmation
//     hook the adoption is REFUSED and the load returns null; the
//     operator copies the mirror into place by hand instead.
//     A canonical file that exists but is
//     unreadable or corrupt is NEVER fallen back past: the load fails
//     closed (null) with a loud error, because a corrupt canonical
//     plus a valid-but-older mirror is exactly the revocation
//     defeat this fix closes.

/** Atomic write: temp file in the same directory + rename. Throws on failure. */
export function writeFileAtomicSync(filePath: string, data: string, mode = 0o660): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o775 });
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomUUID()}`;
  try {
    fs.writeFileSync(tmpPath, data, { mode });
    try {
      fs.chmodSync(tmpPath, mode);
    } catch {
      // chmod is best-effort; the rename still lands the content.
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Temp file may never have been created.
    }
    throw err;
  }
}

export interface CanonicalConfigRead<T> {
  canonicalPath: string;
  mirrorPaths: string[];
  /** Parse raw file text; return null when the content is not usable. */
  parse: (raw: string) => T | null;
  /** Human label for log lines, e.g. 'mcp-keys.json'. */
  label: string;
  /** File permissions used when adopting a mirror into canonicalPath (defaults to 0o600). */
  mode?: number;
  /**
   * Optional shared API group (e.g. 'axonwall-api') permitted to own
   * cross-service config files (`state.json`, `mcp-keys.json`) written by
   * the `axonwall` UI user or root CLI. Requires world bits === 0.
   */
  allowSharedGroup?: string;
  /**
   * Audit B12: optional operator-confirmation hook for mirror
   * adoption. When the canonical file is missing and a usable mirror
   * exists, the hook is called with the candidate mirror; adoption
   * proceeds only when it returns true. When no hook is supplied
   * there is no confirmation, so adoption is REFUSED (fail closed)
   * and the load returns null — the operator must copy the mirror
   * into the canonical path by hand (or supply a hook).
   */
  onMirrorAdoption?: (info: { canonicalPath: string; mirrorPath: string; label: string }) => boolean;
}

function lookupPasswdUid(username: string): number | null {
  try {
    if (!fs.existsSync('/etc/passwd')) return null;
    for (const line of fs.readFileSync('/etc/passwd', 'utf8').split(/\r?\n/)) {
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(':');
      if (parts.length >= 3 && parts[0] === username) {
        const uid = Number(parts[2]);
        if (Number.isInteger(uid) && uid >= 0) return uid;
      }
    }
  } catch {}
  return null;
}

function lookupGroupGid(groupName: string): number | null {
  try {
    if (!fs.existsSync('/etc/group')) return null;
    for (const line of fs.readFileSync('/etc/group', 'utf8').split(/\r?\n/)) {
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(':');
      if (parts.length >= 3 && parts[0] === groupName) {
        const gid = Number(parts[2]);
        if (Number.isInteger(gid) && gid >= 0) return gid;
      }
    }
  } catch {}
  return null;
}

// Audit B12: a config file is only trusted when it is a regular
// file (never a symlink) owned by the controller UID (or, for
// shared cross-service state/key files, root/`axonwall` with the
// shared `axonwall-api` group and no world permissions). Returns
// the lstat result for the caller (e.g. its mtime). Throws otherwise.
export function assertConfigFileSafe(filePath: string, label: string, allowSharedGroup?: string): fs.Stats {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlinked ${label} file: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Refusing non-regular ${label} file: ${filePath}`);
  }
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : -1;
  if (currentUid >= 0 && st.uid !== currentUid) {
    if (allowSharedGroup) {
      const sharedGid = lookupGroupGid(allowSharedGroup);
      const uiUid = lookupPasswdUid('axonwall');
      const allowedUids = new Set<number>([0, currentUid]);
      if (uiUid !== null) allowedUids.add(uiUid);
      const worldMode = st.mode & 0o007;
      if (sharedGid !== null && st.gid === sharedGid && allowedUids.has(st.uid) && worldMode === 0) {
        return st;
      }
    }
    throw new Error(`Refusing ${label} file ${filePath}: owned by uid ${st.uid}, expected ${currentUid}`);
  }
  return st;
}

/**
 * Read a config from its canonical path only. When the canonical
 * file is missing, adopt the newest parseable mirror into it (see
 * the module comment). When the canonical file exists but cannot be
 * read or parsed, log loudly and return null — never a mirror.
 */
export function readCanonicalConfig<T>(opts: CanonicalConfigRead<T>): T | null {
  const { canonicalPath, mirrorPaths, parse, label } = opts;
  let canonicalExists = false;
  try {
    // Use lstatSync so dangling symlinks cannot bypass assertConfigFileSafe.
    fs.lstatSync(canonicalPath);
    canonicalExists = true;
  } catch (err: any) {
    if (err?.code !== 'ENOENT') {
      canonicalExists = true;
    }
  }
  if (canonicalExists) {
    try {
      // Audit B12: the canonical file must be a regular file owned
      // by the controller UID — never a symlink (or a device, FIFO,
      // or someone else's file) planted in its place.
      assertConfigFileSafe(canonicalPath, label, opts.allowSharedGroup);
      const parsed = parse(fs.readFileSync(canonicalPath, 'utf8'));
      if (parsed !== null) return parsed;
      console.error(
        `[Config] ${label}: canonical file ${canonicalPath} is present but unusable; refusing to fall back to a mirror (a stale mirror must never defeat a revocation or disable).`
      );
      return null;
    } catch (err: any) {
      console.error(
        `[Config] ${label}: cannot read canonical file ${canonicalPath} (${err?.message || err}); refusing to fall back to a mirror.`
      );
      return null;
    }
  }
  // Canonical is missing: a mirror may be adopted ONLY if it passes
  // the same lstat checks as the canonical file and the operator
  // confirms the adoption (see opts.onMirrorAdoption). A mirror
  // whose lstat fails those checks is never adopted.
  // The raw mirror bytes are copied verbatim (not re-serialized from
  // the parsed value) so adoption never normalizes away content.
  let newest: { value: T; raw: string; mtimeMs: number; source: string } | null = null;
  for (const mirror of mirrorPaths) {
    if (mirror === canonicalPath) continue;
    try {
      if (!fs.existsSync(mirror)) continue;
      // Audit B12: symlink / non-regular / non-controller-owned
      // mirrors are skipped, loudly — never adopted.
      const mirrorStat = assertConfigFileSafe(mirror, label, opts.allowSharedGroup);
      const raw = fs.readFileSync(mirror, 'utf8');
      const value = parse(raw);
      if (value === null) continue;
      const mtimeMs = mirrorStat.mtimeMs;
      if (!newest || mtimeMs > newest.mtimeMs) newest = { value, raw, mtimeMs, source: mirror };
    } catch (err: any) {
      // Unreadable mirror: skip it — loudly when it failed the
      // safety checks, so a planted mirror is not silently ignored.
      if (err && typeof err.message === 'string' && err.message.startsWith('Refusing')) {
        console.error(`[Config] ${label}: refusing mirror ${mirror} (${err.message}); skipping it.`);
      }
    }
  }
  if (!newest) return null;
  // Audit B12: no confirmation hook exists in this codebase, so
  // adoption is refused by default. Log loudly and return null —
  // the operator must copy the mirror into the canonical path
  // (preserving its contents) or supply onMirrorAdoption.
  let confirmed = false;
  if (typeof opts.onMirrorAdoption === 'function') {
    try {
      confirmed = opts.onMirrorAdoption({ canonicalPath, mirrorPath: newest.source, label });
    } catch (err: any) {
      console.error(
        `[Config] ${label}: mirror-adoption confirmation hook threw (${err?.message || err}); refusing to adopt mirror ${newest.source}.`
      );
      confirmed = false;
    }
  }
  if (!confirmed) {
    console.error(
      `[Config] ${label}: canonical file ${canonicalPath} is missing and the newest mirror copy (${newest.source}) was NOT adopted: ` +
        `mirror adoption requires operator confirmation and no confirmation was given. ` +
        `Copy the mirror into the canonical path by hand if it is trusted, then retry.`
    );
    return null;
  }
  console.warn(
    `[Config] ${label}: canonical file ${canonicalPath} is missing; adopting the newest mirror copy (${newest.source}) as the canonical file. ` +
      `Mirror copies are migration-only from here on: all reads and writes go through the canonical path.`
  );
  const adoptMode = opts.mode ?? 0o600;
  try {
    writeFileAtomicSync(canonicalPath, newest.raw, adoptMode);
  } catch (err: any) {
    console.error(
      `[Config] ${label}: could not adopt mirror ${newest.source} into canonical path ${canonicalPath} (${err?.message || err}); ` +
        `using the mirror content for this load only — the next load will re-adopt.`
    );
  }
  return newest.value;
}

export interface CanonicalConfigWrite {
  canonicalPath: string;
  mirrorPaths: string[];
  serialized: string;
  mode?: number;
  label: string;
}

/**
 * Write a config to its canonical path atomically, then best-effort
 * to the mirrors. Throws when the canonical write fails. Returns the
 * mirrors that failed (each already logged loudly).
 */
export function writeCanonicalConfig(opts: CanonicalConfigWrite): { failedMirrors: string[] } {
  const { canonicalPath, mirrorPaths, serialized, mode = 0o660, label } = opts;
  try {
    writeFileAtomicSync(canonicalPath, serialized, mode);
  } catch (err: any) {
    throw new Error(
      `Failed to persist ${label} to canonical path ${canonicalPath}: ${err?.message || err}. ` +
        `Nothing was written; the change did NOT land.`
    );
  }
  const failedMirrors: string[] = [];
  for (const mirror of mirrorPaths) {
    if (mirror === canonicalPath) continue;
    try {
      writeFileAtomicSync(mirror, serialized, mode);
    } catch (err: any) {
      failedMirrors.push(mirror);
      console.warn(
        `[Config] ${label}: mirror write to ${mirror} failed (${err?.message || err}) after the canonical write succeeded. ` +
          `The canonical file is authoritative; repair or remove the stale mirror.`
      );
    }
  }
  return { failedMirrors };
}
