import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';

const MAX_TAR_ENTRY_BYTES = 64 * 1024 * 1024; // 64 MiB
const MAX_TAR_ARCHIVE_BYTES = 256 * 1024 * 1024; // 256 MiB decompressed cap
const TAR_BLOCK_SIZE = 512;

export function assertSafeInputPath(filePath: string): void {
  if (!filePath || /[\0\r\n]/.test(filePath)) {
    throw new Error('Invalid TrueNAS input file path.');
  }
  const segments = filePath.replace(/\\/g, '/').split('/');
  if (segments.some((seg) => seg === '..')) {
    throw new Error(`Refusing input path with traversal segment (..): ${filePath}`);
  }
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink input file: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(`TrueNAS input path is not a regular file: ${filePath}`);
  }
}

function assertSafeTarEntryName(rawName: string): string {
  if (!rawName || /[\0\r\n\\]/.test(rawName)) {
    throw new Error(`Unsafe tar entry name: ${rawName}`);
  }
  if (rawName.startsWith('/') || /^[a-zA-Z]:/.test(rawName)) {
    throw new Error(`Refusing absolute path in tar archive: ${rawName}`);
  }
  const segments = rawName.split('/');
  if (segments.some((seg) => seg === '..')) {
    throw new Error(`Refusing path traversal (..) in tar archive: ${rawName}`);
  }
  return segments.filter((s) => s !== '' && s !== '.').join('/');
}

function readTarString(buf: Buffer, offset: number, length: number): string {
  const slice = buf.subarray(offset, offset + length);
  const nullIdx = slice.indexOf(0);
  const end = nullIdx === -1 ? slice.length : nullIdx;
  return slice.subarray(0, end).toString('utf8').trim();
}

function parseTarOctal(buf: Buffer, offset: number, length: number): number {
  const raw = readTarString(buf, offset, length).replace(/\s+/g, '');
  if (!raw) return 0;
  if (!/^[0-7]+$/.test(raw)) {
    throw new Error(`Invalid octal size field in tar header: ${raw}`);
  }
  return parseInt(raw, 8);
}

/**
 * Safely extract `freenas-v1.db` from an uncompressed `.tar` or gzip-compressed
 * `.tar.gz`/`.tgz` buffer using pure Node.js (zero shell execution).
 * Rejects symlinks, hardlinks, `..` traversal, absolute paths, and entries > 64 MiB.
 */
export function extractFreenasDbFromTar(archiveBuffer: Buffer): Buffer {
  const isGzip = archiveBuffer.length >= 2 && archiveBuffer[0] === 0x1f && archiveBuffer[1] === 0x8b;
  const tarBuf = isGzip
    ? zlib.gunzipSync(archiveBuffer, { maxOutputLength: MAX_TAR_ARCHIVE_BYTES })
    : archiveBuffer;

  let offset = 0;
  let paxPath: string | null = null;
  let longName: string | null = null;

  while (offset + TAR_BLOCK_SIZE <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + TAR_BLOCK_SIZE);
    offset += TAR_BLOCK_SIZE;

    // Two consecutive zero blocks mark EOF.
    let allZero = true;
    for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
      if (header[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    const rawName = readTarString(header, 0, 100);
    const prefix = readTarString(header, 345, 155);
    const typeFlag = String.fromCharCode(header[156] || 0);
    const size = parseTarOctal(header, 124, 12);

    if (size < 0 || size > MAX_TAR_ENTRY_BYTES) {
      throw new Error(`Refusing oversized tar entry (${size} bytes > ${MAX_TAR_ENTRY_BYTES} bytes).`);
    }

    const paddedSize = Math.ceil(size / TAR_BLOCK_SIZE) * TAR_BLOCK_SIZE;
    if (offset + size > tarBuf.length) {
      throw new Error('Truncated tar archive entry.');
    }

    const fullName =
      paxPath ??
      longName ??
      (prefix ? `${prefix}/${rawName}` : rawName);
    paxPath = null;
    longName = null;

    if (typeFlag === 'x') {
      const paxData = tarBuf.subarray(offset, offset + size).toString('utf8');
      for (const line of paxData.split('\n')) {
        const eq = line.indexOf('=');
        if (eq === -1) continue;
        const space = line.indexOf(' ');
        if (space === -1 || space > eq) continue;
        const key = line.slice(space + 1, eq);
        const val = line.slice(eq + 1);
        if (key === 'path') {
          paxPath = val;
        }
      }
      offset += paddedSize;
      continue;
    }

    if (typeFlag === 'L') {
      longName = tarBuf.subarray(offset, offset + size).toString('utf8').replace(/\0+$/, '');
      offset += paddedSize;
      continue;
    }

    // Validate entry path for every non-metadata entry.
    const safeName = assertSafeTarEntryName(fullName);

    // Reject symlinks ('2') and hardlinks ('1').
    if (typeFlag === '2') {
      throw new Error(`Refusing symlink entry in tar archive: ${safeName}`);
    }
    if (typeFlag === '1') {
      throw new Error(`Refusing hardlink entry in tar archive: ${safeName}`);
    }

    const isRegularFile = typeFlag === '0' || typeFlag === '\0';
    if (isRegularFile && path.posix.basename(safeName) === 'freenas-v1.db') {
      return Buffer.from(tarBuf.subarray(offset, offset + size));
    }

    offset += paddedSize;
  }

  throw new Error('No freenas-v1.db found inside TrueNAS tar archive.');
}

function tableExists(db: DatabaseSync, tableName: string): boolean {
  const row = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(tableName) as { name?: string } | undefined;
  return Boolean(row?.name);
}

function getTableColumns(db: DatabaseSync, tableName: string): Set<string> {
  if (!/^[a-zA-Z0-9_]+$/.test(tableName)) {
    throw new Error(`Unsafe SQLite table identifier: ${tableName}`);
  }
  const rows = db.prepare(`PRAGMA table_info("${tableName}")`).all() as Array<{ name?: string }>;
  return new Set(rows.map((r) => String(r.name || '')).filter(Boolean));
}

function queryTableRows(db: DatabaseSync, tableName: string): Array<Record<string, unknown>> {
  if (!/^[a-zA-Z0-9_]+$/.test(tableName)) {
    throw new Error(`Unsafe SQLite table identifier: ${tableName}`);
  }
  if (!tableExists(db, tableName)) return [];
  const rows = db.prepare(`SELECT * FROM "${tableName}"`).all();
  return rows as Array<Record<string, unknown>>;
}

function parseJsonOrValue(val: unknown): unknown {
  if (typeof val !== 'string') return val;
  const t = val.trim();
  if ((t.startsWith('[') && t.endsWith(']')) || (t.startsWith('{') && t.endsWith('}'))) {
    try {
      return JSON.parse(t);
    } catch {
      return val;
    }
  }
  return val;
}

function toBool(val: unknown, defaultVal = false): boolean {
  if (val === undefined || val === null) return defaultVal;
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val !== 0;
  const s = String(val).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(s)) return true;
  if (['false', '0', 'no', 'off', 'none', ''].includes(s)) return false;
  return defaultVal;
}

function formatScheduleCron(row: Record<string, unknown>, prefix = ''): string {
  const m = String(row[`${prefix}minute`] ?? row.task_minute ?? row.repl_minute ?? '0').trim() || '0';
  const h = String(row[`${prefix}hour`] ?? row.task_hour ?? row.repl_hour ?? '0').trim() || '0';
  const dom = String(row[`${prefix}dom`] ?? row.task_dom ?? row.repl_dom ?? '*').trim() || '*';
  const mon = String(row[`${prefix}month`] ?? row.task_month ?? row.repl_month ?? '*').trim() || '*';
  const dow = String(row[`${prefix}dow`] ?? row.task_dow ?? row.repl_dow ?? '*').trim() || '*';
  return `${m} ${h} ${dom} ${mon} ${dow}`;
}

function stripRawSecrets(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    const lk = k.toLowerCase();
    if (
      lk === 'key' ||
      lk === 'passphrase' ||
      lk === 'encryption_key' ||
      lk === 'secret' ||
      lk === 'vol_encryptkey' ||
      lk === 'cifs_srv_bindip'
    ) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

/**
 * Read a TrueNAS `freenas-v1.db` SQLite database strictly read-only and emit
 * a normalized TrueNAS JSON object for the unified importer pipeline.
 */
export function readTruenasSqliteDb(dbPath: string): Record<string, unknown> {
  assertSafeInputPath(dbPath);
  const db = new DatabaseSync(dbPath, { open: true, readOnly: true });

  try {
    const out: Record<string, unknown> = {};

    // Global SMB configuration
    if (tableExists(db, 'services_cifs')) {
      const cifsRows = queryTableRows(db, 'services_cifs');
      if (cifsRows[0]) {
        const r = cifsRows[0];
        out.smb = {
          workgroup: String(r.cifs_srv_workgroup || 'WORKGROUP'),
          description: String(r.cifs_srv_description || 'EluvixOS Enterprise ZFS NAS (Migrated from TrueNAS)'),
          enable_smb2_3_multichannel: toBool(r.cifs_srv_multichannel, true),
        };
      }
    }

    // Pools
    const poolRows = queryTableRows(db, 'storage_volume');
    if (poolRows.length > 0) {
      out['storage.pool'] = poolRows.map((p) => {
        const encFlag = p.vol_encrypt;
        const name = String(p.vol_name || 'tank');
        return {
          name,
          type: String(p.vol_type || 'mirror'),
          comment: String(p.vol_comment || `Imported TrueNAS pool ${name}`),
          encrypted: Number(encFlag || 0) > 0,
        };
      });
    }

    // Datasets (check storage_dataset if present, plus any encrypted pool metadata)
    const datasets: Array<Record<string, unknown>> = [];
    if (tableExists(db, 'storage_dataset')) {
      const dsCols = getTableColumns(db, 'storage_dataset');
      const dsRows = queryTableRows(db, 'storage_dataset');
      for (const r of dsRows) {
        const clean = stripRawSecrets(r);
        const name = String(clean.name ?? clean.id ?? clean.dataset_name ?? '').trim();
        if (!name) continue;
        const entry: Record<string, unknown> = {
          id: name,
          name,
          type: clean.type ?? 'FILESYSTEM',
          compression: clean.compression ?? 'lz4',
          deduplication: clean.deduplication ?? clean.dedup ?? 'off',
          quota: clean.quota ?? 0,
          recordsize: clean.recordsize ?? '128K',
          volsize: clean.volsize ?? 0,
          aclmode: clean.aclmode ?? 'passthrough',
          acltype: clean.acltype ?? undefined,
          comments: clean.comments ?? clean.comment ?? '',
        };
        if (dsCols.has('encrypted')) entry.encrypted = r.encrypted;
        if (dsCols.has('encryption')) entry.encryption = r.encryption;
        if (dsCols.has('encryption_algorithm')) entry.encryption_algorithm = r.encryption_algorithm;
        if (dsCols.has('keyformat')) entry.keyformat = r.keyformat;
        // Signal presence of raw secret material without copying the secret value itself.
        const rawSecret = r.key ?? r.passphrase ?? r.encryption_key ?? r.pbkdf2salt;
        if (rawSecret !== undefined && rawSecret !== null && String(rawSecret).trim() !== '') {
          entry.encrypted = true;
        }
        datasets.push(entry);
      }
    }
    if (datasets.length > 0) {
      out['pool.dataset'] = datasets;
    }

    // SMB shares (sharing_cifs_share)
    const smbRows = queryTableRows(db, 'sharing_cifs_share');
    if (smbRows.length > 0) {
      out['sharing.smb'] = smbRows.map((s) => ({
        name: String(s.cifs_name || '').trim(),
        path: String(s.cifs_path || '').trim(),
        comment: String(s.cifs_comment || ''),
        ro: toBool(s.cifs_ro, false),
        guestok: toBool(s.cifs_guestok, false),
        browsable: toBool(s.cifs_browsable, true),
        timemachine: toBool(s.cifs_timemachine, false),
        shadowcopy: toBool(s.cifs_shadowcopy, true),
        recyclebin: toBool(s.cifs_recyclebin, false),
        enabled: toBool(s.cifs_enabled, true),
        hostsallow: Array.isArray(parseJsonOrValue(s.cifs_hostsallow))
          ? parseJsonOrValue(s.cifs_hostsallow)
          : typeof s.cifs_hostsallow === 'string' && s.cifs_hostsallow.trim()
            ? s.cifs_hostsallow.trim().split(/[\s,]+/).filter(Boolean)
            : [],
      }));
    }

    // NFS exports (sharing_nfs_share)
    const nfsRows = queryTableRows(db, 'sharing_nfs_share');
    if (nfsRows.length > 0) {
      out['sharing.nfs'] = nfsRows.map((n) => {
        const parsedPaths = parseJsonOrValue(n.nfs_paths);
        const pathVal =
          typeof n.nfs_path === 'string' && n.nfs_path.trim()
            ? n.nfs_path.trim()
            : Array.isArray(parsedPaths) && parsedPaths.length > 0
              ? String(parsedPaths[0]).trim()
              : '';
        const parsedNets = parseJsonOrValue(n.nfs_network ?? n.nfs_networks);
        const networks = Array.isArray(parsedNets)
          ? parsedNets.map((v) => String(v).trim()).filter(Boolean)
          : typeof n.nfs_network === 'string' && n.nfs_network.trim()
            ? n.nfs_network.trim().split(/[\s,]+/).filter(Boolean)
            : [];
        const parsedSec = parseJsonOrValue(n.nfs_security);
        const security = Array.isArray(parsedSec) ? parsedSec.map(String) : [];
        return {
          path: pathVal,
          networks,
          ro: toBool(n.nfs_ro, false),
          maproot_user: n.nfs_maproot_user ? String(n.nfs_maproot_user) : 'nobody',
          security,
          enabled: toBool(n.nfs_enabled, true),
          comment: String(n.nfs_comment || ''),
        };
      });
    }

    // iSCSI targets / extents
    const iscsiTargetRows = queryTableRows(db, 'services_iscsitarget');
    const iscsiModernRows = iscsiTargetRows.length > 0 ? iscsiTargetRows : queryTableRows(db, 'iscsi_target');
    const iscsiExtentRows = queryTableRows(db, 'services_iscsitargetextent').concat(queryTableRows(db, 'iscsi_extent'));
    const iscsiLinkRows = queryTableRows(db, 'services_iscsitargettoextent').concat(queryTableRows(db, 'iscsi_targettoextent'));

    if (iscsiModernRows.length > 0) {
      const extentById = new Map<string, Record<string, unknown>>();
      for (const ex of iscsiExtentRows) {
        const id = ex.id ?? ex.iscsi_target_extent_id;
        if (id !== undefined && id !== null) extentById.set(String(id), ex);
      }
      const extentForTarget = new Map<string, Record<string, unknown>>();
      for (const ln of iscsiLinkRows) {
        const tid = ln.iscsi_target_id ?? ln.target_id;
        const eid = ln.iscsi_extent_id ?? ln.extent_id;
        if (tid !== undefined && eid !== undefined && extentById.has(String(eid))) {
          extentForTarget.set(String(tid), extentById.get(String(eid))!);
        }
      }

      out['iscsi.target'] = iscsiModernRows.map((t) => {
        const tid = String(t.id ?? '');
        const ext = extentForTarget.get(tid);
        const rawDisk = String(ext?.iscsi_target_extent_disk ?? ext?.disk ?? t.zvol ?? '').trim();
        const zvol = rawDisk.replace(/^zvol\//, '');
        return {
          name: String(t.iscsi_target_name ?? t.name ?? 'target0'),
          alias: String(t.iscsi_target_alias ?? t.alias ?? ''),
          ...(zvol ? { zvol } : {}),
          enabled: toBool(t.enabled, true),
        };
      });
    }

    // Periodic snapshot tasks (storage_task)
    const snapRows = queryTableRows(db, 'storage_task');
    if (snapRows.length > 0) {
      out['pool.snapshottask'] = snapRows.map((sp) => ({
        dataset: String(sp.task_filesystem ?? sp.dataset ?? '').trim(),
        lifetime_value: Number(sp.task_ret_count ?? sp.lifetime_value ?? 24),
        lifetime_unit: String(sp.task_ret_unit ?? sp.lifetime_unit ?? 'DAY').toUpperCase(),
        enabled: toBool(sp.task_enabled ?? sp.enabled, true),
      }));
    }

    // ZFS replication tasks (storage_replication)
    const replRows = queryTableRows(db, 'storage_replication');
    if (replRows.length > 0) {
      out['replication.query'] = replRows.map((r) => {
        const rawSrc = parseJsonOrValue(r.repl_source_datasets ?? r.repl_filesystem ?? r.source_datasets);
        const sourceDatasets = Array.isArray(rawSrc)
          ? rawSrc.map((v) => String(v).trim()).filter(Boolean)
          : rawSrc
            ? [String(rawSrc).trim()]
            : [];
        const rawTransport = String(r.repl_transport ?? r.transport ?? 'SSH').toUpperCase();
        return {
          name: String(r.repl_name ?? r.name ?? ''),
          source_datasets: sourceDatasets,
          target_dataset: String(r.repl_target_dataset ?? r.repl_zfs ?? r.target_dataset ?? '').trim(),
          transport: rawTransport === 'LOCAL' ? 'LOCAL' : 'SSH',
          schedule_cron: String(r.repl_schedule_cron ?? formatScheduleCron(r, 'repl_')),
          retention_policy: String(r.repl_retention_policy ?? r.retention_policy ?? 'SOURCE').toUpperCase(),
          lifetime_value: r.repl_lifetime_value !== undefined ? Number(r.repl_lifetime_value) : undefined,
          lifetime_unit: r.repl_lifetime_unit ? String(r.repl_lifetime_unit) : undefined,
          recursive: toBool(r.repl_recursive ?? r.recursive, true),
          enabled: toBool(r.repl_enabled ?? r.enabled, true),
        };
      });
    }

    // ACL templates (if present)
    const aclRows = queryTableRows(db, 'filesystem_acltemplate').concat(queryTableRows(db, 'storage_acltemplate'));
    if (aclRows.length > 0) {
      out['filesystem.acltemplate'] = aclRows.map((a) => ({
        name: String(a.acltemplate_name ?? a.name ?? 'acl-template'),
        acltype: String(a.acltemplate_acltype ?? a.acltype ?? 'NFS4').toUpperCase(),
        acl: parseJsonOrValue(a.acltemplate_acl ?? a.acl ?? []),
        builtin: toBool(a.acltemplate_builtin ?? a.builtin, false),
      }));
    }

    // NVMe-oF subsystems / namespaces / ports (only when nvmet_* tables exist)
    if (tableExists(db, 'nvmet_subsys')) {
      const subsysRows = queryTableRows(db, 'nvmet_subsys');
      const nsRows = queryTableRows(db, 'nvmet_namespace');
      const portRows = queryTableRows(db, 'nvmet_port');
      const portSubsysRows = queryTableRows(db, 'nvmet_port_subsys');

      const portById = new Map<string, Record<string, unknown>>();
      for (const p of portRows) {
        if (p.id !== undefined && p.id !== null) portById.set(String(p.id), p);
      }

      out['nvmet.subsys'] = subsysRows.map((sub) => {
        const subId = String(sub.id ?? '');
        const namespaces = nsRows
          .filter((ns) => String(ns.subsys_id ?? ns.subsys ?? '') === subId)
          .map((ns) => ({
            nsid: Number(ns.nsid ?? 1),
            device_path: String(ns.device_path ?? ns.path ?? '').trim(),
            device_type: String(ns.device_type ?? 'ZVOL').toUpperCase(),
            enabled: toBool(ns.enabled, true),
          }));
        const linkedPorts = portSubsysRows
          .filter((ps) => String(ps.subsys_id ?? '') === subId)
          .map((ps) => portById.get(String(ps.port_id ?? '')))
          .filter((p): p is Record<string, unknown> => Boolean(p))
          .map((p) => ({
            transport: String(p.addr_trtype ?? p.transport ?? 'TCP').toUpperCase(),
            addr: String(p.addr_traddr ?? p.addr ?? '0.0.0.0'),
            port: Number(p.addr_trsvcid ?? p.port ?? 4420),
          }));
        return {
          name: String(sub.name ?? sub.subnqn ?? `subsys-${subId}`),
          subnqn: String(sub.subnqn ?? sub.nqn ?? ''),
          serial: String(sub.serial ?? ''),
          allow_any_host: toBool(sub.allow_any_host, false),
          namespaces,
          ports: linkedPorts,
        };
      });
    }

    return out;
  } finally {
    db.close();
  }
}

/**
 * Load a TrueNAS SQLite database either directly from a `.db` file or safely
 * extracted from a `.tar`/`.tar.gz`/`.tgz` config backup archive.
 */
export function loadTruenasSqliteSource(filePath: string): Record<string, unknown> {
  assertSafeInputPath(filePath);
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tar') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
    const archiveBuf = fs.readFileSync(filePath);
    const dbBuf = extractFreenasDbFromTar(archiveBuf);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-truenas-db-'));
    const tmpDbPath = path.join(tmpDir, 'freenas-v1.db');
    try {
      fs.writeFileSync(tmpDbPath, dbBuf, { mode: 0o600 });
      return readTruenasSqliteDb(tmpDbPath);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
  return readTruenasSqliteDb(filePath);
}

/**
 * Sniff whether a file path or leading bytes represent a SQLite database or tar/gzip archive.
 */
export function isSqliteFile(filePath: string): boolean {
  assertSafeInputPath(filePath);
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.db') || lower.endsWith('.sqlite') || lower.endsWith('.sqlite3')) {
    return true;
  }
  const fd = fs.openSync(filePath, 'r');
  try {
    const magic = Buffer.alloc(16);
    const bytesRead = fs.readSync(fd, magic, 0, 16, 0);
    return bytesRead >= 15 && magic.subarray(0, 15).toString('utf8') === 'SQLite format 3';
  } finally {
    fs.closeSync(fd);
  }
}
