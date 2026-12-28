import {
  DesiredStateSchema,
  type ZfsPool,
  type ZfsDataset,
  type SmbShare,
  type NfsExport,
  type IscsiTarget,
  type ZfsSnapshotPolicy,
  type CloudSyncTask,
  type NasAclPolicy,
  type ZfsReplicationTask,
  type NvmeofSubsystem,
} from '../../schemas/index.js';
import type { ImportReport, ImportReviewItem } from '../types.js';
import {
  assertSafeInputPath,
  extractFreenasDbFromTar,
  isSqliteFile,
  loadTruenasSqliteSource,
  readTruenasSqliteDb,
} from './sqlite-reader.js';

export {
  assertSafeInputPath,
  extractFreenasDbFromTar,
  isSqliteFile,
  loadTruenasSqliteSource,
  readTruenasSqliteDb,
};

const FALSY_ENCRYPTION_TOKENS = new Set(['false', '0', 'no', 'off', 'none', '']);
const TRUTHY_ENCRYPTION_TOKENS = new Set(['true', '1', 'yes', 'on']);
const ZFS_CIPHER_PATTERN = /^aes-(?:128|192|256)-(?:ccm|gcm)$/i;
const REDACTED_SECRET_KEYS = new Set(['key', 'passphrase', 'encryption_key', 'secret']);

function normalizeCompression(raw: unknown): 'lz4' | 'zstd' | 'gzip' | 'off' {
  const s = String(raw || 'lz4').toLowerCase();
  if (s === 'off' || s === 'none') return 'off';
  if (s.startsWith('zstd')) return 'zstd';
  if (s.startsWith('gzip')) return 'gzip';
  return 'lz4';
}

function normalizeRecordSize(raw: unknown): '4K' | '16K' | '64K' | '128K' | '512K' | '1M' {
  const s = String(raw || '128K').toUpperCase();
  if (s === '4K' || s === '16K' || s === '64K' || s === '128K' || s === '512K' || s === '1M') {
    return s;
  }
  return '128K';
}

export function normalizeSafeMntPath(rawPath: string): string | null {
  const trimmed = rawPath.trim();
  if (!trimmed || /[\0\r\n\\]/.test(trimmed) || !trimmed.startsWith('/')) {
    return null;
  }
  const rawSegments = trimmed.split('/');
  if (rawSegments.some((seg) => seg === '..')) {
    return null;
  }
  const parts = rawSegments.filter((seg) => seg !== '' && seg !== '.');
  if (parts.length < 2 || parts[0] !== 'mnt') {
    return null;
  }
  return `/${parts.join('/')}`;
}

function normalizeSafeZvolPath(rawZvol: string): string | null {
  const trimmed = rawZvol.trim();
  if (!trimmed || /[\0\r\n\\]/.test(trimmed)) return null;
  const candidate = trimmed.startsWith('/dev/zvol/')
    ? trimmed
    : trimmed.startsWith('/')
      ? ''
      : `/dev/zvol/${trimmed.replace(/^\/+/, '')}`;
  if (
    !candidate ||
    candidate.includes('..') ||
    !/^\/dev\/zvol\/[a-zA-Z0-9._-]+\/[a-zA-Z0-9._/-]+$/.test(candidate)
  ) {
    return null;
  }
  return candidate;
}

function datasetSlug(name: string): string {
  return name.replace(/[^a-zA-Z0-9_-]/g, '_');
}

function hasNonEmptySecretMaterial(val: unknown): boolean {
  if (val === null || val === undefined || val === false || val === 0) return false;
  if (typeof val === 'string') return val.trim().length > 0;
  return Boolean(val);
}

function parseEncryptionFlag(raw: unknown): boolean | null {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === 'boolean') return raw;
  if (typeof raw === 'number') return raw !== 0;
  if (typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if ('enabled' in obj) return parseEncryptionFlag(obj.enabled);
    if ('value' in obj) return parseEncryptionFlag(obj.value);
    return null;
  }
  const normalized = String(raw).trim().toLowerCase();
  if (FALSY_ENCRYPTION_TOKENS.has(normalized)) return false;
  if (TRUTHY_ENCRYPTION_TOKENS.has(normalized)) return true;
  if (ZFS_CIPHER_PATTERN.test(normalized)) return true;
  return null;
}

/**
 * Determine whether a TrueNAS dataset record is actually encrypted.
 * Treats `false`, `0`, `"0"`, `"false"`, `"no"`, `"off"`, `"none"`, `""`,
 * `null`, and `undefined` (case-insensitive, trimmed) as NOT encrypted.
 * Treats `true`, `1`, `"on"`, explicit ZFS cipher strings (`aes-256-gcm`,
 * `aes-128-ccm`, `aes-192-gcm`, etc.), or non-empty `key`/`passphrase`/
 * `pbkdf2salt` material as encrypted.
 */
export function isDatasetEncrypted(ds: Record<string, unknown> | null | undefined): boolean {
  if (!ds || typeof ds !== 'object') return false;

  if (
    hasNonEmptySecretMaterial(ds.key) ||
    hasNonEmptySecretMaterial(ds.passphrase) ||
    hasNonEmptySecretMaterial(ds.encryption_key) ||
    hasNonEmptySecretMaterial(ds.pbkdf2salt)
  ) {
    return true;
  }

  const encFlag = parseEncryptionFlag(ds.encrypted);
  if (encFlag === true) return true;

  const encVal = parseEncryptionFlag(ds.encryption);
  if (encVal === true) return true;

  if (typeof ds.encryption_algorithm === 'string' && ZFS_CIPHER_PATTERN.test(ds.encryption_algorithm.trim())) {
    if (encFlag !== false && encVal !== false) return true;
  }

  return false;
}

function resolveEncryptionAlgorithm(ds: Record<string, unknown>): string {
  for (const candidate of [ds.encryption, ds.encryption_algorithm]) {
    if (typeof candidate === 'string') {
      const t = candidate.trim().toLowerCase();
      if (ZFS_CIPHER_PATTERN.test(t)) return t;
    }
  }
  return 'aes-256-gcm';
}

function resolveKeyFormat(ds: Record<string, unknown>): 'passphrase' | 'hex' | 'raw' {
  const raw = String(ds.keyformat ?? ds.keyFormat ?? '').trim().toLowerCase();
  if (raw === 'passphrase' || raw === 'raw' || raw === 'hex') return raw;
  if (hasNonEmptySecretMaterial(ds.passphrase)) return 'passphrase';
  return 'hex';
}

function normalizeAclMode(raw: unknown): 'passthrough' | 'restricted' | 'discard' | 'groupmask' {
  const s = String(raw || 'passthrough').trim().toLowerCase();
  if (s === 'restricted' || s === 'discard' || s === 'groupmask') return s;
  return 'passthrough';
}

function normalizeAclType(raw: unknown): 'POSIX' | 'NFS4' | 'POSIXACL' | 'NFSV4' | 'OFF' {
  const s = String(raw || 'NFS4').trim().toUpperCase();
  if (s === 'POSIX' || s === 'NFS4' || s === 'POSIXACL' || s === 'NFSV4' || s === 'OFF') return s;
  return 'NFS4';
}

/**
 * Recursively strip raw secret properties (`key`, `passphrase`,
 * `encryption_key`, `secret`) from any emitted object so secrets can never leak.
 */
export function redactSecrets<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => redactSecrets(item)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (REDACTED_SECRET_KEYS.has(k.toLowerCase())) continue;
      out[k] = redactSecrets(v);
    }
    return out as T;
  }
  return value;
}

function detectUnmappedSids(entries: Array<Record<string, unknown>>): string[] {
  const sids: string[] = [];
  for (const e of entries) {
    const who = String(e.who ?? e.qualifier ?? e.id ?? '').trim();
    if (/^S-1-\d+-\d+/i.test(who) || /^[A-Z0-9._-]+\\/.test(who)) {
      sids.push(who);
    }
  }
  return sids;
}

function buildTruenasReport(
  data: Record<string, unknown> | null,
  rawText: string | null,
  sourceFormat: string,
): ImportReport {
  const warnings: string[] = [];
  const reviewItems: ImportReviewItem[] = [];
  const pools: ZfsPool[] = [];
  const datasets: ZfsDataset[] = [];
  const smbShares: SmbShare[] = [];
  const nfsExports: NfsExport[] = [];
  const iscsiTargets: IscsiTarget[] = [];
  const snapshotPolicies: ZfsSnapshotPolicy[] = [];
  const cloudSyncTasks: CloudSyncTask[] = [];
  const aclPolicies: NasAclPolicy[] = [];
  const replicationTasks: ZfsReplicationTask[] = [];
  const nvmeofSubsystems: NvmeofSubsystem[] = [];
  let workgroup = 'WORKGROUP';
  let serverString = 'EluvixOS Enterprise ZFS NAS (Migrated from TrueNAS)';
  let smbMultichannel = true;

  const addReview = (id: string, summary: string, explanation: string, resolution: string) => {
    reviewItems.push({
      ruleId: id,
      ruleIndex: reviewItems.length,
      reason: 'manual_review',
      originalMatchSummary: summary,
      explanation,
      suggestedResolution: resolution,
    });
  };

  if (data) {
    if (data.smb && typeof data.smb === 'object') {
      const smbGlobal = data.smb as Record<string, unknown>;
      if (typeof smbGlobal.workgroup === 'string' && smbGlobal.workgroup) workgroup = smbGlobal.workgroup;
      if (typeof smbGlobal.description === 'string' && smbGlobal.description) serverString = smbGlobal.description;
      if (typeof smbGlobal.enable_smb2_3_multichannel === 'boolean') smbMultichannel = smbGlobal.enable_smb2_3_multichannel;
    }

    const rawPools = (Array.isArray(data.pools)
      ? data.pools
      : Array.isArray(data['storage.pool'])
        ? data['storage.pool']
        : []) as Array<Record<string, unknown>>;
    for (const p of rawPools) {
      const name = String(p.name || 'tank').replace(/[^a-zA-Z0-9_.-]/g, '');
      if (!name) continue;
      const topoObj = (p.topology && typeof p.topology === 'object' ? p.topology : {}) as Record<string, unknown>;
      const dataVdevs = Array.isArray(topoObj.data) ? (topoObj.data as Array<Record<string, unknown>>) : [];
      const firstVdevType = String(dataVdevs[0]?.type || p.type || 'mirror').toLowerCase();
      let topology: 'stripe' | 'mirror' | 'raidz1' | 'raidz2' | 'raidz3' = 'mirror';
      if (firstVdevType.includes('raidz3')) topology = 'raidz3';
      else if (firstVdevType.includes('raidz2')) topology = 'raidz2';
      else if (firstVdevType.includes('raidz')) topology = 'raidz1';
      else if (firstVdevType.includes('stripe') || firstVdevType === 'disk') topology = 'stripe';

      const extractDisks = (arr: unknown): string[] => {
        if (!Array.isArray(arr)) return [];
        const out: string[] = [];
        for (const item of arr) {
          if (typeof item === 'string') {
            out.push(item.startsWith('/dev/') ? item : `/dev/${item}`);
          } else if (item && typeof item === 'object') {
            const obj = item as Record<string, unknown>;
            if (typeof obj.path === 'string') out.push(obj.path);
            else if (typeof obj.disk === 'string') out.push(`/dev/${obj.disk}`);
            if (Array.isArray(obj.children)) out.push(...extractDisks(obj.children));
            if (Array.isArray(obj.disks)) out.push(...extractDisks(obj.disks));
          }
        }
        return out;
      };

      const dataDisks = extractDisks(topoObj.data ?? p.disks);
      const specialDisks = extractDisks(topoObj.special ?? p.specialDisks);
      const logDisks = extractDisks(topoObj.log ?? p.logDisks);
      const cacheDisks = extractDisks(topoObj.cache ?? p.cacheDisks);
      const spareDisks = extractDisks(topoObj.spares ?? p.spareDisks);

      pools.push({
        name,
        topology,
        dataDisks: dataDisks.length > 0 ? dataDisks : ['/dev/sda', '/dev/sdb'],
        ...(specialDisks.length > 0 ? { specialDisks } : {}),
        logDisks,
        cacheDisks,
        spareDisks,
        ashift: 12,
        autotrim: p.autotrim !== false && p.autotrim !== 'OFF',
        compression: normalizeCompression(p.compression || 'zstd'),
        scrubScheduleCron: '0 2 * * 0',
        description: String(p.comment || p.description || `Imported TrueNAS pool ${name}`).slice(0, 255),
      });
    }

    const rawDatasets = (Array.isArray(data.datasets)
      ? data.datasets
      : Array.isArray(data['pool.dataset'])
        ? data['pool.dataset']
        : []) as Array<Record<string, unknown>>;
    const seenEncReviews = new Set<string>();
    for (const rawDs of rawDatasets) {
      const fullId = String(rawDs.id || rawDs.name || '').trim();
      if (!fullId || !fullId.includes('/')) continue;
      const encrypted = isDatasetEncrypted(rawDs);
      const alg = encrypted ? resolveEncryptionAlgorithm(rawDs) : 'off';
      const keyFmt = encrypted ? resolveKeyFormat(rawDs) : undefined;
      const slug = datasetSlug(fullId);

      // Strip raw secret fields immediately before reading remaining metadata.
      const ds = redactSecrets(rawDs);

      const slash = fullId.indexOf('/');
      const pool = fullId.slice(0, slash);
      const relName = fullId.slice(slash + 1);
      const isZvol = String(ds.type || '').toUpperCase() === 'VOLUME' || ds.type === 'zvol';
      const quotaBytes = Number(ds.quota || 0);
      const quotaGb = quotaBytes > 1024 * 1024 ? Math.round(quotaBytes / (1024 ** 3)) : Number(ds.quotaGb || 0);
      const volBytes = Number(ds.volsize || 0);
      const volSizeGb = volBytes > 1024 * 1024 ? Math.max(1, Math.round(volBytes / (1024 ** 3))) : Number(ds.volSizeGb || 10);
      const aclMode = normalizeAclMode(ds.aclmode);
      const aclType = ds.acltype !== undefined ? normalizeAclType(ds.acltype) : undefined;

      datasets.push({
        name: relName,
        pool,
        type: isZvol ? 'zvol' : 'filesystem',
        compression: normalizeCompression(ds.compression),
        dedup: String(ds.deduplication || ds.dedup || 'off').toLowerCase() === 'on' ? 'on' : 'off',
        quotaGb: Math.max(0, quotaGb),
        recordSize: normalizeRecordSize(ds.recordsize || ds.recordSize),
        volSizeGb,
        encryption: encrypted
          ? {
              enabled: true,
              algorithm: alg,
              keyFormat: keyFmt,
              externalSecretRef: `openbao://kv/data/eluvixos/nas/zfs/${slug}`,
            }
          : {
              enabled: false,
              algorithm: 'off',
            },
        ...(encrypted
          ? {
              keyFormat: keyFmt,
              keyLocation: `file:///etc/eluvixos/zfs-keys/${pool}-${relName.replace(/[^a-zA-Z0-9._-]/g, '_')}.key`,
            }
          : {}),
        aclMode,
        ...(aclType ? { aclType } : {}),
        replicateToHaPeer: true,
        description: String(ds.comments || ds.description || `Imported TrueNAS dataset ${fullId}`).slice(0, 255),
      });

      if (encrypted) {
        const ruleId = `truenas-enc-${slug}`;
        if (!seenEncReviews.has(ruleId)) {
          seenEncReviews.add(ruleId);
          warnings.push(`Dataset '${fullId}' uses encryption; raw keys/passphrases redacted (bind via OpenBao/ExternalSecret).`);
          addReview(
            ruleId,
            `Encrypted dataset ${fullId}`,
            'Raw ZFS encryption keys/passphrases are never emitted in DesiredState manifests.',
            'Bind dataset key via OpenBao/ExternalSecret placeholder before applying.',
          );
        }
      }
    }

    // Also inspect standalone dataset.encryption array if present
    if (Array.isArray(data['dataset.encryption'])) {
      for (const rawDs of data['dataset.encryption'] as Array<Record<string, unknown>>) {
        if (!isDatasetEncrypted(rawDs)) continue;
        const name = String(rawDs.name || rawDs.id || 'dataset').trim();
        const ruleId = `truenas-enc-${datasetSlug(name)}`;
        if (!seenEncReviews.has(ruleId)) {
          seenEncReviews.add(ruleId);
          warnings.push(`Dataset '${name}' uses encryption; raw keys/passphrases redacted (bind via OpenBao/ExternalSecret).`);
          addReview(
            ruleId,
            `Encrypted dataset ${name}`,
            'Raw ZFS encryption keys/passphrases are never emitted in DesiredState manifests.',
            'Bind dataset key via OpenBao/ExternalSecret placeholder before applying.',
          );
        }
      }
    }

    const rawSmb = (
      Array.isArray(data.smb_shares)
        ? data.smb_shares
        : Array.isArray(data.sharing_smb)
          ? data.sharing_smb
          : Array.isArray(data['sharing.smb'])
            ? data['sharing.smb']
            : []
    ) as Array<Record<string, unknown>>;
    for (const sh of rawSmb) {
      const name = String(sh.name || '').trim();
      const rawPath = String(sh.path || '').trim();
      if (!name || !rawPath) continue;
      const safePath = normalizeSafeMntPath(rawPath);
      if (!safePath) {
        warnings.push(`Skipped TrueNAS SMB share "${name}" with unsafe or non-/mnt path "${rawPath}".`);
        continue;
      }
      smbShares.push({
        name,
        path: safePath,
        comment: String(sh.comment || '').slice(0, 255),
        readOnly: Boolean(sh.ro || sh.readOnly),
        guestOk: Boolean(sh.guestok || sh.guestOk),
        browseable: sh.browsable !== false,
        timeMachine: Boolean(sh.timemachine || sh.purpose === 'TIMEMACHINE'),
        shadowCopies: sh.shadowcopy !== false,
        recycleBin: Boolean(sh.recyclebin || sh.recycleBin),
        auditLog: Boolean(sh.audit && (sh.audit as Record<string, unknown>).enable),
        validUsers: Array.isArray(sh.validUsers) ? (sh.validUsers as string[]) : [],
        hostsAllow: Array.isArray(sh.hostsallow) ? (sh.hostsallow as string[]) : [],
        enabled: sh.enabled !== false,
      });
    }

    const rawNfs = (Array.isArray(data.nfs_shares)
      ? data.nfs_shares
      : Array.isArray(data['sharing.nfs'])
        ? data['sharing.nfs']
        : []) as Array<Record<string, unknown>>;
    for (const ex of rawNfs) {
      const rawPath = String(ex.path || (Array.isArray(ex.paths) ? ex.paths[0] : '') || '').trim();
      if (!rawPath) continue;
      const nets = Array.isArray(ex.networks) && ex.networks.length > 0 ? (ex.networks as string[]) : ['192.168.1.0/24'];
      const secArr = Array.isArray(ex.security) ? (ex.security as string[]) : [];
      const firstSec = (secArr[0] || 'sys').toLowerCase();
      const secFlavor: 'sys' | 'krb5' | 'krb5i' | 'krb5p' =
        firstSec === 'krb5p' || firstSec === 'krb5i' || firstSec === 'krb5' ? firstSec : 'sys';
      const explicitRoot = String(ex.maproot_user ?? ex.mapRootUser ?? '').trim().toLowerCase() === 'root';
      nfsExports.push({
        path: rawPath,
        allowedNetworks: nets,
        readOnly: Boolean(ex.ro || ex.readOnly),
        mapRootUser: explicitRoot ? 'root' : 'nobody',
        secFlavor,
        async: false,
        enabled: ex.enabled !== false,
        description: String(ex.comment || 'Imported TrueNAS NFSv4 export').slice(0, 255),
      });
    }

    const rawIscsi = (Array.isArray(data.iscsi_targets)
      ? data.iscsi_targets
      : Array.isArray(data['iscsi.target'])
        ? data['iscsi.target']
        : []) as Array<Record<string, unknown>>;
    for (const tgt of rawIscsi) {
      const baseName = String(tgt.name || 'target0').replace(/[^a-zA-Z0-9.:-]/g, '-');
      const iqn = baseName.startsWith('iqn.') ? baseName : `iqn.2026-10.io.axonwall:${baseName}`;
      const rawZvol = String(tgt.zvol || tgt.disk || `/dev/zvol/${pools[0]?.name || 'tank'}/${baseName}`).trim();
      const candidateZvol = normalizeSafeZvolPath(rawZvol);
      if (!candidateZvol) {
        warnings.push(`Skipped TrueNAS iSCSI target "${iqn}" with unsafe or non-zvol path "${rawZvol}".`);
        continue;
      }
      const rawInitiators = Array.isArray(tgt.allowedInitiators)
        ? tgt.allowedInitiators
        : Array.isArray(tgt.initiators)
          ? tgt.initiators
          : [];
      const allowedInitiators = rawInitiators.map((s) => String(s).trim()).filter(Boolean);
      const chapUser = String(tgt.chapUser ?? tgt.chap_user ?? '').trim();
      const chapSecret = String(tgt.chapSecret ?? tgt.chap_secret ?? '').trim();
      const hasChap = Boolean(chapUser && chapSecret);
      const isUnprotected = allowedInitiators.length === 0 && !hasChap;
      if (isUnprotected) {
        warnings.push(
          `Imported TrueNAS iSCSI target "${iqn}" with enabled: false because allowedInitiators and CHAP credentials are empty.`,
        );
      }

      iscsiTargets.push({
        iqn,
        portalIp: '0.0.0.0',
        portalPort: 3260,
        allowedInitiators,
        chapUser,
        chapSecret,
        luns: [
          {
            lunId: 0,
            zvolPath: candidateZvol,
            blockSize: '4096',
            readOnly: false,
          },
        ],
        enabled: isUnprotected ? false : tgt.enabled !== false,
        description: String(tgt.alias || `Imported TrueNAS iSCSI target ${baseName}`).slice(0, 255),
      });
    }

    const rawSnaps = (Array.isArray(data.snapshot_tasks)
      ? data.snapshot_tasks
      : Array.isArray(data['pool.snapshottask'])
        ? data['pool.snapshottask']
        : []) as Array<Record<string, unknown>>;
    for (const sp of rawSnaps) {
      const dsName = String(sp.dataset || '').trim();
      if (!dsName) continue;
      const unit = String(sp.lifetime_unit || 'DAY').toUpperCase();
      const val = Number(sp.lifetime_value || 24);
      snapshotPolicies.push({
        dataset: dsName,
        interval: unit.startsWith('HOUR') ? 'hourly' : unit.startsWith('WEEK') ? 'weekly' : 'daily',
        keepCount: Math.max(1, Math.min(1000, val)),
        replicateToHaPeer: true,
        enabled: sp.enabled !== false,
      });
    }

    const rawCloudSync = (Array.isArray(data.cloudsync_tasks)
      ? data.cloudsync_tasks
      : Array.isArray(data['cloudsync.task'])
        ? data['cloudsync.task']
        : []) as Array<Record<string, unknown>>;
    for (const cs of rawCloudSync) {
      const rawName = String(cs.description || cs.name || `cloudsync_${cloudSyncTasks.length + 1}`)
        .replace(/[^a-zA-Z0-9_-]/g, '_');
      const rawLocal = String(cs.path || '/mnt/tank/backups').trim();
      const localPath = rawLocal.startsWith('/mnt/') ? rawLocal : `/mnt/tank/${rawLocal.replace(/^\/+/, '')}`;
      const attrs = (cs.attributes && typeof cs.attributes === 'object' ? cs.attributes : {}) as Record<string, unknown>;
      const bucket = String(attrs.bucket || cs.remoteBucket || 'truenas-backup').replace(/[^a-zA-Z0-9._:/-]/g, '');
      cloudSyncTasks.push({
        name: rawName,
        provider: 's3',
        direction: String(cs.direction || 'PUSH').toLowerCase() === 'pull' ? 'pull' : 'push',
        transferMode: String(cs.transfer_mode || 'SYNC').toLowerCase() === 'copy' ? 'copy' : 'sync',
        localPath,
        remoteBucket: bucket || 'truenas-backup',
        scheduleCron: '0 3 * * *',
        bandwidthLimitMbps: 0,
        clientSideEncrypt: Boolean(cs.encryption ?? true),
        enabled: cs.enabled !== false,
        description: `Imported TrueNAS Cloud Sync (${rawName})`.slice(0, 255),
      });
    }

    // D25: POSIX/NFSv4 ACL policies + reviewItems for unmapped AD/LDAP SIDs
    const rawAcl = (data['filesystem.acltemplate'] || data['acl.templates']) as Array<Record<string, unknown>> | undefined;
    if (Array.isArray(rawAcl) && rawAcl.length > 0) {
      for (const [idx, tpl] of rawAcl.entries()) {
        const rawEntries = Array.isArray(tpl.acl)
          ? (tpl.acl as Array<Record<string, unknown>>)
          : Array.isArray(tpl.entries)
            ? (tpl.entries as Array<Record<string, unknown>>)
            : [];
        const entries = rawEntries.map((e) => {
          const entryType: 'ALLOW' | 'DENY' | 'allow' | 'deny' | undefined =
            e.type === 'ALLOW' || e.type === 'DENY' || e.type === 'allow' || e.type === 'deny'
              ? e.type
              : undefined;
          return {
            tag: String(e.tag ?? 'owner@'),
            ...(e.who !== undefined || e.qualifier !== undefined
              ? { qualifier: String(e.who ?? e.qualifier) }
              : {}),
            ...(e.perms !== undefined
              ? { perms: typeof e.perms === 'string' ? e.perms : JSON.stringify(e.perms) }
              : {}),
            ...(e.flags !== undefined
              ? { flags: typeof e.flags === 'string' ? e.flags : JSON.stringify(e.flags) }
              : {}),
            ...(entryType ? { type: entryType } : {}),
          };
        });
        const unmappedSids = detectUnmappedSids(rawEntries);
        aclPolicies.push({
          name: String(tpl.name ?? `acl-policy-${idx}`),
          ...(typeof tpl.dataset === 'string' && tpl.dataset ? { dataset: tpl.dataset } : {}),
          aclMode: normalizeAclMode(tpl.aclmode),
          aclType: normalizeAclType(tpl.acltype),
          entries,
          unmappedSids,
          ...(typeof tpl.builtin === 'boolean' ? { builtin: tpl.builtin } : {}),
        });
      }
      warnings.push(`Detected ${rawAcl.length} TrueNAS POSIX/NFSv4 ACL template(s); review AD/LDAP SID mappings.`);
      addReview(
        'truenas-acl-templates',
        `${rawAcl.length} ACL template(s)`,
        'AD/LDAP SIDs in POSIX/NFSv4 ACL templates may require manual mapping on EluvixOS.',
        'Review and map ACL principals to local/FreeIPA groups.',
      );
    }

    // D25: ZFS replication tasks compiled to core-nas DesiredState + reviewItems
    const rawRepl = (data['replication.query'] || data['replication']) as Array<Record<string, unknown>> | undefined;
    if (Array.isArray(rawRepl) && rawRepl.length > 0) {
      for (const [idx, rawR] of rawRepl.entries()) {
        const r = redactSecrets(rawR);
        const rawSrc = r.source_datasets ?? r.source;
        const sourceDatasets = Array.isArray(rawSrc)
          ? rawSrc.map((v) => String(v).trim()).filter(Boolean)
          : rawSrc
            ? [String(rawSrc).trim()]
            : ['unknown'];
        const targetDataset = String(r.target_dataset ?? r.target ?? 'unknown').trim();
        const rawTransport = String(r.transport ?? 'SSH').trim().toUpperCase();
        const transport: 'SSH' | 'LOCAL' = rawTransport === 'LOCAL' ? 'LOCAL' : 'SSH';
        const replName = String(r.name || `repl-${idx}`).replace(/[^a-zA-Z0-9._-]/g, '_');
        const retPolicyRaw = String(r.retention_policy ?? 'SOURCE').trim().toUpperCase();
        const retPolicy: 'SOURCE' | 'CUSTOM' | 'NONE' =
          retPolicyRaw === 'CUSTOM' || retPolicyRaw === 'NONE' ? retPolicyRaw : 'SOURCE';
        const credentialsSecretRef =
          transport === 'SSH'
            ? `openbao://kv/data/eluvixos/nas/replication/${datasetSlug(replName)}`
            : undefined;

        replicationTasks.push({
          name: replName,
          sourceDatasets,
          targetDataset,
          transport,
          scheduleCron: String(r.schedule_cron ?? '0 0 * * *'),
          retentionPolicy: {
            policy: retPolicy,
            ...(r.lifetime_value !== undefined ? { lifetimeValue: Math.max(0, Number(r.lifetime_value) || 0) } : {}),
            ...(r.lifetime_unit ? { lifetimeUnit: String(r.lifetime_unit) } : {}),
          },
          ...(credentialsSecretRef ? { credentialsSecretRef } : {}),
          recursive: r.recursive !== false,
          enabled: r.enabled !== false,
        });

        addReview(
          `truenas-repl-${idx}`,
          `Replication ${sourceDatasets.join(',')} -> ${targetDataset}`,
          `Transport: ${transport}; schedule/retention must be verified against target ZFS pool.`,
          'Configure corresponding ZFS send/recv task in core-nas.',
        );
      }
    }

    // D25: NVMe-oF subsystems compiled to core-nas DesiredState + reviewItems
    const rawNvme = (data['nvmet.subsys'] || data['nvmeof.targets']) as Array<Record<string, unknown>> | undefined;
    if (Array.isArray(rawNvme) && rawNvme.length > 0) {
      warnings.push(`Detected ${rawNvme.length} TrueNAS NVMe-oF subsystem(s); review initiator ACLs before enabling.`);
      for (const [idx, rawN] of rawNvme.entries()) {
        const n = redactSecrets(rawN);
        const name = String(n.name ?? n.subnqn ?? `subsys-${idx}`);
        const nqn = String(n.subnqn ?? n.nqn ?? `nqn.2026-01.com.eluvixos:${datasetSlug(name)}`);
        const rawNamespaces = Array.isArray(n.namespaces) ? (n.namespaces as Array<Record<string, unknown>>) : [];
        const namespaces: NvmeofSubsystem['namespaces'] = [];
        for (const ns of rawNamespaces) {
          const rawPath = String(ns.device_path ?? ns.devicePath ?? ns.path ?? '').trim();
          const deviceType: 'ZVOL' | 'FILE' = String(ns.device_type ?? ns.deviceType ?? 'ZVOL').toUpperCase() === 'FILE'
            ? 'FILE'
            : 'ZVOL';
          const validatedPath =
            deviceType === 'FILE' || rawPath.startsWith('/mnt/')
              ? normalizeSafeMntPath(rawPath)
              : normalizeSafeZvolPath(rawPath);
          if (!validatedPath) {
            warnings.push(`Skipped NVMe-oF namespace on "${name}" with unsafe path "${rawPath}".`);
            continue;
          }
          namespaces.push({
            nsid: Math.max(1, Number(ns.nsid ?? namespaces.length + 1)),
            devicePath: validatedPath,
            deviceType,
            enabled: ns.enabled !== false,
          });
        }
        const rawPorts = Array.isArray(n.ports) ? (n.ports as Array<Record<string, unknown>>) : [];
        const ports: NvmeofSubsystem['ports'] = rawPorts.map((p) => {
          const tr = String(p.transport ?? p.addr_trtype ?? 'TCP').toUpperCase();
          return {
            transport: tr === 'RDMA' || tr === 'FC' ? tr : 'TCP',
            addr: String(p.addr ?? p.addr_traddr ?? '0.0.0.0'),
            port: Math.max(1, Math.min(65535, Number(p.port ?? p.addr_trsvcid ?? 4420))),
          };
        });
        const rawHosts = Array.isArray(n.allowed_hosts ?? n.allowedHosts)
          ? ((n.allowed_hosts ?? n.allowedHosts) as unknown[]).map((h) => String(h).trim()).filter(Boolean)
          : [];

        nvmeofSubsystems.push({
          name,
          nqn,
          serial: String(n.serial ?? ''),
          namespaces,
          ports,
          allowedHosts: rawHosts,
          enabled: false,
        });

        addReview(
          `truenas-nvmeof-${idx}`,
          `NVMe-oF subsystem ${name}`,
          'Verify allowed initiator NQNs and RDMA/TCP listener binding.',
          'Enable NVMe-oF target manually after confirming initiator ACLs.',
        );
      }
    }
  } else if (rawText !== null) {
    // Parse Samba smb.conf / /etc/exports text configuration
    let currentSection = '';
    let curShare: Partial<SmbShare> | null = null;
    const flushShare = () => {
      if (curShare && curShare.name && curShare.path) {
        const safePath = normalizeSafeMntPath(curShare.path);
        if (!safePath) {
          warnings.push(`Skipped SMB share "${curShare.name}" with unsafe or non-/mnt path "${curShare.path}".`);
          curShare = null;
          return;
        }
        smbShares.push({
          name: curShare.name,
          path: safePath,
          comment: curShare.comment || '',
          readOnly: Boolean(curShare.readOnly),
          guestOk: Boolean(curShare.guestOk),
          browseable: curShare.browseable !== false,
          timeMachine: Boolean(curShare.timeMachine),
          shadowCopies: curShare.shadowCopies !== false,
          recycleBin: Boolean(curShare.recycleBin),
          auditLog: Boolean(curShare.auditLog),
          validUsers: curShare.validUsers || [],
          hostsAllow: [],
          enabled: true,
        });
      }
      curShare = null;
    };

    for (const rawLine of rawText.replace(/\r\n/g, '\n').split('\n')) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith(';')) continue;
      const secMatch = line.match(/^\[([^\]]+)\]$/);
      if (secMatch) {
        flushShare();
        currentSection = secMatch[1]!.trim();
        if (currentSection.toLowerCase() !== 'global' && currentSection.toLowerCase() !== 'printers') {
          curShare = { name: currentSection };
        }
        continue;
      }

      if (line.startsWith('/mnt/') && line.includes('(')) {
        // /etc/exports line
        const parts = line.split(/\s+/);
        const expPath = parts[0]!;
        const nets: string[] = [];
        for (const spec of parts.slice(1)) {
          const paren = spec.indexOf('(');
          const host = paren === -1 ? spec : spec.slice(0, paren);
          if (host && host !== '*') nets.push(host);
        }
        const hasNoRootSquash = /(?:[(,])\s*no_root_squash\s*(?:[,)])/.test(line);
        nfsExports.push({
          path: expPath,
          allowedNetworks: nets.length > 0 ? nets : ['192.168.1.0/24'],
          readOnly: line.includes('(ro') || line.includes(',ro,') || line.includes(',ro)'),
          mapRootUser: hasNoRootSquash ? 'root' : 'nobody',
          secFlavor: line.includes('sec=krb5p') ? 'krb5p' : line.includes('sec=krb5i') ? 'krb5i' : line.includes('sec=krb5') ? 'krb5' : 'sys',
          async: line.includes('async'),
          enabled: true,
          description: 'Imported NFS export',
        });
        continue;
      }

      const eq = line.indexOf('=');
      if (eq !== -1) {
        const k = line.slice(0, eq).trim().toLowerCase();
        const v = line.slice(eq + 1).trim();
        if (currentSection.toLowerCase() === 'global') {
          if (k === 'workgroup') workgroup = v;
          if (k === 'server string') serverString = v;
          if (k === 'server multi channel support') smbMultichannel = v.toLowerCase() !== 'no';
        } else if (curShare) {
          if (k === 'path') curShare.path = v;
          else if (k === 'comment') curShare.comment = v;
          else if (k === 'read only') curShare.readOnly = v.toLowerCase() === 'yes';
          else if (k === 'guest ok') curShare.guestOk = v.toLowerCase() === 'yes';
          else if (k === 'browseable' || k === 'browsable') curShare.browseable = v.toLowerCase() !== 'no';
          else if (k === 'vfs objects') {
            if (v.includes('fruit')) curShare.timeMachine = true;
            if (v.includes('recycle')) curShare.recycleBin = true;
            if (v.includes('full_audit')) curShare.auditLog = true;
          }
        }
      }
    }
    flushShare();
  }

  if (pools.length === 0) {
    pools.push({
      name: 'tank',
      topology: 'raidz2',
      dataDisks: ['/dev/sda', '/dev/sdb', '/dev/sdc', '/dev/sdd'],
      cacheDisks: [],
      logDisks: [],
      spareDisks: [],
      ashift: 12,
      autotrim: true,
      compression: 'zstd',
      scrubScheduleCron: '0 2 * * 0',
      description: 'Synthesized default ZFS pool for imported TrueNAS shares',
    });
  }

  const baseState = DesiredStateSchema.parse({
    plugins: [
      { id: 'core-firewall', enabled: true },
      { id: 'core-nas', enabled: true },
    ],
    nas: {
      enabled: true,
      workgroup,
      serverString,
      smbMultichannel,
      wsddEnabled: true,
      pools,
      datasets,
      snapshotPolicies,
      smbShares,
      nfsExports,
      iscsiTargets,
      cloudSyncTasks,
      aclPolicies,
      replicationTasks,
      nvmeofSubsystems,
    },
  });

  const totalShares = smbShares.length + nfsExports.length + iscsiTargets.length;

  return redactSecrets({
    success: true,
    vendor: 'truenas',
    version: 'TrueNAS SCALE 24.10 / 25.10 / 26',
    sourceFormat,
    interfacesCount: baseState.interfaces.length,
    vlansCount: 0,
    aliasesCount: 0,
    rulesCount: 0,
    natRulesCount: 0,
    dhcpSubnetsCount: 0,
    dnsOverridesCount: 0,
    routesCount: 0,
    zfsPoolsCount: pools.length,
    datasetsCount: datasets.length,
    sharesCount: totalShares,
    warnings,
    reviewItems,
    state: baseState,
  });
}

export function importTruenasConfig(content: string): ImportReport {
  const trimmed = content.trim();
  if (trimmed.startsWith('{')) {
    let data: Record<string, unknown> = {};
    try {
      data = JSON.parse(trimmed) as Record<string, unknown>;
    } catch (err) {
      const report = buildTruenasReport({}, null, 'TrueNAS SCALE JSON Export');
      report.warnings.unshift(
        `Failed to parse TrueNAS JSON config: ${err instanceof Error ? err.message : String(err)}`,
      );
      return report;
    }
    return buildTruenasReport(data, null, 'TrueNAS SCALE JSON Export');
  }
  return buildTruenasReport(null, content, 'Samba smb.conf / NFS exports');
}

/**
 * Import a TrueNAS `freenas-v1.db` SQLite database file (or a `.tar`/`.tar.gz`
 * backup archive containing `freenas-v1.db`) strictly read-only into an
 * `ImportReport` with typed `core-nas` `DesiredState`.
 */
export function importTruenasSqliteFile(filePath: string): ImportReport {
  const data = loadTruenasSqliteSource(filePath);
  const lower = filePath.toLowerCase();
  const isArchive = lower.endsWith('.tar') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz');
  return buildTruenasReport(
    data,
    null,
    isArchive ? 'TrueNAS Backup Archive (freenas-v1.db)' : 'TrueNAS SQLite Database (freenas-v1.db)',
  );
}
