import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';
import { describe, it, expect } from 'vitest';
import {
  importTruenasConfig,
  isDatasetEncrypted,
} from './index.js';
import {
  importTruenasSqliteFile,
  extractFreenasDbFromTar,
} from './sqlite.js';
import { DesiredStateSchema } from '../../schemas/index.js';

function createTarHeader(name: string, size: number, typeFlag = '0'): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, Math.min(name.length, 100), 'utf8');
  header.write('0000644\0', 100, 8, 'utf8');
  header.write('0000000\0', 108, 8, 'utf8');
  header.write('0000000\0', 116, 8, 'utf8');
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'utf8');
  header.write('00000000000\0', 136, 12, 'utf8');
  header.write('        ', 148, 8, 'utf8');
  header[156] = typeFlag.charCodeAt(0);
  header.write('ustar\0', 257, 6, 'utf8');
  header.write('00', 263, 2, 'utf8');
  let chksum = 0;
  for (let i = 0; i < 512; i++) chksum += header[i]!;
  header.write(chksum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'utf8');
  return header;
}

function buildTar(entries: Array<{ name: string; content: Buffer; typeFlag?: string }>): Buffer {
  const chunks: Buffer[] = [];
  for (const e of entries) {
    chunks.push(createTarHeader(e.name, e.content.length, e.typeFlag ?? '0'));
    chunks.push(e.content);
    const rem = e.content.length % 512;
    if (rem > 0) chunks.push(Buffer.alloc(512 - rem, 0));
  }
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

function createTruenasSqliteFixture(dbPath: string, includeNvmet = true): void {
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`
      CREATE TABLE services_cifs (
        cifs_srv_workgroup TEXT,
        cifs_srv_description TEXT,
        cifs_srv_multichannel INTEGER
      );
      INSERT INTO services_cifs VALUES ('CORP', 'TrueNAS SQLite Fixture', 1);

      CREATE TABLE storage_volume (
        vol_name TEXT,
        vol_type TEXT,
        vol_comment TEXT,
        vol_encrypt INTEGER
      );
      INSERT INTO storage_volume VALUES ('tank', 'raidz2', 'Primary ZFS Pool', 0);

      CREATE TABLE storage_dataset (
        name TEXT,
        type TEXT,
        compression TEXT,
        deduplication TEXT,
        quota INTEGER,
        recordsize TEXT,
        aclmode TEXT,
        acltype TEXT,
        encrypted INTEGER,
        encryption TEXT,
        keyformat TEXT,
        key TEXT,
        comments TEXT
      );
      INSERT INTO storage_dataset VALUES ('tank/plain', 'FILESYSTEM', 'zstd', 'off', 0, '128K', 'passthrough', 'NFS4', 0, 'OFF', NULL, NULL, 'Plain dataset');
      INSERT INTO storage_dataset VALUES ('tank/secret', 'FILESYSTEM', 'lz4', 'off', 0, '128K', 'restricted', 'NFS4', 1, 'aes-256-gcm', 'hex', 'DEAD_BEEF_SQLITE_SECRET_4242', 'Encrypted dataset');

      CREATE TABLE sharing_cifs_share (
        cifs_name TEXT,
        cifs_path TEXT,
        cifs_comment TEXT,
        cifs_ro INTEGER,
        cifs_guestok INTEGER,
        cifs_browsable INTEGER,
        cifs_timemachine INTEGER,
        cifs_shadowcopy INTEGER,
        cifs_recyclebin INTEGER,
        cifs_enabled INTEGER,
        cifs_hostsallow TEXT
      );
      INSERT INTO sharing_cifs_share VALUES ('Media', '/mnt/tank/media', 'Media library', 0, 0, 1, 0, 1, 1, 1, '["10.0.0.0/24"]');

      CREATE TABLE sharing_nfs_share (
        nfs_path TEXT,
        nfs_network TEXT,
        nfs_ro INTEGER,
        nfs_maproot_user TEXT,
        nfs_security TEXT,
        nfs_enabled INTEGER,
        nfs_comment TEXT
      );
      INSERT INTO sharing_nfs_share VALUES ('/mnt/tank/nfs', '10.0.0.0/24', 0, 'nobody', '["sys"]', 1, 'NFS share');

      CREATE TABLE storage_task (
        task_filesystem TEXT,
        task_ret_count INTEGER,
        task_ret_unit TEXT,
        task_enabled INTEGER
      );
      INSERT INTO storage_task VALUES ('tank/plain', 14, 'DAY', 1);

      CREATE TABLE storage_replication (
        repl_name TEXT,
        repl_source_datasets TEXT,
        repl_target_dataset TEXT,
        repl_transport TEXT,
        repl_schedule_cron TEXT,
        repl_retention_policy TEXT,
        repl_lifetime_value INTEGER,
        repl_lifetime_unit TEXT,
        repl_recursive INTEGER,
        repl_enabled INTEGER
      );
      INSERT INTO storage_replication VALUES ('daily-offsite', '["tank/plain"]', 'backup/plain', 'SSH', '0 3 * * *', 'CUSTOM', 7, 'DAY', 1, 1);

      CREATE TABLE filesystem_acltemplate (
        acltemplate_name TEXT,
        acltemplate_acltype TEXT,
        acltemplate_acl TEXT,
        acltemplate_builtin INTEGER
      );
      INSERT INTO filesystem_acltemplate VALUES ('corp-nfsv4', 'NFS4', '[{"tag":"USER","who":"S-1-5-21-1000","perms":"FULL_SET","type":"ALLOW"}]', 0);
    `);

    if (includeNvmet) {
      db.exec(`
        CREATE TABLE nvmet_subsys (
          id INTEGER PRIMARY KEY,
          name TEXT,
          subnqn TEXT,
          serial TEXT,
          allow_any_host INTEGER
        );
        INSERT INTO nvmet_subsys VALUES (1, 'nvme-db0', 'nqn.2026-01.com.eluvixos:db0', 'SN12345', 0);

        CREATE TABLE nvmet_namespace (
          nsid INTEGER,
          subsys_id INTEGER,
          device_path TEXT,
          device_type TEXT,
          enabled INTEGER
        );
        INSERT INTO nvmet_namespace VALUES (1, 1, '/dev/zvol/tank/nvme0', 'ZVOL', 1);

        CREATE TABLE nvmet_port (
          id INTEGER PRIMARY KEY,
          addr_trtype TEXT,
          addr_traddr TEXT,
          addr_trsvcid INTEGER
        );
        INSERT INTO nvmet_port VALUES (1, 'TCP', '0.0.0.0', 4420);

        CREATE TABLE nvmet_port_subsys (
          port_id INTEGER,
          subsys_id INTEGER
        );
        INSERT INTO nvmet_port_subsys VALUES (1, 1);
      `);
    }
  } finally {
    db.close();
  }
}

describe('TrueNAS SCALE / CORE Importer', () => {
  it('defaults NFS mapRootUser to nobody unless explicitly root in JSON and /etc/exports [SEC-H20]', () => {
    const jsonCfg = JSON.stringify({
      'sharing.nfs': [
        { path: '/mnt/tank/data', networks: ['10.10.0.0/24'] },
        { path: '/mnt/tank/nobody', networks: ['10.10.0.0/24'], maproot_user: 'nobody' },
        { path: '/mnt/tank/rootok', networks: ['10.10.0.0/24'], maproot_user: 'root' },
      ],
    });

    const jsonReport = importTruenasConfig(jsonCfg);
    expect(jsonReport.state.nas?.nfsExports).toHaveLength(3);
    expect(jsonReport.state.nas?.nfsExports[0]!.mapRootUser).toBe('nobody');
    expect(jsonReport.state.nas?.nfsExports[1]!.mapRootUser).toBe('nobody');
    expect(jsonReport.state.nas?.nfsExports[2]!.mapRootUser).toBe('root');
    expect(() => DesiredStateSchema.parse(jsonReport.state)).not.toThrow();

    const textCfg = `
/mnt/tank/default 10.10.0.0/24(rw,sync,no_subtree_check)
/mnt/tank/squashed 10.10.0.0/24(rw,root_squash)
/mnt/tank/explicit_root 10.10.0.0/24(rw,no_root_squash,sync)
`;
    const textReport = importTruenasConfig(textCfg);
    expect(textReport.state.nas?.nfsExports).toHaveLength(3);
    expect(textReport.state.nas?.nfsExports[0]!.mapRootUser).toBe('nobody');
    expect(textReport.state.nas?.nfsExports[1]!.mapRootUser).toBe('nobody');
    expect(textReport.state.nas?.nfsExports[2]!.mapRootUser).toBe('root');
    expect(() => DesiredStateSchema.parse(textReport.state)).not.toThrow();
  });

  it('imports iSCSI targets with enabled: false when allowedInitiators and CHAP are empty [SEC-H20]', () => {
    const jsonCfg = JSON.stringify({
      'iscsi.target': [
        { name: 'open_target', zvol: 'tank/iscsi0' },
        { name: 'partial_chap', zvol: 'tank/iscsi1', chapUser: 'admin' },
        { name: 'acl_target', zvol: 'tank/iscsi2', allowedInitiators: ['iqn.2026-01.com.example:host1'] },
        { name: 'chap_target', zvol: 'tank/iscsi3', chapUser: 'iscsi', chapSecret: 'supersecret1234' },
      ],
    });

    const report = importTruenasConfig(jsonCfg);
    const targets = report.state.nas?.iscsiTargets ?? [];
    expect(targets).toHaveLength(4);

    expect(targets[0]!.enabled).toBe(false);
    expect(targets[1]!.enabled).toBe(false);
    expect(targets[2]!.enabled).toBe(true);
    expect(targets[2]!.allowedInitiators).toEqual(['iqn.2026-01.com.example:host1']);
    expect(targets[3]!.enabled).toBe(true);
    expect(targets[3]!.chapUser).toBe('iscsi');
    expect(report.warnings.length).toBeGreaterThanOrEqual(2);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();

    const unsafeIscsi = importTruenasConfig(
      JSON.stringify({
        'iscsi.target': [
          { name: 'bad_dev', disk: '/dev/sda', allowedInitiators: ['iqn.2026-01.com.example:host1'] },
          { name: 'bad_trav', zvol: '/dev/zvol/tank/../sda', allowedInitiators: ['iqn.2026-01.com.example:host1'] },
        ],
      }),
    );
    expect(unsafeIscsi.state.nas?.iscsiTargets ?? []).toHaveLength(0);
    expect(unsafeIscsi.warnings.length).toBe(2);
  });

  it('restricts imported SMB paths to normalized /mnt/... without .. traversal [SEC-H20]', () => {
    const jsonCfg = JSON.stringify({
      'sharing.smb': [
        { name: 'ValidShare', path: '/mnt/tank//media/./' },
        { name: 'RootEtc', path: '/etc/shadow' },
        { name: 'Traversal1', path: '/mnt/tank/../../etc' },
        { name: 'Traversal2', path: '/mnt/tank/sub/../share' },
        { name: 'BareMnt', path: '/mnt/' },
        { name: 'Backslash', path: '/mnt/tank\\..\\etc' },
      ],
    });

    const jsonReport = importTruenasConfig(jsonCfg);
    expect(jsonReport.state.nas?.smbShares).toHaveLength(1);
    expect(jsonReport.state.nas?.smbShares[0]!.name).toBe('ValidShare');
    expect(jsonReport.state.nas?.smbShares[0]!.path).toBe('/mnt/tank/media');
    expect(jsonReport.warnings.length).toBe(5);
    expect(() => DesiredStateSchema.parse(jsonReport.state)).not.toThrow();

    const smbConf = `
[global]
  workgroup = WORKGROUP
  vfs objects = acl_xattr

[SafeShare]
  path = /mnt/dozer//projects/
  read only = no

[EtcEscape]
  path = /etc

[DotDotEscape]
  path = /mnt/dozer/../../../etc/passwd
`;
    const confReport = importTruenasConfig(smbConf);
    expect(confReport.state.nas?.smbShares).toHaveLength(1);
    expect(confReport.state.nas?.smbShares[0]!.name).toBe('SafeShare');
    expect(confReport.state.nas?.smbShares[0]!.path).toBe('/mnt/dozer/projects');
    expect(confReport.warnings.length).toBe(2);
    expect(() => DesiredStateSchema.parse(confReport.state)).not.toThrow();
  });

  it('redacts encrypted dataset keys and captures ACL, replication, and NVMe-oF in reviewItems [D25]', () => {
    const rawSecret = 'SUPER_SECRET_HEX_KEY_DO_NOT_LEAK_9999';
    const jsonCfg = JSON.stringify({
      'pool.dataset': [
        { name: 'tank/vault', encrypted: true, keyformat: 'HEX', key: rawSecret },
      ],
      'filesystem.acltemplate': [{ name: 'corp-nfsv4', acltype: 'NFS4' }],
      'replication.query': [{ source_datasets: ['tank/data'], target_dataset: 'backup/data', transport: 'SSH' }],
      'nvmet.subsys': [{ name: 'nvme-sub0', subnqn: 'nqn.2026-01.com.eluvix:sub0' }],
    });
    const report = importTruenasConfig(jsonCfg);
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(rawSecret);
    const ids = (report.reviewItems ?? []).map((r) => r.ruleId);
    expect(ids).toContain('truenas-enc-tank_vault');
    expect(ids).toContain('truenas-acl-templates');
    expect(ids).toContain('truenas-repl-0');
    expect(ids).toContain('truenas-nvmeof-0');
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('treats falsy encryption flags (OFF, NONE, false, 0, empty) as unencrypted with zero truenas-enc-* warnings [D25]', () => {
    expect(isDatasetEncrypted({ encrypted: false, encryption: 'OFF' })).toBe(false);
    expect(isDatasetEncrypted({ encryption: 'NONE' })).toBe(false);
    expect(isDatasetEncrypted({ encrypted: 0, encryption: '0' })).toBe(false);
    expect(isDatasetEncrypted({ encrypted: 'no', encryption: '' })).toBe(false);
    expect(isDatasetEncrypted({ encrypted: null, encryption: undefined })).toBe(false);
    expect(isDatasetEncrypted({ encryption: 'aes-256-gcm' })).toBe(true);
    expect(isDatasetEncrypted({ encryption: 'aes-128-ccm' })).toBe(true);
    expect(isDatasetEncrypted({ encrypted: 'on' })).toBe(true);
    expect(isDatasetEncrypted({ encrypted: 1 })).toBe(true);
    expect(isDatasetEncrypted({ pbkdf2salt: 'abc123' })).toBe(true);

    const jsonCfg = JSON.stringify({
      'pool.dataset': [
        { name: 'tank/off', encryption: 'OFF' },
        { name: 'tank/none', encryption: 'NONE' },
        { name: 'tank/boolfalse', encrypted: false },
      ],
    });

    const report = importTruenasConfig(jsonCfg);
    const encReviews = (report.reviewItems ?? []).filter((r) => r.ruleId.startsWith('truenas-enc-'));
    const encWarnings = report.warnings.filter((w) => w.toLowerCase().includes('encryption'));
    expect(encReviews).toHaveLength(0);
    expect(encWarnings).toHaveLength(0);

    const datasets = report.state.nas?.datasets ?? [];
    expect(datasets).toHaveLength(3);
    for (const ds of datasets) {
      expect(ds.encryption).toEqual({ enabled: false, algorithm: 'off' });
    }
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('emits externalSecretRef and redacts dummy hex keys for aes-256-gcm datasets [D25]', () => {
    const dummyHexKey = 'deadbeefcafebabe0123456789abcdef0123456789abcdefdeadbeefcafebabe';
    const jsonCfg = JSON.stringify({
      'pool.dataset': [
        {
          name: 'tank/encrypted',
          encryption: 'aes-256-gcm',
          keyformat: 'hex',
          key: dummyHexKey,
          passphrase: 'should-never-appear-either',
          encryption_key: 'also-redacted',
          secret: 'also-redacted-secret',
        },
      ],
    });

    const report = importTruenasConfig(jsonCfg);
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(dummyHexKey);
    expect(serialized).not.toContain('should-never-appear-either');
    expect(serialized).not.toContain('also-redacted');

    const ds = report.state.nas?.datasets[0]!;
    expect(ds.encryption).toEqual({
      enabled: true,
      algorithm: 'aes-256-gcm',
      keyFormat: 'hex',
      externalSecretRef: 'openbao://kv/data/eluvixos/nas/zfs/tank_encrypted',
    });
    expect((report.reviewItems ?? []).some((r) => r.ruleId === 'truenas-enc-tank_encrypted')).toBe(true);
    expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();
  });

  it('reads freenas-v1.db strictly read-only and compiles typed DesiredState [D25]', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-tn-sqlite-'));
    try {
      const dbPath = path.join(tmpDir, 'freenas-v1.db');
      createTruenasSqliteFixture(dbPath, true);

      const report = importTruenasSqliteFile(dbPath);
      const serialized = JSON.stringify(report);
      expect(serialized).not.toContain('DEAD_BEEF_SQLITE_SECRET_4242');
      expect(report.state.nas?.workgroup).toBe('CORP');
      expect(report.state.nas?.pools[0]?.name).toBe('tank');
      expect(report.state.nas?.smbShares[0]?.path).toBe('/mnt/tank/media');
      expect(report.state.nas?.nfsExports[0]?.path).toBe('/mnt/tank/nfs');
      expect(report.state.nas?.snapshotPolicies[0]?.dataset).toBe('tank/plain');
      expect(report.state.nas?.replicationTasks?.[0]?.targetDataset).toBe('backup/plain');
      expect(report.state.nas?.replicationTasks?.[0]?.transport).toBe('SSH');
      expect(report.state.nas?.replicationTasks?.[0]?.credentialsSecretRef).toBe(
        'openbao://kv/data/eluvixos/nas/replication/daily-offsite',
      );
      expect(report.state.nas?.aclPolicies?.[0]?.unmappedSids).toContain('S-1-5-21-1000');
      expect(report.state.nas?.nvmeofSubsystems?.[0]?.nqn).toBe('nqn.2026-01.com.eluvixos:db0');
      expect(report.state.nas?.nvmeofSubsystems?.[0]?.namespaces[0]?.devicePath).toBe('/dev/zvol/tank/nvme0');
      expect(report.state.nas?.nvmeofSubsystems?.[0]?.ports[0]?.port).toBe(4420);

      const plainDs = report.state.nas?.datasets.find((d) => d.name === 'plain');
      const secretDs = report.state.nas?.datasets.find((d) => d.name === 'secret');
      expect(plainDs?.encryption).toEqual({ enabled: false, algorithm: 'off' });
      expect(secretDs?.encryption).toEqual({
        enabled: true,
        algorithm: 'aes-256-gcm',
        keyFormat: 'hex',
        externalSecretRef: 'openbao://kv/data/eluvixos/nas/zfs/tank_secret',
      });
      expect(() => DesiredStateSchema.parse(report.state)).not.toThrow();

      // Absent optional nvmet_* tables should be skipped gracefully
      const dbNoNvmet = path.join(tmpDir, 'freenas-legacy.db');
      createTruenasSqliteFixture(dbNoNvmet, false);
      const legacyReport = importTruenasSqliteFile(dbNoNvmet);
      expect(legacyReport.state.nas?.nvmeofSubsystems ?? []).toHaveLength(0);
      expect(() => DesiredStateSchema.parse(legacyReport.state)).not.toThrow();

      // Safe .tar.gz archive extraction
      const dbBuf = fs.readFileSync(dbPath);
      const tarBuf = buildTar([{ name: 'data/freenas-v1.db', content: dbBuf }]);
      const tgzPath = path.join(tmpDir, 'truenas-backup.tar.gz');
      fs.writeFileSync(tgzPath, zlib.gzipSync(tarBuf));
      const tgzReport = importTruenasSqliteFile(tgzPath);
      expect(tgzReport.state.nas?.pools[0]?.name).toBe('tank');
      expect(JSON.stringify(tgzReport)).not.toContain('DEAD_BEEF_SQLITE_SECRET_4242');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects symlinks, hardlinks, .. traversal, and absolute paths on tarball/file inputs [D25]', () => {
    const symlinkTar = buildTar([{ name: 'freenas-v1.db', content: Buffer.alloc(0), typeFlag: '2' }]);
    expect(() => extractFreenasDbFromTar(symlinkTar)).toThrow(/symlink/i);

    const hardlinkTar = buildTar([{ name: 'freenas-v1.db', content: Buffer.alloc(0), typeFlag: '1' }]);
    expect(() => extractFreenasDbFromTar(hardlinkTar)).toThrow(/hardlink/i);

    const travTar = buildTar([{ name: '../freenas-v1.db', content: Buffer.from('x') }]);
    expect(() => extractFreenasDbFromTar(travTar)).toThrow(/traversal/i);

    const absTar = buildTar([{ name: '/etc/freenas-v1.db', content: Buffer.from('x') }]);
    expect(() => extractFreenasDbFromTar(absTar)).toThrow(/absolute/i);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-tn-sym-'));
    try {
      const targetDb = path.join(tmpDir, 'real.db');
      createTruenasSqliteFixture(targetDb, false);
      const symDb = path.join(tmpDir, 'link.db');
      fs.symlinkSync(targetDb, symDb);
      expect(() => importTruenasSqliteFile(symDb)).toThrow(/symlink/i);
      expect(() => importTruenasSqliteFile(`${tmpDir}/sub/../real.db`)).toThrow(/traversal/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
