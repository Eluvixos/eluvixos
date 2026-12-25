import { z } from 'zod';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { DesiredStateBaseSchema, inferInterfaceRole, type DesiredState } from '../schemas/index.js';
import { isValidIPv4, isValidIPv6 } from '../util/index.js';
import {
  BUILTIN_PLUGINS,
  enableStarterPack,
  findStarterPackById,
  isPluginEnabled,
} from '../plugins/index.js';

// ==============================================================================
// 1. Storage & Custom Partitioning Schemas (used during ISO install & cloud init)
// ==============================================================================

export const FilesystemTypeSchema = z.enum(['ext4', 'xfs', 'btrfs']).default('ext4');
export type FilesystemType = z.infer<typeof FilesystemTypeSchema>;

export const PartitionSlotSchema = z.object({
  size_gb: z.number().min(4).default(16),
  filesystem: FilesystemTypeSchema.default('ext4'),
});

export const SwapPartitionSchema = z.object({
  size_gb: z.number().min(0).default(2),
  zram_enabled: z.boolean().default(false),
});

export const DataPartitionSchema = z.object({
  size_gb: z.number().min(2).optional(),
  allocate_remaining: z.boolean().default(false),
  filesystem: FilesystemTypeSchema.default('ext4'),
});

export const LogsPartitionSchema = z.object({
  enabled: z.boolean().default(false),
  size_gb: z.number().min(2).default(10),
  filesystem: FilesystemTypeSchema.default('xfs'),
  mountpoint: z.string().default('/var/log'),
});

export const CustomMountSchema = z.object({
  name: z.string().min(1),
  disk: z.string().optional(),
  size_gb: z.number().min(1),
  filesystem: FilesystemTypeSchema.default('ext4'),
  mountpoint: z.string().min(1),
});

export const SystemRaidSchema = z.object({
  enabled: z.boolean().default(false),
  level: z.enum(['raid1']).default('raid1'),
});

const RFC1123_HOSTNAME = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const LINUX_USERNAME = /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$/;
const OPENSSH_PUBKEY = /^(ssh-(rsa|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+[A-Za-z0-9+/=]+(\s+[^\r\n]*)?$/;

export const EncryptionSchema = z.object({
  enabled: z.boolean().default(false),
  tpm2_auto_unlock: z.boolean().default(false),
  passphrase: z
    .string()
    .refine((s) => !/[\r\n\0]/.test(s), 'Passphrase cannot contain newlines or null bytes')
    .optional(),
  cipher: z.string().default('aes-xts-plain64'),
  key_size: z.number().default(512),
});

export const CloudInitZfsDatasetSchema = z.object({
  name: z.string().min(1),
  mountpoint: z.string().optional(),
  compression: z.string().default('lz4'),
  properties: z.record(z.string(), z.string()).optional(),
});

const SAFE_DEV_DISK_PATH = /^\/dev\/[a-zA-Z0-9/_-]+$/;

export const CloudInitZfsStorageSchema = z.object({
  enabled: z.boolean().default(false),
  pool_name: z.string().default('tank'),
  allocate_system_disk_remainder: z.boolean().default(true),
  system_disk_size_gb: z.number().min(0).default(0),
  extra_disks: z.array(
    z.string().regex(SAFE_DEV_DISK_PATH, 'Invalid device disk path').refine((s) => !s.includes('..'), 'Disk path cannot contain ..'),
  ).default([]),
  topology: z
    .enum(['auto', 'stripe', 'mirror', 'raidz1', 'raidz2', 'raidz3', 'draid1', 'draid2'])
    .default('auto'),
  datasets: z.array(CloudInitZfsDatasetSchema).default([]),
});

export const CloudInitStorageSchema = z.object({
  layout_mode: z
    .enum(['standard_ab', 'compact_ab', 'single_root', 'custom'])
    .default('standard_ab'),
  target_disks: z.array(
    z.string().regex(SAFE_DEV_DISK_PATH, 'Invalid target disk device path').refine((s) => !s.includes('..'), 'Disk path cannot contain ..'),
  ).min(1).default(['/dev/sda']),
  system_raid: SystemRaidSchema.default(() => ({ enabled: false, level: 'raid1' as const })),
  encryption: EncryptionSchema.default(() => ({
    enabled: false,
    tpm2_auto_unlock: false,
    cipher: 'aes-xts-plain64',
    key_size: 512,
  })),
  partitions: z
    .object({
      efi_size_mb: z.number().min(128).max(4096).default(512),
      slot_a: PartitionSlotSchema.default(() => ({ size_gb: 16, filesystem: 'ext4' as const })),
      slot_b: PartitionSlotSchema.default(() => ({ size_gb: 16, filesystem: 'ext4' as const })),
      swap: SwapPartitionSchema.default(() => ({ size_gb: 2, zram_enabled: false })),
      data: DataPartitionSchema.default(() => ({ allocate_remaining: true, filesystem: 'ext4' as const })),
      logs: LogsPartitionSchema.default(() => ({
        enabled: false,
        size_gb: 10,
        filesystem: 'xfs' as const,
        mountpoint: '/var/log',
      })),
      custom_mounts: z.array(CustomMountSchema).default([]),
    })
    .default(() => ({
      efi_size_mb: 512,
      slot_a: { size_gb: 16, filesystem: 'ext4' as const },
      slot_b: { size_gb: 16, filesystem: 'ext4' as const },
      swap: { size_gb: 2, zram_enabled: false },
      data: { allocate_remaining: true, filesystem: 'ext4' as const },
      logs: { enabled: false, size_gb: 10, filesystem: 'xfs' as const, mountpoint: '/var/log' },
      custom_mounts: [],
    })),
  zfs: CloudInitZfsStorageSchema.default(() => ({
    enabled: false,
    pool_name: 'tank',
    allocate_system_disk_remainder: true,
    system_disk_size_gb: 0,
    extra_disks: [],
    topology: 'auto' as const,
    datasets: [],
  })),
});

export type CloudInitStorage = z.infer<typeof CloudInitStorageSchema>;

// ==============================================================================
// 2. Authentication & ZTP Enrollment Schemas
// ==============================================================================

export const CloudInitZtpSchema = z.object({
  enabled: z.boolean().default(false),
  controller_url: z.string().url().optional(),
  enrollment_token: z
    .string()
    .refine((s) => !/[\r\n\0]/.test(s), 'Enrollment token cannot contain newlines or null bytes')
    .optional(),
});

export const CloudInitAuthSchema = z.object({
  admin_username: z.string().regex(LINUX_USERNAME, 'Invalid Linux username format').default('admin'),
  admin_password: z
    .string()
    .refine((s) => !/[\r\n\0]/.test(s), 'Password cannot contain newlines or null bytes')
    .optional(),
  admin_password_hash: z.string().optional(),
  ztp: CloudInitZtpSchema.default({ enabled: false }),
});

export type CloudInitAuth = z.infer<typeof CloudInitAuthSchema>;

// ==============================================================================
// 3. Top-Level Axonwall Cloud-Config Namespace
// ==============================================================================

export const ApplianceEditionSchema = z.enum(['axonwall', 'minimal', 'vault', 'k3s-storage', 'beaver']).default('axonwall');
export type ApplianceEdition = z.infer<typeof ApplianceEditionSchema>;

const k3sPairServerField = z
  .string()
  .trim()
  .min(1)
  .refine((s) => !/[\r\n\0]/.test(s), 'Pair server cannot contain newlines or null bytes')
  .optional();

const k3sPairCodeField = z
  .string()
  .trim()
  .refine((s) => !/[\r\n\0]/.test(s), 'Pair code cannot contain newlines or null bytes')
  .refine((s) => /^\d{3}-?\d{3}$/.test(s), 'Pair code must be a 6-digit code (e.g. 123-456)')
  .optional();

const k3sPairTlsSha256Field = z
  .string()
  .trim()
  .refine((s) => !/[\r\n\0]/.test(s), 'Pair TLS SHA-256 cannot contain newlines or null bytes')
  .refine(
    (s) => /^(?:sha256:)?(?:[a-fA-F0-9]{64}|(?:[a-fA-F0-9]{2}:){31}[a-fA-F0-9]{2})$/.test(s),
    'Pair TLS SHA-256 must be a 64-character hex digest'
  )
  .optional();

export const CloudInitK3sStorageBootstrapSchema = z.object({
  role: z.enum(['server', 'agent']).default('server'),
  server_url: z.string().url().optional(),
  join_token: z
    .string()
    .refine((s) => !/[\r\n\0]/.test(s), 'Token cannot contain newlines or null bytes')
    .optional(),
  pair_server: k3sPairServerField,
  pair_code: k3sPairCodeField,
  pair_tls_sha256: k3sPairTlsSha256Field,
  datastore: z.enum(['sqlite', 'etcd']).default('sqlite'),
  zfs_arc_max_mb: z.number().int().min(0).default(0),
}).refine(
  (v) => !v.pair_code || Boolean(v.pair_tls_sha256 && v.pair_tls_sha256.trim()),
  { message: 'pair_tls_sha256 is required whenever pair_code is set', path: ['pair_tls_sha256'] },
);
export type CloudInitK3sStorageBootstrap = z.infer<typeof CloudInitK3sStorageBootstrapSchema>;

export const CloudInitK3sPairConfigSchema = z.object({
  role: z.enum(['server', 'agent']).optional(),
  server_url: z.string().url().optional(),
  join_token: z
    .string()
    .refine((s) => !/[\r\n\0]/.test(s), 'Token cannot contain newlines or null bytes')
    .optional(),
  pair_server: k3sPairServerField,
  pair_code: k3sPairCodeField,
  pair_tls_sha256: k3sPairTlsSha256Field,
  datastore: z.enum(['sqlite', 'etcd']).optional(),
  zfs_arc_max_mb: z.number().int().min(0).optional(),
}).refine(
  (v) => !v.pair_code || Boolean(v.pair_tls_sha256 && v.pair_tls_sha256.trim()),
  { message: 'pair_tls_sha256 is required whenever pair_code is set', path: ['pair_tls_sha256'] },
);
export type CloudInitK3sPairConfig = z.infer<typeof CloudInitK3sPairConfigSchema>;

export const AxonwallCloudConfigSchema = z.object({
  edition: ApplianceEditionSchema.optional(),
  starter_packs: z.array(z.string()).optional(),
  k3s: CloudInitK3sPairConfigSchema.optional(),
  k3s_storage: CloudInitK3sStorageBootstrapSchema.optional(),
  storage: CloudInitStorageSchema.optional(),
  auth: CloudInitAuthSchema.optional(),
  desired_state: DesiredStateBaseSchema.partial().optional(),
});

export type AxonwallCloudConfig = z.infer<typeof AxonwallCloudConfigSchema>;

export const CloudInitUserSchema = z.object({
  name: z.string().regex(LINUX_USERNAME, 'Invalid Linux username format'),
  gecos: z.string().optional(),
  sudo: z
    .union([z.string(), z.boolean(), z.array(z.string())])
    .transform((v) =>
      Array.isArray(v) ? v.join(', ') : typeof v === 'boolean' ? (v ? 'ALL=(ALL) NOPASSWD:ALL' : undefined) : v
    )
    .optional(),
  groups: z.union([z.string(), z.array(z.string())]).optional(),
  primary_group: z.string().optional(),
  shell: z.string().default('/usr/bin/zsh'),
  lock_passwd: z.boolean().default(false),
  plain_text_passwd: z.string().optional(),
  passwd: z.string().optional(),
  ssh_authorized_keys: z.array(z.string().regex(OPENSSH_PUBKEY, 'Invalid OpenSSH public key format')).default([]),
});

export const FullCloudInitSchema = z.object({
  hostname: z
    .string()
    .regex(RFC1123_HOSTNAME, 'Hostname must adhere to RFC 1123 format (e.g. host-01)')
    .optional(),
  fqdn: z.string().optional(),
  manage_etc_hosts: z.boolean().optional(),
  timezone: z.string().optional(),
  user: z.string().regex(LINUX_USERNAME, 'Invalid Linux username format').optional(),
  password: z.string().optional(),
  ssh_pwauth: z.boolean().optional(),
  ssh_authorized_keys: z.array(z.string().regex(OPENSSH_PUBKEY, 'Invalid OpenSSH public key format')).optional(),
  package_upgrade: z.boolean().optional(),
  chpasswd: z
    .object({
      expire: z.boolean().optional(),
      list: z.union([z.string(), z.array(z.string())]).optional(),
    })
    .optional(),
  users: z
    .preprocess(
      (val) => (Array.isArray(val) ? val.filter((item) => typeof item === 'object' && item !== null) : val),
      z.array(CloudInitUserSchema).optional()
    )
    .optional(),
  packages: z.array(z.string()).optional(),
  runcmd: z.array(z.string()).optional(),
  growpart: z
    .object({
      mode: z.string().optional(),
      devices: z.array(z.string()).optional(),
      ignore_growroot_disabled: z.boolean().optional(),
    })
    .optional(),
  axonwall: AxonwallCloudConfigSchema.optional(),
});

export type FullCloudInit = z.infer<typeof FullCloudInitSchema>;

// ==============================================================================
// 4. Installer Integration Helpers
// ==============================================================================

export interface InstallerChoices {
  TARGET_DISK: string;
  SYSTEM_RAID_MODE: 'single' | 'mirror';
  SYSTEM_RAID_DISKS: string;
  EFI_MB: number;
  ROOT_GB: number;
  ROOT_MB: number;
  ROOT_FSTYPE: 'ext4' | 'xfs' | 'btrfs';
  STANDBY_ENABLED: boolean;
  SWAP_GB: number;
  SWAP_MB: number;
  ZRAM_ENABLED: boolean;
  DATA_GB: number;
  DATA_MB: number;
  DATA_FSTYPE: 'ext4' | 'xfs' | 'btrfs';
  DATA_ALLOC_MODE: 'remainder' | 'explicit' | 'split';
  LOGS_ENABLED: boolean;
  LOGS_GB: number;
  LOGS_MB: number;
  LOGS_FSTYPE: 'ext4' | 'xfs' | 'btrfs';
  LUKS_ENABLED: boolean;
  LUKS_TPM2: boolean;
  LUKS_PASSPHRASE: string;
  ZFS_ALLOC_MODE: 'remainder' | 'split' | 'custom' | 'none';
  ZFS_GB: number;
  ZFS_MB: number;
  ZFS_EXTRA_DISKS: string;
  ZFS_RAID_TOPOLOGY: string;
  CUSTOM_MOUNTS_JSON: string;
  INSTALL_MODE?: 'ab' | 'rolling' | 'zbm';
  PARTITION_MODE?: 'ab' | 'rolling' | 'zbm' | 'wizard';
  INSTALL_EDITION?: 'axonwall' | 'minimal' | 'vault' | 'k3s-storage' | 'beaver';
  INSTALL_STARTER_PACKS?: string;
  K3S_ROLE?: 'server' | 'agent';
  K3S_SERVER_URL?: string;
  K3S_JOIN_TOKEN?: string;
  K3S_PAIR_SERVER?: string;
  K3S_PAIR_CODE?: string;
  K3S_PAIR_TLS_SHA256?: string;
  ZFS_ARC_MAX_MB?: number;
}

/**
 * Converts a validated CloudInitStorage configuration into the key-value pairs
 * expected by the Axonwall ISO installer (/var/lib/partman/axonwall-choices).
 */
export function cloudInitStorageToInstallerChoices(
  storage: CloudInitStorage,
  axonwallConfig?: AxonwallCloudConfig
): InstallerChoices {
  const targetDisk = storage.target_disks[0] || '/dev/sda';
  const systemRaidMode = storage.system_raid.enabled && storage.target_disks.length >= 2 ? 'mirror' : 'single';
  const systemRaidDisks = storage.target_disks.join(' ');

  const efiMb = storage.partitions.efi_size_mb || 512;
  const rootGb = storage.partitions.slot_a?.size_gb ?? 16;
  const rootMb = rootGb * 1024;
  const rootFstype = storage.partitions.slot_a?.filesystem ?? 'ext4';
  const standbyEnabled = storage.layout_mode !== 'single_root';

  const swapGb = storage.partitions.swap?.size_gb ?? 2;
  const swapMb = swapGb * 1024;
  const zramEnabled = Boolean(storage.partitions.swap?.zram_enabled);

  const dataGb = storage.partitions.data?.size_gb ?? 16;
  const dataMb = dataGb * 1024;
  const dataFstype = storage.partitions.data?.filesystem ?? 'ext4';
  const dataAllocMode = storage.partitions.data?.allocate_remaining ? 'remainder' : 'explicit';

  const logsEnabled = Boolean(storage.partitions.logs?.enabled);
  const logsGb = storage.partitions.logs?.size_gb ?? 0;
  const logsMb = logsGb * 1024;
  const logsFstype = storage.partitions.logs?.filesystem ?? 'xfs';

  const luksEnabled = Boolean(storage.encryption?.enabled);
  const luksTpm2 = Boolean(storage.encryption?.tpm2_auto_unlock);
  const luksPassphrase = storage.encryption?.passphrase || '';

  const installEdition = axonwallConfig?.edition ?? 'axonwall';
  const starterPacksCsv = (axonwallConfig?.starter_packs?.length
    ? axonwallConfig.starter_packs
    : installEdition === 'beaver'
      ? ['beaver-log-server']
      : []
  )
    .map((p) => p.trim())
    .filter((p) => Boolean(p && findStarterPackById(p)))
    .join(',');
  const zfsEnabled = Boolean(storage.zfs?.enabled);
  const zfsAllocMode = zfsEnabled
    ? storage.zfs.system_disk_size_gb > 0
      ? 'custom'
      : storage.zfs.allocate_system_disk_remainder !== false
        ? 'remainder'
        : 'none'
    : 'none';
  const zfsGb = storage.zfs?.system_disk_size_gb || 0;
  const zfsMb = zfsGb * 1024;
  const zfsExtraDisks = (storage.zfs?.extra_disks || []).join(' ');
  const zfsTopology = storage.zfs?.topology || 'auto';

  const customMountsJson = JSON.stringify(storage.partitions.custom_mounts || []);

  const k3sBootstrap = axonwallConfig?.k3s_storage;
  const k3sPairBlock = axonwallConfig?.k3s;
  const k3sState = axonwallConfig?.desired_state?.k3s;
  const k3sRole = k3sPairBlock?.role ?? k3sBootstrap?.role ?? k3sState?.role ?? 'server';
  const k3sServerUrl = k3sPairBlock?.server_url ?? k3sBootstrap?.server_url ?? k3sState?.serverUrl ?? '';
  const k3sJoinToken = (k3sPairBlock?.join_token ?? k3sBootstrap?.join_token ?? '').replace(/[\r\n\0]/g, '');
  const k3sPairServer = (k3sPairBlock?.pair_server ?? k3sBootstrap?.pair_server ?? '').trim().replace(/[\r\n\0]/g, '');
  const k3sPairCode = (k3sPairBlock?.pair_code ?? k3sBootstrap?.pair_code ?? '').trim().replace(/[\r\n\0]/g, '');
  const k3sPairTlsSha256 = (k3sPairBlock?.pair_tls_sha256 ?? k3sBootstrap?.pair_tls_sha256 ?? '').trim().replace(/[\r\n\0]/g, '');
  const zfsArcMaxMb = k3sPairBlock?.zfs_arc_max_mb ?? k3sBootstrap?.zfs_arc_max_mb ?? k3sState?.zfsArcMaxMb ?? 0;
  const installMode: 'ab' | 'rolling' | 'zbm' =
    storage.layout_mode === 'single_root' ? 'rolling' : 'ab';
  const partitionMode = installMode;

  return {
    TARGET_DISK: targetDisk,
    SYSTEM_RAID_MODE: systemRaidMode,
    SYSTEM_RAID_DISKS: systemRaidDisks,
    EFI_MB: efiMb,
    ROOT_GB: rootGb,
    ROOT_MB: rootMb,
    ROOT_FSTYPE: rootFstype,
    STANDBY_ENABLED: standbyEnabled,
    SWAP_GB: swapGb,
    SWAP_MB: swapMb,
    ZRAM_ENABLED: zramEnabled,
    DATA_GB: dataGb,
    DATA_MB: dataMb,
    DATA_FSTYPE: dataFstype,
    DATA_ALLOC_MODE: dataAllocMode,
    LOGS_ENABLED: logsEnabled,
    LOGS_GB: logsGb,
    LOGS_MB: logsMb,
    LOGS_FSTYPE: logsFstype,
    LUKS_ENABLED: luksEnabled,
    LUKS_TPM2: luksTpm2,
    LUKS_PASSPHRASE: luksPassphrase,
    ZFS_ALLOC_MODE: zfsAllocMode,
    ZFS_GB: zfsGb,
    ZFS_MB: zfsMb,
    ZFS_EXTRA_DISKS: zfsExtraDisks,
    ZFS_RAID_TOPOLOGY: zfsTopology,
    CUSTOM_MOUNTS_JSON: customMountsJson,
    INSTALL_MODE: installMode,
    PARTITION_MODE: partitionMode,
    INSTALL_EDITION: installEdition,
    ...(starterPacksCsv ? { INSTALL_STARTER_PACKS: starterPacksCsv } : {}),
    K3S_ROLE: k3sRole,
    K3S_SERVER_URL: k3sServerUrl,
    K3S_JOIN_TOKEN: k3sJoinToken,
    ...(k3sPairServer ? { K3S_PAIR_SERVER: k3sPairServer } : {}),
    ...(k3sPairCode ? { K3S_PAIR_CODE: k3sPairCode } : {}),
    ...(k3sPairTlsSha256 ? { K3S_PAIR_TLS_SHA256: k3sPairTlsSha256 } : {}),
    ZFS_ARC_MAX_MB: zfsArcMaxMb,
  };
}

function escapeShellSingleQuotes(val: string | number | boolean): string {
  if (typeof val === 'number' || typeof val === 'boolean') {
    return String(val);
  }
  return `'${String(val).replace(/'/g, "'\\''")}'`;
}

/**
 * Formats sensitive secrets intended for separate mode-0600 files
 * (/var/lib/partman/axonwall-luks.pass, /var/lib/partman/axonwall-k3s.token,
 * and /var/lib/partman/axonwall-k3s-pair.code)
 * so they are never placed in the world/shell-sourced axonwall-choices env file.
 */
export function formatInstallerSecretFiles(choices: InstallerChoices): {
  luksPassphrase?: string;
  k3sJoinToken?: string;
  k3sPairCode?: string;
} {
  return {
    ...(choices.LUKS_PASSPHRASE ? { luksPassphrase: choices.LUKS_PASSPHRASE } : {}),
    ...(choices.K3S_JOIN_TOKEN ? { k3sJoinToken: choices.K3S_JOIN_TOKEN } : {}),
    ...(choices.K3S_PAIR_CODE ? { k3sPairCode: choices.K3S_PAIR_CODE } : {}),
  };
}

/**
 * Formats InstallerChoices as shell variables suitable for sourcing in sh scripts.
 */
export function formatInstallerChoicesEnv(choices: InstallerChoices): string {
  const installEdition = choices.INSTALL_EDITION ?? 'axonwall';
  const k3sRole = choices.K3S_ROLE ?? 'server';
  const k3sServerUrl = choices.K3S_SERVER_URL ?? '';
  const zfsArcMaxMb = choices.ZFS_ARC_MAX_MB ?? 0;
  const installMode = choices.INSTALL_MODE ?? (choices.STANDBY_ENABLED ? 'ab' : 'rolling');
  const partitionMode = choices.PARTITION_MODE ?? installMode;

  return [
    `# ==============================================================================`,
    `# Axonwall Installer Automated Choices (generated from cloud-config)`,
    `# ==============================================================================`,
    `TARGET_DISK=${escapeShellSingleQuotes(choices.TARGET_DISK)}`,
    `SYSTEM_RAID_MODE=${escapeShellSingleQuotes(choices.SYSTEM_RAID_MODE)}`,
    `SYSTEM_RAID_DISKS=${escapeShellSingleQuotes(choices.SYSTEM_RAID_DISKS)}`,
    `EFI_MB=${choices.EFI_MB}`,
    `ROOT_GB=${choices.ROOT_GB}`,
    `ROOT_MB=${choices.ROOT_MB}`,
    `ROOT_FSTYPE=${escapeShellSingleQuotes(choices.ROOT_FSTYPE)}`,
    `INSTALL_MODE=${escapeShellSingleQuotes(installMode)}`,
    `PARTITION_MODE=${escapeShellSingleQuotes(partitionMode)}`,
    `STANDBY_ENABLED=${choices.STANDBY_ENABLED ? 1 : 0}`,
    `SWAP_GB=${choices.SWAP_GB}`,
    `SWAP_MB=${choices.SWAP_MB}`,
    `ZRAM_ENABLED=${choices.ZRAM_ENABLED ? 1 : 0}`,
    `DATA_GB=${choices.DATA_GB}`,
    `DATA_MB=${choices.DATA_MB}`,
    `DATA_FSTYPE=${escapeShellSingleQuotes(choices.DATA_FSTYPE)}`,
    `DATA_ALLOC_MODE=${escapeShellSingleQuotes(choices.DATA_ALLOC_MODE)}`,
    `LOGS_ENABLED=${choices.LOGS_ENABLED ? 1 : 0}`,
    `LOGS_GB=${choices.LOGS_GB}`,
    `LOGS_MB=${choices.LOGS_MB}`,
    `LOGS_FSTYPE=${escapeShellSingleQuotes(choices.LOGS_FSTYPE)}`,
    `LUKS_ENABLED=${choices.LUKS_ENABLED ? 1 : 0}`,
    `LUKS_TPM2=${choices.LUKS_TPM2 ? 1 : 0}`,
    `ZFS_ALLOC_MODE=${escapeShellSingleQuotes(choices.ZFS_ALLOC_MODE)}`,
    `ZFS_GB=${choices.ZFS_GB}`,
    `ZFS_MB=${choices.ZFS_MB}`,
    `ZFS_EXTRA_DISKS=${escapeShellSingleQuotes(choices.ZFS_EXTRA_DISKS)}`,
    `ZFS_RAID_TOPOLOGY=${escapeShellSingleQuotes(choices.ZFS_RAID_TOPOLOGY)}`,
    `CUSTOM_MOUNTS_JSON=${escapeShellSingleQuotes(choices.CUSTOM_MOUNTS_JSON)}`,
    `INSTALL_EDITION=${escapeShellSingleQuotes(installEdition)}`,
    ...(choices.INSTALL_STARTER_PACKS
      ? [`INSTALL_STARTER_PACKS=${escapeShellSingleQuotes(choices.INSTALL_STARTER_PACKS)}`]
      : []),
    `K3S_ROLE=${escapeShellSingleQuotes(k3sRole)}`,
    `K3S_SERVER_URL=${escapeShellSingleQuotes(k3sServerUrl)}`,
    ...(choices.K3S_PAIR_SERVER
      ? [`K3S_PAIR_SERVER=${escapeShellSingleQuotes(choices.K3S_PAIR_SERVER)}`]
      : []),
    ...(choices.K3S_PAIR_TLS_SHA256
      ? [`K3S_PAIR_TLS_SHA256=${escapeShellSingleQuotes(choices.K3S_PAIR_TLS_SHA256)}`]
      : []),
    `ZFS_ARC_MAX_MB=${zfsArcMaxMb}`,
    ``,
  ].join('\n');
}

/**
 * Parses raw YAML text into a validated FullCloudInit configuration.
 *
 * Audit H-05 (2026-12-14): fail-closed on placeholder credentials. By
 * default any credential field that still holds the shipped placeholder
 * (`CHANGE_ME_ON_DEPLOY`, the redaction placeholder, or a
 * `__GENERATE_RANDOM_*__` placeholder from deploy/vm/cloud-init.yaml)
 * throws instead of returning a config that would deploy with a known
 * credential. Pass `{ rejectPlaceholderCredentials: false }` ONLY to
 * round-trip a redacted export for display (e.g. the exporter test) —
 * never on a deploy/apply path.
 */
export interface ParseCloudInitOptions {
  rejectPlaceholderCredentials?: boolean;
}

/** Placeholder values that must never be deployed as real credentials. */
function isPlaceholderCredential(value: string | undefined): boolean {
  if (value === undefined) return false;
  // NOTE: compared lazily (not a module-level array) because
  // REDACTED_SECRET_PLACEHOLDER / REDACTED_KEY32_PLACEHOLDER are declared
  // further down this file — a top-level array would read them before
  // initialization.
  return (
    value === REDACTED_SECRET_PLACEHOLDER ||
    value === REDACTED_KEY32_PLACEHOLDER ||
    value === '__GENERATE_RANDOM_PASSWORD__' ||
    value === '__GENERATE_RANDOM_TOKEN__' ||
    value === '__GENERATE_RANDOM_PASSPHRASE__'
  );
}

/**
 * Throws if any credential in a parsed config still holds a placeholder
 * value. Checked fields: axonwall auth admin_password, ZTP enrollment
 * token, LUKS passphrase, top-level `password`, and per-user
 * plain_text_passwd/passwd. Callers on a deploy path must run this (or
 * parse with the default strict mode) before applying the config.
 */
export function assertNoPlaceholderCredentials(config: FullCloudInit): void {
  const offenders: string[] = [];
  // Scan the whole parsed config recursively, not a hand-maintained field
  // list: the redacted exporter plants CHANGE_ME_ON_DEPLOY throughout
  // axonwall.desired_state, and k3s/k3s_storage join tokens, chpasswd
  // entries ("user:CHANGE_ME_ON_DEPLOY") and admin_password_hash were all
  // previously unchecked, so a redacted export re-parsed cleanly in
  // strict mode and could deploy with known placeholder credentials.
  const scan = (node: unknown, path: string, seen: Set<object>): void => {
    if (typeof node === 'string') {
      if (
        isPlaceholderCredential(node) ||
        node.includes(REDACTED_SECRET_PLACEHOLDER) ||
        node.includes('__GENERATE_RANDOM_')
      ) {
        offenders.push(path);
      }
      return;
    }
    if (!node || typeof node !== 'object' || seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      node.forEach((item, i) => scan(item, `${path}[${i}]`, seen));
      return;
    }
    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      scan(val, path ? `${path}.${key}` : key, seen);
    }
  };
  scan(config, '', new Set());
  if (offenders.length > 0) {
    throw new Error(
      `Refusing cloud-init config with placeholder credential(s): ${offenders.join(', ')}. ` +
        'Replace each placeholder with a freshly generated per-deployment value before applying.',
    );
  }
}

export function parseCloudInitYaml(yamlText: string, options?: ParseCloudInitOptions): FullCloudInit {
  if (yamlText.length > 10 * 1024 * 1024) {
    throw new Error('Refusing cloud-init YAML larger than 10 MiB.');
  }
  const raw = parseYaml(yamlText, { maxAliasCount: 100 });
  const config = FullCloudInitSchema.parse(raw);
  if (options?.rejectPlaceholderCredentials !== false) {
    assertNoPlaceholderCredentials(config);
  }
  return config;
}

export interface ParsedCloudInitNetworkConfig {
  interfaces: Array<{
    name: string;
    role: 'wan' | 'lan';
    device: string;
    type: 'dhcp' | 'static';
    ipv4Address?: string;
    ipv4Gateway?: string;
    dhcpServer: boolean;
    enabled: boolean;
    mtu: number;
    description: string;
  }>;
  dnsServers: string[];
  searchDomain?: string;
  // Non-fatal import notes (bughunt 2026-12-21 F-04/F-07): e.g. the WAN
  // role was guessed positionally, or nameserver entries were skipped.
  warnings?: string[];
}

function netmaskToPrefix(netmask: string): number {
  const trimmed = netmask.trim();
  if (/^\d+$/.test(trimmed)) {
    const n = Number(trimmed);
    if (n >= 0 && n <= 32) return n;
  }
  const parts = trimmed.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return 24;
  let bits = 0;
  for (const octet of parts) {
    bits += (octet >>> 0).toString(2).split('1').length - 1;
  }
  return bits;
}

function normalizeCidrAddress(addr: string, netmask?: string): string {
  const trimmed = addr.trim();
  if (trimmed.includes('/')) return trimmed;
  const prefix = netmask ? netmaskToPrefix(netmask) : 24;
  return `${trimmed}/${prefix}`;
}

/**
 * Parses Cloud-Init `network-config` YAML (both Proxmox/ENI v1 and Netplan v2)
 * into Axonwall interface definitions and DNS settings.
 */
export function parseCloudInitNetworkConfig(
  networkYaml: string,
  physicalNics: string[] = []
): ParsedCloudInitNetworkConfig | null {
  try {
    if (networkYaml.length > 1024 * 1024) {
      throw new Error('Refusing cloud-init network YAML larger than 1 MiB.');
    }
    const raw = parseYaml(networkYaml, { maxAliasCount: 100 }) as any;
    if (!raw || typeof raw !== 'object') return null;

    const rawIfaces: Array<{
      origName: string;
      mode: 'dhcp' | 'static';
      ipv4Address?: string;
      ipv4Gateway?: string;
      mtu?: number;
    }> = [];
    const dnsServers: string[] = [];
    const skippedNameservers: string[] = [];
    let searchDomain: string | undefined;

    if (raw.version === 1 && Array.isArray(raw.config)) {
      for (const item of raw.config) {
        if (!item || typeof item !== 'object') continue;
        if (item.type === 'physical' && typeof item.name === 'string') {
          let mode: 'dhcp' | 'static' = 'dhcp';
          let ipv4Address: string | undefined;
          let ipv4Gateway: string | undefined;
          if (Array.isArray(item.subnets)) {
            for (const sub of item.subnets) {
              if (!sub || typeof sub !== 'object') continue;
              const stype = String(sub.type || '').toLowerCase();
              if (stype === 'static' || stype === 'static4') {
                if (typeof sub.address === 'string' && !sub.address.includes(':')) {
                  mode = 'static';
                  ipv4Address = normalizeCidrAddress(sub.address, typeof sub.netmask === 'string' ? sub.netmask : undefined);
                  if (typeof sub.gateway === 'string' && sub.gateway.trim()) {
                    ipv4Gateway = sub.gateway.trim();
                  }
                }
              } else if (stype === 'dhcp' || stype === 'dhcp4') {
                if (!ipv4Address) mode = 'dhcp';
              }
              if (Array.isArray(sub.dns_nameservers)) {
                for (const d of sub.dns_nameservers) {
                  // F-07: accept valid IPv6 nameservers too — the old
                  // `!d.includes(':')` filter silently dropped every
                  // v6 resolver, leaving v6-only DNS imports with no
                  // DNS at all. Invalid entries are skipped + warned.
                  if (typeof d === 'string' && d.trim()) {
                    const v = d.trim();
                    if (isValidIPv4(v) || isValidIPv6(v)) dnsServers.push(v);
                    else skippedNameservers.push(v);
                  }
                }
              }
              if (Array.isArray(sub.dns_search) && sub.dns_search[0]) {
                searchDomain = String(sub.dns_search[0]).trim();
              }
            }
          }
          rawIfaces.push({
            origName: item.name.trim(),
            mode,
            ipv4Address,
            ipv4Gateway,
            mtu: typeof item.mtu === 'number' && item.mtu >= 576 ? item.mtu : 1500,
          });
        } else if (item.type === 'nameserver') {
          const addrs = Array.isArray(item.address) ? item.address : item.address ? [item.address] : [];
          for (const d of addrs) {
            // F-07: see above — accept valid IPv6 nameservers.
            if (typeof d === 'string' && d.trim()) {
              const v = d.trim();
              if (isValidIPv4(v) || isValidIPv6(v)) dnsServers.push(v);
              else skippedNameservers.push(v);
            }
          }
          const srch = Array.isArray(item.search) ? item.search : item.search ? [item.search] : [];
          if (srch[0] && typeof srch[0] === 'string') {
            searchDomain = srch[0].trim();
          }
        }
      }
    } else if (raw.ethernets && typeof raw.ethernets === 'object') {
      for (const [ifName, spec] of Object.entries<any>(raw.ethernets)) {
        if (!spec || typeof spec !== 'object') continue;
        let mode: 'dhcp' | 'static' = spec.dhcp4 === true ? 'dhcp' : 'dhcp';
        let ipv4Address: string | undefined;
        let ipv4Gateway: string | undefined;

        if (Array.isArray(spec.addresses)) {
          const v4 = spec.addresses.find((a: any) => typeof a === 'string' && !a.includes(':'));
          if (v4) {
            mode = 'static';
            ipv4Address = normalizeCidrAddress(v4);
          }
        }
        if (typeof spec.gateway4 === 'string' && spec.gateway4.trim()) {
          ipv4Gateway = spec.gateway4.trim();
        } else if (Array.isArray(spec.routes)) {
          for (const r of spec.routes) {
            if (r && (r.to === 'default' || r.to === '0.0.0.0/0') && typeof r.via === 'string') {
              ipv4Gateway = r.via.trim();
              break;
            }
          }
        }
        if (spec.nameservers && typeof spec.nameservers === 'object') {
          if (Array.isArray(spec.nameservers.addresses)) {
            for (const d of spec.nameservers.addresses) {
              // F-07: see above — accept valid IPv6 nameservers.
              if (typeof d === 'string' && d.trim()) {
                const v = d.trim();
                if (isValidIPv4(v) || isValidIPv6(v)) dnsServers.push(v);
                else skippedNameservers.push(v);
              }
            }
          }
          if (Array.isArray(spec.nameservers.search) && spec.nameservers.search[0]) {
            searchDomain = String(spec.nameservers.search[0]).trim();
          }
        }
        rawIfaces.push({
          origName: ifName.trim(),
          mode,
          ipv4Address,
          ipv4Gateway,
          mtu: typeof spec.mtu === 'number' && spec.mtu >= 576 ? spec.mtu : 1500,
        });
      }
    }

    if (rawIfaces.length === 0 && dnsServers.length === 0) return null;

    // Bughunt 2026-12-21 F-04: WAN/LAN used to be assigned purely by
    // file order (first interface = WAN), so a netplan/ENI file
    // listing LAN first swapped the roles — WAN policy, NAT and
    // anti-lockout applied to the wrong physical interface. Infer WAN
    // from the default gateway instead: the interface carrying one is
    // the uplink. DHCP interfaces carry no gateway in the YAML (it
    // arrives via DHCP), so when no interface declares a gateway the
    // positional guess is kept — but flagged in warnings so the
    // operator can confirm it.
    const warnings: string[] = [];
    const gatewayIdxs = rawIfaces
      .map((ri, idx) => (ri.ipv4Gateway ? idx : -1))
      .filter((idx) => idx >= 0);
    let wanIdx = 0;
    if (gatewayIdxs.length === 1) {
      wanIdx = gatewayIdxs[0]!;
    } else if (gatewayIdxs.length > 1) {
      wanIdx = gatewayIdxs[0]!;
      warnings.push(
        `Multiple interfaces declare a default gateway (${gatewayIdxs.map((i) => rawIfaces[i]!.origName).join(', ')}); treating ${rawIfaces[wanIdx]!.origName} as WAN — confirm the roles before applying.`,
      );
    } else {
      warnings.push(
        'No interface declares a default gateway; WAN was guessed positionally as the first interface — confirm the WAN/LAN roles before applying.',
      );
    }
    if (skippedNameservers.length > 0) {
      warnings.push(
        `Skipped ${skippedNameservers.length} invalid nameserver entr${skippedNameservers.length === 1 ? 'y' : 'ies'}: ${skippedNameservers.join(', ')}`,
      );
    }
    let nonWanCount = 0;
    const interfaces = rawIfaces.map((ri, idx) => {
      let device = ri.origName;
      if (physicalNics.length > 0 && !physicalNics.includes(device)) {
        const ethMatch = /^eth(\d+)$/i.exec(device) || /^net(\d+)$/i.exec(device);
        const mappedIdx = ethMatch ? Number(ethMatch[1]) : idx;
        if (physicalNics[mappedIdx]) {
          device = physicalNics[mappedIdx]!;
        }
      }
      const isWan = idx === wanIdx;
      const name = isWan ? 'wan' : nonWanCount === 0 ? 'lan' : `opt${nonWanCount}`;
      if (!isWan) nonWanCount += 1;
      const role: 'wan' | 'lan' = isWan ? 'wan' : 'lan';
      return {
        name,
        role,
        device,
        type: ri.mode,
        ...(ri.mode === 'static' && ri.ipv4Address ? { ipv4Address: ri.ipv4Address } : {}),
        ...(ri.mode === 'static' && ri.ipv4Gateway ? { ipv4Gateway: ri.ipv4Gateway } : {}),
        dhcpServer: false,
        enabled: true,
        mtu: ri.mtu || 1500,
        description: isWan ? 'WAN Uplink (Cloud-Init)' : `${name.toUpperCase()} Network (Cloud-Init)`,
      };
    });

    return {
      interfaces,
      dnsServers: Array.from(new Set(dnsServers)),
      searchDomain,
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * Serializes arbitrary data to YAML.
 */
export function serializeYaml(value: unknown): string {
  return stringifyYaml(value, { indent: 2, lineWidth: 120 });
}

/**
 * Serializes a FullCloudInit configuration into standard #cloud-config YAML.
 */
export function serializeCloudInitYaml(config: FullCloudInit): string {
  const validated = FullCloudInitSchema.parse(config);
  const body = stringifyYaml(validated, { indent: 2, lineWidth: 120 });
  return `#cloud-config\n${body}`;
}

// ==============================================================================
// 5. Live System Introspection & Cloud-Init Exporter
// ==============================================================================

export interface LsblkBlockDevice {
  name: string;
  size?: number | string;
  type?: string;
  fstype?: string | null;
  label?: string | null;
  mountpoint?: string | null;
  mountpoints?: Array<string | null>;
  pkname?: string | null;
  children?: LsblkBlockDevice[];
}

export interface CloudInitExportOptions {
  /** Redact passwords, private keys, PSKs, and tokens (default: true) */
  redactSecrets?: boolean;
  /** Strip node-unique WAN IPs/keys and append -clone to hostname for golden templates (default: false) */
  templateMode?: boolean;
  /** Include storage partitioning topology under axonwall.storage (default: true) */
  includeStorage?: boolean;
  /** Include OS / admin users and SSH authorized keys (default: true) */
  includeUsers?: boolean;
  /** Include OS packages for enabled plugins and guest agents (default: true) */
  includePackages?: boolean;
  /** Override exported hostname */
  hostnameOverride?: string;
}

export interface HostIntrospectionData {
  desiredState: DesiredState;
  edition?: 'axonwall' | 'minimal' | 'vault' | 'k3s-storage' | 'beaver';
  hostname?: string;
  fqdn?: string;
  timezone?: string;
  storage?: CloudInitStorage;
  adminUsername?: string;
  adminPassword?: string;
  adminPasswordHash?: string;
  ztp?: {
    enabled: boolean;
    controllerUrl?: string;
    enrollmentToken?: string;
  };
  osUsers?: Array<{
    name: string;
    gecos?: string;
    sudo?: string;
    shell?: string;
    lockPasswd?: boolean;
    sshAuthorizedKeys?: string[];
  }>;
  extraPackages?: string[];
}

export const REDACTED_SECRET_PLACEHOLDER = 'CHANGE_ME_ON_DEPLOY';
export const REDACTED_KEY32_PLACEHOLDER = 'CHANGE_ME_ON_DEPLOY_SECRET_KEY_000000000';

export function isValidOpenSshPubKey(key: string): boolean {
  return OPENSSH_PUBKEY.test(key.trim());
}

export function sanitizeRfc1123Hostname(raw: string | undefined, fallback = 'axonwall-fw'): string {
  if (!raw) return fallback;
  const short = raw.trim().split('.')[0] || '';
  const cleaned = short
    .replace(/[^a-zA-Z0-9-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63)
    .replace(/-+$/g, '');
  if (!cleaned || !RFC1123_HOSTNAME.test(cleaned)) {
    return fallback;
  }
  return cleaned;
}

function normalizeFilesystem(fsType: string | null | undefined): FilesystemType {
  if (fsType === 'xfs' || fsType === 'btrfs' || fsType === 'ext4') {
    return fsType;
  }
  return 'ext4';
}

function bytesToGb(bytes: number | string | undefined, minGb: number, defaultGb: number): number {
  const num = typeof bytes === 'string' ? Number(bytes) : bytes;
  if (!num || !Number.isFinite(num) || num <= 0) return defaultGb;
  const gb = Math.round(num / (1024 * 1024 * 1024));
  return Math.max(minGb, gb);
}

function bytesToMb(bytes: number | string | undefined, minMb: number, maxMb: number, defaultMb: number): number {
  const num = typeof bytes === 'string' ? Number(bytes) : bytes;
  if (!num || !Number.isFinite(num) || num <= 0) return defaultMb;
  const mb = Math.round(num / (1024 * 1024));
  return Math.min(maxMb, Math.max(minMb, mb));
}

/**
 * Parses `lsblk -J -b -o NAME,SIZE,TYPE,FSTYPE,LABEL,MOUNTPOINT,PKNAME` output
 * from a running Axonwall host into a validated CloudInitStorage configuration.
 */
export function parseStorageFromLsblk(
  lsblkInput: string | { blockdevices?: LsblkBlockDevice[] },
  extra?: {
    zramEnabled?: boolean;
    zfsPools?: Array<{
      name: string;
      datasets?: Array<{ name: string; mountpoint?: string; compression?: string }>;
    }>;
  }
): CloudInitStorage {
  let parsed: { blockdevices?: LsblkBlockDevice[] } = {};
  try {
    parsed = typeof lsblkInput === 'string' ? JSON.parse(lsblkInput) : lsblkInput;
  } catch {
    parsed = {};
  }

  const topDevices = Array.isArray(parsed.blockdevices) ? parsed.blockdevices : [];
  const allNodes: Array<{ node: LsblkBlockDevice; rootDisk?: string }> = [];

  function walk(nodes: LsblkBlockDevice[], currentRootDisk?: string) {
    for (const n of nodes) {
      const diskName = n.type === 'disk' ? `/dev/${n.name}` : currentRootDisk;
      allNodes.push({ node: n, rootDisk: diskName });
      if (Array.isArray(n.children)) {
        walk(n.children, diskName);
      }
    }
  }
  walk(topDevices);

  const systemDisks = new Set<string>();
  let raidEnabled = false;
  let luksEnabled = false;
  let efiSizeMb = 512;
  let slotA: { size_gb: number; filesystem: FilesystemType } | undefined;
  let slotB: { size_gb: number; filesystem: FilesystemType } | undefined;
  let rootFallback: { size_gb: number; filesystem: FilesystemType } | undefined;
  let swapSizeGb = 0;
  let zramDetected = Boolean(extra?.zramEnabled);
  let dataPart: { size_gb: number; allocate_remaining: boolean; filesystem: FilesystemType } | undefined;
  let logsPart: { enabled: boolean; size_gb: number; filesystem: FilesystemType; mountpoint: string } | undefined;
  const customMounts: Array<{
    name: string;
    disk?: string;
    size_gb: number;
    filesystem: FilesystemType;
    mountpoint: string;
  }> = [];

  for (const { node, rootDisk } of allNodes) {
    const label = (node.label || '').trim();
    const fstype = (node.fstype || '').trim();
    const mps: string[] = [];
    if (node.mountpoint) mps.push(node.mountpoint);
    if (Array.isArray(node.mountpoints)) {
      for (const m of node.mountpoints) {
        if (m && !mps.includes(m)) mps.push(m);
      }
    }
    const primaryMp = mps[0] || '';

    if (node.type === 'raid1') {
      raidEnabled = true;
    }
    if (node.type === 'crypt' || fstype === 'crypto_LUKS') {
      luksEnabled = true;
    }
    if (node.name?.startsWith('zram')) {
      zramDetected = true;
      continue;
    }

    const isSystemPart =
      label === 'axon_root_a' ||
      label === 'axon_root_b' ||
      label === 'axon_data' ||
      label === 'axon_logs' ||
      primaryMp === '/' ||
      primaryMp === '/boot/efi' ||
      primaryMp === '/var/lib/eluvixos';

    if (isSystemPart && rootDisk) {
      systemDisks.add(rootDisk);
    }

    if (primaryMp === '/boot/efi' || (fstype === 'vfat' && label.toLowerCase().includes('efi'))) {
      efiSizeMb = bytesToMb(node.size, 128, 4096, 512);
    } else if (label === 'axon_root_a') {
      slotA = {
        size_gb: bytesToGb(node.size, 4, 16),
        filesystem: normalizeFilesystem(fstype),
      };
    } else if (label === 'axon_root_b') {
      slotB = {
        size_gb: bytesToGb(node.size, 4, 16),
        filesystem: normalizeFilesystem(fstype),
      };
    } else if (primaryMp === '/' && !slotA) {
      rootFallback = {
        size_gb: bytesToGb(node.size, 4, 16),
        filesystem: normalizeFilesystem(fstype),
      };
    } else if (fstype === 'swap' || primaryMp === '[SWAP]') {
      swapSizeGb = Math.max(swapSizeGb, bytesToGb(node.size, 1, 2));
    } else if (label === 'axon_data' || primaryMp === '/var/lib/eluvixos') {
      dataPart = {
        size_gb: bytesToGb(node.size, 2, 16),
        allocate_remaining: true,
        filesystem: normalizeFilesystem(fstype),
      };
    } else if (label === 'axon_logs' || primaryMp === '/var/log') {
      logsPart = {
        enabled: true,
        size_gb: bytesToGb(node.size, 2, 10),
        filesystem: normalizeFilesystem(fstype || 'xfs'),
        mountpoint: primaryMp || '/var/log',
      };
    } else if (
      node.type === 'part' &&
      primaryMp &&
      primaryMp.startsWith('/') &&
      !['/boot', '/boot/efi', '/', '/var/lib/eluvixos', '/var/log', '/mnt/standby-slot'].includes(primaryMp) &&
      !primaryMp.startsWith('/run/') &&
      !primaryMp.startsWith('/sys/') &&
      !primaryMp.startsWith('/proc/') &&
      !primaryMp.startsWith('/dev/')
    ) {
      customMounts.push({
        name: label || node.name || `mount_${customMounts.length + 1}`,
        disk: rootDisk,
        size_gb: bytesToGb(node.size, 1, 10),
        filesystem: normalizeFilesystem(fstype),
        mountpoint: primaryMp,
      });
    }
  }

  if (systemDisks.size === 0) {
    const firstDisk = topDevices.find(
      (d) => d.type === 'disk' && !d.name.startsWith('zram') && !d.name.startsWith('loop')
    );
    systemDisks.add(firstDisk ? `/dev/${firstDisk.name}` : '/dev/sda');
  }

  const finalSlotA = slotA || rootFallback || { size_gb: 16, filesystem: 'ext4' as const };
  const hasDualSlots = Boolean(slotA && slotB);
  const finalSlotB = slotB || { size_gb: finalSlotA.size_gb, filesystem: finalSlotA.filesystem };

  let layoutMode: 'standard_ab' | 'compact_ab' | 'single_root' | 'custom' = 'standard_ab';
  if (customMounts.length > 0 || logsPart?.enabled) {
    layoutMode = 'custom';
  } else if (!hasDualSlots && rootFallback && !slotB) {
    layoutMode = 'single_root';
  } else if (finalSlotA.size_gb <= 8) {
    layoutMode = 'compact_ab';
  } else {
    layoutMode = 'standard_ab';
  }

  const zfsPool = extra?.zfsPools?.[0];

  return CloudInitStorageSchema.parse({
    layout_mode: layoutMode,
    target_disks: Array.from(systemDisks),
    system_raid: {
      enabled: raidEnabled || systemDisks.size >= 2,
      level: 'raid1',
    },
    encryption: {
      enabled: luksEnabled,
      tpm2_auto_unlock: false,
      cipher: 'aes-xts-plain64',
      key_size: 512,
    },
    partitions: {
      efi_size_mb: efiSizeMb,
      slot_a: finalSlotA,
      slot_b: finalSlotB,
      swap: {
        size_gb: swapSizeGb,
        zram_enabled: zramDetected,
      },
      data: dataPart || {
        allocate_remaining: true,
        filesystem: 'ext4',
      },
      logs: logsPart || {
        enabled: false,
        size_gb: 10,
        filesystem: 'xfs',
        mountpoint: '/var/log',
      },
      custom_mounts: customMounts,
    },
    zfs: zfsPool
      ? {
          enabled: true,
          pool_name: zfsPool.name || 'tank',
          allocate_system_disk_remainder: true,
          system_disk_size_gb: 0,
          extra_disks: [],
          topology: 'auto',
          datasets: (zfsPool.datasets || []).map((ds) => ({
            name: ds.name,
            mountpoint: ds.mountpoint,
            compression: ds.compression || 'lz4',
          })),
        }
      : undefined,
  });
}

const NON_SECRET_KEYS = new Set([
  'publicKey',
  'wgPeerPublicKey',
  'gpgKeyId',
  'keyOut',
  'keyFormat',
  'keyLocation',
  'authMethod',
  'redactionStyle',
  'bpfTokenProfileId',
  'v3AuthUser',
  'v3AuthAlgo',
  'v3AuthLevel',
  'v3CryptoAlgo',
  'lastShippedKey',
  // NOTE: 'accessKey' is deliberately NOT here: S3 / threat-harvester
  // access keys are credentials and must redact (hunt #2 S5-4).
]);

const RECURSIVE_SECRET_KEY_PATTERN =
  /(?:password|passphrase|secret|token|salt|apiKey|accessKey|presharedKey|privateKey|keyPem|encryptionKey|hmacKey|secretKey|mtlsKey|serverKey|signingKey|tlsKey|authPass|privPass|cryptoPass|community|credential|psk|key|pem)(?:Base64)?$/i;

function isSecretKeyName(key: string): boolean {
  if (NON_SECRET_KEYS.has(key)) return false;
  if (
    key.endsWith('Path') ||
    key.endsWith('Url') ||
    key.endsWith('Sha256') ||
    key.endsWith('Enabled') ||
    key.endsWith('Format') ||
    key.endsWith('Location') ||
    key.endsWith('Id')
  ) {
    return false;
  }
  return RECURSIVE_SECRET_KEY_PATTERN.test(key);
}

const SENSITIVE_QUERY_PARAM_RE =
  /^(?:token|secret|pass|passwd|password|pwd|key|apikey|api_key|auth|access_token|refresh_token|sig|signature|x-amz-signature|x-amz-credential|x-amz-security-token|code|bearer|sas)$/i;

function isUrlOrEndpointKey(key: string): boolean {
  if (NON_SECRET_KEYS.has(key)) return false;
  return (
    key.endsWith('Url') ||
    key.endsWith('URL') ||
    key.endsWith('Uri') ||
    key.endsWith('URI') ||
    key.endsWith('Endpoint') ||
    key === 'endpoint' ||
    key === 'url'
  );
}

function redactUrlCredentials(raw: string, key: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === REDACTED_SECRET_PLACEHOLDER) return raw;

  // Mask URI userinfo (`scheme://user:pass@host`) including multi-endpoint DSNs
  let out = raw.replace(
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@?#\s,]+)(@)/g,
    `$1${REDACTED_SECRET_PLACEHOLDER}$3`,
  );

  const isWebhookOrCustomUpdate = key === 'webhookUrl' || key === 'customUpdateUrl';

  try {
    const parsed = new URL(out);
    if (parsed.username || parsed.password) {
      parsed.username = REDACTED_SECRET_PLACEHOLDER;
      if (parsed.password) parsed.password = REDACTED_SECRET_PLACEHOLDER;
    }
    if (parsed.search) {
      const nextParams = new URLSearchParams();
      for (const [pk, pv] of parsed.searchParams.entries()) {
        if (isWebhookOrCustomUpdate || SENSITIVE_QUERY_PARAM_RE.test(pk)) {
          nextParams.append(pk, pv ? REDACTED_SECRET_PLACEHOLDER : '');
        } else {
          nextParams.append(pk, pv);
        }
      }
      parsed.search = nextParams.toString();
    }
    if (key === 'webhookUrl') {
      // Slack (/services/T.../B.../secret), Discord (/webhooks/id/secret), Teams/generic webhook paths
      parsed.pathname = parsed.pathname.replace(
        /(\/(?:services|webhooks?|hooks)\/).+$/i,
        `$1${REDACTED_SECRET_PLACEHOLDER}`,
      );
    }
    out = parsed.toString();
  } catch {
    // Fallback regex redaction for non-standard DSNs or templates (e.g. ?token=%t)
    out = out.replace(/([?&])([^=&#]+)=([^&#]*)/g, (m, sep, pk, pv) => {
      if (isWebhookOrCustomUpdate || SENSITIVE_QUERY_PARAM_RE.test(pk)) {
        return `${sep}${pk}=${pv ? REDACTED_SECRET_PLACEHOLDER : ''}`;
      }
      return m;
    });
  }

  return out;
}

const PEM_PRIVATE_KEY_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/;

function redactSecretFieldsRecursively(
  node: unknown,
  seen = new Set<object>(),
  parentKey?: string,
): void {
  if (!node || typeof node !== 'object') return;
  if (seen.has(node)) return;
  seen.add(node);

  if (Array.isArray(node)) {
    // String arrays under a secret-named key are secrets too; the parent
    // key name must not be lost when descending into the array.
    const parentIsSecret = parentKey !== undefined && isSecretKeyName(parentKey);
    for (let i = 0; i < node.length; i++) {
      const item = node[i];
      if (typeof item === 'string') {
        if (
          item.length > 0 &&
          item !== REDACTED_SECRET_PLACEHOLDER &&
          item !== REDACTED_KEY32_PLACEHOLDER &&
          (parentIsSecret || PEM_PRIVATE_KEY_RE.test(item))
        ) {
          node[i] = REDACTED_SECRET_PLACEHOLDER;
        }
      } else {
        redactSecretFieldsRecursively(item, seen, parentKey);
      }
    }
    return;
  }

  const record = node as Record<string, unknown>;
  for (const [key, val] of Object.entries(record)) {
    if (typeof val === 'string') {
      if (
        val.length > 0 &&
        val !== REDACTED_SECRET_PLACEHOLDER &&
        val !== REDACTED_KEY32_PLACEHOLDER &&
        // Value-based catch: a PEM private key redacts under ANY key name
        // (e.g. ImportedTlsCertificate.keyPem, plugin config records).
        (isSecretKeyName(key) || PEM_PRIVATE_KEY_RE.test(val))
      ) {
        record[key] = REDACTED_SECRET_PLACEHOLDER;
      } else if (val.length > 0 && isUrlOrEndpointKey(key)) {
        record[key] = redactUrlCredentials(val, key);
      }
    } else if (val && typeof val === 'object') {
      redactSecretFieldsRecursively(val, seen, key);
    }
  }
}

/**
 * Deep-clones DesiredState and optionally redacts secrets and/or applies template transformations.
 */
export function prepareDesiredStateForCloudInit(
  state: DesiredState,
  options: CloudInitExportOptions = {}
): Partial<DesiredState> {
  const redact = options.redactSecrets !== false;
  const templateMode = Boolean(options.templateMode);
  const cloned: DesiredState = structuredClone(state);

  if (redact) {
    if (cloned.wireguard) {
      if (cloned.wireguard.privateKey) {
        cloned.wireguard.privateKey = REDACTED_KEY32_PLACEHOLDER;
      }
      if (Array.isArray(cloned.wireguard.peers)) {
        for (const peer of cloned.wireguard.peers) {
          if (peer.presharedKey) {
            peer.presharedKey = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
    }
    if (cloned.ipsec && Array.isArray(cloned.ipsec.tunnels)) {
      for (const tunnel of cloned.ipsec.tunnels) {
        if (tunnel.presharedKey) {
          tunnel.presharedKey = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.openvpn && Array.isArray(cloned.openvpn.servers)) {
      for (const srv of cloned.openvpn.servers) {
        if (srv.serverKey) {
          srv.serverKey = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.frr?.bgp && Array.isArray(cloned.frr.bgp.neighbors)) {
      for (const neighbor of cloned.frr.bgp.neighbors) {
        if (neighbor.password) {
          neighbor.password = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (Array.isArray(cloned.virtualIps)) {
      for (const vip of cloned.virtualIps) {
        if (vip.password) {
          vip.password = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.acme) {
      if (Array.isArray(cloned.acme.accounts)) {
        for (const acct of cloned.acme.accounts) {
          if (acct.eabHmacKey) {
            acct.eabHmacKey = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
      if (Array.isArray(cloned.acme.internalCAs)) {
        for (const ca of cloned.acme.internalCAs) {
          if (ca.privateKeyBase64) {
            ca.privateKeyBase64 = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
    }
    if (cloned.crowdsec?.apiKey) {
      cloned.crowdsec.apiKey = REDACTED_SECRET_PLACEHOLDER;
    }
    if (cloned.sso?.clientSecret) {
      cloned.sso.clientSecret = REDACTED_SECRET_PLACEHOLDER;
    }
    if (cloned.ha) {
      if (cloned.ha.mtlsKey) {
        cloned.ha.mtlsKey = REDACTED_SECRET_PLACEHOLDER;
      }
      if (Array.isArray(cloned.ha.vrrpInstances)) {
        for (const vi of cloned.ha.vrrpInstances) {
          if (vi.authPassword) {
            vi.authPassword = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
      if (cloned.ha.sqliteSync) {
        if (cloned.ha.sqliteSync.authToken) {
          cloned.ha.sqliteSync.authToken = REDACTED_SECRET_PLACEHOLDER;
        }
        if (cloned.ha.sqliteSync.litestreamAccessKeyId) {
          cloned.ha.sqliteSync.litestreamAccessKeyId = REDACTED_SECRET_PLACEHOLDER;
        }
        if (cloned.ha.sqliteSync.litestreamSecretAccessKey) {
          cloned.ha.sqliteSync.litestreamSecretAccessKey = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.observability) {
      if (cloned.observability.clickhouse?.password) {
        cloned.observability.clickhouse.password = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.observability.victoriaMetrics?.bearerToken) {
        cloned.observability.victoriaMetrics.bearerToken = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.observability.victoriaLogs?.bearerToken) {
        cloned.observability.victoriaLogs.bearerToken = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.observability.offload) {
        if (cloned.observability.offload.ingestToken) {
          cloned.observability.offload.ingestToken = REDACTED_SECRET_PLACEHOLDER;
        }
        if (cloned.observability.offload.metrics?.scrapeToken) {
          cloned.observability.offload.metrics.scrapeToken = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.freeradius && Array.isArray(cloned.freeradius.clients)) {
      for (const client of cloned.freeradius.clients) {
        if (client.secret) {
          client.secret = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.ai?.providers) {
      for (const p of Object.values(cloned.ai.providers) as Array<{ apiKey?: string }>) {
        if (p && p.apiKey) {
          p.apiKey = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.fleet && Array.isArray(cloned.fleet.nodes)) {
      for (const node of cloned.fleet.nodes) {
        if (node.ztpToken) {
          node.ztpToken = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.nas) {
      if (Array.isArray(cloned.nas.iscsiTargets)) {
        for (const tgt of cloned.nas.iscsiTargets) {
          if (tgt.chapSecret) {
            tgt.chapSecret = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
      if (cloned.nas.s3?.secretKey) {
        cloned.nas.s3.secretKey = REDACTED_SECRET_PLACEHOLDER;
      }
    }
    if (cloned.snmp) {
      if (cloned.snmp.community) {
        cloned.snmp.community = REDACTED_SECRET_PLACEHOLDER;
      }
      if (Array.isArray(cloned.snmp.v3Users)) {
        for (const u of cloned.snmp.v3Users) {
          if (u.authPassword) {
            u.authPassword = REDACTED_SECRET_PLACEHOLDER;
          }
          if (u.privPassword) {
            u.privPassword = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
    }
    if (cloned.virt) {
      if (Array.isArray(cloned.virt.vms)) {
        for (const vm of cloned.virt.vms) {
          if (vm.cloudInit?.password) {
            vm.cloudInit.password = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
      if (Array.isArray(cloned.virt.backupJobs)) {
        for (const job of cloned.virt.backupJobs) {
          if (job.encryptionKey) {
            job.encryptionKey = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
    }
    if (cloned.ddns && Array.isArray(cloned.ddns.entries)) {
      for (const entry of cloned.ddns.entries) {
        if (entry.apiToken) {
          entry.apiToken = REDACTED_SECRET_PLACEHOLDER;
        }
        if (entry.apiSecret) {
          entry.apiSecret = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.threatHarvester) {
      if (cloned.threatHarvester.anonymizationSalt) {
        cloned.threatHarvester.anonymizationSalt = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.threatHarvester.teacherLlm?.apiKey) {
        cloned.threatHarvester.teacherLlm.apiKey = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.threatHarvester.fleetShipper) {
        if (cloned.threatHarvester.fleetShipper.accessKey) {
          cloned.threatHarvester.fleetShipper.accessKey = REDACTED_SECRET_PLACEHOLDER;
        }
        if (cloned.threatHarvester.fleetShipper.secretKey) {
          cloned.threatHarvester.fleetShipper.secretKey = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.captivePortal) {
      if ((cloned.captivePortal as any).radiusSecret) {
        (cloned.captivePortal as any).radiusSecret = REDACTED_SECRET_PLACEHOLDER;
      }
      if (Array.isArray(cloned.captivePortal.zones)) {
        for (const zone of cloned.captivePortal.zones as Array<{ radiusSecret?: string }>) {
          if (zone.radiusSecret) {
            zone.radiusSecret = REDACTED_SECRET_PLACEHOLDER;
          }
        }
      }
    }
    if (cloned.netflow) {
      if (cloned.netflow.storage?.clickhouse?.password) {
        cloned.netflow.storage.clickhouse.password = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.netflow.selfExport?.metadataSync?.apiToken) {
        cloned.netflow.selfExport.metadataSync.apiToken = REDACTED_SECRET_PLACEHOLDER;
      }
    }
    if (cloned.netbox) {
      if (cloned.netbox.superuserPassword) {
        cloned.netbox.superuserPassword = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.netbox.apiToken) {
        cloned.netbox.apiToken = REDACTED_SECRET_PLACEHOLDER;
      }
    }
    if (cloned.librenms) {
      if (cloned.librenms.adminPassword) {
        cloned.librenms.adminPassword = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.librenms.apiToken) {
        cloned.librenms.apiToken = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.librenms.webhookSecret) {
        cloned.librenms.webhookSecret = REDACTED_SECRET_PLACEHOLDER;
      }
      if (cloned.librenms.snmpDefaults) {
        if (cloned.librenms.snmpDefaults.v3AuthPass) {
          cloned.librenms.snmpDefaults.v3AuthPass = REDACTED_SECRET_PLACEHOLDER;
        }
        if (cloned.librenms.snmpDefaults.v3CryptoPass) {
          cloned.librenms.snmpDefaults.v3CryptoPass = REDACTED_SECRET_PLACEHOLDER;
        }
        if (cloned.librenms.snmpDefaults.community) {
          cloned.librenms.snmpDefaults.community = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }
    if (cloned.k3s?.externalDatastoreEndpoint) {
      cloned.k3s.externalDatastoreEndpoint = REDACTED_SECRET_PLACEHOLDER;
    }
    if (cloned.topology && Array.isArray(cloned.topology.peers)) {
      for (const peer of cloned.topology.peers) {
        if (peer.apiToken) {
          peer.apiToken = REDACTED_SECRET_PLACEHOLDER;
        }
      }
    }

    // Recursive defense-in-depth safety pass over all remaining secret-like string fields
    redactSecretFieldsRecursively(cloned);
  }

  if (templateMode) {
    const baseHost = sanitizeRfc1123Hostname(
      options.hostnameOverride || cloned.system?.hostname || 'axonwall-fw'
    );
    const templateHostname = options.hostnameOverride
      ? baseHost
      : sanitizeRfc1123Hostname(`${baseHost.slice(0, 56)}-clone`);
    if (cloned.system) {
      cloned.system.hostname = templateHostname;
    }
    // Convert WAN static interfaces to DHCP in template mode to avoid immediate duplicate IP collision on boot
    if (Array.isArray(cloned.interfaces)) {
      for (const iface of cloned.interfaces) {
        if (inferInterfaceRole(iface) === 'wan' && iface.type === 'static') {
          iface.type = 'dhcp';
          delete iface.ipv4Address;
          delete iface.ipv4Gateway;
        }
        // Clear hardware MAC pinning when cloning to new virtual/physical NICs
        if (iface.macAddress) {
          delete iface.macAddress;
        }
      }
    }
  } else if (options.hostnameOverride && cloned.system) {
    cloned.system.hostname = sanitizeRfc1123Hostname(options.hostnameOverride);
  }

  return cloned;
}

/**
 * Enables any curated starter packs declared under `axonwall.starter_packs` on DesiredState.
 */
export function applyCloudInitStarterPacks(state: DesiredState, starterPacks?: string[]): DesiredState {
  let next = state;
  for (const rawPackId of starterPacks || []) {
    const packId = rawPackId.trim();
    if (!packId || !findStarterPackById(packId)) continue;
    next = enableStarterPack(packId, next).state;
  }
  return next;
}

/**
 * Infers required OS packages from enabled plugins and services in DesiredState.
 */
export function inferCloudInitPackages(state: DesiredState, extraPackages: string[] = []): string[] {
  const pkgs = new Set<string>(['qemu-guest-agent', 'cloud-guest-utils', ...extraPackages]);

  for (const plugin of BUILTIN_PLUGINS) {
    if (isPluginEnabled(plugin.id, state) && plugin.packages?.debian) {
      for (const pkg of plugin.packages.debian) {
        pkgs.add(pkg);
      }
    }
  }

  const enabledPluginIds = new Set(
    (state.plugins || []).filter((p) => p.enabled !== false).map((p) => p.id)
  );

  if (state.frr?.enabled || state.frr?.bgp?.enabled || state.frr?.ospf?.enabled || enabledPluginIds.has('frr')) {
    pkgs.add('frr');
  }
  if (state.suricata?.enabled || enabledPluginIds.has('suricata')) {
    pkgs.add('suricata');
  }
  if (state.wireguard?.enabled || enabledPluginIds.has('wireguard')) {
    pkgs.add('wireguard-tools');
  }
  if (state.ipsec?.enabled || (Array.isArray(state.ipsec?.tunnels) && state.ipsec.tunnels.some((t) => t.enabled))) {
    pkgs.add('strongswan');
    pkgs.add('strongswan-swanctl');
  }
  if (state.ups?.enabled || enabledPluginIds.has('nut-ups')) {
    pkgs.add('nut');
    pkgs.add('nut-client');
    pkgs.add('nut-server');
  }
  if (state.haproxy?.enabled || enabledPluginIds.has('haproxy')) {
    pkgs.add('haproxy');
  }
  if (state.freeradius?.enabled || enabledPluginIds.has('freeradius')) {
    pkgs.add('freeradius');
  }
  if (state.snmp?.enabled || enabledPluginIds.has('snmp')) {
    pkgs.add('snmpd');
  }
  if (state.sso?.enabled) {
    pkgs.add('sssd');
    pkgs.add('sssd-ldap');
  }

  return Array.from(pkgs);
}

/**
 * Builds a complete, schema-validated FullCloudInit object from a live Axonwall system's
 * introspected state, storage layout, users, and authentication settings.
 */
export function buildCloudInitFromSystem(
  data: HostIntrospectionData,
  options: CloudInitExportOptions = {}
): FullCloudInit {
  const redact = options.redactSecrets !== false;
  const templateMode = Boolean(options.templateMode);
  const includeStorage = options.includeStorage !== false;
  const includeUsers = options.includeUsers !== false;
  const includePackages = options.includePackages !== false;

  const preparedState = prepareDesiredStateForCloudInit(data.desiredState, options);
  const baseHost = sanitizeRfc1123Hostname(
    options.hostnameOverride ||
      data.hostname ||
      data.desiredState.system?.hostname ||
      'axonwall-fw'
  );
  const finalHostname =
    templateMode && !options.hostnameOverride
      ? sanitizeRfc1123Hostname(`${baseHost.slice(0, 56)}-clone`)
      : baseHost;

  const domain = data.desiredState.system?.domain || 'axonwall.local';
  const fqdn = data.fqdn && !templateMode && !options.hostnameOverride ? data.fqdn : `${finalHostname}.${domain}`;
  const timezone = data.timezone || data.desiredState.system?.timezone || 'UTC';

  // Assemble users list
  const usersMap = new Map<
    string,
    {
      name: string;
      gecos?: string;
      sudo?: string;
      shell: string;
      lock_passwd: boolean;
      ssh_authorized_keys: string[];
    }
  >();

  if (includeUsers) {
    for (const osUser of data.osUsers || []) {
      const name = osUser.name.trim();
      if (!LINUX_USERNAME.test(name)) continue;
      const validKeys = (osUser.sshAuthorizedKeys || [])
        .map((k) => k.trim())
        .filter((k) => isValidOpenSshPubKey(k));
      usersMap.set(name, {
        name,
        gecos: osUser.gecos || `${name} User`,
        sudo: osUser.sudo,
        shell:
          osUser.shell ||
          (data.edition === 'minimal' || !isPluginEnabled('cli-workstation', data.desiredState)
            ? '/bin/bash'
            : '/usr/bin/zsh'),
        lock_passwd: osUser.lockPasswd ?? false,
        ssh_authorized_keys: Array.from(new Set(validKeys)),
      });
    }
  }

  // Storage section
  let exportedStorage: CloudInitStorage | undefined;
  if (includeStorage && data.storage) {
    exportedStorage = structuredClone(data.storage);
    if (exportedStorage.encryption?.enabled) {
      exportedStorage.encryption.passphrase = redact
        ? REDACTED_SECRET_PLACEHOLDER
        : exportedStorage.encryption.passphrase || REDACTED_SECRET_PLACEHOLDER;
    }
  }

  // Auth section
  const adminUser =
    data.adminUsername && LINUX_USERNAME.test(data.adminUsername) ? data.adminUsername : 'admin';
  const authSection: CloudInitAuth = {
    admin_username: adminUser,
    admin_password: redact
      ? REDACTED_SECRET_PLACEHOLDER
      : data.adminPassword || REDACTED_SECRET_PLACEHOLDER,
    ...(redact || !data.adminPasswordHash ? {} : { admin_password_hash: data.adminPasswordHash }),
    ztp: data.ztp?.enabled
      ? {
          enabled: true,
          ...(data.ztp.controllerUrl ? { controller_url: data.ztp.controllerUrl } : {}),
          enrollment_token: redact
            ? REDACTED_SECRET_PLACEHOLDER
            : data.ztp.enrollmentToken || REDACTED_SECRET_PLACEHOLDER,
        }
      : { enabled: false },
  };

  const fullConfig: FullCloudInit = {
    hostname: finalHostname,
    fqdn,
    manage_etc_hosts: true,
    timezone,
    ...(includeUsers && usersMap.size > 0 ? { users: Array.from(usersMap.values()) } : {}),
    ...(includePackages ? { packages: inferCloudInitPackages(data.desiredState, data.extraPackages) } : {}),
    runcmd: ['/usr/local/bin/axonwall-firstboot'],
    axonwall: {
      ...(data.edition ? { edition: data.edition } : {}),
      ...(exportedStorage ? { storage: exportedStorage } : {}),
      auth: authSection,
      desired_state: preparedState,
    },
  };

  return FullCloudInitSchema.parse(fullConfig);
}

/**
 * Generates an annotated #cloud-config YAML document from a running Axonwall system.
 */
export function exportCloudInitYaml(
  data: HostIntrospectionData,
  options: CloudInitExportOptions = {}
): string {
  const config = buildCloudInitFromSystem(data, options);
  const body = stringifyYaml(config, { indent: 2, lineWidth: 120 });
  const modeLabel = options.templateMode ? 'Golden Fleet Template' : '1:1 Appliance Clone';
  const redactLabel = options.redactSecrets !== false ? 'REDACTED (Search for CHANGE_ME_ON_DEPLOY)' : 'UNREDACTED (Contains live secrets)';

  return [
    `#cloud-config`,
    `# ==============================================================================`,
    `# Axonwall Cloud-Init Appliance Replicator Specification`,
    `# Mode:    ${modeLabel}`,
    `# Secrets: ${redactLabel}`,
    `# Usage:`,
    `#   - ISO Installer: Provide on a FAT/ISO volume labeled 'cidata' or 'AXONCFG' as /user-data`,
    `#   - Proxmox / KVM: Attach NoCloud cidata.iso or pass via --cicustom`,
    `#   - CLI Reconcile: axonwallctl cloudinit <path-to-this-file.yaml>`,
    `# ==============================================================================`,
    body,
  ].join('\n');
}

/**
 * Generates NoCloud `meta-data` YAML content.
 */
export function generateCloudInitMetaData(instanceId?: string, localHostname?: string): string {
  const host = sanitizeRfc1123Hostname(localHostname, 'axonwall-fw');
  const id = instanceId || `axonwall-${host}-${Date.now().toString(36)}`;
  return stringifyYaml({
    'instance-id': id,
    'local-hostname': host,
  });
}

// ==============================================================================
// 6. Pure-TypeScript ISO9660 + Rock Ridge (`cidata`) Seed Image Builder
// ==============================================================================

function writeBothEndian16(buf: Uint8Array, offset: number, val: number) {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

function writeBothEndian32(buf: Uint8Array, offset: number, val: number) {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 16) & 0xff;
  buf[offset + 3] = (val >>> 24) & 0xff;
  buf[offset + 4] = (val >>> 24) & 0xff;
  buf[offset + 5] = (val >>> 16) & 0xff;
  buf[offset + 6] = (val >>> 8) & 0xff;
  buf[offset + 7] = val & 0xff;
}

function writeAsciiPadded(buf: Uint8Array, offset: number, str: string, len: number, padChar = 0x20) {
  for (let i = 0; i < len; i++) {
    buf[offset + i] = i < str.length ? str.charCodeAt(i) & 0x7f : padChar;
  }
}

function writeIsoDate7(buf: Uint8Array, offset: number, d = new Date()) {
  buf[offset] = d.getUTCFullYear() - 1900;
  buf[offset + 1] = d.getUTCMonth() + 1;
  buf[offset + 2] = d.getUTCDate();
  buf[offset + 3] = d.getUTCHours();
  buf[offset + 4] = d.getUTCMinutes();
  buf[offset + 5] = d.getUTCSeconds();
  buf[offset + 6] = 0; // GMT offset
}

function writeIsoDate17(buf: Uint8Array, offset: number, d = new Date()) {
  const s =
    String(d.getUTCFullYear()).padStart(4, '0') +
    String(d.getUTCMonth() + 1).padStart(2, '0') +
    String(d.getUTCDate()).padStart(2, '0') +
    String(d.getUTCHours()).padStart(2, '0') +
    String(d.getUTCMinutes()).padStart(2, '0') +
    String(d.getUTCSeconds()).padStart(2, '0') +
    '00';
  writeAsciiPadded(buf, offset, s, 16, 0x30);
  buf[offset + 16] = 0;
}

function buildRockRidgePxEntry(mode: number, nlink: number): Uint8Array {
  // RRIP 'PX' POSIX file attributes (36 bytes)
  const px = new Uint8Array(36);
  px[0] = 0x50; // 'P'
  px[1] = 0x58; // 'X'
  px[2] = 36; // length
  px[3] = 1; // version
  writeBothEndian32(px, 4, mode);
  writeBothEndian32(px, 12, nlink);
  writeBothEndian32(px, 20, 0); // uid = 0
  writeBothEndian32(px, 28, 0); // gid = 0
  return px;
}

function buildRockRidgeNmEntry(posixName: string): Uint8Array {
  const nameBytes = new TextEncoder().encode(posixName);
  const len = 5 + nameBytes.length;
  const nm = new Uint8Array(len);
  nm[0] = 0x4e; // 'N'
  nm[1] = 0x4d; // 'M'
  nm[2] = len;
  nm[3] = 1; // version
  nm[4] = 0; // flags
  nm.set(nameBytes, 5);
  return nm;
}

function buildDirRecord(opts: {
  extentSector: number;
  dataLength: number;
  isDirectory: boolean;
  isoIdentifier: Uint8Array;
  systemUse?: Uint8Array;
  date?: Date;
}): Uint8Array {
  const idLen = opts.isoIdentifier.length;
  const padLen = idLen % 2 === 0 ? 1 : 0;
  const suLen = opts.systemUse ? opts.systemUse.length : 0;
  const suPad = suLen % 2 === 1 ? 1 : 0;
  const totalLen = 33 + idLen + padLen + suLen + suPad;

  const rec = new Uint8Array(totalLen);
  rec[0] = totalLen;
  rec[1] = 0; // ext attr length
  writeBothEndian32(rec, 2, opts.extentSector);
  writeBothEndian32(rec, 10, opts.dataLength);
  writeIsoDate7(rec, 18, opts.date);
  rec[25] = opts.isDirectory ? 0x02 : 0x00;
  rec[26] = 0; // file unit size
  rec[27] = 0; // interleave gap
  writeBothEndian16(rec, 28, 1); // volume sequence number
  rec[32] = idLen;
  rec.set(opts.isoIdentifier, 33);
  if (opts.systemUse) {
    rec.set(opts.systemUse, 33 + idLen + padLen);
  }
  return rec;
}

/**
 * Builds a bootable/mountable ISO9660 + Rock Ridge NoCloud seed image (`cidata.iso`)
 * in pure TypeScript with volume label `cidata`, containing `/user-data`, `/meta-data`,
 * and optionally `/network-config`. Requires zero external CLI dependencies.
 */
export function buildNoCloudIso(
  userData: string,
  metaData: string,
  networkConfig?: string,
  volumeLabel = 'cidata'
): Uint8Array {
  const encoder = new TextEncoder();
  const files: Array<{ posixName: string; isoName: string; content: Uint8Array; sector: number }> = [
    {
      posixName: 'meta-data',
      isoName: 'META_DAT.;1',
      content: encoder.encode(metaData),
      sector: 0,
    },
    {
      posixName: 'user-data',
      isoName: 'USER_DAT.;1',
      content: encoder.encode(userData),
      sector: 0,
    },
  ];

  if (networkConfig) {
    files.push({
      posixName: 'network-config',
      isoName: 'NET_CFG.;1',
      content: encoder.encode(networkConfig),
      sector: 0,
    });
  }

  const SECTOR_SIZE = 2048;
  const PVD_SECTOR = 16;
  const TERM_SECTOR = 17;
  const LPATH_SECTOR = 18;
  const MPATH_SECTOR = 19;
  const ROOT_DIR_SECTOR = 20;

  let nextSector = 21;
  for (const f of files) {
    f.sector = nextSector;
    const sectorsNeeded = Math.max(1, Math.ceil(f.content.length / SECTOR_SIZE));
    nextSector += sectorsNeeded;
  }

  // Pad image to at least 180 sectors (368 KB) per ISO9660 minimum track size conventions
  const totalSectors = Math.max(180, nextSector + 4);
  const iso = new Uint8Array(totalSectors * SECTOR_SIZE);
  const now = new Date();

  // 1. Build Root Directory Sector (Sector 20)
  const spEntry = new Uint8Array([0x53, 0x50, 7, 1, 0xbe, 0xef, 0]); // SUSP 'SP' signature
  // RRIP 'ER' (Extensions Reference) entry ("RRIP_1991A") so Linux fs/isofs/rock.c sets s_rock = 1
  const erId = encoder.encode('RRIP_1991A');
  const erEntry = new Uint8Array(8 + erId.length);
  erEntry[0] = 0x45; // 'E'
  erEntry[1] = 0x52; // 'R'
  erEntry[2] = erEntry.length;
  erEntry[3] = 1; // version
  erEntry[4] = erId.length; // len_id
  erEntry[5] = 0; // len_des
  erEntry[6] = 0; // len_src
  erEntry[7] = 1; // ext_ver
  erEntry.set(erId, 8);
  const dirPx = buildRockRidgePxEntry(0o040755, 2);
  const dotSu = new Uint8Array(spEntry.length + dirPx.length + erEntry.length);
  dotSu.set(spEntry, 0);
  dotSu.set(dirPx, spEntry.length);
  dotSu.set(erEntry, spEntry.length + dirPx.length);

  const dotRecord = buildDirRecord({
    extentSector: ROOT_DIR_SECTOR,
    dataLength: SECTOR_SIZE,
    isDirectory: true,
    isoIdentifier: new Uint8Array([0x00]),
    systemUse: dotSu,
    date: now,
  });

  const dotDotRecord = buildDirRecord({
    extentSector: ROOT_DIR_SECTOR,
    dataLength: SECTOR_SIZE,
    isDirectory: true,
    isoIdentifier: new Uint8Array([0x01]),
    systemUse: dirPx,
    date: now,
  });

  let dirOffset = ROOT_DIR_SECTOR * SECTOR_SIZE;
  iso.set(dotRecord, dirOffset);
  dirOffset += dotRecord.length;
  iso.set(dotDotRecord, dirOffset);
  dirOffset += dotDotRecord.length;

  for (const f of files) {
    const fileMode = f.posixName === 'user-data' ? 0o100600 : 0o100644;
    const filePx = buildRockRidgePxEntry(fileMode, 1);
    const fileNm = buildRockRidgeNmEntry(f.posixName);
    const su = new Uint8Array(filePx.length + fileNm.length);
    su.set(filePx, 0);
    su.set(fileNm, filePx.length);

    const rec = buildDirRecord({
      extentSector: f.sector,
      dataLength: f.content.length,
      isDirectory: false,
      isoIdentifier: encoder.encode(f.isoName),
      systemUse: su,
      date: now,
    });
    iso.set(rec, dirOffset);
    dirOffset += rec.length;

    // Write file data payload
    iso.set(f.content, f.sector * SECTOR_SIZE);
  }

  // 2. Path Tables (Sectors 18 and 19)
  const pathTableSize = 10;
  const lPathOffset = LPATH_SECTOR * SECTOR_SIZE;
  iso[lPathOffset + 0] = 1; // name length
  iso[lPathOffset + 1] = 0; // ext attr length
  iso[lPathOffset + 2] = ROOT_DIR_SECTOR & 0xff;
  iso[lPathOffset + 3] = (ROOT_DIR_SECTOR >>> 8) & 0xff;
  iso[lPathOffset + 4] = (ROOT_DIR_SECTOR >>> 16) & 0xff;
  iso[lPathOffset + 5] = (ROOT_DIR_SECTOR >>> 24) & 0xff;
  iso[lPathOffset + 6] = 1; // parent dir number (LE)
  iso[lPathOffset + 7] = 0;
  iso[lPathOffset + 8] = 0; // root identifier

  const mPathOffset = MPATH_SECTOR * SECTOR_SIZE;
  iso[mPathOffset + 0] = 1;
  iso[mPathOffset + 1] = 0;
  iso[mPathOffset + 2] = (ROOT_DIR_SECTOR >>> 24) & 0xff;
  iso[mPathOffset + 3] = (ROOT_DIR_SECTOR >>> 16) & 0xff;
  iso[mPathOffset + 4] = (ROOT_DIR_SECTOR >>> 8) & 0xff;
  iso[mPathOffset + 5] = ROOT_DIR_SECTOR & 0xff;
  iso[mPathOffset + 6] = 0; // parent dir number (BE)
  iso[mPathOffset + 7] = 1;
  iso[mPathOffset + 8] = 0;

  // 3. Primary Volume Descriptor (Sector 16)
  const pvd = iso.subarray(PVD_SECTOR * SECTOR_SIZE, (PVD_SECTOR + 1) * SECTOR_SIZE);
  pvd[0] = 0x01; // Primary Volume Descriptor
  writeAsciiPadded(pvd, 1, 'CD001', 5);
  pvd[6] = 0x01; // Version 1
  writeAsciiPadded(pvd, 8, 'LINUX', 32);
  writeAsciiPadded(pvd, 40, volumeLabel.slice(0, 32), 32);
  writeBothEndian32(pvd, 80, totalSectors);
  writeBothEndian16(pvd, 120, 1); // Volume Set Size
  writeBothEndian16(pvd, 124, 1); // Volume Sequence Number
  writeBothEndian16(pvd, 128, SECTOR_SIZE); // Logical Block Size
  writeBothEndian32(pvd, 132, pathTableSize);
  // L-Path Table sector (LE)
  pvd[140] = LPATH_SECTOR & 0xff;
  // M-Path Table sector (BE)
  pvd[151] = MPATH_SECTOR & 0xff;

  // Root Directory Record in PVD (34 bytes at offset 156)
  const pvdRootRec = buildDirRecord({
    extentSector: ROOT_DIR_SECTOR,
    dataLength: SECTOR_SIZE,
    isDirectory: true,
    isoIdentifier: new Uint8Array([0x00]),
    date: now,
  });
  pvd.set(pvdRootRec, 156);

  writeAsciiPadded(pvd, 190, 'AXONWALL_NOCLOUD', 128);
  writeAsciiPadded(pvd, 318, 'AXONWALL', 128);
  writeAsciiPadded(pvd, 446, 'AXONWALL CLOUDINIT EXPORTER', 128);
  writeAsciiPadded(pvd, 574, 'AXONWALL CLOUD-INIT SEED GENERATOR', 128);
  writeAsciiPadded(pvd, 702, '', 37 + 37 + 37);
  writeIsoDate17(pvd, 813, now); // Creation
  writeIsoDate17(pvd, 830, now); // Modification
  writeAsciiPadded(pvd, 847, '0000000000000000', 16, 0x30); // Expiration
  writeIsoDate17(pvd, 864, now); // Effective
  pvd[881] = 0x01; // File structure version

  // 4. Volume Descriptor Set Terminator (Sector 17)
  const term = iso.subarray(TERM_SECTOR * SECTOR_SIZE, (TERM_SECTOR + 1) * SECTOR_SIZE);
  term[0] = 0xff;
  writeAsciiPadded(term, 1, 'CD001', 5);
  term[6] = 0x01;

  return iso;
}

