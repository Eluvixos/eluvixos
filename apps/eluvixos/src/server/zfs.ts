'use server';

import { getSession } from './auth';
import { assertActionPermitted } from './auth-guard';
import { callAgentApi, callAgentApiResponse } from './agent-client';
import type { NasDiskItem, NasSnapshotItem } from './agent';

export interface ZfsVdevNode {
  name: string;
  indent: number;
  state: string;
  readErrors: number;
  writeErrors: number;
  cksumErrors: number;
}

export interface ZfsDetailedPool {
  name: string;
  guid: string;
  sizeBytes: number;
  allocBytes: number;
  freeBytes: number;
  checkpoint: string;
  fragmentation: number;
  capacityPct: number;
  dedup: string;
  health: string;
  altRoot: string;
  ashift: number;
  autotrim: string;
  autoexpand: string;
  failmode: string;
  readOnly: string;
  topology: string;
  statusText: string;
  actionText: string;
  scanLine: string;
  errorsLine: string;
  vdevs: ZfsVdevNode[];
  rawStatus: string;
}

export interface ZfsImportablePool {
  name: string;
  id: string;
  state: string;
  status: string;
  action: string;
  requiresForce: boolean;
  topology: string;
  vdevs: ZfsVdevNode[];
  rawConfig: string;
}

export interface ZfsLiveDataset {
  name: string;
  type: string;
  usedBytes: number;
  availBytes: number;
  referBytes: number;
  mountpoint: string;
  compression: string;
  compressRatio: string;
  recordSize: string;
  volSizeBytes: number;
  quotaBytes: number;
  readOnly: string;
  encryption: string;
  keyStatus: string;
}

export interface ZfsManagementOverview {
  zfsInstalled: boolean;
  activePools: ZfsDetailedPool[];
  importablePools: ZfsImportablePool[];
  datasets: ZfsLiveDataset[];
  snapshots: NasSnapshotItem[];
  disks: NasDiskItem[];
}

export interface ZfsActionResult {
  success: boolean;
  message: string;
  output?: string;
}

function assertValidPoolName(pool: string): void {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(pool)) {
    throw new Error('Invalid ZFS pool name');
  }
}

function assertValidPoolTarget(poolOrId: string): void {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(poolOrId) && !/^[0-9]+$/.test(poolOrId)) {
    throw new Error('Invalid ZFS pool name or ID');
  }
}

function assertValidDatasetName(dataset: string): void {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_./-]*$/.test(dataset) || dataset.includes('..')) {
    throw new Error('Invalid ZFS dataset name');
  }
}

export async function getZfsManagementOverview(): Promise<ZfsManagementOverview> {
  const session = await getSession();
  assertActionPermitted(session);

  const res = await callAgentApi<ZfsManagementOverview>('/v1/zfs/overview', 'GET', undefined, 30_000);
  if (!res) {
    throw new Error('Daemon unavailable: could not load ZFS overview from axonwalld.');
  }
  return res;
}

export async function importZfsPoolAction(input: {
  poolOrId: string;
  newName?: string;
  force?: boolean;
  readOnly?: boolean;
  useById?: boolean;
  altRoot?: string;
}): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidPoolTarget(input.poolOrId);
  if (input.newName) assertValidPoolName(input.newName);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/zfs/pools/import', 'POST', input, 60_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS pool import failed to run.' };
}

export async function exportZfsPoolAction(pool: string, force = false): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidPoolName(pool);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/zfs/pools/export', 'POST', { pool, force }, 60_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS pool export failed to run.' };
}

export async function scrubZfsPoolAdvancedAction(pool: string, stop = false): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidPoolName(pool);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/zfs/pools/scrub', 'POST', { pool, stop }, 30_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS scrub command failed to run.' };
}

export async function trimZfsPoolDirectAction(pool: string): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidPoolName(pool);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/zfs/pools/trim', 'POST', { pool }, 30_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS TRIM command failed to run.' };
}

export async function clearZfsPoolErrorsAction(pool: string): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidPoolName(pool);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/zfs/pools/clear', 'POST', { pool }, 30_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS clear command failed to run.' };
}

export async function setZfsPoolPropertyAction(
  pool: string,
  property: 'autotrim' | 'autoexpand' | 'failmode',
  value: string
): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidPoolName(pool);

  const res = await callAgentApiResponse<ZfsActionResult>(
    '/v1/zfs/pools/property',
    'POST',
    { pool, property, value },
    20_000
  );
  return res || { success: false, message: 'Daemon unavailable: ZFS property update failed to run.' };
}

export async function createZfsPoolDirectAction(input: {
  name: string;
  topology: 'stripe' | 'mirror' | 'raidz1' | 'raidz2' | 'raidz3';
  disks: string[];
  ashift?: number;
  autotrim?: boolean;
  compression?: 'lz4' | 'zstd' | 'off';
  force?: boolean;
}): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidPoolName(input.name);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/zfs/pools/create', 'POST', input, 120_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS pool creation failed to run.' };
}

export async function createZfsDatasetDirectAction(input: {
  name: string;
  type: 'filesystem' | 'volume';
  compression?: 'lz4' | 'zstd' | 'off';
  recordSize?: string;
  quotaGb?: number;
  volSizeGb?: number;
  mountpoint?: string;
}): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidDatasetName(input.name);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/zfs/datasets/create', 'POST', input, 30_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS dataset creation failed to run.' };
}

export async function destroyZfsDatasetDirectAction(name: string): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidDatasetName(name);

  const res = await callAgentApiResponse<ZfsActionResult>(
    `/v1/zfs/datasets?name=${encodeURIComponent(name)}`,
    'DELETE',
    undefined,
    30_000
  );
  return res || { success: false, message: 'Daemon unavailable: ZFS dataset destroy failed to run.' };
}

export async function createZfsSnapshotDirectAction(dataset: string, label?: string): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  assertValidDatasetName(dataset);

  const res = await callAgentApiResponse<ZfsActionResult>('/v1/nas/snapshots', 'POST', { dataset, label }, 60_000);
  return res || { success: false, message: 'Daemon unavailable: ZFS snapshot failed to run.' };
}

export async function deleteZfsSnapshotDirectAction(snapshot: string): Promise<ZfsActionResult> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');

  const res = await callAgentApiResponse<ZfsActionResult>(
    `/v1/nas/snapshots?snapshot=${encodeURIComponent(snapshot)}`,
    'DELETE',
    undefined,
    60_000
  );
  return res || { success: false, message: 'Daemon unavailable: ZFS snapshot delete failed to run.' };
}
