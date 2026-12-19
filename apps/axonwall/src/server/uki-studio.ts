'use server';

import { callAgentApiDetailed } from './agent-client';
import { getSession } from './auth';
import { assertActionPermitted } from './auth-guard';
import { assertPluginEnabled } from './plugin-guard';

export interface UkiBuildRequestPayload {
  name: string;
  skuProfile: string;
  mode: 'initramfs-only' | 'full-uki';
  goamd64?: string;
  kcflags?: string;
  features: string[];
  customKconfig: string[];
  pluginIds: string[];
  extraBinaries?: Array<{
    name: string;
    hostPath: string;
    destPath: string;
    sha256?: string;
  }>;
  extraFiles?: Array<{
    destPath: string;
    hostPath?: string;
    content?: string;
    mode?: string;
  }>;
  extraServices?: Array<{
    id: string;
    binary: string;
    args?: string[];
    env?: Record<string, string>;
    restart?: 'always' | 'on-failure' | 'never';
    autoStart?: boolean;
  }>;
  extraCmdline?: string;
  hubUrl?: string;
}

function agentErrMsg(res: { kind: string; message?: string }, fallback: string): string {
  return res.kind === 'http_error' && res.message ? res.message : fallback;
}

export async function getUkiStudioCatalogAction(upid?: string) {
  const session = await getSession();
  // Hunt S1B-3: the catalog inventories built artifacts and build
  // specs; readonly/auditor sessions no longer see it.
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('fleet-controller');
  const query = upid ? `?upid=${encodeURIComponent(upid)}` : '';
  const res = await callAgentApiDetailed<Record<string, unknown>>(
    `/v1/fleet/uki/studio${query}`,
    'GET',
    undefined,
    10_000
  );
  if (res.kind !== 'ok') {
    throw new Error(agentErrMsg(res, 'axonwalld UKI studio unreachable'));
  }
  return res.data;
}

export async function previewUkiBuildAction(spec: UkiBuildRequestPayload) {
  const session = await getSession();
  // Hunt S1B-3: preview echoes specs naming host paths
  // (extraBinaries[].hostPath); match build/delete at admin.
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const res = await callAgentApiDetailed<Record<string, unknown>>(
    '/v1/fleet/uki/preview',
    'POST',
    spec,
    10_000
  );
  if (res.kind !== 'ok') {
    throw new Error(agentErrMsg(res, 'UKI recipe validation failed'));
  }
  return res.data;
}

export async function startUkiBuildAction(spec: UkiBuildRequestPayload) {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const res = await callAgentApiDetailed<Record<string, unknown>>(
    '/v1/fleet/uki/build',
    'POST',
    spec,
    15_000
  );
  if (res.kind !== 'ok') {
    throw new Error(agentErrMsg(res, 'Failed to start Edge UKI build'));
  }
  return res.data;
}

export async function deleteUkiArtifactAction(id: string) {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('fleet-controller');
  const res = await callAgentApiDetailed<Record<string, unknown>>(
    `/v1/fleet/uki/build?id=${encodeURIComponent(id)}`,
    'DELETE',
    undefined,
    10_000
  );
  if (res.kind !== 'ok') {
    throw new Error(agentErrMsg(res, 'Failed to delete UKI artifact'));
  }
  return res.data;
}
