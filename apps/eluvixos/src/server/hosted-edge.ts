'use server';

import {
  HostedEdgeConfigSchema,
  type HostedEdgeConfig,
} from '@eluvixos/lib/schemas';
import { HOSTED_EDGE_VMID } from '@eluvixos/lib';
import { isPluginEnabled } from '@eluvixos/lib/plugins';
import {
  getCurrentDesiredState,
  applyDesiredState,
  getDesiredStateFingerprint,
} from './agent';
import { callAgentApi, callAgentApiResponse } from './agent-client';
import { getSession } from './auth';
import { assertActionPermitted } from './auth-guard';
import type { FingerprintOptions, VMStatusItem } from './virt';

export interface HostedEdgeSettingsPayload {
  config: Omit<HostedEdgeConfig, 'ztpToken'> & { ztpToken?: undefined };
  hasZtpToken: boolean;
  live: VMStatusItem | null;
  libvirtPluginEnabled: boolean;
  fingerprint: string;
}

function fingerprintArg(options?: FingerprintOptions) {
  return options?.expectedFingerprint
    ? { expectedFingerprint: options.expectedFingerprint }
    : undefined;
}

async function assertFingerprintCurrent(options?: FingerprintOptions): Promise<void> {
  if (!options?.expectedFingerprint) return;
  const { fingerprint } = await getDesiredStateFingerprint();
  if (fingerprint !== options.expectedFingerprint) {
    throw new Error(
      'Configuration changed since it was loaded; reload the latest configuration and retry instead of overwriting it.'
    );
  }
}

export async function getHostedEdgeSettingsAction(): Promise<HostedEdgeSettingsPayload> {
  const session = await getSession();
  assertActionPermitted(session, 'read');

  const [state, fpRes, liveResp] = await Promise.all([
    getCurrentDesiredState(),
    getDesiredStateFingerprint().catch(() => ({ fingerprint: '' })),
    callAgentApi<{ vms?: VMStatusItem[] }>('/v1/virt/vms').catch(() => null),
  ]);

  const parsed = HostedEdgeConfigSchema.parse(state.hostedEdge ?? {});
  const hasZtpToken = Boolean(parsed.ztpToken && parsed.ztpToken.trim().length > 0);
  const { ztpToken: _redacted, ...safeConfig } = parsed;

  const live = liveResp?.vms?.find((v) => v.vmid === HOSTED_EDGE_VMID) ?? null;

  return {
    config: { ...safeConfig, ztpToken: undefined },
    hasZtpToken,
    live,
    libvirtPluginEnabled: isPluginEnabled('libvirt', state),
    fingerprint: fpRes.fingerprint,
  };
}

export async function saveHostedEdgeSettingsAction(
  input: HostedEdgeConfig,
  options?: FingerprintOptions
): Promise<{
  success: boolean;
  message: string;
  restartRequired?: boolean;
  fingerprint?: string;
}> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');

  await assertFingerprintCurrent(options);

  const parsed = HostedEdgeConfigSchema.parse(input);
  const state = await getCurrentDesiredState();

  if (parsed.runtime === 'libvirt' && !isPluginEnabled('libvirt', state)) {
    return {
      success: false,
      message: "Extension plugin 'libvirt' must be enabled before selecting the libvirt runtime.",
    };
  }

  // Preserve existing ZTP token unless the administrator explicitly entered a new one.
  const trimmedNewToken = parsed.ztpToken?.trim();
  const preservedToken = trimmedNewToken
    ? trimmedNewToken
    : state.hostedEdge?.ztpToken || undefined;

  const nextHostedEdge: HostedEdgeConfig = {
    ...parsed,
    ...(preservedToken ? { ztpToken: preservedToken } : { ztpToken: undefined }),
  };

  const nextState = {
    ...state,
    hostedEdge: nextHostedEdge,
  };

  try {
    await applyDesiredState(nextState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }

  const [liveResp, fpRes] = await Promise.all([
    callAgentApi<{ vms?: VMStatusItem[] }>('/v1/virt/vms').catch(() => null),
    getDesiredStateFingerprint().catch(() => ({ fingerprint: '' })),
  ]);
  const live = liveResp?.vms?.find((v) => v.vmid === HOSTED_EDGE_VMID) ?? null;
  const isRunning = live?.status === 'running';

  return {
    success: true,
    restartRequired: isRunning,
    fingerprint: fpRes.fingerprint,
    message: isRunning
      ? 'Hosted Edge configuration saved to /etc/eluvixos/virt.yaml and applied. Cold-restart VM 100 if you changed vCPU, memory, UKI slot, or interface attachments.'
      : 'Hosted Edge configuration saved to /etc/eluvixos/virt.yaml and applied.',
  };
}

export async function migrateHostedEdgeRuntimeAction(
  targetRuntime: 'native' | 'libvirt',
  options?: FingerprintOptions
): Promise<{
  success: boolean;
  message: string;
  restarted?: boolean;
  fingerprint?: string;
}> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');

  await assertFingerprintCurrent(options);
  const state = await getCurrentDesiredState();

  if (targetRuntime === 'libvirt' && !isPluginEnabled('libvirt', state)) {
    return {
      success: false,
      message: "Extension plugin 'libvirt' is not enabled. Enable it under System → Plugins first.",
    };
  }

  const daemonRes = await callAgentApiResponse<{
    success?: boolean;
    message?: string;
    restarted?: boolean;
  }>(
    '/v1/virt/migrate-runtime',
    'POST',
    {
      vmid: HOSTED_EDGE_VMID,
      targetRuntime,
      restart: true,
    },
    60_000
  );

  if (!daemonRes || daemonRes.success === false) {
    return {
      success: false,
      message:
        daemonRes?.message ||
        `Daemon rejected runtime migration for Hosted Edge VM ${HOSTED_EDGE_VMID}.`,
    };
  }

  const currentEdge = HostedEdgeConfigSchema.parse(state.hostedEdge ?? {});
  const nextState = {
    ...state,
    hostedEdge: {
      ...currentEdge,
      runtime: targetRuntime,
    },
  };

  try {
    await applyDesiredState(nextState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }

  const fpRes = await getDesiredStateFingerprint().catch(() => ({ fingerprint: '' }));
  return {
    success: true,
    restarted: daemonRes.restarted,
    fingerprint: fpRes.fingerprint,
    message:
      daemonRes.message ||
      `Migrated Hosted Edge VM ${HOSTED_EDGE_VMID} to ${targetRuntime} runtime and updated /etc/eluvixos/virt.yaml.`,
  };
}

export async function restartHostedEdgeAction(): Promise<{
  success: boolean;
  message: string;
}> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');

  const stopRes = await callAgentApiResponse<{ success?: boolean; message?: string }>(
    '/v1/virt/vms',
    'POST',
    { action: 'stop', vmid: HOSTED_EDGE_VMID, force: false },
    45_000
  );
  if (!stopRes || stopRes.success === false) {
    return {
      success: false,
      message: stopRes?.message || 'Failed to stop Hosted Edge VM 100.',
    };
  }

  const startRes = await callAgentApiResponse<{ success?: boolean; message?: string }>(
    '/v1/virt/vms',
    'POST',
    { action: 'start', vmid: HOSTED_EDGE_VMID },
    45_000
  );

  return {
    success: Boolean(startRes?.success),
    message: startRes?.success
      ? 'Hosted Edge VM 100 restarted.'
      : startRes?.message || 'Hosted Edge VM 100 stopped, but failed to start again.',
  };
}
