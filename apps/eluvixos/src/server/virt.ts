'use server';

import {
  type VirtualMachine,
  type LxcContainer,
  type IsoImage,
  type PciPassthroughDevice,
  type WorkloadBackupJob,
  type VxlanZone,
  type VirtConfig,
  VirtualMachineSchema,
  LxcContainerSchema,
} from '@eluvixos/lib/schemas';
import {
  compileVmProcess,
  compileLxcContainer,
  HOSTED_EDGE_VMID,
  checkLibvirtMigrationEligibility,
  type LibvirtMigrationEligibility,
} from '@eluvixos/lib';
import { isPluginEnabled } from '@eluvixos/lib/plugins';
import { getCurrentDesiredState, applyDesiredState, getDesiredStateFingerprint } from './agent';
import { getDesiredStateInternal } from './desired-state-internal';
import { callAgentApi, callAgentApiResponse } from './agent-client';
import { getSession } from './auth';
import { assertActionPermitted } from './auth-guard';
import { assertPluginEnabled } from './plugin-guard';
import { assertSafeOutboundUrl } from './ssrf-guard';

// C-M8: these server actions used to apply with no expectedFingerprint, so
// two concurrent VM/container creates both read S0, both appended, and the
// last writer silently dropped the first item while both callers reported
// success. Callers pass the fingerprint their page loaded with; the apply
// is refused on mismatch instead of overwriting newer on-disk state.
export type FingerprintOptions = { expectedFingerprint?: string };

function fingerprintArg(options?: FingerprintOptions) {
  return options?.expectedFingerprint ? { expectedFingerprint: options.expectedFingerprint } : undefined;
}

// Fail fast before any daemon side effect (stop/unregister in the delete
// paths runs before the apply). The in-apply check remains the
// authoritative guard against a writer landing between this check and the
// apply.
async function assertFingerprintCurrent(options?: FingerprintOptions): Promise<void> {
  if (!options?.expectedFingerprint) return;
  const { fingerprint } = await getDesiredStateFingerprint();
  if (fingerprint !== options.expectedFingerprint) {
    throw new Error(
      'Configuration changed since it was loaded; reload the latest configuration and retry instead of overwriting it.'
    );
  }
}

export interface VMStatusItem {
  vmid: number;
  name: string;
  runtime?: string;
  status: 'running' | 'stopped' | 'paused';
  pid: number;
  cores: number;
  memoryMb: number;
  uptimeSeconds: number;
  qmpSocket: string;
  vncSocket: string;
  serialSocket: string;
  agentRunning: boolean;
}

export interface ContainerStatusItem {
  ctid: number;
  name: string;
  status: 'running' | 'stopped';
  pid: number;
  cores: number;
  memoryMb: number;
  ipAddress: string;
  uptimeSeconds: number;
}

export interface PciDeviceItem {
  bdf: string;
  vendorId: string;
  deviceId: string;
  deviceClass: string;
  deviceName: string;
  iommuGroup: number;
  currentDriver: string;
  isVfioBound: boolean;
  sriovSupported: boolean;
  sriovTotalVfs: number;
  sriovNumVfs: number;
}

export interface IsoItem {
  name: string;
  path: string;
  sizeBytes: number;
  pool: string;
}

export interface BackupItem {
  id: string;
  vmid: number;
  type: string;
  name: string;
  timestamp: number;
  sizeBytes: number;
  format: string;
  destination: string;
}

export interface TaskItem {
  upid: string;
  node: string;
  pid: number;
  startTime: number;
  endTime?: number;
  type: string;
  targetId: string;
  user: string;
  status: 'running' | 'stopped' | 'failed';
  exitStatus: string;
}

export async function getVirtConfigAction(): Promise<VirtConfig> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');

  const state = await getCurrentDesiredState();
  return (
    state.virt ?? {
      enabled: false,
      defaultPool: 'tank',
      isoPool: 'tank',
      vms: [],
      containers: [],
      isos: [],
      pciDevices: [],
      backupJobs: [],
      vxlanZones: [],
    }
  );
}

export async function getVmListAction(): Promise<VMStatusItem[]> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');

  const state = await getCurrentDesiredState();
  const configuredVms = state.virt?.vms ?? [];

  const daemonResp = await callAgentApi<{ vms: VMStatusItem[] }>('/v1/virt/vms');
  // C25: a daemon outage used to collapse to "every VM stopped". Throw a
  // distinct daemon-unavailable error so pages render an unknown state
  // instead of a fabricated fleet-wide outage.
  if (!daemonResp) {
    throw new Error('Daemon unavailable: could not load live VM status from axonwalld');
  }
  const liveMap = new Map<number, VMStatusItem>();
  if (daemonResp?.vms) {
    for (const live of daemonResp.vms) {
      liveMap.set(live.vmid, live);
    }
  }

  const merged: VMStatusItem[] = configuredVms.map((vm): VMStatusItem => {
    const live = liveMap.get(vm.vmid);
    if (live) {
      return {
        ...live,
        name: vm.name,
        cores: vm.cores,
        memoryMb: vm.memoryMb,
      };
    }
    return {
      vmid: vm.vmid,
      name: vm.name,
      status: 'stopped',
      pid: 0,
      cores: vm.cores,
      memoryMb: vm.memoryMb,
      uptimeSeconds: 0,
      qmpSocket: `/run/eluvixos/qmp/vm-${vm.vmid}.sock`,
      vncSocket: `/run/eluvixos/vnc/vm-${vm.vmid}.sock`,
      serialSocket: `/run/eluvixos/serial/vm-${vm.vmid}.sock`,
      agentRunning: false,
    };
  });

  const configuredIds = new Set(configuredVms.map((vm) => vm.vmid));
  for (const live of daemonResp.vms ?? []) {
    if (!configuredIds.has(live.vmid)) {
      merged.push(live);
    }
  }
  return merged;
}

export async function vmPowerAction(
  vmid: number,
  action: 'start' | 'stop' | 'reset' | 'pause' | 'resume',
  force = false
): Promise<{ success: boolean; upid?: string; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('core-virt');

  // Register spec with daemon on start if configured
  if (action === 'start') {
    const state = await getDesiredStateInternal();
    const vm = state.virt?.vms?.find((v) => v.vmid === vmid);
    // D1: never start a VM with no configured spec — the daemon would boot
    // a generic diskless VM (2 vCPU / 2048 MB, no disks, no NICs) that is
    // invisible in the VMs table.
    if (!vm) {
      return {
        success: false,
        message: `VM ${vmid} is not configured — refusing to start. Starting without a registered spec would boot a generic diskless VM.`,
      };
    }
    const compiled = compileVmProcess(vm);
    // D1: the register result used to be discarded, so a failed register
    // was invisible and the power POST booted the daemon's fallback spec.
    // Abort the start when registration fails or the daemon is unreachable.
    const registerResp = await callAgentApiResponse<{ success: boolean; message?: string }>(
      '/v1/virt/vms',
      'POST',
      {
        action: 'register',
        vmid: vm.vmid,
        spec: {
          vmid: vm.vmid,
          name: vm.name,
          binary: compiled.qemuBinary,
          args: compiled.args,
          cores: vm.cores,
          memoryMb: vm.memoryMb,
          disks: vm.disks,
          cloudInit: vm.cloudInit
            ? {
                user: vm.cloudInit.user,
                password: vm.cloudInit.password || '',
                sshKeys: vm.cloudInit.sshAuthorizedKeys || [],
                ipConfig: vm.cloudInit.ipConfig,
                gateway: vm.cloudInit.gateway || '',
                nameservers: vm.cloudInit.nameservers || [],
                customPayload: vm.cloudInit.customUserData || '',
              }
            : null,
        },
      },
      30_000
    );
    if (!registerResp || registerResp.success === false) {
      return {
        success: false,
        message:
          registerResp?.message ||
          `VM ${vmid} spec registration failed${registerResp ? '' : ' (daemon unreachable)'} — start aborted so no generic fallback VM boots.`,
      };
    }
  }

  const daemonResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string }>(
    '/v1/virt/vms',
    'POST',
    { action, vmid, force },
    60_000
  );

  if (daemonResp) {
    return {
      success: daemonResp.success,
      upid: daemonResp.upid,
      message: daemonResp.message || `VM ${vmid} ${action} command sent.`,
    };
  }

  return {
    success: false,
    message: `Daemon unavailable: failed to execute ${action} on VM ${vmid}.`,
  };
}

export interface VmDetailResult {
  vm: VirtualMachine | null;
  live: VMStatusItem | null;
  managedBy: 'virt' | 'hostedEdge' | 'unknown';
  readOnly: boolean;
  securityGroups: string[];
  migrationEligibility?: LibvirtMigrationEligibility;
}

export async function getVmDetailAction(vmid: number): Promise<VmDetailResult> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('virt-manager');

  const state = await getCurrentDesiredState();
  const configuredVm = (state.virt?.vms ?? []).find((v) => v.vmid === vmid) ?? null;
  const securityGroups = (state.virt?.securityGroups ?? []).map((sg) => sg.name);
  const libvirtEnabled = isPluginEnabled('libvirt', state);

  const daemonResp = await callAgentApi<{ vms?: VMStatusItem[] }>('/v1/virt/vms');
  const live = daemonResp?.vms?.find((v) => v.vmid === vmid) ?? null;

  if (configuredVm) {
    const targetRuntime = configuredVm.runtime === 'libvirt' ? 'native' : 'libvirt';
    return {
      vm: configuredVm,
      live,
      managedBy: 'virt',
      readOnly: false,
      securityGroups,
      migrationEligibility: checkLibvirtMigrationEligibility(configuredVm, {
        targetRuntime,
        libvirtPluginEnabled: libvirtEnabled,
      }),
    };
  }
  if (vmid === HOSTED_EDGE_VMID && (state.hostedEdge?.enabled || live !== null)) {
    return {
      vm: null,
      live,
      managedBy: 'hostedEdge',
      readOnly: true,
      securityGroups,
    };
  }
  return {
    vm: null,
    live,
    managedBy: 'unknown',
    readOnly: true,
    securityGroups,
  };
}

async function registerVmSpecWithDaemon(vm: VirtualMachine): Promise<{ ok: boolean }> {
  const compiled = compileVmProcess(vm);
  // D1: check registration outcome so callers warn when daemon spec registration fails.
  const registerResp = await callAgentApiResponse<{ success: boolean; message?: string }>('/v1/virt/vms', 'POST', {
    action: 'register',
    vmid: vm.vmid,
    spec: {
      vmid: vm.vmid,
      name: vm.name,
      runtime: compiled.runtime || 'native',
      binary: compiled.qemuBinary,
      qemuBinary: compiled.qemuBinary,
      args: compiled.args,
      cores: vm.cores,
      sockets: vm.sockets,
      cpuType: vm.cpuType,
      memoryMb: vm.memoryMb,
      bios: vm.bios,
      secureBoot: Boolean(vm.secureBoot),
      tpm2: Boolean(vm.tpm2),
      agent: Boolean(vm.agent),
      watchdog: vm.watchdog || 'none',
      diskless: Boolean(vm.diskless),
      iso: vm.iso,
      kernelPath: vm.kernelPath,
      initrdPath: vm.initrdPath,
      pciPassthrough: vm.pciPassthrough ?? [],
      usbPassthrough: vm.usbPassthrough ?? [],
      virtioFsShares: vm.virtioFsShares ?? [],
      autostart: Boolean(vm.autostart),
      disks: compiled.disks ?? vm.disks,
      nics: compiled.nics ?? vm.nics,
      cloudInit: vm.cloudInit
        ? {
            user: vm.cloudInit.user,
            password: vm.cloudInit.password || '',
            sshKeys: vm.cloudInit.sshAuthorizedKeys || [],
            ipConfig: vm.cloudInit.ipConfig,
            gateway: vm.cloudInit.gateway || '',
            nameservers: vm.cloudInit.nameservers || [],
            customPayload: vm.cloudInit.customUserData || '',
          }
        : null,
    },
  });
  return { ok: Boolean(registerResp && registerResp.success !== false) };
}

export async function updateVmAction(
  vm: VirtualMachine,
  options?: FingerprintOptions
): Promise<{ success: boolean; message: string; restartRequired?: boolean }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('virt-manager');

  const parsedVm = VirtualMachineSchema.safeParse(vm);
  if (!parsedVm.success) {
    throw new Error(
      `Invalid VM: ${parsedVm.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`
    );
  }
  vm = parsedVm.data;

  const state = await getCurrentDesiredState();
  const currentVirt = state.virt ?? {
    enabled: true,
    defaultPool: 'tank',
    isoPool: 'tank',
    vms: [],
    containers: [],
    isos: [],
    pciDevices: [],
    backupJobs: [],
    vxlanZones: [],
  };

  if (vm.vmid === HOSTED_EDGE_VMID && (state.hostedEdge?.enabled || !currentVirt.vms.some((v) => v.vmid === HOSTED_EDGE_VMID))) {
    throw new Error(
      `VM ${vm.vmid} is managed by Hosted Edge and cannot be edited here. Use Hosted Edge settings instead.`
    );
  }

  const existingIdx = currentVirt.vms.findIndex((v) => v.vmid === vm.vmid);
  if (existingIdx < 0) {
    throw new Error(`VM ${vm.vmid} does not exist in virt.yaml`);
  }

  const updatedVms = currentVirt.vms.map((v, i) => (i === existingIdx ? vm : v));
  const updatedState = {
    ...state,
    capabilities: {
      firewallEnabled: state.capabilities?.firewallEnabled !== false,
      nasEnabled: Boolean(state.capabilities?.nasEnabled ?? state.nas?.enabled),
      k3sEnabled: Boolean(state.capabilities?.k3sEnabled ?? state.k3s?.enabled),
      virtEnabled: true,
      vigilanteEnabled: Boolean(state.capabilities?.vigilanteEnabled ?? state.vigilante?.enabled),
    },
    virt: {
      ...currentVirt,
      enabled: true,
      vms: updatedVms,
    },
  };

  try {
    await applyDesiredState(updatedState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }

  const { ok: regOk } = await registerVmSpecWithDaemon(vm);
  const daemonResp = await callAgentApi<{ vms?: VMStatusItem[] }>('/v1/virt/vms');
  const liveStatus = daemonResp?.vms?.find((v) => v.vmid === vm.vmid)?.status;
  const restartRequired = liveStatus === 'running' || liveStatus === 'paused';

  return {
    success: true,
    restartRequired,
    message:
      `VM ${vm.vmid} (${vm.name}) updated in /etc/eluvixos/virt.yaml.` +
      (!regOk
        ? ' Warning: daemon spec registration failed (daemon unreachable or refused) — re-save once the daemon is back.'
        : restartRequired
          ? ' Restart the VM to apply hardware changes.'
          : ''),
  };
}

export async function restartVmAction(
  vmid: number
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('virt-manager');

  if (vmid === HOSTED_EDGE_VMID) {
    return {
      success: false,
      message: `VM ${vmid} is managed by Hosted Edge and cannot be restarted from Virt Manager Studio.`,
    };
  }

  const stopRes = await vmPowerAction(vmid, 'stop', false);
  if (!stopRes.success) {
    return { success: false, message: stopRes.message || `Failed to stop VM ${vmid}` };
  }

  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    const daemonResp = await callAgentApi<{ vms?: VMStatusItem[] }>('/v1/virt/vms');
    const live = daemonResp?.vms?.find((v) => v.vmid === vmid);
    if (!live || live.status === 'stopped') {
      break;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }

  const startRes = await vmPowerAction(vmid, 'start', false);
  return {
    success: startRes.success,
    message: startRes.success
      ? `VM ${vmid} restarted with updated hardware configuration.`
      : startRes.message || `VM ${vmid} stopped, but failed to start again.`,
  };
}

export async function migrateVmRuntimeAction(
  vmid: number,
  targetRuntime: 'libvirt' | 'native',
  options?: FingerprintOptions & { restart?: boolean }
): Promise<{
  success: boolean;
  message: string;
  nvramCopied?: boolean;
  restarted?: boolean;
}> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('virt-manager');
  if (targetRuntime === 'libvirt') {
    await assertPluginEnabled('libvirt');
  }

  if (vmid === HOSTED_EDGE_VMID) {
    return {
      success: false,
      message: `Hosted Edge VM ${vmid} must remain on the native QEMU runtime in this phase.`,
    };
  }

  await assertFingerprintCurrent(options);
  const state = await getCurrentDesiredState();
  const currentVirt = state.virt;
  const existing = currentVirt?.vms.find((v) => v.vmid === vmid);
  if (!currentVirt || !existing) {
    return { success: false, message: `VM ${vmid} does not exist in virt.yaml.` };
  }

  const eligibility = checkLibvirtMigrationEligibility(existing, {
    targetRuntime,
    libvirtPluginEnabled: isPluginEnabled('libvirt', state),
  });
  if (!eligibility.eligible) {
    return {
      success: false,
      message: `Migration blocked: ${eligibility.blockers.join('; ')}`,
    };
  }

  const daemonRes = await callAgentApiResponse<{
    success?: boolean;
    message?: string;
    nvramCopied?: boolean;
    restarted?: boolean;
  }>(
    '/v1/virt/migrate-runtime',
    'POST',
    {
      vmid,
      targetRuntime,
      restart: options?.restart !== false,
    },
    60_000
  );

  if (!daemonRes || daemonRes.success === false) {
    return {
      success: false,
      message: daemonRes?.message || `Daemon rejected runtime migration for VM ${vmid}.`,
    };
  }

  const updatedVms = currentVirt.vms.map((v) =>
    v.vmid === vmid ? { ...v, runtime: targetRuntime } : v
  );
  const updatedState = {
    ...state,
    virt: {
      ...currentVirt,
      enabled: true,
      vms: updatedVms,
    },
  };

  try {
    await applyDesiredState(updatedState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }

  return {
    success: true,
    nvramCopied: daemonRes.nvramCopied,
    restarted: daemonRes.restarted,
    message:
      daemonRes.message ||
      `Migrated VM ${vmid} to ${targetRuntime} runtime and updated /etc/eluvixos/virt.yaml.`,
  };
}

export async function saveVmAction(
  vm: VirtualMachine,
  options?: FingerprintOptions
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');

  // Validate ranges server-side (vmid 100–99999, cores 1–128, memory >= 128
  // MB, …): the form's min/max attributes are client-side only, and NaN or
  // negative values previously passed straight to the daemon.
  const parsedVm = VirtualMachineSchema.safeParse(vm);
  if (!parsedVm.success) {
    throw new Error(
      `Invalid VM: ${parsedVm.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`
    );
  }
  vm = parsedVm.data;

  const state = await getCurrentDesiredState();
  const currentVirt = state.virt ?? {
    enabled: true,
    defaultPool: 'tank',
    isoPool: 'tank',
    vms: [],
    containers: [],
    isos: [],
    pciDevices: [],
    backupJobs: [],
    vxlanZones: [],
  };

  // This action is the create path (the VMs page has no edit flow): an
  // existing ID must never silently overwrite that workload.
  const existingIdx = currentVirt.vms.findIndex((v) => v.vmid === vm.vmid);
  if (existingIdx >= 0) {
    throw new Error(
      `VM ${vm.vmid} already exists (${currentVirt.vms[existingIdx]?.name || 'unnamed'}). Creating a VM with an existing ID would overwrite it — pick a different ID.`
    );
  }
  const updatedVms: VirtualMachine[] = [...currentVirt.vms, vm];

  const updatedState = {
    ...state,
    capabilities: {
      firewallEnabled: state.capabilities?.firewallEnabled !== false,
      nasEnabled: Boolean(state.capabilities?.nasEnabled ?? state.nas?.enabled),
      k3sEnabled: Boolean(state.capabilities?.k3sEnabled ?? state.k3s?.enabled),
      virtEnabled: true,
      vigilanteEnabled: Boolean(state.capabilities?.vigilanteEnabled ?? state.vigilante?.enabled),
    },
    virt: {
      ...currentVirt,
      enabled: true,
      vms: updatedVms,
    },
  };

  // C-B2 (round-2 follow-up): a daemon-down apply throws 'axonwalld is
  // unreachable' — return it as a structured failure instead of
  // propagating the throw, so the page's res.success check reports it
  // instead of surfacing an unhandled rejection. Anything else rethrows.
  try {
    await applyDesiredState(updatedState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }

  // Register with daemon engine
  const { ok: regOk } = await registerVmSpecWithDaemon(vm);

  return {
    success: true,
    message:
      `VM ${vm.vmid} (${vm.name}) saved to /etc/eluvixos/virt.yaml.` +
      (!regOk
        ? ' Warning: daemon spec registration failed (daemon unreachable or refused) — re-save once the daemon is back, or the next start may boot a generic fallback VM.'
        : ''),
  };
}

export async function deleteVmAction(
  vmid: number,
  options?: FingerprintOptions
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');

  const state = await getCurrentDesiredState();
  if (!state.virt?.vms) {
    return { success: false, message: 'No VMs configured — nothing deleted.' };
  }
  if (!state.virt.vms.some((v) => v.vmid === vmid)) {
    return { success: false, message: `VM ${vmid} is not configured — nothing deleted.` };
  }

  // C-M8: refuse a stale fingerprint before the daemon unregister below —
  // otherwise the VM is unregistered and then the apply is refused, which
  // leaves the config and the daemon disagreeing.
  await assertFingerprintCurrent(options);

  // D2: deregister with the daemon BEFORE removing the config, and refuse
  // to pretend the delete happened when the daemon cannot be reached —
  // otherwise the registration (and disk) survive and re-creating the ID
  // resurrects the old VM. Best-effort stop first so a running VM is not
  // left orphaned after its spec is gone.
  await callAgentApi('/v1/virt/vms', 'POST', { action: 'stop', vmid, force: true }, 60_000);
  const unregisterResp = await callAgentApiResponse<{ success: boolean; message?: string }>(
    '/v1/virt/vms',
    'POST',
    { action: 'unregister', vmid },
    30_000
  );
  if (!unregisterResp || unregisterResp.success === false) {
    return {
      success: false,
      message: `Daemon unavailable or unregister refused — VM ${vmid} was NOT deleted; configuration and daemon registration preserved. Retry once axonwalld is reachable.`,
    };
  }

  const updatedState = {
    ...state,
    virt: {
      ...state.virt,
      vms: state.virt.vms.filter((v) => v.vmid !== vmid),
    },
  };

  // C-B2 (round-2 follow-up): a daemon-down apply throws 'axonwalld is
  // unreachable' — return it as a structured failure instead of
  // propagating the throw, so the page's res.success check reports it
  // instead of surfacing an unhandled rejection. Anything else rethrows.
  try {
    await applyDesiredState(updatedState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }
  return {
    success: true,
    message: `VM ${vmid} removed from configuration and unregistered from the daemon. NOTE: the ZVOL disk was NOT deleted and storage was not freed — re-creating VM ${vmid} will reuse the old disk.`,
  };
}

export async function getContainerListAction(): Promise<ContainerStatusItem[]> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');

  const state = await getCurrentDesiredState();
  const configuredCts = state.virt?.containers ?? [];

  const daemonResp = await callAgentApi<{ containers: ContainerStatusItem[] }>(
    '/v1/virt/containers'
  );
  // C25: same as VMs — never render configured containers as "stopped"
  // when the daemon simply did not answer.
  if (!daemonResp) {
    throw new Error('Daemon unavailable: could not load live container status from axonwalld');
  }
  const liveMap = new Map<number, ContainerStatusItem>();
  if (daemonResp?.containers) {
    for (const live of daemonResp.containers) {
      liveMap.set(live.ctid, live);
    }
  }

  return configuredCts.map((ct) => {
    const live = liveMap.get(ct.ctid);
    if (live) {
      return {
        ...live,
        name: ct.hostname,
        cores: ct.cores,
        memoryMb: ct.memoryMb,
      };
    }
    return {
      ctid: ct.ctid,
      name: ct.hostname,
      status: 'stopped',
      pid: 0,
      cores: ct.cores,
      memoryMb: ct.memoryMb,
      ipAddress: '',
      uptimeSeconds: 0,
    };
  });
}

export async function containerPowerAction(
  ctid: number,
  action: 'start' | 'stop' | 'reboot' | 'reset',
  force = false
): Promise<{ success: boolean; upid?: string; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('core-virt');

  if (action === 'start' || action === 'reboot' || action === 'reset') {
    const state = await getCurrentDesiredState();
    const ct = state.virt?.containers?.find((c) => c.ctid === ctid);
    // D1 (container shape): same discarded-register hole as VMs — a failed
    // register must abort before any stop/start, never silently proceed.
    if (!ct) {
      return {
        success: false,
        message: `Container ${ctid} is not configured — refusing to ${action}.`,
      };
    }
    const compiled = compileLxcContainer(ct);
    const registerResp = await callAgentApiResponse<{ success: boolean; message?: string }>(
      '/v1/virt/containers',
      'POST',
      {
        action: 'register',
        ctid: ct.ctid,
        spec: {
          ctid: ct.ctid,
          hostname: ct.hostname,
          cores: ct.cores,
          memoryMb: ct.memoryMb,
          configPath: `/var/lib/lxc/${ct.ctid}/config`,
          rootfsPath: compiled.rootfsPath,
          features: ct.features,
        },
      },
      30_000
    );
    if (!registerResp || registerResp.success === false) {
      return {
        success: false,
        message:
          registerResp?.message ||
          `Container ${ctid} spec registration failed${registerResp ? '' : ' (daemon unreachable)'} — ${action} aborted.`,
      };
    }
  }

  if (action === 'reboot' || action === 'reset') {
    let wasRunning: boolean | null = null;
    const liveResp = await callAgentApi<{ containers: { ctid: number; status: string }[] }>(
      '/v1/virt/containers'
    );
    if (liveResp?.containers) {
      const live = liveResp.containers.find((c) => c.ctid === ctid);
      wasRunning = live?.status === 'running';
    }
    if (wasRunning === false) {
      const startResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string }>(
        '/v1/virt/containers',
        'POST',
        { action: 'start', ctid, force },
        60_000
      );
      if (startResp) {
        return {
          success: startResp.success,
          upid: startResp.upid,
          message: startResp.message || `Container ${ctid} started (was not running).`,
        };
      }
      return {
        success: false,
        message: `Daemon unavailable: failed to start container ${ctid}.`,
      };
    }
    const stopResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string }>(
      '/v1/virt/containers',
      'POST',
      { action: 'stop', ctid, force: true },
      60_000
    );
    // D19: surface a stop failure instead of masking it with the
    // start result.
    if (!stopResp) {
      return {
        success: false,
        message: `Daemon unavailable: failed to stop container ${ctid} for restart.`,
      };
    }
    if (!stopResp.success) {
      return {
        success: false,
        message: stopResp.message || `Failed to stop container ${ctid} for restart.`,
      };
    }
    const startResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string }>(
      '/v1/virt/containers',
      'POST',
      { action: 'start', ctid, force },
      60_000
    );
    if (startResp) {
      return {
        success: startResp.success,
        upid: startResp.upid,
        message: startResp.message || `Container ${ctid} restarted.`,
      };
    }
    return {
      success: false,
      message: `Daemon unavailable: failed to restart container ${ctid}.`,
    };
  }

  const daemonResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string }>(
    '/v1/virt/containers',
    'POST',
    { action, ctid, force },
    60_000
  );

  if (daemonResp) {
    return {
      success: daemonResp.success,
      upid: daemonResp.upid,
      message: daemonResp.message || `Container ${ctid} ${action} command sent.`,
    };
  }

  return {
    success: false,
    message: `Daemon unavailable: failed to execute ${action} on container ${ctid}.`,
  };
}

export async function saveContainerAction(
  container: LxcContainer,
  options?: FingerprintOptions
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');

  // Validate ranges server-side (ctid 100–99999, cores 1–128, memory >= 256
  // MB, …): the form's min/max attributes are client-side only.
  const parsedCt = LxcContainerSchema.safeParse(container);
  if (!parsedCt.success) {
    throw new Error(
      `Invalid container: ${parsedCt.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`
    );
  }
  container = parsedCt.data;

  const state = await getCurrentDesiredState();
  const currentVirt = state.virt ?? {
    enabled: true,
    defaultPool: 'tank',
    isoPool: 'tank',
    vms: [],
    containers: [],
    isos: [],
    pciDevices: [],
    backupJobs: [],
    vxlanZones: [],
  };

  // This action is the create path (the LXC page has no edit flow): an
  // existing ID must never silently overwrite that workload.
  const existingIdx = currentVirt.containers.findIndex((c) => c.ctid === container.ctid);
  if (existingIdx >= 0) {
    throw new Error(
      `Container ${container.ctid} already exists (${currentVirt.containers[existingIdx]?.hostname || 'unnamed'}). Creating a container with an existing ID would overwrite it — pick a different ID.`
    );
  }
  const updatedCts: LxcContainer[] = [...currentVirt.containers, container];

  const updatedState = {
    ...state,
    capabilities: {
      firewallEnabled: state.capabilities?.firewallEnabled !== false,
      nasEnabled: Boolean(state.capabilities?.nasEnabled ?? state.nas?.enabled),
      k3sEnabled: Boolean(state.capabilities?.k3sEnabled ?? state.k3s?.enabled),
      virtEnabled: true,
      vigilanteEnabled: Boolean(state.capabilities?.vigilanteEnabled ?? state.vigilante?.enabled),
    },
    virt: {
      ...currentVirt,
      enabled: true,
      containers: updatedCts,
    },
  };

  // C-B2 (round-2 follow-up): a daemon-down apply throws 'axonwalld is
  // unreachable' — return it as a structured failure instead of
  // propagating the throw, so the page's res.success check reports it
  // instead of surfacing an unhandled rejection. Anything else rethrows.
  try {
    await applyDesiredState(updatedState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }

  // Register with daemon engine
  const compiled = compileLxcContainer(container);
  // D1 (container shape): surface a failed registration instead of
  // discarding it — the config is saved, but the daemon may not know it.
  const registerResp = await callAgentApiResponse<{ success: boolean; message?: string }>('/v1/virt/containers', 'POST', {
    action: 'register',
    ctid: container.ctid,
    spec: {
      ctid: container.ctid,
      hostname: container.hostname,
      cores: container.cores,
      memoryMb: container.memoryMb,
      configPath: `/var/lib/lxc/${container.ctid}/config`,
      rootfsPath: compiled.rootfsPath,
      features: container.features,
    },
  }, 30_000);

  return {
    success: true,
    message:
      `LXC Container ${container.ctid} (${container.hostname}) saved to /etc/eluvixos/virt.yaml.` +
      (!registerResp || registerResp.success === false
        ? ' Warning: daemon spec registration failed (daemon unreachable or refused) — re-save once the daemon is back.'
        : ''),
  };
}

export async function deleteContainerAction(
  ctid: number,
  options?: FingerprintOptions
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');

  const state = await getCurrentDesiredState();
  if (!state.virt?.containers) {
    return { success: false, message: 'No containers configured — nothing deleted.' };
  }
  if (!state.virt.containers.some((c) => c.ctid === ctid)) {
    return { success: false, message: `Container ${ctid} is not configured — nothing deleted.` };
  }

  // C-M8: refuse a stale fingerprint before the daemon stop below.
  await assertFingerprintCurrent(options);

  // D2: best-effort stop so a running container is not left orphaned.
  // There is no daemon container-unregister action (the daemon handler only
  // knows register/start/stop), so the registration and rootfs CANNOT be
  // removed from here — say so explicitly instead of implying a clean
  // delete. Re-creating this CTID will reuse the old rootfs.
  await callAgentApi('/v1/virt/containers', 'POST', { action: 'stop', ctid, force: true }, 60_000);

  const updatedState = {
    ...state,
    virt: {
      ...state.virt,
      containers: state.virt.containers.filter((c) => c.ctid !== ctid),
    },
  };

  // C-B2 (round-2 follow-up): a daemon-down apply throws 'axonwalld is
  // unreachable' — return it as a structured failure instead of
  // propagating the throw, so the page's res.success check reports it
  // instead of surfacing an unhandled rejection. Anything else rethrows.
  try {
    await applyDesiredState(updatedState, 120, fingerprintArg(options));
  } catch (err: any) {
    if (
      err?.message?.includes('axonwalld is unreachable') ||
      err?.message?.includes('Configuration changed since it was loaded')
    ) {
      return { success: false, message: err.message };
    }
    throw err;
  }
  return {
    success: true,
    message: `Container ${ctid} removed from configuration. NOTE: the daemon registration and rootfs were NOT removed (no container unregister action exists) and storage was not freed — re-creating CTID ${ctid} will reuse the old rootfs.`,
  };
}

export async function getPciInventoryAction(): Promise<PciDeviceItem[]> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');

  const daemonResp = await callAgentApi<{ devices: PciDeviceItem[] }>('/v1/virt/pci');
  // C25: a daemon outage used to render as "No PCI devices detected",
  // implying VT-d / IOMMU trouble that did not exist.
  if (!daemonResp?.devices) {
    throw new Error('Daemon unavailable: could not load PCI inventory from axonwalld');
  }

  return daemonResp.devices;
}

function validatePoolName(pool: string): void {
  if (!/^[a-zA-Z0-9_.-]+$/.test(pool) || pool.includes('..')) {
    throw new Error('Invalid storage pool name');
  }
}

function validateIsoFilename(filename: string): void {
  if (
    !filename ||
    filename.includes('/') ||
    filename.includes('\\') ||
    filename.includes('..') ||
    !/^[a-zA-Z0-9_.-]+$/.test(filename)
  ) {
    throw new Error('Invalid ISO filename');
  }
}

async function validateIsoDownloadUrl(rawUrl: string): Promise<void> {
  await assertSafeOutboundUrl((rawUrl || '').trim(), {
    allowHttp: true,
    allowPrivate: false,
  });
}

function validatePciBdf(bdf: string): void {
  if (!/^(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$/.test((bdf || '').trim())) {
    throw new Error('Invalid PCI BDF address');
  }
}

export async function bindPciVfioAction(
  bdf: string
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  validatePciBdf(bdf);

  const daemonResp = await callAgentApiResponse<{ success: boolean; message?: string }>('/v1/virt/pci', 'POST', {
    action: 'bind',
    bdf,
  });

  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: failed to bind ${bdf} to vfio-pci.`,
    };
  }

  return {
    success: daemonResp.success,
    message: daemonResp.message || `Device ${bdf} bound to vfio-pci.`,
  };
}

export async function unbindPciVfioAction(
  bdf: string
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  validatePciBdf(bdf);

  const daemonResp = await callAgentApiResponse<{ success: boolean; message?: string }>('/v1/virt/pci', 'POST', {
    action: 'unbind',
    bdf,
  });

  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: failed to release ${bdf} from vfio-pci.`,
    };
  }

  return {
    success: daemonResp.success,
    message: daemonResp.message || `Device ${bdf} released from vfio-pci.`,
  };
}

export async function configureSriovAction(
  bdf: string,
  numVfs: number
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  validatePciBdf(bdf);

  if (!Number.isInteger(numVfs) || numVfs < 0) {
    throw new Error(`Invalid SR-IOV VF count for ${bdf}: expected an integer >= 0, got ${numVfs}`);
  }
  let devices: PciDeviceItem[] = [];
  try {
    devices = await getPciInventoryAction();
  } catch {
    devices = [];
  }
  const device = devices.find((d) => d.bdf === bdf);
  if (device && Number.isInteger(device.sriovTotalVfs) && numVfs > device.sriovTotalVfs) {
    throw new Error(
      `Invalid SR-IOV VF count for ${bdf}: ${numVfs} exceeds the device total of ${device.sriovTotalVfs}`
    );
  }

  const daemonResp = await callAgentApiResponse<{ success: boolean; message?: string }>('/v1/virt/pci', 'POST', {
    action: 'sriov',
    bdf,
    numVfs,
  });

  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: failed to configure SR-IOV on ${bdf}.`,
    };
  }

  return {
    success: daemonResp.success,
    message: daemonResp.message || `SR-IOV configured with ${numVfs} VFs on ${bdf}.`,
  };
}

export async function getIsoListAction(pool?: string): Promise<IsoItem[]> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');
  if (pool) {
    validatePoolName(pool);
  }

  const path = pool ? `/v1/virt/isos?pool=${encodeURIComponent(pool)}` : '/v1/virt/isos';
  const daemonResp = await callAgentApi<{ isos?: IsoItem[] | null }>(path);
  // C25: never render "No ISO images found" for a daemon outage.
  if (!daemonResp) {
    throw new Error('Daemon unavailable: could not load ISO images from axonwalld');
  }
  return Array.isArray(daemonResp.isos) ? daemonResp.isos : [];
}

export async function downloadIsoAction(
  url: string,
  filename: string,
  pool: string,
  sha256?: string
): Promise<{ success: boolean; upid?: string; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  validatePoolName(pool);
  validateIsoFilename(filename);
  await validateIsoDownloadUrl(url);

  const daemonResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string }>(
    '/v1/virt/isos',
    'POST',
    { url, filename, pool, sha256 },
    120_000
  );

  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: failed to start ISO download for ${filename}.`,
    };
  }

  return {
    success: daemonResp.success,
    upid: daemonResp.upid,
    message: daemonResp.message || `ISO download started for ${filename}.`,
  };
}

export async function getBackupListAction(pool?: string): Promise<BackupItem[]> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');
  if (pool) {
    validatePoolName(pool);
  }

  const path = pool ? `/v1/virt/backups?pool=${encodeURIComponent(pool)}` : '/v1/virt/backups';
  const daemonResp = await callAgentApi<{ backups: BackupItem[] }>(path);
  // C25: never render "No backup archives found" for a daemon outage.
  if (!daemonResp?.backups) {
    throw new Error('Daemon unavailable: could not load backups from axonwalld');
  }
  return daemonResp.backups;
}

export async function triggerBackupAction(
  targetType: 'vm' | 'lxc',
  targetId: number,
  pool?: string,
  destType?: string
): Promise<{ success: boolean; upid?: string; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('core-virt');
  if (pool) {
    validatePoolName(pool);
  }

  const daemonResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string }>(
    '/v1/virt/backups',
    'POST',
    { targetType, targetId, pool: pool || 'tank', destType: destType || 'local-zfs' },
    120_000
  );

  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: failed to trigger backup job for ${targetType} ${targetId}.`,
    };
  }

  return {
    success: daemonResp.success,
    upid: daemonResp.upid,
    message: daemonResp.message || `Backup job triggered for ${targetType} ${targetId}.`,
  };
}

export async function restoreBackupAction(
  archivePath: string,
  targetType: 'vm' | 'lxc',
  targetId: number,
  pool?: string
): Promise<{ success: boolean; upid?: string; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  if (pool) validatePoolName(pool);
  if (!archivePath || archivePath.includes('..')) {
    throw new Error('Invalid backup archive path');
  }

  const daemonResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string; error?: string }>(
    '/v1/virt/backups',
    'POST',
    { action: 'restore', archivePath, targetType, targetId, pool: pool || 'tank' },
    120_000
  );
  if (!daemonResp) {
    return { success: false, message: `Daemon unavailable: backup restore for ${targetType} ${targetId} did not run.` };
  }
  return {
    success: Boolean(daemonResp.success),
    upid: daemonResp.upid,
    message: daemonResp.message || daemonResp.error || `Restored ${targetType} ${targetId} from ${archivePath}.`,
  };
}

export async function pruneBackupsAction(
  pool: string,
  keepLast: number
): Promise<{ success: boolean; pruned?: number; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  validatePoolName(pool || 'tank');
  const safeKeep = Math.max(1, Math.min(365, Math.floor(Number(keepLast) || 5)));

  const daemonResp = await callAgentApiResponse<{ success: boolean; pruned?: number; message?: string; error?: string }>(
    '/v1/virt/backups',
    'POST',
    { action: 'prune', pool: pool || 'tank', keepLast: safeKeep },
    120_000
  );
  if (!daemonResp) {
    return { success: false, message: 'Daemon unavailable: GFS backup retention prune did not run.' };
  }
  return {
    success: Boolean(daemonResp.success),
    pruned: daemonResp.pruned,
    message:
      daemonResp.message ||
      daemonResp.error ||
      `Pruned old archives in /mnt/${pool || 'tank'}/backups (kept last ${safeKeep}).`,
  };
}

export async function manageWorkloadSnapshotAction(
  action: 'create' | 'rollback',
  targetType: 'vm' | 'lxc',
  targetId: number,
  label: string
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'operator');
  await assertPluginEnabled('core-virt');
  if (!/^[a-zA-Z0-9_.-]{1,64}$/.test((label || '').trim())) {
    throw new Error('Snapshot label must be 1–64 alphanumeric, dash, dot, or underscore characters');
  }
  const daemonResp = await callAgentApiResponse<{ success: boolean; message?: string; error?: string }>(
    '/v1/virt/snapshots',
    'POST',
    { action, targetType, targetId, label: label.trim() },
    120_000
  );
  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: ${targetType} ${targetId} snapshot ${action} did not run.`,
    };
  }
  return {
    success: Boolean(daemonResp.success),
    message: daemonResp.message || daemonResp.error || `Workload ${targetType} ${targetId} snapshot ${action} complete.`,
  };
}

export async function cloneVmAction(
  sourceVmid: number,
  newVmid: number,
  newName: string,
  linked = true
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  const cleanName = (newName || '').trim().toLowerCase().replace(/[^a-z0-9_.-]/g, '-');
  if (!Number.isInteger(sourceVmid) || sourceVmid < 100 || sourceVmid > 99999) {
    throw new Error('Source VMID must be an integer between 100 and 99999');
  }
  if (!Number.isInteger(newVmid) || newVmid < 100 || newVmid > 99999) {
    throw new Error('New VMID must be an integer between 100 and 99999');
  }
  if (!cleanName) {
    throw new Error('Clone name is required');
  }
  const daemonResp = await callAgentApiResponse<{ success: boolean; message?: string; error?: string }>(
    '/v1/virt/clone',
    'POST',
    { sourceVmid, newVmid, newName: cleanName, linked },
    120_000
  );
  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: instant ZFS clone of VM ${sourceVmid} -> ${newVmid} did not run.`,
    };
  }
  return {
    success: Boolean(daemonResp.success),
    message: daemonResp.message || daemonResp.error || `Cloned VM ${sourceVmid} -> VM ${newVmid} (${cleanName}).`,
  };
}

export async function liveMigrateVmAction(
  vmid: number,
  targetPeerIp: string
): Promise<{ success: boolean; upid?: string; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  const peer = (targetPeerIp || '').trim();
  if (!/^[a-zA-Z0-9.:-]+$/.test(peer)) {
    throw new Error('Invalid target peer IP/hostname');
  }
  const daemonResp = await callAgentApiResponse<{ success: boolean; upid?: string; message?: string; error?: string }>(
    '/v1/virt/migrate',
    'POST',
    { vmid, targetPeerIp: peer },
    120_000
  );
  if (!daemonResp) {
    return {
      success: false,
      message: `Daemon unavailable: live migration of VM ${vmid} to ${peer} did not start.`,
    };
  }
  return {
    success: Boolean(daemonResp.success),
    upid: daemonResp.upid,
    message: daemonResp.message || daemonResp.error || `Started live migration of VM ${vmid} to ${peer}.`,
  };
}

export interface QgaGuestInterface {
  name: string;
  hardwareAddress?: string;
  ipAddresses?: Array<{ ipAddress: string; ipAddressType: string; prefix: number }>;
}

export async function getVmQgaInterfacesAction(
  vmid: number
): Promise<{ success: boolean; interfaces: QgaGuestInterface[]; error?: string }> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');
  const daemonResp = await callAgentApi<{ success?: boolean; interfaces?: QgaGuestInterface[]; error?: string }>(
    `/v1/virt/qga?vmid=${encodeURIComponent(String(vmid))}`
  );
  if (!daemonResp) {
    return { success: false, interfaces: [], error: 'Daemon unavailable' };
  }
  return {
    success: daemonResp.success !== false,
    interfaces: Array.isArray(daemonResp.interfaces) ? daemonResp.interfaces : [],
    error: daemonResp.error,
  };
}

export async function exportVmLibvirtXmlAction(
  vmid: number
): Promise<{ success: boolean; xml?: string; error?: string }> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');
  const daemonResp = await callAgentApi<{ success?: boolean; xml?: string; domainXml?: string; libvirtXml?: string; error?: string }>(
    `/v1/virt/libvirt-xml?vmid=${encodeURIComponent(String(vmid))}`
  );
  if (!daemonResp) {
    return { success: false, error: 'Daemon unavailable' };
  }
  const xml = daemonResp.xml || daemonResp.domainXml || daemonResp.libvirtXml;
  if (!xml) {
    return { success: false, error: daemonResp.error || `No libvirt domain XML returned for VM ${vmid}` };
  }
  return { success: true, xml };
}

export async function getTaskListAction(): Promise<TaskItem[]> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');

  const daemonResp = await callAgentApi<{ tasks: TaskItem[] }>('/v1/tasks');
  // C25: never render an empty task list for a daemon outage.
  if (!daemonResp?.tasks) {
    throw new Error('Daemon unavailable: could not load tasks from axonwalld');
  }
  return daemonResp.tasks;
}

export interface VirtBackupScheduleItem {
  id: string;
  name: string;
  enabled: boolean;
  targetType: 'vm' | 'lxc' | 'all';
  targetIds: number[];
  pool: string;
  destType: 'local' | 's3' | 'nfs';
  intervalHours: number;
  keepLast: number;
  lastRunUnix?: number;
  lastStatus?: string;
  lastError?: string;
}

export async function getBackupSchedulesAction(): Promise<VirtBackupScheduleItem[]> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('core-virt');
  const daemonResp = await callAgentApi<{ schedules?: VirtBackupScheduleItem[] }>('/v1/virt/backup-schedules');
  return Array.isArray(daemonResp?.schedules) ? daemonResp.schedules : [];
}

export async function upsertBackupScheduleAction(
  schedule: Partial<VirtBackupScheduleItem>
): Promise<{ success: boolean; schedule?: VirtBackupScheduleItem; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  const daemonResp = await callAgentApiResponse<{
    success?: boolean;
    schedule?: VirtBackupScheduleItem;
    error?: string;
  }>('/v1/virt/backup-schedules', 'POST', schedule, 30_000);
  if (!daemonResp) {
    return { success: false, message: 'Daemon unavailable: backup schedule not saved.' };
  }
  return {
    success: Boolean(daemonResp.success),
    schedule: daemonResp.schedule,
    message: daemonResp.error || `Saved backup schedule ${daemonResp.schedule?.name || ''}.`,
  };
}

export async function deleteBackupScheduleAction(
  id: string
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  const daemonResp = await callAgentApiResponse<{ success?: boolean; error?: string }>(
    `/v1/virt/backup-schedules?id=${encodeURIComponent(id)}`,
    'DELETE',
    undefined,
    15_000
  );
  if (!daemonResp) {
    return { success: false, message: 'Daemon unavailable: schedule not deleted.' };
  }
  return {
    success: Boolean(daemonResp.success),
    message: daemonResp.error || `Deleted backup schedule ${id}.`,
  };
}

export async function importProxmoxVmAction(req: {
  vmid: number;
  name?: string;
  pool?: string;
  qmConf: string;
  diskPath?: string;
  dryRun?: boolean;
}): Promise<{ success: boolean; dryRun?: boolean; message: string; spec?: any; plan?: any }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('core-virt');
  if (!Number.isInteger(req.vmid) || req.vmid < 100 || req.vmid > 99999) {
    throw new Error('VMID must be an integer between 100 and 99999');
  }
  if (req.pool && !/^[a-zA-Z0-9_.-]+$/.test(req.pool)) {
    throw new Error('Invalid ZFS pool name');
  }
  if (req.diskPath && req.diskPath.includes('..')) {
    throw new Error('diskPath must not contain path traversal (..)');
  }
  if (!req.qmConf?.trim()) {
    throw new Error('Proxmox qm.conf content is required');
  }
  const daemonResp = await callAgentApiResponse<{
    success?: boolean;
    dryRun?: boolean;
    message?: string;
    error?: string;
    spec?: any;
    plan?: any;
  }>('/v1/virt/import/proxmox', 'POST', req, 300_000);
  if (!daemonResp) {
    return { success: false, message: 'Daemon unavailable: Proxmox VM import did not run.' };
  }
  return {
    success: Boolean(daemonResp.success),
    dryRun: daemonResp.dryRun,
    spec: daemonResp.spec,
    plan: daemonResp.plan,
    message: daemonResp.message || daemonResp.error || `Processed Proxmox import for VM ${req.vmid}.`,
  };
}
