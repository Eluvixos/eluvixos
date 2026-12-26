'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import {
  Activity,
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Cloud,
  Cpu,
  FileCode2,
  FolderOpen,
  HardDrive,
  MemoryStick,
  Network,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Shield,
  ShieldAlert,
  Sliders,
  Terminal,
  Trash2,
  Usb,
} from 'lucide-react';
import {
  getVmDetailAction,
  updateVmAction,
  restartVmAction,
  migrateVmRuntimeAction,
  exportVmLibvirtXmlAction,
  type VmDetailResult,
} from '@/server/virt';
import { getCurrentDesiredState } from '@/server/agent';
import { isPluginEnabled } from '@eluvixos/lib/plugins';
import {
  VirtualMachineSchema,
  type CloudInitConfig,
  type VirtioFsShare,
  type VirtualMachine,
  type VmDisk,
  type VmNic,
} from '@eluvixos/lib/schemas';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';

type TreeSection =
  | 'overview'
  | 'cpus'
  | 'memory'
  | 'boot'
  | 'firmware'
  | 'watchdog'
  | `disk-${number}`
  | `nic-${number}`
  | 'virtiofs'
  | 'pci'
  | 'usb'
  | 'fwcfg'
  | 'cloudinit'
  | 'xml';

const inputCls =
  'w-full px-3 py-2 text-sm bg-slate-950 border border-slate-800 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500 disabled:opacity-60 disabled:cursor-not-allowed';
const labelCls = 'block text-xs font-medium text-slate-400 mb-1.5';

function makeReadOnlyEdgeVm(vmid: number, detail: VmDetailResult): VirtualMachine {
  return VirtualMachineSchema.parse({
    vmid,
    name: detail.live?.name || 'axonwall-edge-ngfw',
    description: 'Hosted Edge NGFW UKI Virtual Machine (VM 100)',
    osType: 'linux',
    bios: 'ovmf',
    sockets: 1,
    cores: detail.live?.cores || 1,
    memoryMb: detail.live?.memoryMb || 1024,
    diskless: true,
    watchdog: 'i6300esb',
    agent: Boolean(detail.live?.agentRunning),
    enabled: true,
    autostart: true,
  });
}

export default function VmHardwareEditorPage() {
  const params = useParams<{ vmid: string }>();
  const vmidNum = Number.parseInt(String(params?.vmid ?? ''), 10);

  const [detail, setDetail] = useState<VmDetailResult | null>(null);
  const [originalVm, setOriginalVm] = useState<VirtualMachine | null>(null);
  const [draft, setDraft] = useState<VirtualMachine | null>(null);
  const [selected, setSelected] = useState<TreeSection>('overview');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [restartRequired, setRestartRequired] = useState(false);
  const [showAddMenu, setShowAddMenu] = useState(false);
  const [validationErrors, setValidationErrors] = useState<string[]>([]);
  const [statusBanner, setStatusBanner] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [libvirtXml, setLibvirtXml] = useState<string>('');
  const [xmlLoading, setXmlLoading] = useState(false);
  const [libvirtEnabled, setLibvirtEnabled] = useState(false);
  const [migratingRuntime, setMigratingRuntime] = useState(false);

  const loadData = useCallback(async () => {
    if (!Number.isInteger(vmidNum) || vmidNum < 100) {
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      const [res, desiredState] = await Promise.all([
        getVmDetailAction(vmidNum),
        getCurrentDesiredState(),
      ]);
      setDetail(res);
      setLibvirtEnabled(isPluginEnabled('libvirt', desiredState));
      const loadedVm = res.vm ?? (res.managedBy === 'hostedEdge' ? makeReadOnlyEdgeVm(vmidNum, res) : null);
      setOriginalVm(loadedVm);
      setDraft(loadedVm ? structuredClone(loadedVm) : null);
      setValidationErrors([]);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to load VM hardware configuration';
      setStatusBanner({ type: 'error', message: msg });
    } finally {
      setLoading(false);
    }
  }, [vmidNum]);

  const { getFingerprint, refreshFingerprint } = useDesiredStateApply({
    onConfigChanged: () => {
      void loadData();
    },
  });

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const loadXml = useCallback(async () => {
    if (!Number.isInteger(vmidNum) || vmidNum < 100) return;
    try {
      setXmlLoading(true);
      const res = await exportVmLibvirtXmlAction(vmidNum);
      if (res.success && res.xml) {
        setLibvirtXml(res.xml);
      } else {
        setLibvirtXml(res.error || `No libvirt XML available for VM ${vmidNum}`);
      }
    } catch (err: unknown) {
      setLibvirtXml(err instanceof Error ? err.message : 'Failed to load libvirt XML');
    } finally {
      setXmlLoading(false);
    }
  }, [vmidNum]);

  useEffect(() => {
    if (selected === 'xml') {
      void loadXml();
    }
  }, [selected, loadXml]);

  const dirty = useMemo(() => {
    if (!originalVm || !draft) return false;
    return JSON.stringify(originalVm) !== JSON.stringify(draft);
  }, [originalVm, draft]);

  const readOnly = Boolean(detail?.readOnly);

  const handleApply = async () => {
    if (!draft || readOnly) return;
    const parsed = VirtualMachineSchema.safeParse(draft);
    if (!parsed.success) {
      setValidationErrors(parsed.error.issues.map((i) => `${i.path.join('.') || 'vm'}: ${i.message}`));
      return;
    }
    setValidationErrors([]);
    try {
      setSaving(true);
      const res = await updateVmAction(parsed.data, {
        expectedFingerprint: getFingerprint() ?? undefined,
      });
      setStatusBanner({ type: res.success ? 'success' : 'error', message: res.message });
      if (res.success) {
        setRestartRequired(Boolean(res.restartRequired));
        await refreshFingerprint();
        await loadData();
      }
    } catch (err: unknown) {
      setStatusBanner({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to update VM',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleRevert = () => {
    if (!originalVm) return;
    setDraft(structuredClone(originalVm));
    setValidationErrors([]);
    setStatusBanner(null);
  };

  const handleRestartNow = async () => {
    try {
      setRestarting(true);
      const res = await restartVmAction(vmidNum);
      setStatusBanner({ type: res.success ? 'success' : 'error', message: res.message });
      if (res.success) {
        setRestartRequired(false);
        await loadData();
      }
    } catch (err: unknown) {
      setStatusBanner({
        type: 'error',
        message: err instanceof Error ? err.message : 'Failed to restart VM',
      });
    } finally {
      setRestarting(false);
    }
  };

  const handleMigrateRuntime = async (target: 'libvirt' | 'native') => {
    if (!draft || readOnly || draft.vmid === 100) return;
    try {
      setMigratingRuntime(true);
      const res = await migrateVmRuntimeAction(draft.vmid, target, {
        expectedFingerprint: getFingerprint() ?? undefined,
        restart: true,
      });
      setStatusBanner({ type: res.success ? 'success' : 'error', message: res.message });
      if (res.success) {
        setRestartRequired(false);
        await refreshFingerprint();
        await loadData();
      }
    } catch (err: unknown) {
      setStatusBanner({
        type: 'error',
        message: err instanceof Error ? err.message : 'Runtime migration failed',
      });
    } finally {
      setMigratingRuntime(false);
    }
  };

  const addDisk = () => {
    if (!draft || readOnly) return;
    const idx = draft.disks.length;
    const nextDisk: VmDisk = {
      name: `disk${idx}`,
      pool: 'tank',
      sizeGb: 32,
      bus: 'virtio',
      cache: 'none',
      discard: true,
      iopsReadLimit: 0,
      iopsWriteLimit: 0,
      readOnly: false,
      backup: true,
    };
    setDraft({ ...draft, disks: [...draft.disks, nextDisk] });
    setSelected(`disk-${idx}`);
    setShowAddMenu(false);
  };

  const removeDisk = (idx: number) => {
    if (!draft || readOnly) return;
    const next = draft.disks.filter((_, i) => i !== idx);
    setDraft({ ...draft, disks: next });
    if (selected === `disk-${idx}`) {
      setSelected(next.length > 0 ? `disk-${Math.max(0, idx - 1)}` : 'overview');
    }
  };

  const addNic = () => {
    if (!draft || readOnly) return;
    const idx = draft.nics.length;
    const nextNic: VmNic = {
      mac: '',
      bridge: 'br0',
      model: 'virtio',
      firewall: true,
      securityGroups: [],
      rateLimitMbps: 0,
      attachMode: 'bridge',
    };
    setDraft({ ...draft, nics: [...draft.nics, nextNic] });
    setSelected(`nic-${idx}`);
    setShowAddMenu(false);
  };

  const removeNic = (idx: number) => {
    if (!draft || readOnly) return;
    const next = draft.nics.filter((_, i) => i !== idx);
    setDraft({ ...draft, nics: next });
    if (selected === `nic-${idx}`) {
      setSelected(next.length > 0 ? `nic-${Math.max(0, idx - 1)}` : 'overview');
    }
  };

  const addShare = () => {
    if (!draft || readOnly) return;
    const existing = draft.virtioFsShares ?? [];
    const nextShare: VirtioFsShare = {
      tag: `share${existing.length}`,
      hostPath: '/mnt/tank/share',
      cacheMode: 'auto',
      readOnly: false,
    };
    setDraft({ ...draft, virtioFsShares: [...existing, nextShare] });
    setSelected('virtiofs');
    setShowAddMenu(false);
  };

  const addPciDevice = () => {
    if (!draft || readOnly) return;
    setDraft({ ...draft, pciPassthrough: [...draft.pciPassthrough, '0000:00:00.0'] });
    setSelected('pci');
    setShowAddMenu(false);
  };

  const addUsbDevice = () => {
    if (!draft || readOnly) return;
    setDraft({ ...draft, usbPassthrough: [...draft.usbPassthrough, ''] });
    setSelected('usb');
    setShowAddMenu(false);
  };

  const addFwCfg = () => {
    if (!draft || readOnly) return;
    const existing = draft.fwCfg ?? [];
    setDraft({
      ...draft,
      fwCfg: [...existing, { name: 'opt/org.axonwall/custom', file: '/var/lib/eluvixos/fwcfg/custom.cfg' }],
    });
    setSelected('fwcfg');
    setShowAddMenu(false);
  };

  if (loading && !draft) {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-3">
          <Link href="/compute/vms" className="text-sm text-cyan-400 hover:text-cyan-300 flex items-center gap-1.5">
            <ArrowLeft className="w-4 h-4" />
            Back to Virtual Machines
          </Link>
        </div>
        <div className="p-12 text-center rounded-xl bg-slate-900/60 border border-slate-800/80 text-slate-400">
          Loading VM {vmidNum} hardware tree...
        </div>
      </div>
    );
  }

  if (!draft) {
    return (
      <div className="space-y-6">
        <Link href="/compute/vms" className="text-sm text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5">
          <ArrowLeft className="w-4 h-4" />
          Back to Virtual Machines
        </Link>
        {statusBanner && (
          <div className="p-4 rounded-lg border bg-rose-500/10 border-rose-500/30 text-rose-400 text-sm">
            {statusBanner.message}
          </div>
        )}
        <div className="p-10 text-center rounded-xl bg-slate-900/60 border border-slate-800/80 text-slate-400">
          VM {Number.isInteger(vmidNum) ? vmidNum : ''} was not found in <code className="text-slate-300">/etc/eluvixos/virt.yaml</code>.
        </div>
      </div>
    );
  }

  const updateDisk = (idx: number, patch: Partial<VmDisk>) => {
    if (readOnly) return;
    const next = draft.disks.map((d, i) => (i === idx ? { ...d, ...patch } : d));
    setDraft({ ...draft, disks: next });
  };

  const updateNic = (idx: number, patch: Partial<VmNic>) => {
    if (readOnly) return;
    const next = draft.nics.map((n, i) => (i === idx ? { ...n, ...patch } : n));
    setDraft({ ...draft, nics: next });
  };

  const updateCloudInit = (patch: Partial<CloudInitConfig>) => {
    if (readOnly) return;
    const base: CloudInitConfig = draft.cloudInit ?? {
      user: 'axonadmin',
      sshAuthorizedKeys: [],
      ipConfig: 'dhcp',
      nameservers: [],
    };
    setDraft({ ...draft, cloudInit: { ...base, ...patch } });
  };

  const treeItemCls = (id: TreeSection) =>
    `w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-left text-sm transition-colors ${
      selected === id
        ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-medium'
        : 'text-slate-300 hover:bg-slate-800/70 border border-transparent'
    }`;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <Link
            href="/compute/vms"
            className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-400 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Virtual Machines
          </Link>
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
              <Cpu className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-2xl font-bold tracking-tight text-slate-100">
                  {draft.name} <span className="text-slate-500 font-mono text-lg">#{draft.vmid}</span>
                </h1>
                {detail?.live && (
                  <span
                    className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium ${
                      detail.live.status === 'running'
                        ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                        : 'bg-slate-800 text-slate-400 border border-slate-700'
                    }`}
                  >
                    <Activity className="w-3 h-3" />
                    {detail.live.status}
                  </span>
                )}
                {detail?.managedBy === 'hostedEdge' && (
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-amber-500/10 text-amber-300 border border-amber-500/30">
                    Hosted Edge
                  </span>
                )}
              </div>
              <p className="text-sm text-slate-400">
                virt-manager hardware details view backed by <code className="text-slate-300">/etc/eluvixos/virt.yaml</code>
              </p>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <button
              type="button"
              disabled={readOnly}
              onClick={() => setShowAddMenu((v) => !v)}
              className="flex items-center gap-2 px-3 py-2 text-sm font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg text-slate-200 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <Plus className="w-4 h-4 text-cyan-400" />
              Add Hardware
            </button>
            {showAddMenu && !readOnly && (
              <div className="absolute right-0 mt-1.5 w-48 z-30 rounded-xl bg-slate-900 border border-slate-700 shadow-2xl py-1">
                <button type="button" onClick={addDisk} className="w-full px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800">
                  Disk (ZFS ZVOL)
                </button>
                <button type="button" onClick={addNic} className="w-full px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800">
                  Network NIC
                </button>
                <button type="button" onClick={addShare} className="w-full px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800">
                  VirtioFS Share
                </button>
                <button type="button" onClick={addPciDevice} className="w-full px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800">
                  PCI Host Device
                </button>
                <button type="button" onClick={addUsbDevice} className="w-full px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800">
                  USB Host Device
                </button>
                <button type="button" onClick={addFwCfg} className="w-full px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800">
                  fw_cfg Entry
                </button>
              </div>
            )}
          </div>

          <button
            type="button"
            disabled={!dirty || saving || readOnly}
            onClick={handleRevert}
            className="flex items-center gap-1.5 px-3 py-2 text-sm font-medium bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <RotateCcw className="w-4 h-4" />
            Revert
          </button>

          <button
            type="button"
            disabled={!dirty || saving || readOnly}
            onClick={handleApply}
            className="flex items-center gap-1.5 px-4 py-2 text-sm font-medium bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg disabled:opacity-40 disabled:cursor-not-allowed shadow-lg shadow-cyan-900/20"
          >
            <Save className="w-4 h-4" />
            {saving ? 'Applying...' : 'Apply'}
          </button>
        </div>
      </div>

      {/* Read-only Hosted Edge Banner */}
      {readOnly && (
        <div className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-lg border bg-amber-500/10 border-amber-500/30 text-amber-300 text-sm">
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 flex-shrink-0" />
            <span>
              Managed by Hosted Edge. Edit hardware, UKI slot, runtime, WAN/LAN, and edge firewall settings in Hosted Edge Settings.
            </span>
          </div>
          <Link
            href="/compute/hosted-edge"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-amber-500/20 hover:bg-amber-500/30 text-amber-100 border border-amber-400/40"
          >
            Open Hosted Edge Settings →
          </Link>
        </div>
      )}

      {/* Status & Restart Required Banner */}
      {statusBanner && (
        <div
          className={`flex flex-wrap items-center gap-3 p-4 rounded-lg border text-sm ${
            statusBanner.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
          }`}
        >
          {statusBanner.type === 'success' ? (
            <CheckCircle2 className="w-5 h-5 flex-shrink-0" />
          ) : (
            <AlertCircle className="w-5 h-5 flex-shrink-0" />
          )}
          <span className="flex-1">{statusBanner.message}</span>
          {restartRequired && !readOnly && (
            <button
              type="button"
              disabled={restarting}
              onClick={handleRestartNow}
              className="px-3 py-1.5 text-xs font-medium bg-amber-600 hover:bg-amber-500 text-white rounded-lg disabled:opacity-50"
            >
              {restarting ? 'Restarting...' : 'Restart now'}
            </button>
          )}
          <button type="button" onClick={() => setStatusBanner(null)} className="text-slate-400 hover:text-slate-200">
            &times;
          </button>
        </div>
      )}

      {/* Inline Validation Issues */}
      {validationErrors.length > 0 && (
        <div className="p-4 rounded-lg border bg-rose-500/10 border-rose-500/30 text-rose-300 text-sm space-y-1">
          <div className="font-semibold">Validation errors:</div>
          <ul className="list-disc list-inside space-y-0.5 text-xs">
            {validationErrors.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Two-pane Hardware Tree & Details Editor */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Hardware Tree */}
        <aside className="lg:col-span-4 xl:col-span-3 rounded-xl bg-slate-900/60 border border-slate-800/80 p-3 space-y-1 h-fit">
          <div className="px-2 py-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Hardware &amp; Options
          </div>
          <button type="button" onClick={() => setSelected('overview')} className={treeItemCls('overview')}>
            <span className="flex items-center gap-2"><Sliders className="w-4 h-4" />Overview</span>
          </button>
          <button type="button" onClick={() => setSelected('cpus')} className={treeItemCls('cpus')}>
            <span className="flex items-center gap-2"><Cpu className="w-4 h-4" />CPUs</span>
            <span className="text-xs text-slate-500">{draft.sockets * draft.cores} vCPU</span>
          </button>
          <button type="button" onClick={() => setSelected('memory')} className={treeItemCls('memory')}>
            <span className="flex items-center gap-2"><MemoryStick className="w-4 h-4" />Memory</span>
            <span className="text-xs text-slate-500">{draft.memoryMb} MiB</span>
          </button>
          <button type="button" onClick={() => setSelected('boot')} className={treeItemCls('boot')}>
            <span className="flex items-center gap-2"><Terminal className="w-4 h-4" />Boot Options</span>
          </button>
          <button type="button" onClick={() => setSelected('firmware')} className={treeItemCls('firmware')}>
            <span className="flex items-center gap-2"><Shield className="w-4 h-4" />Firmware &amp; TPM</span>
            <span className="text-xs uppercase text-slate-500">{draft.bios}</span>
          </button>
          <button type="button" onClick={() => setSelected('watchdog')} className={treeItemCls('watchdog')}>
            <span className="flex items-center gap-2"><Activity className="w-4 h-4" />Watchdog</span>
            <span className="text-xs text-slate-500">{draft.watchdog ?? 'none'}</span>
          </button>

          <div className="pt-2 px-2 py-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Storage &amp; Network
          </div>
          {draft.disks.map((d, idx) => (
            <div key={idx} className="flex items-center gap-1">
              <button type="button" onClick={() => setSelected(`disk-${idx}`)} className={treeItemCls(`disk-${idx}`)}>
                <span className="flex items-center gap-2 truncate">
                  <HardDrive className="w-4 h-4 flex-shrink-0" />
                  <span className="truncate">{d.name || `disk${idx}`}</span>
                </span>
                <span className="text-xs text-slate-500">{d.sizeGb}G</span>
              </button>
              {!readOnly && (
                <button
                  type="button"
                  title="Remove Disk"
                  onClick={() => removeDisk(idx)}
                  className="p-2 text-slate-500 hover:text-rose-400"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ))}

          {draft.nics.map((n, idx) => (
            <div key={idx} className="flex items-center gap-1">
              <button type="button" onClick={() => setSelected(`nic-${idx}`)} className={treeItemCls(`nic-${idx}`)}>
                <span className="flex items-center gap-2 truncate">
                  <Network className="w-4 h-4 flex-shrink-0" />
                  <span className="truncate">NIC {idx}: {n.bridge}</span>
                </span>
                <span className="text-xs text-slate-500">{n.model}</span>
              </button>
              {!readOnly && (
                <button
                  type="button"
                  title="Remove NIC"
                  onClick={() => removeNic(idx)}
                  className="p-2 text-slate-500 hover:text-rose-400"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ))}

          <div className="pt-2 px-2 py-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Devices &amp; Cloud-Init
          </div>
          <button type="button" onClick={() => setSelected('virtiofs')} className={treeItemCls('virtiofs')}>
            <span className="flex items-center gap-2"><FolderOpen className="w-4 h-4" />VirtioFS Shares</span>
            <span className="text-xs text-slate-500">{draft.virtioFsShares?.length ?? 0}</span>
          </button>
          <button type="button" onClick={() => setSelected('pci')} className={treeItemCls('pci')}>
            <span className="flex items-center gap-2"><Cpu className="w-4 h-4" />PCI Host Devices</span>
            <span className="text-xs text-slate-500">{draft.pciPassthrough.length}</span>
          </button>
          <button type="button" onClick={() => setSelected('usb')} className={treeItemCls('usb')}>
            <span className="flex items-center gap-2"><Usb className="w-4 h-4" />USB Host Devices</span>
            <span className="text-xs text-slate-500">{draft.usbPassthrough.length}</span>
          </button>
          <button type="button" onClick={() => setSelected('fwcfg')} className={treeItemCls('fwcfg')}>
            <span className="flex items-center gap-2"><FileCode2 className="w-4 h-4" />fw_cfg Entries</span>
            <span className="text-xs text-slate-500">{draft.fwCfg?.length ?? 0}</span>
          </button>
          <button type="button" onClick={() => setSelected('cloudinit')} className={treeItemCls('cloudinit')}>
            <span className="flex items-center gap-2"><Cloud className="w-4 h-4" />Cloud-Init</span>
          </button>
          <button type="button" onClick={() => setSelected('xml')} className={treeItemCls('xml')}>
            <span className="flex items-center gap-2"><FileCode2 className="w-4 h-4" />Libvirt XML</span>
          </button>
        </aside>

        {/* Right Details Form Pane */}
        <section className="lg:col-span-8 xl:col-span-9 rounded-xl bg-slate-900/60 border border-slate-800/80 p-6 space-y-6">
          {selected === 'overview' && (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-slate-100">Overview</h2>
              {detail?.live && (
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 p-3.5 rounded-lg bg-slate-950/70 border border-slate-800 text-xs">
                  <div>
                    <div className="text-slate-500">Live Status</div>
                    <div className="text-slate-200 font-medium mt-0.5">{detail.live.status}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">PID</div>
                    <div className="text-slate-200 font-mono mt-0.5">{detail.live.pid || '—'}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Uptime</div>
                    <div className="text-slate-200 font-mono mt-0.5">{detail.live.uptimeSeconds}s</div>
                  </div>
                  <div>
                    <div className="text-slate-500">QGA Running</div>
                    <div className="text-slate-200 mt-0.5">{detail.live.agentRunning ? 'Yes' : 'No'}</div>
                  </div>
                </div>
              )}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className={labelCls}>VM Name</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>OS Type</label>
                  <select
                    disabled={readOnly}
                    value={draft.osType}
                    onChange={(e) => setDraft({ ...draft, osType: e.target.value as VirtualMachine['osType'] })}
                    className={inputCls}
                  >
                    <option value="linux">Linux</option>
                    <option value="windows">Windows</option>
                    <option value="freebsd">FreeBSD</option>
                    <option value="other">Other</option>
                  </select>
                </div>
                <div>
                  <label className={labelCls}>Runtime</label>
                  <select
                    disabled={readOnly || draft.vmid === 100 || !libvirtEnabled}
                    value={draft.runtime ?? 'native'}
                    onChange={(e) =>
                      setDraft({ ...draft, runtime: e.target.value as VirtualMachine['runtime'] })
                    }
                    title={
                      draft.vmid === 100
                        ? 'Hosted Edge VM 100 must remain on native runtime in this phase.'
                        : !libvirtEnabled
                          ? "Enable the 'libvirt' plugin in System -> Plugins to select libvirt runtime."
                          : 'Select hypervisor runtime backend for this VM'
                    }
                    className={inputCls}
                  >
                    <option value="native">native (EluvixOS QEMU)</option>
                    <option value="libvirt">libvirt (virtqemud / virsh)</option>
                  </select>
                  {draft.vmid === 100 ? (
                    <p className="text-[11px] text-amber-300/80 mt-1">
                      Hosted Edge VM 100 stays on native runtime.
                    </p>
                  ) : !libvirtEnabled ? (
                    <p className="text-[11px] text-slate-500 mt-1">
                      Enable the <code className="text-slate-300">libvirt</code> extension plugin to switch runtimes.
                    </p>
                  ) : !readOnly ? (
                    <div className="mt-2 space-y-1.5">
                      <button
                        type="button"
                        disabled={
                          migratingRuntime ||
                          dirty ||
                          Boolean(
                            (originalVm?.runtime ?? 'native') !== 'libvirt' &&
                              detail?.migrationEligibility &&
                              !detail.migrationEligibility.eligible
                          )
                        }
                        onClick={() =>
                          void handleMigrateRuntime(
                            (originalVm?.runtime ?? 'native') === 'libvirt' ? 'native' : 'libvirt'
                          )
                        }
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-300 border border-indigo-500/30 disabled:opacity-50 transition-colors"
                        title={
                          dirty
                            ? 'Apply or revert pending hardware edits before migrating runtime'
                            : undefined
                        }
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${migratingRuntime ? 'animate-spin' : ''}`} />
                        {migratingRuntime
                          ? 'Migrating runtime...'
                          : (originalVm?.runtime ?? 'native') === 'libvirt'
                            ? 'Rollback to native QEMU'
                            : 'Migrate to libvirt'}
                      </button>
                      {detail?.migrationEligibility && !detail.migrationEligibility.eligible && (
                        <p className="text-[11px] text-rose-400">
                          Blocked: {detail.migrationEligibility.blockers.join('; ')}
                        </p>
                      )}
                      {detail?.migrationEligibility?.warnings?.length ? (
                        <p className="text-[11px] text-slate-400">
                          {detail.migrationEligibility.warnings.join(' ')}
                        </p>
                      ) : null}
                    </div>
                  ) : null}
                </div>
                <div className="md:col-span-2">
                  <label className={labelCls}>Description</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={draft.description}
                    onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                    className={inputCls}
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-sm text-slate-300">
                {(
                  [
                    ['enabled', 'Enabled'],
                    ['autostart', 'Autostart on Boot'],
                    ['haManaged', 'HA Managed'],
                    ['agent', 'QEMU Guest Agent'],
                    ['isTemplate', 'VM Template'],
                  ] as const
                ).map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80">
                    <input
                      type="checkbox"
                      disabled={readOnly}
                      checked={Boolean(draft[key])}
                      onChange={(e) => setDraft({ ...draft, [key]: e.target.checked })}
                      className="rounded border-slate-700 bg-slate-900"
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          {selected === 'cpus' && (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-slate-100">CPUs &amp; Topology</h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className={labelCls}>Sockets (1–8)</label>
                  <input
                    type="number"
                    min={1}
                    max={8}
                    disabled={readOnly}
                    value={draft.sockets}
                    onChange={(e) => setDraft({ ...draft, sockets: Number.parseInt(e.target.value, 10) || 1 })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>Cores per Socket (1–128)</label>
                  <input
                    type="number"
                    min={1}
                    max={128}
                    disabled={readOnly}
                    value={draft.cores}
                    onChange={(e) => setDraft({ ...draft, cores: Number.parseInt(e.target.value, 10) || 1 })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>CPU Model</label>
                  <select
                    disabled={readOnly}
                    value={draft.cpuType}
                    onChange={(e) => setDraft({ ...draft, cpuType: e.target.value as VirtualMachine['cpuType'] })}
                    className={inputCls}
                  >
                    <option value="host">host (host-passthrough)</option>
                    <option value="x86-64-v2-AES">x86-64-v2-AES</option>
                    <option value="kvm64">kvm64</option>
                    <option value="qemu64">qemu64</option>
                  </select>
                </div>
                <div>
                  <label className={labelCls}>CPU Affinity / Pinning (e.g. 0-3,8-11)</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={draft.cpuPinning ?? ''}
                    onChange={(e) => setDraft({ ...draft, cpuPinning: e.target.value || undefined })}
                    className={inputCls}
                  />
                </div>
              </div>
              <label className="inline-flex items-center gap-2 text-sm text-slate-300">
                <input
                  type="checkbox"
                  disabled={readOnly}
                  checked={Boolean(draft.numaEnabled)}
                  onChange={(e) => setDraft({ ...draft, numaEnabled: e.target.checked })}
                />
                Enable NUMA Node Topology
              </label>
            </div>
          )}

          {selected === 'memory' && (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-slate-100">Memory</h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className={labelCls}>Memory Allocation (MiB)</label>
                  <input
                    type="number"
                    min={128}
                    disabled={readOnly}
                    value={draft.memoryMb}
                    onChange={(e) => setDraft({ ...draft, memoryMb: Number.parseInt(e.target.value, 10) || 128 })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>Balloon Minimum (MiB, 0 = off)</label>
                  <input
                    type="number"
                    min={0}
                    disabled={readOnly}
                    value={draft.balloonMinMb}
                    onChange={(e) => setDraft({ ...draft, balloonMinMb: Number.parseInt(e.target.value, 10) || 0 })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>Hugepages</label>
                  <select
                    disabled={readOnly}
                    value={draft.hugepages ?? 'off'}
                    onChange={(e) => setDraft({ ...draft, hugepages: e.target.value as VirtualMachine['hugepages'] })}
                    className={inputCls}
                  >
                    <option value="off">Off</option>
                    <option value="2M">2M</option>
                    <option value="1G">1G</option>
                  </select>
                </div>
              </div>
            </div>
          )}

          {selected === 'boot' && (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-slate-100">Boot Options</h2>
              <div className="grid grid-cols-1 gap-4">
                <div>
                  <label className={labelCls}>ISO Image Path (/var/lib/eluvixos/isos/... or /mnt/...)</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={draft.iso ?? ''}
                    onChange={(e) => setDraft({ ...draft, iso: e.target.value || undefined })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>Direct Kernel Path (/var/lib/eluvixos/kernels/... or /boot/...)</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={draft.kernelPath ?? ''}
                    onChange={(e) => setDraft({ ...draft, kernelPath: e.target.value || undefined })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>Initrd Path</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={draft.initrdPath ?? ''}
                    onChange={(e) => setDraft({ ...draft, initrdPath: e.target.value || undefined })}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className={labelCls}>Kernel Command-Line Arguments</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={draft.kernelArgs ?? ''}
                    onChange={(e) => setDraft({ ...draft, kernelArgs: e.target.value || undefined })}
                    className={inputCls}
                  />
                </div>
                <label className="inline-flex items-center gap-2 text-sm text-slate-300">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={Boolean(draft.diskless)}
                    onChange={(e) => setDraft({ ...draft, diskless: e.target.checked })}
                  />
                  Diskless Boot (UKI / Initramfs-only)
                </label>
              </div>
            </div>
          )}

          {selected === 'firmware' && (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-slate-100">Firmware &amp; TPM</h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className={labelCls}>BIOS / Firmware</label>
                  <select
                    disabled={readOnly}
                    value={draft.bios}
                    onChange={(e) => setDraft({ ...draft, bios: e.target.value as VirtualMachine['bios'] })}
                    className={inputCls}
                  >
                    <option value="ovmf">OVMF (UEFI)</option>
                    <option value="seabios">SeaBIOS (Legacy BIOS)</option>
                  </select>
                </div>
              </div>
              <div className="flex flex-wrap gap-6 text-sm text-slate-300">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={draft.secureBoot}
                    onChange={(e) => setDraft({ ...draft, secureBoot: e.target.checked })}
                  />
                  Secure Boot
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={draft.tpm2}
                    onChange={(e) => setDraft({ ...draft, tpm2: e.target.checked })}
                  />
                  Emulated TPM 2.0 (swtpm)
                </label>
              </div>
            </div>
          )}

          {selected === 'watchdog' && (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-slate-100">Hardware Watchdog</h2>
              <div className="max-w-sm">
                <label className={labelCls}>Watchdog Model</label>
                <select
                  disabled={readOnly}
                  value={draft.watchdog ?? 'none'}
                  onChange={(e) => setDraft({ ...draft, watchdog: e.target.value as VirtualMachine['watchdog'] })}
                  className={inputCls}
                >
                  <option value="none">None</option>
                  <option value="i6300esb">Intel i6300ESB (PCI)</option>
                  <option value="ib700">iBase IB700</option>
                </select>
              </div>
            </div>
          )}

          {selected.startsWith('disk-') && (() => {
            const idx = Number.parseInt(selected.slice('disk-'.length), 10);
            const disk = draft.disks[idx];
            if (!disk) return null;
            return (
              <div className="space-y-5">
                <div className="flex items-center justify-between">
                  <h2 className="text-lg font-semibold text-slate-100">Disk: {disk.name}</h2>
                  {!readOnly && (
                    <button
                      type="button"
                      onClick={() => removeDisk(idx)}
                      className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-lg hover:bg-rose-500/20"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Remove Disk
                    </button>
                  )}
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className={labelCls}>Disk Name</label>
                    <input type="text" disabled={readOnly} value={disk.name} onChange={(e) => updateDisk(idx, { name: e.target.value })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>ZFS Pool</label>
                    <input type="text" disabled={readOnly} value={disk.pool} onChange={(e) => updateDisk(idx, { pool: e.target.value })} className={inputCls} />
                  </div>
                  <div className="md:col-span-2">
                    <label className={labelCls}>Explicit ZVOL Path (optional, /dev/zvol/...)</label>
                    <input type="text" disabled={readOnly} value={disk.zvol ?? ''} onChange={(e) => updateDisk(idx, { zvol: e.target.value || undefined })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Size (GiB)</label>
                    <input type="number" min={1} disabled={readOnly} value={disk.sizeGb} onChange={(e) => updateDisk(idx, { sizeGb: Number.parseInt(e.target.value, 10) || 1 })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Bus</label>
                    <select disabled={readOnly} value={disk.bus} onChange={(e) => updateDisk(idx, { bus: e.target.value as VmDisk['bus'] })} className={inputCls}>
                      <option value="virtio">VirtIO</option>
                      <option value="scsi">VirtIO SCSI</option>
                      <option value="sata">SATA</option>
                      <option value="ide">IDE</option>
                      <option value="nvme">NVMe</option>
                    </select>
                  </div>
                  <div>
                    <label className={labelCls}>Cache Mode</label>
                    <select disabled={readOnly} value={disk.cache} onChange={(e) => updateDisk(idx, { cache: e.target.value as VmDisk['cache'] })} className={inputCls}>
                      <option value="none">none</option>
                      <option value="writethrough">writethrough</option>
                      <option value="writeback">writeback</option>
                      <option value="unsafe">unsafe</option>
                    </select>
                  </div>
                  <div>
                    <label className={labelCls}>Read / Write IOPS Limits (0 = unlimited)</label>
                    <div className="grid grid-cols-2 gap-2">
                      <input type="number" min={0} disabled={readOnly} value={disk.iopsReadLimit} onChange={(e) => updateDisk(idx, { iopsReadLimit: Number.parseInt(e.target.value, 10) || 0 })} className={inputCls} placeholder="Read IOPS" />
                      <input type="number" min={0} disabled={readOnly} value={disk.iopsWriteLimit} onChange={(e) => updateDisk(idx, { iopsWriteLimit: Number.parseInt(e.target.value, 10) || 0 })} className={inputCls} placeholder="Write IOPS" />
                    </div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-6 text-sm text-slate-300">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" disabled={readOnly} checked={disk.discard} onChange={(e) => updateDisk(idx, { discard: e.target.checked })} />
                    TRIM / Discard
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" disabled={readOnly} checked={disk.readOnly} onChange={(e) => updateDisk(idx, { readOnly: e.target.checked })} />
                    Read-Only
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" disabled={readOnly} checked={disk.backup} onChange={(e) => updateDisk(idx, { backup: e.target.checked })} />
                    Include in Backups
                  </label>
                </div>
              </div>
            );
          })()}

          {selected.startsWith('nic-') && (() => {
            const idx = Number.parseInt(selected.slice('nic-'.length), 10);
            const nic = draft.nics[idx];
            if (!nic) return null;
            const sgs = nic.securityGroups ?? [];
            const availableSgs = detail?.securityGroups ?? [];
            return (
              <div className="space-y-5">
                <div className="flex items-center justify-between">
                  <h2 className="text-lg font-semibold text-slate-100">Network Interface #{idx}</h2>
                  {!readOnly && (
                    <button
                      type="button"
                      onClick={() => removeNic(idx)}
                      className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-lg hover:bg-rose-500/20"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Remove NIC
                    </button>
                  )}
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className={labelCls}>MAC Address (blank = auto)</label>
                    <input type="text" disabled={readOnly} value={nic.mac} onChange={(e) => updateNic(idx, { mac: e.target.value })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Bridge</label>
                    <input type="text" disabled={readOnly} value={nic.bridge} onChange={(e) => updateNic(idx, { bridge: e.target.value })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Model</label>
                    <select disabled={readOnly} value={nic.model} onChange={(e) => updateNic(idx, { model: e.target.value as VmNic['model'] })} className={inputCls}>
                      <option value="virtio">VirtIO</option>
                      <option value="e1000">Intel e1000</option>
                      <option value="e1000e">Intel e1000e</option>
                      <option value="vmxnet3">VMXNET3</option>
                    </select>
                  </div>
                  <div>
                    <label className={labelCls}>Attach Mode</label>
                    <select disabled={readOnly} value={nic.attachMode ?? 'bridge'} onChange={(e) => updateNic(idx, { attachMode: e.target.value as VmNic['attachMode'] })} className={inputCls}>
                      <option value="bridge">bridge</option>
                      <option value="macvtap-passthru">macvtap-passthru</option>
                      <option value="vfio">vfio</option>
                    </select>
                  </div>
                  <div>
                    <label className={labelCls}>VLAN Tag (0–4094)</label>
                    <input type="number" min={0} max={4094} disabled={readOnly} value={nic.vlanTag ?? ''} onChange={(e) => updateNic(idx, { vlanTag: e.target.value ? Number.parseInt(e.target.value, 10) : undefined })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>VXLAN VNet (optional)</label>
                    <input type="text" disabled={readOnly} value={nic.vnet ?? ''} onChange={(e) => updateNic(idx, { vnet: e.target.value || undefined })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Host Device (macvtap/vfio)</label>
                    <input type="text" disabled={readOnly} value={nic.hostDevice ?? ''} onChange={(e) => updateNic(idx, { hostDevice: e.target.value || undefined })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Rate Limit (Mbps, 0 = unlimited)</label>
                    <input type="number" min={0} disabled={readOnly} value={nic.rateLimitMbps} onChange={(e) => updateNic(idx, { rateLimitMbps: Number.parseInt(e.target.value, 10) || 0 })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>VirtIO Multi-Queue (1–16)</label>
                    <input type="number" min={1} max={16} disabled={readOnly} value={nic.queues ?? ''} onChange={(e) => updateNic(idx, { queues: e.target.value ? Number.parseInt(e.target.value, 10) : undefined })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>PCI Address Override</label>
                    <input type="text" disabled={readOnly} value={nic.pciAddr ?? ''} onChange={(e) => updateNic(idx, { pciAddr: e.target.value || undefined })} className={inputCls} />
                  </div>
                </div>
                <label className="flex items-center gap-2 text-sm text-slate-300">
                  <input type="checkbox" disabled={readOnly} checked={nic.firewall} onChange={(e) => updateNic(idx, { firewall: e.target.checked })} />
                  Enable nftables Firewall on TAP
                </label>
                {availableSgs.length > 0 && (
                  <div>
                    <label className={labelCls}>Security Groups</label>
                    <div className="flex flex-wrap gap-2">
                      {availableSgs.map((sg) => {
                        const checked = sgs.includes(sg);
                        return (
                          <label key={sg} className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300">
                            <input
                              type="checkbox"
                              disabled={readOnly}
                              checked={checked}
                              onChange={(e) => {
                                const nextSgs = e.target.checked ? [...sgs, sg] : sgs.filter((x) => x !== sg);
                                updateNic(idx, { securityGroups: nextSgs });
                              }}
                            />
                            {sg}
                          </label>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            );
          })()}

          {selected === 'virtiofs' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-slate-100">VirtioFS Host ZFS Shares</h2>
                {!readOnly && (
                  <button type="button" onClick={addShare} className="px-3 py-1.5 text-xs font-medium bg-cyan-600/20 text-cyan-300 border border-cyan-500/30 rounded-lg">
                    + Add Share
                  </button>
                )}
              </div>
              {(draft.virtioFsShares ?? []).length === 0 ? (
                <p className="text-sm text-slate-500">No VirtioFS shares attached.</p>
              ) : (
                (draft.virtioFsShares ?? []).map((sh, idx) => (
                  <div key={idx} className="p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <div>
                        <label className={labelCls}>Mount Tag</label>
                        <input
                          type="text"
                          disabled={readOnly}
                          value={sh.tag}
                          onChange={(e) => {
                            const next = (draft.virtioFsShares ?? []).map((s, i) => (i === idx ? { ...s, tag: e.target.value } : s));
                            setDraft({ ...draft, virtioFsShares: next });
                          }}
                          className={inputCls}
                        />
                      </div>
                      <div>
                        <label className={labelCls}>Host Path (/mnt/&lt;pool&gt;/...)</label>
                        <input
                          type="text"
                          disabled={readOnly}
                          value={sh.hostPath}
                          onChange={(e) => {
                            const next = (draft.virtioFsShares ?? []).map((s, i) => (i === idx ? { ...s, hostPath: e.target.value } : s));
                            setDraft({ ...draft, virtioFsShares: next });
                          }}
                          className={inputCls}
                        />
                      </div>
                      <div>
                        <label className={labelCls}>Cache Mode</label>
                        <select
                          disabled={readOnly}
                          value={sh.cacheMode}
                          onChange={(e) => {
                            const next = (draft.virtioFsShares ?? []).map((s, i) =>
                              i === idx ? { ...s, cacheMode: e.target.value as VirtioFsShare['cacheMode'] } : s
                            );
                            setDraft({ ...draft, virtioFsShares: next });
                          }}
                          className={inputCls}
                        >
                          <option value="auto">auto</option>
                          <option value="always">always</option>
                          <option value="none">none</option>
                        </select>
                      </div>
                    </div>
                    <div className="flex items-center justify-between">
                      <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                        <input
                          type="checkbox"
                          disabled={readOnly}
                          checked={sh.readOnly}
                          onChange={(e) => {
                            const next = (draft.virtioFsShares ?? []).map((s, i) => (i === idx ? { ...s, readOnly: e.target.checked } : s));
                            setDraft({ ...draft, virtioFsShares: next });
                          }}
                        />
                        Read-Only
                      </label>
                      {!readOnly && (
                        <button
                          type="button"
                          onClick={() =>
                            setDraft({
                              ...draft,
                              virtioFsShares: (draft.virtioFsShares ?? []).filter((_, i) => i !== idx),
                            })
                          }
                          className="text-xs text-rose-400 hover:text-rose-300"
                        >
                          Remove
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {selected === 'pci' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-slate-100">PCI Host Devices (VFIO BDFs)</h2>
                {!readOnly && (
                  <button type="button" onClick={addPciDevice} className="px-3 py-1.5 text-xs font-medium bg-cyan-600/20 text-cyan-300 border border-cyan-500/30 rounded-lg">
                    + Add PCI BDF
                  </button>
                )}
              </div>
              {draft.pciPassthrough.length === 0 ? (
                <p className="text-sm text-slate-500">No PCI passthrough devices configured.</p>
              ) : (
                draft.pciPassthrough.map((bdf, idx) => (
                  <div key={idx} className="flex items-center gap-2">
                    <input
                      type="text"
                      disabled={readOnly}
                      value={bdf}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          pciPassthrough: draft.pciPassthrough.map((x, i) => (i === idx ? e.target.value : x)),
                        })
                      }
                      className={inputCls}
                      placeholder="0000:01:00.0"
                    />
                    {!readOnly && (
                      <button
                        type="button"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            pciPassthrough: draft.pciPassthrough.filter((_, i) => i !== idx),
                          })
                        }
                        className="p-2 text-rose-400 hover:bg-rose-500/10 rounded-lg"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {selected === 'usb' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-slate-100">USB Host Devices</h2>
                {!readOnly && (
                  <button type="button" onClick={addUsbDevice} className="px-3 py-1.5 text-xs font-medium bg-cyan-600/20 text-cyan-300 border border-cyan-500/30 rounded-lg">
                    + Add USB Device
                  </button>
                )}
              </div>
              {draft.usbPassthrough.length === 0 ? (
                <p className="text-sm text-slate-500">No USB passthrough devices configured.</p>
              ) : (
                draft.usbPassthrough.map((dev, idx) => (
                  <div key={idx} className="flex items-center gap-2">
                    <input
                      type="text"
                      disabled={readOnly}
                      value={dev}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          usbPassthrough: draft.usbPassthrough.map((x, i) => (i === idx ? e.target.value : x)),
                        })
                      }
                      className={inputCls}
                      placeholder="vendor=0x...,product=0x..."
                    />
                    {!readOnly && (
                      <button
                        type="button"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            usbPassthrough: draft.usbPassthrough.filter((_, i) => i !== idx),
                          })
                        }
                        className="p-2 text-rose-400 hover:bg-rose-500/10 rounded-lg"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {selected === 'fwcfg' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-slate-100">QEMU fw_cfg Entries</h2>
                {!readOnly && (
                  <button type="button" onClick={addFwCfg} className="px-3 py-1.5 text-xs font-medium bg-cyan-600/20 text-cyan-300 border border-cyan-500/30 rounded-lg">
                    + Add fw_cfg Entry
                  </button>
                )}
              </div>
              {(draft.fwCfg ?? []).length === 0 ? (
                <p className="text-sm text-slate-500">No fw_cfg entries attached.</p>
              ) : (
                (draft.fwCfg ?? []).map((entry, idx) => (
                  <div key={idx} className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center">
                    <input
                      type="text"
                      disabled={readOnly}
                      value={entry.name}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          fwCfg: (draft.fwCfg ?? []).map((f, i) => (i === idx ? { ...f, name: e.target.value } : f)),
                        })
                      }
                      className={`${inputCls} md:col-span-5`}
                      placeholder="opt/org.axonwall/..."
                    />
                    <input
                      type="text"
                      disabled={readOnly}
                      value={entry.file}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          fwCfg: (draft.fwCfg ?? []).map((f, i) => (i === idx ? { ...f, file: e.target.value } : f)),
                        })
                      }
                      className={`${inputCls} md:col-span-6`}
                      placeholder="/var/lib/eluvixos/fwcfg/..."
                    />
                    {!readOnly && (
                      <button
                        type="button"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            fwCfg: (draft.fwCfg ?? []).filter((_, i) => i !== idx),
                          })
                        }
                        className="p-2 text-rose-400 hover:bg-rose-500/10 rounded-lg md:col-span-1"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {selected === 'cloudinit' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-slate-100">Cloud-Init Configuration</h2>
                {!readOnly && (
                  <label className="inline-flex items-center gap-2 text-sm text-slate-300">
                    <input
                      type="checkbox"
                      checked={Boolean(draft.cloudInit)}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          cloudInit: e.target.checked
                            ? { user: 'axonadmin', sshAuthorizedKeys: [], ipConfig: 'dhcp', nameservers: [] }
                            : undefined,
                        })
                      }
                    />
                    Enable Cloud-Init
                  </label>
                )}
              </div>
              {!draft.cloudInit ? (
                <p className="text-sm text-slate-500">Cloud-Init is disabled for this VM.</p>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className={labelCls}>Default User</label>
                    <input type="text" disabled={readOnly} value={draft.cloudInit.user} onChange={(e) => updateCloudInit({ user: e.target.value })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Password</label>
                    <input type="password" disabled={readOnly} value={draft.cloudInit.password ?? ''} onChange={(e) => updateCloudInit({ password: e.target.value || undefined })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>IP Config (dhcp or CIDR)</label>
                    <input type="text" disabled={readOnly} value={draft.cloudInit.ipConfig} onChange={(e) => updateCloudInit({ ipConfig: e.target.value })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Gateway</label>
                    <input type="text" disabled={readOnly} value={draft.cloudInit.gateway ?? ''} onChange={(e) => updateCloudInit({ gateway: e.target.value || undefined })} className={inputCls} />
                  </div>
                  <div>
                    <label className={labelCls}>Nameservers (comma-separated)</label>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={(draft.cloudInit.nameservers ?? []).join(', ')}
                      onChange={(e) =>
                        updateCloudInit({
                          nameservers: e.target.value.split(',').map((s) => s.trim()).filter(Boolean),
                        })
                      }
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label className={labelCls}>Search Domain</label>
                    <input type="text" disabled={readOnly} value={draft.cloudInit.searchDomain ?? ''} onChange={(e) => updateCloudInit({ searchDomain: e.target.value || undefined })} className={inputCls} />
                  </div>
                  <div className="md:col-span-2">
                    <label className={labelCls}>SSH Authorized Keys (one per line)</label>
                    <textarea
                      rows={3}
                      disabled={readOnly}
                      value={(draft.cloudInit.sshAuthorizedKeys ?? []).join('\n')}
                      onChange={(e) =>
                        updateCloudInit({
                          sshAuthorizedKeys: e.target.value.split('\n').map((s) => s.trim()).filter(Boolean),
                        })
                      }
                      className={`${inputCls} font-mono text-xs`}
                    />
                  </div>
                  <div className="md:col-span-2">
                    <label className={labelCls}>Custom User-Data YAML</label>
                    <textarea
                      rows={4}
                      disabled={readOnly}
                      value={draft.cloudInit.customUserData ?? ''}
                      onChange={(e) => updateCloudInit({ customUserData: e.target.value || undefined })}
                      className={`${inputCls} font-mono text-xs`}
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          {selected === 'xml' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-slate-100">Libvirt Domain XML (Read-Only)</h2>
                <button
                  type="button"
                  onClick={loadXml}
                  disabled={xmlLoading}
                  className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${xmlLoading ? 'animate-spin' : ''}`} />
                  Refresh XML
                </button>
              </div>
              <pre className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-emerald-300 overflow-x-auto max-h-[540px] whitespace-pre">
                {xmlLoading ? 'Loading libvirt XML...' : libvirtXml}
              </pre>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
