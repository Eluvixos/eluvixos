'use client';

import React, { useEffect, useState, useCallback } from 'react';
import Link from 'next/link';
import {
  Shield,
  Cpu,
  Globe,
  Network,
  ArrowLeftRight,
  Route,
  GitFork,
  Save,
  RotateCw,
  RefreshCw,
  Terminal,
  Sliders,
  Plus,
  Trash2,
  CheckCircle2,
  AlertCircle,
  AlertTriangle,
  KeyRound,
  Activity,
} from 'lucide-react';
import type { HostedEdgeConfig } from '@axonwall/lib/schemas';
import {
  getHostedEdgeSettingsAction,
  saveHostedEdgeSettingsAction,
  migrateHostedEdgeRuntimeAction,
  restartHostedEdgeAction,
  type HostedEdgeSettingsPayload,
} from '@/server/hosted-edge';

type SectionId =
  | 'general'
  | 'wan'
  | 'lan'
  | 'ha'
  | 'port-forwards'
  | 'ipv6-routes';

const SECTIONS: { id: SectionId; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'general', label: 'General & Compute', icon: Cpu },
  { id: 'wan', label: 'WAN Interface', icon: Globe },
  { id: 'lan', label: 'LAN Interface', icon: Network },
  { id: 'ha', label: 'High Availability', icon: GitFork },
  { id: 'port-forwards', label: 'Port Forwards', icon: ArrowLeftRight },
  { id: 'ipv6-routes', label: 'IPv6 Allow & Routes', icon: Route },
];

function formatUptime(sec: number): string {
  if (!sec || sec <= 0) return '—';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${sec % 60}s`;
}

export default function HostedEdgeSettingsPage() {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [migrating, setMigrating] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [activeSection, setActiveSection] = useState<SectionId>('general');

  const [meta, setMeta] = useState<Omit<HostedEdgeSettingsPayload, 'config'> | null>(null);
  const [form, setForm] = useState<HostedEdgeConfig | null>(null);
  const [initialJson, setInitialJson] = useState('');
  const [newZtpToken, setNewZtpToken] = useState('');
  const [lanHostDevicesText, setLanHostDevicesText] = useState('');

  const [banner, setBanner] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [restartRequired, setRestartRequired] = useState(false);
  const [confirmRuntimeTarget, setConfirmRuntimeTarget] = useState<'native' | 'libvirt' | null>(null);
  const [confirmRestart, setConfirmRestart] = useState(false);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const data = await getHostedEdgeSettingsAction();
      setMeta({
        hasZtpToken: data.hasZtpToken,
        live: data.live,
        libvirtPluginEnabled: data.libvirtPluginEnabled,
        fingerprint: data.fingerprint,
      });
      setForm(data.config as HostedEdgeConfig);
      setInitialJson(JSON.stringify(data.config));
      setLanHostDevicesText((data.config.lan?.hostDevices ?? []).join(', '));
      setNewZtpToken('');
    } catch (err: any) {
      setBanner({
        type: 'error',
        message: err?.message || 'Failed to load Hosted Edge configuration.',
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  const isDirty =
    form !== null &&
    (JSON.stringify(form) !== initialJson || newZtpToken.trim().length > 0);

  const handleSave = async () => {
    if (!form || !meta) return;
    setSaving(true);
    setBanner(null);
    try {
      const hostDevices = lanHostDevicesText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const payload: HostedEdgeConfig = {
        ...form,
        hostname: form.hostname?.trim() || undefined,
        ...(newZtpToken.trim() ? { ztpToken: newZtpToken.trim() } : { ztpToken: undefined }),
        wan: {
          ...form.wan,
          macAddress: form.wan.macAddress?.trim() || undefined,
          ipv4Address: form.wan.ipv4Address?.trim() || undefined,
          ipv4Gateway: form.wan.ipv4Gateway?.trim() || undefined,
        },
        lan: {
          ...form.lan,
          hostDevices: hostDevices.length > 0 ? hostDevices : undefined,
          edgeMgmtAddress: form.lan.edgeMgmtAddress?.trim() || undefined,
          ulaPrefix: form.lan.ulaPrefix?.trim() || undefined,
        },
        ha: {
          ...form.ha,
          sharedWanMac: form.ha.sharedWanMac?.trim() || undefined,
        },
      };

      const res = await saveHostedEdgeSettingsAction(payload, {
        expectedFingerprint: meta.fingerprint || undefined,
      });
      if (!res.success) {
        setBanner({ type: 'error', message: res.message });
      } else {
        setBanner({ type: 'success', message: res.message });
        setRestartRequired(Boolean(res.restartRequired));
        await loadSettings();
      }
    } catch (err: any) {
      const msg = String(err?.message || '');
      const isProxyDrop =
        msg.includes('An unexpected response was received from the server') ||
        msg.includes('Failed to fetch') ||
        msg.includes('NetworkError');
      if (isProxyDrop) {
        // Full appliance apply can outlast the reverse-proxy timeout (e.g., when
        // haproxy/suricata reload). Re-fetch state to verify whether the save landed.
        let confirmed = false;
        for (let attempt = 0; attempt < 5; attempt++) {
          await new Promise((r) => setTimeout(r, 2500));
          try {
            const latest = await getHostedEdgeSettingsAction();
            if (latest.fingerprint && latest.fingerprint !== meta.fingerprint) {
              confirmed = true;
              setMeta({
                hasZtpToken: latest.hasZtpToken,
                live: latest.live,
                libvirtPluginEnabled: latest.libvirtPluginEnabled,
                fingerprint: latest.fingerprint,
              });
              setForm(latest.config as HostedEdgeConfig);
              setInitialJson(JSON.stringify(latest.config));
              setLanHostDevicesText((latest.config.lan?.hostDevices ?? []).join(', '));
              setNewZtpToken('');
              const isLiveRunning = latest.live?.status === 'running';
              setRestartRequired(isLiveRunning);
              setBanner({
                type: 'success',
                message: isLiveRunning
                  ? 'Hosted Edge configuration saved and applied (proxy connection recycled during service reload). Cold-restart VM 100 to apply vCPU/memory/slot changes.'
                  : 'Hosted Edge configuration saved and applied.',
              });
              break;
            }
          } catch {
            // Keep retrying briefly while proxy reloads
          }
        }
        if (!confirmed) {
          await loadSettings();
          setBanner({
            type: 'error',
            message:
              'The HTTP connection was interrupted while applying configuration. Reloaded the latest state from disk—verify your changes below.',
          });
        }
      } else {
        setBanner({
          type: 'error',
          message: msg || 'Failed to save Hosted Edge configuration.',
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleMigrateRuntime = async (target: 'native' | 'libvirt') => {
    if (!meta) return;
    setConfirmRuntimeTarget(null);
    setMigrating(true);
    setBanner(null);
    try {
      const res = await migrateHostedEdgeRuntimeAction(target, {
        expectedFingerprint: meta.fingerprint || undefined,
      });
      setBanner({
        type: res.success ? 'success' : 'error',
        message: res.message,
      });
      if (res.success) {
        setRestartRequired(false);
        await loadSettings();
      }
    } catch (err: any) {
      setBanner({
        type: 'error',
        message: err?.message || `Failed to migrate Hosted Edge VM 100 to ${target}.`,
      });
    } finally {
      setMigrating(false);
    }
  };

  const handleRestartVm = async () => {
    setConfirmRestart(false);
    setRestarting(true);
    setBanner(null);
    try {
      const res = await restartHostedEdgeAction();
      setBanner({
        type: res.success ? 'success' : 'error',
        message: res.message,
      });
      if (res.success) {
        setRestartRequired(false);
        await loadSettings();
      }
    } catch (err: any) {
      setBanner({
        type: 'error',
        message: err?.message || 'Failed to restart Hosted Edge VM 100.',
      });
    } finally {
      setRestarting(false);
    }
  };

  if (loading && !form) {
    return (
      <div className="p-6 text-slate-400 text-sm flex items-center gap-2">
        <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
        Loading Hosted Edge settings...
      </div>
    );
  }

  if (!form || !meta) {
    return (
      <div className="p-6">
        <div className="p-4 rounded-lg border border-rose-500/30 bg-rose-500/10 text-rose-300 text-sm">
          {banner?.message || 'Unable to load Hosted Edge configuration.'}
        </div>
      </div>
    );
  }

  const liveRuntime = meta.live?.runtime || form.runtime || 'native';
  const isRunning = meta.live?.status === 'running';
  const otherRuntime: 'native' | 'libvirt' = liveRuntime === 'libvirt' ? 'native' : 'libvirt';

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5">
            <Shield className="w-6 h-6 text-cyan-400" />
            <h1 className="text-2xl font-bold text-white tracking-tight">
              Hosted Edge Settings
            </h1>
            <span className="px-2 py-0.5 text-xs font-mono rounded bg-slate-800 text-slate-300 border border-slate-700">
              VM 100
            </span>
            <span
              className={`px-2 py-0.5 text-xs font-medium rounded border ${
                isRunning
                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                  : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}
            >
              {meta.live?.status ?? (form.enabled ? 'stopped' : 'disabled')}
            </span>
            <span className="px-2 py-0.5 text-xs font-mono rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">
              runtime: {liveRuntime}
            </span>
            <Link
              href="/fleet/exposure-matrix"
              className="px-2.5 py-0.5 text-xs font-medium rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/20 transition"
            >
              UKI Exposure Matrix →
            </Link>
          </div>
          <p className="text-sm text-slate-400">
            Configure the UKI-based Hosted Edge NGFW appliance (<code className="text-slate-300">hostedEdge</code> in <code className="text-slate-300">/etc/axonwall/virt.yaml</code>).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            href="/compute/console/100?kind=vm"
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
          >
            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
            Console
          </Link>
          <Link
            href="/compute/vms/100"
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
          >
            <Sliders className="w-3.5 h-3.5 text-slate-400" />
            VM Inspector
          </Link>
          <button
            type="button"
            onClick={() => setConfirmRestart(true)}
            disabled={restarting || migrating || !form.enabled}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 border border-amber-500/30 disabled:opacity-40"
          >
            <RotateCw className={`w-3.5 h-3.5 ${restarting ? 'animate-spin' : ''}`} />
            {restarting ? 'Restarting...' : 'Restart Edge VM'}
          </button>
          <button
            type="button"
            onClick={handleSave}
            disabled={saving || !isDirty}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white disabled:opacity-40 disabled:cursor-not-allowed shadow-lg shadow-cyan-900/20"
          >
            <Save className="w-4 h-4" />
            {saving ? 'Applying...' : 'Save & Apply'}
          </button>
        </div>
      </div>

      {/* Live Telemetry Strip */}
      {meta.live && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">Runtime</div>
            <div className="text-sm font-mono text-cyan-300 mt-0.5">{liveRuntime}</div>
          </div>
          <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">PID</div>
            <div className="text-sm font-mono text-slate-200 mt-0.5">{meta.live.pid || '—'}</div>
          </div>
          <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">vCPUs</div>
            <div className="text-sm font-mono text-slate-200 mt-0.5">{meta.live.cores}</div>
          </div>
          <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">Memory</div>
            <div className="text-sm font-mono text-slate-200 mt-0.5">{meta.live.memoryMb} MiB</div>
          </div>
          <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">Uptime</div>
            <div className="text-sm font-mono text-slate-200 mt-0.5">{formatUptime(meta.live.uptimeSeconds)}</div>
          </div>
        </div>
      )}

      {/* Status Banner */}
      {banner && (
        <div
          className={`flex flex-wrap items-center gap-3 p-4 rounded-lg border text-sm ${
            banner.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
          }`}
        >
          {banner.type === 'success' ? (
            <CheckCircle2 className="w-5 h-5 flex-shrink-0" />
          ) : (
            <AlertCircle className="w-5 h-5 flex-shrink-0" />
          )}
          <span className="flex-1">{banner.message}</span>
          {restartRequired && (
            <button
              type="button"
              onClick={() => setConfirmRestart(true)}
              className="px-3 py-1.5 text-xs font-medium rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 border border-amber-500/40"
            >
              Restart VM 100 Now
            </button>
          )}
        </div>
      )}

      {/* Confirmation Bars for disruptive actions */}
      {confirmRuntimeTarget && (
        <div className="flex flex-wrap items-center gap-3 p-4 rounded-lg border border-amber-500/40 bg-amber-500/10 text-amber-200 text-sm">
          <AlertTriangle className="w-5 h-5 flex-shrink-0 text-amber-400" />
          <span className="flex-1">
            Migrating Hosted Edge VM 100 to <strong>{confirmRuntimeTarget}</strong> will briefly restart the edge gateway (~2–5s). Ensure you have LAN or out-of-band access.
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setConfirmRuntimeTarget(null)}
              className="px-3 py-1.5 text-xs rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => handleMigrateRuntime(confirmRuntimeTarget)}
              className="px-3 py-1.5 text-xs font-medium rounded bg-amber-600 hover:bg-amber-500 text-white"
            >
              Confirm Migrate to {confirmRuntimeTarget}
            </button>
          </div>
        </div>
      )}

      {confirmRestart && (
        <div className="flex flex-wrap items-center gap-3 p-4 rounded-lg border border-amber-500/40 bg-amber-500/10 text-amber-200 text-sm">
          <AlertTriangle className="w-5 h-5 flex-shrink-0 text-amber-400" />
          <span className="flex-1">
            Cold-restarting Hosted Edge VM 100 will briefly interrupt WAN/gateway routing (~2–5s). Proceed?
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setConfirmRestart(false)}
              className="px-3 py-1.5 text-xs rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleRestartVm}
              className="px-3 py-1.5 text-xs font-medium rounded bg-amber-600 hover:bg-amber-500 text-white"
            >
              Confirm Restart VM 100
            </button>
          </div>
        </div>
      )}

      {/* Two-Pane Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-[240px_1fr] gap-6">
        {/* Section Rail */}
        <nav className="space-y-1">
          {SECTIONS.map((sec) => {
            const Icon = sec.icon;
            const active = activeSection === sec.id;
            return (
              <button
                key={sec.id}
                type="button"
                onClick={() => setActiveSection(sec.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors text-left ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 flex-shrink-0" />
                {sec.label}
              </button>
            );
          })}
        </nav>

        {/* Active Section Panel */}
        <div className="p-6 rounded-xl bg-slate-900/60 border border-slate-800 space-y-6">
          {/* 1. GENERAL & COMPUTE */}
          {activeSection === 'general' && (
            <>
              <div className="flex items-center justify-between pb-4 border-b border-slate-800">
                <div>
                  <h2 className="text-lg font-semibold text-white">General & Compute</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    UKI boot slot, hardware sizing, and virtualization runtime for VM 100.
                  </p>
                </div>
                <label className="inline-flex items-center gap-2 text-sm text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.enabled}
                    onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                    className="rounded border-slate-600 bg-slate-800 text-cyan-500 focus:ring-cyan-500"
                  />
                  Enabled
                </label>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Hostname</label>
                  <input
                    type="text"
                    value={form.hostname ?? ''}
                    onChange={(e) => setForm({ ...form, hostname: e.target.value })}
                    placeholder="e.g. zeus"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Placement</label>
                  <select
                    value={form.placement}
                    onChange={(e) =>
                      setForm({ ...form, placement: e.target.value as HostedEdgeConfig['placement'] })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="hosted">Hosted (VM 100 on this appliance)</option>
                    <option value="dedicated">Dedicated (external hardware edge)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">UKI Boot Slot</label>
                  <select
                    value={form.ukiSlot}
                    onChange={(e) =>
                      setForm({ ...form, ukiSlot: e.target.value as HostedEdgeConfig['ukiSlot'] })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="A">Slot A (/usr/lib/axonwall/edge/slot-A)</option>
                    <option value="B">Slot B (/usr/lib/axonwall/edge/slot-B)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">SKU Profile</label>
                  <select
                    value={form.skuProfile}
                    onChange={(e) =>
                      setForm({ ...form, skuProfile: e.target.value as HostedEdgeConfig['skuProfile'] })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="sku-vm-virtio">sku-vm-virtio (VirtIO VM)</option>
                    <option value="sku-x86-intel-n100-i226">sku-x86-intel-n100-i226</option>
                    <option value="sku-x86-enterprise-10g-25g">sku-x86-enterprise-10g-25g</option>
                    <option value="sku-arm64-router">sku-arm64-router</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">vCPUs (1–64)</label>
                  <input
                    type="number"
                    min={1}
                    max={64}
                    value={form.vcpus}
                    onChange={(e) =>
                      setForm({ ...form, vcpus: Math.max(1, Math.min(64, Number(e.target.value) || 1)) })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Memory (MiB, 128–65536)</label>
                  <input
                    type="number"
                    min={128}
                    max={65536}
                    step={128}
                    value={form.memoryMiB}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        memoryMiB: Math.max(128, Math.min(65536, Number(e.target.value) || 256)),
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>

              {/* ZTP Token */}
              <div className="pt-2">
                <label className="flex items-center gap-1.5 text-xs font-medium text-slate-300 mb-1">
                  <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                  ZTP Satellite Token
                  {meta.hasZtpToken && (
                    <span className="ml-2 px-1.5 py-0.5 text-[10px] rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                      Configured
                    </span>
                  )}
                </label>
                <input
                  type="password"
                  value={newZtpToken}
                  onChange={(e) => setNewZtpToken(e.target.value)}
                  placeholder={
                    meta.hasZtpToken
                      ? 'Leave blank to keep existing ZTP token'
                      : 'Enter ZTP token (optional)'
                  }
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>

              {/* Runtime Backend Card */}
              <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-sm font-medium text-white">
                    <Activity className="w-4 h-4 text-cyan-400" />
                    Virtualization Runtime Backend
                  </div>
                  <p className="text-xs text-slate-400">
                    Active runtime: <code className="text-cyan-300">{liveRuntime}</code>.{' '}
                    {meta.libvirtPluginEnabled
                      ? 'Libvirt plugin is enabled and ready for bidirectional migration.'
                      : 'Enable the Libvirt plugin under System → Plugins to switch to libvirt.'}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={
                    migrating ||
                    (otherRuntime === 'libvirt' && !meta.libvirtPluginEnabled)
                  }
                  onClick={() => setConfirmRuntimeTarget(otherRuntime)}
                  className="px-3.5 py-2 text-xs font-medium rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 disabled:opacity-40"
                >
                  {migrating
                    ? 'Migrating...'
                    : `Migrate VM 100 to ${otherRuntime}`}
                </button>
              </div>
            </>
          )}

          {/* 2. WAN INTERFACE */}
          {activeSection === 'wan' && (
            <>
              <div className="pb-4 border-b border-slate-800">
                <h2 className="text-lg font-semibold text-white">WAN Interface</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Upstream NIC attachment, MAC address, and IPv4/IPv6 addressing for <code className="text-slate-300">eth0</code>.
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Host Physical Device</label>
                  <input
                    type="text"
                    value={form.wan.hostDevice}
                    onChange={(e) =>
                      setForm({ ...form, wan: { ...form.wan, hostDevice: e.target.value } })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">WAN Bridge Name</label>
                  <input
                    type="text"
                    value={form.wan.bridgeName}
                    onChange={(e) =>
                      setForm({ ...form, wan: { ...form.wan, bridgeName: e.target.value } })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Attach Mode</label>
                  <select
                    value={form.wan.attachMode}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        wan: {
                          ...form.wan,
                          attachMode: e.target.value as HostedEdgeConfig['wan']['attachMode'],
                        },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="bridge">Bridge (VirtIO + Linux Bridge)</option>
                    <option value="macvtap-passthru">Macvtap Passthrough</option>
                    <option value="vfio">VFIO PCI Passthrough</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">WAN MAC Address (optional)</label>
                  <input
                    type="text"
                    value={form.wan.macAddress ?? ''}
                    onChange={(e) =>
                      setForm({ ...form, wan: { ...form.wan, macAddress: e.target.value } })
                    }
                    placeholder="e.g. 60:be:b4:08:9c:34"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">IPv4 Mode</label>
                  <select
                    value={form.wan.ipv4Mode}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        wan: {
                          ...form.wan,
                          ipv4Mode: e.target.value as HostedEdgeConfig['wan']['ipv4Mode'],
                        },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="dhcp">DHCP</option>
                    <option value="static">Static</option>
                    <option value="disabled">Disabled</option>
                  </select>
                </div>
                {form.wan.ipv4Mode === 'static' && (
                  <>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">Static IPv4 CIDR</label>
                      <input
                        type="text"
                        value={form.wan.ipv4Address ?? ''}
                        onChange={(e) =>
                          setForm({ ...form, wan: { ...form.wan, ipv4Address: e.target.value } })
                        }
                        placeholder="e.g. 203.0.113.10/24"
                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1">Static IPv4 Gateway</label>
                      <input
                        type="text"
                        value={form.wan.ipv4Gateway ?? ''}
                        onChange={(e) =>
                          setForm({ ...form, wan: { ...form.wan, ipv4Gateway: e.target.value } })
                        }
                        placeholder="e.g. 203.0.113.1"
                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                  </>
                )}
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">IPv6 Mode</label>
                  <select
                    value={form.wan.ipv6Mode}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        wan: {
                          ...form.wan,
                          ipv6Mode: e.target.value as HostedEdgeConfig['wan']['ipv6Mode'],
                        },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="auto">Auto (SLAAC + DHCPv6-PD)</option>
                    <option value="static">Static</option>
                    <option value="disabled">Disabled</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    IPv6 Requested Prefix Length (48–64)
                  </label>
                  <input
                    type="number"
                    min={48}
                    max={64}
                    value={form.wan.ipv6RequestPrefix}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        wan: {
                          ...form.wan,
                          ipv6RequestPrefix: Math.max(48, Math.min(64, Number(e.target.value) || 56)),
                        },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
            </>
          )}

          {/* 3. LAN INTERFACE */}
          {activeSection === 'lan' && (
            <>
              <div className="pb-4 border-b border-slate-800">
                <h2 className="text-lg font-semibold text-white">LAN Interface</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Downstream bridge, edge gateway VIP, and host appliance LAN addressing for <code className="text-slate-300">eth1</code>.
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">LAN Bridge Name</label>
                  <input
                    type="text"
                    value={form.lan.bridgeName}
                    onChange={(e) =>
                      setForm({ ...form, lan: { ...form.lan, bridgeName: e.target.value } })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Bridged Host Devices (comma-separated)
                  </label>
                  <input
                    type="text"
                    value={lanHostDevicesText}
                    onChange={(e) => {
                      setLanHostDevicesText(e.target.value);
                      const list = e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean);
                      setForm({
                        ...form,
                        lan: { ...form.lan, hostDevices: list.length > 0 ? list : undefined },
                      });
                    }}
                    placeholder="e.g. enp3s0, enp4s0"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Edge Gateway Address (CIDR)</label>
                  <input
                    type="text"
                    value={form.lan.edgeAddress}
                    onChange={(e) =>
                      setForm({ ...form, lan: { ...form.lan, edgeAddress: e.target.value } })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Edge Management Address (optional)
                  </label>
                  <input
                    type="text"
                    value={form.lan.edgeMgmtAddress ?? ''}
                    onChange={(e) =>
                      setForm({ ...form, lan: { ...form.lan, edgeMgmtAddress: e.target.value } })
                    }
                    placeholder="e.g. 10.0.0.3/24"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Host Appliance Address (CIDR)</label>
                  <input
                    type="text"
                    value={form.lan.hostAddress}
                    onChange={(e) =>
                      setForm({ ...form, lan: { ...form.lan, hostAddress: e.target.value } })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">LAN IPv6 Mode</label>
                  <select
                    value={form.lan.ipv6Mode}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        lan: {
                          ...form.lan,
                          ipv6Mode: e.target.value as HostedEdgeConfig['lan']['ipv6Mode'],
                        },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="delegated">Delegated (from WAN PD)</option>
                    <option value="ula-only">ULA Only</option>
                    <option value="static">Static</option>
                    <option value="disabled">Disabled</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-slate-300 mb-1">ULA Prefix (optional)</label>
                  <input
                    type="text"
                    value={form.lan.ulaPrefix ?? ''}
                    onChange={(e) =>
                      setForm({ ...form, lan: { ...form.lan, ulaPrefix: e.target.value } })
                    }
                    placeholder="e.g. fd00:10:11::/48"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
            </>
          )}

          {/* 4. HIGH AVAILABILITY */}
          {activeSection === 'ha' && (
            <>
              <div className="flex items-center justify-between pb-4 border-b border-slate-800">
                <div>
                  <h2 className="text-lg font-semibold text-white">High Availability (HA)</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Active/standby edge failover VLANs and shared WAN MAC configuration.
                  </p>
                </div>
                <label className="inline-flex items-center gap-2 text-sm text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.ha.enabled}
                    onChange={(e) =>
                      setForm({ ...form, ha: { ...form.ha, enabled: e.target.checked } })
                    }
                    className="rounded border-slate-600 bg-slate-800 text-cyan-500 focus:ring-cyan-500"
                  />
                  HA Enabled
                </label>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Node Role</label>
                  <select
                    value={form.ha.role}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        ha: { ...form.ha, role: e.target.value as HostedEdgeConfig['ha']['role'] },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="active">Active (Primary)</option>
                    <option value="standby">Standby (Secondary)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Shared WAN MAC (optional)</label>
                  <input
                    type="text"
                    value={form.ha.sharedWanMac ?? ''}
                    onChange={(e) =>
                      setForm({ ...form, ha: { ...form.ha, sharedWanMac: e.target.value } })
                    }
                    placeholder="e.g. 00:00:5e:00:01:01"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Sync VLAN ID (1–4094)</label>
                  <input
                    type="number"
                    min={1}
                    max={4094}
                    value={form.ha.syncVlanId}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        ha: { ...form.ha, syncVlanId: Math.max(1, Math.min(4094, Number(e.target.value) || 4001)) },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">WAN Transit VLAN ID (1–4094)</label>
                  <input
                    type="number"
                    min={1}
                    max={4094}
                    value={form.ha.wanTransitVlanId}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        ha: {
                          ...form.ha,
                          wanTransitVlanId: Math.max(1, Math.min(4094, Number(e.target.value) || 4000)),
                        },
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
            </>
          )}

          {/* 5. PORT FORWARDS */}
          {activeSection === 'port-forwards' && (
            <>
              <div className="flex items-center justify-between pb-4 border-b border-slate-800">
                <div>
                  <h2 className="text-lg font-semibold text-white">Edge WAN Port Forwards (DNAT)</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Compiled directly into the Hosted Edge UKI nftables prerouting &amp; forward chains.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    setForm({
                      ...form,
                      portForwards: [
                        ...form.portForwards,
                        { proto: 'tcp', wanPort: 443, targetIp: form.lan.hostAddress.split('/')[0] || '10.0.0.2', targetPort: 443, comment: '' },
                      ],
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add Forward
                </button>
              </div>

              {form.portForwards.length === 0 ? (
                <div className="text-sm text-slate-500 py-6 text-center">
                  No edge port forwards configured.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {form.portForwards.map((pf, idx) => (
                    <div
                      key={idx}
                      className="grid grid-cols-1 sm:grid-cols-[90px_100px_1fr_100px_1fr_36px] gap-2 items-center p-2.5 rounded-lg bg-slate-950/70 border border-slate-800"
                    >
                      <select
                        value={pf.proto}
                        onChange={(e) => {
                          const next = [...form.portForwards];
                          next[idx] = { ...pf, proto: e.target.value as 'tcp' | 'udp' };
                          setForm({ ...form, portForwards: next });
                        }}
                        className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                      >
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                      </select>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={pf.wanPort}
                        onChange={(e) => {
                          const next = [...form.portForwards];
                          next[idx] = { ...pf, wanPort: Number(e.target.value) || 1 };
                          setForm({ ...form, portForwards: next });
                        }}
                        placeholder="WAN port"
                        className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                      />
                      <input
                        type="text"
                        value={pf.targetIp}
                        onChange={(e) => {
                          const next = [...form.portForwards];
                          next[idx] = { ...pf, targetIp: e.target.value };
                          setForm({ ...form, portForwards: next });
                        }}
                        placeholder="Target IP"
                        className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                      />
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={pf.targetPort}
                        onChange={(e) => {
                          const next = [...form.portForwards];
                          next[idx] = { ...pf, targetPort: Number(e.target.value) || 1 };
                          setForm({ ...form, portForwards: next });
                        }}
                        placeholder="Target port"
                        className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                      />
                      <input
                        type="text"
                        value={pf.comment ?? ''}
                        onChange={(e) => {
                          const next = [...form.portForwards];
                          next[idx] = { ...pf, comment: e.target.value || undefined };
                          setForm({ ...form, portForwards: next });
                        }}
                        placeholder="Comment"
                        className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                      />
                      <button
                        type="button"
                        onClick={() =>
                          setForm({
                            ...form,
                            portForwards: form.portForwards.filter((_, i) => i !== idx),
                          })
                        }
                        className="p-1.5 rounded text-slate-400 hover:text-rose-400 hover:bg-rose-500/10"
                        title="Remove"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}

          {/* 6. IPv6 ALLOW & STATIC ROUTES */}
          {activeSection === 'ipv6-routes' && (
            <div className="space-y-8">
              {/* IPv6 Allow */}
              <div className="space-y-3">
                <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                  <div>
                    <h2 className="text-lg font-semibold text-white">IPv6 Inbound Allow Rules</h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Permit inbound IPv6 traffic through the Hosted Edge to delegated downstream hosts.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setForm({
                        ...form,
                        ipv6Allow: [
                          ...form.ipv6Allow,
                          { proto: 'tcp', dstIp6: '', dstPort: 443, comment: '' },
                        ],
                      })
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Add IPv6 Rule
                  </button>
                </div>

                {form.ipv6Allow.length === 0 ? (
                  <div className="text-xs text-slate-500 py-3">No IPv6 allow rules configured.</div>
                ) : (
                  <div className="space-y-2">
                    {form.ipv6Allow.map((rule, idx) => (
                      <div
                        key={idx}
                        className="grid grid-cols-1 sm:grid-cols-[120px_1fr_100px_1fr_36px] gap-2 items-center p-2.5 rounded-lg bg-slate-950/70 border border-slate-800"
                      >
                        <select
                          value={rule.proto}
                          onChange={(e) => {
                            const next = [...form.ipv6Allow];
                            next[idx] = { ...rule, proto: e.target.value as 'tcp' | 'udp' | 'ipv6-icmp' };
                            setForm({ ...form, ipv6Allow: next });
                          }}
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                        >
                          <option value="tcp">TCP</option>
                          <option value="udp">UDP</option>
                          <option value="ipv6-icmp">ICMPv6</option>
                        </select>
                        <input
                          type="text"
                          value={rule.dstIp6}
                          onChange={(e) => {
                            const next = [...form.ipv6Allow];
                            next[idx] = { ...rule, dstIp6: e.target.value };
                            setForm({ ...form, ipv6Allow: next });
                          }}
                          placeholder="Destination IPv6 / CIDR"
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                        />
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={rule.dstPort ?? ''}
                          onChange={(e) => {
                            const next = [...form.ipv6Allow];
                            next[idx] = {
                              ...rule,
                              dstPort: e.target.value ? Number(e.target.value) : undefined,
                            };
                            setForm({ ...form, ipv6Allow: next });
                          }}
                          placeholder="Port"
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                        />
                        <input
                          type="text"
                          value={rule.comment ?? ''}
                          onChange={(e) => {
                            const next = [...form.ipv6Allow];
                            next[idx] = { ...rule, comment: e.target.value || undefined };
                            setForm({ ...form, ipv6Allow: next });
                          }}
                          placeholder="Comment"
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setForm({
                              ...form,
                              ipv6Allow: form.ipv6Allow.filter((_, i) => i !== idx),
                            })
                          }
                          className="p-1.5 rounded text-slate-400 hover:text-rose-400 hover:bg-rose-500/10"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Static Routes */}
              <div className="space-y-3">
                <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                  <div>
                    <h2 className="text-lg font-semibold text-white">Hosted Edge Static Routes</h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Downstream LAN/VPN subnets routed from VM 100 back to the host appliance or internal routers.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setForm({
                        ...form,
                        routes: [
                          ...form.routes,
                          {
                            destination: '10.11.0.0/24',
                            gateway: form.lan.hostAddress.split('/')[0] || '10.0.0.2',
                            device: 'eth1',
                            comment: '',
                          },
                        ],
                      })
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Add Route
                  </button>
                </div>

                {form.routes.length === 0 ? (
                  <div className="text-xs text-slate-500 py-3">No explicit static routes configured.</div>
                ) : (
                  <div className="space-y-2">
                    {form.routes.map((rt, idx) => (
                      <div
                        key={idx}
                        className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_100px_1fr_36px] gap-2 items-center p-2.5 rounded-lg bg-slate-950/70 border border-slate-800"
                      >
                        <input
                          type="text"
                          value={rt.destination}
                          onChange={(e) => {
                            const next = [...form.routes];
                            next[idx] = { ...rt, destination: e.target.value };
                            setForm({ ...form, routes: next });
                          }}
                          placeholder="Destination CIDR"
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                        />
                        <input
                          type="text"
                          value={rt.gateway}
                          onChange={(e) => {
                            const next = [...form.routes];
                            next[idx] = { ...rt, gateway: e.target.value };
                            setForm({ ...form, routes: next });
                          }}
                          placeholder="Gateway IP"
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                        />
                        <input
                          type="text"
                          value={rt.device ?? ''}
                          onChange={(e) => {
                            const next = [...form.routes];
                            next[idx] = { ...rt, device: e.target.value || undefined };
                            setForm({ ...form, routes: next });
                          }}
                          placeholder="eth1"
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                        />
                        <input
                          type="text"
                          value={rt.comment ?? ''}
                          onChange={(e) => {
                            const next = [...form.routes];
                            next[idx] = { ...rt, comment: e.target.value || undefined };
                            setForm({ ...form, routes: next });
                          }}
                          placeholder="Comment"
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-white"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setForm({
                              ...form,
                              routes: form.routes.filter((_, i) => i !== idx),
                            })
                          }
                          className="p-1.5 rounded text-slate-400 hover:text-rose-400 hover:bg-rose-500/10"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
