'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft,
  CheckCircle2,
  Cpu,
  Download,
  FileCode2,
  Layers,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import { FleetUkiPairModal } from '@/components/FleetUkiPairModal';
import { UkiApiConfigurator } from '@/components/UkiApiConfigurator';
import type { UkiBuildRequestPayload } from '@/server/uki-studio';

interface UkiStudioCatalog {
  toolchainReady: boolean;
  builderScriptPath?: string;
  missingTools?: string[];
  skus: Array<{ id: string; description: string; arch: string }>;
  features: Array<{ id: string; description: string }>;
  plugins: Array<{
    pluginId: string;
    name: string;
    version: string;
    enabled: boolean;
    description?: string;
    kconfig?: string[];
    binaries?: Array<{ name: string; destPath: string }>;
    services?: Array<{ id: string; binary: string; args?: string[]; autoStart?: boolean }>;
  }>;
  artifacts: Array<{
    id: string;
    name: string;
    filename: string;
    kind: string;
    sku?: string;
    arch?: string;
    sizeBytes: number;
    sha256?: string;
    features?: string[];
    embeddedPlugins?: string[];
    createdAt: string;
  }>;
  taskProgress?: {
    task: { upid: string; status: string; exitStatus?: string };
    logTail: string[];
  };
}

function formatSize(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function UkiBuilderContent() {
  const [catalog, setCatalog] = useState<UkiStudioCatalog | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [buildName, setBuildName] = useState('custom-edge-uki');
  const [skuProfile, setSkuProfile] = useState('sku-vm-virtio');
  const [mode, setMode] = useState<'initramfs-only' | 'full-uki'>('initramfs-only');
  const [goamd64, setGoamd64] = useState('');
  const [features, setFeatures] = useState<string[]>(['nic-intel-all', 'watchdog-hw']);
  const [pluginIds, setPluginIds] = useState<string[]>([]);
  const [customKconfigText, setCustomKconfigText] = useState('');
  const [extraCmdline, setExtraCmdline] = useState('');
  const [extraBins, setExtraBins] = useState<NonNullable<UkiBuildRequestPayload['extraBinaries']>>([]);
  const [newBinName, setNewBinName] = useState('');
  const [newBinHostPath, setNewBinHostPath] = useState('');
  const [newBinDestPath, setNewBinDestPath] = useState('/usr/bin/');
  const [extraFiles, setExtraFiles] = useState<NonNullable<UkiBuildRequestPayload['extraFiles']>>([]);
  const [newFileDest, setNewFileDest] = useState('/etc/my-app/config.json');
  const [newFileContent, setNewFileContent] = useState('');
  const [extraServices, setExtraServices] = useState<NonNullable<UkiBuildRequestPayload['extraServices']>>([]);
  const [newSvcId, setNewSvcId] = useState('');
  const [newSvcBinary, setNewSvcBinary] = useState('/usr/bin/');
  const [newSvcArgs, setNewSvcArgs] = useState('');
  const [newSvcAutoStart, setNewSvcAutoStart] = useState(true);
  const [studioTab, setStudioTab] = useState<'builder' | 'api'>('builder');

  const [preview, setPreview] = useState<{ kconfig: string; cliCommand: string; recipeJson: string } | null>(null);
  const [activeUpid, setActiveUpid] = useState<string | null>(null);
  const [pairTargetId, setPairTargetId] = useState<string | undefined>(undefined);
  const [pairOpen, setPairOpen] = useState(false);

  const loadCatalog = useCallback(async (upid?: string | null) => {
    try {
      const q = upid ? `?upid=${encodeURIComponent(upid)}` : '';
      const res = await fetch(`/api/fleet/uki-builder${q}`);
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.message || 'Failed loading UKI Builder Studio');
      }
      setCatalog(data.studio);
      if (data.studio?.taskProgress?.task?.status && data.studio.taskProgress.task.status !== 'running') {
        setActiveUpid(null);
      }
      setError(null);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed loading UKI studio');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCatalog(activeUpid);
  }, [loadCatalog, activeUpid]);

  useEffect(() => {
    if (!activeUpid) return;
    const t = setInterval(() => void loadCatalog(activeUpid), 2000);
    return () => clearInterval(t);
  }, [activeUpid, loadCatalog]);

  const currentSpec = (): UkiBuildRequestPayload => ({
    name: buildName.trim() || 'custom-edge-uki',
    skuProfile,
    mode,
    goamd64: goamd64 || undefined,
    features,
    pluginIds,
    customKconfig: customKconfigText
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#')),
    extraBinaries: extraBins,
    extraFiles,
    extraServices,
    extraCmdline: extraCmdline.trim() || undefined,
  });

  const handlePreview = async () => {
    setError(null);
    try {
      const res = await fetch('/api/fleet/uki-builder', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'preview', spec: currentSpec() }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.message || 'Recipe validation failed');
      }
      setPreview(data.preview);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Preview failed');
    }
  };

  const handleBuild = async () => {
    setError(null);
    try {
      const res = await fetch('/api/fleet/uki-builder', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'build', spec: currentSpec() }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.message || 'Build failed to start');
      }
      setActiveUpid(data.upid);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Build start failed');
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    try {
      const res = await fetch('/api/fleet/uki-builder', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete', id }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.message || 'Delete failed');
      await loadCatalog(activeUpid);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const toggleItem = (list: string[], val: string, setter: (v: string[]) => void) => {
    setter(list.includes(val) ? list.filter((x) => x !== val) : [...list, val]);
  };

  if (loading && !catalog) {
    return (
      <div className="p-8 text-slate-400 text-sm flex items-center gap-2">
        <RefreshCw className="w-4 h-4 animate-spin text-emerald-400" />
        Loading Axonwall Studio (Custom UKI & API Configurator)...
      </div>
    );
  }

  return (
    <div className="p-6 lg:p-8 max-w-7xl mx-auto space-y-6 pb-20">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <Link
              href="/fleet"
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-400 hover:text-white px-2 py-1 rounded-md bg-slate-900 border border-slate-800"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Fleet
            </Link>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2.5">
              <Cpu className="w-6 h-6 text-emerald-400" />
              Axonwall Studio
            </h1>
            <span className="px-2.5 py-0.5 text-xs font-semibold rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              Custom UKI Builder & API Configurator
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Build standalone Zero-Shell Axonwall UKI images with custom static binaries, configs, and companion daemons, or configure live UKIs via the dual-mode Axonwall UKI API v1.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void handlePreview()}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 text-sm hover:bg-slate-800 cursor-pointer"
          >
            <FileCode2 className="w-4 h-4 text-sky-400" />
            Validate & Preview Recipe
          </button>
          <button
            type="button"
            onClick={() => void handleBuild()}
            disabled={!catalog?.toolchainReady || Boolean(activeUpid)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-sm hover:bg-emerald-400 transition cursor-pointer disabled:opacity-50"
          >
            <Play className="w-4 h-4" />
            {activeUpid ? 'Building...' : mode === 'full-uki' ? 'Compile Full .efi UKI' : 'Build Custom Initramfs'}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-300 text-sm">
          {error}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setStudioTab('builder')}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer ${
            studioTab === 'builder' ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-300' : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
          }`}
        >
          Custom UKI & Companion Builder
        </button>
        <button
          type="button"
          onClick={() => setStudioTab('api')}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer ${
            studioTab === 'api' ? 'bg-sky-500/20 border-sky-500/50 text-sky-300' : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
          }`}
        >
          Live UKI API Configurator
        </button>
        <Link
          href="/system/kernel"
          className="px-3.5 py-1.5 rounded-lg text-xs font-medium border bg-slate-900 border-slate-800 text-slate-400 hover:text-white"
        >
          Host Kernel Hardening →
        </Link>
      </div>

      {studioTab === 'api' ? (
        <UkiApiConfigurator />
      ) : (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* Core Identity & SKU */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              1. Hardware SKU, Build Mode & Tuning
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Build Artifact Name</label>
                <input
                  value={buildName}
                  onChange={(e) => setBuildName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Build Output Mode</label>
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as typeof mode)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
                >
                  <option value="initramfs-only">Fast Initramfs + Kernel Config (initramfs-only)</option>
                  <option value="full-uki">Full Single-File Bootable .efi UKI (full-uki)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Base Hardware SKU</label>
                <select
                  value={skuProfile}
                  onChange={(e) => setSkuProfile(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
                >
                  {(catalog?.skus || []).map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id} — {s.description}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">GOAMD64 Microarchitecture Tuning</label>
                <select
                  value={goamd64}
                  onChange={(e) => setGoamd64(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
                >
                  <option value="">SKU Default</option>
                  <option value="v1">v1 (Baseline x86_64)</option>
                  <option value="v2">v2 (SSE4.2 / POPCNT)</option>
                  <option value="v3">v3 (AVX2 / Haswell+)</option>
                  <option value="v4">v4 (AVX-512)</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Extra Kernel Cmdline Arguments</label>
              <input
                value={extraCmdline}
                onChange={(e) => setExtraCmdline(e.target.value)}
                placeholder="e.g. console=ttyS0,115200 mitigations=auto axonwall.companions=rosenpass-pq"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
              />
            </div>
          </div>

          {/* Modular Kernel Features */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Layers className="w-4 h-4 text-sky-400" />
              2. Modular Built-In Kernel Feature Packs (=y Monolithic)
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {(catalog?.features || []).map((f) => {
                const checked = features.includes(f.id);
                return (
                  <label
                    key={f.id}
                    className={`p-3 rounded-lg border text-xs cursor-pointer transition flex items-start gap-2.5 ${
                      checked
                        ? 'bg-emerald-500/10 border-emerald-500/40 text-white'
                        : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleItem(features, f.id, setFeatures)}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-mono font-semibold text-emerald-300">{f.id}</div>
                      <div className="text-slate-400 mt-0.5">{f.description}</div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          {/* Plugin UKI Contributions */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
            <h2 className="text-sm font-semibold text-white">
              3. AxonWall Plugin UKI Contributions (Drivers, Static Binaries & PID 1 Companions)
            </h2>
            <div className="space-y-2.5">
              {(catalog?.plugins || []).map((p) => {
                const checked = pluginIds.includes(p.pluginId);
                return (
                  <label
                    key={p.pluginId}
                    className={`p-3 rounded-lg border text-xs cursor-pointer transition flex items-start gap-3 ${
                      checked
                        ? 'bg-sky-500/10 border-sky-500/40 text-white'
                        : 'bg-slate-950/60 border-slate-800 text-slate-300'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleItem(pluginIds, p.pluginId, setPluginIds)}
                      className="mt-0.5"
                    />
                    <div className="space-y-1 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-white">{p.name}</span>
                        <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-800 text-sky-300">
                          {p.pluginId}
                        </span>
                      </div>
                      {p.description && <p className="text-slate-400">{p.description}</p>}
                      <div className="flex flex-wrap gap-2 text-[11px] font-mono text-slate-400">
                        {p.kconfig && p.kconfig.length > 0 && <span>Kconfig: {p.kconfig.length}</span>}
                        {p.binaries && p.binaries.length > 0 && (
                          <span>Binaries: {p.binaries.map((b) => b.destPath).join(', ')}</span>
                        )}
                        {p.services && p.services.length > 0 && (
                          <span>PID 1 Services: {p.services.map((s) => s.id).join(', ')}</span>
                        )}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          {/* Custom Kconfig & Extra Static Binaries */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
            <h2 className="text-sm font-semibold text-white">
              4. Custom Kconfig Overrides & Extra Static Companion Binaries
            </h2>
            <div>
              <label className="block text-xs text-slate-400 mb-1">
                Custom Kconfig lines (validated: =m modules, CONFIG_MODULES=y, CONFIG_KEXEC=y are blocked)
              </label>
              <textarea
                rows={3}
                value={customKconfigText}
                onChange={(e) => setCustomKconfigText(e.target.value)}
                placeholder={'CONFIG_NET_VENDOR_CHELSIO=y\nCONFIG_CHELSIO_T4=y'}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
              />
            </div>

            <div className="space-y-2">
              <div className="text-xs text-slate-400">
                Include extra static ELF binaries from allowlisted Hub directories (`/var/lib/axonwall/edge-uki/uploads/`, `/var/lib/axonwall/plugins/`, `/usr/bin/`, `/usr/local/bin/`)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                <input
                  value={newBinName}
                  onChange={(e) => setNewBinName(e.target.value)}
                  placeholder="name (lldp-agent)"
                  className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <input
                  value={newBinHostPath}
                  onChange={(e) => setNewBinHostPath(e.target.value)}
                  placeholder="/var/lib/axonwall/edge-uki/uploads/..."
                  className="sm:col-span-2 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <button
                  type="button"
                  onClick={() => {
                    if (!newBinName.trim() || !newBinHostPath.trim()) return;
                    const dest = newBinDestPath.endsWith('/')
                      ? newBinDestPath + newBinName.trim()
                      : newBinDestPath;
                    setExtraBins((prev) => [
                      ...prev,
                      { name: newBinName.trim(), hostPath: newBinHostPath.trim(), destPath: dest },
                    ]);
                    setNewBinName('');
                    setNewBinHostPath('');
                  }}
                  className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-white hover:bg-slate-700 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add Binary
                </button>
              </div>
              {extraBins.map((b, idx) => (
                <div
                  key={`${b.name}-${idx}`}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300"
                >
                  <span>{b.hostPath} → {b.destPath}</span>
                  <button
                    type="button"
                    onClick={() => setExtraBins((prev) => prev.filter((_, i) => i !== idx))}
                    className="text-rose-400 hover:text-rose-300 cursor-pointer"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>

            <div className="space-y-2 pt-3 border-t border-slate-800">
              <div className="text-xs text-slate-400">
                Custom Config Files (embedded under `/etc/` or `/usr/share/`)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                <input
                  value={newFileDest}
                  onChange={(e) => setNewFileDest(e.target.value)}
                  placeholder="/etc/my-app/config.json"
                  className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <input
                  value={newFileContent}
                  onChange={(e) => setNewFileContent(e.target.value)}
                  placeholder='{"listen":":9100"}'
                  className="sm:col-span-2 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <button
                  type="button"
                  onClick={() => {
                    if (!newFileDest.trim()) return;
                    setExtraFiles((prev) => [...prev, { destPath: newFileDest.trim(), content: newFileContent, mode: '0644' }]);
                    setNewFileContent('');
                  }}
                  className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-white hover:bg-slate-700 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" /> Add File
                </button>
              </div>
              {extraFiles.map((f, idx) => (
                <div key={`${f.destPath}-${idx}`} className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300">
                  <span>{f.destPath} ({(f.content || '').length} B)</span>
                  <button type="button" onClick={() => setExtraFiles((prev) => prev.filter((_, i) => i !== idx))} className="text-rose-400 hover:text-rose-300 cursor-pointer">Remove</button>
                </div>
              ))}
            </div>

            <div className="space-y-2 pt-3 border-t border-slate-800">
              <div className="text-xs text-slate-400">
                Supervised Zero-Shell Companion Services (PID 1 exec under `/usr/bin/` or `/usr/libexec/axonwall/`)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
                <input
                  value={newSvcId}
                  onChange={(e) => setNewSvcId(e.target.value)}
                  placeholder="id (my-agent)"
                  className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <input
                  value={newSvcBinary}
                  onChange={(e) => setNewSvcBinary(e.target.value)}
                  placeholder="/usr/bin/my-agent"
                  className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <input
                  value={newSvcArgs}
                  onChange={(e) => setNewSvcArgs(e.target.value)}
                  placeholder="--flag val"
                  className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-white font-mono"
                />
                <label className="flex items-center gap-1.5 text-xs text-slate-300 px-2">
                  <input type="checkbox" checked={newSvcAutoStart} onChange={(e) => setNewSvcAutoStart(e.target.checked)} />
                  autoStart
                </label>
                <button
                  type="button"
                  onClick={() => {
                    if (!newSvcId.trim() || !newSvcBinary.trim()) return;
                    const args = newSvcArgs.trim() ? newSvcArgs.trim().split(/\s+/) : [];
                    setExtraServices((prev) => [...prev, { id: newSvcId.trim(), binary: newSvcBinary.trim(), args, restart: 'on-failure', autoStart: newSvcAutoStart }]);
                    setNewSvcId('');
                    setNewSvcArgs('');
                  }}
                  className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-slate-800 border border-slate-700 text-xs text-white hover:bg-slate-700 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" /> Add Service
                </button>
              </div>
              {extraServices.map((s, idx) => (
                <div key={`${s.id}-${idx}`} className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300">
                  <span>{s.id}: {s.binary} {(s.args || []).join(' ')} {s.autoStart ? '[autoStart]' : ''}</span>
                  <button type="button" onClick={() => setExtraServices((prev) => prev.filter((_, i) => i !== idx))} className="text-rose-400 hover:text-rose-300 cursor-pointer">Remove</button>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Right Column: Live Preview, Task Logs & Built Artifacts */}
        <div className="space-y-6">
          {catalog?.taskProgress && (
            <div className="p-4 rounded-xl bg-slate-950 border border-emerald-500/30 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-emerald-300 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" />
                  Build Task ({catalog.taskProgress.task.status})
                </span>
                <span className="font-mono text-slate-400">{catalog.taskProgress.task.upid.slice(0, 18)}</span>
              </div>
              <pre className="text-[11px] font-mono text-slate-300 max-h-60 overflow-y-auto whitespace-pre-wrap bg-slate-900 p-2.5 rounded">
                {(catalog.taskProgress.logTail || []).join('\n') || 'Waiting for output...'}
              </pre>
            </div>
          )}

          {preview && (
            <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-2">
              <div className="text-xs font-semibold text-sky-300 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4" />
                Validated Recipe & Kconfig Preview
              </div>
              <pre className="text-[11px] font-mono text-slate-300 max-h-48 overflow-y-auto bg-slate-950 p-2.5 rounded">
                {preview.kconfig}
              </pre>
              <div className="text-[11px] text-slate-400 font-mono break-all bg-slate-950 p-2 rounded">
                {preview.cliCommand}
              </div>
            </div>
          )}

          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
            <h2 className="text-sm font-semibold text-white">
              Built & Cached Edge UKI Artifacts
            </h2>
            {(catalog?.artifacts || []).length === 0 ? (
              <p className="text-xs text-slate-500">
                No custom or cached UKI artifacts found yet. Build one with `full-uki` to stream it directly via 6-digit pairing or download to USB.
              </p>
            ) : (
              <div className="space-y-2.5">
                {(catalog?.artifacts || []).map((a) => (
                  <div
                    key={a.id}
                    className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="text-xs font-mono font-semibold text-white break-all">
                          {a.filename}
                        </div>
                        <div className="text-[11px] text-slate-400">
                          {a.kind.toUpperCase()} · {formatSize(a.sizeBytes)} {a.sku ? `· ${a.sku}` : ''}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleDelete(a.id)}
                        className="text-slate-500 hover:text-rose-400 cursor-pointer"
                        title="Delete custom artifact"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    {a.sha256 && (
                      <div className="text-[10px] font-mono text-slate-500 truncate" title={a.sha256}>
                        SHA256: {a.sha256}
                      </div>
                    )}
                    {a.kind === 'efi' && (
                      <div className="flex items-center gap-2 pt-1">
                        <a
                          href={`/api/fleet/uki-builder?download=${encodeURIComponent(a.id)}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 text-xs text-slate-200 hover:bg-slate-700"
                        >
                          <Download className="w-3 h-3" />
                          Download .efi
                        </a>
                        <button
                          type="button"
                          onClick={() => {
                            setPairTargetId(a.id);
                            setPairOpen(true);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/20 border border-emerald-500/40 text-xs text-emerald-300 hover:bg-emerald-500/30 cursor-pointer"
                        >
                          Pair Node
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
      )}

      <FleetUkiPairModal
        open={pairOpen}
        onClose={() => setPairOpen(false)}
        defaultUkiBuildId={pairTargetId}
      />
    </div>
  );
}

export default function FleetUkiBuilderPage() {
  return (
    <PluginDisabledGate
      pluginId="fleet-controller"
      title="SD-Branch Fleet Controller"
      description="Axonwall Studio (Custom UKI & API Configurator) requires the fleet-controller plugin."
    >
      <UkiBuilderContent />
    </PluginDisabledGate>
  );
}
