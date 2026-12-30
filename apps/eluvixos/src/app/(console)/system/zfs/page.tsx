'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  Download,
  HardDrive,
  Layers,
  Plus,
  RefreshCw,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  clearZfsPoolErrorsAction,
  createZfsDatasetDirectAction,
  createZfsPoolDirectAction,
  createZfsSnapshotDirectAction,
  deleteZfsSnapshotDirectAction,
  destroyZfsDatasetDirectAction,
  exportZfsPoolAction,
  getZfsManagementOverview,
  importZfsPoolAction,
  scrubZfsPoolAdvancedAction,
  setZfsPoolPropertyAction,
  trimZfsPoolDirectAction,
  type ZfsDetailedPool,
  type ZfsImportablePool,
  type ZfsManagementOverview,
} from '@/server/zfs';

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(i >= 3 ? 2 : 1)} ${units[i]}`;
}

export default function SystemZfsPage() {
  const [overview, setOverview] = useState<ZfsManagementOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<'pools' | 'datasets' | 'create'>('pools');
  const [banner, setBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [expandedPool, setExpandedPool] = useState<Record<string, boolean>>({});
  const [rawOpen, setRawOpen] = useState<Record<string, boolean>>({});

  // Import options
  const [importReadOnly, setImportReadOnly] = useState(true);
  const [importById, setImportById] = useState(true);
  const [importForce, setImportForce] = useState(true);

  // Create dataset form
  const [dsName, setDsName] = useState('');
  const [dsType, setDsType] = useState<'filesystem' | 'volume'>('filesystem');
  const [dsCompression, setDsCompression] = useState<'lz4' | 'zstd' | 'off'>('lz4');
  const [dsVolSizeGb, setDsVolSizeGb] = useState(50);
  const [dsQuotaGb, setDsQuotaGb] = useState(0);

  // Create pool form
  const [newPoolName, setNewPoolName] = useState('');
  const [newPoolTopo, setNewPoolTopo] = useState<'stripe' | 'mirror' | 'raidz1' | 'raidz2' | 'raidz3'>('mirror');
  const [newPoolDisks, setNewPoolDisks] = useState<string[]>([]);
  const [newPoolComp, setNewPoolComp] = useState<'lz4' | 'zstd' | 'off'>('lz4');
  const [newPoolAutotrim, setNewPoolAutotrim] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await getZfsManagementOverview();
      setOverview(data);
      if (!dsName && (data.activePools?.length ?? 0) > 0) {
        setDsName(`${data.activePools[0]!.name}/data`);
      }
    } catch (err: any) {
      setBanner({ ok: false, text: err?.message || 'Failed to load ZFS overview' });
    } finally {
      setLoading(false);
    }
  }, [dsName]);

  useEffect(() => {
    void load();
  }, [load]);

  const runAction = async (key: string, fn: () => Promise<{ success: boolean; message: string }>) => {
    setBusyKey(key);
    setBanner(null);
    try {
      const res = await fn();
      setBanner({ ok: res.success, text: res.message });
      await load();
    } catch (err: any) {
      setBanner({ ok: false, text: err?.message || 'Operation failed' });
    } finally {
      setBusyKey(null);
    }
  };

  const handleImport = (pool: ZfsImportablePool) =>
    runAction(`import:${pool.name}`, () =>
      importZfsPoolAction({
        poolOrId: pool.name,
        force: importForce || pool.requiresForce,
        readOnly: importReadOnly,
        useById: importById,
        altRoot: `/mnt/${pool.name}`,
      })
    );

  const handleExport = (pool: ZfsDetailedPool) => {
    if (!confirm(`Export ZFS pool '${pool.name}'? Mounted datasets on this pool will be unmounted.`)) return;
    return runAction(`export:${pool.name}`, () => exportZfsPoolAction(pool.name, false));
  };

  const totalRaw = (overview?.activePools || []).reduce((acc, p) => acc + p.sizeBytes, 0);
  const totalUsed = (overview?.activePools || []).reduce((acc, p) => acc + p.allocBytes, 0);
  const totalFree = (overview?.activePools || []).reduce((acc, p) => acc + p.freeBytes, 0);

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
            <Database className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">OpenZFS Pool &amp; Volume Manager</h1>
            <p className="text-sm text-slate-400">
              Discover and import attached pools, inspect vdev health, scrub/trim, manage datasets, zvols, and snapshots.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <Link
            href="/system/smart"
            className="px-3.5 py-2 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/30 text-xs font-semibold text-cyan-300 transition"
          >
            S.M.A.R.T. Health →
          </Link>
          <button
            onClick={() => void load()}
            className="px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-semibold text-slate-200 flex items-center gap-2 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-emerald-400' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {banner && (
        <div
          className={`p-4 rounded-xl text-xs flex items-center justify-between gap-2 border ${
            banner.ok
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
          }`}
        >
          <span className="flex items-center gap-2">
            {banner.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
            {banner.text}
          </span>
          <button onClick={() => setBanner(null)}>✕</button>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-slate-500">Active Pools</div>
          <div className="text-2xl font-bold text-white mt-1">{overview?.activePools?.length ?? '—'}</div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-amber-400/80">Importable</div>
          <div className="text-2xl font-bold text-amber-400 mt-1">{overview?.importablePools?.length ?? '—'}</div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-slate-500">Total / Used</div>
          <div className="text-lg font-bold text-white mt-1 font-mono">{formatBytes(totalRaw)}</div>
          <div className="text-[11px] text-slate-400 font-mono">
            Used {formatBytes(totalUsed)} • Free {formatBytes(totalFree)}
          </div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-slate-500">Datasets &amp; Zvols</div>
          <div className="text-2xl font-bold text-white mt-1">{overview?.datasets?.length ?? '—'}</div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-slate-500">Snapshots</div>
          <div className="text-2xl font-bold text-white mt-1">{overview?.snapshots?.length ?? '—'}</div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800">
        {(
          [
            ['pools', 'Pools & Importable'],
            ['datasets', 'Datasets, Zvols & Snapshots'],
            ['create', 'Create Pool'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={`px-4 py-2.5 text-xs font-semibold border-b-2 transition ${
              tab === id
                ? 'border-emerald-400 text-emerald-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'pools' && (
        <div className="space-y-6">
          {/* Importable Pools */}
          {(overview?.importablePools || []).length > 0 && (
            <div className="p-6 rounded-2xl bg-amber-500/5 border border-amber-500/30 space-y-4">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-bold text-amber-300 flex items-center gap-2">
                    <Download className="w-4 h-4" /> Attached / Importable ZFS Pools Detected
                  </h2>
                  <p className="text-xs text-slate-400">
                    Discovered via <code className="text-slate-300">zpool import</code>. Read-only import is enabled by default for safe inspection.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
                  <label className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={importReadOnly}
                      onChange={(e) => setImportReadOnly(e.target.checked)}
                    />
                    Read-Only
                  </label>
                  <label className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={importById}
                      onChange={(e) => setImportById(e.target.checked)}
                    />
                    Prefer by-id
                  </label>
                  <label className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={importForce}
                      onChange={(e) => setImportForce(e.target.checked)}
                    />
                    Force (-f)
                  </label>
                </div>
              </div>

              <div className="space-y-3">
                {overview!.importablePools.map((pool) => (
                  <div
                    key={pool.id || pool.name}
                    className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-base font-bold text-white">{pool.name}</span>
                          <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-[10px] font-mono font-bold">
                            {pool.state}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-mono uppercase">
                            {pool.topology}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 mt-0.5">Pool ID: {pool.id}</div>
                        {pool.status && <p className="text-xs text-amber-300/90 mt-1">{pool.status}</p>}
                      </div>
                      <button
                        disabled={busyKey !== null}
                        onClick={() => void handleImport(pool)}
                        className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white shrink-0 disabled:opacity-50"
                      >
                        {busyKey === `import:${pool.name}`
                          ? 'Importing...'
                          : `Import ${pool.name}${importReadOnly ? ' (RO)' : ''}`}
                      </button>
                    </div>
                    {pool.vdevs.length > 0 && (
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] space-y-1">
                        {pool.vdevs.map((v, i) => (
                          <div
                            key={`${v.name}-${i}`}
                            className="flex justify-between"
                            style={{ paddingLeft: `${Math.min(v.indent, 16) * 4}px` }}
                          >
                            <span className="text-slate-200">{v.name}</span>
                            <span className={v.state === 'ONLINE' ? 'text-emerald-400' : 'text-amber-400'}>
                              {v.state}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Active Imported Pools */}
          <div className="space-y-4">
            {(overview?.activePools || []).map((pool) => {
              const isExpanded = expandedPool[pool.name] !== false;
              const isRaw = Boolean(rawOpen[pool.name]);
              return (
                <div key={pool.name} className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
                  <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-lg font-bold text-white font-mono">{pool.name}</h3>
                        <span
                          className={`px-2 py-0.5 rounded border text-[11px] font-mono font-bold ${
                            pool.health === 'ONLINE'
                              ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                              : 'bg-rose-500/15 text-rose-400 border-rose-500/30'
                          }`}
                        >
                          {pool.health}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-mono uppercase">
                          {pool.topology}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-400 text-[10px] font-mono">
                          ashift={pool.ashift || 12}
                        </span>
                        {pool.readOnly === 'on' && (
                          <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 text-[10px] font-mono">
                            READ-ONLY
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-slate-400 font-mono">
                        {formatBytes(pool.allocBytes)} used / {formatBytes(pool.sizeBytes)} total ({pool.capacityPct}%) •
                        Free {formatBytes(pool.freeBytes)} • Frag {pool.fragmentation}% • Dedup {pool.dedup}
                      </div>
                      {pool.scanLine && <div className="text-xs text-slate-400">Scan: {pool.scanLine}</div>}
                      {pool.errorsLine && <div className="text-xs text-emerald-400/90">{pool.errorsLine}</div>}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        disabled={busyKey !== null}
                        onClick={() =>
                          void runAction(`scrub:${pool.name}`, () => scrubZfsPoolAdvancedAction(pool.name, false))
                        }
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 flex items-center gap-1"
                      >
                        <RefreshCw className="w-3 h-3 text-emerald-400" /> Scrub
                      </button>
                      <button
                        disabled={busyKey !== null}
                        onClick={() =>
                          void runAction(`scrub-stop:${pool.name}`, () => scrubZfsPoolAdvancedAction(pool.name, true))
                        }
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300"
                      >
                        Stop Scrub
                      </button>
                      <button
                        disabled={busyKey !== null}
                        onClick={() => void runAction(`trim:${pool.name}`, () => trimZfsPoolDirectAction(pool.name))}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
                      >
                        TRIM
                      </button>
                      <button
                        disabled={busyKey !== null}
                        onClick={() => void runAction(`clear:${pool.name}`, () => clearZfsPoolErrorsAction(pool.name))}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-amber-300"
                      >
                        Clear Errors
                      </button>
                      {pool.name !== 'zroot' && (
                        <button
                          disabled={busyKey !== null}
                          onClick={() => void handleExport(pool)}
                          className="px-2.5 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-1"
                        >
                          <Upload className="w-3 h-3" /> Export
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Capacity Bar */}
                  <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${
                        pool.capacityPct >= 85 ? 'bg-rose-500' : pool.capacityPct >= 70 ? 'bg-amber-400' : 'bg-emerald-500'
                      }`}
                      style={{ width: `${Math.max(1, Math.min(100, pool.capacityPct))}%` }}
                    />
                  </div>

                  {/* Property Toggles */}
                  <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
                    <button
                      type="button"
                      onClick={() =>
                        void runAction(`prop:${pool.name}:autotrim`, () =>
                          setZfsPoolPropertyAction(pool.name, 'autotrim', pool.autotrim === 'on' ? 'off' : 'on')
                        )
                      }
                      className="px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 hover:border-slate-700 font-mono"
                    >
                      autotrim: <span className={pool.autotrim === 'on' ? 'text-emerald-400' : 'text-slate-500'}>{pool.autotrim || 'off'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void runAction(`prop:${pool.name}:autoexpand`, () =>
                          setZfsPoolPropertyAction(pool.name, 'autoexpand', pool.autoexpand === 'on' ? 'off' : 'on')
                        )
                      }
                      className="px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 hover:border-slate-700 font-mono"
                    >
                      autoexpand: <span className={pool.autoexpand === 'on' ? 'text-emerald-400' : 'text-slate-500'}>{pool.autoexpand || 'off'}</span>
                    </button>
                  </div>

                  {/* VDEV Tree */}
                  <div>
                    <button
                      type="button"
                      onClick={() => setExpandedPool((prev) => ({ ...prev, [pool.name]: !isExpanded }))}
                      className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
                    >
                      {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      VDEV Topology &amp; Error Counters
                    </button>
                    {isExpanded && pool.vdevs.length > 0 && (
                      <div className="mt-2 overflow-x-auto">
                        <table className="w-full text-left font-mono text-xs bg-slate-950 rounded-xl border border-slate-800 overflow-hidden">
                          <thead>
                            <tr className="border-b border-slate-800 text-[10px] text-slate-500 uppercase">
                              <th className="py-2 px-3">Device / VDEV</th>
                              <th className="py-2 px-3">State</th>
                              <th className="py-2 px-3">Read</th>
                              <th className="py-2 px-3">Write</th>
                              <th className="py-2 px-3">Cksum</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60">
                            {pool.vdevs.map((v, i) => (
                              <tr key={`${v.name}-${i}`}>
                                <td
                                  className="py-2 px-3 text-slate-200"
                                  style={{ paddingLeft: `${12 + Math.min(v.indent, 16) * 4}px` }}
                                >
                                  {v.name}
                                </td>
                                <td className={`py-2 px-3 ${v.state === 'ONLINE' ? 'text-emerald-400' : 'text-amber-400'}`}>
                                  {v.state}
                                </td>
                                <td className={`py-2 px-3 ${v.readErrors > 0 ? 'text-rose-400 font-bold' : 'text-slate-400'}`}>
                                  {v.readErrors}
                                </td>
                                <td className={`py-2 px-3 ${v.writeErrors > 0 ? 'text-rose-400 font-bold' : 'text-slate-400'}`}>
                                  {v.writeErrors}
                                </td>
                                <td className={`py-2 px-3 ${v.cksumErrors > 0 ? 'text-rose-400 font-bold' : 'text-slate-400'}`}>
                                  {v.cksumErrors}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>

                  {/* Raw Status */}
                  <div>
                    <button
                      type="button"
                      onClick={() => setRawOpen((prev) => ({ ...prev, [pool.name]: !isRaw }))}
                      className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white"
                    >
                      {isRaw ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      Raw zpool status -v
                    </button>
                    {isRaw && (
                      <pre className="mt-2 p-3 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto">
                        {pool.rawStatus}
                      </pre>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {tab === 'datasets' && (
        <div className="space-y-6">
          {/* Create Dataset Card */}
          <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Plus className="w-4 h-4 text-emerald-400" /> Create Dataset or Zvol
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
              <input
                type="text"
                value={dsName}
                onChange={(e) => setDsName(e.target.value)}
                placeholder="pool/dataset"
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white font-mono md:col-span-2"
              />
              <select
                value={dsType}
                onChange={(e) => setDsType(e.target.value as 'filesystem' | 'volume')}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white"
              >
                <option value="filesystem">Filesystem</option>
                <option value="volume">Zvol (Block)</option>
              </select>
              <select
                value={dsCompression}
                onChange={(e) => setDsCompression(e.target.value as 'lz4' | 'zstd' | 'off')}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white"
              >
                <option value="lz4">lz4</option>
                <option value="zstd">zstd</option>
                <option value="off">off</option>
              </select>
              {dsType === 'volume' ? (
                <input
                  type="number"
                  min={1}
                  value={dsVolSizeGb}
                  onChange={(e) => setDsVolSizeGb(Number(e.target.value) || 1)}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white font-mono"
                  placeholder="Size GB"
                />
              ) : (
                <input
                  type="number"
                  min={0}
                  value={dsQuotaGb}
                  onChange={(e) => setDsQuotaGb(Number(e.target.value) || 0)}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white font-mono"
                  placeholder="Quota GB (0=none)"
                />
              )}
            </div>
            <div className="flex justify-end">
              <button
                disabled={busyKey !== null || !dsName.includes('/')}
                onClick={() =>
                  void runAction('create-ds', () =>
                    createZfsDatasetDirectAction({
                      name: dsName.trim(),
                      type: dsType,
                      compression: dsCompression,
                      quotaGb: dsType === 'filesystem' ? dsQuotaGb : undefined,
                      volSizeGb: dsType === 'volume' ? dsVolSizeGb : undefined,
                    })
                  )
                }
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white disabled:opacity-50"
              >
                Create {dsType === 'volume' ? 'Zvol' : 'Dataset'}
              </button>
            </div>
          </div>

          {/* Datasets Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500 bg-slate-950/60">
                  <th className="py-3 px-4">Dataset / Zvol</th>
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Used / Avail</th>
                  <th className="py-3 px-4">Mountpoint</th>
                  <th className="py-3 px-4">Compression</th>
                  <th className="py-3 px-4">Encryption</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {(overview?.datasets || []).map((ds) => (
                  <tr key={ds.name} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-4 text-white font-medium">{ds.name}</td>
                    <td className="py-2.5 px-4 text-slate-400">{ds.type}</td>
                    <td className="py-2.5 px-4 text-slate-300">
                      {formatBytes(ds.usedBytes)} / {formatBytes(ds.availBytes)}
                    </td>
                    <td className="py-2.5 px-4 text-slate-400">{ds.mountpoint}</td>
                    <td className="py-2.5 px-4 text-cyan-300">
                      {ds.compression} ({ds.compressRatio})
                    </td>
                    <td className="py-2.5 px-4 text-slate-400">
                      {ds.encryption === 'off' ? 'off' : `${ds.encryption} (${ds.keyStatus})`}
                    </td>
                    <td className="py-2.5 px-4 text-right space-x-2 whitespace-nowrap">
                      <button
                        onClick={() => void runAction(`snap:${ds.name}`, () => createZfsSnapshotDirectAction(ds.name))}
                        className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[11px] inline-flex items-center gap-1"
                      >
                        <Camera className="w-3 h-3" /> Snap
                      </button>
                      {ds.name.includes('/') && !['tank/containerd', 'tank/kubelet', 'tank/k3s-snapshots'].includes(ds.name) && (
                        <button
                          onClick={() => {
                            if (!confirm(`Destroy dataset '${ds.name}'? This cannot be undone.`)) return;
                            void runAction(`del-ds:${ds.name}`, () => destroyZfsDatasetDirectAction(ds.name));
                          }}
                          className="px-2 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 text-[11px] inline-flex items-center gap-1"
                        >
                          <Trash2 className="w-3 h-3" /> Delete
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Snapshots Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-x-auto">
            <div className="px-4 py-3 border-b border-slate-800 text-xs font-bold text-white flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyan-400" /> Live Snapshots ({overview?.snapshots?.length ?? 0})
            </div>
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                  <th className="py-2.5 px-4">Snapshot</th>
                  <th className="py-2.5 px-4">Used</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(overview?.snapshots || []).map((s) => (
                  <tr key={s.name}>
                    <td className="py-2 px-4 text-slate-200">{s.name}</td>
                    <td className="py-2 px-4 text-slate-400">{formatBytes(s.usedBytes)}</td>
                    <td className="py-2 px-4 text-right">
                      <button
                        onClick={() => {
                          if (!confirm(`Delete snapshot '${s.name}'?`)) return;
                          void runAction(`del-snap:${s.name}`, () => deleteZfsSnapshotDirectAction(s.name));
                        }}
                        className="px-2 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 text-[11px]"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
                {(overview?.snapshots || []).length === 0 && (
                  <tr>
                    <td colSpan={3} className="py-4 px-4 text-center text-slate-500 font-sans">
                      No snapshots yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'create' && (
        <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-5">
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <Plus className="w-4 h-4 text-emerald-400" /> Create New ZFS Pool
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <input
              type="text"
              value={newPoolName}
              onChange={(e) => setNewPoolName(e.target.value)}
              placeholder="Pool name (e.g. data)"
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white font-mono"
            />
            <select
              value={newPoolTopo}
              onChange={(e) => setNewPoolTopo(e.target.value as any)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white"
            >
              <option value="mirror">Mirror (RAID-1)</option>
              <option value="stripe">Stripe (RAID-0)</option>
              <option value="raidz1">RAID-Z1</option>
              <option value="raidz2">RAID-Z2</option>
              <option value="raidz3">RAID-Z3</option>
            </select>
            <select
              value={newPoolComp}
              onChange={(e) => setNewPoolComp(e.target.value as any)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white"
            >
              <option value="lz4">lz4</option>
              <option value="zstd">zstd</option>
              <option value="off">off</option>
            </select>
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={newPoolAutotrim}
              onChange={(e) => setNewPoolAutotrim(e.target.checked)}
            />
            Enable autotrim
          </label>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {(overview?.disks || []).map((d) => {
              const checked = newPoolDisks.includes(d.path);
              return (
                <button
                  type="button"
                  key={d.path}
                  onClick={() =>
                    setNewPoolDisks((prev) =>
                      prev.includes(d.path) ? prev.filter((x) => x !== d.path) : [...prev, d.path]
                    )
                  }
                  className={`p-3 rounded-xl border text-left transition flex items-center justify-between ${
                    checked
                      ? 'bg-emerald-500/10 border-emerald-500/40 text-white'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-semibold truncate">{d.path}</div>
                    <div className="text-[11px] text-slate-500 truncate">
                      {d.model} • {formatBytes(d.sizeBytes)}
                    </div>
                  </div>
                  <HardDrive className={`w-4 h-4 shrink-0 ${checked ? 'text-emerald-400' : 'text-slate-600'}`} />
                </button>
              );
            })}
          </div>
          <div className="flex justify-end">
            <button
              disabled={busyKey !== null || !newPoolName.trim() || newPoolDisks.length === 0}
              onClick={() => {
                if (!confirm(`Create ZFS ${newPoolTopo} pool '${newPoolName}' on ${newPoolDisks.join(', ')}? Existing data on selected disks may be erased.`)) return;
                void runAction('create-pool', () =>
                  createZfsPoolDirectAction({
                    name: newPoolName.trim(),
                    topology: newPoolTopo,
                    disks: newPoolDisks,
                    compression: newPoolComp,
                    autotrim: newPoolAutotrim,
                    ashift: 12,
                  })
                );
              }}
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white disabled:opacity-50"
            >
              Create ZFS Pool
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
