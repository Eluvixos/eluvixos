'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  HardDrive,
  Play,
  RefreshCw,
  ShieldAlert,
  Square,
  Thermometer,
  XCircle,
} from 'lucide-react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import {
  getSmartHealthOverview,
  runSmartSelfTestAction,
  type SmartDeviceReport,
  type SmartFleetSummary,
} from '@/server/smart';

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(i >= 4 ? 1 : 0)} ${units[i]}`;
}

function formatPowerOnHours(hours?: number): string {
  if (hours == null) return '—';
  const days = Math.floor(hours / 24);
  if (days >= 365) {
    const years = (days / 365).toFixed(1);
    return `${hours.toLocaleString()} h (${years} yr)`;
  }
  return `${hours.toLocaleString()} h (${days} d)`;
}

function SmartHealthConsole() {
  const [summary, setSummary] = useState<SmartFleetSummary | null>(null);
  const [selectedDev, setSelectedDev] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ ok: boolean; text: string; output?: string } | null>(null);
  const [runningKey, setRunningKey] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getSmartHealthOverview();
      setSummary(data);
      if (data.devices.length > 0) {
        setSelectedDev((prev) =>
          prev && data.devices.some((d) => d.device === prev) ? prev : data.devices[0]!.device
        );
      }
    } catch (err: any) {
      setError(err?.message || 'Failed to load S.M.A.R.T. health telemetry');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleTest = async (device: string, testType: 'short' | 'long' | 'conveyance' | 'abort') => {
    setRunningKey(`${device}:${testType}`);
    setBanner(null);
    try {
      const res = await runSmartSelfTestAction(device, testType);
      setBanner({ ok: res.success, text: res.message, output: res.output });
      await load();
    } catch (err: any) {
      setBanner({ ok: false, text: err?.message || `Failed to run ${testType} test` });
    } finally {
      setRunningKey(null);
    }
  };

  const activeDevice: SmartDeviceReport | undefined = summary?.devices.find(
    (d) => d.device === selectedDev
  );

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400">
            <Thermometer className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">S.M.A.R.T. Disk Health Monitor</h1>
            <p className="text-sm text-slate-400">
              NVMe, SATA, SAS, and USB-SAT telemetry, wear levels, historical temperatures, and self-test runner.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <Link
            href="/system/zfs"
            className="px-3.5 py-2 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/30 text-xs font-semibold text-emerald-300 transition"
          >
            ZFS Pool Manager →
          </Link>
          <button
            onClick={() => void load()}
            className="px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-semibold text-slate-200 flex items-center gap-2 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            Rescan Drives
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
          <XCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {banner && (
        <div
          className={`p-4 rounded-xl text-xs space-y-2 border ${
            banner.ok
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-2 font-medium">
              {banner.ok ? <CheckCircle2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
              {banner.text}
            </span>
            <button onClick={() => setBanner(null)} className="text-slate-400 hover:text-white">
              ✕
            </button>
          </div>
          {banner.output && (
            <pre className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-40">
              {banner.output}
            </pre>
          )}
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-slate-500">Total Drives</div>
          <div className="text-2xl font-bold text-white mt-1">{summary?.totalDrives ?? '—'}</div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-emerald-400/80">Healthy</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1">{summary?.passedCount ?? '—'}</div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-amber-400/80">Warnings</div>
          <div className="text-2xl font-bold text-amber-400 mt-1">{summary?.warningCount ?? '—'}</div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800">
          <div className="text-[11px] uppercase tracking-wider text-rose-400/80">Failed</div>
          <div className="text-2xl font-bold text-rose-400 mt-1">{summary?.failedCount ?? '—'}</div>
        </div>
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800 col-span-2 lg:col-span-1">
          <div className="text-[11px] uppercase tracking-wider text-slate-500">smartd Daemon</div>
          <div className="flex items-center gap-2 mt-1.5">
            <span
              className={`w-2 h-2 rounded-full ${summary?.smartdActive ? 'bg-emerald-400' : 'bg-amber-400'}`}
            />
            <span className="text-sm font-semibold text-white capitalize">
              {summary?.smartdState || 'unknown'}
            </span>
          </div>
          {summary?.smartctlVersion && (
            <div className="text-[10px] font-mono text-slate-500 truncate mt-1">{summary.smartctlVersion}</div>
          )}
        </div>
      </div>

      {/* Drive Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {(summary?.devices || []).map((dev) => {
          const isSelected = dev.device === selectedDev;
          const badgeCls =
            dev.assessment === 'FAILED'
              ? 'bg-rose-500/15 text-rose-400 border-rose-500/30'
              : dev.warnings.length > 0
                ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                : dev.assessment === 'PASSED'
                  ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                  : 'bg-slate-800 text-slate-400 border-slate-700';

          return (
            <button
              type="button"
              key={dev.device}
              onClick={() => setSelectedDev(dev.device)}
              className={`text-left p-5 rounded-2xl border transition space-y-4 ${
                isSelected
                  ? 'bg-slate-900 border-cyan-500/60 ring-1 ring-cyan-500/30'
                  : 'bg-slate-900 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-9 h-9 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center text-slate-300 shrink-0">
                    <HardDrive className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-bold text-white">{dev.device}</span>
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-mono uppercase text-slate-300">
                        {dev.transport || 'disk'}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-400">
                        {dev.rotational ? 'HDD' : 'SSD'}
                      </span>
                    </div>
                    <div className="text-xs text-slate-300 truncate">{dev.deviceModel}</div>
                    <div className="text-[11px] font-mono text-slate-500">
                      S/N: {dev.serialNumber || 'N/A'} • {formatBytes(dev.sizeBytes)}
                    </div>
                  </div>
                </div>
                <span className={`px-2.5 py-1 rounded-md border text-[11px] font-mono font-bold shrink-0 ${badgeCls}`}>
                  {dev.assessment}
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800/80">
                  <div className="text-[10px] text-slate-500 flex items-center gap-1">
                    <Thermometer className="w-3 h-3 text-amber-400" /> Temp
                  </div>
                  <div className="font-mono font-semibold text-white mt-0.5">
                    {dev.temperatureC != null ? `${dev.temperatureC}°C` : '—'}
                  </div>
                  {dev.tempMinC != null && dev.tempMaxC != null && (
                    <div className="text-[10px] font-mono text-slate-500">
                      min {dev.tempMinC} / max {dev.tempMaxC}°C
                    </div>
                  )}
                </div>
                <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800/80">
                  <div className="text-[10px] text-slate-500 flex items-center gap-1">
                    <Clock className="w-3 h-3 text-cyan-400" /> Power-On
                  </div>
                  <div className="font-mono font-semibold text-white mt-0.5 text-[11px]">
                    {formatPowerOnHours(dev.powerOnHours)}
                  </div>
                </div>
                <div className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800/80">
                  <div className="text-[10px] text-slate-500 flex items-center gap-1">
                    <Activity className="w-3 h-3 text-emerald-400" /> Errors
                  </div>
                  <div className="font-mono text-[11px] text-slate-200 mt-0.5">
                    R:{dev.reallocatedSectors} P:{dev.pendingSectors} U:{dev.uncorrectableErrors} CRC:{dev.crcErrors}
                  </div>
                </div>
              </div>

              {dev.wearRemainingPct != null && (
                <div className="space-y-1">
                  <div className="flex justify-between text-[11px]">
                    <span className="text-slate-400">SSD Estimated Lifetime Remaining</span>
                    <span className="font-mono text-white font-semibold">{dev.wearRemainingPct}%</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${
                        dev.wearRemainingPct <= 15
                          ? 'bg-rose-500'
                          : dev.wearRemainingPct <= 40
                            ? 'bg-amber-400'
                            : 'bg-emerald-400'
                      }`}
                      style={{ width: `${Math.max(2, Math.min(100, dev.wearRemainingPct))}%` }}
                    />
                  </div>
                </div>
              )}

              {dev.warnings.length > 0 && (
                <div className="space-y-1 pt-1">
                  {dev.warnings.map((w, idx) => (
                    <div
                      key={idx}
                      className="flex items-start gap-2 text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-2.5 py-1.5"
                    >
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span>{w}</span>
                    </div>
                  ))}
                </div>
              )}
            </button>
          );
        })}
      </div>

      {/* Selected Drive Detail Panel */}
      {activeDevice && (
        <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-base font-bold text-white font-mono">
                {activeDevice.device} — {activeDevice.deviceModel}
              </h2>
              <p className="text-xs text-slate-400">
                {activeDevice.modelFamily || 'Storage Drive'} • Firmware {activeDevice.firmwareVersion || 'N/A'} •{' '}
                {activeDevice.rotationRate || (activeDevice.rotational ? 'HDD' : 'SSD')}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={runningKey !== null}
                onClick={() => void handleTest(activeDevice.device, 'short')}
                className="px-3 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/30 text-xs font-semibold text-emerald-300 flex items-center gap-1.5 disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {runningKey === `${activeDevice.device}:short` ? 'Starting...' : 'Short Test'}
              </button>
              <button
                type="button"
                disabled={runningKey !== null}
                onClick={() => void handleTest(activeDevice.device, 'long')}
                className="px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/30 text-xs font-semibold text-cyan-300 flex items-center gap-1.5 disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {runningKey === `${activeDevice.device}:long` ? 'Starting...' : 'Long Test'}
              </button>
              <button
                type="button"
                disabled={runningKey !== null}
                onClick={() => void handleTest(activeDevice.device, 'abort')}
                className="px-3 py-1.5 rounded-lg bg-rose-600/15 hover:bg-rose-600/25 border border-rose-500/30 text-xs font-semibold text-rose-300 flex items-center gap-1.5 disabled:opacity-50"
              >
                <Square className="w-3.5 h-3.5" /> Abort
              </button>
            </div>
          </div>

          {/* Attributes Table */}
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500 bg-slate-950/50">
                  <th className="py-2.5 px-3">ID</th>
                  <th className="py-2.5 px-3">Attribute</th>
                  <th className="py-2.5 px-3">Value</th>
                  <th className="py-2.5 px-3">Worst</th>
                  <th className="py-2.5 px-3">Thresh</th>
                  <th className="py-2.5 px-3">Type</th>
                  <th className="py-2.5 px-3">Failed</th>
                  <th className="py-2.5 px-3">Raw Value</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {activeDevice.attributes.map((a) => (
                  <tr
                    key={`${a.id}-${a.name}`}
                    className={
                      a.whenFailed && a.whenFailed !== '-'
                        ? 'bg-rose-500/10 text-rose-300'
                        : a.critical
                          ? 'bg-amber-500/5 text-slate-200'
                          : 'text-slate-300'
                    }
                  >
                    <td className="py-2 px-3 text-slate-500">{a.id}</td>
                    <td className="py-2 px-3 font-medium">{a.name}</td>
                    <td className="py-2 px-3">{a.value}</td>
                    <td className="py-2 px-3">{a.worst}</td>
                    <td className="py-2 px-3 text-slate-500">{a.thresh}</td>
                    <td className="py-2 px-3 text-slate-400">{a.attrType}</td>
                    <td className="py-2 px-3">{a.whenFailed}</td>
                    <td className="py-2 px-3 text-white">{a.rawValue}</td>
                  </tr>
                ))}
                {activeDevice.attributes.length === 0 && (
                  <tr>
                    <td colSpan={8} className="py-4 px-3 text-slate-500 font-sans text-center">
                      No tabular ATA S.M.A.R.T. attributes reported for this device. Check raw output below.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Self-Test Log */}
          {activeDevice.selfTests.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">Self-Test History</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                      <th className="py-2 px-3">#</th>
                      <th className="py-2 px-3">Test</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Remaining</th>
                      <th className="py-2 px-3">Lifetime (h)</th>
                      <th className="py-2 px-3">First Error LBA</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 text-slate-300">
                    {activeDevice.selfTests.map((st) => (
                      <tr key={st.num}>
                        <td className="py-2 px-3 text-slate-500">#{st.num}</td>
                        <td className="py-2 px-3">{st.description}</td>
                        <td className="py-2 px-3">{st.status}</td>
                        <td className="py-2 px-3">{st.remaining}</td>
                        <td className="py-2 px-3">{st.lifetimeHours}</td>
                        <td className="py-2 px-3">{st.lbaOfFirstError}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Raw Output Toggle */}
          <div>
            <button
              type="button"
              onClick={() => setShowRaw((v) => !v)}
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white transition"
            >
              {showRaw ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              Raw smartctl Output
            </button>
            {showRaw && (
              <pre className="mt-2 p-4 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-96">
                {activeDevice.rawOutput}
              </pre>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default function SystemSmartPage() {
  return (
    <PluginDisabledGate
      pluginId="smartmontools"
      title="S.M.A.R.T. Disk Health Monitor"
      description="Install and enable smartmontools to inspect NVMe, SATA, SAS, and USB-SAT drive health, wear levels, temperatures, and run self-tests."
    >
      <SmartHealthConsole />
    </PluginDisabledGate>
  );
}
