'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { HardDrive, RefreshCw, Save, UploadCloud } from 'lucide-react';

interface TierCfg {
  enabled: boolean;
  maxGB: number;
  maxObjects: number;
  retentionHours: number;
  allowAutoPrune: boolean;
}

const TIER_LABELS: Record<string, string> = {
  'control-plane': 'Tier 1: Control Plane (YAML/LDAP/etcd)',
  'audit-ledger': 'Tier 2: Audit Ledger (Merkle/Alerts)',
  'golden-artifacts': 'Tier 3: Golden Artifacts (UKI/Images)',
  'vm-deltas': 'Tier 4: VM & Volume Deltas (Bulk)',
  'ha-witness': 'Tier 5: HA Quorum Witness (CAS Lease)',
};

const DEFAULT_TIERS: Record<string, TierCfg> = {
  'control-plane': { enabled: true, maxGB: 0, maxObjects: 32, retentionHours: 2160, allowAutoPrune: true },
  'audit-ledger': { enabled: true, maxGB: 0, maxObjects: 256, retentionHours: 4320, allowAutoPrune: true },
  'golden-artifacts': { enabled: true, maxGB: 0, maxObjects: 16, retentionHours: 0, allowAutoPrune: true },
  'vm-deltas': { enabled: true, maxGB: 0, maxObjects: 14, retentionHours: 720, allowAutoPrune: true },
  'ha-witness': { enabled: true, maxGB: 0, maxObjects: 1, retentionHours: 0, allowAutoPrune: false },
};

function fmtBytes(n: number | undefined): string {
  if (!n || n <= 0) return '0 B';
  if (n >= 1024 ** 4) return `${(n / 1024 ** 4).toFixed(2)} TiB`;
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GiB`;
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MiB`;
  return `${n} B`;
}

export function EdgeVaultPanel({ satelliteId }: { satelliteId: string }) {
  const [status, setStatus] = useState<any>(null);
  const [enabled, setEnabled] = useState(true);
  const [maxPct, setMaxPct] = useState(85);
  const [backupRate, setBackupRate] = useState(32);
  const [masterRate, setMasterRate] = useState(4);
  const [pauseBulk, setPauseBulk] = useState(true);
  const [tiers, setTiers] = useState<Record<string, TierCfg>>(DEFAULT_TIERS);
  const [msg, setMsg] = useState<string>('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!satelliteId) return;
    setBusy(true);
    setMsg('');
    try {
      const res = await fetch(`/api/fleet/edge-vault?satelliteId=${encodeURIComponent(satelliteId)}`);
      const data = await res.json();
      if (!res.ok) {
        setMsg(data?.error || 'Failed to load Edge Vault status');
        return;
      }
      setStatus(data?.status || null);
      if (data?.status?.available && data?.status?.tiers) {
        setEnabled(Boolean(data.status.enabled));
        const next: Record<string, TierCfg> = { ...DEFAULT_TIERS };
        for (const [k, v] of Object.entries<any>(data.status.tiers)) {
          next[k] = {
            enabled: v.enabled !== false,
            maxGB: v.maxBytes ? Math.round(v.maxBytes / 1024 ** 3) : 0,
            maxObjects: Number(v.maxObjects ?? 0),
            retentionHours: Number(v.retentionHours ?? 0),
            allowAutoPrune: v.allowAutoPrune !== false,
          };
        }
        setTiers(next);
      }
    } catch (err: any) {
      setMsg(err?.message || String(err));
    } finally {
      setBusy(false);
    }
  }, [satelliteId]);

  useEffect(() => {
    void load();
  }, [load]);

  const savePolicy = async () => {
    setBusy(true);
    setMsg('');
    try {
      const res = await fetch('/api/fleet/edge-vault', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          satelliteId,
          policy: {
            enabled,
            maxDiskUsagePercent: maxPct,
            backupRateLimitMBps: backupRate,
            masterRateLimitMBps: masterRate,
            pauseBulkOnMaster: pauseBulk,
            requireEncrypted: true,
            tiers,
          },
        }),
      });
      const data = await res.json();
      setMsg(res.ok ? 'Saved Edge Vault policy & per-tier quotas.' : data?.error || 'Failed to save policy');
      if (res.ok) await load();
    } finally {
      setBusy(false);
    }
  };

  const pushCheckpoint = async () => {
    setBusy(true);
    setMsg('');
    try {
      const res = await fetch('/api/fleet/edge-vault', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'push',
          satelliteId,
          tier: 'control-plane',
          kind: 'control-plane-state',
        }),
      });
      const data = await res.json();
      setMsg(res.ok ? `Encrypted checkpoint pushed: ${data?.manifest?.id}` : data?.error || 'Push failed');
      if (res.ok) await load();
    } finally {
      setBusy(false);
    }
  };

  if (!satelliteId) return null;

  return (
    <div className="mt-6 rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <HardDrive className="h-4 w-4 text-emerald-400" />
          <h3 className="text-sm font-semibold text-slate-100">Edge Vault (Zero-FS Encrypted Raw Store & HA Witness)</h3>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={load} disabled={busy} className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800">
            <RefreshCw className="h-3 w-3" /> Refresh
          </button>
          <button onClick={pushCheckpoint} disabled={busy || !status?.available} className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50">
            <UploadCloud className="h-3 w-3" /> Push Checkpoint
          </button>
          <button onClick={savePolicy} disabled={busy || !status?.available} className="inline-flex items-center gap-1 rounded bg-cyan-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50">
            <Save className="h-3 w-3" /> Save Policy
          </button>
        </div>
      </div>

      {status && !status.available && (
        <p className="text-xs text-amber-300">No raw AXON_VAULT partition detected on {satelliteId}. Reprovision with Myelin (≥ 64 GiB) to carve AXON_VAULT.</p>
      )}

      {status?.available && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <div className="rounded bg-slate-950/60 p-2.5 border border-slate-800">
            <div className="text-slate-400">Capacity / Used</div>
            <div className="text-slate-100 font-semibold">{fmtBytes(status.usedBytes)} / {fmtBytes(status.effectiveCapBytes)}</div>
          </div>
          <div className="rounded bg-slate-950/60 p-2.5 border border-slate-800">
            <div className="text-slate-400">QoS Rate ({status.vrrpState || 'BACKUP'})</div>
            <div className="text-slate-100 font-semibold">{status.activeRateMBps} MiB/s {status.bulkPaused ? '(Bulk Paused)' : ''}</div>
          </div>
          <div className="rounded bg-slate-950/60 p-2.5 border border-slate-800">
            <div className="text-slate-400">Objects / Slot</div>
            <div className="text-slate-100 font-semibold">{status.objectCount} (Slot {status.activeSlot}, gen {status.superGeneration})</div>
          </div>
          <div className="rounded bg-slate-950/60 p-2.5 border border-slate-800">
            <div className="text-slate-400">HA Witness</div>
            <div className="text-slate-100 font-semibold">Epoch {status.witness?.epoch ?? 0} {status.witness?.holder ? `(${status.witness.holder})` : ''}</div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
        <label className="flex items-center gap-2 text-slate-300">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Vault Enabled
        </label>
        <label className="space-y-1 text-slate-300">
          <span>Max Disk %</span>
          <input type="number" min={10} max={98} value={maxPct} onChange={(e) => setMaxPct(Number(e.target.value))} className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1" />
        </label>
        <label className="space-y-1 text-slate-300">
          <span>BACKUP MiB/s</span>
          <input type="number" min={1} max={2000} value={backupRate} onChange={(e) => setBackupRate(Number(e.target.value))} className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1" />
        </label>
        <label className="space-y-1 text-slate-300">
          <span>MASTER MiB/s</span>
          <input type="number" min={1} max={2000} value={masterRate} onChange={(e) => setMasterRate(Number(e.target.value))} className="w-full rounded bg-slate-950 border border-slate-700 px-2 py-1" />
        </label>
        <label className="flex items-center gap-2 text-slate-300">
          <input type="checkbox" checked={pauseBulk} onChange={(e) => setPauseBulk(e.target.checked)} />
          Pause Bulk on MASTER
        </label>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left border-collapse">
          <thead>
            <tr className="text-slate-400 border-b border-slate-800">
              <th className="py-1.5 pr-3">Tier</th>
              <th className="py-1.5 px-2">On</th>
              <th className="py-1.5 px-2">Max GiB (0=share)</th>
              <th className="py-1.5 px-2">Keep Last</th>
              <th className="py-1.5 px-2">Retention Hrs</th>
              <th className="py-1.5 px-2">Used</th>
            </tr>
          </thead>
          <tbody>
            {Object.keys(TIER_LABELS).map((tierKey) => {
              const tc = tiers[tierKey] || DEFAULT_TIERS[tierKey];
              const usage = status?.tiers?.[tierKey];
              const update = (patch: Partial<TierCfg>) => setTiers((prev) => ({ ...prev, [tierKey]: { ...tc, ...patch } }));
              return (
                <tr key={tierKey} className="border-b border-slate-800/60 text-slate-200">
                  <td className="py-1.5 pr-3">{TIER_LABELS[tierKey]}</td>
                  <td className="py-1.5 px-2"><input type="checkbox" checked={tc.enabled} onChange={(e) => update({ enabled: e.target.checked })} /></td>
                  <td className="py-1.5 px-2"><input type="number" min={0} value={tc.maxGB} onChange={(e) => update({ maxGB: Number(e.target.value) })} className="w-20 rounded bg-slate-950 border border-slate-700 px-1.5 py-0.5" /></td>
                  <td className="py-1.5 px-2"><input type="number" min={0} value={tc.maxObjects} onChange={(e) => update({ maxObjects: Number(e.target.value) })} className="w-16 rounded bg-slate-950 border border-slate-700 px-1.5 py-0.5" /></td>
                  <td className="py-1.5 px-2"><input type="number" min={0} value={tc.retentionHours} onChange={(e) => update({ retentionHours: Number(e.target.value) })} className="w-20 rounded bg-slate-950 border border-slate-700 px-1.5 py-0.5" /></td>
                  <td className="py-1.5 px-2 text-slate-400">{usage ? `${usage.objectCount} obj (${fmtBytes(usage.usedBytes)})` : '-'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {msg && <p className="text-xs text-cyan-300">{msg}</p>}
    </div>
  );
}
