'use client';

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Camera,
  Database,
  Lock,
  Download,
  ShieldCheck,
  RefreshCw,
  FileText,
  CheckCircle2,
  HardDrive,
} from 'lucide-react';
import {
  createIncidentSnapshotAction,
  getVigilanteConfigAction,
  listIncidentSnapshotsAction,
  verifyIncidentSnapshotAction,
  type IncidentSnapshotInfo,
  type IncidentSnapshotVerification,
} from '@/server/vigilante';

interface SnapshotRecord {
  name: string;
  incidentId: string;
  timestamp: string;
  size: string;
  verified: boolean;
  hash?: string;
  guid?: string;
}

// Human-readable size from the daemon-reported referenced bytes. The
// value comes from `zfs list` via the daemon — never invented here.
function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return 'Unknown';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / Math.pow(1024, i);
  return `${value >= 100 ? Math.round(value) : value.toFixed(1)} ${units[i]}`;
}

export default function ForensicsVaultPage() {
  const [incidentId, setIncidentId] = useState('');
  const [creating, setCreating] = useState(false);
  const [statusBanner, setStatusBanner] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // C-D14: the list is loaded from the daemon (`zfs list` via
  // listIncidentSnapshotsAction), not kept as browser-local state — a
  // snapshot created anywhere (another session, the CLI) shows up here,
  // and a snapshot created here only appears once the daemon lists it,
  // with its real size and creation time.
  const [snapshots, setSnapshots] = useState<SnapshotRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState<string | null>(null);
  // Verification results keyed by snapshot name, so a list reload (e.g.
  // after creating a snapshot) keeps a snapshot verified as long as its
  // guid is unchanged — a destroyed-and-recreated snapshot with the same
  // name gets a new guid, so the old verification does not carry over.
  const verificationsRef = useRef<Record<string, IncidentSnapshotVerification>>({});

  const toRecord = useCallback((s: IncidentSnapshotInfo): SnapshotRecord => {
    const v = verificationsRef.current[s.name];
    const verified = !!v && v.verified && v.guid === s.guid;
    return {
      name: s.name,
      incidentId: s.incidentId,
      timestamp: s.creation,
      size: formatBytes(s.referencedBytes),
      verified,
      hash: verified ? v.hash : undefined,
      guid: s.guid,
    };
  }, []);

  const loadSnapshots = useCallback(async () => {
    setLoading(true);
    setListError(null);
    try {
      const cfg = await getVigilanteConfigAction();
      const list = await listIncidentSnapshotsAction(
        cfg.evidenceVault?.zfsPool ?? 'tank',
        cfg.evidenceVault?.datasetName ?? 'vigilante-evidence'
      );
      setSnapshots(list.map(toRecord));
    } catch (err: any) {
      // A failed load is unknown state, not "no snapshots": keep any
      // previously loaded list and banner the failure instead of
      // rendering an empty table as if nothing were preserved.
      setListError(err?.message || 'Could not load incident snapshots from the daemon');
    } finally {
      setLoading(false);
    }
  }, [toRecord]);

  useEffect(() => {
    void loadSnapshots();
  }, [loadSnapshots]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!incidentId.trim()) return;

    setCreating(true);
    setStatusBanner(null);

    try {
      const cfg = await getVigilanteConfigAction();
      const res = await createIncidentSnapshotAction(
        cfg.evidenceVault?.zfsPool ?? 'tank',
        cfg.evidenceVault?.datasetName ?? 'vigilante-evidence',
        incidentId.trim()
      );

      if (res.success && res.snapshot) {
        setStatusBanner({
          type: 'success',
          message: `Forensic snapshot created: ${res.snapshot}`,
        });
        setIncidentId('');
        // C-D14: reload the list from the daemon instead of appending a
        // local-only row — the new snapshot must come back from `zfs list`
        // with its real size and creation time.
        await loadSnapshots();
      } else {
        setStatusBanner({ type: 'error', message: res.error || 'Failed to create snapshot' });
      }
    } catch (err: any) {
      setStatusBanner({ type: 'error', message: err?.message || 'Failed to create snapshot' });
    } finally {
      setCreating(false);
    }
  };

  const handleVerify = async (snap: SnapshotRecord) => {
    setVerifying(snap.name);
    setStatusBanner(null);
    try {
      const v = await verifyIncidentSnapshotAction(snap.name);
      if (v.verified) {
        verificationsRef.current = { ...verificationsRef.current, [snap.name]: v };
        setSnapshots((prev) =>
          prev.map((s) =>
            s.name === snap.name ? { ...s, verified: true, hash: v.hash, guid: v.guid } : s
          )
        );
        setStatusBanner({
          type: 'success',
          message: `Snapshot verified immutable: ${snap.name} (sha256 ${v.hash.slice(0, 16)}…)`,
        });
      } else {
        setStatusBanner({
          type: 'error',
          message: `Verification failed for ${snap.name}: ${v.reason || 'snapshot is not read-only'}`,
        });
      }
    } catch (err: any) {
      setStatusBanner({
        type: 'error',
        message: err?.message || `Could not verify ${snap.name}`,
      });
    } finally {
      setVerifying(null);
    }
  };

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-8">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
            <Camera className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">Forensic Evidence Vault</h1>
            <p className="text-sm text-slate-400">
              Immutable OpenZFS snapshots, tamper-evident cryptographic hash ledger, and legal chain-of-custody.
            </p>
          </div>
        </div>

        <form onSubmit={handleCreate} className="flex items-center gap-2">
          <input
            type="text"
            placeholder="Case / Incident ID..."
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-xl text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500 w-48"
          />
          <button
            type="submit"
            disabled={creating}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs rounded-xl transition-colors flex items-center gap-1.5 shadow-lg shadow-emerald-900/30"
          >
            <Camera className="w-3.5 h-3.5" />
            {creating ? 'Freezing...' : 'Freeze Vault'}
          </button>
        </form>
      </div>

      {statusBanner && (
        <div
          className={`p-4 rounded-xl border text-xs font-medium flex items-center justify-between ${
            statusBanner.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
          }`}
        >
          <span>{statusBanner.message}</span>
          <button onClick={() => setStatusBanner(null)} className="text-slate-400 hover:text-white">
            ×
          </button>
        </div>
      )}

      {/* Vault Info Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 space-y-1">
          <div className="text-xs text-slate-400">ZFS Compression & Encryption</div>
          <div className="text-xl font-bold text-emerald-400">ZSTD-3 (Hardware Accel)</div>
          <div className="text-[11px] text-slate-500">AES-256-GCM Native Dataset</div>
        </div>

        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 space-y-1">
          <div className="text-xs text-slate-400">Chain of Custody</div>
          <div className="text-xl font-bold text-white">SHA-256 Hash Ledger</div>
          <div className="text-[11px] text-slate-500">RFC 3161 Timestamped</div>
        </div>

        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 space-y-1">
          <div className="text-xs text-slate-400">Preserved Snapshots</div>
          <div className="text-xl font-bold text-cyan-400">{snapshots.length} Case Volumes</div>
          <div className="text-[11px] text-slate-500">Read-only snapshots immutable</div>
        </div>
      </div>

      {/* Snapshots Table */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 space-y-4">
        <div className="flex items-center justify-between text-xs text-slate-400 border-b border-slate-800 pb-3">
          <span className="font-semibold text-white">Immutable Incident Snapshots</span>
          <span className="flex items-center gap-2">
            <span>OpenZFS atomic freeze</span>
            <button
              onClick={() => void loadSnapshots()}
              disabled={loading}
              className="flex items-center gap-1 px-2 py-1 rounded-lg border border-slate-700 text-slate-300 hover:text-white hover:border-slate-500 disabled:opacity-50"
            >
              <RefreshCw className="w-3 h-3" />
              Refresh
            </button>
          </span>
        </div>

        {listError && (
          <div className="p-4 rounded-xl border text-xs font-medium flex items-center justify-between bg-rose-500/10 border-rose-500/30 text-rose-300">
            <span>Snapshot list unavailable: {listError}</span>
            <button
              onClick={() => void loadSnapshots()}
              className="px-2 py-1 rounded-lg border border-rose-500/40 hover:bg-rose-500/20"
            >
              Retry
            </button>
          </div>
        )}

        <div className="space-y-3">
          {loading && snapshots.length === 0 && !listError && (
            <p className="text-xs text-slate-500">Loading incident snapshots from the daemon…</p>
          )}
          {!loading && !listError && snapshots.length === 0 && (
            <p className="text-xs text-slate-500">
              No incident snapshots exist in the evidence vault. Snapshots created here (or on the
              appliance) appear below once the daemon lists them; none are shown as verified until
              a real hash/immutability check has run against them.
            </p>
          )}
          {snapshots.map((snap) => (
            <div
              key={snap.name}
              className="p-4 bg-slate-950/70 border border-slate-800 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-[10px] font-bold">
                    {snap.incidentId}
                  </span>
                  <span className="font-mono text-white font-medium">{snap.name}</span>
                </div>
                <div className="flex items-center gap-4 text-[11px] text-slate-400 font-mono">
                  <span>Preserved: {snap.timestamp}</span>
                  <span>Size: {snap.size}</span>
                </div>
                {snap.verified && snap.hash && snap.guid && (
                  <div className="flex items-center gap-4 text-[11px] text-slate-400 font-mono">
                    <span title={snap.hash}>SHA-256: {snap.hash.slice(0, 16)}…</span>
                    <span>GUID: {snap.guid}</span>
                  </div>
                )}
              </div>

              {/* C-D14: "Verified Immutable" is shown only after a real
                  verification step (readonly check + SHA-256 over the
                  snapshot identity) has run against this snapshot and
                  passed; otherwise the snapshot renders as Unverified
                  with a Verify button. */}
              <div className="flex items-center gap-2">
                {snap.verified ? (
                  <span className="flex items-center gap-1 text-[11px] text-emerald-400 font-semibold bg-emerald-950/50 border border-emerald-800/60 px-2.5 py-1 rounded-lg">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Verified Immutable
                  </span>
                ) : (
                  <span
                    title="No hash or immutability check has been run against this snapshot."
                    className="flex items-center gap-1 text-[11px] text-amber-400 font-semibold bg-amber-950/50 border border-amber-800/60 px-2.5 py-1 rounded-lg"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Unverified
                  </span>
                )}
                <button
                  onClick={() => void handleVerify(snap)}
                  disabled={verifying !== null}
                  className="px-2.5 py-1 rounded-lg border border-slate-700 text-[11px] font-semibold text-slate-300 hover:text-white hover:border-slate-500 disabled:opacity-50"
                >
                  {verifying === snap.name ? 'Verifying…' : snap.verified ? 'Re-verify' : 'Verify'}
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
