'use client';

import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import {
  createFleetPairSessionAction,
  listFleetPairSessionsAction,
  revokeFleetPairSessionAction,
  type FleetPairSessionView,
} from '@/server/fleet';

interface Props {
  open: boolean;
  onClose: () => void;
  existingPrimaryId?: string;
  defaultVips?: string[];
  defaultUkiBuildId?: string;
  onPairedSuccess?: () => void;
}

export function FleetUkiPairModal({
  open,
  onClose,
  existingPrimaryId,
  defaultVips,
  defaultUkiBuildId,
  onPairedSuccess,
}: Props) {
  const [sessions, setSessions] = useState<FleetPairSessionView[]>([]);
  const [edgeRole, setEdgeRole] = useState<'primary' | 'standby' | 'break-glass' | 'standalone'>(
    existingPrimaryId ? 'standby' : 'primary'
  );
  const [nodeId, setNodeId] = useState('');
  const [skuProfile, setSkuProfile] = useState('sku-vm-virtio');
  const [ukiBuildId, setUkiBuildId] = useState(defaultUkiBuildId || '');
  const [wanIf, setWanIf] = useState('eth0');
  const [lanIf, setLanIf] = useState('eth1');
  const [wanAddress, setWanAddress] = useState('');
  const [wanGateway, setWanGateway] = useState('');
  const [lanAddress, setLanAddress] = useState('');
  const [vipsText, setVipsText] = useState((defaultVips || []).join(', '));
  const [cloneForwards, setCloneForwards] = useState(Boolean(existingPrimaryId));
  const [allowRemote, setAllowRemote] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedCode, setCopiedCode] = useState<string | null>(null);
  const [availableBuilds, setAvailableBuilds] = useState<Array<{ id: string; filename: string; sha256?: string }>>([]);

  useEffect(() => {
    if (!open) return;
    if (defaultUkiBuildId) {
      setUkiBuildId(defaultUkiBuildId);
    }
    if (defaultVips && defaultVips.length > 0 && !vipsText) {
      setVipsText(defaultVips.join(', '));
    }
    let cancelled = false;
    const refresh = async () => {
      try {
        const list = await listFleetPairSessionsAction();
        if (!cancelled) {
          // List responses mask pending codes (audit 2026-12-24 #1);
          // keep the code this modal received from the create action
          // so polling does not blank it out from under the admin.
          setSessions((prev) => {
            const known = new Map(prev.map((x) => [x.id, x.code]));
            return list.map((x) => {
              const prevCode = known.get(x.id);
              return prevCode && prevCode !== '•••-•••' && x.status === 'pending'
                ? { ...x, code: prevCode }
                : x;
            });
          });
          if (list.some((s) => s.status === 'redeemed' || s.status === 'binary-streamed')) {
            onPairedSuccess?.();
          }
        }
      } catch (e: unknown) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : 'Failed loading pairing sessions');
        }
      }
    };
    void refresh();
    fetch('/api/fleet/uki-builder')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!cancelled && data?.studio?.artifacts) {
          setAvailableBuilds(
            data.studio.artifacts.filter((a: { kind: string }) => a.kind === 'efi')
          );
        }
      })
      .catch(() => {});

    const timer = setInterval(() => void refresh(), 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [open, defaultUkiBuildId, defaultVips, vipsText, onPairedSuccess]);

  if (!open) return null;

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const vips = vipsText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const priority = edgeRole === 'primary' ? 200 : edgeRole === 'standby' ? 175 : 100;
      const created = await createFleetPairSessionAction({
        edgeRole,
        nodeId: nodeId.trim() || undefined,
        skuProfile,
        ukiBuildId: ukiBuildId.trim() || undefined,
        wanInterface: wanIf.trim() || 'eth0',
        lanInterface: lanIf.trim() || 'eth1',
        wanAddress: wanAddress.trim() || undefined,
        wanGateway: wanGateway.trim() || undefined,
        lanAddress: lanAddress.trim() || undefined,
        vrrp:
          edgeRole === 'primary' || edgeRole === 'standby'
            ? {
                enabled: true,
                vrid: 51,
                interface: wanIf.trim() || 'eth0',
                priority,
                advertIntSec: 1,
                virtualIps: vips,
              }
            : undefined,
        clonePortForwardsFrom:
          cloneForwards && existingPrimaryId ? existingPrimaryId : undefined,
        allowRemoteSource: allowRemote,
      });
      setSessions((prev) => [created, ...prev.filter((x) => x.id !== created.id)]);
      setNodeId('');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to create 6-digit pairing session');
    } finally {
      setLoading(false);
    }
  };

  const handleRevoke = async (id: string) => {
    try {
      const updated = await revokeFleetPairSessionAction(id);
      setSessions((prev) => prev.map((s) => (s.id === id ? updated : s)));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed revoking session');
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-3xl w-full max-h-[90vh] overflow-y-auto shadow-2xl">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <KeyRound className="w-5 h-5 text-emerald-400" />
            <div>
              <h2 className="text-lg font-bold text-white">
                Pair Edge UKI Node (6-Digit Single-Use Code)
              </h2>
              <p className="text-xs text-slate-400">
                Use in the Universal ISO Installer (<span className="font-mono text-emerald-300">[B] Pair w/ 6-Digit Code</span>) with TLS SAS fingerprint verification.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-6">
          {error && (
            <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              {error}
            </div>
          )}

          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-2 gap-4 bg-slate-950/60 border border-slate-800 rounded-xl p-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Edge HA Role Preset
              </label>
              <select
                value={edgeRole}
                onChange={(e) => setEdgeRole(e.target.value as typeof edgeRole)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white"
              >
                <option value="primary">Primary HA Edge (VRRP Master Prio 200)</option>
                <option value="standby">Standby HA Edge (VRRP Backup Prio 175)</option>
                <option value="break-glass">Break-Glass Edge (Emergency Standby)</option>
                <option value="standalone">Standalone Edge UKI (No VRRP)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Node ID / Hostname (optional)
              </label>
              <input
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                placeholder="e.g. kabuki (blank = installer hostname)"
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Hardware UKI SKU Profile
              </label>
              <select
                value={skuProfile}
                onChange={(e) => setSkuProfile(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white"
              >
                <option value="sku-vm-virtio">sku-vm-virtio (KVM / Proxmox / VirtIO)</option>
                <option value="sku-x86-intel-n100-i226">sku-x86-intel-n100-i226 (2.5G Bare Metal)</option>
                <option value="sku-x86-enterprise-10g-25g">sku-x86-enterprise-10g-25g (10G/25G SFP+)</option>
                <option value="sku-arm64-router">sku-arm64-router (ARM64 Cortex)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Hub-Hosted Custom UKI Image (optional)
              </label>
              <select
                value={ukiBuildId}
                onChange={(e) => setUkiBuildId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white"
              >
                <option value="">Auto (Hub cached SKU .efi or GitHub v0.19.5)</option>
                {availableBuilds.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.filename} {b.sha256 ? `(${b.sha256.slice(0, 8)}...)` : ''}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                WAN / LAN Interfaces
              </label>
              <div className="grid grid-cols-2 gap-2">
                <input
                  value={wanIf}
                  onChange={(e) => setWanIf(e.target.value)}
                  placeholder="WAN (eth0)"
                  className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white font-mono"
                />
                <input
                  value={lanIf}
                  onChange={(e) => setLanIf(e.target.value)}
                  placeholder="LAN (eth1)"
                  className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                VRRP Virtual IPs (CIDR, comma-separated)
              </label>
              <input
                value={vipsText}
                onChange={(e) => setVipsText(e.target.value)}
                placeholder="e.g. 148.135.193.200/24"
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Static WAN CIDR & Gateway (blank = DHCP / Cloud-Init)
              </label>
              <div className="grid grid-cols-2 gap-2">
                <input
                  value={wanAddress}
                  onChange={(e) => setWanAddress(e.target.value)}
                  placeholder="148.135.193.204/24"
                  className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                />
                <input
                  value={wanGateway}
                  onChange={(e) => setWanGateway(e.target.value)}
                  placeholder="148.135.193.1"
                  className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Static LAN CIDR (optional)
              </label>
              <input
                value={lanAddress}
                onChange={(e) => setLanAddress(e.target.value)}
                placeholder="10.80.0.204/24 or dhcp"
                className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white font-mono"
              />
            </div>

            <div className="md:col-span-2 flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
                {existingPrimaryId && (
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={cloneForwards}
                      onChange={(e) => setCloneForwards(e.target.checked)}
                      className="rounded border-slate-700"
                    />
                    Mirror Exposure Matrix forwards from <span className="font-mono text-emerald-300">{existingPrimaryId}</span>
                  </label>
                )}
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={allowRemote}
                    onChange={(e) => setAllowRemote(e.target.checked)}
                    className="rounded border-slate-700"
                  />
                  Allow non-LAN remote source IP
                </label>
              </div>
              <button
                type="submit"
                disabled={loading}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-sm hover:bg-emerald-400 transition cursor-pointer disabled:opacity-50"
              >
                {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                Generate 6-Digit Pairing Code
              </button>
            </div>
          </form>

          <div className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Active & Recent Pairing Sessions
            </h3>
            {sessions.length === 0 ? (
              <p className="text-xs text-slate-500 py-4 text-center border border-dashed border-slate-800 rounded-xl">
                No Edge UKI pairing sessions generated yet. Create one above to display a 6-digit code & TLS SAS.
              </p>
            ) : (
              sessions.map((s) => (
                <div
                  key={s.id}
                  className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-3 flex-wrap">
                      <span className="text-2xl font-mono font-bold tracking-widest text-emerald-400">
                        {s.code}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard.writeText(s.code);
                          setCopiedCode(s.id);
                          setTimeout(() => setCopiedCode(null), 1500);
                        }}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 border border-slate-700 text-xs text-slate-300 hover:text-white cursor-pointer"
                      >
                        {copiedCode === s.id ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        Copy
                      </button>
                      <span
                        className={`px-2 py-0.5 text-xs font-semibold rounded-full border ${
                          s.status === 'pending'
                            ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                            : s.status === 'redeemed' || s.status === 'binary-streamed'
                              ? 'bg-sky-500/10 text-sky-300 border-sky-500/30'
                              : 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                        }`}
                      >
                        {s.status}
                      </span>
                      {s.status === 'pending' && (
                        <span className="text-xs text-slate-400 font-mono">
                          {Math.floor(s.ttlRemainingSeconds / 60)}m {s.ttlRemainingSeconds % 60}s left
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                      <span className="inline-flex items-center gap-1 text-sky-300 font-mono">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        TLS SAS: {s.tlsSas || 'no-tls'}
                      </span>
                      <span>Role: <strong className="text-slate-200">{s.edgeRole}</strong></span>
                      <span>SKU: <strong className="text-slate-200 font-mono">{s.skuProfile}</strong></span>
                      {s.nodeId && <span>Node: <strong className="text-slate-200 font-mono">{s.nodeId}</strong></span>}
                      {s.redeemedByHostname && (
                        <span className="text-emerald-300">
                          Paired: {s.redeemedByHostname} ({s.redeemedByIp})
                        </span>
                      )}
                    </div>
                  </div>

                  {s.status === 'pending' && (
                    <button
                      type="button"
                      onClick={() => void handleRevoke(s.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs hover:bg-rose-500/20 cursor-pointer shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Revoke
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
