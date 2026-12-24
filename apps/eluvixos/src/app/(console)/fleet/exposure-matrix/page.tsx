'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Globe,
  Grid,
  Lock,
  Plus,
  RefreshCw,
  Save,
  Server,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import type { DesiredState, EdgePortForward, SatelliteNode } from '@eluvixos/lib/schemas';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import { FleetUkiPairModal } from '@/components/FleetUkiPairModal';
import { getCurrentDesiredState } from '@/server/agent';
import {
  getLiveFleetSatellitesAction,
  triggerFleetSyncAction,
  type LiveFleetSatellite,
} from '@/server/fleet';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import {
  applyCellExposureMode,
  buildExposureMatrixCatalog,
  buildWanFailoverOrder,
  computeMatrixPosture,
  getCellExposureMode,
  matchForwardForRow,
  resolveHubLanVip,
  resolvePrimaryWanVip,
  type CellExposureMode,
  type ExposureServiceRow,
} from '@/lib/exposure-matrix';

function isValidIPv4(val: string): boolean {
  const parts = val.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function ExposureMatrixContent() {
  const [desiredState, setDesiredState] = useState<DesiredState | null>(null);
  const [edgeNodes, setEdgeNodes] = useState<SatelliteNode[]>([]);
  const [hostedEdgeForwards, setHostedEdgeForwards] = useState<EdgePortForward[]>([]);
  const [liveSats, setLiveSats] = useState<LiveFleetSatellite[]>([]);
  const [extraRows, setExtraRows] = useState<ExposureServiceRow[]>([]);
  const [targetOverrides, setTargetOverrides] = useState<Record<string, string>>({});

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Add custom exposed service form
  const [newLabel, setNewLabel] = useState('');
  const [newProto, setNewProto] = useState<'tcp' | 'udp'>('tcp');
  const [newWanPort, setNewWanPort] = useState('8443');
  const [newTargetIp, setNewTargetIp] = useState('');
  const [newTargetPort, setNewTargetPort] = useState('8443');
  const [pairOpen, setPairOpen] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [state, liveRes] = await Promise.all([
        getCurrentDesiredState(),
        getLiveFleetSatellitesAction().catch(() => ({
          reachable: false,
          data: undefined,
        })),
      ]);
      setDesiredState(state);
      const edges = (state.fleet?.nodes ?? []).filter((n) => n.role === 'edge-ngfw');
      setEdgeNodes(edges);
      setHostedEdgeForwards(state.hostedEdge?.portForwards ?? []);
      setLiveSats(liveRes.reachable ? liveRes.data?.satellites ?? [] : []);
      if (!newTargetIp) {
        setNewTargetIp(resolveHubLanVip(state));
      }
      setLoadError(null);
    } catch (err: any) {
      setLoadError(err?.message || 'Failed to load UKI exposure matrix state.');
    } finally {
      setLoading(false);
    }
  }, [newTargetIp]);

  const { applyState } = useDesiredStateApply({
    onConfigChanged: () => {
      void loadData();
    },
  });

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const liveById = useMemo(() => {
    const m = new Map<string, { online: boolean; vrrpState?: 'MASTER' | 'BACKUP' | 'DISABLED'; ip?: string }>();
    for (const s of liveSats) {
      m.set(s.id, {
        online: !s.disconnectedAt,
        vrrpState: s.metrics?.vrrpState,
        ip: s.ip,
      });
    }
    return m;
  }, [liveSats]);

  const workingState = useMemo<DesiredState | null>(() => {
    if (!desiredState) return null;
    const otherNodes = (desiredState.fleet?.nodes ?? []).filter((n) => n.role !== 'edge-ngfw');
    return {
      ...desiredState,
      fleet: {
        ...(desiredState.fleet ?? {
          enabled: true,
          listenPort: 2966,
          defaultHeartbeatIntervalSec: 30,
          watchdogTimeoutSec: 60,
          nodes: [],
        }),
        nodes: [...otherNodes, ...edgeNodes],
      },
      ...(desiredState.hostedEdge
        ? {
            hostedEdge: {
              ...desiredState.hostedEdge,
              portForwards: hostedEdgeForwards,
            },
          }
        : {}),
    };
  }, [desiredState, edgeNodes, hostedEdgeForwards]);

  const wanVipIp = useMemo(() => (workingState ? resolvePrimaryWanVip(workingState) : ''), [workingState]);

  const failoverOrder = useMemo(
    () => (workingState ? buildWanFailoverOrder(workingState, liveById) : []),
    [workingState, liveById]
  );

  const serviceRows = useMemo(() => {
    if (!workingState) return [];
    const base = buildExposureMatrixCatalog(workingState);
    const merged = [...base];
    const seen = new Set(base.map((r) => `${r.proto}:${r.wanPort}->${r.targetIp}:${r.targetPort}`));
    for (const extra of extraRows) {
      const k = `${extra.proto}:${extra.wanPort}->${extra.targetIp}:${extra.targetPort}`;
      if (!seen.has(k)) {
        seen.add(k);
        merged.push(extra);
      }
    }
    return merged.map((r) =>
      targetOverrides[r.serviceId] ? { ...r, targetIp: targetOverrides[r.serviceId] } : r
    );
  }, [workingState, extraRows, targetOverrides]);

  const posture = useMemo(() => computeMatrixPosture(edgeNodes), [edgeNodes]);
  const breakGlassNodes = useMemo(
    () => edgeNodes.filter((n) => n.edgeRole === 'break-glass'),
    [edgeNodes]
  );

  const cycleNodeCell = (nodeId: string, row: ExposureServiceRow) => {
    const targetNode = edgeNodes.find((n) => n.id === nodeId);
    if (!targetNode) return;
    const current = matchForwardForRow(targetNode.portForwards, row);
    const mode = getCellExposureMode(current);
    const hasVip = Boolean(targetNode.vrrp?.enabled && (targetNode.vrrp.virtualIps?.[0] || wanVipIp));
    const nodeVip = (targetNode.vrrp?.virtualIps?.[0] || wanVipIp).split('/')[0]?.trim() || '';

    let nextMode: CellExposureMode;
    if (mode === 'closed') {
      nextMode = hasVip ? 'vip-only' : 'node-wan';
    } else if (mode === 'vip-only') {
      nextMode = 'node-wan';
    } else {
      nextMode = 'closed';
    }
    const defaultSnat = current?.snat ?? true;

    setEdgeNodes((prev) =>
      prev.map((n) =>
        n.id === nodeId
          ? {
              ...n,
              portForwards: applyCellExposureMode(n.portForwards, row, nextMode, nodeVip, defaultSnat),
            }
          : n
      )
    );
  };

  const toggleCellSnat = (nodeId: string, row: ExposureServiceRow) => {
    setEdgeNodes((prev) =>
      prev.map((n) => {
        if (n.id !== nodeId) return n;
        const current = matchForwardForRow(n.portForwards, row);
        if (!current) return n;
        const mode = getCellExposureMode(current);
        const nodeVip = (n.vrrp?.virtualIps?.[0] || wanVipIp).split('/')[0]?.trim() || '';
        return {
          ...n,
          portForwards: applyCellExposureMode(n.portForwards, row, mode, nodeVip, !current.snat),
        };
      })
    );
  };

  const setBatchPosture = (snat: boolean) => {
    setEdgeNodes((prev) =>
      prev.map((n) => ({
        ...n,
        portForwards: (n.portForwards ?? []).map((pf) => ({ ...pf, snat })),
      }))
    );
  };

  const cycleHostedEdgeCell = (row: ExposureServiceRow) => {
    const current = matchForwardForRow(hostedEdgeForwards, row);
    const mode = getCellExposureMode(current);
    const nextMode: CellExposureMode = mode === 'closed' ? 'node-wan' : 'closed';
    setHostedEdgeForwards((prev) => applyCellExposureMode(prev, row, nextMode, '', false));
  };

  const updateNodePriority = (nodeId: string, priority: number) => {
    const clamped = Math.max(1, Math.min(254, priority || 100));
    setEdgeNodes((prev) =>
      prev.map((n) =>
        n.id === nodeId && n.vrrp
          ? { ...n, vrrp: { ...n.vrrp, priority: clamped } }
          : n
      )
    );
  };

  const handleAddRow = (e: React.FormEvent) => {
    e.preventDefault();
    const wPort = Number.parseInt(newWanPort, 10);
    const tPort = Number.parseInt(newTargetPort, 10);
    if (!Number.isInteger(wPort) || wPort < 1 || wPort > 65535) {
      setBanner({ type: 'error', message: 'WAN port must be between 1 and 65535.' });
      return;
    }
    if (!Number.isInteger(tPort) || tPort < 1 || tPort > 65535) {
      setBanner({ type: 'error', message: 'Target port must be between 1 and 65535.' });
      return;
    }
    if (!isValidIPv4(newTargetIp)) {
      setBanner({ type: 'error', message: 'Target IP must be a valid IPv4 address (e.g. 10.80.0.200).' });
      return;
    }
    const label = newLabel.trim() || `${newProto.toUpperCase()} ${wPort} → ${newTargetIp}:${tPort}`;
    setExtraRows((prev) => [
      ...prev,
      {
        serviceId: `custom-${newProto}-${wPort}-${Date.now()}`,
        label,
        category: 'custom',
        proto: newProto,
        wanPort: wPort,
        targetIp: newTargetIp.trim(),
        targetPort: tPort,
        sourceHint: 'Custom matrix service',
        discovered: false,
      },
    ]);
    setNewLabel('');
    setBanner(null);
  };

  const handleSaveAndSync = async () => {
    if (!workingState || loadError) return;
    setSaving(true);
    setBanner(null);
    try {
      const res = await applyState(workingState);
      if (!res.success) {
        throw new Error(res.message || 'Failed to persist UKI exposure matrix.');
      }
      const syncRes = await triggerFleetSyncAction().catch(() => null);
      const synced =
        (syncRes?.data as { syncedSatellites?: number; syncedCount?: number } | undefined)?.syncedSatellites ??
        syncRes?.data?.syncedCount;
      setBanner({
        type: 'success',
        message:
          syncRes?.reachable && (!syncRes.status || syncRes.status < 400)
            ? `Saved UKI Exposure Matrix & pushed nftables/VRRP to ${synced ?? edgeNodes.length} satellite(s).`
            : 'Saved UKI Exposure Matrix to DesiredState (controller push skipped/offline).',
      });
      await loadData();
    } catch (err: any) {
      setBanner({
        type: 'error',
        message: err?.message || 'Failed to save UKI exposure matrix.',
      });
    } finally {
      setSaving(false);
    }
  };

  if (loading && !desiredState) {
    return (
      <div className="p-8 text-slate-400 text-sm flex items-center gap-2">
        <RefreshCw className="w-4 h-4 animate-spin text-emerald-400" />
        Loading UKI Service Exposure Matrix...
      </div>
    );
  }

  return (
    <div className="p-6 lg:p-8 max-w-7xl mx-auto space-y-6 pb-20">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5 flex-wrap">
            <Link
              href="/fleet"
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-400 hover:text-white px-2 py-1 rounded-md bg-slate-900 border border-slate-800"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Fleet
            </Link>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2.5">
              <Grid className="w-6 h-6 text-emerald-400" />
              UKI Service Exposure Matrix
            </h1>
            <span className="px-2.5 py-0.5 text-xs font-semibold rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              Stateless Edge Perimeter
            </span>
          </div>
          <p className="text-sm text-slate-400">
            Control which services on your internal full hosts (VIP <span className="font-mono text-slate-200">{desiredState ? resolveHubLanVip(desiredState) : '—'}</span>) are exposed through each Edge UKI perimeter VM and its WAN VRRP priority order.
          </p>
        </div>

        <div className="flex items-center gap-2.5 flex-wrap">
          <Link
            href="/fleet/uki-builder"
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sky-300 text-sm hover:bg-slate-800 transition"
          >
            UKI Studio
          </Link>
          <button
            type="button"
            onClick={() => setPairOpen(true)}
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-sky-500/15 border border-sky-500/40 text-sky-300 font-semibold text-sm hover:bg-sky-500/25 transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            Pair Edge UKI (6-Digit)
          </button>
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading || saving}
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 text-sm hover:bg-slate-800 transition cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => void handleSaveAndSync()}
            disabled={saving || Boolean(loadError) || !workingState}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-sm hover:bg-emerald-400 transition shadow-lg shadow-emerald-500/20 cursor-pointer disabled:opacity-50"
          >
            <Save className="w-4 h-4" />
            {saving ? 'Saving & Pushing...' : 'Save & Push to UKIs'}
          </button>
        </div>
      </div>

      {loadError && (
        <div className="p-4 rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-300 text-sm">
          {loadError}
        </div>
      )}

      {banner && (
        <div
          className={`p-4 rounded-xl border text-sm flex items-center gap-2.5 ${
            banner.type === 'success'
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
              : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
          }`}
        >
          {banner.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0" />
          )}
          <span>{banner.message}</span>
        </div>
      )}

      {/* Top Cards: WAN VRRP Failover Chain + Posture + Break-Glass */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Globe className="w-4 h-4 text-sky-400" />
              WAN VIP Failover Priority Order {wanVipIp ? `(${wanVipIp})` : ''}
            </div>
            <span className="text-xs font-mono text-slate-400">
              VRRP v2 • Lowest failure blast radius first
            </span>
          </div>

          {failoverOrder.length === 0 ? (
            <p className="text-xs text-slate-400">
              No VRRP WAN VIP instances configured yet. Enable VRRP on Edge UKIs or configure <span className="font-mono">VI_WAN</span> in HA settings.
            </p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2.5">
              {failoverOrder.map((entry, idx) => (
                <div
                  key={entry.id}
                  className={`rounded-lg border p-3 space-y-1.5 ${
                    entry.vrrpState === 'MASTER'
                      ? 'border-emerald-500/40 bg-emerald-500/5'
                      : 'border-slate-800 bg-slate-950/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[11px] font-mono text-slate-400">
                      #{idx + 1} • prio {entry.priority}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 text-[10px] font-semibold rounded uppercase ${
                        entry.vrrpState === 'MASTER'
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : entry.vrrpState === 'BACKUP'
                            ? 'bg-sky-500/20 text-sky-300'
                            : entry.kind === 'host'
                              ? 'bg-amber-500/20 text-amber-300'
                              : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {entry.vrrpState || (entry.kind === 'host' ? 'Host Fallback' : 'Offline')}
                    </span>
                  </div>
                  <div className="text-sm font-semibold text-white truncate">{entry.label}</div>
                  <div className="text-[11px] font-mono text-slate-400 truncate">
                    {entry.nodeIp} • VRID {entry.vrid}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Shield className="w-4 h-4 text-emerald-400" />
            Perimeter Forwarding Posture
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            {posture === 'transitional-snat'
              ? 'Transitional Return-SNAT active: UKIs masquerade DNATted flows onto LAN so multi-homed hosts with WAN IPs still return symmetrically.'
              : posture === 'pure-uki-direct'
                ? 'Oltorf Pure-UKI Direct DNAT active: client source IPs are preserved end-to-end because backend hosts route WAN via the UKI.'
                : 'Mixed or empty forwarding posture across UKIs. Toggle per-cell SNAT/Direct or set all rules below.'}
          </p>
          <div className="flex items-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => setBatchPosture(true)}
              className={`px-2.5 py-1.5 rounded-md text-xs font-medium border cursor-pointer ${
                posture === 'transitional-snat'
                  ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                  : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-slate-700'
              }`}
            >
              All Transitional SNAT
            </button>
            <button
              type="button"
              onClick={() => setBatchPosture(false)}
              className={`px-2.5 py-1.5 rounded-md text-xs font-medium border cursor-pointer ${
                posture === 'pure-uki-direct'
                  ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                  : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-slate-700'
              }`}
            >
              All Pure-UKI Direct
            </button>
          </div>
          {breakGlassNodes.length > 0 && (
            <div className="pt-2 border-t border-slate-800 text-xs text-amber-300/90 flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
              <span>
                Break-Glass node{breakGlassNodes.length > 1 ? 's' : ''}:{' '}
                <span className="font-mono text-white">
                  {breakGlassNodes.map((n) => `${n.name} (${n.wanAddress?.split('/')[0] || 'WAN'})`).join(', ')}
                </span>{' '}
                excluded from VRRP VIP pool.
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Exposure Matrix Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white">Service × UKI Exposure Matrix</h2>
            <p className="text-xs text-slate-400">
              Click a cell to cycle <span className="font-mono text-slate-300">Closed → VIP Only → Node WAN</span>. Use the <span className="font-mono text-slate-300">SNAT/Direct</span> pill on active cells to control return NAT.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-xs text-slate-400">
                <th className="py-3 px-4 font-semibold min-w-[240px]">Exposed Host Service</th>
                <th className="py-3 px-3 font-semibold">Proto / WAN Port</th>
                <th className="py-3 px-3 font-semibold min-w-[160px]">Backend Target IP</th>
                {edgeNodes.map((node) => {
                  const live = liveById.get(node.id);
                  return (
                    <th key={node.id} className="py-3 px-4 font-semibold min-w-[180px]">
                      <div className="space-y-1">
                        <div className="flex items-center gap-1.5">
                          <span className="text-white font-semibold">{node.name || node.id}</span>
                          <span
                            className={`w-2 h-2 rounded-full ${
                              live?.online ? 'bg-emerald-400' : 'bg-slate-600'
                            }`}
                          />
                        </div>
                        <div className="text-[11px] font-mono text-slate-400">
                          {node.wanAddress?.split('/')[0] || 'DHCP'} • {node.edgeRole || 'edge'}
                        </div>
                        {node.vrrp?.enabled && (
                          <div className="flex items-center gap-1 text-[11px]">
                            <span className="text-slate-500">VRRP prio:</span>
                            <input
                              type="number"
                              min={1}
                              max={254}
                              value={node.vrrp.priority}
                              onChange={(e) => updateNodePriority(node.id, Number(e.target.value))}
                              className="w-14 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-200 font-mono text-[11px]"
                            />
                          </div>
                        )}
                      </div>
                    </th>
                  );
                })}
                {desiredState?.hostedEdge?.enabled && (
                  <th className="py-3 px-4 font-semibold min-w-[160px]">
                    <div className="text-white font-semibold">Hosted Edge (VM 100)</div>
                    <div className="text-[11px] font-mono text-slate-400">Local UKI</div>
                  </th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-sm">
              {serviceRows.map((row) => (
                <tr key={row.serviceId} className="hover:bg-slate-800/30 transition">
                  <td className="py-3 px-4">
                    <div className="font-medium text-white flex items-center gap-2">
                      <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <span>{row.label}</span>
                    </div>
                    <div className="text-[11px] text-slate-400 pl-5.5">{row.sourceHint}</div>
                  </td>
                  <td className="py-3 px-3 font-mono text-xs text-slate-300">
                    {row.proto.toUpperCase()} :{row.wanPort} → :{row.targetPort}
                  </td>
                  <td className="py-3 px-3">
                    <input
                      type="text"
                      value={row.targetIp}
                      onChange={(e) =>
                        setTargetOverrides((prev) => ({
                          ...prev,
                          [row.serviceId]: e.target.value,
                        }))
                      }
                      className="w-36 px-2 py-1 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:border-emerald-500 focus:outline-none"
                    />
                  </td>
                  {edgeNodes.map((node) => {
                    const pf = matchForwardForRow(node.portForwards, row);
                    const mode = getCellExposureMode(pf);
                    return (
                      <td key={`${row.serviceId}-${node.id}`} className="py-3 px-4">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <button
                            type="button"
                            onClick={() => cycleNodeCell(node.id, row)}
                            className={`px-2.5 py-1 rounded-md text-xs font-semibold border transition cursor-pointer ${
                              mode === 'vip-only'
                                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/25'
                                : mode === 'node-wan'
                                  ? 'bg-sky-500/15 text-sky-300 border-sky-500/40 hover:bg-sky-500/25'
                                  : 'bg-slate-950 text-slate-500 border-slate-800 hover:text-slate-300 hover:border-slate-700'
                            }`}
                          >
                            {mode === 'vip-only' ? (
                              <span className="inline-flex items-center gap-1">
                                <Globe className="w-3 h-3" /> VIP Only
                              </span>
                            ) : mode === 'node-wan' ? (
                              <span className="inline-flex items-center gap-1">
                                <Shield className="w-3 h-3" /> Node WAN
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1">
                                <Lock className="w-3 h-3" /> Closed
                              </span>
                            )}
                          </button>

                          {pf && (
                            <button
                              type="button"
                              onClick={() => toggleCellSnat(node.id, row)}
                              title="Toggle transitional LAN return-SNAT vs Pure-UKI Direct DNAT"
                              className={`px-1.5 py-1 rounded text-[10px] font-mono border cursor-pointer ${
                                pf.snat
                                  ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                                  : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                              }`}
                            >
                              {pf.snat ? 'SNAT' : 'Direct'}
                            </button>
                          )}
                        </div>
                      </td>
                    );
                  })}
                  {desiredState?.hostedEdge?.enabled && (
                    <td className="py-3 px-4">
                      {(() => {
                        const pf = matchForwardForRow(hostedEdgeForwards, row);
                        const mode = getCellExposureMode(pf);
                        return (
                          <button
                            type="button"
                            onClick={() => cycleHostedEdgeCell(row)}
                            className={`px-2.5 py-1 rounded-md text-xs font-semibold border transition cursor-pointer ${
                              mode !== 'closed'
                                ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                                : 'bg-slate-950 text-slate-500 border-slate-800 hover:text-slate-300'
                            }`}
                          >
                            {mode !== 'closed' ? 'Exposed' : 'Closed'}
                          </button>
                        );
                      })()}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add Custom Service Forward */}
      <form
        onSubmit={handleAddRow}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
      >
        <div className="text-sm font-semibold text-white flex items-center gap-2">
          <Plus className="w-4 h-4 text-emerald-400" />
          Add Custom Service Exposure Row
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
          <input
            type="text"
            placeholder="Label (e.g. Gitea SSH)"
            value={newLabel}
            onChange={(e) => setNewLabel(e.target.value)}
            className="lg:col-span-2 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
          />
          <select
            value={newProto}
            onChange={(e) => setNewProto(e.target.value === 'udp' ? 'udp' : 'tcp')}
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <input
            type="number"
            min={1}
            max={65535}
            placeholder="WAN Port"
            value={newWanPort}
            onChange={(e) => setNewWanPort(e.target.value)}
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm font-mono text-white"
          />
          <input
            type="text"
            placeholder="Target IP (10.80.0.200)"
            value={newTargetIp}
            onChange={(e) => setNewTargetIp(e.target.value)}
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm font-mono text-white"
          />
          <div className="flex gap-2">
            <input
              type="number"
              min={1}
              max={65535}
              placeholder="Target Port"
              value={newTargetPort}
              onChange={(e) => setNewTargetPort(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm font-mono text-white"
            />
            <button
              type="submit"
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white text-sm font-medium border border-slate-700 cursor-pointer shrink-0"
            >
              Add
            </button>
          </div>
        </div>
      </form>

      <FleetUkiPairModal
        open={pairOpen}
        onClose={() => setPairOpen(false)}
        existingPrimaryId={edgeNodes.find((n) => n.edgeRole === 'primary')?.id || edgeNodes[0]?.id}
        defaultVips={
          desiredState && resolvePrimaryWanVip(desiredState)
            ? [resolvePrimaryWanVip(desiredState)]
            : []
        }
        onPairedSuccess={() => void loadData()}
      />
    </div>
  );
}

export default function ExposureMatrixPage() {
  return (
    <PluginDisabledGate pluginId="fleet-controller" title="Fleet & Satellites">
      <ExposureMatrixContent />
    </PluginDisabledGate>
  );
}
