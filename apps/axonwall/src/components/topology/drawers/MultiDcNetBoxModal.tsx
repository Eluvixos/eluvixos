'use client';

import React, { useMemo, useState } from 'react';
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  Globe,
  Link2,
  Loader2,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react';
import {
  partitionCanvasByNetBoxSource,
  stitchMultiDcNetBoxInventories,
  type DcTopologySummary,
  type MultiDcNetBoxInventoryInput,
} from '@axonwall/lib/compile/topology';
import {
  TopologyConfigSchema,
  type DesiredState,
  type TopologyCableEdge,
  type TopologyCableMedium,
  type TopologyCanvasNode,
  type TopologyInterDcLink,
  type TopologyNetBoxSource,
} from '@axonwall/lib/schemas';
import { syncMultiDcNetBoxAction, type TopologyFabricSnapshot } from '@/server/agent';
import { autoLayoutTopologyNodes } from '../autoLayout';

const DC_PALETTE = ['#38bdf8', '#10b981', '#a78bfa', '#f59e0b', '#fb7185', '#2dd4bf'];

interface MultiDcNetBoxModalProps {
  open: boolean;
  onClose: () => void;
  draftState: DesiredState | null;
  nodes: TopologyCanvasNode[];
  cables: TopologyCableEdge[];
  fabric: TopologyFabricSnapshot | null;
  onStageLocalState: (updater: (prev: DesiredState) => DesiredState) => void;
  onApplyStitched: (next: {
    nodes: TopologyCanvasNode[];
    cables: TopologyCableEdge[];
    interDcLinks: TopologyInterDcLink[];
    summaries: DcTopologySummary[];
  }) => void;
  onAddManualInterDcLink: (link: TopologyInterDcLink) => void;
}

export function MultiDcNetBoxModal({
  open,
  onClose,
  draftState,
  nodes,
  cables,
  fabric,
  onStageLocalState,
  onApplyStitched,
  onAddManualInterDcLink,
}: MultiDcNetBoxModalProps) {
  const [tab, setTab] = useState<'sources' | 'stitch'>('sources');
  const [busy, setBusy] = useState(false);
  const [overwriteLabels, setOverwriteLabels] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [outputJson, setOutputJson] = useState<string | null>(null);
  const [summaries, setSummaries] = useState<DcTopologySummary[]>([]);

  // New NetBox source form
  const [srcName, setSrcName] = useState('');
  const [srcDc, setSrcDc] = useState('');
  const [srcUrl, setSrcUrl] = useState('');
  const [srcToken, setSrcToken] = useState('');
  const [srcSiteFilter, setSrcSiteFilter] = useState('');
  const [srcColor, setSrcColor] = useState(DC_PALETTE[0]!);
  const [srcIsLocal, setSrcIsLocal] = useState(false);
  const [srcPin, setSrcPin] = useState('');

  // Manual inter-DC stitch form
  const [linkName, setLinkName] = useState('');
  const [srcDcId, setSrcDcId] = useState('');
  const [srcDev, setSrcDev] = useState('');
  const [srcIf, setSrcIf] = useState('wg0');
  const [dstDcId, setDstDcId] = useState('');
  const [dstDev, setDstDev] = useState('');
  const [dstIf, setDstIf] = useState('wg0');
  const [linkMedium, setLinkMedium] = useState<TopologyCableMedium>('wireguard');
  const [linkCidr, setLinkCidr] = useState('');

  const topo = useMemo(
    () => TopologyConfigSchema.parse(draftState?.topology ?? {}),
    [draftState?.topology],
  );
  const sources = topo.netboxSources;
  const partitions = useMemo(
    () => partitionCanvasByNetBoxSource(nodes, cables, sources),
    [nodes, cables, sources],
  );

  if (!open) return null;

  const updateSources = (next: TopologyNetBoxSource[]) => {
    onStageLocalState((prev) => {
      const cur = TopologyConfigSchema.parse(prev.topology ?? {});
      return {
        ...prev,
        topology: {
          ...cur,
          netboxSources: next,
        },
      };
    });
  };

  const handleAddSource = (e: React.FormEvent) => {
    e.preventDefault();
    const dc = srcDc.trim();
    const name = srcName.trim() || `${dc} NetBox`;
    if (!dc) return;
    if (!srcIsLocal && !srcUrl.trim()) {
      setStatusMsg({ ok: false, text: 'Enter a NetBox API URL or check "Local appliance NetBox".' });
      return;
    }
    const id = `nb-${dc.toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}-${Date.now().toString(36).slice(-3)}`;
    const nextSrc: TopologyNetBoxSource = {
      id,
      name,
      datacenter: dc,
      apiUrl: srcIsLocal ? '' : srcUrl.trim(),
      apiToken: srcToken.trim() || undefined,
      siteFilter: srcSiteFilter.trim() || undefined,
      tlsCertSha256: srcPin.trim() || undefined,
      color: srcColor,
      isLocal: srcIsLocal,
      enabled: true,
    };
    updateSources([...sources, nextSrc]);
    setSrcName('');
    setSrcDc('');
    setSrcUrl('');
    setSrcToken('');
    setSrcSiteFilter('');
    setSrcPin('');
    setSrcColor(DC_PALETTE[(sources.length + 1) % DC_PALETTE.length]!);
    setStatusMsg({ ok: true, text: `Added ${name} (${dc}). Save/Apply topology.yaml to persist tokens securely.` });
  };

  const handleTestSource = async (src: TopologyNetBoxSource) => {
    setBusy(true);
    setStatusMsg(null);
    try {
      const res = await syncMultiDcNetBoxAction({ action: 'test', source: src });
      const first = res.snapshot?.sources?.[0]?.inventory;
      if (res.success && first?.available) {
        setStatusMsg({
          ok: true,
          text: `${src.datacenter}: connected (${first.sites.length} site(s), ${first.devices.length} device(s), ${first.cables.length} cable(s), ${first.prefixes.length} prefix(es)).`,
        });
      } else {
        setStatusMsg({ ok: false, text: `${src.datacenter}: ${first?.error || res.error || 'unreachable'}` });
      }
      setOutputJson(JSON.stringify(res, null, 2));
    } finally {
      setBusy(false);
    }
  };

  const handlePullAndStitch = async () => {
    setBusy(true);
    setStatusMsg(null);
    try {
      const res = await syncMultiDcNetBoxAction({ action: 'pull-all' });
      const snapSources = res.snapshot?.sources ?? [];
      if (!res.success || snapSources.length === 0) {
        setStatusMsg({ ok: false, text: res.error || 'No NetBox sources returned data.' });
        setOutputJson(JSON.stringify(res, null, 2));
        return;
      }

      const inventories: MultiDcNetBoxInventoryInput[] = snapSources.map((s) => ({
        sourceId: s.sourceId,
        name: s.name,
        datacenter: s.datacenter,
        color: s.color,
        endpoint: s.inventory.endpoint,
        available: s.inventory.available,
        error: s.inventory.error,
        sites: s.inventory.sites ?? [],
        racks: s.inventory.racks ?? [],
        devices: s.inventory.devices ?? [],
        interfaces: s.inventory.interfaces ?? [],
        cables: s.inventory.cables ?? [],
        prefixes: s.inventory.prefixes ?? [],
        vlans: s.inventory.vlans ?? [],
      }));

      const stitched = stitchMultiDcNetBoxInventories({
        inventories,
        existingNodes: nodes,
        existingCables: cables,
        savedInterDcLinks: topo.interDcLinks,
        liveTunnels: fabric?.local?.tunnels ?? [],
      });

      const laidOutNodes = autoLayoutTopologyNodes(stitched.nodes);
      setSummaries(stitched.dcSummaries);
      onApplyStitched({
        nodes: laidOutNodes,
        cables: stitched.cables,
        interDcLinks: stitched.interDcLinks,
        summaries: stitched.dcSummaries,
      });

      const okCount = stitched.dcSummaries.filter((d) => d.available).length;
      setStatusMsg({
        ok: okCount > 0,
        text: `Pulled ${okCount}/${stitched.dcSummaries.length} DC(s), ${stitched.nodes.length} node(s), ${stitched.interDcLinks.length} inter-DC stitch(es).`,
      });
      setOutputJson(JSON.stringify({ summaries: stitched.dcSummaries, interDcLinks: stitched.interDcLinks }, null, 2));
    } finally {
      setBusy(false);
    }
  };

  const handlePushAction = async (action: 'preview' | 'push', onlySourceId?: string) => {
    setBusy(true);
    setStatusMsg(null);
    try {
      const selected = onlySourceId ? partitions.filter((p) => p.sourceId === onlySourceId) : partitions;
      if (selected.length === 0) {
        setStatusMsg({ ok: false, text: 'No enabled NetBox DC partitions to sync.' });
        return;
      }
      const res = await syncMultiDcNetBoxAction({
        action,
        dryRun: action === 'preview',
        overwriteLabels,
        targets: selected.map((p) => ({
          sourceId: p.sourceId,
          devices: p.devices,
          cables: p.cables,
        })),
      });
      setStatusMsg({
        ok: res.success,
        text: res.success
          ? `${action === 'preview' ? 'Dry-run preview' : 'Push'} completed across ${selected.length} DC(s).`
          : res.error || `${action} reported errors — check details below.`,
      });
      setOutputJson(JSON.stringify(res, null, 2));
    } finally {
      setBusy(false);
    }
  };

  const handleAddManualLink = (e: React.FormEvent) => {
    e.preventDefault();
    if (!srcDcId || !dstDcId || !srcDev || !dstDev) return;
    const srcDcLabel = sources.find((s) => s.id === srcDcId)?.datacenter || srcDcId;
    const dstDcLabel = sources.find((s) => s.id === dstDcId)?.datacenter || dstDcId;
    const link: TopologyInterDcLink = {
      id: `manual-${Date.now().toString(36)}`,
      name: linkName.trim() || `${srcDcLabel} ↔ ${dstDcLabel} (${srcIf})`,
      sourceDcId: srcDcId,
      sourceDevice: srcDev,
      sourceInterface: srcIf.trim() || 'wg0',
      targetDcId: dstDcId,
      targetDevice: dstDev,
      targetInterface: dstIf.trim() || 'wg0',
      medium: linkMedium,
      status: 'installed',
      subnetCidr: linkCidr.trim() || undefined,
      autoDetected: false,
    };
    onAddManualInterDcLink(link);
    setLinkName('');
    setLinkCidr('');
    setStatusMsg({ ok: true, text: `Added inter-DC stitch: ${link.name}` });
  };

  const srcDevices = nodes.filter((n) => n.netboxSourceId === srcDcId);
  const dstDevices = nodes.filter((n) => n.netboxSourceId === dstDcId);

  return (
    <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
      <div className="w-full max-w-4xl max-h-[88vh] bg-slate-950 border border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 bg-slate-900 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Globe className="w-4 h-4 text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-white">Multi-DC NetBox Topology Manager</h2>
              <p className="text-xs text-slate-400">
                Federate multiple NetBox instances, auto-stitch WireGuard/shared-prefix inter-DC links, and push DC-scoped updates
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded hover:bg-slate-800 text-slate-400 hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Tabs */}
        <div className="px-5 pt-3 border-b border-slate-800 flex items-center gap-2 bg-slate-950">
          <button
            type="button"
            onClick={() => setTab('sources')}
            className={`px-3 py-2 text-xs font-medium border-b-2 transition ${
              tab === 'sources' ? 'border-sky-400 text-white' : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            NetBox Data Centers ({sources.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('stitch')}
            className={`px-3 py-2 text-xs font-medium border-b-2 transition ${
              tab === 'stitch' ? 'border-sky-400 text-white' : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Stitch &amp; Bi-Directional Sync
          </button>
        </div>

        <div className="p-5 space-y-4 overflow-y-auto flex-1 text-xs">
          {statusMsg && (
            <div
              className={`px-3 py-2 rounded border ${
                statusMsg.ok
                  ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-500/10 border-rose-500/40 text-rose-200'
              }`}
            >
              {statusMsg.text}
            </div>
          )}

          {tab === 'sources' && (
            <>
              <div className="space-y-2">
                {sources.length === 0 ? (
                  <div className="p-4 rounded-lg bg-slate-900/60 border border-dashed border-slate-700 text-slate-400">
                    No NetBox Data Centers registered yet. Add HoffmanDC, OltorfDC, and KausDC below (or leave empty to pull only the local appliance NetBox).
                  </div>
                ) : (
                  sources.map((src) => (
                    <div
                      key={src.id}
                      className="p-3 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between gap-3"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <span className="w-3 h-3 rounded-full shrink-0" style={{ backgroundColor: src.color }} />
                        <div className="min-w-0">
                          <div className="font-semibold text-white flex items-center gap-2">
                            <span>{src.datacenter}</span>
                            <span className="text-[10px] font-mono text-slate-400">{src.name}</span>
                            {src.isLocal && (
                              <span className="px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300 text-[10px] font-mono">LOCAL</span>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-slate-400 truncate">
                            {src.isLocal ? 'Local appliance NetBox' : src.apiUrl}
                            {src.siteFilter ? ` · site: ${src.siteFilter}` : ''}
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <label className="flex items-center gap-1 text-slate-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={src.enabled}
                            onChange={(e) =>
                              updateSources(sources.map((s) => (s.id === src.id ? { ...s, enabled: e.target.checked } : s)))
                            }
                            className="accent-sky-500"
                          />
                          Enabled
                        </label>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleTestSource(src)}
                          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                        >
                          Test
                        </button>
                        <button
                          type="button"
                          onClick={() => updateSources(sources.filter((s) => s.id !== src.id))}
                          className="p-1.5 rounded hover:bg-rose-950/60 text-slate-400 hover:text-rose-300"
                          title="Remove NetBox source"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>

              <form onSubmit={handleAddSource} className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-3">
                <div className="font-semibold text-white flex items-center gap-2">
                  <Plus className="w-3.5 h-3.5 text-sky-400" />
                  Add NetBox Data Center Source
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <input
                    value={srcDc}
                    onChange={(e) => setSrcDc(e.target.value)}
                    placeholder="Datacenter (e.g. HoffmanDC)"
                    className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                    required
                  />
                  <input
                    value={srcName}
                    onChange={(e) => setSrcName(e.target.value)}
                    placeholder="Display name (e.g. Hoffman NetBox)"
                    className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  />
                  <div className="flex items-center gap-2">
                    <input
                      type="color"
                      value={srcColor}
                      onChange={(e) => setSrcColor(e.target.value)}
                      className="w-9 h-8 rounded bg-slate-950 border border-slate-700 cursor-pointer"
                    />
                    <label className="flex items-center gap-1.5 text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={srcIsLocal}
                        onChange={(e) => setSrcIsLocal(e.target.checked)}
                        className="accent-sky-500"
                      />
                      Local appliance NetBox
                    </label>
                  </div>
                </div>
                {!srcIsLocal && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <input
                      value={srcUrl}
                      onChange={(e) => setSrcUrl(e.target.value)}
                      placeholder="https://netbox.oltorf.local"
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white font-mono"
                    />
                    <input
                      type="password"
                      value={srcToken}
                      onChange={(e) => setSrcToken(e.target.value)}
                      placeholder="NetBox API Token (stored 0600 on host)"
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white font-mono"
                    />
                    <input
                      value={srcSiteFilter}
                      onChange={(e) => setSrcSiteFilter(e.target.value)}
                      placeholder="Optional site filter (e.g. OltorfDC)"
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                    />
                    <input
                      value={srcPin}
                      onChange={(e) => setSrcPin(e.target.value)}
                      placeholder="Optional TLS cert SHA-256 pin"
                      className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white font-mono"
                    />
                  </div>
                )}
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-sky-600 hover:bg-sky-500 text-white font-medium"
                >
                  Add Data Center Source
                </button>
              </form>
            </>
          )}

          {tab === 'stitch' && (
            <>
              <div className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-white">1. Pull &amp; Auto-Stitch All Data Centers</div>
                    <div className="text-slate-400">
                      Concurrently pulls all enabled NetBox sources and auto-stitches WireGuard, shared prefixes, and interface links
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handlePullAndStitch}
                    className="px-3 py-1.5 rounded bg-sky-600 hover:bg-sky-500 text-white font-medium flex items-center gap-1.5 disabled:opacity-50"
                  >
                    {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ArrowDownToLine className="w-3.5 h-3.5" />}
                    Pull &amp; Auto-Stitch All DCs
                  </button>
                </div>

                {summaries.length > 0 && (
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2 pt-1">
                    {summaries.map((s) => (
                      <div key={s.sourceId} className="p-2.5 rounded bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-white flex items-center gap-1.5">
                            <span className="w-2 h-2 rounded-full" style={{ backgroundColor: s.color }} />
                            {s.datacenter}
                          </span>
                          <span className={`text-[10px] font-mono ${s.available ? 'text-emerald-400' : 'text-rose-400'}`}>
                            {s.available ? 'OK' : 'ERR'}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 mt-1">
                          {s.devices} dev · {s.cables} cab · {s.prefixes} pfx · {s.interDcLinks} inter-DC
                        </div>
                        {s.error && <div className="text-[10px] text-rose-300 mt-1 truncate">{s.error}</div>}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Manual Inter-DC Stitch */}
              <form onSubmit={handleAddManualLink} className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-3">
                <div className="font-semibold text-white flex items-center gap-2">
                  <Link2 className="w-3.5 h-3.5 text-amber-400" />
                  2. Manual Inter-DC Stitch Link
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  <select
                    value={srcDcId}
                    onChange={(e) => { setSrcDcId(e.target.value); setSrcDev(''); }}
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  >
                    <option value="">Source DC...</option>
                    {sources.map((s) => (
                      <option key={s.id} value={s.id}>{s.datacenter}</option>
                    ))}
                  </select>
                  <select
                    value={srcDev}
                    onChange={(e) => setSrcDev(e.target.value)}
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  >
                    <option value="">Source device...</option>
                    {srcDevices.map((n) => (
                      <option key={n.id} value={n.hostRef || n.label}>{n.label}</option>
                    ))}
                  </select>
                  <input
                    value={srcIf}
                    onChange={(e) => setSrcIf(e.target.value)}
                    placeholder="Source interface (wg0)"
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white font-mono"
                  />
                  <select
                    value={dstDcId}
                    onChange={(e) => { setDstDcId(e.target.value); setDstDev(''); }}
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  >
                    <option value="">Target DC...</option>
                    {sources.map((s) => (
                      <option key={s.id} value={s.id}>{s.datacenter}</option>
                    ))}
                  </select>
                  <select
                    value={dstDev}
                    onChange={(e) => setDstDev(e.target.value)}
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  >
                    <option value="">Target device...</option>
                    {dstDevices.map((n) => (
                      <option key={n.id} value={n.hostRef || n.label}>{n.label}</option>
                    ))}
                  </select>
                  <input
                    value={dstIf}
                    onChange={(e) => setDstIf(e.target.value)}
                    placeholder="Target interface (wg2)"
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white font-mono"
                  />
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  <input
                    value={linkName}
                    onChange={(e) => setLinkName(e.target.value)}
                    placeholder="Label (e.g. Oltorf ↔ Kaus wg2)"
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  />
                  <select
                    value={linkMedium}
                    onChange={(e) => setLinkMedium(e.target.value as TopologyCableMedium)}
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  >
                    <option value="wireguard">WireGuard Tunnel</option>
                    <option value="ipsec">IPsec Tunnel</option>
                    <option value="headscale">Headscale Mesh</option>
                    <option value="fiber-os2">Dark Fiber (OS2)</option>
                    <option value="l3-route">L3 Routed Circuit</option>
                  </select>
                  <input
                    value={linkCidr}
                    onChange={(e) => setLinkCidr(e.target.value)}
                    placeholder="Transit CIDR (optional, e.g. 10.50.0.0/24)"
                    className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-white font-mono"
                  />
                </div>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 text-white font-medium"
                >
                  Add Inter-DC Stitch
                </button>
              </form>

              {/* Bi-Directional DC-Scoped Push */}
              <div className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-white">3. Bi-Directional Push (DC-Scoped)</div>
                    <div className="text-slate-400">
                      Pushes only each DC&apos;s own devices &amp; intra-DC cables back to its NetBox (inter-DC overlays stay in topology.yaml)
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handlePushAction('preview')}
                      className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Preview All
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handlePushAction('push')}
                      className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-medium flex items-center gap-1.5"
                    >
                      <ArrowUpFromLine className="w-3.5 h-3.5" />
                      Push All DCs
                    </button>
                  </div>
                </div>
                <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={overwriteLabels}
                    onChange={(e) => setOverwriteLabels(e.target.checked)}
                    className="accent-sky-500"
                  />
                  Overwrite conflicting external NetBox labels/notes on push
                </label>
                {partitions.length > 0 && (
                  <div className="space-y-1.5">
                    {partitions.map((p) => (
                      <div key={p.sourceId} className="px-3 py-2 rounded bg-slate-950 border border-slate-800 flex items-center justify-between">
                        <div className="font-mono text-[11px] text-slate-300">
                          <span className="text-white font-semibold">{p.datacenter}</span> · {p.devices.length} device(s) · {p.cables.length} cable(s)
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handlePushAction('preview', p.sourceId)}
                            className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px]"
                          >
                            Preview
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handlePushAction('push', p.sourceId)}
                            className="px-2 py-0.5 rounded bg-emerald-700 hover:bg-emerald-600 text-white text-[10px]"
                          >
                            Push
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}

          {outputJson && (
            <pre className="p-3 rounded-lg bg-black/70 border border-slate-800 text-[10px] font-mono text-slate-300 max-h-56 overflow-auto">
              {outputJson}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
