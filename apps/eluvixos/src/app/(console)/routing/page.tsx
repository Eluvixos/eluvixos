'use client';

import { Route, CheckCircle2, Plus, Trash2, RotateCcw, AlertTriangle, Loader2 } from 'lucide-react';
import { useState, useEffect, useCallback, useRef } from 'react';
import { getCurrentDesiredState, getGatewaysTelemetry, type LiveGatewayInfo } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import type { DesiredState, Gateway, StaticRoute } from '@eluvixos/lib/schemas';

export default function RoutingPage() {
  const loadRoutingDataRef = useRef<((isManual?: boolean) => Promise<void>) | null>(null);
  const { applyState, refreshFingerprint } = useDesiredStateApply({
    onConfigChanged: () => {
      void loadRoutingDataRef.current?.(false);
    },
  });
  const [fullState, setFullState] = useState<DesiredState | null>(null);
  const [gateways, setGateways] = useState<Gateway[]>([]);
  const [routes, setRoutes] = useState<StaticRoute[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  // C-A7: the gateway table used to hardcode "Online" for every row.
  // Telemetry comes from the kernel routing table via
  // getGatewaysTelemetry; a gateway with no telemetry entry is
  // "Unknown", not online — the check only covers the active default
  // route, so a non-default gateway cannot be claimed either way.
  const [liveGateways, setLiveGateways] = useState<LiveGatewayInfo[]>([]);

  // Static route form
  const [newNetwork, setNewNetwork] = useState('');
  const [newGwIp, setNewGwIp] = useState('');
  const [newIface, setNewIface] = useState('auto');
  const [newDesc, setNewDesc] = useState('');

  const loadRoutingData = useCallback(async (isManual = false) => {
    setLoading(true);
    setErrorMsg(null);
    if (isManual) setStatusMsg(null);
    try {
      const [state, live] = await Promise.all([
        getCurrentDesiredState(),
        getGatewaysTelemetry().catch(() => [] as LiveGatewayInfo[]),
        refreshFingerprint(),
      ]);
      setFullState(state);
      setGateways(state.gateways || []);
      setRoutes(state.routes || []);
      setLiveGateways(live);
      if (isManual) {
        setStatusMsg(`Successfully loaded ${state.routes?.length || 0} static route(s) from /etc/eluvixos/routing.yaml`);
      }
    } catch (err: any) {
      setErrorMsg(`Failed to load routing configuration: ${err?.message || 'Unknown error'}`);
    } finally {
      setLoading(false);
    }
  }, [refreshFingerprint]);

  loadRoutingDataRef.current = loadRoutingData;

  useEffect(() => {
    loadRoutingData(false);
  }, [loadRoutingData]);

  const persistRouting = async (nextGateways: Gateway[], nextRoutes: StaticRoute[]) => {
    // C-A1: never persist while the load is still in flight or has
    // failed — the local lists are empty defaults then, and an add or
    // delete would wipe every gateway/route from disk.
    if (loading || errorMsg) return;
    const prevFullState = fullState;
    const prevGateways = gateways;
    const prevRoutes = routes;
    setGateways(nextGateways);
    setRoutes(nextRoutes);
    setSaving(true);
    setStatusMsg(null);
    try {
      const current = await getCurrentDesiredState();
      const nextState: DesiredState = {
        ...current,
        gateways: nextGateways,
        routes: nextRoutes,
      };
      setFullState(nextState);
      const res = await applyState(nextState);
      setStatusMsg(res.message || 'Saved routing configuration to /etc/eluvixos/routing.yaml');
    } catch (err: any) {
      setGateways(prevGateways);
      setRoutes(prevRoutes);
      setFullState(prevFullState);
      // A11: a failed save used to be rendered in the emerald
      // success banner ("Error: ..."). Route it to the red banner.
      setErrorMsg(`Failed to save routing configuration: ${err?.message || 'Unknown error'}`);
    } finally {
      setSaving(false);
    }
  };

  const handleAddRoute = async (e: React.FormEvent) => {
    e.preventDefault();
    // C-A1: see persistRouting — no adds before a successful load.
    if (loading || errorMsg) return;
    if (!newNetwork.trim() || !newGwIp.trim()) return;
    const nextRoutes: StaticRoute[] = [
      ...routes,
      {
        network: newNetwork.trim(),
        gateway: newGwIp.trim(),
        interface: newIface,
        description: newDesc.trim(),
        enabled: true,
      },
    ];
    setNewNetwork('');
    setNewGwIp('');
    setNewDesc('');
    await persistRouting(gateways, nextRoutes);
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Gateways & Static Routing</h1>
          <p className="text-sm text-slate-400 mt-1">
            Configure upstream gateways and static kernel routes synced with{' '}
            <code className="text-emerald-400 font-mono">/etc/eluvixos/routing.yaml</code>.
          </p>
        </div>
        <button
          type="button"
          onClick={() => loadRoutingData(true)}
          disabled={loading}
          className="self-start sm:self-auto bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-slate-200 px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition cursor-pointer"
          title="Reload configuration directly from /etc/eluvixos/routing.yaml"
        >
          <RotateCcw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-emerald-400' : ''}`} />
          <span>{loading ? 'Reloading...' : 'Reload from Disk'}</span>
        </button>
      </div>

      {errorMsg && (
        <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{errorMsg} Adding or deleting routes is disabled until the configuration loads successfully — use “Reload from Disk” to retry.</span>
        </div>
      )}

      {statusMsg && (
        <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Gateways Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl">
        <div className="p-4 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-white">Upstream Gateways</h2>
        </div>
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-950 text-slate-400 text-xs font-semibold uppercase tracking-wider border-b border-slate-800">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Interface</th>
              <th className="px-4 py-3">Gateway IP</th>
              <th className="px-4 py-3">Monitor IP</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 font-mono text-xs">
            {gateways.map((gw) => (
              <tr key={gw.name} className="hover:bg-slate-800/40 transition">
                <td className="px-4 py-3 font-semibold text-white">
                  {gw.name}{' '}
                  {gw.isDefault && (
                    <span className="text-[10px] bg-slate-800 px-1.5 py-0.5 rounded text-slate-400 font-sans">
                      Default
                    </span>
                  )}
                </td>
                <td className="px-4 py-3 text-slate-400 uppercase">{gw.interface}</td>
                <td className="px-4 py-3 text-slate-300">{gw.gatewayIp}</td>
                <td className="px-4 py-3 text-cyan-400">{gw.monitorIp || 'Auto'}</td>
                <td className="px-4 py-3">
                  {(() => {
                    const live = liveGateways.find((g) => g.ip === gw.gatewayIp);
                    if (!live) {
                      return <span className="inline-flex items-center gap-1 text-amber-400 font-medium">Unknown</span>;
                    }
                    if (live.status === 'online') {
                      return (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Online
                        </span>
                      );
                    }
                    if (live.status === 'standby') {
                      return <span className="inline-flex items-center gap-1 text-amber-400 font-medium">Standby</span>;
                    }
                    return <span className="inline-flex items-center gap-1 text-red-400 font-medium">Offline</span>;
                  })()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Static Routes Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <Route className="w-4 h-4 text-emerald-400" />
            <span>Static Routes</span>
          </h2>
          <span className="text-xs text-slate-400">{routes.length} configured routes</span>
        </div>

        {loading && routes.length === 0 ? (
          <div className="p-6 text-center text-slate-400 text-xs border border-slate-800 rounded-lg flex items-center justify-center gap-2">
            <Loader2 className="w-4 h-4 animate-spin text-emerald-400" />
            <span>Reading routes from /etc/eluvixos/routing.yaml...</span>
          </div>
        ) : routes.length === 0 ? (
          <div className="p-6 text-center text-slate-500 text-xs border border-slate-800 rounded-lg">
            No custom static routes configured. Add a static route below or in <code className="text-emerald-400">/etc/eluvixos/routing.yaml</code>.
          </div>
        ) : (
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 uppercase border-b border-slate-800 font-sans">
              <tr>
                <th className="px-4 py-2.5">Destination Network</th>
                <th className="px-4 py-2.5">Next-Hop Gateway</th>
                <th className="px-4 py-2.5">Interface</th>
                <th className="px-4 py-2.5">Description</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {routes.map((rt, idx) => (
                <tr key={`${rt.network}-${idx}`} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2.5 text-emerald-400 font-semibold">{rt.network}</td>
                  <td className="px-4 py-2.5 text-white">{rt.gateway}</td>
                  <td className="px-4 py-2.5 text-slate-400 uppercase">{rt.interface || 'auto'}</td>
                  <td className="px-4 py-2.5 text-slate-400 font-sans">{rt.description || '-'}</td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      type="button"
                      disabled={loading || !!errorMsg}
                      onClick={() =>
                        persistRouting(
                          gateways,
                          routes.filter((_, i) => i !== idx)
                        )
                      }
                      className="text-slate-500 hover:text-red-400 transition disabled:opacity-30"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <form onSubmit={handleAddRoute} className="grid grid-cols-1 md:grid-cols-5 gap-2 pt-2">
          <input
            type="text"
            value={newNetwork}
            onChange={(e) => setNewNetwork(e.target.value)}
            placeholder="Network CIDR (10.20.0.0/16)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
            required
          />
          <input
            type="text"
            value={newGwIp}
            onChange={(e) => setNewGwIp(e.target.value)}
            placeholder="Gateway IP (192.168.1.254)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
            required
          />
          <select
            value={newIface}
            onChange={(e) => setNewIface(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono focus:outline-none focus:border-emerald-500"
          >
            <option value="auto">Auto (Kernel Resolution)</option>
            {fullState?.interfaces && fullState.interfaces.length > 0 ? (
              fullState.interfaces.map((iface) => (
                <option key={iface.name} value={iface.name}>
                  {iface.name.toUpperCase()} ({iface.device})
                </option>
              ))
            ) : (
              <>
                <option value="lan">LAN</option>
                <option value="wan">WAN</option>
                <option value="opt1">OPT1</option>
                <option value="opt2">OPT2</option>
              </>
            )}
          </select>
          <input
            type="text"
            value={newDesc}
            onChange={(e) => setNewDesc(e.target.value)}
            placeholder="Description"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white"
          />
          <button
            type="submit"
            disabled={saving || loading || !!errorMsg}
            className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg px-3 py-1.5 text-xs font-medium flex items-center justify-center gap-1.5 transition cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Static Route</span>
          </button>
        </form>
      </div>
    </div>
  );
}
