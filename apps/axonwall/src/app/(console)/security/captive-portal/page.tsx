'use client';

import { useState, useEffect } from 'react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import { Users, Wifi, Trash2, Plus, CheckCircle2, AlertCircle, ArrowDown, ArrowUp } from 'lucide-react';
import { getCurrentDesiredState } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import { mergeCaptivePortalConfig } from '@/lib/state-preservation';
import type { DesiredState, CaptivePortalZone } from '@axonwall/lib/schemas';
import { DEFAULT_CAPTIVE_PORTAL_SESSION_TIMEOUT_MINUTES } from '@axonwall/lib/schemas';

function CaptivePortalPageContent() {
  const { applyState } = useDesiredStateApply();
  const [fullState, setFullState] = useState<DesiredState | null>(null);
  const [zones, setZones] = useState<CaptivePortalZone[]>([]);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [newName, setNewName] = useState('');
  const [newIface, setNewIface] = useState('opt1');
  // Bughunt 2026-12-21 F-06: form default matches the schema default
  // (120 min); previously the form silently created 240-minute zones.
  const [newTimeout, setNewTimeout] = useState(DEFAULT_CAPTIVE_PORTAL_SESSION_TIMEOUT_MINUTES);

  useEffect(() => {
    getCurrentDesiredState()
      .then((state) => {
        setFullState(state);
        if (state.captivePortal?.zones) {
          setZones(state.captivePortal.zones);
        }
      })
      .catch(() => {});
  }, []);

  const persistZones = async (nextZones: CaptivePortalZone[]) => {
    const prevFullState = fullState;
    const prevZones = zones;
    setZones(nextZones);
    setSaving(true);
    setStatusMsg(null);
    try {
      const current = await getCurrentDesiredState();
      const nextState: DesiredState = {
        ...current,
        captivePortal: mergeCaptivePortalConfig(current.captivePortal, nextZones),
      };
      setFullState(nextState);
      const res = await applyState(nextState);
      setStatusMsg({
        type: 'success',
        text: res.message || 'Saved Captive Portal zones to /etc/axonwall/services.yaml',
      });
    } catch (err: any) {
      setZones(prevZones);
      setFullState(prevFullState);
      setStatusMsg({
        type: 'error',
        text: err?.message || 'Failed to save Captive Portal zones',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleAddZone = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    const nextZones: CaptivePortalZone[] = [
      ...zones,
      {
        name: newName.trim(),
        interface: newIface,
        enabled: true,
        listenPort: 8999,
        authServers: ['ldap_internal'],
        // Bughunt 2026-12-21 F-06: validate + clamp the input
        // (min 1, schema) instead of falling back to a stale 240.
        sessionTimeoutMinutes: Math.max(
          1,
          Math.floor(Number(newTimeout) || DEFAULT_CAPTIVE_PORTAL_SESSION_TIMEOUT_MINUTES),
        ),
        idleTimeoutMinutes: 30,
        enableBandwidthQuotas: true,
        downloadLimitKbps: 25000,
        uploadLimitKbps: 10000,
        passThroughMacs: [],
        passThroughIps: [],
      },
    ];
    setNewName('');
    await persistZones(nextZones);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2">
        <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
          <Wifi className="w-6 h-6 text-emerald-400" />
          Captive Portal & Guest Access
        </h1>
        <p className="text-sm text-slate-400">
          User authentication, voucher generation, and bandwidth throttling synced with{' '}
          <code className="text-emerald-400 font-mono">/etc/axonwall/services.yaml</code>.
        </p>
      </div>

      {statusMsg && (
        <div
          className={`p-3 rounded-lg text-xs flex items-center gap-2 border ${
            statusMsg.type === 'error'
              ? 'bg-red-500/10 border-red-500/30 text-red-300'
              : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
          }`}
        >
          {statusMsg.type === 'error' ? (
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          ) : (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          )}
          <span>{statusMsg.text}</span>
        </div>
      )}

      {/* Zone Overview */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div>
            <h3 className="font-semibold text-white">Active Portal Zones</h3>
            <p className="text-xs text-slate-400">HTTP/HTTPS redirection to internal authentication daemon</p>
          </div>
          <span className="px-2.5 py-1 rounded bg-slate-800 text-slate-400 text-xs font-mono font-bold border border-slate-700">
            Daemon Port 8999
          </span>
        </div>

        {zones.length === 0 ? (
          <div className="p-6 text-center text-slate-500 text-xs">
            No captive portal zones configured. Add a guest portal zone below or in <code className="text-emerald-400">/etc/axonwall/services.yaml</code>.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {zones.map((z) => (
              <div key={z.name} className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-3">
                <div className="flex justify-between items-start">
                  <div>
                    <h4 className="font-bold text-white text-sm">{z.name}</h4>
                    <span className="text-xs font-mono text-emerald-400 uppercase">{z.interface}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-xs">
                      Timeout: {z.sessionTimeoutMinutes} min
                    </span>
                    <button
                      type="button"
                      onClick={() => persistZones(zones.filter((x) => x.name !== z.name))}
                      className="text-slate-500 hover:text-red-400"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2 text-xs pt-1">
                  <div className="p-2 bg-slate-900 rounded border border-slate-800 flex items-center gap-1.5 text-slate-300">
                    <ArrowDown className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Max: {z.downloadLimitKbps / 1000} Mbps</span>
                  </div>
                  <div className="p-2 bg-slate-900 rounded border border-slate-800 flex items-center gap-1.5 text-slate-300">
                    <ArrowUp className="w-3.5 h-3.5 text-blue-400" />
                    <span>Max: {z.uploadLimitKbps / 1000} Mbps</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        <form onSubmit={handleAddZone} className="grid grid-cols-1 md:grid-cols-4 gap-2 pt-3 border-t border-slate-800">
          <input
            type="text"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="Zone Name (Guest_WiFi)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white"
            required
          />
          <input
            type="text"
            value={newIface}
            onChange={(e) => setNewIface(e.target.value)}
            placeholder="Interface (opt1)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
            required
          />
          <input
            type="number"
            value={newTimeout}
            onChange={(e) => setNewTimeout(Number(e.target.value))}
            placeholder="Timeout Minutes (120)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
          />
          <button
            type="submit"
            disabled={saving}
            className="bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg px-3 py-1.5 text-xs font-medium flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Portal Zone</span>
          </button>
        </form>
      </div>

      {/* Active Sessions -- Bughunt 2026-12-21 F-03: disabled, not dead UI.
          No live session source exists in-repo (CaptiveSessionManager is
          only instantiated in lib tests; there is no daemon session store,
          API route or server action). The old panel always showed an empty
          list and a Disconnect button that only filtered local state. This
          notice replaces it until a real session feed is wired. */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm opacity-75">
        <div className="p-4 border-b border-slate-800 flex justify-between items-center">
          <div>
            <h3 className="font-semibold text-white flex items-center gap-2">
              <Users className="w-4 h-4 text-emerald-400" />
              Authenticated Guest Sessions
            </h3>
            <p className="text-xs text-slate-400">Real-time authorized IP/MAC leases</p>
          </div>
          <span className="text-xs text-slate-400 font-mono">Unavailable</span>
        </div>
        <div className="p-8 text-center text-slate-400">
          <Users className="w-8 h-8 text-slate-600 mx-auto mb-2" />
          <p className="font-semibold text-slate-300">Live session listing is not available yet</p>
          <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
            The captive-portal daemon does not expose a session feed to the console yet, so this panel shows
            no data rather than an empty list that looks live. Zone configuration above is unaffected.
          </p>
        </div>
      </div>
    </div>
  );
}

export default function CaptivePortalPage() {
  return (
    <PluginDisabledGate pluginId="captive-portal">
      <CaptivePortalPageContent />
    </PluginDisabledGate>
  );
}
