'use client';

import React, { useEffect, useState } from 'react';
import { BellRing, Bug, CheckCircle2, Loader2, Plus, Save, ShieldAlert, Trash2 } from 'lucide-react';
import {
  AlertStackConfigSchema,
  GatusNtfyConfigSchema,
  GlitchTipConfigSchema,
  type AlertStackConfig,
  type DesiredState,
  type GatusEndpoint,
  type GatusNtfyConfig,
  type GlitchTipConfig,
} from '@eluvixos/lib/schemas';
import { getCurrentDesiredState } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';

export default function AlertingAndStatusPage() {
  const [state, setState] = useState<DesiredState | null>(null);
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [gatusNtfy, setGatusNtfy] = useState<GatusNtfyConfig>(() => GatusNtfyConfigSchema.parse({}));
  const [alertStack, setAlertStack] = useState<AlertStackConfig>(() => AlertStackConfigSchema.parse({}));
  const [glitchtip, setGlitchtip] = useState<GlitchTipConfig>(() => GlitchTipConfigSchema.parse({}));

  const [newEpName, setNewEpName] = useState('');
  const [newEpUrl, setNewEpUrl] = useState('');
  const [applying, setApplying] = useState(false);

  const { applyState } = useDesiredStateApply();

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const s = await getCurrentDesiredState();
        if (!active) return;
        setState(s);
        setGatusNtfy(GatusNtfyConfigSchema.parse(s.gatusNtfy ?? {}));
        setAlertStack(AlertStackConfigSchema.parse(s.alertStack ?? {}));
        setGlitchtip(GlitchTipConfigSchema.parse(s.glitchtip ?? {}));
      } catch (err) {
        if (active) {
          setBanner({ type: 'err', text: err instanceof Error ? err.message : 'Failed to load DesiredState' });
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const addEndpoint = () => {
    const name = newEpName.trim();
    const url = newEpUrl.trim();
    if (!name || !url) return;
    const ep: GatusEndpoint = {
      name,
      group: 'custom',
      url,
      interval: gatusNtfy.probeInterval,
      conditions: url.startsWith('https://')
        ? ['[STATUS] == 200', `[CERTIFICATE_EXPIRATION] > ${gatusNtfy.certExpiryWarnHours}h`]
        : url.startsWith('http://')
          ? ['[STATUS] < 400']
          : ['[CONNECTED] == true'],
      clientInsecure: false,
    };
    setGatusNtfy((prev) => ({ ...prev, endpoints: [...prev.endpoints, ep] }));
    setNewEpName('');
    setNewEpUrl('');
  };

  const removeEndpoint = (idx: number) => {
    setGatusNtfy((prev) => ({
      ...prev,
      endpoints: prev.endpoints.filter((_, i) => i !== idx),
    }));
  };

  const handleSave = async () => {
    if (!state) return;
    setBanner(null);
    const pluginFlags: Array<{ id: string; enabled: boolean }> = [
      { id: 'gatus-ntfy', enabled: gatusNtfy.enabled },
      { id: 'alert-stack', enabled: alertStack.enabled },
      { id: 'glitchtip', enabled: glitchtip.enabled },
    ];
    const nextPlugins = [...(state.plugins ?? [])];
    for (const pf of pluginFlags) {
      const idx = nextPlugins.findIndex((p) => p.id === pf.id);
      if (idx >= 0) nextPlugins[idx] = { ...nextPlugins[idx], enabled: pf.enabled };
      else nextPlugins.push(pf);
    }

    const nextState: DesiredState = {
      ...state,
      plugins: nextPlugins,
      gatusNtfy,
      alertStack,
      glitchtip,
    };

    setApplying(true);
    try {
      const res = await applyState(nextState);
      setState(nextState);
      setBanner({ type: 'ok', text: res.message || 'Monitoring & alerting stack applied to DesiredState.' });
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : 'Failed to apply configuration.' });
    } finally {
      setApplying(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center gap-2 text-slate-400 p-6">
        <Loader2 className="w-4 h-4 animate-spin" /> Loading alerting &amp; status configuration...
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-100 flex items-center gap-2">
            <BellRing className="w-6 h-6 text-emerald-400" /> Alerting, Synthetic Probing &amp; Error Tracking
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Configure Gatus + ntfy synthetic probes, Alertmanager + vmalert + K8s Event Watcher, and GlitchTip (Sentry-compatible) error tracking.
          </p>
        </div>
        <button
          onClick={handleSave}
          disabled={applying}
          className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-sm font-medium text-white"
        >
          {applying ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
          Save &amp; Apply
        </button>
      </div>

      {banner && (
        <div
          className={`rounded-lg border px-4 py-3 text-sm ${
            banner.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-950/50 text-emerald-200'
              : 'border-red-500/40 bg-red-950/50 text-red-200'
          }`}
        >
          {banner.text}
        </div>
      )}

      {/* 1. Gatus + ntfy */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100 flex items-center gap-2">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" /> Gatus Synthetic Probing + ntfy Push
            </h2>
            <p className="text-xs text-slate-400">Blackbox HTTP, TLS certificate expiry, TCP (LDAPS), and ICMP VIP probes.</p>
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-200">
            <input
              type="checkbox"
              checked={gatusNtfy.enabled}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, enabled: e.target.checked }))}
            />
            Enabled
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
          <label className="space-y-1">
            <span className="text-xs text-slate-400">Gatus Hostname</span>
            <input
              value={gatusNtfy.gatusHostname}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, gatusHostname: e.target.value }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">ntfy Hostname</span>
            <input
              value={gatusNtfy.ntfyHostname}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, ntfyHostname: e.target.value }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">ntfy Topic</span>
            <input
              value={gatusNtfy.ntfyTopic}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, ntfyTopic: e.target.value }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">TLS Cert Expiry Warn (hours)</span>
            <input
              type="number"
              value={gatusNtfy.certExpiryWarnHours}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, certExpiryWarnHours: Number(e.target.value) || 168 }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">Discord Webhook (optional)</span>
            <input
              value={gatusNtfy.discordWebhookUrl || ''}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, discordWebhookUrl: e.target.value || undefined }))}
              placeholder="https://discord.com/api/webhooks/..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">Slack Webhook (optional)</span>
            <input
              value={gatusNtfy.slackWebhookUrl || ''}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, slackWebhookUrl: e.target.value || undefined }))}
              placeholder="https://hooks.slack.com/services/..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">Matrix Homeserver URL (optional)</span>
            <input
              value={gatusNtfy.matrixHomeserverUrl || ''}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, matrixHomeserverUrl: e.target.value || undefined }))}
              placeholder="https://matrix.org"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">Matrix Room ID (optional)</span>
            <input
              value={gatusNtfy.matrixRoomId || ''}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, matrixRoomId: e.target.value || undefined }))}
              placeholder="!roomid:matrix.org"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">Matrix Access Token (optional)</span>
            <input
              type="password"
              value={gatusNtfy.matrixAccessToken || ''}
              onChange={(e) => setGatusNtfy((p) => ({ ...p, matrixAccessToken: e.target.value || undefined }))}
              placeholder="syt_..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
        </div>

        <div className="space-y-2">
          <div className="text-xs font-medium text-slate-300">Custom Endpoints (auto-discovery also includes VIPs, UKIs, LDAPS, and K3s Ingresses)</div>
          <div className="flex gap-2">
            <input
              value={newEpName}
              onChange={(e) => setNewEpName(e.target.value)}
              placeholder="Endpoint Name"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100"
            />
            <input
              value={newEpUrl}
              onChange={(e) => setNewEpUrl(e.target.value)}
              placeholder="https://portal.axonwall.com/login or tcp://10.80.0.200:636"
              className="flex-[2] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100"
            />
            <button
              type="button"
              onClick={addEndpoint}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-1.5 text-sm text-slate-100"
            >
              <Plus className="w-4 h-4" /> Add
            </button>
          </div>
          {gatusNtfy.endpoints.map((ep, idx) => (
            <div key={`${ep.name}-${idx}`} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-1.5 text-xs">
              <span className="text-slate-200">{ep.name} — <code className="text-emerald-400">{ep.url}</code></span>
              <button type="button" onClick={() => removeEndpoint(idx)} className="text-red-400 hover:text-red-300">
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* 2. Alertmanager + vmalert + K8s Event Watcher */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100 flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-amber-400" /> Alertmanager + vmalert + K8s Event Watcher
            </h2>
            <p className="text-xs text-slate-400">VictoriaMetrics alerting rules and K8s event watcher for CrashLoopBackOff, FailedMount, and Certificate failures.</p>
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-200">
            <input
              type="checkbox"
              checked={alertStack.enabled}
              onChange={(e) => setAlertStack((p) => ({ ...p, enabled: e.target.checked }))}
            />
            Enabled
          </label>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
          <label className="space-y-1">
            <span className="text-xs text-slate-400">Alertmanager Hostname</span>
            <input
              value={alertStack.alertmanagerHostname}
              onChange={(e) => setAlertStack((p) => ({ ...p, alertmanagerHostname: e.target.value }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">VictoriaMetrics URL</span>
            <input
              value={alertStack.victoriaMetricsUrl}
              onChange={(e) => setAlertStack((p) => ({ ...p, victoriaMetricsUrl: e.target.value }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <div className="flex flex-col justify-end gap-1.5 pb-1">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={alertStack.enableVmAlert}
                onChange={(e) => setAlertStack((p) => ({ ...p, enableVmAlert: e.target.checked }))}
              />
              Enable vmalert SLO Rules
            </label>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={alertStack.enableK8sEventWatcher}
                onChange={(e) => setAlertStack((p) => ({ ...p, enableK8sEventWatcher: e.target.checked }))}
              />
              Enable K8s Event Watcher CronJob
            </label>
          </div>
        </div>
      </section>

      {/* 3. GlitchTip */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100 flex items-center gap-2">
              <Bug className="w-5 h-5 text-cyan-400" /> GlitchTip Error Tracking (Sentry-Compatible)
            </h2>
            <p className="text-xs text-slate-400">Captures frontend React exceptions and backend API errors across AxonWall and K3s apps.</p>
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-200">
            <input
              type="checkbox"
              checked={glitchtip.enabled}
              onChange={(e) => setGlitchtip((p) => ({ ...p, enabled: e.target.checked }))}
            />
            Enabled
          </label>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
          <label className="space-y-1">
            <span className="text-xs text-slate-400">GlitchTip Hostname</span>
            <input
              value={glitchtip.hostname}
              onChange={(e) => setGlitchtip((p) => ({ ...p, hostname: e.target.value }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-slate-400">PostgreSQL Storage Size</span>
            <input
              value={glitchtip.postgresStorageSize}
              onChange={(e) => setGlitchtip((p) => ({ ...p, postgresStorageSize: e.target.value }))}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
            />
          </label>
          <div className="flex items-end pb-1.5">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={glitchtip.enableRegistration}
                onChange={(e) => setGlitchtip((p) => ({ ...p, enableRegistration: e.target.checked }))}
              />
              Allow Open Registration (default off)
            </label>
          </div>
        </div>
      </section>
    </div>
  );
}
