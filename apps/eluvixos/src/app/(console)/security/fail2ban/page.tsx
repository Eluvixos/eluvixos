'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { Ban, CheckCircle2, FileCode2, Plus, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import { getCurrentDesiredState } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import type { DesiredState, Fail2banConfig } from '@eluvixos/lib/schemas';

interface CompiledJailRow {
  name: string;
  owner: string;
  enabled?: boolean;
  filter: string;
  port?: string;
  protocol?: string;
  description?: string;
}

interface LiveJailRow {
  name: string;
  currentlyFailed: number;
  totalFailed: number;
  currentlyBanned: number;
  totalBanned: number;
  bannedIps: string[];
}

interface Fail2banApiResponse {
  status: {
    installed: boolean;
    running: boolean;
    activeJails: string[];
    jails: LiveJailRow[];
    totalBanned: number;
    error?: string;
  };
  compiled: {
    jailConf: string;
    filterPaths: string[];
    jails: CompiledJailRow[];
  };
}

function Fail2banPageContent() {
  const { applyState } = useDesiredStateApply();
  const [fullState, setFullState] = useState<DesiredState | null>(null);
  const [apiData, setApiData] = useState<Fail2banApiResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  // Global policy fields
  const [banAction, setBanAction] = useState<Fail2banConfig['banAction']>('nftables-multiport');
  const [bantime, setBantime] = useState('1h');
  const [findtime, setFindtime] = useState('10m');
  const [maxretry, setMaxretry] = useState(5);
  const [bantimeIncrement, setBantimeIncrement] = useState(true);
  const [recidiveEnabled, setRecidiveEnabled] = useState(true);
  const [ignoreIpsText, setIgnoreIpsText] = useState('127.0.0.1/8, ::1');

  // Manual ban form
  const [banJail, setBanJail] = useState('sshd');
  const [banIp, setBanIp] = useState('');
  const [actionBusy, setActionBusy] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [state, rawRes] = await Promise.all([
        getCurrentDesiredState(),
        fetch('/api/v1/security/fail2ban'),
      ]);
      setFullState(state);
      if (state.fail2ban) {
        setBanAction(state.fail2ban.banAction ?? 'nftables-multiport');
        setBantime(state.fail2ban.bantime ?? '1h');
        setFindtime(state.fail2ban.findtime ?? '10m');
        setMaxretry(state.fail2ban.maxretry ?? 5);
        setBantimeIncrement(state.fail2ban.bantimeIncrement !== false);
        setRecidiveEnabled(state.fail2ban.recidiveEnabled !== false);
        setIgnoreIpsText((state.fail2ban.ignoreIps ?? ['127.0.0.1/8', '::1']).join(', '));
      }
      const resBody = await rawRes.json().catch(() => null);
      if (!rawRes.ok || !resBody) {
        setNotice({
          tone: 'err',
          text: resBody?.message || resBody?.error || `Failed to load Fail2ban telemetry (HTTP ${rawRes.status}).`,
        });
      } else {
        setApiData(resBody as Fail2banApiResponse);
        const jailNames: string[] = (resBody.compiled?.jails ?? []).map((j: { name: string }) => j.name);
        if (jailNames.length > 0) {
          setBanJail((prev) => (jailNames.includes(prev) ? prev : jailNames[0]));
        }
      }
    } catch {
      setNotice({ tone: 'err', text: 'Failed to load Fail2ban configuration or runtime status.' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function onSavePolicy(e: React.FormEvent) {
    e.preventDefault();
    if (!fullState) return;
    setSaving(true);
    setNotice(null);
    try {
      const ignoreIps = ignoreIpsText
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const next: DesiredState = {
        ...fullState,
        fail2ban: {
          ...(fullState.fail2ban ?? {}),
          enabled: true,
          banAction,
          bantime: bantime.trim() || '1h',
          findtime: findtime.trim() || '10m',
          maxretry: Math.max(1, Math.min(100, Math.trunc(maxretry || 5))),
          bantimeIncrement,
          recidiveEnabled,
          ignoreIps: ignoreIps.length > 0 ? ignoreIps : ['127.0.0.1/8', '::1'],
          jailOverrides: fullState.fail2ban?.jailOverrides ?? {},
          customJails: fullState.fail2ban?.customJails ?? [],
        },
      };
      const out = await applyState(next);
      if (out?.success === false) {
        throw new Error(out.message || 'Apply failed');
      }
      setNotice({ tone: 'ok', text: 'Fail2ban policy applied to /etc/fail2ban/jail.d/axonwall.conf.' });
      await loadAll();
    } catch (err: unknown) {
      setNotice({ tone: 'err', text: err instanceof Error ? err.message : 'Failed to save Fail2ban policy' });
    } finally {
      setSaving(false);
    }
  }

  async function onBanOrUnban(action: 'ban' | 'unban', jail: string, ip: string) {
    setActionBusy(true);
    setNotice(null);
    try {
      const res = await fetch('/api/v1/security/fail2ban', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, jail, ip: ip.trim() }),
      });
      const out = await res.json().catch(() => ({}));
      if (!res.ok || out?.success === false) {
        throw new Error(out?.message || `Failed to ${action} ${ip}`);
      }
      if (action === 'ban') setBanIp('');
      setNotice({ tone: 'ok', text: `${action === 'ban' ? 'Banned' : 'Unbanned'} ${ip} in jail '${jail}'.` });
      await loadAll();
    } catch (err: unknown) {
      setNotice({ tone: 'err', text: err instanceof Error ? err.message : 'Action failed' });
    } finally {
      setActionBusy(false);
    }
  }

  const liveMap = new Map<string, LiveJailRow>();
  for (const j of apiData?.status.jails ?? []) {
    liveMap.set(j.name, j);
  }

  const compiledJails = apiData?.compiled.jails ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <Ban className="h-5 w-5 text-rose-400" />
            <h1 className="text-2xl font-bold tracking-tight text-slate-100">
              Fail2ban Intrusion Prevention
            </h1>
            <span
              className={`px-2 py-0.5 rounded-full text-[11px] font-mono border ${
                apiData?.status.running
                  ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                  : 'bg-amber-500/15 border-amber-500/30 text-amber-300'
              }`}
            >
              {apiData?.status.running ? 'RUNNING' : 'OFFLINE'}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Unified nftables brute-force banning across SSH, Axonwall Console/Controller, and enabled plugin services.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {apiData?.status.error && (
        <div className="rounded-lg px-4 py-3 text-xs font-mono border flex items-center gap-2 bg-amber-500/10 border-amber-500/40 text-amber-200">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>Daemon runtime notice: {apiData.status.error}</span>
        </div>
      )}

      {notice && (
        <div
          className={`rounded-lg px-4 py-3 text-xs font-mono border flex items-center gap-2 ${
            notice.tone === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'
              : 'bg-rose-500/10 border-rose-500/40 text-rose-200'
          }`}
        >
          {notice.tone === 'ok' ? <CheckCircle2 className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
          {notice.text}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
          <div className="text-xs font-mono text-slate-400">Active Banned IPs</div>
          <div className="mt-1 text-2xl font-bold font-mono text-rose-400">
            {apiData?.status.totalBanned ?? 0}
          </div>
        </div>
        <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
          <div className="text-xs font-mono text-slate-400">Configured Jails</div>
          <div className="mt-1 text-2xl font-bold font-mono text-cyan-300">
            {compiledJails.filter((j) => j.enabled !== false).length} / {compiledJails.length}
          </div>
        </div>
        <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-4">
          <div className="text-xs font-mono text-slate-400">Live Daemon Jails</div>
          <div className="mt-1 text-2xl font-bold font-mono text-emerald-300">
            {apiData?.status.activeJails.length ?? 0}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form
          onSubmit={onSavePolicy}
          className="lg:col-span-5 rounded-xl bg-slate-900/80 border border-slate-800 p-5 space-y-4"
        >
          <h2 className="text-sm font-mono font-semibold text-slate-200">Global Ban Policy</h2>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-slate-400 font-mono">Ban Action</span>
              <select
                value={banAction}
                onChange={(e) => setBanAction(e.target.value as Fail2banConfig['banAction'])}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              >
                <option value="nftables-multiport">nftables-multiport</option>
                <option value="nftables-allports">nftables-allports</option>
                <option value="iptables-multiport">iptables-multiport</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-400 font-mono">Max Retry</span>
              <input
                type="number"
                min={1}
                max={100}
                value={maxretry}
                onChange={(e) => setMaxretry(Number(e.target.value))}
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-400 font-mono">Ban Duration</span>
              <input
                type="text"
                value={bantime}
                onChange={(e) => setBantime(e.target.value)}
                placeholder="1h"
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-400 font-mono">Find Window</span>
              <input
                type="text"
                value={findtime}
                onChange={(e) => setFindtime(e.target.value)}
                placeholder="10m"
                className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              />
            </label>
          </div>

          <label className="block space-y-1 text-xs">
            <span className="text-slate-400 font-mono">Ignore IPs / CIDRs (comma-separated)</span>
            <input
              type="text"
              value={ignoreIpsText}
              onChange={(e) => setIgnoreIpsText(e.target.value)}
              className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
            />
          </label>

          <div className="flex flex-col gap-2 text-xs font-mono text-slate-300">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={bantimeIncrement}
                onChange={(e) => setBantimeIncrement(e.target.checked)}
              />
              Exponential ban duration backoff (bantime.increment)
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={recidiveEnabled}
                onChange={(e) => setRecidiveEnabled(e.target.checked)}
              />
              Enable recidive repeat-offender all-ports jail (1w)
            </label>
          </div>

          <button
            type="submit"
            disabled={saving || !fullState}
            className="w-full py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-mono text-xs font-bold cursor-pointer"
          >
            {saving ? 'Applying...' : 'Save & Apply Fail2ban Policy'}
          </button>
        </form>

        <div className="lg:col-span-7 rounded-xl bg-slate-900/80 border border-slate-800 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <h2 className="text-sm font-mono font-semibold text-slate-200">
              Active & Plugin-Contributed Jails
            </h2>
            <div className="flex items-center gap-2">
              <select
                value={banJail}
                onChange={(e) => setBanJail(e.target.value)}
                className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200"
              >
                {compiledJails.map((j) => (
                  <option key={j.name} value={j.name}>
                    {j.name}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={banIp}
                onChange={(e) => setBanIp(e.target.value)}
                placeholder="IP / CIDR to ban"
                className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 w-36"
              />
              <button
                type="button"
                disabled={actionBusy || !banIp.trim()}
                onClick={() => void onBanOrUnban('ban', banJail, banIp)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-rose-500 hover:bg-rose-400 disabled:opacity-50 text-slate-950 font-mono text-xs font-bold cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                Ban IP
              </button>
            </div>
          </div>

          <div className="space-y-2.5">
            {compiledJails.map((jail) => {
              const live = liveMap.get(jail.name);
              return (
                <div
                  key={jail.name}
                  className="rounded-lg bg-slate-950/90 border border-slate-800 p-3 space-y-2 text-xs font-mono"
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-slate-100 font-semibold">{jail.name}</span>
                      <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px]">
                        {jail.owner}
                      </span>
                      {jail.port && <span className="text-slate-500">port {jail.port}</span>}
                    </div>
                    <div className="flex items-center gap-3 text-[11px]">
                      <span className="text-amber-300">
                        failed: {live?.currentlyFailed ?? 0} ({live?.totalFailed ?? 0} total)
                      </span>
                      <span className="text-rose-300">
                        banned: {live?.currentlyBanned ?? 0}
                      </span>
                    </div>
                  </div>
                  {(live?.bannedIps?.length ?? 0) > 0 && (
                    <div className="flex items-center gap-1.5 flex-wrap pt-1">
                      {live!.bannedIps.map((ip) => (
                        <button
                          key={ip}
                          type="button"
                          disabled={actionBusy}
                          onClick={() => void onBanOrUnban('unban', jail.name, ip)}
                          title={`Unban ${ip} from ${jail.name}`}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-[11px] cursor-pointer"
                        >
                          {ip}
                          <Trash2 className="h-3 w-3" />
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <section className="rounded-xl bg-slate-950 border border-slate-800 overflow-hidden">
        <div className="flex items-center gap-2 px-4 py-2.5 bg-slate-900/90 border-b border-slate-800 text-xs font-mono text-slate-300">
          <FileCode2 className="h-4 w-4 text-cyan-400" />
          <span>Compiled /etc/fail2ban/jail.d/axonwall.conf Preview</span>
        </div>
        <pre className="p-4 text-xs font-mono text-slate-300 overflow-x-auto whitespace-pre leading-relaxed">
          {apiData?.compiled.jailConf || '# Loading compiled Fail2ban configuration...'}
        </pre>
      </section>
    </div>
  );
}

export default function Fail2banPage() {
  return (
    <PluginDisabledGate pluginId="fail2ban">
      <Fail2banPageContent />
    </PluginDisabledGate>
  );
}
