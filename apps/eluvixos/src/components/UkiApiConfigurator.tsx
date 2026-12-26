'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Play, RefreshCw, ShieldCheck, Square } from 'lucide-react';
import { EdgeVaultPanel } from './EdgeVaultPanel';

interface CompanionEntry {
  id: string;
  binary: string;
  restart?: string;
  autoStart: boolean;
  running: boolean;
}

export function UkiApiConfigurator() {
  const [targetMode, setTargetMode] = useState<'tunnel' | 'direct'>('tunnel');
  const [satelliteId, setSatelliteId] = useState('');
  const [satellites, setSatellites] = useState<string[]>([]);
  const [targetUrl, setTargetUrl] = useState('https://10.0.0.1:8443');
  const [bearerToken, setBearerToken] = useState('');
  const [statusData, setStatusData] = useState<Record<string, unknown> | null>(null);
  const [manifestData, setManifestData] = useState<Record<string, unknown> | null>(null);
  const [companions, setCompanions] = useState<CompanionEntry[]>([]);
  const [configText, setConfigText] = useState(
    JSON.stringify(
      {
        wanInterface: 'eth0',
        lanInterface: 'eth1',
        firewall: { defaultForwardPolicy: 'drop', masquerade: true, allowLanToWan: true, portForwards: [] },
        confirmTimeoutSec: 60,
      },
      null,
      2,
    ),
  );
  const [output, setOutput] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    fetch('/api/fleet/uki-api')
      .then((r) => r.json())
      .then((d) => {
        const list = d?.satellites?.data?.satellites || d?.satellites?.satellites || [];
        const ids = Array.isArray(list) ? list.map((s: { id: string }) => s.id).filter(Boolean) : [];
        setSatellites(ids);
        if (ids.length > 0 && !satelliteId) setSatelliteId(ids[0]);
      })
      .catch(() => {});
  }, [satelliteId]);

  const callUki = useCallback(
    async (method: 'GET' | 'POST' | 'PUT', path: string, body?: unknown) => {
      const payload: Record<string, unknown> = { method, path };
      if (targetMode === 'tunnel') {
        payload.satelliteId = satelliteId.trim();
      } else {
        payload.targetUrl = targetUrl.trim();
        if (bearerToken.trim()) payload.bearerToken = bearerToken.trim();
      }
      if (body !== undefined) payload.body = body;
      const res = await fetch('/api/fleet/uki-api', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || data.message || `UKI API call failed (${res.status})`);
      }
      return data;
    },
    [targetMode, satelliteId, targetUrl, bearerToken],
  );

  const inspectNode = async () => {
    setBusy(true);
    setError(null);
    try {
      const [st, man, comp] = await Promise.all([
        callUki('GET', '/api/v1/status'),
        callUki('GET', '/api/v1/manifest'),
        callUki('GET', '/api/v1/companions'),
      ]);
      setStatusData((st.body || null) as Record<string, unknown> | null);
      setManifestData((man.body || null) as Record<string, unknown> | null);
      setCompanions(Array.isArray(comp.body?.companions) ? comp.body.companions : []);
      setOutput(JSON.stringify(st.body, null, 2));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Inspection failed');
    } finally {
      setBusy(false);
    }
  };

  const toggleCompanion = async (id: string, enable: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = await callUki('POST', '/api/v1/companions', enable ? { enable: [id] } : { disable: [id] });
      setCompanions(Array.isArray(res.body?.companions) ? res.body.companions : []);
      setOutput(JSON.stringify(res.body, null, 2));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Companion toggle failed');
    } finally {
      setBusy(false);
    }
  };

  const translateEcosystemState = async () => {
    setBusy(true);
    setError(null);
    try {
      const q = satelliteId ? `&satelliteId=${encodeURIComponent(satelliteId)}` : '';
      const res = await fetch(`/api/fleet/uki-api?action=translate${q}`);
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.message || 'Translation failed');
      setConfigText(JSON.stringify(data.config, null, 2));
      setOutput('Translated current Ecosystem OS DesiredState into UkiDesiredConfig.');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Translation failed');
    } finally {
      setBusy(false);
    }
  };

  const runConfigAction = async (kind: 'compile' | 'apply' | 'confirm' | 'rollback') => {
    setBusy(true);
    setError(null);
    try {
      let res: Record<string, unknown>;
      if (kind === 'compile') {
        res = await callUki('POST', '/api/v1/config/compile', JSON.parse(configText));
      } else if (kind === 'apply') {
        res = await callUki('PUT', '/api/v1/config', JSON.parse(configText));
      } else if (kind === 'confirm') {
        res = await callUki('POST', '/api/v1/config/confirm', {});
      } else {
        res = await callUki('POST', '/api/v1/config/rollback', {});
      }
      setOutput(JSON.stringify(res.body, null, 2));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : `Config ${kind} failed`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white">Target Axonwall UKI Endpoint (Dual-Mode API v1)</h2>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setTargetMode('tunnel')}
              className={`px-3 py-1 rounded text-xs font-medium border cursor-pointer ${
                targetMode === 'tunnel' ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-300' : 'bg-slate-950 border-slate-800 text-slate-400'
              }`}
            >
              Hub mTLS Tunnel
            </button>
            <button
              type="button"
              onClick={() => setTargetMode('direct')}
              className={`px-3 py-1 rounded text-xs font-medium border cursor-pointer ${
                targetMode === 'direct' ? 'bg-sky-500/20 border-sky-500/50 text-sky-300' : 'bg-slate-950 border-slate-800 text-slate-400'
              }`}
            >
              Direct Standalone HTTPS
            </button>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {targetMode === 'tunnel' ? (
            <input
              value={satelliteId}
              onChange={(e) => setSatelliteId(e.target.value)}
              list="uki-sat-list"
              placeholder="satelliteId (e.g. zeus)"
              className="md:col-span-2 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
            />
          ) : (
            <>
              <input
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://10.0.0.1:8443"
                className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
              />
              <input
                type="password"
                value={bearerToken}
                onChange={(e) => setBearerToken(e.target.value)}
                placeholder="Optional Bearer token (or hub mTLS cert)"
                className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white font-mono"
              />
            </>
          )}
          <datalist id="uki-sat-list">
            {satellites.map((id) => (
              <option key={id} value={id} />
            ))}
          </datalist>
          <button
            type="button"
            disabled={busy}
            onClick={() => void inspectNode()}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs hover:bg-emerald-400 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
            Inspect Status, Manifest & Companions
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-300 text-xs">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Declarative UkiDesiredConfig</h3>
            <button
              type="button"
              disabled={busy}
              onClick={() => void translateEcosystemState()}
              className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-[11px] text-sky-300 hover:bg-slate-700 cursor-pointer"
            >
              Translate Current Ecosystem DesiredState
            </button>
          </div>
          <textarea
            rows={14}
            value={configText}
            onChange={(e) => setConfigText(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200 font-mono"
          />
          <div className="flex flex-wrap gap-2">
            <button type="button" disabled={busy} onClick={() => void runConfigAction('compile')} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-sky-500/20 border border-sky-500/40 text-xs text-sky-300 hover:bg-sky-500/30 cursor-pointer">
              <ShieldCheck className="w-3.5 h-3.5" /> Dry-Run Compile
            </button>
            <button type="button" disabled={busy} onClick={() => void runConfigAction('apply')} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 cursor-pointer">
              <Play className="w-3.5 h-3.5" /> Apply Config
            </button>
            <button type="button" disabled={busy} onClick={() => void runConfigAction('confirm')} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-500/20 border border-emerald-500/40 text-xs text-emerald-300 hover:bg-emerald-500/30 cursor-pointer">
              <CheckCircle2 className="w-3.5 h-3.5" /> Confirm
            </button>
            <button type="button" disabled={busy} onClick={() => void runConfigAction('rollback')} className="px-3 py-1.5 rounded bg-rose-500/20 border border-rose-500/40 text-xs text-rose-300 hover:bg-rose-500/30 cursor-pointer">
              Rollback
            </button>
          </div>
        </div>

        <div className="space-y-6">
          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
            <h3 className="text-sm font-semibold text-white">Embedded Custom Companion Services</h3>
            {companions.length === 0 ? (
              <p className="text-xs text-slate-500">Inspect a node to view `/api/v1/companions` and toggle embedded static daemons.</p>
            ) : (
              <div className="space-y-2">
                {companions.map((c) => (
                  <div key={c.id} className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs">
                    <div>
                      <div className="font-mono font-semibold text-white">{c.id}</div>
                      <div className="text-[11px] font-mono text-slate-400">{c.binary} · {c.running ? 'running' : 'stopped'}</div>
                    </div>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void toggleCompanion(c.id, !c.running)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-slate-200 hover:bg-slate-700 cursor-pointer"
                    >
                      {c.running ? <Square className="w-3 h-3 text-rose-400" /> : <Play className="w-3 h-3 text-emerald-400" />}
                      {c.running ? 'Stop' : 'Start'}
                    </button>
                  </div>
                ))}
              </div>
            )}
            {statusData && (
              <div className="text-[11px] font-mono text-slate-400 pt-1">
                SKU: {String(statusData.skuProfile || 'n/a')} · Version: {String(statusData.version || 'n/a')} · Manifest binaries: {Array.isArray((manifestData as any)?.binaries) ? (manifestData as any).binaries.length : 0}
              </div>
            )}
          </div>

          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-2">
            <h3 className="text-sm font-semibold text-white">API Response Inspector</h3>
            <pre className="text-[11px] font-mono text-slate-300 max-h-64 overflow-y-auto whitespace-pre-wrap bg-slate-950 p-3 rounded">
              {output || 'No API call executed yet.'}
            </pre>
          </div>
        </div>
      </div>

      {targetMode === 'tunnel' && satelliteId && <EdgeVaultPanel satelliteId={satelliteId} />}
    </div>
  );
}
