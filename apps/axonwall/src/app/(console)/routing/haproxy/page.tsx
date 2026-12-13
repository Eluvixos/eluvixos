'use client';

import { useState, useEffect } from 'react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import {
  Network,
  Terminal,
  Shield,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Plus,
  Trash2,
  Sparkles,
  Server,
  Globe,
  Copy,
  Check,
} from 'lucide-react';
import { compileHaProxy } from '@axonwall/lib/compile/haproxy';
import { getCurrentDesiredState, getSystemServicesStatus } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import type {
  DesiredState,
  HaProxyPluginConfig,
  HaProxyFrontend,
  HaProxyBackend,
} from '@axonwall/lib/schemas';

const DEFAULT_EDGE_HOSTS = 'mesh.axonwall.com, vox.axonwall.com';

function HaProxyPageContent() {
  const { applyState } = useDesiredStateApply();
  const [fullState, setFullState] = useState<DesiredState | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [mode, setMode] = useState<'http' | 'tcp'>('http');
  const [frontends, setFrontends] = useState<HaProxyFrontend[]>([]);
  const [backends, setBackends] = useState<HaProxyBackend[]>([]);

  // 1-Click Edge 443 SNI Multiplexer preset inputs
  const [edgeHostsInput, setEdgeHostsInput] = useState(DEFAULT_EDGE_HOSTS);
  const [caddyPort, setCaddyPort] = useState(8443);
  const [k3sAddress, setK3sAddress] = useState('127.0.0.1');
  const [k3sPort, setK3sPort] = useState(31121);

  const [applied, setApplied] = useState(false);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [haproxyStatus, setHaproxyStatus] = useState<string | null>(null);

  const loadState = async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const state = await getCurrentDesiredState();
      setFullState(state);
      if (state.haproxy) {
        setEnabled(state.haproxy.enabled ?? true);
        setMode(state.haproxy.mode ?? 'http');
        setFrontends(state.haproxy.frontends ?? []);
        setBackends(state.haproxy.backends ?? []);
      }
    } catch (err: any) {
      setLoadError(err?.message || 'Failed to load HAProxy configuration.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    getSystemServicesStatus()
      .then((list) => setHaproxyStatus(list.find((s) => s.unit === 'haproxy.service')?.status ?? 'unknown'))
      .catch(() => setHaproxyStatus('unknown'));
  }, []);

  useEffect(() => {
    loadState();
  }, []);

  const haproxyConfig: HaProxyPluginConfig = {
    enabled,
    mode,
    frontends,
    backends,
  };

  const compiledCfg = compileHaProxy(haproxyConfig);

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
  };

  const handleLoadEdgePreset = () => {
    const hosts = edgeHostsInput
      .split(/[\s,]+/)
      .map((h) => h.trim())
      .filter(Boolean);

    const presetFrontend: HaProxyFrontend = {
      name: 'https_sni',
      bindPort: 443,
      ssl: false,
      defaultBackend: 'k3s_ingress_https',
      hostRules: hosts.map((hostname) => ({
        hostname,
        backend: 'caddy_https',
      })),
    };

    const presetBackends: HaProxyBackend[] = [
      {
        name: 'caddy_https',
        mode: 'tcp',
        balance: 'roundrobin',
        servers: [
          {
            name: 'caddy',
            address: '127.0.0.1',
            port: Number(caddyPort) || 8443,
            check: false,
          },
        ],
      },
      {
        name: 'k3s_ingress_https',
        mode: 'tcp',
        balance: 'roundrobin',
        servers: [
          {
            name: 'ingress_nginx',
            address: k3sAddress.trim() || '127.0.0.1',
            port: Number(k3sPort) || 31121,
            check: false,
          },
        ],
      },
    ];

    setEnabled(true);
    setFrontends((prev) => {
      const others = prev.filter((f) => f.name !== presetFrontend.name && f.bindPort !== presetFrontend.bindPort);
      return [...others, presetFrontend];
    });
    setBackends((prev) => {
      const presetNames = new Set(presetBackends.map((b) => b.name));
      const others = prev.filter((b) => !presetNames.has(b.name));
      return [...others, ...presetBackends];
    });
    setStatusMsg('Loaded Edge 443 SNI Multiplexer preset into editor. Click "Save & Apply HAProxy" to write and reload.');
    setErrorMsg(null);
  };

  const handleApply = async () => {
    const prevFullState = fullState;
    setSaving(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const current = await getCurrentDesiredState();
      const nextState: DesiredState = {
        ...current,
        haproxy: haproxyConfig,
      };
      setFullState(nextState);
      const res = await applyState(nextState);
      setStatusMsg(res.message || 'Saved HAProxy configuration to /etc/haproxy/haproxy.cfg');
      setApplied(true);
      setTimeout(() => setApplied(false), 3000);
    } catch (err: any) {
      setFullState(prevFullState);
      setErrorMsg(`Failed to save HAProxy settings: ${err?.message || 'Unknown error'}`);
    } finally {
      setSaving(false);
    }
  };

  const updateFrontend = (idx: number, patch: Partial<HaProxyFrontend>) => {
    setFrontends((prev) => prev.map((fe, i) => (i === idx ? { ...fe, ...patch } : fe)));
  };

  const updateBackend = (idx: number, patch: Partial<HaProxyBackend>) => {
    setBackends((prev) => prev.map((be, i) => (i === idx ? { ...be, ...patch } : be)));
  };

  if (isLoading) {
    return (
      <div className="space-y-6 max-w-7xl mx-auto">
        <div className="p-6 bg-slate-900 border border-slate-800 rounded-xl text-sm text-slate-300">
          Loading HAProxy configuration…
        </div>
      </div>
    );
  }

  if (loadError || !fullState) {
    return (
      <div className="space-y-6 max-w-7xl mx-auto">
        <div className="p-6 bg-red-500/10 border border-red-500/30 rounded-xl space-y-3">
          <div className="flex items-center gap-2 text-red-400 font-medium text-sm">
            <XCircle className="w-4 h-4" />
            <span>{loadError || 'HAProxy configuration could not be loaded.'}</span>
          </div>
          <p className="text-xs text-slate-400">
            The current HAProxy configuration is unknown, so editing and applying are disabled until it loads successfully.
          </p>
          <button
            type="button"
            onClick={loadState}
            className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 px-3.5 py-2 rounded-lg font-medium text-sm cursor-pointer"
          >
            Retry loading configuration
          </button>
        </div>
      </div>
    );
  }

  const k3sLabelCmd = 'k3s kubectl label node <edge-node> svccontroller.k3s.cattle.io/enablelb=false --overwrite';
  const caddySnippet = `{\n\thttps_port ${Number(caddyPort) || 8443}\n\tauto_https disable_redirects\n}\n# Add "bind 127.0.0.1" inside each Caddy site block`;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
            <Network className="w-6 h-6 text-emerald-400" />
            HAProxy & Edge 443 SNI Multiplexer
          </h1>
          <p className="text-sm text-slate-400">
            Own port <code className="text-emerald-400 font-mono">:443</code> with SNI passthrough routing to local Caddy and K3s Ingress (<code className="text-emerald-400 font-mono">/etc/haproxy/haproxy.cfg</code>).
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`px-2.5 py-1 rounded-full text-xs font-mono border ${
              haproxyStatus === 'active'
                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                : haproxyStatus === 'inactive' || haproxyStatus === 'failed' || haproxyStatus === 'not-installed'
                  ? 'bg-red-500/10 text-red-400 border-red-500/30'
                  : 'bg-amber-500/10 text-amber-400 border-amber-500/30'
            }`}
          >
            haproxy.service: {haproxyStatus ?? 'checking'}
          </span>

          <button
            type="button"
            onClick={handleApply}
            disabled={saving}
            className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium py-2 px-4 rounded-lg text-sm transition flex items-center gap-2 cursor-pointer"
          >
            {applied ? <CheckCircle2 className="w-4 h-4" /> : <Shield className="w-4 h-4" />}
            {saving ? 'Applying...' : applied ? 'Applied & Reloaded' : 'Save & Apply HAProxy'}
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {statusMsg && (
        <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* 1-Click Edge 443 SNI Multiplexer Preset */}
          <div className="bg-slate-900 border border-emerald-500/30 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-slate-800 pb-3">
              <div>
                <h3 className="font-semibold text-white flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-emerald-400" />
                  1-Click Edge 443 SNI Multiplexer Preset
                </h3>
                <p className="text-xs text-slate-400">
                  Routes AxonWall portal/mesh/voice SNI hostnames to Caddy without TLS termination, and forwards all other traffic to K3s Ingress.
                </p>
              </div>
              <button
                type="button"
                onClick={handleLoadEdgePreset}
                className="bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/40 px-3.5 py-2 rounded-lg text-xs font-semibold transition cursor-pointer shrink-0"
              >
                Load Edge 443 Preset
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">
                  Caddy SNI Hostnames (comma or space separated)
                </label>
                <input
                  type="text"
                  value={edgeHostsInput}
                  onChange={(e) => setEdgeHostsInput(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500 font-mono"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">Caddy Internal Port</label>
                  <input
                    type="number"
                    value={caddyPort}
                    onChange={(e) => setCaddyPort(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">K3s Ingress Fallback IP</label>
                  <input
                    type="text"
                    value={k3sAddress}
                    onChange={(e) => setK3sAddress(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-400 mb-1">K3s Ingress HTTPS NodePort</label>
                  <input
                    type="number"
                    value={k3sPort}
                    onChange={(e) => setK3sPort(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500 font-mono"
                  />
                </div>
              </div>
            </div>

            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-2.5 text-xs">
              <div className="font-semibold text-slate-300">Host Companion Steps (if port 443 is shared with Caddy / K3s svclb)</div>
              <div className="flex items-start justify-between gap-2 bg-slate-900 border border-slate-800 rounded p-2">
                <pre className="text-slate-300 font-mono whitespace-pre-wrap">{caddySnippet}</pre>
                <button
                  type="button"
                  onClick={() => handleCopy('caddy', caddySnippet)}
                  className="text-slate-400 hover:text-white p-1 shrink-0 cursor-pointer"
                  title="Copy Caddyfile snippet"
                >
                  {copiedKey === 'caddy' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
              <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded p-2">
                <code className="text-amber-300 font-mono break-all">{k3sLabelCmd}</code>
                <button
                  type="button"
                  onClick={() => handleCopy('k3s', k3sLabelCmd)}
                  className="text-slate-400 hover:text-white p-1 shrink-0 cursor-pointer"
                  title="Copy kubectl label command"
                >
                  {copiedKey === 'k3s' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
          </div>

          {/* Global & Frontends */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
              <div>
                <h3 className="font-semibold text-white flex items-center gap-2">
                  <Globe className="w-4 h-4 text-emerald-400" />
                  Frontends & SNI Rules
                </h3>
                <p className="text-xs text-slate-400">Listening sockets, SNI hostname rules, and default backends</p>
              </div>
              <div className="flex items-center gap-3">
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as 'http' | 'tcp')}
                  className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono"
                >
                  <option value="tcp">Default Mode: tcp (SNI Passthrough)</option>
                  <option value="http">Default Mode: http (L7 Termination)</option>
                </select>
                <button
                  type="button"
                  onClick={() =>
                    setFrontends((prev) => [
                      ...prev,
                      {
                        name: `fe_${prev.length + 1}`,
                        bindPort: 443,
                        ssl: false,
                        defaultBackend: backends[0]?.name || 'k3s_ingress_https',
                        hostRules: [],
                      },
                    ])
                  }
                  className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" /> Add Frontend
                </button>
              </div>
            </div>

            {frontends.length === 0 ? (
              <div className="text-xs text-slate-400 p-4 bg-slate-950 border border-slate-800 rounded-lg">
                No frontends configured yet. Click <strong>Load Edge 443 Preset</strong> above or <strong>Add Frontend</strong>.
              </div>
            ) : (
              <div className="space-y-4">
                {frontends.map((fe, idx) => (
                  <div key={idx} className="p-4 bg-slate-950 border border-slate-800 rounded-lg space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Name</label>
                        <input
                          type="text"
                          value={fe.name}
                          onChange={(e) => updateFrontend(idx, { name: e.target.value })}
                          className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Bind Port</label>
                        <input
                          type="number"
                          value={fe.bindPort}
                          onChange={(e) => updateFrontend(idx, { bindPort: Number(e.target.value) })}
                          className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Default Backend</label>
                        <input
                          type="text"
                          value={fe.defaultBackend}
                          onChange={(e) => updateFrontend(idx, { defaultBackend: e.target.value })}
                          className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white font-mono"
                        />
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <label className="flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={fe.ssl}
                            onChange={(e) => updateFrontend(idx, { ssl: e.target.checked })}
                            className="rounded bg-slate-900 border-slate-700"
                          />
                          TLS Term
                        </label>
                        <button
                          type="button"
                          onClick={() => setFrontends((prev) => prev.filter((_, i) => i !== idx))}
                          className="text-red-400 hover:text-red-300 p-1.5 cursor-pointer"
                          title="Remove frontend"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2 pt-2 border-t border-slate-800/80">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] font-medium text-slate-400 uppercase tracking-wider">
                          SNI / Host Routing Rules
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            updateFrontend(idx, {
                              hostRules: [...(fe.hostRules ?? []), { hostname: '', backend: backends[0]?.name || 'caddy_https' }],
                            })
                          }
                          className="text-xs text-emerald-400 hover:text-emerald-300 flex items-center gap-1 cursor-pointer"
                        >
                          <Plus className="w-3 h-3" /> Add Host Rule
                        </button>
                      </div>
                      {(fe.hostRules ?? []).map((hr, hrIdx) => (
                        <div key={hrIdx} className="grid grid-cols-1 sm:grid-cols-11 gap-2 items-center">
                          <input
                            type="text"
                            placeholder="portal.axonwall.com"
                            value={hr.hostname}
                            onChange={(e) => {
                              const nextRules = [...(fe.hostRules ?? [])];
                              nextRules[hrIdx] = { ...hr, hostname: e.target.value };
                              updateFrontend(idx, { hostRules: nextRules });
                            }}
                            className="sm:col-span-6 bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-xs text-white font-mono"
                          />
                          <input
                            type="text"
                            placeholder="backend name"
                            value={hr.backend}
                            onChange={(e) => {
                              const nextRules = [...(fe.hostRules ?? [])];
                              nextRules[hrIdx] = { ...hr, backend: e.target.value };
                              updateFrontend(idx, { hostRules: nextRules });
                            }}
                            className="sm:col-span-4 bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-xs text-white font-mono"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              const nextRules = (fe.hostRules ?? []).filter((_, j) => j !== hrIdx);
                              updateFrontend(idx, { hostRules: nextRules });
                            }}
                            className="sm:col-span-1 text-slate-500 hover:text-red-400 p-1 justify-self-end cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Backends */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="font-semibold text-white flex items-center gap-2">
                  <Server className="w-4 h-4 text-emerald-400" />
                  Backends & Upstream Servers
                </h3>
                <p className="text-xs text-slate-400">Upstream pools (Caddy, K3s Ingress NodePort, internal services)</p>
              </div>
              <button
                type="button"
                onClick={() =>
                  setBackends((prev) => [
                    ...prev,
                    {
                      name: `be_${prev.length + 1}`,
                      mode: 'tcp',
                      balance: 'roundrobin',
                      servers: [{ name: 'srv1', address: '127.0.0.1', port: 8443, check: false }],
                    },
                  ])
                }
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> Add Backend
              </button>
            </div>

            {backends.length === 0 ? (
              <div className="text-xs text-slate-400 p-4 bg-slate-950 border border-slate-800 rounded-lg">
                No backends configured yet.
              </div>
            ) : (
              <div className="space-y-4">
                {backends.map((be, idx) => (
                  <div key={idx} className="p-4 bg-slate-950 border border-slate-800 rounded-lg space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Name</label>
                        <input
                          type="text"
                          value={be.name}
                          onChange={(e) => updateBackend(idx, { name: e.target.value })}
                          className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Mode</label>
                        <select
                          value={be.mode}
                          onChange={(e) => updateBackend(idx, { mode: e.target.value as 'http' | 'tcp' })}
                          className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white font-mono"
                        >
                          <option value="tcp">tcp</option>
                          <option value="http">http</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Balance</label>
                        <select
                          value={be.balance}
                          onChange={(e) =>
                            updateBackend(idx, { balance: e.target.value as 'roundrobin' | 'leastconn' | 'source' })
                          }
                          className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white font-mono"
                        >
                          <option value="roundrobin">roundrobin</option>
                          <option value="leastconn">leastconn</option>
                          <option value="source">source</option>
                        </select>
                      </div>
                      <div className="flex justify-end">
                        <button
                          type="button"
                          onClick={() => setBackends((prev) => prev.filter((_, i) => i !== idx))}
                          className="text-red-400 hover:text-red-300 p-1.5 cursor-pointer"
                          title="Remove backend"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>

                    <div className="space-y-2 pt-2 border-t border-slate-800/80">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] font-medium text-slate-400 uppercase tracking-wider">Servers</span>
                        <button
                          type="button"
                          onClick={() =>
                            updateBackend(idx, {
                              servers: [
                                ...be.servers,
                                { name: `srv_${be.servers.length + 1}`, address: '127.0.0.1', port: 8443, check: false },
                              ],
                            })
                          }
                          className="text-xs text-emerald-400 hover:text-emerald-300 flex items-center gap-1 cursor-pointer"
                        >
                          <Plus className="w-3 h-3" /> Add Server
                        </button>
                      </div>
                      {be.servers.map((srv, sIdx) => (
                        <div key={sIdx} className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                          <input
                            type="text"
                            value={srv.name}
                            onChange={(e) => {
                              const nextSrvs = [...be.servers];
                              nextSrvs[sIdx] = { ...srv, name: e.target.value };
                              updateBackend(idx, { servers: nextSrvs });
                            }}
                            className="sm:col-span-3 bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-xs text-white font-mono"
                          />
                          <input
                            type="text"
                            value={srv.address}
                            onChange={(e) => {
                              const nextSrvs = [...be.servers];
                              nextSrvs[sIdx] = { ...srv, address: e.target.value };
                              updateBackend(idx, { servers: nextSrvs });
                            }}
                            className="sm:col-span-4 bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-xs text-white font-mono"
                          />
                          <input
                            type="number"
                            value={srv.port}
                            onChange={(e) => {
                              const nextSrvs = [...be.servers];
                              nextSrvs[sIdx] = { ...srv, port: Number(e.target.value) };
                              updateBackend(idx, { servers: nextSrvs });
                            }}
                            className="sm:col-span-2 bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-xs text-white font-mono"
                          />
                          <label className="sm:col-span-2 flex items-center gap-1 text-xs text-slate-300 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={srv.check}
                              onChange={(e) => {
                                const nextSrvs = [...be.servers];
                                nextSrvs[sIdx] = { ...srv, check: e.target.checked };
                                updateBackend(idx, { servers: nextSrvs });
                              }}
                              className="rounded bg-slate-900 border-slate-700"
                            />
                            Check
                          </label>
                          <button
                            type="button"
                            onClick={() => {
                              const nextSrvs = be.servers.filter((_, j) => j !== sIdx);
                              updateBackend(idx, { servers: nextSrvs });
                            }}
                            className="sm:col-span-1 text-slate-500 hover:text-red-400 p-1 justify-self-end cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Live Config Preview */}
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm flex flex-col h-full">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-400 uppercase tracking-wider">
                <Terminal className="w-4 h-4 text-emerald-400" />
                Generated /etc/haproxy/haproxy.cfg
              </div>
            </div>
            <pre className="mt-3 p-3 bg-slate-950 rounded-lg text-xs font-mono text-emerald-300 overflow-x-auto whitespace-pre-wrap flex-1 border border-slate-900">
              {compiledCfg}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function HaProxyPage() {
  return (
    <PluginDisabledGate pluginId="haproxy">
      <HaProxyPageContent />
    </PluginDisabledGate>
  );
}
