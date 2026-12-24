'use client';

import React, { useEffect, useState } from 'react';
import { Globe, Shield, Save, RefreshCw, AlertTriangle, CheckCircle2, Lock } from 'lucide-react';
import type { DesiredState, DeckNexusConfig } from '@eluvixos/lib/schemas';
import { getCurrentDesiredState } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';

const DEFAULT_DECKNEXUS_CONFIG: DeckNexusConfig = {
  enabled: false,
  domain: 'portal.axonwall.local',
  headscalePublicUrl: 'https://mesh.axonwall.local',
  headscaleApiUrl: 'http://127.0.0.1:8080',
  listenPort: 3100,
  tlsMode: 'acme',
  tlsCertPath: '/etc/caddy/certs/decknexus-origin.crt',
  tlsKeyPath: '/etc/caddy/certs/decknexus-origin.key',
  allowSignup: false,
  allowPasswordReset: false,
  allowPasswordChange: false,
  allowSshKeyManagement: false,
  allowDeviceRegistration: true,
  groupCreationPolicy: 'disabled',
  maxDevicesPerUser: 10,
  exposeWanHttps: false,
};

export default function DeckNexusPage() {
  const { applyState } = useDesiredStateApply();
  const [fullState, setFullState] = useState<DesiredState | null>(null);
  const [config, setConfig] = useState<DeckNexusConfig>(DEFAULT_DECKNEXUS_CONFIG);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadState = async () => {
    setLoading(true);
    try {
      const state = await getCurrentDesiredState();
      setFullState(state);
      if (state.decknexus) {
        setConfig({ ...DEFAULT_DECKNEXUS_CONFIG, ...state.decknexus });
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to load DeckNexus configuration';
      setBanner({ type: 'error', text: msg });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadState();
  }, []);

  const handleSave = async () => {
    setSaving(true);
    setBanner(null);
    const prevState = fullState;
    try {
      const current = await getCurrentDesiredState();
      const plugins = [...(current.plugins ?? [])];
      const idx = plugins.findIndex((p) => p.id === 'decknexus');
      if (idx >= 0) {
        plugins[idx] = { ...plugins[idx], enabled: config.enabled };
      } else if (config.enabled) {
        plugins.push({ id: 'decknexus', enabled: true });
      }
      const nextState: DesiredState = {
        ...current,
        plugins,
        decknexus: config,
      };
      const res = await applyState(nextState);
      setFullState(nextState);
      setBanner({
        type: 'success',
        text: res.message || 'Saved DeckNexus configuration and updated portal policy.',
      });
    } catch (err: unknown) {
      setFullState(prevState);
      const msg = err instanceof Error ? err.message : 'Failed to save DeckNexus configuration';
      setBanner({ type: 'error', text: msg });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <div className="rounded-lg bg-cyan-500/10 p-2 text-cyan-400">
            <Globe className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-semibold text-slate-100">DeckNexus Headscale Portal</h1>
            <p className="text-sm text-slate-400">
              Self-service Headscale device portal backed by Axonwall OpenLDAP users and group ACLs.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadState}
            disabled={loading || saving}
            className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className="h-4 w-4" />
            Reload
          </button>
          <button
            type="button"
            onClick={handleSave}
            disabled={loading || saving}
            className="inline-flex items-center gap-2 rounded-md bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            <Save className="h-4 w-4" />
            {saving ? 'Applying...' : 'Save & Apply'}
          </button>
        </div>
      </div>

      {banner && (
        <div
          className={`flex items-center gap-2 rounded-lg border px-4 py-3 text-sm ${
            banner.type === 'success'
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
              : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
          }`}
        >
          {banner.type === 'success' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0" />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <Shield className="h-4 w-4 text-cyan-400" />
              Portal Endpoint & TLS
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
              <input
                type="checkbox"
                checked={config.enabled}
                onChange={(e) => setConfig((prev) => ({ ...prev, enabled: e.target.checked }))}
                className="h-4 w-4 accent-cyan-500"
              />
              Enable DeckNexus
            </label>
          </div>

          <div className="space-y-3 text-sm">
            <label className="block">
              <span className="text-slate-300">Portal Hostname</span>
              <input
                type="text"
                value={config.domain}
                onChange={(e) => setConfig((prev) => ({ ...prev, domain: e.target.value }))}
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-slate-300">Headscale Public URL</span>
              <input
                type="text"
                value={config.headscalePublicUrl}
                onChange={(e) => setConfig((prev) => ({ ...prev, headscalePublicUrl: e.target.value }))}
                className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              />
            </label>
            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="text-slate-300">Local Listen Port</span>
                <input
                  type="number"
                  min={1024}
                  max={65535}
                  value={config.listenPort}
                  onChange={(e) =>
                    setConfig((prev) => ({ ...prev, listenPort: Number(e.target.value) || 3100 }))
                  }
                  className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                />
              </label>
              <label className="block">
                <span className="text-slate-300">TLS Mode</span>
                <select
                  value={config.tlsMode}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      tlsMode: e.target.value === 'origin-cert' ? 'origin-cert' : 'acme',
                    }))
                  }
                  className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                >
                  <option value="acme">ACME Automatic TLS</option>
                  <option value="origin-cert">Origin CA Certificate</option>
                </select>
              </label>
            </div>
            <label className="flex items-center gap-2 pt-1 text-slate-300">
              <input
                type="checkbox"
                checked={config.exposeWanHttps}
                onChange={(e) => setConfig((prev) => ({ ...prev, exposeWanHttps: e.target.checked }))}
                className="h-4 w-4 accent-cyan-500"
              />
              Expose HTTPS (TCP/443) in nftables input chain (opt-in)
            </label>
          </div>
        </section>

        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Lock className="h-4 w-4 text-cyan-400" />
            Self-Service Security Policy
          </div>
          <div className="space-y-2.5 text-sm text-slate-300">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={config.allowDeviceRegistration}
                onChange={(e) =>
                  setConfig((prev) => ({ ...prev, allowDeviceRegistration: e.target.checked }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              Allow self-service device registration
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={config.allowSignup}
                onChange={(e) => setConfig((prev) => ({ ...prev, allowSignup: e.target.checked }))}
                className="h-4 w-4 accent-cyan-500"
              />
              Allow self-service account signup
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={config.allowPasswordReset}
                onChange={(e) =>
                  setConfig((prev) => ({ ...prev, allowPasswordReset: e.target.checked }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              Allow password reset
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={config.allowPasswordChange}
                onChange={(e) =>
                  setConfig((prev) => ({ ...prev, allowPasswordChange: e.target.checked }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              Allow password change
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={config.allowSshKeyManagement}
                onChange={(e) =>
                  setConfig((prev) => ({ ...prev, allowSshKeyManagement: e.target.checked }))
                }
                className="h-4 w-4 accent-cyan-500"
              />
              Allow SSH key management
            </label>
            <div className="grid grid-cols-2 gap-3 pt-2">
              <label className="block">
                <span className="text-slate-300">Group Creation Policy</span>
                <select
                  value={config.groupCreationPolicy}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      groupCreationPolicy:
                        e.target.value === 'admins' || e.target.value === 'delegated'
                          ? e.target.value
                          : 'disabled',
                    }))
                  }
                  className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                >
                  <option value="disabled">Disabled</option>
                  <option value="admins">Admins Only</option>
                  <option value="delegated">Delegated</option>
                </select>
              </label>
              <label className="block">
                <span className="text-slate-300">Max Devices Per User</span>
                <input
                  type="number"
                  min={1}
                  max={500}
                  value={config.maxDevicesPerUser}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      maxDevicesPerUser: Math.max(1, Math.min(500, Number(e.target.value) || 10)),
                    }))
                  }
                  className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                />
              </label>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
