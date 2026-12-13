'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Users,
} from 'lucide-react';
import type { DesiredState } from '@axonwall/lib/schemas';
import { shadowedPluginsForState } from '@axonwall/lib/plugins';
import {
  getCurrentDesiredState,
  getIdentityStatusAction,
  type IdentityStatusSnapshot,
} from '@/server/agent';

// Identity provider console surface (capability program slice 2.6).
// Read-only: DesiredState selects the backend (identity.backend),
// this page shows daemon truth -- active backend, provider health,
// and every declared consumer as bound or unbound-with-reason. The
// unbound list is the point: a consumer that could not bind must be
// visible here, never silently skipped.

export default function IdentityPage() {
  const [status, setStatus] = useState<IdentityStatusSnapshot | null>(null);
  const [state, setState] = useState<DesiredState | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const [statusResult, stateResult] = await Promise.all([
        getIdentityStatusAction(),
        getCurrentDesiredState().catch(() => null),
      ]);
      setStatus(statusResult);
      setState(stateResult);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load identity status.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const backend = status?.backend ?? state?.identity?.backend ?? 'openldap';
  const consumers = status?.consumers ?? [];
  const unbound = consumers.filter((c) => !c.bound);
  const shadowed = shadowedPluginsForState(state);

  return (
    <div className="p-6 lg:p-8 max-w-7xl mx-auto space-y-6">
      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-4 min-w-0">
          <div className="w-11 h-11 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
            <KeyRound className="w-6 h-6" />
          </div>
          <div className="min-w-0">
            <h1 className="text-xl font-semibold text-slate-100">Identity Directory</h1>
            <p className="text-sm text-slate-400 mt-1">
              Active backend <span className="text-slate-200 font-medium">{backend}</span>
              {backend === 'freeipa'
                ? ' — enterprise tier (FreeIPA in k3s, Kerberos enterprise-only).'
                : ' — lightweight tier (host OpenLDAP, no Kerberos).'}
              {' '}Consumers bind through provider-generated binding files; unbound
              consumers are listed with their reason, never silently skipped.
            </p>
          </div>
        </div>
        <button
          onClick={() => void load()}
          className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-slate-200 hover:bg-slate-700 shrink-0"
        >
          {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <RefreshCw className="w-4 h-4" />}
          Refresh
        </button>
      </div>

      {loadError && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-300 text-sm flex gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          {loadError}
        </div>
      )}

      {status?.daemonDown && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-sm flex gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
          {status.providerError ?? 'Daemon unreachable; provider health unknown.'}
        </div>
      )}

      {!status?.daemonDown && status && !status.providerAvailable && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-300 text-sm flex gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
          Provider unavailable: {status.providerError ?? 'unknown error'}. Declared
          consumers are unbound until the provider is available — they are not
          silently served by another backend.
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {[
          { label: 'Backend', value: backend },
          { label: 'Provider', value: status?.providerAvailable ? 'available' : 'unavailable' },
          { label: 'Directory users', value: String(status?.totalDirectoryUsers ?? 0) },
          { label: 'Unbound consumers', value: String(unbound.length) },
        ].map((card) => (
          <div key={card.label} className="p-4 rounded-xl bg-slate-900 border border-slate-800">
            <div className="text-xs uppercase tracking-wide text-slate-500">{card.label}</div>
            <div className="text-lg font-semibold text-slate-100 mt-1">{card.value}</div>
          </div>
        ))}
      </div>

      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
          <Users className="w-4 h-4" /> Directory consumers
        </h2>
        {consumers.length === 0 && (
          <p className="text-sm text-slate-400">
            No consumer binding state reported{status?.daemonDown ? ' (daemon unreachable)' : ''}.
          </p>
        )}
        {consumers.map((consumer) => (
          <div
            key={consumer.pluginId}
            className="flex items-start justify-between gap-4 py-2 border-b border-slate-800 last:border-0"
          >
            <div className="min-w-0">
              <div className="text-sm text-slate-200 font-medium">{consumer.pluginId}</div>
              {consumer.bound ? (
                <div className="text-xs text-slate-500 truncate">
                  {consumer.bindDn} via {consumer.url}
                </div>
              ) : (
                <div className="text-xs text-red-300">{consumer.reason ?? 'unbound'}</div>
              )}
            </div>
            {consumer.bound ? (
              <span className="inline-flex items-center gap-1 text-xs text-emerald-400 shrink-0">
                <CheckCircle2 className="w-4 h-4" /> bound
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-xs text-red-400 shrink-0">
                <AlertTriangle className="w-4 h-4" /> unbound
              </span>
            )}
          </div>
        ))}
      </div>

      {shadowed.length > 0 && (
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 text-sm text-slate-400">
          Shadowed by the active backend selection:{' '}
          <span className="text-slate-200">{shadowed.map((p) => p.pluginId).join(', ')}</span>
        </div>
      )}
    </div>
  );
}
