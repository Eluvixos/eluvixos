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
import {
  DesiredStateSchema,
  type DesiredState,
  type IdentityIsolationMode,
} from '@eluvixos/lib/schemas';
import { shadowedPluginsForState } from '@eluvixos/lib/plugins';
import {
  applyDesiredStateAction,
  getCurrentDesiredState,
  getIdentityStatusAction,
  type IdentityStatusSnapshot,
} from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';

// Identity provider console surface (capability program slice 2.6).
// Shows daemon truth -- active backend, provider health, and every
// declared consumer as bound or unbound-with-reason -- and carries
// the identity isolation mode picker: central (group-authorized via
// central LDAP on HA masters), separate (vault's own LDAP), none
// (local break-glass only), or single (single-node unified: one LDAP
// serves everything, vaults included). Saving goes through the normal
// DesiredState apply pipeline; schema validation is fail-closed.

const ISOLATION_MODES: Array<{
  mode: IdentityIsolationMode;
  title: string;
  blurb: string;
}> = [
  {
    mode: 'central',
    title: 'Central LDAP (HA masters)',
    blurb:
      'Group-authorized users from the central directory replicated across HA masters. The default for most machines.',
  },
  {
    mode: 'single',
    title: 'Single-node unified',
    blurb:
      'One LDAP on this node serves everything, vaults included. Fully supported single-node deployment; no HA masters.',
  },
  {
    mode: 'separate',
    title: 'Separate vault LDAP',
    blurb:
      'This vault runs its own directory under its own domain. Only the named vault-local groups may log in; HA sync never touches this identity.',
  },
  {
    mode: 'none',
    title: 'No LDAP (break-glass only)',
    blurb:
      'No directory participation at all. Only local break-glass users can log in; directory plugins are fenced off.',
  },
];

const splitList = (v: string) =>
  v.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

export default function IdentityPage() {
  const [status, setStatus] = useState<IdentityStatusSnapshot | null>(null);
  const [state, setState] = useState<DesiredState | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [mode, setMode] = useState<IdentityIsolationMode>('central');
  const [allowedGroups, setAllowedGroups] = useState('');
  const [breakGlassUsers, setBreakGlassUsers] = useState('');
  const [separateDomain, setSeparateDomain] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveBanner, setSaveBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const { getFingerprint, refreshFingerprint } = useDesiredStateApply();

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
      const iso = stateResult?.identity?.isolation;
      if (iso) {
        setMode(iso.mode ?? 'central');
        setAllowedGroups((iso.allowedGroups ?? []).join(', '));
        setBreakGlassUsers((iso.breakGlassUsers ?? []).join(', '));
        setSeparateDomain(iso.separateDomain ?? '');
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load identity status.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const saveIsolation = useCallback(async () => {
    if (!state) return;
    setSaving(true);
    setSaveBanner(null);
    try {
      const next: DesiredState = {
        ...state,
        identity: {
          ...(state.identity ?? {}),
          isolation: {
            mode,
            allowedGroups: mode === 'none' ? [] : splitList(allowedGroups),
            breakGlassUsers: splitList(breakGlassUsers),
            ...(mode === 'separate' && separateDomain.trim()
              ? { separateDomain: separateDomain.trim() }
              : {}),
          },
        } as DesiredState['identity'],
      };
      const parsed = DesiredStateSchema.safeParse(next);
      if (!parsed.success) {
        setSaveBanner({
          ok: false,
          text: parsed.error.issues.map((i) => i.message).join('; '),
        });
        return;
      }
      const fingerprint = getFingerprint();
      const rpc = await applyDesiredStateAction(
        parsed.data,
        120,
        fingerprint ? { expectedFingerprint: fingerprint } : undefined,
      );
      if (!rpc.ok) {
        setSaveBanner({ ok: false, text: rpc.error });
        return;
      }
      setSaveBanner({ ok: true, text: `Identity mode '${mode}' applied.` });
      await refreshFingerprint();
      await load();
    } finally {
      setSaving(false);
    }
  }, [state, mode, allowedGroups, breakGlassUsers, separateDomain, getFingerprint, refreshFingerprint, load]);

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

      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
        <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4" /> Identity isolation mode
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {ISOLATION_MODES.map((m) => (
            <button
              key={m.mode}
              type="button"
              onClick={() => setMode(m.mode)}
              className={`text-left p-4 rounded-xl border ${
                mode === m.mode
                  ? 'border-emerald-500/60 bg-emerald-500/10'
                  : 'border-slate-800 bg-slate-950 hover:border-slate-700'
              }`}
            >
              <div className="text-sm font-medium text-slate-100">{m.title}</div>
              <div className="text-xs text-slate-400 mt-1">{m.blurb}</div>
            </button>
          ))}
        </div>
        {mode !== 'none' && (
          <label className="block text-xs text-slate-400">
            Allowed groups (comma-separated{mode === 'separate' ? ', required' : ''})
            <input
              value={allowedGroups}
              onChange={(e) => setAllowedGroups(e.target.value)}
              placeholder={mode === 'separate' ? 'vault-keepers' : 'axonwall-admins'}
              className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-slate-100"
            />
          </label>
        )}
        {mode === 'separate' && (
          <label className="block text-xs text-slate-400">
            Separate identity domain (must differ from the central domain)
            <input
              value={separateDomain}
              onChange={(e) => setSeparateDomain(e.target.value)}
              placeholder="vault.example.com"
              className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-slate-100"
            />
          </label>
        )}
        <label className="block text-xs text-slate-400">
          Local break-glass users (comma-separated
          {mode === 'separate' || mode === 'none' ? ', required' : ''})
          <input
            value={breakGlassUsers}
            onChange={(e) => setBreakGlassUsers(e.target.value)}
            placeholder="josh"
            className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-slate-100"
          />
        </label>
        {saveBanner && (
          <div
            className={`p-3 rounded-lg text-sm border ${
              saveBanner.ok
                ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-300'
                : 'bg-red-500/10 border-red-500/20 text-red-300'
            }`}
          >
            {saveBanner.text}
          </div>
        )}
        <button
          type="button"
          disabled={saving || !state}
          onClick={() => void saveIsolation()}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
        >
          {saving && <Loader2 className="w-4 h-4 animate-spin" />}
          Apply identity mode
        </button>
      </div>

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
