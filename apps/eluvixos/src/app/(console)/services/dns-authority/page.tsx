'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Loader2,
  Network,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import type { DesiredState } from '@eluvixos/lib/schemas';
import { shadowedPluginsForState } from '@eluvixos/lib/plugins';
import {
  getCurrentDesiredState,
  getDnsAuthorityStatusAction,
  type DnsAuthorityStatusSnapshot,
} from '@/server/agent';

// DNS authority console surface (capability program slice 1.8).
// Read-only in v1: DesiredState is the truth for zones/records, this
// page shows daemon health, declared vs dynamic zones, DDNS state,
// and naming-policy warnings. No record editing UI.

export default function DnsAuthorityPage() {
  const [status, setStatus] = useState<DnsAuthorityStatusSnapshot | null>(null);
  const [state, setState] = useState<DesiredState | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const [statusResult, stateResult] = await Promise.all([
        getDnsAuthorityStatusAction(),
        getCurrentDesiredState().catch(() => null),
      ]);
      setStatus(statusResult);
      setState(stateResult);
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : 'Failed to load DNS authority status.',
      );
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const cfg = state?.dnsAuthority;
  const shadowed = shadowedPluginsForState(state);
  const namingWarnings: string[] = [];
  if (cfg?.enabled && (cfg.zones?.length ?? 0) === 0) {
    namingWarnings.push(
      'dns-authority is enabled with no static zones: BIND serves nothing and Unbound forwards nothing. Add a zone under a real subdomain or home.arpa (never .local).',
    );
  }
  if (cfg?.enabled && cfg.backend === 'freeipa') {
    namingWarnings.push(
      'DNS backend is FreeIPA: the host BIND9 compiler is idle and identity zones are served by FreeIPA integrated DNS.',
    );
  }
  if (state?.system?.domain?.endsWith('.local') && cfg?.enabled) {
    namingWarnings.push(
      `System domain ${state.system.domain} is under .local, which cannot name new identity (mDNS collision). Zones must use a real subdomain or home.arpa; existing .local installs stay lightweight or migrate as a rebuild into a new realm.`,
    );
  }

  return (
    <div className="p-6 lg:p-8 max-w-7xl mx-auto space-y-6">
      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-4 min-w-0">
          <div className="w-11 h-11 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
            <Network className="w-6 h-6" />
          </div>
          <div className="space-y-1.5 min-w-0">
            <h1 className="text-xl font-bold text-white">DNS Authority</h1>
            <p className="text-sm text-slate-400">
              Authoritative-only BIND9 for internal zones on side port{' '}
              {status?.listenPort ?? 5354}. Unbound stays the client-facing
              resolver and forwards internal zones here; lease hostnames
              register into the dynamic subdomain via Kea D2 (RFC 2136,
              TSIG-signed).
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="px-3.5 py-2 rounded-xl text-xs font-semibold border bg-slate-900 border-slate-800 text-slate-300 hover:text-white flex items-center gap-2 shrink-0"
        >
          {isLoading ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : (
            <RefreshCw className="w-3.5 h-3.5" />
          )}
          Refresh
        </button>
      </div>

      {loadError && (
        <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/30 text-sm text-red-300 flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {status && !status.enabled && (
        <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 text-sm text-slate-300 space-y-2">
          <p className="font-semibold text-white">DNS authority is disabled.</p>
          <p className="text-slate-400">
            Enable the <span className="font-mono">dns-authority</span> plugin and
            declare zones in DesiredState (<span className="font-mono">dnsAuthority</span>)
            to serve internal authoritative DNS. Zone names must be a real
            subdomain or <span className="font-mono">home.arpa</span> — never{' '}
            <span className="font-mono">.local</span>.
          </p>
        </div>
      )}

      {status?.enabled && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <StatusCard
              label="BIND9"
              value={status.bindRunning ? 'Running' : 'Not running'}
              ok={status.bindRunning}
            />
            <StatusCard
              label="Kea DHCP-DDNS"
              value={status.keaDdnsRunning ? 'Running' : 'Not running'}
              ok={status.keaDdnsRunning}
            />
            <StatusCard
              label="TSIG key"
              value={
                status.tsigConfigured
                  ? `${status.tsigKeyName ?? 'axonwall-ddns'} (persisted)`
                  : 'Not configured'
              }
              ok={status.tsigConfigured}
            />
            <StatusCard
              label="Dynamic records"
              value={String(status.dynamicRecords)}
              ok={status.healthy}
            />
          </div>

          {status.statusError && (
            <div className="p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-200 flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 shrink-0" />
              <span>{status.statusError}</span>
            </div>
          )}

          <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Globe className="w-4 h-4 text-emerald-400" /> Zones
            </h2>
            {status.zones.length === 0 ? (
              <p className="text-sm text-slate-400">No zones declared.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-slate-500 border-b border-slate-800">
                    <th className="py-2 pr-4 font-semibold">Zone</th>
                    <th className="py-2 pr-4 font-semibold">Kind</th>
                    <th className="py-2 pr-4 font-semibold">Serial</th>
                    <th className="py-2 pr-4 font-semibold">Records</th>
                    <th className="py-2 font-semibold">Last dynamic update</th>
                  </tr>
                </thead>
                <tbody>
                  {status.zones.map((zone) => (
                    <tr key={`${zone.kind}-${zone.name}`} className="border-b border-slate-800/60">
                      <td className="py-2 pr-4 font-mono text-slate-200">{zone.name}</td>
                      <td className="py-2 pr-4">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${
                            zone.kind === 'static'
                              ? 'bg-sky-500/15 border-sky-500/30 text-sky-300'
                              : 'bg-violet-500/15 border-violet-500/30 text-violet-300'
                          }`}
                        >
                          {zone.kind === 'static' ? 'declared' : zone.kind}
                        </span>
                      </td>
                      <td className="py-2 pr-4 font-mono text-slate-400">
                        {zone.serial ?? '—'}
                      </td>
                      <td className="py-2 pr-4 text-slate-300">{zone.records}</td>
                      <td className="py-2 text-slate-400">{zone.lastUpdate ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <p className="text-xs text-slate-500">
              Declared zones are regenerated from DesiredState plus plugin record
              declarations. Dynamic and reverse zones are journalled by BIND and
              are never regenerated — DHCP-registered names survive every apply.
            </p>
          </div>
        </>
      )}

      {(namingWarnings.length > 0 || shadowed.length > 0) && (
        <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-3">
          <h2 className="text-sm font-bold text-white">Naming &amp; capability warnings</h2>
          {namingWarnings.map((warning) => (
            <p key={warning} className="text-sm text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{warning}</span>
            </p>
          ))}
          {shadowed.map((entry) => (
            <p key={entry.pluginId} className="text-sm text-slate-300 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              <span>
                <span className="font-mono">{entry.pluginId}</span> provides{' '}
                {entry.capability} but is shadowed by{' '}
                <span className="font-mono">{entry.shadowedBy}</span>: {entry.reason}
              </span>
            </p>
          ))}
        </div>
      )}
    </div>
  );
}

function StatusCard({ label, value, ok }: { label: string; value: string; ok: boolean }) {
  return (
    <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800 space-y-1">
      <p className="text-xs font-semibold text-slate-500 uppercase tracking-wider">{label}</p>
      <p className={`text-sm font-bold flex items-center gap-2 ${ok ? 'text-emerald-300' : 'text-amber-300'}`}>
        {ok ? (
          <CheckCircle2 className="w-4 h-4" />
        ) : (
          <AlertTriangle className="w-4 h-4" />
        )}
        {value}
      </p>
    </div>
  );
}
