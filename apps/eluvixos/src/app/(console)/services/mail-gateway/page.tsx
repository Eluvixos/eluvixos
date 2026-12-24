'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Inbox,
  Loader2,
  Mail,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  getMailGatewayStatusAction,
  type MailGatewayStatusSnapshot,
} from '@/server/agent';

// Mail gateway console surface (capability program slice 3.5).
// Read-only: DesiredState is the truth for configuration; this page
// shows daemon health -- queue depth, DKIM selector/key state,
// relay/TLS wiring, and the DNS record declarations the gateway
// owns. No mailboxes: submission + relay + DKIM only, edge MX
// filter in the enterprise tier.

export default function MailGatewayPage() {
  const [status, setStatus] = useState<MailGatewayStatusSnapshot | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      setStatus(await getMailGatewayStatusAction());
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load mail gateway status.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const listeners = [
    `SMTP ${status?.smtpPort ?? 25}`,
    ...(status?.submissionEnabled ? [`submission ${status.submissionPort} (TLS + directory auth)`] : []),
    ...(status?.smtpsEnabled ? [`SMTPS ${status.smtpsPort}`] : []),
  ].join(' · ');

  return (
    <div className="p-6 lg:p-8 max-w-7xl mx-auto space-y-6">
      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-4 min-w-0">
          <div className="w-11 h-11 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
            <Mail className="w-6 h-6" />
          </div>
          <div className="min-w-0">
            <h1 className="text-xl font-semibold text-slate-100">Mail Gateway</h1>
            <p className="text-sm text-slate-400 mt-1">
              {status?.enabled
                ? `${status.myhostname ?? ''} (${status.backend}) — ${listeners}. Authenticated submission binds against the active directory backend; sender-login maps fence each login to its own addresses.`
                : 'Disabled. Enable the mail-gateway plugin and mailGateway section to run the SMTP relay/submission gateway.'}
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
      {status?.statusError && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-sm flex gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
          {status.statusError}
        </div>
      )}
      {(status?.warnings ?? []).map((warning) => (
        <div
          key={warning}
          className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-sm flex gap-2"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          {warning}
        </div>
      ))}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {[
          {
            label: 'Queue depth',
            value: status?.queueKnown ? String(status.queueDepth) : 'unknown',
          },
          {
            label: 'DKIM',
            value: status?.dkimEnabled
              ? `${status.dkimSelector ?? ''} ${status.dkimKeyPresent ? '(key present)' : '(no key yet)'}`
              : 'disabled',
          },
          {
            label: 'Relay',
            value: status?.relayhost
              ? `${status.relayhost} ${status.relayConfigured ? '(authenticated)' : ''}`
              : 'direct delivery',
          },
          {
            label: 'Submission TLS',
            value:
              status?.submissionEnabled || status?.smtpsEnabled
                ? status.tlsPresent
                  ? 'certificate present'
                  : 'certificate absent'
                : 'submission off',
          },
        ].map((card) => (
          <div key={card.label} className="p-4 rounded-xl bg-slate-900 border border-slate-800">
            <div className="text-xs uppercase tracking-wide text-slate-500">{card.label}</div>
            <div className="text-lg font-semibold text-slate-100 mt-1">{card.value}</div>
          </div>
        ))}
      </div>

      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
          <Inbox className="w-4 h-4" /> Declared DNS records
        </h2>
        {(status?.records ?? []).length === 0 && (
          <p className="text-sm text-slate-400">
            No record declarations reported{status?.daemonDown ? ' (daemon unreachable)' : ''}. MX/SPF/
            DMARC/autoconfig declarations publish through the active DNS backend; the DKIM TXT
            appears once the daemon has generated the selector key.
          </p>
        )}
        {(status?.records ?? []).map((record) => (
          <div
            key={`${record.zone ?? ''} ${record.name} ${record.type}`}
            className="flex items-start justify-between gap-4 py-2 border-b border-slate-800 last:border-0"
          >
            <div className="min-w-0">
              <div className="text-sm text-slate-200 font-mono">
                {record.name} {record.type}
                {record.zone ? <span className="text-slate-500"> · {record.zone}</span> : null}
              </div>
              <div className="text-xs text-slate-500 font-mono truncate">{record.value}</div>
            </div>
            <span className="inline-flex items-center gap-1 text-xs text-emerald-400 shrink-0">
              <CheckCircle2 className="w-4 h-4" /> declared
            </span>
          </div>
        ))}
        {status?.dkimPublicKey && (
          <div className="pt-2">
            <div className="text-xs uppercase tracking-wide text-slate-500">
              DKIM TXT ({status.dkimSelector}._domainkey)
            </div>
            <div className="text-xs text-slate-400 font-mono break-all mt-1">{status.dkimPublicKey}</div>
          </div>
        )}
      </div>
    </div>
  );
}
