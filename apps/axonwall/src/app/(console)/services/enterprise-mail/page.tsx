'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  getEnterpriseMailStatusAction,
  type EnterpriseMailStatusSnapshot,
} from '../../../../server/agent';

// Enterprise mail placeholder surface (capability program Phase 5,
// slice 5.5). SCAFFOLD: the engine (mailcow vs docker-mailserver)
// is spike-gated on the 0C spike and no chart deploys yet. This
// page reports declared intent only -- no mailbox, queue, or DKIM
// truth exists to show, and none is invented.
export default function EnterpriseMailPage() {
  const [status, setStatus] = useState<EnterpriseMailStatusSnapshot | null>(null);

  const load = useCallback(async () => {
    setStatus(await getEnterpriseMailStatusAction().catch(() => null));
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold text-slate-100">Enterprise Mail</h1>
        <p className="text-sm text-slate-400">
          Mailbox stack in k3s behind the mail-gateway edge. Scaffold only: engine selection is
          spike-gated and nothing deploys yet.
        </p>
      </header>

      <section className="p-4 rounded-2xl bg-amber-950/40 border border-amber-800 text-sm text-amber-200">
        Spike-gated (0C): mailcow vs docker-mailserver is deliberately unchosen. Enabling
        enterprise mail records intent; no chart, mailbox, or queue exists until the spike
        winner lands.
      </section>

      <section className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-2 text-sm text-slate-300">
        <div>
          Enabled: <code>{status ? String(status.enabled) : 'unknown'}</code>
        </div>
        <div>
          Mail backend: <code>{status?.backend ?? 'unknown'}</code>
        </div>
        <div>
          Domain: <code>{status?.domain || 'unset'}</code>
        </div>
        <div>
          Namespace: <code>{status?.namespace ?? 'enterprise-mail'}</code>
        </div>
        <div>
          Deployable: <code>false (scaffold)</code>
        </div>
        {(status?.warnings ?? []).map((w) => (
          <p key={w} className="text-xs text-slate-500">
            {w}
          </p>
        ))}
      </section>
    </div>
  );
}
