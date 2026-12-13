'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Loader2,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  applyFreeIpaWizardAction,
  freeIpaMigrationTransitionAction,
  getFreeIpaBreakGlassAction,
  getFreeIpaMigrationAction,
  getFreeIpaStatusAction,
  type FreeIpaBreakGlassSnapshot,
  type FreeIpaMigrationSnapshot,
  type FreeIpaStatusSnapshot,
  type FreeIpaWizardInput,
} from '@/server/agent';

// FreeIPA console surface (capability program slice 4.7): setup
// wizard (realm/domain permanence, CA/DNS option matrix with the
// mkcert verdict, degraded-2-node labelling), topology/health view,
// and the break-glass admin credential surface. The FreeIPA web UI
// remains the identity admin surface; this page does not reimplement
// user/group admin. SPIKE-GATED (D18): runtime unverified until the
// hardware spike; replication/CA/CRL/role state shows as unknown.

const inputCls =
  'w-full px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-slate-100';
const labelCls = 'block text-xs font-medium text-slate-400 mb-1';

export default function FreeIpaPage() {
  const [status, setStatus] = useState<FreeIpaStatusSnapshot | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [breakGlass, setBreakGlass] = useState<FreeIpaBreakGlassSnapshot | null>(null);
  const [wizard, setWizard] = useState<FreeIpaWizardInput>({
    domain: '',
    topology: 'single',
    caMode: 'integrated',
    caExternalSigner: '',
    caExternalChainSecretName: '',
    caLessLeafSecretName: '',
    dnsEnabled: true,
  });
  const [migration, setMigration] = useState<FreeIpaMigrationSnapshot | null>(null);
  const [migrationMsg, setMigrationMsg] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const [applyResult, setApplyResult] = useState<string | null>(null);

  const load = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const next = await getFreeIpaStatusAction();
      setStatus(next);
      setMigration(await getFreeIpaMigrationAction().catch(() => null));
      if (next.domain) {
        setWizard((w) => (w.domain ? w : { ...w, domain: next.domain ?? '' }));
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load FreeIPA status.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const reveal = useCallback(async () => {
    try {
      setBreakGlass(await getFreeIpaBreakGlassAction(true));
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Break-glass reveal failed.');
    }
  }, []);

  const applyWizard = useCallback(async () => {
    setApplying(true);
    setApplyResult(null);
    try {
      const res = await applyFreeIpaWizardAction(wizard);
      setApplyResult(res.ok ? res.message : res.error);
      if (res.ok) await load();
    } finally {
      setApplying(false);
    }
  }, [wizard, load]);

  const transition = useCallback(
    async (action: string, username?: string) => {
      const res = await freeIpaMigrationTransitionAction(action, username);
      setMigrationMsg(res.message);
      if (res.status) setMigration(res.status);
      await load();
    },
    [load],
  );

  const realm = wizard.domain.trim().toUpperCase();

  return (
    <div className="p-6 lg:p-8 max-w-7xl mx-auto space-y-6">
      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-4 min-w-0">
          <div className="w-11 h-11 rounded-xl bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center text-indigo-400 shrink-0">
            <KeyRound className="w-6 h-6" />
          </div>
          <div className="min-w-0">
            <h1 className="text-xl font-semibold text-slate-100">FreeIPA Enterprise Identity</h1>
            <p className="text-sm text-slate-400 mt-1">
              {status?.enabled
                ? `${status.realm ?? ''} (${status.topology ?? status.mode ?? ''}) in namespace ${status.namespace} — pods ${status.podReadyCount}/${status.podTotalCount} ready, manifest ${status.manifestPresent ? 'present' : 'absent'}.`
                : 'Disabled. Run the setup wizard to arm the enterprise identity tier (Helm chart in k3s; identity.backend flips at cutover, not here).'}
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

      <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-200 text-sm flex gap-2">
        <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
        <span>
          Spike-gated (D18): FreeIPA runtime under hostUsers:false on Axonwall k3s is unverified
          until the hardware spike reads out. Replication lag, CA expiry, CRL freshness, and role
          ownership below are unknown until then — shown as unknown, never invented.
        </span>
      </div>

      {status?.degraded && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-200 text-sm flex gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            Degraded 2-node topology: explicitly labelled degraded, not HA. Two-member etcd loses
            quorum on either death and two FreeIPA replicas leave the CA as a single point of
            failure. Super mode is defined as 3-node.
          </span>
        </div>
      )}

      {loadError && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-300 text-sm flex gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          {loadError}
        </div>
      )}
      {status?.statusError && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-300 text-sm">
          {status.statusError}
        </div>
      )}

      <section className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
        <h2 className="text-base font-semibold text-slate-100">Topology &amp; health</h2>
        {status && status.servers.length > 0 ? (
          <ul className="space-y-2 text-sm text-slate-300">
            {status.servers.map((s) => (
              <li key={s.releaseName} className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                {s.fqdn} — {s.chartMode}
                {s.chartMode === 'replica' ? ` (joins ${s.masterFqdn})` : ''}
                {s.setupCa ? ', Dogtag CA replica' : ', no CA'}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-400">No servers planned yet.</p>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm text-slate-300">
          <div>
            LDAP bind probe:{' '}
            {status?.ldapBindProbe.attempted
              ? status.ldapBindProbe.reachable
                ? 'TCP reachable (authenticated bind unverified, spike-gated)'
                : 'unreachable'
              : 'not attempted'}
            {status?.ldapBindProbe.detail ? (
              <span className="block text-xs text-slate-500">{status.ldapBindProbe.detail}</span>
            ) : null}
          </div>
          <div>
            Replication:{' '}
            {status && status.replication.length > 0
              ? `${status.replication.length} agreement(s), lag unknown (spike-gated)`
              : 'single server'}
          </div>
          <div>CA certificate expiry: {status?.caExpiryKnown ? status.caCertExpiry : 'unknown (spike-gated)'}</div>
          <div>CRL freshness: {status?.crlKnown ? status.crlFreshness : 'unknown (spike-gated)'}</div>
          <div>
            CA renewal master: {status?.rolesKnown ? status.caRenewalMaster : 'unknown (spike-gated)'}
          </div>
          <div>CRL master: {status?.rolesKnown ? status.crlMaster : 'unknown (spike-gated)'}</div>
        </div>
        {(status?.warnings ?? []).length > 0 && (
          <ul className="text-xs text-slate-500 space-y-1">
            {status!.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
        <h2 className="text-base font-semibold text-slate-100">Setup wizard</h2>
        <p className="text-sm text-slate-400">
          Realm and domain are <strong className="text-slate-200">permanent</strong>: the realm
          salts every Kerberos key and server FQDNs cannot be renamed (replica replacement is the
          only path). Use a real subdomain (e.g. id.example.com) or home.arpa — never .local.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className={labelCls}>Identity domain</label>
            <input
              className={inputCls}
              value={wizard.domain}
              onChange={(e) => setWizard({ ...wizard, domain: e.target.value })}
              placeholder="id.example.com"
            />
            {realm && <p className="text-xs text-slate-500 mt-1">Realm (derived, permanent): {realm}</p>}
          </div>
          <div>
            <label className={labelCls}>Topology</label>
            <select
              className={inputCls}
              value={wizard.topology}
              onChange={(e) =>
                setWizard({ ...wizard, topology: e.target.value as FreeIpaWizardInput['topology'] })
              }
            >
              <option value="single">Single instance (no HA claim)</option>
              <option value="degraded-2-node">Degraded 2-node (labelled degraded, not HA)</option>
              <option value="ha-3-node">HA 3-node (super mode definition)</option>
            </select>
          </div>
          <div>
            <label className={labelCls}>CA mode</label>
            <select
              className={inputCls}
              value={wizard.caMode}
              onChange={(e) =>
                setWizard({ ...wizard, caMode: e.target.value as FreeIpaWizardInput['caMode'] })
              }
            >
              <option value="integrated">Integrated Dogtag (default)</option>
              <option value="external">External subordinate CA (real CA signs; mkcert cannot)</option>
              <option value="ca-less">CA-less leaf certs (lab/small; mkcert leaves acceptable)</option>
            </select>
            <p className="text-xs text-slate-500 mt-1">
              mkcert cannot sign an external CA (leaf-only issuance, root pathlen 0) and is refused;
              it can mint ca-less leaves, with manual renewal.
            </p>
          </div>
          <div>
            <label className={labelCls}>Integrated DNS (BIND identity zone)</label>
            <select
              className={inputCls}
              value={wizard.dnsEnabled ? 'on' : 'off'}
              onChange={(e) => setWizard({ ...wizard, dnsEnabled: e.target.value === 'on' })}
            >
              <option value="on">On (default)</option>
              <option value="off">Off — Axonwall publishes SRV records into host BIND</option>
            </select>
          </div>
          {wizard.caMode === 'external' && (
            <>
              <div>
                <label className={labelCls}>External signer (ad-cs, step-ca, openssl — not mkcert)</label>
                <input
                  className={inputCls}
                  value={wizard.caExternalSigner}
                  onChange={(e) => setWizard({ ...wizard, caExternalSigner: e.target.value })}
                />
              </div>
              <div>
                <label className={labelCls}>Chain Secret name (ipa-ca.crt + ca-chain.crt)</label>
                <input
                  className={inputCls}
                  value={wizard.caExternalChainSecretName}
                  onChange={(e) =>
                    setWizard({ ...wizard, caExternalChainSecretName: e.target.value })
                  }
                />
              </div>
            </>
          )}
          {wizard.caMode === 'ca-less' && (
            <div>
              <label className={labelCls}>Leaf Secret name (http/ldap leafs + ca.crt)</label>
              <input
                className={inputCls}
                value={wizard.caLessLeafSecretName}
                onChange={(e) => setWizard({ ...wizard, caLessLeafSecretName: e.target.value })}
              />
            </div>
          )}
        </div>
        <button
          onClick={() => void applyWizard()}
          disabled={applying || !wizard.domain.trim()}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 text-sm text-white hover:bg-indigo-500 disabled:opacity-50"
        >
          {applying ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
          Apply FreeIPA configuration
        </button>
        {applyResult && <p className="text-sm text-slate-300">{applyResult}</p>}
      </section>

      <section className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-3">
        <h2 className="text-base font-semibold text-slate-100">Migration from OpenLDAP</h2>
        <p className="text-sm text-slate-400">
          Freeze (read-only) → migrate-ds import → consumer cutover → first-login key tracking →
          rollback window ({migration?.rollbackWindowHours ?? 72}h, OpenLDAP frozen-intact) →
          complete (directory-ldap disable, slapd ports released). migrate-ds execution is
          spike-gated on the 0B lab proof and refuses until then. See
          docs/freeipa-migration-runbook.md.
        </p>
        <p className="text-sm text-slate-200">
          State: <code>{migration?.state ?? 'unknown'}</code>
          {migration?.rollbackDeadline ? (
            <> · rollback until {migration.rollbackDeadline}</>
          ) : null}
          {migration && migration.firstLoginPending.length > 0 ? (
            <> · first-login pending: {migration.firstLoginPending.join(', ')}</>
          ) : null}
        </p>
        {migration?.detail && <p className="text-xs text-slate-500">{migration.detail}</p>}
        <div className="flex flex-wrap gap-2">
          {['freeze', 'migrate', 'cutover', 'rollback', 'complete', 'reset'].map((action) => (
            <button
              key={action}
              onClick={() => void transition(action)}
              className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-slate-200 hover:bg-slate-700 capitalize"
            >
              {action}
            </button>
          ))}
          {(migration?.firstLoginPending ?? []).map((user) => (
            <button
              key={user}
              onClick={() => void transition('first-login', user)}
              className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-slate-200 hover:bg-slate-700"
            >
              First login: {user}
            </button>
          ))}
        </div>
        {migrationMsg && <p className="text-sm text-slate-300">{migrationMsg}</p>}
      </section>

      <section className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-3">
        <h2 className="text-base font-semibold text-slate-100">Break-glass admin</h2>
        <p className="text-sm text-slate-400">
          The FreeIPA admin credential is daemon-generated and persisted; it is never in
          DesiredState. Reveal is admin-only. Day-to-day identity administration stays in the
          FreeIPA web UI.
        </p>
        {breakGlass?.adminPassword ? (
          <div className="text-sm text-slate-200 space-y-1">
            <div>
              User: <code>{breakGlass.adminUsername}</code>
              {breakGlass.realm ? (
                <>
                  {' '}· Realm: <code>{breakGlass.realm}</code>
                </>
              ) : null}
              {breakGlass.webUiHost ? (
                <>
                  {' '}· Web UI: <code>https://{breakGlass.webUiHost}/ipa/ui/</code>
                </>
              ) : null}
            </div>
            <div>
              Password: <code className="break-all">{breakGlass.adminPassword}</code>
            </div>
          </div>
        ) : (
          <button
            onClick={() => void reveal()}
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-slate-200 hover:bg-slate-700"
          >
            Reveal break-glass credential
          </button>
        )}
      </section>
    </div>
  );
}
