'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  ExternalLink,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import {
  deleteImmutableVaultAction,
  listImmutableVaultsAction,
  pollImmutableVaultAction,
  registerImmutableVaultAction,
  type ImmutableVaultTargetRecord,
} from '../server/fleet';

export function ImmutableVaultFleetPanel({
  compact = false,
  orgFilter,
  siteFilter,
}: {
  compact?: boolean;
  orgFilter?: string;
  siteFilter?: string;
}) {
  const [vaults, setVaults] = useState<ImmutableVaultTargetRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [pollingId, setPollingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);

  const [name, setName] = useState('');
  const [siteId, setSiteId] = useState(siteFilter || 'default');
  const [endpointUrl, setEndpointUrl] = useState('https://permafrost.dc.internal:8443');
  const [tlsFingerprint, setTlsFingerprint] = useState('');
  const [attestToken, setAttestToken] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const loadVaults = useCallback(async () => {
    setLoading(true);
    try {
      const res = await listImmutableVaultsAction({
        ...(orgFilter ? { org: orgFilter } : {}),
        ...(siteFilter ? { site: siteFilter } : {}),
      });
      if (res.reachable && res.data?.vaults) {
        setVaults(res.data.vaults);
        setErrorMsg(null);
      } else if (res.error) {
        setErrorMsg(res.error);
      }
    } catch (err: any) {
      // Fleet controller plugin may be disabled on standalone nodes; degrade gracefully.
      setErrorMsg(err?.message || null);
    } finally {
      setLoading(false);
    }
  }, [orgFilter, siteFilter]);

  useEffect(() => {
    void loadVaults();
  }, [loadVaults]);

  async function handlePoll(id: string) {
    setPollingId(id);
    try {
      const res = await pollImmutableVaultAction(id);
      if (!res.reachable || res.error) {
        setErrorMsg(res.error || 'Failed to poll immutable vault attestation');
      }
      await loadVaults();
    } catch (err: any) {
      setErrorMsg(err?.message || 'Failed to poll immutable vault');
    } finally {
      setPollingId(null);
    }
  }

  async function handleDelete(id: string, label: string) {
    if (typeof window !== 'undefined' && !window.confirm(`Unregister read-only Permafrost target "${label}" from Fleet Central? (No backup data on the vault is affected.)`)) {
      return;
    }
    try {
      const res = await deleteImmutableVaultAction(id);
      if (!res.reachable || res.error) {
        setErrorMsg(res.error || 'Failed to unregister vault target');
      } else {
        await loadVaults();
      }
    } catch (err: any) {
      setErrorMsg(err?.message || 'Failed to unregister vault target');
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const res = await registerImmutableVaultAction({
        name: name.trim(),
        ...(orgFilter ? { orgId: orgFilter } : {}),
        siteId: siteId.trim() || 'default',
        endpointUrl: endpointUrl.trim(),
        tlsFingerprintSha256: tlsFingerprint.trim(),
        attestToken: attestToken.trim(),
      });
      if (!res.reachable || res.error || !res.data?.vault) {
        setErrorMsg(res.error || 'Failed to register Permafrost vault target');
        return;
      }
      setModalOpen(false);
      setName('');
      setTlsFingerprint('');
      setAttestToken('');
      await pollImmutableVaultAction(res.data.vault.id).catch(() => null);
      await loadVaults();
    } catch (err: any) {
      setErrorMsg(err?.message || 'Failed to register Permafrost vault target');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-800 bg-slate-950/60 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="font-bold text-sm text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            <span>Eluvix Permafrost &middot; Spec 007 Immutable Backup Vaults</span>
            <span className="text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
              Read-Only Pinned TLS
            </span>
          </div>
          {!compact && (
            <p className="text-xs text-slate-400 mt-1">
              Pinned-leaf SHA-256 attestation polling against remote <code className="text-cyan-300">:8443</code>{' '}
              Permafrost Glass Consoles. Zero destructive RPCs or S3/PBS secret keys cross into Fleet Central.
            </p>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadVaults()}
            className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setModalOpen(true)}
            className="px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Register Permafrost Vault
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="px-6 py-2.5 bg-amber-950/40 border-b border-amber-500/20 text-xs text-amber-300 flex items-center justify-between">
          <span>{errorMsg}</span>
          <button type="button" onClick={() => setErrorMsg(null)} className="text-amber-400 hover:text-white">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      <div className="p-6">
        {vaults.length === 0 ? (
          <div className="text-center py-6 space-y-2">
            <Database className="w-7 h-7 text-slate-600 mx-auto" />
            <div className="text-sm font-medium text-slate-300">
              No Spec 007 Permafrost Immutable Vaults registered yet
            </div>
            <p className="text-xs text-slate-500 max-w-xl mx-auto">
              Deploy <code className="text-slate-400">eluvixos-vault</code> on dedicated backup hardware, copy the
              read-only <code className="text-slate-400">attest</code> Bearer token and leaf SHA-256 TLS pin from its{' '}
              <code className="text-slate-400">:8443</code> Glass Console, and enroll it here for continuous WORM compliance attestation.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {vaults.map((v) => {
              const att = v.lastAttestation;
              const isHealthy = Boolean(att?.healthy);
              return (
                <div
                  key={v.id}
                  className="rounded-xl bg-slate-950/70 border border-slate-800 p-4 space-y-3 flex flex-col justify-between"
                >
                  <div className="space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-sm text-white">{v.name}</span>
                          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-400">
                            {v.siteId}
                          </span>
                        </div>
                        <a
                          href={v.endpointUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-xs font-mono text-cyan-400 hover:underline inline-flex items-center gap-1 mt-0.5"
                        >
                          {v.endpointUrl}
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      </div>

                      {att ? (
                        isHealthy ? (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-[11px] font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            COMPLIANCE WORM
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-rose-500/10 border border-rose-500/30 text-rose-300 text-[11px] font-semibold">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            ATTEST FAILED
                          </span>
                        )
                      ) : (
                        <span className="px-2.5 py-1 rounded-full bg-slate-800 text-slate-400 text-[11px] font-mono">
                          UNPOLLED
                        </span>
                      )}
                    </div>

                    {att?.error && (
                      <div className="p-2.5 rounded-lg bg-rose-950/50 border border-rose-500/30 text-xs font-mono text-rose-300 break-words">
                        {att.error}
                      </div>
                    )}

                    {att && !att.error && (
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 font-mono text-xs">
                        <div className="p-2 rounded bg-slate-900 border border-slate-800/80">
                          <div className="text-[10px] text-slate-500">WORM Retention</div>
                          <div className="text-amber-300 font-bold mt-0.5">
                            {att.retentionDays ?? 30}d &uarr;
                          </div>
                        </div>
                        <div className="p-2 rounded bg-slate-900 border border-slate-800/80">
                          <div className="text-[10px] text-slate-500">:8333 S3 Bucket</div>
                          <div className="text-emerald-400 font-semibold truncate mt-0.5">
                            {att.wormBucket || 'backups'}
                          </div>
                        </div>
                        <div className="p-2 rounded bg-slate-900 border border-slate-800/80">
                          <div className="text-[10px] text-slate-500">:8007 Native PBS</div>
                          <div className="text-cyan-300 font-semibold truncate mt-0.5">
                            {att.pbsEnabled ? att.pbsDatastore || 'enabled' : 'disabled'}
                          </div>
                        </div>
                        <div className="p-2 rounded bg-slate-900 border border-slate-800/80">
                          <div className="text-[10px] text-slate-500">ZFS Kernel Holds</div>
                          <div className="text-slate-200 font-semibold mt-0.5">
                            {att.zfsHoldCount ?? 0} held
                          </div>
                        </div>
                      </div>
                    )}

                    <div className="text-[11px] font-mono text-slate-500 space-y-0.5 pt-1">
                      <div className="truncate" title={v.tlsFingerprintSha256}>
                        TLS Pin: <span className="text-slate-400">{v.tlsFingerprintSha256.slice(0, 35)}&hellip;</span>
                      </div>
                      {att?.attestationSha256 && (
                        <div className="truncate" title={att.attestationSha256}>
                          Attest SHA-256: <span className="text-cyan-400/90">{att.attestationSha256.slice(0, 24)}&hellip;</span>
                          {' '}&bull; Day-0: {att.day0Sealed ? 'SEALED' : 'UNSEALED'}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 text-xs">
                    <span className="text-[11px] text-slate-500">
                      {v.lastPolledAt
                        ? `Polled ${new Date(v.lastPolledAt).toLocaleTimeString()}`
                        : `Token ${v.tokenHint}`}
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={pollingId === v.id}
                        onClick={() => void handlePoll(v.id)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 font-medium inline-flex items-center gap-1 disabled:opacity-50 cursor-pointer"
                      >
                        <RefreshCw className={`w-3 h-3 ${pollingId === v.id ? 'animate-spin' : ''}`} />
                        Verify Now
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDelete(v.id, v.name)}
                        className="p-1 rounded bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 cursor-pointer"
                        title="Unregister target"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <form
            onSubmit={handleRegister}
            className="w-full max-w-lg rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <h3 className="text-base font-bold text-white">
                  Register Permafrost Immutable Vault (:8443)
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-1">Vault Display Name</label>
                <input
                  type="text"
                  required
                  placeholder="Austin DC1 Permafrost 01"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-1">Fleet Site ID</label>
                <input
                  type="text"
                  required
                  placeholder="default"
                  value={siteId}
                  onChange={(e) => setSiteId(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 mb-1">
                Permafrost Glass Console HTTPS Endpoint (:8443)
              </label>
              <input
                type="url"
                required
                placeholder="https://10.80.0.250:8443"
                value={endpointUrl}
                onChange={(e) => setEndpointUrl(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 mb-1">
                Pinned Leaf Certificate SHA-256 Fingerprint
              </label>
              <input
                type="text"
                required
                placeholder="06:61:08:CD:CB:37:68:66:..."
                value={tlsFingerprint}
                onChange={(e) => setTlsFingerprint(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-cyan-300 font-mono"
              />
              <p className="text-[11px] text-slate-500 mt-1">
                Verified via constant-time SHA-256 comparison on <code className="text-slate-400">secureConnect</code>{' '}
                before any <code className="text-slate-400">Authorization</code> header is transmitted.
              </p>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 mb-1">
                Read-Only Attestation Bearer Token (<code className="text-cyan-300">attest</code> scope)
              </label>
              <input
                type="password"
                required
                minLength={16}
                placeholder="Paste VAULT_UI_ATTEST_TOKEN from /etc/eluvixos/vault-ui.env"
                value={attestToken}
                onChange={(e) => setAttestToken(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white font-mono"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-xs font-semibold"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-bold disabled:opacity-50 cursor-pointer"
              >
                {submitting ? 'Pinning & Verifying...' : 'Register & Verify Attestation'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
