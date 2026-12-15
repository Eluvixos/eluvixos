'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  KeyRound,
  ShieldCheck,
  Link2,
  EyeOff,
  Save,
  Copy,
  Check,
  Trash2,
  Plus,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Layers,
} from 'lucide-react';

interface KnockStep {
  port: number;
  proto: 'tcp' | 'udp';
}

interface PolicyState {
  minLength: number;
  maxFailures: number;
  lockoutDurationSeconds: number;
  historyCount: number;
  maxAgeDays: number;
  minAgeHours: number;
  requireUppercase: boolean;
  requireLowercase: boolean;
  requireDigit: boolean;
  requireSymbol: boolean;
  forceResetOnAdminChange: boolean;
  resetLinkTtlMinutes: number;
  decknexusResetLinksEnabled: boolean;
  syncKeycloakPolicy: boolean;
  syncAutheliaPolicy: boolean;
  syncPamPwquality: boolean;
}

interface ProviderStatus {
  id: string;
  name: string;
  enabled: boolean;
  syncActive: boolean;
  mode: string;
  capabilities: Record<string, boolean>;
  summary: string;
}

interface CompiledBundle {
  policy: PolicyState;
  providers: ProviderStatus[];
  openldapPpolicyLdif: string;
  freeipaPwpolicyLdif: string;
  freeipaCliArgs: string[];
  keycloakRealmPolicy: {
    passwordPolicyExpression: string;
    bruteForceProtected: boolean;
    failureFactor: number;
    waitIncrementSeconds: number;
    maxFailureWaitSeconds: number;
    adminResetRequiredAction: string;
    ldapFederation: Record<string, unknown>;
  };
  autheliaConfigYaml: string;
  pamPwqualityConf: string;
  pamFaillockConf: string;
}

interface ResetTokenSummary {
  id: string;
  username: string;
  createdBy: string;
  createdAt: number;
  expiresAt: number;
}

export default function PasswordPolicyPage() {
  const [tab, setTab] = useState<'policy' | 'providers' | 'reset-links' | 'port-knock'>('policy');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const [policy, setPolicy] = useState<PolicyState>({
    minLength: 12,
    maxFailures: 5,
    lockoutDurationSeconds: 900,
    historyCount: 5,
    maxAgeDays: 0,
    minAgeHours: 0,
    requireUppercase: true,
    requireLowercase: true,
    requireDigit: true,
    requireSymbol: false,
    forceResetOnAdminChange: true,
    resetLinkTtlMinutes: 30,
    decknexusResetLinksEnabled: true,
    syncKeycloakPolicy: true,
    syncAutheliaPolicy: true,
    syncPamPwquality: true,
  });
  const [disableRootSsh, setDisableRootSsh] = useState(true);
  const [compiled, setCompiled] = useState<CompiledBundle | null>(null);

  const [dnEnabled, setDnEnabled] = useState(false);
  const [dnDomain, setDnDomain] = useState('portal.axonwall.local');
  const [dnExposeWan, setDnExposeWan] = useState(false);
  const [knockEnabled, setKnockEnabled] = useState(false);
  const [knockSeq, setKnockSeq] = useState<KnockStep[]>([
    { port: 17411, proto: 'tcp' },
    { port: 28933, proto: 'udp' },
    { port: 41209, proto: 'tcp' },
  ]);
  const [knockStageTimeout, setKnockStageTimeout] = useState(15);
  const [knockOpenDuration, setKnockOpenDuration] = useState(3600);
  const [knockBypassText, setKnockBypassText] = useState('');
  const [knockPreview, setKnockPreview] = useState<{ sets: string[]; rules: string[] }>({ sets: [], rules: [] });

  const [users, setUsers] = useState<Array<{ username: string; role?: string; mustChangePassword?: boolean }>>([]);
  const [selectedUser, setSelectedUser] = useState('');
  const [linkTtl, setLinkTtl] = useState(30);
  const [linkChannel, setLinkChannel] = useState<'decknexus' | 'console'>('decknexus');
  const [generatedLink, setGeneratedLink] = useState<string | null>(null);
  const [activeLinks, setActiveLinks] = useState<ResetTokenSummary[]>([]);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [polRes, linksRes] = await Promise.all([
        fetch('/api/v1/security/password-policy'),
        fetch('/api/v1/security/password-policy/reset-links'),
      ]);
      if (polRes.ok) {
        const data = await polRes.json();
        if (data.policy) setPolicy(data.policy);
        if (typeof data.disableRootSshWhenAdminExists === 'boolean') {
          setDisableRootSsh(data.disableRootSshWhenAdminExists);
        }
        if (data.compiled) setCompiled(data.compiled);
        if (data.decknexus) {
          setDnEnabled(Boolean(data.decknexus.enabled));
          setDnDomain(data.decknexus.domain || 'portal.axonwall.local');
          setDnExposeWan(Boolean(data.decknexus.exposeWanHttps));
          const pk = data.decknexus.portKnock;
          if (pk) {
            setKnockEnabled(Boolean(pk.enabled));
            if (Array.isArray(pk.sequence) && pk.sequence.length >= 2) {
              setKnockSeq(pk.sequence);
            }
            setKnockStageTimeout(pk.stageTimeoutSeconds ?? 15);
            setKnockOpenDuration(pk.openDurationSeconds ?? 3600);
            setKnockBypassText((pk.allowCidrsBypass ?? []).join(', '));
          }
        }
        if (data.portKnockPreview) setKnockPreview(data.portKnockPreview);
        if (Array.isArray(data.users)) {
          setUsers(data.users);
          if (data.users.length > 0) {
            setSelectedUser((prev) => prev || data.users[0].username);
          }
        }
        setLinkTtl(data.policy?.resetLinkTtlMinutes ?? 30);
      }
      if (linksRes.ok) {
        const lData = await linksRes.json();
        if (Array.isArray(lData.tokens)) setActiveLinks(lData.tokens);
      }
    } catch {
      setMessage({ kind: 'err', text: 'Failed to load password policy state.' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  function copyText(key: string, text: string) {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  }

  async function saveSettings() {
    setSaving(true);
    setMessage(null);
    try {
      const bypassCidrs = knockBypassText
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const res = await fetch('/api/v1/security/password-policy', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          policy,
          disableRootSshWhenAdminExists: disableRootSsh,
          decknexus: {
            enabled: dnEnabled,
            domain: dnDomain,
            exposeWanHttps: dnExposeWan,
            portKnock: {
              enabled: knockEnabled,
              sequence: knockSeq,
              stageTimeoutSeconds: knockStageTimeout,
              openDurationSeconds: knockOpenDuration,
              allowCidrsBypass: bypassCidrs,
            },
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setMessage({ kind: 'err', text: data.error || 'Failed to save configuration.' });
      } else {
        if (data.compiled) setCompiled(data.compiled);
        if (data.portKnockPreview) setKnockPreview(data.portKnockPreview);
        setMessage({
          kind: 'ok',
          text: `${data.message || 'Saved policy'}${data.directorySync?.synced ? ' (OpenLDAP/FreeIPA policy synced)' : ''}`,
        });
      }
    } catch {
      setMessage({ kind: 'err', text: 'Network error saving policy.' });
    } finally {
      setSaving(false);
    }
  }

  async function generateResetLink() {
    if (!selectedUser) return;
    setMessage(null);
    setGeneratedLink(null);
    try {
      const res = await fetch('/api/v1/security/password-policy/reset-links', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: selectedUser,
          ttlMinutes: linkTtl,
          channel: linkChannel,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.resetUrl) {
        setMessage({ kind: 'err', text: data.error || 'Failed to generate reset link.' });
        return;
      }
      setGeneratedLink(data.resetUrl);
      setMessage({ kind: 'ok', text: `One-time reset link generated for ${selectedUser}.` });
      loadAll();
    } catch {
      setMessage({ kind: 'err', text: 'Network error generating reset link.' });
    }
  }

  async function revokeResetLink(id: string) {
    try {
      const res = await fetch(`/api/v1/security/password-policy/reset-links?id=${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setActiveLinks((prev) => prev.filter((t) => t.id !== id));
      }
    } catch {}
  }

  const knockBashOneLiner = knockSeq
    .map((s) =>
      s.proto === 'udp'
        ? `python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'k',('${dnDomain}',${s.port}))"`
        : `timeout 0.5 bash -c "</dev/tcp/${dnDomain}/${s.port}" 2>/dev/null || true`,
    )
    .join(' ; sleep 0.3 ; ');

  const knockCliCmd = `knock -d 200 ${dnDomain} ${knockSeq.map((s) => `${s.port}:${s.proto}`).join(' ')}`;

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <KeyRound className="w-6 h-6 text-cyan-400" />
            Password Policy &amp; Stealth Portal Reset
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Unified credential enforcement across Axonwall, OpenLDAP, FreeIPA, Keycloak, Authelia, PAM, and DeckNexus
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadAll}
            disabled={loading}
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs font-medium text-slate-200"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={saveSettings}
            disabled={saving}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white"
          >
            <Save className="w-3.5 h-3.5" />
            {saving ? 'Applying...' : 'Save & Sync All Providers'}
          </button>
        </div>
      </div>

      {message && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${
            message.kind === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
          }`}
        >
          {message.kind === 'ok' ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
          <span>{message.text}</span>
        </div>
      )}

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'policy', label: 'Unified Password Policy', icon: ShieldCheck },
          { id: 'providers', label: 'Auth Providers & Configs', icon: Layers },
          { id: 'reset-links', label: 'One-Time DeckNexus Links', icon: Link2 },
          { id: 'port-knock', label: 'DeckNexus Port-Knock Stealth', icon: EyeOff },
        ].map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id as typeof tab)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors ${
                active
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                  : 'bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="w-4 h-4" />
              {item.label}
            </button>
          );
        })}
      </div>

      {tab === 'policy' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Complexity, History &amp; Lockout</h2>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-slate-400">Minimum Length (8–128)</span>
                <input
                  type="number"
                  min={8}
                  max={128}
                  value={policy.minLength}
                  onChange={(e) => setPolicy((p) => ({ ...p, minLength: Number(e.target.value) || 12 }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Password History Count</span>
                <input
                  type="number"
                  min={0}
                  max={24}
                  value={policy.historyCount}
                  onChange={(e) => setPolicy((p) => ({ ...p, historyCount: Number(e.target.value) || 0 }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Max Failed Logins</span>
                <input
                  type="number"
                  min={0}
                  max={50}
                  value={policy.maxFailures}
                  onChange={(e) => setPolicy((p) => ({ ...p, maxFailures: Number(e.target.value) || 0 }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Lockout Duration (sec)</span>
                <input
                  type="number"
                  min={60}
                  max={86400}
                  value={policy.lockoutDurationSeconds}
                  onChange={(e) => setPolicy((p) => ({ ...p, lockoutDurationSeconds: Number(e.target.value) || 900 }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Max Age (days, 0=never)</span>
                <input
                  type="number"
                  min={0}
                  max={3650}
                  value={policy.maxAgeDays}
                  onChange={(e) => setPolicy((p) => ({ ...p, maxAgeDays: Number(e.target.value) || 0 }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Min Age (hours)</span>
                <input
                  type="number"
                  min={0}
                  max={720}
                  value={policy.minAgeHours}
                  onChange={(e) => setPolicy((p) => ({ ...p, minAgeHours: Number(e.target.value) || 0 }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
            </div>

            <div className="grid grid-cols-2 gap-2 pt-2 text-xs">
              {[
                { key: 'requireUppercase', label: 'Require Uppercase (A-Z)' },
                { key: 'requireLowercase', label: 'Require Lowercase (a-z)' },
                { key: 'requireDigit', label: 'Require Digit (0-9)' },
                { key: 'requireSymbol', label: 'Require Symbol (!@#...)' },
              ].map((item) => (
                <label key={item.key} className="flex items-center gap-2 p-2 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(policy[item.key as keyof PolicyState])}
                    onChange={(e) => setPolicy((p) => ({ ...p, [item.key]: e.target.checked }))}
                  />
                  <span className="text-slate-200">{item.label}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Reset &amp; Cross-Stack Propagation</h2>
            <div className="space-y-2.5 text-xs">
              <label className="flex items-start gap-2.5 p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 cursor-pointer">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={policy.forceResetOnAdminChange}
                  onChange={(e) => setPolicy((p) => ({ ...p, forceResetOnAdminChange: e.target.checked }))}
                />
                <div>
                  <div className="font-semibold text-amber-200">
                    Force password reset on next login after admin change (Default ON)
                  </div>
                  <div className="text-amber-200/75 mt-0.5">
                    Sets OpenLDAP <code className="font-mono">pwdReset: TRUE</code>, FreeIPA password-expiry, and Keycloak{' '}
                    <code className="font-mono">UPDATE_PASSWORD</code> whenever an administrator resets a user&apos;s password.
                  </div>
                </div>
              </label>

              <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <span className="text-slate-200">Disable root SSH login when a directory admin exists</span>
                <input
                  type="checkbox"
                  checked={disableRootSsh}
                  onChange={(e) => setDisableRootSsh(e.target.checked)}
                />
              </label>
              <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <span className="text-slate-200">Enable one-time DeckNexus password reset links</span>
                <input
                  type="checkbox"
                  checked={policy.decknexusResetLinksEnabled}
                  onChange={(e) => setPolicy((p) => ({ ...p, decknexusResetLinksEnabled: e.target.checked }))}
                />
              </label>
              <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <span className="text-slate-200">Sync Realm policy to Keycloak &amp; LDAP Federation</span>
                <input
                  type="checkbox"
                  checked={policy.syncKeycloakPolicy}
                  onChange={(e) => setPolicy((p) => ({ ...p, syncKeycloakPolicy: e.target.checked }))}
                />
              </label>
              <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <span className="text-slate-200">Sync standard &amp; regulation policy to Authelia</span>
                <input
                  type="checkbox"
                  checked={policy.syncAutheliaPolicy}
                  onChange={(e) => setPolicy((p) => ({ ...p, syncAutheliaPolicy: e.target.checked }))}
                />
              </label>
              <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <span className="text-slate-200">Sync Linux PAM pwquality &amp; faillock</span>
                <input
                  type="checkbox"
                  checked={policy.syncPamPwquality}
                  onChange={(e) => setPolicy((p) => ({ ...p, syncPamPwquality: e.target.checked }))}
                />
              </label>
              <label className="block space-y-1 pt-1">
                <span className="text-slate-400">Default One-Time Reset Link TTL (minutes)</span>
                <input
                  type="number"
                  min={5}
                  max={1440}
                  value={policy.resetLinkTtlMinutes}
                  onChange={(e) => setPolicy((p) => ({ ...p, resetLinkTtlMinutes: Number(e.target.value) || 30 }))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
            </div>
          </div>
        </div>
      )}

      {tab === 'providers' && compiled && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {compiled.providers.map((prov) => (
              <div key={prov.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-white">{prov.name}</span>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                      prov.enabled ? 'bg-emerald-500/15 text-emerald-300' : 'bg-slate-800 text-slate-400'
                    }`}
                  >
                    {prov.enabled ? 'Active' : 'Standby'}
                  </span>
                </div>
                <div className="text-[11px] text-cyan-300/90 font-mono">{prov.mode}</div>
                <p className="text-xs text-slate-400 leading-relaxed">{prov.summary}</p>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {[
              { key: 'openldap', title: 'OpenLDAP ppolicy LDIF', code: compiled.openldapPpolicyLdif },
              { key: 'freeipa', title: 'FreeIPA krbPwdPolicy LDIF', code: compiled.freeipaPwpolicyLdif },
              {
                key: 'keycloak',
                title: 'Keycloak Realm Password Policy & LDAP Federation JSON',
                code: JSON.stringify(compiled.keycloakRealmPolicy, null, 2),
              },
              { key: 'authelia', title: 'Authelia configuration.yml Snippet', code: compiled.autheliaConfigYaml },
              {
                key: 'pam',
                title: 'Linux PAM (/etc/security/pwquality.conf & faillock.conf)',
                code: `${compiled.pamPwqualityConf}\n\n${compiled.pamFaillockConf}`,
              },
            ].map((block) => (
              <div key={block.key} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-white">{block.title}</span>
                  <button
                    type="button"
                    onClick={() => copyText(block.key, block.code)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] text-slate-200"
                  >
                    {copiedKey === block.key ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    Copy
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-56">
                  {block.code}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'reset-links' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Mint One-Time Password Reset Link</h2>
            <p className="text-xs text-slate-400">
              Links carry a single-use cryptographic token stored as SHA-256 on <code className="font-mono">axonwalld</code>,
              valid only once before expiry, and enforce your active password policy on redemption.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-slate-400">Target User</span>
                <select
                  value={selectedUser}
                  onChange={(e) => setSelectedUser(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white"
                >
                  {users.length === 0 ? (
                    <option value="">No users loaded</option>
                  ) : (
                    users.map((u) => (
                      <option key={u.username} value={u.username}>
                        {u.username} {u.mustChangePassword ? '(reset pending)' : ''}
                      </option>
                    ))
                  )}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Expires In (minutes)</span>
                <input
                  type="number"
                  min={5}
                  max={1440}
                  value={linkTtl}
                  onChange={(e) => setLinkTtl(Number(e.target.value) || 30)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Link Portal Origin</span>
                <select
                  value={linkChannel}
                  onChange={(e) => setLinkChannel(e.target.value as 'decknexus' | 'console')}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white"
                >
                  <option value="decknexus">DeckNexus ({dnDomain})</option>
                  <option value="console">Axonwall Console</option>
                </select>
              </label>
            </div>
            <button
              type="button"
              onClick={generateResetLink}
              disabled={!selectedUser}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white"
            >
              <Link2 className="w-3.5 h-3.5" />
              Generate One-Time Reset Link
            </button>

            {generatedLink && (
              <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 space-y-2">
                <div className="text-xs font-semibold text-emerald-300">
                  Copy and send privately (shown once — only the SHA-256 hash is persisted):
                </div>
                <div className="flex items-center gap-2">
                  <input
                    readOnly
                    value={generatedLink}
                    className="flex-1 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-emerald-200"
                  />
                  <button
                    type="button"
                    onClick={() => copyText('reset-url', generatedLink)}
                    className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white inline-flex items-center gap-1"
                  >
                    {copiedKey === 'reset-url' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    Copy
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Active Unredeemed Links ({activeLinks.length})</h2>
            {activeLinks.length === 0 ? (
              <p className="text-xs text-slate-400">No active password reset links.</p>
            ) : (
              <div className="space-y-2">
                {activeLinks.map((lnk) => (
                  <div
                    key={lnk.id}
                    className="flex items-center justify-between p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs"
                  >
                    <div>
                      <div className="font-semibold text-white">{lnk.username}</div>
                      <div className="text-slate-400 font-mono text-[11px]">
                        {lnk.id} · expires {new Date(lnk.expiresAt * 1000).toLocaleString()}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => revokeResetLink(lnk.id)}
                      className="p-1.5 rounded bg-rose-500/10 hover:bg-rose-500/20 text-rose-300"
                      title="Revoke token"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'port-knock' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">DeckNexus WAN Port-Knock Stealth</h2>
            <div className="space-y-2 text-xs">
              <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <span className="text-slate-200">DeckNexus Enabled</span>
                <input type="checkbox" checked={dnEnabled} onChange={(e) => setDnEnabled(e.target.checked)} />
              </label>
              <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <span className="text-slate-200">Expose DeckNexus HTTPS (443) on WAN</span>
                <input type="checkbox" checked={dnExposeWan} onChange={(e) => setDnExposeWan(e.target.checked)} />
              </label>
              <label className="flex items-center justify-between p-2.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 cursor-pointer">
                <div>
                  <div className="font-semibold text-cyan-200">Require Stateful Port-Knock to Reveal TCP/443</div>
                  <div className="text-cyan-200/75 text-[11px]">
                    Drops WAN port 443 for everyone else (and drops knock packets silently so scanners see zero open ports).
                  </div>
                </div>
                <input type="checkbox" checked={knockEnabled} onChange={(e) => setKnockEnabled(e.target.checked)} />
              </label>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-slate-400">DeckNexus Domain</span>
                <input
                  value={dnDomain}
                  onChange={(e) => setDnDomain(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Stage Timeout (sec)</span>
                <input
                  type="number"
                  min={3}
                  max={60}
                  value={knockStageTimeout}
                  onChange={(e) => setKnockStageTimeout(Number(e.target.value) || 15)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Unlock Duration (sec)</span>
                <input
                  type="number"
                  min={60}
                  max={86400}
                  value={knockOpenDuration}
                  onChange={(e) => setKnockOpenDuration(Number(e.target.value) || 3600)}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-400">Static Bypass CIDRs (comma-separated)</span>
                <input
                  value={knockBypassText}
                  onChange={(e) => setKnockBypassText(e.target.value)}
                  placeholder="203.0.113.5/32, 198.51.100.0/24"
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </label>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-300">Knock Sequence (2–5 ports)</span>
                {knockSeq.length < 5 && (
                  <button
                    type="button"
                    onClick={() => setKnockSeq((prev) => [...prev, { port: 35000 + prev.length * 111, proto: 'tcp' }])}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                  >
                    <Plus className="w-3 h-3" /> Add Step
                  </button>
                )}
              </div>
              {knockSeq.map((step, idx) => (
                <div key={idx} className="flex items-center gap-2 text-xs">
                  <span className="w-16 text-slate-400 font-mono">Stage {idx + 1}</span>
                  <input
                    type="number"
                    min={1024}
                    max={65535}
                    value={step.port}
                    onChange={(e) => {
                      const val = Number(e.target.value) || 17411;
                      setKnockSeq((prev) => prev.map((s, i) => (i === idx ? { ...s, port: val } : s)));
                    }}
                    className="w-28 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white font-mono"
                  />
                  <select
                    value={step.proto}
                    onChange={(e) => {
                      const proto = e.target.value === 'udp' ? 'udp' : 'tcp';
                      setKnockSeq((prev) => prev.map((s, i) => (i === idx ? { ...s, proto } : s)));
                    }}
                    className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                  {knockSeq.length > 2 && (
                    <button
                      type="button"
                      onClick={() => setKnockSeq((prev) => prev.filter((_, i) => i !== idx))}
                      className="p-1.5 rounded bg-rose-500/10 hover:bg-rose-500/20 text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Compiled nftables Rules &amp; Client Knock Commands</h2>
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Compiled <code className="font-mono">table inet axonwall</code> Rules</span>
              </div>
              <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200 overflow-x-auto max-h-56">
                {knockPreview.sets.length === 0 && knockPreview.rules.length === 0
                  ? '# DeckNexus WAN exposure is disabled (or plugin disabled).'
                  : [...knockPreview.sets, '', ...knockPreview.rules].join('\n')}
              </pre>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">With <code className="font-mono">knockd</code> client:</span>
                <button
                  type="button"
                  onClick={() => copyText('knock-cli', knockCliCmd)}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                >
                  {copiedKey === 'knock-cli' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  Copy
                </button>
              </div>
              <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto">
                {knockCliCmd}
              </pre>

              <div className="flex items-center justify-between pt-1">
                <span className="text-slate-400">Pure bash / Python client one-liner:</span>
                <button
                  type="button"
                  onClick={() => copyText('knock-bash', knockBashOneLiner)}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                >
                  {copiedKey === 'knock-bash' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  Copy
                </button>
              </div>
              <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto">
                {knockBashOneLiner}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
