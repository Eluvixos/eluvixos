'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Download,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  getQuickCertsStatusAction,
  mintQuickCertAction,
  rotateQuickCertsRootAction,
  type QuickCertsMintResultSnapshot,
  type QuickCertsStatusSnapshot,
} from '@/server/agent';

// mkcert quick-certs console surface (capability program slice
// 1.11). The security framing copy is part of the slice: this root
// is name-unconstrained, has no revocation, and is not a production
// CA. Minting is admin-only; leaf keys are shown once and never
// retained by the daemon.

const TRUST_INSTRUCTIONS: Array<{ os: string; steps: string }> = [
  {
    os: 'Windows',
    steps:
      'Double-click axonwall-quick-certs-rootCA.pem (rename to .crt if needed), choose Install Certificate → Local Machine → Place all certificates in: Trusted Root Certification Authorities.',
  },
  {
    os: 'macOS',
    steps:
      'Open the downloaded root in Keychain Access (System keychain), double-click it, expand Trust, and set When using this certificate to Always Trust.',
  },
  {
    os: 'Linux (Debian/Ubuntu)',
    steps:
      'sudo cp axonwall-quick-certs-rootCA.pem /usr/local/share/ca-certificates/axonwall-quick-certs.crt && sudo update-ca-certificates',
  },
  {
    os: 'Firefox',
    steps:
      'Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import the root and trust it to identify websites. (Firefox uses its own store unless enterprise roots are enabled.)',
  },
  {
    os: 'Chrome',
    steps:
      'Chrome uses the OS trust store on Windows/macOS; on Linux it may use NSS: certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n axonwall-quick-certs -i axonwall-quick-certs-rootCA.pem',
  },
  {
    os: 'iOS',
    steps:
      'AirDrop or download the root, install the profile in Settings → General → VPN & Device Management, then enable full trust in Settings → General → About → Certificate Trust Settings.',
  },
  {
    os: 'Android',
    steps:
      'Settings → Security → Encryption & credentials → Install a certificate → CA certificate, then pick the downloaded root. Note: apps may not trust user-installed CAs.',
  },
];

export default function QuickCertsPage() {
  const [status, setStatus] = useState<QuickCertsStatusSnapshot | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [namesInput, setNamesInput] = useState('');
  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [mintResult, setMintResult] = useState<QuickCertsMintResultSnapshot | null>(null);
  const [rotating, setRotating] = useState(false);

  const load = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      setStatus(await getQuickCertsStatusAction());
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load quick-certs status.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleMint = async () => {
    const names = namesInput
      .split(/[\s,]+/)
      .map((n) => n.trim())
      .filter(Boolean);
    if (names.length === 0) {
      setMintError('Enter at least one hostname, wildcard, or private IP.');
      return;
    }
    setMinting(true);
    setMintError(null);
    setMintResult(null);
    try {
      const result = await mintQuickCertAction(names);
      setMintResult(result);
      await load();
    } catch (err) {
      setMintError(err instanceof Error ? err.message : 'Mint failed.');
    } finally {
      setMinting(false);
    }
  };

  const handleRotate = async () => {
    if (
      !window.confirm(
        'Rotate the quick-certs root? The old root key is destroyed, every client must install and trust the new root, and existing certificates keep working only until they expire. There is no revocation.',
      )
    ) {
      return;
    }
    setRotating(true);
    try {
      setStatus(await rotateQuickCertsRootAction());
      setMintResult(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Rotation failed.');
    } finally {
      setRotating(false);
    }
  };

  const downloadText = (filename: string, text: string) => {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/x-pem-file' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="p-6 lg:p-8 max-w-7xl mx-auto space-y-6">
      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-4 min-w-0">
          <div className="w-11 h-11 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div className="space-y-1.5 min-w-0">
            <h1 className="text-xl font-bold text-white">Quick Certificates</h1>
            <p className="text-sm text-slate-400">
              Lab/internal TLS certificates from a daemon-custodied mkcert root.
              SAN policy defaults to your internal domain, home.arpa, and private
              IPs. This is not a production CA.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="px-3.5 py-2 rounded-xl text-xs font-semibold border bg-slate-900 border-slate-800 text-slate-300 hover:text-white flex items-center gap-2 shrink-0"
        >
          {isLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
          Refresh
        </button>
      </div>

      <div className="p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-200 space-y-2">
        <p className="flex items-start gap-3 font-semibold">
          <ShieldAlert className="w-5 h-5 shrink-0" />
          Read this before trusting the root anywhere.
        </p>
        <ul className="list-disc pl-9 space-y-1 text-amber-100/90">
          <li>
            The mkcert root is <strong>name-unconstrained</strong>: whoever holds
            its key can mint certificates for <em>any</em> name, trusted by every
            client that installed this root. The key never leaves the appliance
            and is excluded from backups, but treat root custody as total
            client-trust custody.
          </li>
          <li>
            There is <strong>no revocation</strong> (no CRL/OCSP) and leaves are
            long-lived (~2 years 3 months). Rotation means a new root and every
            client re-trusting it.
          </li>
          <li>
            mkcert <strong>cannot sign a FreeIPA external CA</strong> (leaf-only
            issuance, root pathlen 0). For production internal PKI use ACME,
            Dogtag in super mode, or evaluate step-ca.
          </li>
          <li>
            Which CA signed what: the local LDAPS CA is appliance-internal
            service trust, Dogtag is enterprise identity PKI, and this mkcert
            root is operator quick certs only. They are deliberately separate.
          </li>
        </ul>
      </div>

      {loadError && (
        <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/30 text-sm text-red-300 flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
          <h2 className="text-sm font-bold text-white">Root CA</h2>
          <p className="text-sm text-slate-400">
            {status?.rootExists
              ? `Root generated${status.rootExpiresAt ? `, expires ${status.rootExpiresAt}` : ''}. Download it and install trust on each client explicitly — nothing installs trust automatically.`
              : 'No root yet. It is generated lazily on first download or mint, never at install time.'}
          </p>
          {status && status.expiringSoon > 0 && (
            <p className="text-sm text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              {status.expiringSoon} issued certificate(s) expire within 30 days. There
              is no auto-renewal: re-mint and redeploy.
            </p>
          )}
          <div className="flex flex-wrap gap-3">
            <a
              href="/api/v1/system/quick-certs/root-ca"
              className="px-3.5 py-2 rounded-xl text-xs font-semibold border bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:text-emerald-200 flex items-center gap-2"
            >
              <Download className="w-3.5 h-3.5" /> Download root CA certificate
            </a>
            <button
              type="button"
              disabled={rotating || !status?.rootExists}
              onClick={() => void handleRotate()}
              className="px-3.5 py-2 rounded-xl text-xs font-semibold border bg-slate-900 border-slate-800 text-slate-300 hover:text-white flex items-center gap-2 disabled:opacity-50"
            >
              {rotating ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RotateCcw className="w-3.5 h-3.5" />}
              Rotate root
            </button>
          </div>
          <div className="space-y-2 pt-2">
            <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Trust installation
            </h3>
            {TRUST_INSTRUCTIONS.map((entry) => (
              <details key={entry.os} className="text-sm text-slate-400">
                <summary className="cursor-pointer text-slate-200 font-semibold">{entry.os}</summary>
                <p className="pt-1 pl-4">{entry.steps}</p>
              </details>
            ))}
          </div>
        </div>

        <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
          <h2 className="text-sm font-bold text-white">Mint a certificate</h2>
          <p className="text-sm text-slate-400">
            Hostnames, wildcards, or private IPs, separated by spaces or commas.
            The private key is shown once and is not retained by the daemon.
          </p>
          <textarea
            value={namesInput}
            onChange={(e) => setNamesInput(e.target.value)}
            placeholder="nas.home.arpa 192.168.1.10"
            rows={3}
            className="w-full rounded-xl bg-slate-950 border border-slate-800 text-sm text-slate-100 p-3 font-mono"
          />
          {mintError && <p className="text-sm text-red-300">{mintError}</p>}
          <button
            type="button"
            disabled={minting}
            onClick={() => void handleMint()}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold border bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:text-emerald-200 flex items-center gap-2 disabled:opacity-50"
          >
            {minting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
            Mint certificate
          </button>
          {mintResult && (
            <div className="space-y-3">
              {(mintResult.warnings ?? []).map((warning) => (
                <p key={warning} className="text-sm text-amber-200 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" /> {warning}
                </p>
              ))}
              <p className="text-sm text-slate-300">
                Issued for {mintResult.names.join(', ')} · serial {mintResult.serial} ·
                expires {mintResult.expiresAt}. Save the key now; it will not be shown
                again.
              </p>
              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={() => downloadText('quick-cert.pem', mintResult.certPem)}
                  className="px-3.5 py-2 rounded-xl text-xs font-semibold border bg-slate-900 border-slate-800 text-slate-300 hover:text-white flex items-center gap-2"
                >
                  <Download className="w-3.5 h-3.5" /> Certificate
                </button>
                <button
                  type="button"
                  onClick={() => downloadText('quick-cert-key.pem', mintResult.keyPem)}
                  className="px-3.5 py-2 rounded-xl text-xs font-semibold border bg-slate-900 border-slate-800 text-slate-300 hover:text-white flex items-center gap-2"
                >
                  <Download className="w-3.5 h-3.5" /> Private key (once)
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
        <h2 className="text-sm font-bold text-white">Issued certificates (audit registry)</h2>
        {!status || status.issued.length === 0 ? (
          <p className="text-sm text-slate-400">Nothing minted yet.</p>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-slate-500 border-b border-slate-800">
                <th className="py-2 pr-4 font-semibold">Names</th>
                <th className="py-2 pr-4 font-semibold">Serial</th>
                <th className="py-2 pr-4 font-semibold">Requester</th>
                <th className="py-2 pr-4 font-semibold">Issued</th>
                <th className="py-2 font-semibold">Expires</th>
              </tr>
            </thead>
            <tbody>
              {status.issued.map((entry) => (
                <tr key={`${entry.serial}-${entry.issuedAt}`} className="border-b border-slate-800/60">
                  <td className="py-2 pr-4 font-mono text-slate-200">{entry.names.join(', ')}</td>
                  <td className="py-2 pr-4 font-mono text-slate-400">{entry.serial}</td>
                  <td className="py-2 pr-4 text-slate-300">{entry.requester}</td>
                  <td className="py-2 pr-4 text-slate-400">{entry.issuedAt}</td>
                  <td className="py-2 text-slate-400">{entry.expiresAt}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
