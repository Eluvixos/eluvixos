'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import { KeyRound, Plus, Trash2, Copy, Check, FileText, Save, CheckCircle2, ShieldCheck, AlertCircle, Upload, Network, Eye, EyeOff } from 'lucide-react';
import { compileWireGuard, compileWireGuardInstance, parseWireGuardConf } from '@axonwall/lib/compile/wireguard';
import { isPluginEnabled } from '@axonwall/lib/plugins';
import { getCurrentDesiredState } from '@/server/agent';
import { getWireGuardServerPublicKey } from '@/server/wg';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import { mergeWireGuardPeers } from '@/lib/state-preservation';
import {
  buildWireGuardClientProfile,
  hasControlOrNewline,
  isValidCidr,
} from '@/lib/shell-quote';
import type { DesiredState, WireGuardInstance } from '@axonwall/lib/schemas';

export default function WireGuardPage() {
  const { applyState } = useDesiredStateApply();
  const [fullState, setFullState] = useState<DesiredState | null>(null);
  const [copied, setCopied] = useState(false);
  const [selectedClientConf, setSelectedClientConf] = useState<string | null>(null);
  const [clientConfError, setClientConfError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [serverConfig, setServerConfig] = useState({
    enabled: false,
    address: '10.50.0.1/24',
    listenPort: 51820,
    publicKey: '',
    privateKey: '',
    peers: [] as Array<{
      id?: string;
      name: string;
      publicKey: string;
      presharedKey?: string;
      allowedIps: string[];
      endpoint?: string;
      persistentKeepalive: number;
      enabled: boolean;
    }>,
  });

  // New Peer Form
  const [peerName, setPeerName] = useState('');
  const [peerPubKey, setPeerPubKey] = useState('');
  const [peerAllowedIps, setPeerAllowedIps] = useState('10.50.0.2/32');
  const [peerEndpoint, setPeerEndpoint] = useState('');

  // Additional WireGuard Connections & .conf Import
  const [additionalInstances, setAdditionalInstances] = useState<WireGuardInstance[]>([]);
  const [importName, setImportName] = useState('wg1');
  const [importDesc, setImportDesc] = useState('');
  const [importRaw, setImportRaw] = useState('');
  const [importWarnings, setImportWarnings] = useState<string[]>([]);
  const [importError, setImportError] = useState<string | null>(null);
  const [previewInstanceName, setPreviewInstanceName] = useState<string | null>(null);

  const nextAvailableWgName = (instances: WireGuardInstance[]) => {
    const used = new Set(instances.map((i) => i.name));
    for (let n = 1; n <= 99; n++) {
      const candidate = `wg${n}`;
      if (!used.has(candidate)) return candidate;
    }
    return 'wg1';
  };

  useEffect(() => {
    getCurrentDesiredState()
      .then((state) => {
        setFullState(state);
        if (state.wireguard) {
          const loadedInstances = state.wireguard.additionalInstances ?? [];
          setServerConfig({
            enabled: state.wireguard.enabled,
            address: state.wireguard.address || '10.50.0.1/24',
            listenPort: state.wireguard.listenPort || 51820,
            publicKey: '',
            privateKey: state.wireguard.privateKey || '',
            peers: state.wireguard.peers || [],
          });
          setAdditionalInstances(loadedInstances);
          setImportName(nextAvailableWgName(loadedInstances));
        }
        // G3: derive the real server public key from the stored private key
        // server-side. An empty result means no server key is configured —
        // never display (or export) a placeholder as the server key.
        getWireGuardServerPublicKey()
          .then((derived) => {
            setServerConfig((prev) => ({ ...prev, publicKey: derived ?? '' }));
          })
          .catch(() => {});
      })
      .catch(() => {});
  }, []);

  const persistWireGuard = async (
    nextWg: typeof serverConfig,
    nextInstances: WireGuardInstance[] = additionalInstances,
  ) => {
    const prevFullState = fullState;
    const prevServerConfig = serverConfig;
    const prevInstances = additionalInstances;
    setServerConfig(nextWg);
    setAdditionalInstances(nextInstances);
    setSaving(true);
    setStatusMsg(null);
    try {
      const current = await getCurrentDesiredState();
      const mergedPeers = mergeWireGuardPeers(nextWg.peers, current.wireguard?.peers);
      const nextState: DesiredState = {
        ...current,
        wireguard: {
          ...(current.wireguard ?? {}),
          enabled: nextWg.enabled,
          address: nextWg.address,
          listenPort: Number(nextWg.listenPort) || 51820,
          // G9: the old code silently replaced a stored server private
          // key shorter than 32 chars with undefined on any save, so
          // the saved config lost its server key with no warning.
          // Preserve the loaded value verbatim; a short key now fails
          // schema validation loudly (save refused with an error)
          // instead of being silently dropped.
          privateKey: nextWg.privateKey || undefined,
          peers: mergedPeers,
          additionalInstances: nextInstances,
        },
      };
      setServerConfig({ ...nextWg, peers: mergedPeers });
      setAdditionalInstances(nextInstances);
      setFullState(nextState);
      const res = await applyState(nextState);
      setStatusMsg(res.message || 'Saved WireGuard configuration to /etc/axonwall/vpn.yaml');
    } catch (err: any) {
      setServerConfig(prevServerConfig);
      setAdditionalInstances(prevInstances);
      setFullState(prevFullState);
      setStatusMsg(`Error: ${err?.message || 'Failed to save WireGuard settings'}`);
    } finally {
      setSaving(false);
    }
  };

  const handleConfFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!importDesc.trim()) {
      setImportDesc(file.name.replace(/\.conf$/i, ''));
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setImportRaw(reader.result);
        setImportError(null);
      }
    };
    reader.readAsText(file);
  };

  const handleImportConf = async (e: React.FormEvent) => {
    e.preventDefault();
    setImportError(null);
    setImportWarnings([]);
    const trimmedName = importName.trim();
    if (!/^wg[1-9][0-9]?$/.test(trimmedName)) {
      setImportError('Interface name must be wg1–wg99 (wg0 is reserved for the primary server interface).');
      return;
    }
    if (additionalInstances.some((inst) => inst.name === trimmedName)) {
      setImportError(`Interface ${trimmedName} already exists. Choose another name or remove the existing connection first.`);
      return;
    }
    if (!importRaw.trim()) {
      setImportError('Paste a WireGuard .conf or upload a .conf file first.');
      return;
    }
    try {
      const usedPorts = new Set([serverConfig.listenPort, ...additionalInstances.map((i) => i.listenPort)]);
      let defaultPort = 51821;
      while (usedPorts.has(defaultPort) && defaultPort < 65535) defaultPort++;

      const { instance, warnings } = parseWireGuardConf(importRaw, {
        name: trimmedName,
        description: importDesc.trim() || undefined,
        defaultListenPort: defaultPort,
      });
      setImportWarnings(warnings);
      const nextInstances = [...additionalInstances, instance];
      await persistWireGuard(serverConfig, nextInstances);
      setImportRaw('');
      setImportDesc('');
      setImportName(nextAvailableWgName(nextInstances));
    } catch (err: any) {
      setImportError(err?.message || 'Failed to parse WireGuard .conf');
    }
  };

  const handleToggleInstance = async (name: string) => {
    const nextInstances = additionalInstances.map((inst) =>
      inst.name === name ? { ...inst, enabled: !inst.enabled } : inst,
    );
    await persistWireGuard(serverConfig, nextInstances);
  };

  const handleRemoveInstance = async (name: string) => {
    const nextInstances = additionalInstances.filter((inst) => inst.name !== name);
    if (previewInstanceName === name) setPreviewInstanceName(null);
    await persistWireGuard(serverConfig, nextInstances);
    setImportName(nextAvailableWgName(nextInstances));
  };

  const handleAddPeer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!peerName.trim() || !peerPubKey.trim()) return;
    // A WireGuard public key is 32 raw bytes = 44 base64 chars. Never pad or
    // otherwise mutate pasted key material: a short key is a typo, and the
    // padded key would belong to nobody.
    const key = peerPubKey.trim();
    let keyBytes: Buffer | null = null;
    try {
      keyBytes = Buffer.from(key, 'base64');
    } catch {
      keyBytes = null;
    }
    if (key.length !== 44 || !keyBytes || keyBytes.length !== 32 || keyBytes.toString('base64') !== key) {
      setStatusMsg(
        'Error: Invalid WireGuard public key — expected a 44-character base64 key (32 bytes). Peer not added.'
      );
      return;
    }
    const cleanPeerName = peerName.trim();
    if (!cleanPeerName || hasControlOrNewline(cleanPeerName)) {
      setStatusMsg('Error: Peer name cannot contain control characters or line breaks.');
      return;
    }
    if (serverConfig.peers.some((p) => p.name.toLowerCase() === cleanPeerName.toLowerCase())) {
      setStatusMsg(`Error: A WireGuard peer named '${cleanPeerName}' already exists.`);
      return;
    }
    if (serverConfig.peers.some((p) => p.publicKey === key)) {
      setStatusMsg('Error: A WireGuard peer with this public key already exists.');
      return;
    }
    const parsedAllowedIps = peerAllowedIps
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsedAllowedIps.length === 0 || parsedAllowedIps.some((cidr) => !isValidCidr(cidr))) {
      setStatusMsg('Error: Allowed IPs must be valid comma-separated CIDR blocks.');
      return;
    }
    const cleanEndpoint = peerEndpoint.trim();
    if (cleanEndpoint && hasControlOrNewline(cleanEndpoint)) {
      setStatusMsg('Error: Endpoint cannot contain control characters or line breaks.');
      return;
    }
    const nextWg = {
      ...serverConfig,
      enabled: true,
      peers: [
        ...serverConfig.peers,
        {
          name: cleanPeerName,
          publicKey: key,
          allowedIps: parsedAllowedIps,
          endpoint: cleanEndpoint || undefined,
          persistentKeepalive: 25,
          enabled: true,
        },
      ],
    };
    setPeerName('');
    setPeerPubKey('');
    setPeerEndpoint('');
    await persistWireGuard(nextWg);
  };

  const handleDeletePeer = async (name: string) => {
    const nextWg = {
      ...serverConfig,
      peers: serverConfig.peers.filter((p) => p.name !== name),
    };
    await persistWireGuard(nextWg);
  };

  compileWireGuard(serverConfig as any);

  function generateClientProfile(peerNameStr: string, allowedIp: string) {
    // G3: never emit a client conf with a placeholder server key — refuse
    // the export with an explanation instead of handing out a dead config.
    if (!serverConfig.publicKey) {
      setClientConfError('Cannot export client config: no WireGuard server public key is configured. Set a server private key first — the server public key is derived from it.');
      setSelectedClientConf(null);
      return;
    }
    const result = buildWireGuardClientProfile({
      peerName: peerNameStr,
      allowedIp,
      serverAddress: serverConfig.address,
      serverPublicKey: serverConfig.publicKey,
      listenPort: serverConfig.listenPort,
      systemHostname: (fullState as any)?.system?.hostname,
      systemDomain: (fullState as any)?.system?.domain,
    });
    if (!result.ok) {
      setClientConfError(result.error);
      setSelectedClientConf(null);
      return;
    }
    setStatusMsg(null);
    setClientConfError(null);
    setSelectedClientConf(result.conf);
  }

  function handleCopy() {
    if (!selectedClientConf) return;
    navigator.clipboard.writeText(selectedClientConf);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">WireGuard VPN</h1>
          <p className="text-sm text-slate-400 mt-1">
            In-kernel encrypted tunnels synced with <code className="text-emerald-400 font-mono">/etc/axonwall/vpn.yaml</code>.
          </p>
        </div>
        <button
          type="button"
          onClick={() => persistWireGuard(serverConfig)}
          disabled={saving}
          className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition cursor-pointer"
        >
          <Save className="w-3.5 h-3.5" />
          <span>{saving ? 'Saving YAML...' : 'Save to vpn.yaml'}</span>
        </button>
      </div>

      {statusMsg && (
        <div
          className={`p-3 rounded-lg text-xs flex items-center gap-2 ${
            statusMsg.startsWith('Error:')
              ? 'bg-red-500/10 border border-red-500/30 text-red-300'
              : 'bg-emerald-500/10 border border-emerald-500/30 text-emerald-300'
          }`}
        >
          {statusMsg.startsWith('Error:') ? (
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          ) : (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          )}
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Post-Quantum Rosenpass Hybrid Dual-KEM Status Banner */}
      <div className="bg-slate-900/90 border border-emerald-500/20 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shrink-0 mt-0.5">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold text-white">
                Post-Quantum Hybrid Dual-KEM (Rosenpass: Classic McEliece 460896 + ML-KEM-512)
              </span>
              <span
                className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                  fullState?.rosenpass?.enabled
                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                    : 'bg-slate-800 text-slate-400 border-slate-700'
                }`}
              >
                {fullState?.rosenpass?.enabled ? 'ACTIVE (120s OSKK ROTATION)' : 'CLASSICAL ECDH ONLY'}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              {fullState?.rosenpass?.enabled
                ? `Fail-closed PostUp boot guard: ${fullState.rosenpass.failClosedBootGuard !== false ? 'ENABLED (/dev/urandom 256-bit seed)' : 'DISABLED'} • Listening on UDP :${fullState.rosenpass.listenPort || 9999}`
                : 'Enable the Rosenpass plugin to harden wg0 against Harvest-Now-Decrypt-Later (HNDL) quantum adversaries with out-of-band Dual-KEM PSK rotation.'}
            </p>
          </div>
        </div>
        <Link
          href={isPluginEnabled('rosenpass', fullState) ? '/vpn/rosenpass' : '/system/plugins'}
          className="bg-slate-800 hover:bg-slate-700 text-emerald-300 border border-emerald-500/30 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition self-start sm:self-center"
        >
          {isPluginEnabled('rosenpass', fullState) ? 'Configure PQ-KEM Mesh →' : 'Enable in Plugin Store →'}
        </Link>
      </div>

      {/* Server Tunnel Card */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <KeyRound className="w-5 h-5 text-emerald-400" />
            <h2 className="text-base font-bold text-white">Server Interface (wg0)</h2>
            <button
              type="button"
              onClick={() => persistWireGuard({ ...serverConfig, enabled: !serverConfig.enabled })}
              className={`text-xs px-2.5 py-0.5 rounded font-medium cursor-pointer border transition ${
                serverConfig.enabled
                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                  : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}
            >
              {serverConfig.enabled ? 'Enabled' : 'Disabled'}
            </button>
          </div>
          <div className="flex items-center gap-3 text-xs font-mono">
            <label className="text-slate-400">
              Tunnel CIDR:{' '}
              <input
                type="text"
                value={serverConfig.address}
                onChange={(e) => setServerConfig({ ...serverConfig, address: e.target.value })}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-emerald-400 w-36"
              />
            </label>
            <label className="text-slate-400">
              UDP Port:{' '}
              <input
                type="number"
                value={serverConfig.listenPort}
                onChange={(e) => setServerConfig({ ...serverConfig, listenPort: Number(e.target.value) })}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-white w-24"
              />
            </label>
          </div>
        </div>

        <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 font-mono text-xs text-slate-300 flex items-center justify-between">
          <div>
            <span className="text-slate-500 block font-sans text-[11px]">Server Public Key</span>
            {serverConfig.publicKey ? (
              <span className="text-slate-400 select-all">{serverConfig.publicKey}</span>
            ) : (
              <span className="text-amber-300 font-sans">
                Not configured — set a server private key; the public key is derived from it.
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Peers List */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-xl space-y-4 p-5">
        <div className="flex items-center justify-between mb-2">
          <h2 className="text-base font-bold text-white">Configured Peers</h2>
          <span className="text-xs text-slate-400">{serverConfig.peers.length} active peers</span>
        </div>

        {serverConfig.peers.length === 0 ? (
          <div className="p-8 text-center text-slate-400 border border-slate-800/80 rounded-lg">
            <KeyRound className="w-8 h-8 text-slate-600 mx-auto mb-2" />
            <p className="font-semibold text-slate-300">No Configured Peers</p>
            <p className="text-xs text-slate-500 mt-1">
              Add a peer below or edit <code className="text-emerald-400">/etc/axonwall/vpn.yaml</code> directly.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 uppercase border-b border-slate-800 font-sans">
                <tr>
                  <th className="px-4 py-3">Peer Name</th>
                  <th className="px-4 py-3">Allowed IPs</th>
                  <th className="px-4 py-3">Endpoint</th>
                  <th className="px-4 py-3">Keepalive</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {serverConfig.peers.map((peer) => (
                  <tr key={peer.name} className="hover:bg-slate-800/40 transition">
                    <td className="px-4 py-3 font-semibold text-white font-sans">{peer.name}</td>
                    <td className="px-4 py-3 text-emerald-400">{peer.allowedIps.join(', ')}</td>
                    <td className="px-4 py-3 text-slate-400">{peer.endpoint || 'Dynamic / Roadwarrior'}</td>
                    <td className="px-4 py-3 text-slate-300">{peer.persistentKeepalive}s</td>
                    <td className="px-4 py-3 text-right flex items-center justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => generateClientProfile(peer.name, peer.allowedIps[0] || '10.50.0.2/32')}
                        className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded text-[11px] font-sans transition cursor-pointer border border-slate-700"
                      >
                        Export Client Conf
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeletePeer(peer.name)}
                        className="text-slate-500 hover:text-red-400 transition p-1"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Add Peer Form */}
        <form onSubmit={handleAddPeer} className="grid grid-cols-1 md:grid-cols-5 gap-2 pt-3 border-t border-slate-800">
          <input
            type="text"
            value={peerName}
            onChange={(e) => setPeerName(e.target.value)}
            placeholder="Peer Name (laptop-01)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white"
            required
          />
          <input
            type="text"
            value={peerPubKey}
            onChange={(e) => setPeerPubKey(e.target.value)}
            placeholder="Base64 Public Key (44 chars)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
            required
          />
          <input
            type="text"
            value={peerAllowedIps}
            onChange={(e) => setPeerAllowedIps(e.target.value)}
            placeholder="Allowed IPs (10.50.0.2/32)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
            required
          />
          <input
            type="text"
            value={peerEndpoint}
            onChange={(e) => setPeerEndpoint(e.target.value)}
            placeholder="Endpoint (optional host:port)"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
          />
          <button
            type="submit"
            disabled={saving}
            className="bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg px-3 py-1.5 text-xs font-medium flex items-center justify-center gap-1.5 transition cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Peer</span>
          </button>
        </form>
      </div>

      {/* Additional WireGuard Connections & .conf Import */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 border-b border-slate-800 pb-3">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Network className="w-4 h-4 text-emerald-400" />
              Additional WireGuard Connections ({additionalInstances.length})
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Manage external client/site-to-site tunnels (<code className="text-emerald-400 font-mono">wg1</code>–<code className="text-emerald-400 font-mono">wg99</code>) by importing a <code className="text-emerald-400 font-mono">.conf</code> file directly.
            </p>
          </div>
        </div>

        {/* Existing Additional Connections */}
        {additionalInstances.length > 0 && (
          <div className="space-y-3">
            {additionalInstances.map((inst) => {
              const isPreviewOpen = previewInstanceName === inst.name;
              const compiledPreview = isPreviewOpen ? compileWireGuardInstance(inst, fullState?.rosenpass).wgConfig : '';
              return (
                <div key={inst.name} className="p-4 bg-slate-950 border border-slate-800 rounded-lg space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-bold text-white">{inst.name}</span>
                        {inst.description && (
                          <span className="text-xs text-slate-300 bg-slate-800 px-2 py-0.5 rounded">
                            {inst.description}
                          </span>
                        )}
                        <span
                          className={`text-[11px] font-mono px-2 py-0.5 rounded border ${
                            inst.enabled
                              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                              : 'bg-slate-800 text-slate-400 border-slate-700'
                          }`}
                        >
                          {inst.enabled ? 'enabled' : 'disabled'}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-slate-400">
                        Address: <span className="text-emerald-400">{inst.address}</span> • Port:{' '}
                        <span className="text-slate-200">{inst.listenPort}</span> • Peers:{' '}
                        <span className="text-slate-200">{inst.peers.length}</span>
                        {inst.peers[0]?.endpoint && (
                          <>
                            {' '}• Endpoint: <span className="text-slate-200">{inst.peers[0].endpoint}</span>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setPreviewInstanceName(isPreviewOpen ? null : inst.name)}
                        className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 cursor-pointer"
                      >
                        {isPreviewOpen ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        {isPreviewOpen ? 'Hide .conf' : 'Preview .conf'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleToggleInstance(inst.name)}
                        disabled={saving}
                        className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1.5 rounded-lg text-xs font-medium cursor-pointer"
                      >
                        {inst.enabled ? 'Disable' : 'Enable'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleRemoveInstance(inst.name)}
                        disabled={saving}
                        className="text-red-400 hover:text-red-300 p-1.5 cursor-pointer"
                        title={`Remove ${inst.name}`}
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {isPreviewOpen && (
                    <pre className="p-3 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-emerald-300 overflow-x-auto whitespace-pre-wrap">
                      {compiledPreview}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* Import .conf Form */}
        <form onSubmit={handleImportConf} className="space-y-3 bg-slate-950/60 border border-slate-800 rounded-lg p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white uppercase tracking-wider flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5 text-emerald-400" />
              Import WireGuard .conf
            </span>
            <label className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5" />
              Choose .conf File
              <input
                type="file"
                accept=".conf,.txt"
                onChange={handleConfFileUpload}
                className="hidden"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Interface Name (wg1–wg99)</label>
              <input
                type="text"
                value={importName}
                onChange={(e) => setImportName(e.target.value)}
                placeholder="wg1"
                className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
                required
              />
            </div>
            <div className="sm:col-span-2">
              <label className="block text-[11px] text-slate-400 mb-1">Description (optional)</label>
              <input
                type="text"
                value={importDesc}
                onChange={(e) => setImportDesc(e.target.value)}
                placeholder="External Eluvix Server"
                className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white"
              />
            </div>
          </div>

          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Paste WireGuard .conf</label>
            <textarea
              rows={7}
              value={importRaw}
              onChange={(e) => setImportRaw(e.target.value)}
              placeholder={`[Interface]\nPrivateKey = ...\nAddress = 10.x.x.2/32\n\n[Peer]\nPublicKey = ...\nEndpoint = host:51820\nAllowedIPs = 10.x.x.1/32`}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs text-white font-mono focus:outline-none focus:border-emerald-500"
            />
          </div>

          {importError && (
            <div className="p-2.5 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-300 flex items-center gap-2">
              <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
              <span>{importError}</span>
            </div>
          )}

          {importWarnings.length > 0 && (
            <div className="p-2.5 bg-amber-500/10 border border-amber-500/30 rounded-lg text-xs text-amber-200 space-y-1">
              {importWarnings.map((w, i) => (
                <div key={i}>• {w}</div>
              ))}
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={saving}
              className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg px-4 py-2 text-xs font-semibold flex items-center gap-1.5 transition cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{saving ? 'Importing & Applying...' : 'Parse, Import & Apply'}</span>
            </button>
          </div>
        </form>
      </div>

      {/* Generated Client Conf Modal/Card */}
      {clientConfError && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-xl p-4 text-sm text-red-300">
          {clientConfError}
        </div>
      )}
      {selectedClientConf && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-white flex items-center gap-2">
              <FileText className="w-4 h-4 text-emerald-400" />
              <span>Exported Client WireGuard Configuration</span>
            </span>
            <button
              type="button"
              onClick={handleCopy}
              className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1 rounded-lg text-xs font-medium flex items-center gap-1.5 transition cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied!' : 'Copy to Clipboard'}</span>
            </button>
          </div>
          <p className="text-xs text-amber-300/90">
            Incomplete template: the server never stores this device&apos;s private key, so paste
            the device&apos;s own private key into the PrivateKey line before importing — until
            then this profile cannot connect.
          </p>
          <pre className="bg-slate-950 p-4 rounded-lg font-mono text-xs text-slate-300 overflow-x-auto">
            {selectedClientConf}
          </pre>
        </div>
      )}
    </div>
  );
}
