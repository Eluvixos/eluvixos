'use client';

import React, { useState, useEffect } from 'react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import { PluginAwareLink } from '@/components/PluginAwareLink';
import Link from 'next/link';
import {
  ShieldAlert,
  RefreshCw,
  Server,
  Activity,
  Database,
  CheckCircle2,
  ArrowRightLeft,
  Layers,
  Network,
  Lock,
  Cpu,
  Save,
  Check,
  BookOpen,
  Plus,
  Trash2,
  Globe,
} from 'lucide-react';
import { getCurrentDesiredState, getHASyncTrustStatus, getSystemServicesStatus, type HASyncTrustStatus, type SystemServiceInfo } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import {
  mergeHaConntrackSync,
  mergeHaVrrpFirstInstance,
} from '@/lib/state-preservation';
import {
  haEffectiveRole,
  haPrimaryPeerAddress,
  haTopologyAssessment,
  type HaTopologyAssessment,
} from '@axonwall/lib/compile/ha';

function HighAvailabilityPageContent() {
  const { applyState } = useDesiredStateApply();
  const [enabled, setEnabled] = useState(false);
  const [role, setRole] = useState<'primary' | 'secondary'>('primary');
  const [vrid, setVrid] = useState(51);
  // C17: an HA-unconfigured box used to display concrete peer/VRRP
  // values — including a baked-in default sync password and a VIP that
  // could collide with the real LAN gateway — and saving persisted
  // them as real config. Fields start empty; nothing is persisted
  // until the operator enters it explicitly (see handleSaveHa).
  const [syncInterface, setSyncInterface] = useState('');
  // C-A5: the first VRRP instance used to be created on the sync
  // interface — the dedicated point-to-point conntrackd link — so a
  // LAN gateway VIP ended up unreachable from the LAN. The VRRP
  // interface is now asked for separately and must be entered
  // explicitly when no instance exists yet; it is never defaulted
  // from the sync interface.
  const [vrrpInterface, setVrrpInterface] = useState('');
  const [hasExistingVrrp, setHasExistingVrrp] = useState(false);
  const [peerIp, setPeerIp] = useState('');
  const [syncPassword, setSyncPassword] = useState('');
  const [virtualIp, setVirtualIp] = useState('');
  // C-A6: the VIP as loaded, so an unchanged legacy value that is not
  // CIDR-shaped does not block unrelated saves; only an edited VIP is
  // validated and applied.
  const [initialVirtualIp, setInitialVirtualIp] = useState('');
  const [sqliteSyncEnabled, setSqliteSyncEnabled] = useState(false);
  const [sqliteSyncMode, setSqliteSyncMode] = useState<'direct_stream' | 'litestream'>('direct_stream');
  const [syncInterval, setSyncInterval] = useState(5);
  const [syncTransport, setSyncTransport] = useState<'token-http' | 'mtls'>('mtls');
  const [requireSigned, setRequireSigned] = useState(false);
  const [hostSite, setHostSite] = useState('');
  const [vrrpSite, setVrrpSite] = useState('');
  const [haPeers, setHaPeers] = useState<Array<{ name?: string; address: string; port?: number }>>([]);
  const [newPeerName, setNewPeerName] = useState('');
  const [newPeerAddr, setNewPeerAddr] = useState('');
  const [newPeerPort, setNewPeerPort] = useState('9876');
  const [liveApply, setLiveApply] = useState(true);
  const [syncPlugins, setSyncPlugins] = useState(true);
  const [trustStatus, setTrustStatus] = useState<HASyncTrustStatus | null>(null);
  // N-node topology (4.13): declared nodes + quorum/degraded
  // assessment, read-only here. The pair form below edits the
  // primary peer; the declared topology itself is DesiredState.
  const [topology, setTopology] = useState<HaTopologyAssessment | null>(null);
  const [haNodes, setHaNodes] = useState<
    { id: string; address: string; role: string; vrrpPriority: number }[]
  >([]);
  const [haNodeId, setHaNodeId] = useState('');
  // C-A4: the sidebar status card used to assert Keepalived "Running",
  // Conntrackd "Synced (Active)" and SQLite "Replicating (0 lag)" purely
  // from the form toggles — a dead keepalived still rendered healthy.
  // The two service rows are now driven by the live systemd status;
  // the sync rows have no live check behind them, so they report
  // "Unknown" instead of inventing a state. null = not loaded yet.
  const [services, setServices] = useState<SystemServiceInfo[] | null>(null);
  const [syncStatusMsg, setSyncStatusMsg] = useState<string | null>(null);
  const [syncErrorMsg, setSyncErrorMsg] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  // C17 residual: the form used to be live from first paint while the
  // mount load ran (or silently failed), so a save before load completed
  // disabled HA, reset VRID to 51, and wiped instance-0's VRRP auth
  // password. Nothing saves until the load succeeds.
  // C-A1: nothing editable renders until the real HA config loads. A
  // save before (or after a failed) load used to persist the defaults
  // above — HA disabled, VRID 51, empty sync password — over the live
  // configuration (the C17 validation only runs when enabled is true).
  const [isLoadingHa, setIsLoadingHa] = useState(true);
  const [haLoaded, setHaLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadHaState = async () => {
    setIsLoadingHa(true);
    setLoadError(null);
    try {
      const state = await getCurrentDesiredState();
      if (state.ha) {
        setEnabled(state.ha.enabled);
        setTopology(haTopologyAssessment(state.ha));
        setHaNodes(state.ha.nodes ?? []);
        setHaNodeId(state.ha.nodeId ?? '');
        const haRole = haEffectiveRole(state.ha);
        setRole(haRole === 'backup' ? 'secondary' : 'primary');
        const firstVrrp = state.ha.vrrpInstances?.[0];
        setHasExistingVrrp(Boolean(firstVrrp));
        setHostSite(state.ha.site || '');
        if (firstVrrp) {
          setVrid(firstVrrp.vrid);
          setVrrpSite(firstVrrp.site || '');
          if (firstVrrp.interface) setVrrpInterface(firstVrrp.interface);
          if (firstVrrp.authPassword) setSyncPassword(firstVrrp.authPassword);
          if (firstVrrp.virtualIps?.[0]) setVirtualIp(firstVrrp.virtualIps[0]);
          setInitialVirtualIp(firstVrrp.virtualIps?.[0] || '');
        }
        if (state.ha.syncInterface) setSyncInterface(state.ha.syncInterface);
        const primaryPeer = haPrimaryPeerAddress(state.ha);
        if (primaryPeer) {
          setPeerIp(primaryPeer);
        }
        if (state.ha.sqliteSync) {
          setSqliteSyncEnabled(state.ha.sqliteSync.enabled);
          setSqliteSyncMode(state.ha.sqliteSync.mode);
          setSyncInterval(state.ha.sqliteSync.syncIntervalSeconds);
          setSyncTransport(state.ha.sqliteSync.transport || 'mtls');
          setRequireSigned(Boolean(state.ha.sqliteSync.requireSignedPayloads));
          setHaPeers(Array.isArray(state.ha.sqliteSync.peers) ? state.ha.sqliteSync.peers : []);
          setLiveApply(state.ha.sqliteSync.liveApply !== false);
          setSyncPlugins(state.ha.sqliteSync.syncPlugins !== false);
          if (!firstVrrp?.authPassword && state.ha.sqliteSync.authToken) {
            setSyncPassword(state.ha.sqliteSync.authToken);
          }
        }
      }
      setHaLoaded(true);
    } catch (err: any) {
      setLoadError(err?.message || 'Failed to load High Availability configuration.');
    } finally {
      setIsLoadingHa(false);
    }
  };

  useEffect(() => {
    loadHaState();
  }, []);

  useEffect(() => {
    getHASyncTrustStatus()
      .then((status) => setTrustStatus(status))
      .catch(() => {});
  }, []);

  useEffect(() => {
    getSystemServicesStatus()
      .then((list) => setServices(list))
      .catch(() => setServices([]));
  }, []);

  const serviceStatus = (unit: string): SystemServiceInfo['status'] | null =>
    services?.find((s) => s.unit === unit)?.status ?? null;

  // Live systemd status for one unit. Anything that is not a known live
  // state — not loaded yet, load failed, or the status itself unknown —
  // renders "Unknown", never a healthy-looking default.
  const renderServiceStatus = (unit: string) => {
    const status = serviceStatus(unit);
    if (status === 'active') {
      return (
        <span className="text-emerald-400 font-semibold font-mono flex items-center gap-1.5">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
          Running
        </span>
      );
    }
    if (status === 'failed') {
      return <span className="text-red-400 font-semibold font-mono">Failed</span>;
    }
    if (status === 'not-installed') {
      return <span className="text-slate-500 font-mono">Not installed</span>;
    }
    if (status === 'inactive') {
      return <span className="text-slate-500 font-mono">Stopped</span>;
    }
    return <span className="text-amber-400 font-semibold font-mono">Unknown</span>;
  };

  const isValidCidr = (value: string): boolean => {
    const m = value.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
    if (!m) return false;
    const octets = m.slice(1, 5).map(Number);
    const prefix = Number(m[5]);
    return octets.every((o) => o >= 0 && o <= 255) && prefix >= 8 && prefix <= 32;
  };

  const handleSaveHa = async () => {
    // C-A1: defense in depth — the form does not render before a
    // successful load, but never save from unloaded defaults either.
    if (!haLoaded) {
      setSyncErrorMsg('HA configuration has not loaded yet. Wait for it to load (or retry) before saving.');
      return;
    }
    setIsSaving(true);
    setSyncErrorMsg(null);
    try {
      const state = await getCurrentDesiredState();
      const mappedRole: 'master' | 'backup' = role === 'primary' ? 'master' : 'backup';
      const existingVrrp = state.ha?.vrrpInstances || [];
      // C17: never persist a baked-in default. When HA is enabled, the
      // peer, sync interface, sync password, and (for a first VRRP
      // instance) the VIP must all be entered explicitly; otherwise
      // the save is refused and nothing is written.
      if (enabled) {
        if (!syncInterface.trim()) {
          setSyncErrorMsg('Enter a sync interface before saving HA configuration.');
          return;
        }
        if (!peerIp.trim()) {
          setSyncErrorMsg('Enter a peer sync IP address before saving HA configuration.');
          return;
        }
        if (!syncPassword.trim()) {
          setSyncErrorMsg('Enter a sync password before saving HA configuration. No default password is used.');
          return;
        }
        if (existingVrrp.length === 0 && !isValidCidr(virtualIp)) {
          setSyncErrorMsg('Enter a virtual IP in CIDR form (e.g. 192.168.1.254/24) for the first VRRP instance.');
          return;
        }
        if (existingVrrp.length === 0 && !vrrpInterface.trim()) {
          setSyncErrorMsg('Enter the VRRP interface that carries the virtual IP (usually the LAN interface) — not the sync interface, which is the dedicated point-to-point link.');
          return;
        }
        // C-A6: the VIP field used to be a dead control once an instance
        // existed — edits were silently dropped on save. An edited VIP
        // must be CIDR-shaped or the save is refused.
        if (
          existingVrrp.length > 0 &&
          virtualIp.trim() !== '' &&
          virtualIp.trim() !== initialVirtualIp &&
          !isValidCidr(virtualIp)
        ) {
          setSyncErrorMsg('Enter a virtual IP in CIDR form (e.g. 192.168.1.254/24) to change the first VRRP instance.');
          return;
        }
      }
      // A16: a cleared sync-interval field yields 0 (the input's
      // min/max attributes are unenforced outside a form submit),
      // which the schema rejects and the daemon never clamps. Refuse
      // the save with a clear message instead of persisting it.
      if (!Number.isInteger(syncInterval) || syncInterval < 1 || syncInterval > 60) {
        setSyncErrorMsg('Sync interval must be between 1 and 60 seconds.');
        return;
      }
      const vrrpInstances =
        existingVrrp.length > 0
          ? existingVrrp.map((v, idx) =>
              idx === 0
                ? mergeHaVrrpFirstInstance(v, {
                    vrid,
                    authPassword: syncPassword,
                    primaryVip: isValidCidr(virtualIp) ? virtualIp.trim() : undefined,
                    site: vrrpSite,
                  })
                : v
            )
          : enabled
            ? [
                {
                  name: 'VI_WAN',
                  vrid,
                  interface: vrrpInterface.trim(),
                  priority: mappedRole === 'master' ? 150 : 100,
                  virtualIps: [virtualIp.trim()],
                  authPassword: syncPassword,
                  ...(vrrpSite.trim() ? { site: vrrpSite.trim() } : {}),
                },
              ]
            : [];
      await applyState({
        ...state,
        ha: {
          ...state.ha,
          enabled,
          nodeRole: mappedRole,
          role: mappedRole,
          site: hostSite.trim() || undefined,
          syncInterface,
          peerAddress: peerIp,
          peerIp,
          peerPort: state.ha?.peerPort ?? 2966,
          vrrpInstances,
          conntrackSync: mergeHaConntrackSync(state.ha?.conntrackSync, {
            enabled,
            syncInterface,
            peerIp,
          }),
          syncSections: state.ha?.syncSections ?? {
            interfaces: false,
            firewall: true,
            dhcp: true,
            dns: true,
            aliases: true,
            vpn: true,
            sqlite: true,
          },
          sqliteSync: {
            ...state.ha?.sqliteSync,
            enabled: sqliteSyncEnabled,
            mode: sqliteSyncMode,
            syncIntervalSeconds: syncInterval,
            listenPort: state.ha?.sqliteSync?.listenPort || 9876,
            peerAddress: peerIp || state.ha?.sqliteSync?.peerAddress,
            peerPort: state.ha?.sqliteSync?.peerPort || state.ha?.sqliteSync?.listenPort || 9876,
            peers: haPeers,
            liveApply,
            syncPlugins,
            authToken: syncPassword || state.ha?.sqliteSync?.authToken,
            transport: syncTransport,
            requireSignedPayloads: requireSigned,
            databases: state.ha?.sqliteSync?.databases || ['/var/lib/axonwall/headscale/db.sqlite'],
          },
        },
      });
      setSyncStatusMsg('Saved High Availability state to /etc/axonwall/ha.yaml');
      if (vrrpInstances.length > 0) {
        setHasExistingVrrp(true);
        setInitialVirtualIp(virtualIp.trim());
      }
      setTimeout(() => setSyncStatusMsg(null), 4000);
    } catch (err: any) {
      // C2: surface a fingerprint conflict verbatim — it tells the
      // operator to reload instead of retrying into the same refusal.
      // Other failures go to the error banner (A11) with detail.
      const message = err?.message?.includes('Configuration changed since it was loaded')
        ? err.message
        : `Failed to save High Availability configuration: ${err?.message || 'Unknown error'}`;
      setSyncErrorMsg(message);
    } finally {
      setIsSaving(false);
    }
  };

  // C4: this button used to be a 1200 ms timer that reported a verified
  // SQLite snapshot SHA that was never computed. No replica-verify or
  // instant-sync backend exists, so it is now an explicit
  // not-implemented notice that cannot report a pass. The live Sync
  // Trust card above still shows the daemon's real trust state.
  const handleTriggerSync = () => {
    setSyncErrorMsg(
      'Replica verification is not implemented: no snapshot was verified and no sync was triggered. See Sync Trust above for the live daemon-reported state.'
    );
  };

  // C-A1: loading/error screens until the real HA config loads, so Save
  // can never persist defaults over the live configuration. The sync
  // trust status load is display-only and does not gate the form.
  if (isLoadingHa) {
    return (
      <div className="p-8 space-y-8 max-w-7xl mx-auto pb-16">
        <div className="p-6 bg-slate-900 border border-slate-800 rounded-xl text-sm text-slate-300">
          Loading High Availability configuration…
        </div>
      </div>
    );
  }

  if (loadError || !haLoaded) {
    return (
      <div className="p-8 space-y-8 max-w-7xl mx-auto pb-16">
        <div className="p-6 bg-red-500/10 border border-red-500/30 rounded-xl space-y-3">
          <div className="flex items-center gap-2 text-red-400 font-medium text-sm">
            <ShieldAlert className="w-4 h-4" />
            <span>{loadError || 'High Availability configuration could not be loaded.'}</span>
          </div>
          <p className="text-xs text-slate-400">
            The current HA configuration is unknown, so editing and saving are disabled until it loads successfully.
          </p>
          <button
            type="button"
            onClick={loadHaState}
            className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 px-3.5 py-2 rounded-lg font-medium text-sm cursor-pointer"
          >
            Retry loading configuration
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="p-8 space-y-8 max-w-7xl mx-auto pb-16">
      {/* Top Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
              <Layers className="w-5 h-5" />
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-white">
              High Availability (HA) & Distributed State
            </h1>
            <span className="px-2.5 py-0.5 text-xs font-semibold rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              VRRP & CARP
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Configure active/passive cluster failover using VRRP (Keepalived), Netfilter connection tracking state sync (conntrackd), and real-time SQLite WAL replication.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Link
            href="/fleet/exposure-matrix"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-emerald-300 text-sm font-medium hover:bg-slate-800 transition"
          >
            <Network className="w-4 h-4" />
            UKI Exposure Matrix
          </Link>
          <PluginAwareLink
            pluginId="docs-portal"
            href="/docs/high-availability#two-host-setup"
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 text-xs font-semibold transition"
          >
            <BookOpen className="w-4 h-4 text-emerald-400" />
            <span>2-Host Setup Guide</span>
          </PluginAwareLink>

          {enabled ? (
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 shadow-sm">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              <span>Active Cluster ({role === 'primary' ? 'MASTER' : 'BACKUP'})</span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium bg-slate-800 text-slate-400 border border-slate-700">
              <span className="w-2 h-2 rounded-full bg-slate-500" />
              <span>HA Disabled</span>
            </span>
          )}

          <button
            type="button"
            onClick={handleSaveHa}
            disabled={isSaving || !haLoaded}
            title={!haLoaded ? 'HA configuration is still loading' : undefined}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs shadow-lg shadow-emerald-500/20 transition cursor-pointer disabled:opacity-50"
          >
            <Save className="w-4 h-4" />
            <span>{isSaving ? 'Saving State...' : 'Save to ha.yaml'}</span>
          </button>
        </div>
      </div>

      {syncStatusMsg && (
        <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center justify-between shadow-lg">
          <div className="flex items-center gap-2.5">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
            <span>{syncStatusMsg}</span>
          </div>
          <button
            onClick={() => setSyncStatusMsg(null)}
            className="text-slate-400 hover:text-white text-xs cursor-pointer"
          >
            ✕
          </button>
        </div>
      )}

      {syncErrorMsg && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-sm flex items-center justify-between shadow-lg">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0" />
            <span>{syncErrorMsg}</span>
          </div>
          <button
            onClick={() => setSyncErrorMsg(null)}
            className="text-slate-400 hover:text-white text-xs cursor-pointer"
          >
            ✕
          </button>
        </div>
      )}

      {/* C17 residual: loading / load-error state. The form shows empty
          defaults until the load succeeds, so saving must stay impossible
          until then. */}
      {!haLoaded && !loadError && (
        <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 text-slate-400 text-sm">
          Loading HA configuration…
        </div>
      )}

      {loadError && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-sm flex items-center justify-between">
          <span>{loadError}</span>
          <button
            onClick={loadHaState}
            className="ml-4 shrink-0 px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 text-xs font-semibold transition cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}


      {topology && topology.nodeCount >= 2 && (
        <div
          className={`p-4 rounded-xl border text-sm space-y-2 ${
            topology.degraded
              ? 'bg-amber-500/10 border-amber-500/30 text-amber-200'
              : 'bg-slate-900 border-slate-800 text-slate-300'
          }`}
        >
          <div className="flex items-center gap-2.5 font-medium">
            <Network className="w-5 h-5 shrink-0" />
            <span>
              Topology: {topology.label} — {topology.nodeCount} node(s), quorum{' '}
              {topology.quorumSize}, tolerates {topology.faultTolerance} death(s)
              {topology.degraded ? ' (degraded, not HA)' : ''}
            </span>
          </div>
          {topology.warnings.map((warning) => (
            <p key={warning} className="text-xs opacity-90">
              {warning}
            </p>
          ))}
          {haNodes.length > 0 && (
            <ul className="text-xs font-mono space-y-1">
              {haNodes.map((node) => (
                <li key={node.id}>
                  {node.id} · {node.address} · {node.role} · priority {node.vrrpPriority}
                  {node.id === haNodeId ? ' · this node' : ''}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* VRRP & Failover Configuration Card */}
          <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-6 shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                  <RefreshCw className="w-5 h-5" />
                </div>
                <div>
                  <h2 className="text-base font-bold text-white flex items-center gap-2">
                    Failover Configuration
                  </h2>
                  <p className="text-xs text-slate-400">
                    Keepalived virtual router redundancy protocol and priority rules
                  </p>
                </div>
              </div>

              <label className="relative inline-flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  className="sr-only peer"
                  checked={enabled}
                  onChange={() => setEnabled(!enabled)}
                />
                <div className="w-11 h-6 bg-slate-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all border border-slate-700 peer-checked:bg-emerald-500 peer-checked:border-emerald-400"></div>
              </label>
            </div>

            {enabled && (
              <div className="space-y-5 animate-in fade-in slide-in-from-top-2 duration-200">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                      Node Role
                    </label>
                    <select
                      value={role}
                      onChange={(e) => setRole(e.target.value as 'primary' | 'secondary')}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-emerald-500 transition cursor-pointer"
                    >
                      <option value="primary">Primary (MASTER - High Priority 150)</option>
                      <option value="secondary">Secondary (BACKUP - Standard Priority 100)</option>
                    </select>
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                      Virtual Router ID (VRID)
                    </label>
                    <input
                      type="number"
                      value={vrid}
                      onChange={(e) => setVrid(Number(e.target.value) || 51)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-emerald-500 transition font-mono"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                    Sync Interface (conntrackd / CARP sync)
                  </label>
                  <select
                    value={syncInterface}
                    onChange={(e) => setSyncInterface(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-emerald-500 transition cursor-pointer font-mono"
                  >
                    <option value="">Select sync interface…</option>
                    <option value="eth3">eth3 (Dedicated Point-to-Point Sync Link)</option>
                    <option value="eth2">eth2 (OPT1 Dedicated Interconnect)</option>
                    <option value="eth1">eth1 (LAN Shared Interconnect)</option>
                    <option value="eth0">eth0 (WAN)</option>
                  </select>
                  <p className="text-xs text-slate-500 mt-1.5">
                    A dedicated point-to-point interconnect or isolated VLAN is strongly recommended to isolate high-throughput state synchronization traffic.
                  </p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                      Peer Sync IP Address
                    </label>
                    <input
                      type="text"
                      placeholder="10.0.99.2"
                      value={peerIp}
                      onChange={(e) => setPeerIp(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-emerald-500 transition font-mono"
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                      Sync Password (VRRP & IPC Authentication)
                    </label>
                    <input
                      type="password"
                      placeholder="••••••••"
                      value={syncPassword}
                      onChange={(e) => setSyncPassword(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-emerald-500 transition font-mono"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                      Virtual IP (first VRRP instance, CIDR)
                    </label>
                    <input
                      type="text"
                      placeholder="148.135.193.200/32"
                      value={virtualIp}
                      onChange={(e) => setVirtualIp(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-emerald-500 transition font-mono"
                    />
                    <p className="text-xs text-slate-500 mt-1.5">
                      Required when no VRRP instance exists yet. No default VIP is used — an invented
                      VIP could collide with the real LAN gateway.
                    </p>
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                      <span className="inline-flex items-center gap-1.5">
                        <Globe className="w-3.5 h-3.5 text-emerald-400" />
                        Host Site &amp; VIP Site Binding
                      </span>
                    </label>
                    <div className="grid grid-cols-2 gap-2">
                      <input
                        type="text"
                        placeholder="Host site (e.g. kaus)"
                        value={hostSite}
                        onChange={(e) => setHostSite(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3 py-2.5 focus:outline-none focus:border-emerald-500 transition font-mono"
                      />
                      <input
                        type="text"
                        placeholder="VIP site (e.g. kaus)"
                        value={vrrpSite}
                        onChange={(e) => setVrrpSite(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3 py-2.5 focus:outline-none focus:border-emerald-500 transition font-mono"
                      />
                    </div>
                    <p className="text-xs text-slate-500 mt-1.5">
                      VIP config syncs to every HA Config Master globally, but Keepalived only binds a site-scoped VIP (like <code className="font-mono text-slate-300">148.135.193.200/32</code> at <code className="font-mono text-slate-300">kaus</code>) on masters matching that site.
                    </p>
                  </div>
                </div>

                {!hasExistingVrrp && (
                  <div>
                    <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                      VRRP Interface (carries the virtual IP)
                    </label>
                    <input
                      type="text"
                      placeholder="eth1"
                      value={vrrpInterface}
                      onChange={(e) => setVrrpInterface(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-emerald-500 transition font-mono"
                    />
                    <p className="text-xs text-slate-500 mt-1.5">
                      Required when no VRRP instance exists yet. Usually the LAN interface — never
                      the sync interface above, which is the dedicated point-to-point link and is
                      unreachable from the LAN.
                    </p>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Distributed SQLite & Mesh State Sync Card */}
          {enabled && (
            <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-6 shadow-xl">
              <div className="flex items-center justify-between border-b border-slate-800 pb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-xl bg-indigo-500/10 border border-indigo-500/20 text-indigo-400">
                    <Database className="w-5 h-5" />
                  </div>
                  <div>
                    <h2 className="text-base font-bold text-white">
                      Distributed SQLite & Mesh State Sync
                    </h2>
                    <p className="text-xs text-slate-400">
                      Real-time continuous WAL replication of Headscale Tailnet machine keys, node state, and WireGuard identity databases.
                    </p>
                  </div>
                </div>

                <label className="relative inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    className="sr-only peer"
                    checked={sqliteSyncEnabled}
                    onChange={() => setSqliteSyncEnabled(!sqliteSyncEnabled)}
                  />
                  <div className="w-11 h-6 bg-slate-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all border border-slate-700 peer-checked:bg-indigo-500 peer-checked:border-indigo-400"></div>
                </label>
              </div>

              {sqliteSyncEnabled && (
                <div className="space-y-5 animate-in fade-in slide-in-from-top-2 duration-200">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                        Replication Engine Mode
                      </label>
                      <select
                        value={sqliteSyncMode}
                        onChange={(e) => setSqliteSyncMode(e.target.value as 'direct_stream' | 'litestream')}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-indigo-500 transition cursor-pointer"
                      >
                        <option value="direct_stream">Direct Streaming (Embedded Go daemon - Port 9876)</option>
                        <option value="litestream">Litestream (Continuous WAL Streaming / Local Replica)</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                        Sync Interval (Seconds)
                      </label>
                      <input
                        type="number"
                        value={syncInterval}
                        onChange={(e) => setSyncInterval(Number(e.target.value))}
                        min={1}
                        max={60}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-indigo-500 transition font-mono"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                        Sync Transport
                      </label>
                      <select
                        value={syncTransport}
                        onChange={(e) => setSyncTransport(e.target.value as 'token-http' | 'mtls')}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-200 px-3.5 py-2.5 focus:outline-none focus:border-indigo-500 transition cursor-pointer"
                      >
                        <option value="mtls">Mutual TLS (HA PKI certificates) — default</option>
                        <option value="token-http">Shared token over HTTP (legacy)</option>
                      </select>
                      <p className="text-[11px] text-slate-500 mt-1.5 leading-relaxed">
                        mTLS takes effect once the pair has enrolled (see Sync Trust below). Enrollment itself always uses the token channel.
                      </p>
                    </div>

                    <div>
                      <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                        Payload Signatures
                      </label>
                      <label className="flex items-center gap-3 bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={requireSigned}
                          onChange={() => setRequireSigned(!requireSigned)}
                          className="w-4 h-4 accent-indigo-500"
                        />
                        <span className="text-sm text-slate-200">Require signed payloads</span>
                      </label>
                      <p className="text-[11px] text-slate-500 mt-1.5 leading-relaxed">
                        When on, this node refuses unsigned database/state payloads from the peer — including older peers that never sign. Unsigned payloads from a peer that advertises signing are refused even when this is off, and invalid signatures are always refused.
                      </p>
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 text-xs text-slate-300 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-semibold text-white">N-Peer HA Config Masters &amp; Live Sync Scope</div>
                      <div className="flex items-center gap-4">
                        <label className="flex items-center gap-2 cursor-pointer text-slate-200">
                          <input
                            type="checkbox"
                            checked={liveApply}
                            onChange={() => setLiveApply(!liveApply)}
                            className="w-4 h-4 accent-indigo-500"
                          />
                          <span>Live-apply cluster config on backups</span>
                        </label>
                        <label className="flex items-center gap-2 cursor-pointer text-slate-200">
                          <input
                            type="checkbox"
                            checked={syncPlugins}
                            onChange={() => setSyncPlugins(!syncPlugins)}
                            className="w-4 h-4 accent-indigo-500"
                          />
                          <span>Sync cluster plugins</span>
                        </label>
                      </div>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      Backups probe every peer below and follow whichever Config Master currently holds <code className="font-mono text-indigo-300">nodeRole=master</code>. Host-local identity (hostname, physical NIC IPs, Edge UKI <code className="font-mono text-slate-300">hostedEdge</code>, <code className="font-mono text-slate-300">virt</code> VMs, <code className="font-mono text-slate-300">k3s</code>, <code className="font-mono text-slate-300">nas</code>, <code className="font-mono text-slate-300">ups</code>, and host plugins) always stays local.
                    </p>
                    <div className="space-y-1.5">
                      {haPeers.map((p, idx) => (
                        <div key={`${p.address}-${idx}`} className="flex items-center justify-between gap-2 bg-slate-900 px-3 py-1.5 rounded-lg border border-slate-800 font-mono text-[11px]">
                          <span className="text-slate-200">
                            {p.name ? `${p.name} — ` : ''}
                            {p.address}:{p.port || 9876}
                          </span>
                          <button
                            type="button"
                            onClick={() => setHaPeers(haPeers.filter((_, i) => i !== idx))}
                            className="text-rose-400 hover:text-rose-300 cursor-pointer"
                            title="Remove HA Config Master peer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                      <input
                        type="text"
                        placeholder="Label (e.g. klaxon)"
                        value={newPeerName}
                        onChange={(e) => setNewPeerName(e.target.value)}
                        className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono"
                      />
                      <input
                        type="text"
                        placeholder="Peer IP (e.g. 10.0.99.202)"
                        value={newPeerAddr}
                        onChange={(e) => setNewPeerAddr(e.target.value)}
                        className="sm:col-span-2 bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono"
                      />
                      <div className="flex gap-1.5">
                        <input
                          type="number"
                          placeholder="9876"
                          value={newPeerPort}
                          onChange={(e) => setNewPeerPort(e.target.value)}
                          className="w-20 bg-slate-900 border border-slate-800 rounded-lg px-2 py-1.5 text-xs text-slate-200 font-mono"
                        />
                        <button
                          type="button"
                          onClick={() => {
                            if (!newPeerAddr.trim()) return;
                            const port = Number(newPeerPort) || 9876;
                            setHaPeers([
                              ...haPeers,
                              {
                                ...(newPeerName.trim() ? { name: newPeerName.trim() } : {}),
                                address: newPeerAddr.trim(),
                                port,
                              },
                            ]);
                            setNewPeerName('');
                            setNewPeerAddr('');
                          }}
                          className="px-2.5 py-1.5 rounded-lg bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-300 border border-indigo-500/30 text-xs font-semibold flex items-center gap-1 cursor-pointer"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          Add
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 text-xs text-slate-300 space-y-2">
                    <div className="font-semibold text-white flex items-center gap-2">
                      <Database className="w-4 h-4 text-indigo-400" />
                      <span>Synchronized Database Targets:</span>
                    </div>
                    <div className="font-mono bg-slate-900 px-2.5 py-1.5 rounded-lg border border-slate-800 text-indigo-300 inline-block text-[11px]">
                      /var/lib/axonwall/headscale/db.sqlite
                    </div>
                    <p className="text-slate-400 text-[11px] leading-relaxed">
                      Automatic Headscale promotion/demotion hook: The backup node automatically keeps Headscale stopped to prevent dual-master write split-brain, checkpointing and starting the service instantly upon VRRP master promotion.
                    </p>
                  </div>

                  <div className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 text-xs text-slate-300 space-y-2">
                    <div className="font-semibold text-white flex items-center gap-2">
                      <Lock className="w-4 h-4 text-indigo-400" />
                      <span>Sync Trust (live from this node&apos;s daemon):</span>
                    </div>
                    {trustStatus === null ? (
                      <p className="text-slate-400 text-[11px] leading-relaxed">
                        Daemon unreachable — trust state unavailable.
                      </p>
                    ) : (
                      <div className="space-y-1.5 text-[11px] leading-relaxed">
                        <div className="flex flex-wrap gap-x-6 gap-y-1">
                          <span>
                            PKI enrollment:{' '}
                            {trustStatus.pkiEnrolled ? (
                              <span className="text-emerald-300 font-semibold">enrolled</span>
                            ) : (
                              <span className="text-amber-300 font-semibold">not enrolled yet</span>
                            )}
                          </span>
                          <span>
                            Transport in effect:{' '}
                            <span className="font-mono text-indigo-300">{trustStatus.transportEffective}</span>
                            {trustStatus.transportEffective !== trustStatus.transportConfigured && (
                              <span className="text-amber-300"> (configured: {trustStatus.transportConfigured})</span>
                            )}
                          </span>
                          <span>
                            Signed payloads required:{' '}
                            <span className="text-slate-200">{trustStatus.requireSignedPayloads ? 'yes' : 'no'}</span>
                          </span>
                          {trustStatus.activeWriterPeer && (
                            <span>
                              Active writer master:{' '}
                              <span className="font-mono text-emerald-300">{trustStatus.activeWriterPeer}</span>
                            </span>
                          )}
                          {trustStatus.replicaAt && (
                            <span>
                              Last state sync:{' '}
                              <span className="font-mono text-slate-200">
                                {new Date(trustStatus.replicaAt).toLocaleTimeString()}
                              </span>
                            </span>
                          )}
                          {trustStatus.pluginSyncAt && (
                            <span>
                              Last plugin sync:{' '}
                              <span className="font-mono text-slate-200">
                                {new Date(trustStatus.pluginSyncAt).toLocaleTimeString()}
                              </span>
                            </span>
                          )}
                        </div>
                        {trustStatus.pkiEnrolled ? (
                          <>
                            <div>
                              <span className="text-slate-400">Node certificate SHA-256: </span>
                              <span className="font-mono bg-slate-900 px-2 py-0.5 rounded border border-slate-800 text-indigo-300 break-all inline-block">
                                {trustStatus.nodeCertFingerprint}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-400">HA CA SHA-256: </span>
                              <span className="font-mono bg-slate-900 px-2 py-0.5 rounded border border-slate-800 text-indigo-300 break-all inline-block">
                                {trustStatus.caCertFingerprint}
                              </span>
                            </div>
                            <p className="text-slate-500">
                              Both nodes of a pair share one CA and one node certificate, so both nodes must show identical
                              fingerprints. A mismatch means the pair is not enrolled together.
                              {trustStatus.nodeCertExpiresAt && (
                                <> Node certificate expires {new Date(trustStatus.nodeCertExpiresAt).toLocaleDateString()}.</>
                              )}
                            </p>
                          </>
                        ) : (
                          <p className="text-slate-500">
                            The backup node enrolls automatically over the token-authenticated channel on its first sync poll.
                            Once enrolled on both nodes, the mTLS transport and payload signatures become available.
                          </p>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-2">
                    <button
                      type="button"
                      onClick={handleTriggerSync}
                      className="w-full sm:w-auto px-3.5 py-2 rounded-lg bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 text-xs font-medium flex items-center justify-center gap-2 transition cursor-pointer"
                    >
                      <ArrowRightLeft className="w-3.5 h-3.5" />
                      <span>Verify Replica & Trigger Instant Sync (not implemented)</span>
                    </button>

                    <button
                      type="button"
                      onClick={handleSaveHa}
                      disabled={isSaving || !haLoaded}
                      title={!haLoaded ? 'HA configuration is still loading' : undefined}
                      className="w-full sm:w-auto px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs shadow-lg shadow-emerald-500/20 transition cursor-pointer disabled:opacity-50"
                    >
                      <Check className="w-4 h-4" />
                      <span>{isSaving ? 'Applying...' : 'Save & Apply HA State'}</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Split-Brain & Safety Warning */}
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex gap-3 shadow-lg">
            <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <p className="font-bold text-white">Split-Brain & Multicast Heartbeat Warning</p>
              <p className="text-amber-300/80 leading-relaxed">
                Ensure upstream switches and hypervisor vSwitches permit VRRP multicast traffic (<code className="font-mono bg-amber-500/20 px-1 py-0.5 rounded text-amber-200">224.0.0.18</code> / protocol 112). SQLite sync hooks cleanly shut down Headscale on standby nodes to prevent database lock contention and sequence divergence.
              </p>
            </div>
          </div>
        </div>

        {/* Sidebar Status Card */}
        <div className="space-y-6">
          <div className="p-6 rounded-2xl bg-slate-900 border border-slate-800 space-y-5 shadow-xl">
            <div className="flex items-center gap-2.5 border-b border-slate-800 pb-4">
              <div className="p-2 rounded-lg bg-slate-800 text-slate-300">
                <Server className="w-4 h-4" />
              </div>
              <h3 className="text-sm font-bold text-white">Node & Replication Status</h3>
            </div>

            <div className="space-y-3.5 text-xs">
              <div className="flex justify-between items-center py-1">
                <span className="text-slate-400 font-medium">Keepalived (VRRP)</span>
                {enabled ? (
                  renderServiceStatus('keepalived.service')
                ) : (
                  <span className="text-slate-500 font-mono">Disabled</span>
                )}
              </div>

              <div className="flex justify-between items-center py-1 border-t border-slate-800/80 pt-3">
                <span className="text-slate-400 font-medium">Conntrackd (State Sync)</span>
                {enabled ? (
                  renderServiceStatus('conntrackd.service')
                ) : (
                  <span className="text-slate-500 font-mono">Disabled</span>
                )}
              </div>

              <div className="flex justify-between items-center py-1 border-t border-slate-800/80 pt-3">
                <span className="text-slate-400 font-medium">Configuration Sync</span>
                {enabled && role === 'primary' ? (
                  <span className="text-amber-400 font-semibold font-mono">Unknown (not checked)</span>
                ) : (
                  <span className="text-slate-500 font-mono">Standby / Idle</span>
                )}
              </div>

              <div className="flex justify-between items-center py-1 border-t border-slate-800/80 pt-3">
                <span className="text-slate-400 font-medium">SQLite WAL Sync</span>
                {enabled && sqliteSyncEnabled ? (
                  <span className="text-amber-400 font-semibold font-mono">Unknown (not checked)</span>
                ) : (
                  <span className="text-slate-500 font-mono">Disabled</span>
                )}
              </div>
            </div>

            {enabled && (
              <div className="pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => {
                    if (
                      confirm(
                        `Are you sure you want to trigger a manual failover? This node will switch to ${
                          role === 'primary' ? 'SECONDARY (BACKUP)' : 'PRIMARY (MASTER)'
                        }.`
                      )
                    ) {
                      setRole(role === 'primary' ? 'secondary' : 'primary');
                      // C-A4: this used to claim "Node role transitioned."
                      // Flipping the form field transitions nothing — the
                      // role only changes when the save is applied.
                      setSyncStatusMsg(
                        `Role changed locally to ${role === 'primary' ? 'SECONDARY (BACKUP)' : 'PRIMARY (MASTER)'}. Click "Save to ha.yaml" to apply changes.`
                      );
                    }
                  }}
                  className="w-full px-4 py-2.5 rounded-xl bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 border border-amber-500/30 text-xs font-semibold flex items-center justify-center gap-2 transition cursor-pointer shadow-md"
                >
                  <ArrowRightLeft className="w-3.5 h-3.5 text-amber-400" />
                  <span>Force Failover to Peer</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function HighAvailabilityPage() {
  return (
    <PluginDisabledGate pluginId="high-availability">
      <HighAvailabilityPageContent />
    </PluginDisabledGate>
  );
}
