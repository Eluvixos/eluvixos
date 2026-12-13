'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import {
  Cpu,
  ArrowRightLeft,
  CheckCircle2,
  Database,
  RotateCcw,
  SlidersHorizontal,
  X,
  Plus,
  Trash2,
  ShieldAlert,
  Terminal,
  Network,
  Activity,
  KeyRound,
  Copy,
  Check,
  RefreshCw,
  ShieldCheck,
  Clock,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import {
  getCurrentDesiredState,
  getK3sRuntimeStatus,
  triggerK3sHaAutoJoin,
  getK3sEtcdSnapshotsAction,
  manageK3sEtcdSnapshotAction,
  updateK3sNodeSchedulingAction,
  getK3sClusterPulseAction,
  type K3sRuntimeStatus,
  type K3sEtcdSnapshotItem,
  type K3sNodeTaintItem,
  type K3sPairPreset,
  type K3sPairingSessionView,
} from '@/server/agent';
import type { K3sClusterPulse } from '@/components/k3s/types';
import { K3sCapacityRings } from '@/components/k3s/K3sCapacityRings';
import { K3sClusterArchitectureMap } from '@/components/k3s/K3sClusterArchitectureMap';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import { executePluginAction } from '@/server/plugins';
import { K3sConfigSchema, type DesiredState } from '@axonwall/lib/schemas';

const SYSTEM_CONDITION_TAINT_KEYS = new Set([
  'node.kubernetes.io/not-ready',
  'node.kubernetes.io/unreachable',
  'node.kubernetes.io/disk-pressure',
  'node.kubernetes.io/memory-pressure',
  'node.kubernetes.io/pid-pressure',
  'node.kubernetes.io/network-unavailable',
  'node.kubernetes.io/unschedulable',
  'node.cloudprovider.kubernetes.io/uninitialized',
]);

const PROTECTED_LABEL_PREFIXES = [
  'kubernetes.io/',
  'beta.kubernetes.io/',
  'node.kubernetes.io/',
  'k3s.io/',
];

const MANAGED_ROLE_LABEL_KEYS = new Set([
  'node-role.kubernetes.io/control-plane',
  'node-role.kubernetes.io/master',
  'node-role.kubernetes.io/etcd',
  'node-role.kubernetes.io/edge',
  'node-role.kubernetes.io/worker',
  'node-role.kubernetes.io/storage',
  'axonwall.io/role',
  'svccontroller.k3s.cattle.io/enablelb',
  'svclb.k3s.cattle.io/enablelb',
]);

function isEditableCustomLabelKey(key: string): boolean {
  if (PROTECTED_LABEL_PREFIXES.some((p) => key.startsWith(p))) return false;
  if (MANAGED_ROLE_LABEL_KEYS.has(key)) return false;
  return true;
}

type K3sNodeItem = K3sRuntimeStatus['nodes'][number];

function formatPairCodeDisplay(code?: string): string {
  if (!code) return '•••-•••';
  const clean = code.replace(/[^0-9]/g, '');
  if (clean.length === 6) {
    return `${clean.slice(0, 3)}-${clean.slice(3)}`;
  }
  return code;
}

function formatCountdown(expiresAt: string, nowMs: number): { label: string; expired: boolean } {
  const expMs = Date.parse(expiresAt);
  if (!Number.isFinite(expMs)) return { label: '--:--', expired: false };
  const diffSec = Math.max(0, Math.floor((expMs - nowMs) / 1000));
  if (diffSec === 0) return { label: 'Expired', expired: true };
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return {
    label: `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`,
    expired: false,
  };
}

function pairStateStepIndex(state: string): number {
  switch (state) {
    case 'pending':
    case 'waiting':
      return 0;
    case 'redeemed':
      return 1;
    case 'binary-streamed':
    case 'binary_streamed':
      return 2;
    case 'joined':
      return 3;
    default:
      return -1;
  }
}

export default function K3sClusterPage() {
  const { applyState } = useDesiredStateApply();
  const [state, setState] = useState<DesiredState | null>(null);
  const [status, setStatus] = useState<K3sRuntimeStatus | null>(null);
  const [pulse, setPulse] = useState<K3sClusterPulse | null>(null);
  const [etcdSnapshots, setEtcdSnapshots] = useState<K3sEtcdSnapshotItem[]>([]);
  const [snapName, setSnapName] = useState('');
  const [lbName, setLbName] = useState('bgp-pool-0');
  const [lbCidr, setLbCidr] = useState('192.168.1.240/28');
  const [lbMode, setLbMode] = useState<'bgp' | 'l2-arp' | 'both'>('both');
  // C-L5: typed banner — errors render red, not emerald. Main fixed the
  // same finding with an { ok, text } banner; this file uses main's shape.
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [joining, setJoining] = useState(false);

  // Node Roles, Labels & Taints modal state
  const [editingNode, setEditingNode] = useState<K3sNodeItem | null>(null);
  const [editRoles, setEditRoles] = useState<string[]>([]);
  const [editEnableLb, setEditEnableLb] = useState<'auto' | 'true' | 'false'>('auto');
  const [editUnschedulable, setEditUnschedulable] = useState(false);
  const [editTaints, setEditTaints] = useState<K3sNodeTaintItem[]>([]);
  const [initialEditableTaints, setInitialEditableTaints] = useState<K3sNodeTaintItem[]>([]);
  const [newTaintKey, setNewTaintKey] = useState('');
  const [newTaintVal, setNewTaintVal] = useState('');
  const [newTaintEffect, setNewTaintEffect] = useState<'NoSchedule' | 'PreferNoSchedule' | 'NoExecute'>('NoSchedule');
  const [editCustomLabels, setEditCustomLabels] = useState<Record<string, string>>({});
  const [initialCustomLabelKeys, setInitialCustomLabelKeys] = useState<string[]>([]);
  const [newLabelKey, setNewLabelKey] = useState('');
  const [newLabelVal, setNewLabelVal] = useState('');
  const [modalError, setModalError] = useState<string | null>(null);
  const [savingNode, setSavingNode] = useState(false);

  // Pair New Node modal state
  const [pairModalOpen, setPairModalOpen] = useState(false);
  const [pairPreset, setPairPreset] = useState<K3sPairPreset>('worker-storage');
  const [pairPropagateSsh, setPairPropagateSsh] = useState(true);
  const [pairRegistryMirror, setPairRegistryMirror] = useState(true);
  const [pairEnableServiceLb, setPairEnableServiceLb] = useState(true);
  const [pairAllowRemote, setPairAllowRemote] = useState(false);
  const [pairAdvancedOpen, setPairAdvancedOpen] = useState(false);
  const [pairSession, setPairSession] = useState<K3sPairingSessionView | null>(null);
  const [pairSessionsList, setPairSessionsList] = useState<K3sPairingSessionView[]>([]);
  const [pairCodeCache, setPairCodeCache] = useState<Record<string, string>>({});
  const [pairBusy, setPairBusy] = useState(false);
  const [pairError, setPairError] = useState<string | null>(null);
  const [pairCopiedKey, setPairCopiedKey] = useState<string | null>(null);
  const [pairNowMs, setPairNowMs] = useState(() => Date.now());

  const openNodeModal = (node: K3sNodeItem) => {
    const roleList = (node.roles || '')
      .split(',')
      .map((r) => r.trim().toLowerCase())
      .filter((r) => r === 'edge' || r === 'worker' || r === 'storage');
    const labels = node.labels || {};
    const lbVal = labels['svccontroller.k3s.cattle.io/enablelb'] ?? labels['svclb.k3s.cattle.io/enablelb'];
    const custom: Record<string, string> = {};
    for (const [k, v] of Object.entries(labels)) {
      if (isEditableCustomLabelKey(k)) {
        custom[k] = v;
      }
    }
    const editableTaints = (node.taints || []).filter(
      (t) => !SYSTEM_CONDITION_TAINT_KEYS.has(t.key)
    );

    setEditingNode(node);
    setEditRoles(roleList);
    setEditEnableLb(lbVal === 'true' ? 'true' : lbVal === 'false' ? 'false' : 'auto');
    setEditUnschedulable(Boolean(node.unschedulable));
    const clonedTaints = editableTaints.map((t) => ({ ...t }));
    setEditTaints(clonedTaints);
    setInitialEditableTaints(clonedTaints);
    setEditCustomLabels(custom);
    setInitialCustomLabelKeys(Object.keys(custom));
    setNewTaintKey('');
    setNewTaintVal('');
    setNewTaintEffect('NoSchedule');
    setNewLabelKey('');
    setNewLabelVal('');
    setModalError(null);
  };

  const applyPreset = (preset: 'edge' | 'worker-storage' | 'control-plane') => {
    setModalError(null);
    if (preset === 'edge') {
      setEditRoles(['edge']);
      setEditUnschedulable(false);
      setEditTaints([{ key: 'CriticalAddonsOnly', value: 'true', effect: 'NoExecute' }]);
    } else if (preset === 'worker-storage') {
      setEditRoles(['worker', 'storage']);
      setEditUnschedulable(false);
      setEditTaints((prev) =>
        prev.filter(
          (t) =>
            t.key !== 'CriticalAddonsOnly' &&
            t.key !== 'node-role.kubernetes.io/control-plane' &&
            t.key !== 'axonwall.io/edge'
        )
      );
    } else {
      setEditRoles([]);
      setEditUnschedulable(false);
      setEditTaints([{ key: 'node-role.kubernetes.io/control-plane', value: 'true', effect: 'NoSchedule' }]);
    }
  };

  const handleSaveNodeScheduling = async () => {
    if (!editingNode) return;
    setSavingNode(true);
    setModalError(null);
    try {
      const customLabels: Record<string, string> = { ...editCustomLabels };
      const removeLabels: string[] = initialCustomLabelKeys.filter(
        (k) => !(k in editCustomLabels)
      );
      if (editEnableLb === 'true' || editEnableLb === 'false') {
        customLabels['svccontroller.k3s.cattle.io/enablelb'] = editEnableLb;
      } else if (editingNode.labels && 'svccontroller.k3s.cattle.io/enablelb' in editingNode.labels) {
        removeLabels.push('svccontroller.k3s.cattle.io/enablelb');
      }
      if (editingNode.labels && 'svclb.k3s.cattle.io/enablelb' in editingNode.labels) {
        removeLabels.push('svclb.k3s.cattle.io/enablelb');
      }

      const currentTaintSet = new Set(
        editTaints.map((t) => `${t.key}\0${t.value ?? ''}\0${t.effect}`)
      );
      const removeTaints: K3sNodeTaintItem[] = initialEditableTaints.filter(
        (t) => !currentTaintSet.has(`${t.key}\0${t.value ?? ''}\0${t.effect}`)
      );

      const res = await updateK3sNodeSchedulingAction({
        nodeName: editingNode.name,
        roles: editRoles,
        customLabels,
        removeLabels,
        taints: editTaints,
        removeTaints,
        unschedulable: editUnschedulable,
      });
      if (!res.success) {
        setModalError(res.message || 'Failed to update node scheduling.');
        return;
      }
      setMsg({ ok: true, text: res.message });
      setEditingNode(null);
      await load();
    } catch (err: any) {
      setModalError(err?.message || 'Failed to update node roles and taints.');
    } finally {
      setSavingNode(false);
    }
  };

  const load = async () => {
    try {
      const [st, rt, snaps, pl] = await Promise.all([
        getCurrentDesiredState(),
        getK3sRuntimeStatus(),
        getK3sEtcdSnapshotsAction().catch(() => []),
        getK3sClusterPulseAction().catch(() => null),
      ]);
      setState(st);
      setStatus(rt);
      setEtcdSnapshots(snaps || []);
      setPulse(pl);
    } catch (err: any) {
      setMsg({ ok: false, text: err?.message || 'Failed to load K3s runtime telemetry' });
    }
  };

  useEffect(() => {
    load();
  }, []);

  const fetchPairList = async () => {
    try {
      const res = await fetch('/api/k3s', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'pair-list' }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.success) {
        if (data?.error) setPairError(data.error);
        return;
      }
      const sessions: K3sPairingSessionView[] = Array.isArray(data.sessions) ? data.sessions : [];
      setPairSessionsList(sessions);
      setPairSession((prev) => {
        if (prev) {
          const updated = sessions.find((s) => s.id === prev.id);
          if (updated) {
            if (prev.state !== 'joined' && updated.state === 'joined') {
              load();
            }
            return {
              ...updated,
              code: updated.code || prev.code || pairCodeCache[updated.id],
            };
          }
          return prev;
        }
        const active =
          sessions.find(
            (s) =>
              s.state === 'pending' ||
              s.state === 'waiting' ||
              s.state === 'redeemed' ||
              s.state === 'binary-streamed' ||
              s.state === 'binary_streamed'
          ) || null;
        if (!active) return null;
        return {
          ...active,
          code: active.code || pairCodeCache[active.id],
        };
      });
    } catch (err: any) {
      setPairError(err?.message || 'Failed to poll pairing sessions');
    }
  };

  useEffect(() => {
    if (!pairModalOpen) return;
    fetchPairList();
    const pollTimer = setInterval(() => {
      fetchPairList();
    }, 3000);
    const tickTimer = setInterval(() => {
      setPairNowMs(Date.now());
    }, 1000);
    return () => {
      clearInterval(pollTimer);
      clearInterval(tickTimer);
    };
  }, [pairModalOpen]);

  const handleOpenPairModal = () => {
    setPairError(null);
    setPairNowMs(Date.now());
    setPairModalOpen(true);
  };

  const handleSelectPairPreset = (preset: K3sPairPreset) => {
    setPairPreset(preset);
    setPairEnableServiceLb(preset !== 'ha-server');
  };

  const handleCreatePairSession = async (revokePreviousId?: string) => {
    setPairBusy(true);
    setPairError(null);
    try {
      if (revokePreviousId) {
        await fetch('/api/k3s', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'pair-revoke', sessionId: revokePreviousId }),
        }).catch(() => null);
      }
      const res = await fetch('/api/k3s', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'pair-create',
          preset: pairPreset,
          propagateSshKeys: pairPropagateSsh,
          configureRegistryMirror: pairRegistryMirror,
          enableServiceLb: pairEnableServiceLb,
          allowRemoteSource: pairAllowRemote,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.success || !data?.session) {
        setPairError(data?.error || data?.message || 'Failed to create pairing session.');
        return;
      }
      const created: K3sPairingSessionView = data.session;
      if (created.code) {
        setPairCodeCache((prev) => ({ ...prev, [created.id]: created.code! }));
      }
      setPairNowMs(Date.now());
      setPairSession(created);
      await fetchPairList();
    } catch (err: any) {
      setPairError(err?.message || 'Failed to create pairing session.');
    } finally {
      setPairBusy(false);
    }
  };

  const handleRevokePairSession = async (sessionId: string) => {
    setPairBusy(true);
    setPairError(null);
    try {
      const res = await fetch('/api/k3s', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'pair-revoke', sessionId }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.success) {
        setPairError(data?.error || data?.message || 'Failed to revoke pairing session.');
        return;
      }
      setPairSession((prev) => (prev && prev.id === sessionId ? { ...prev, state: 'revoked' } : prev));
      await fetchPairList();
    } catch (err: any) {
      setPairError(err?.message || 'Failed to revoke pairing session.');
    } finally {
      setPairBusy(false);
    }
  };

  const handleCopyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setPairCopiedKey(key);
      setTimeout(() => {
        setPairCopiedKey((prev) => (prev === key ? null : prev));
      }, 2000);
    } catch {}
  };

  const handleAutoJoin = async () => {
    setJoining(true);
    setMsg(null);
    try {
      const res = await triggerK3sHaAutoJoin();
      setMsg({ ok: Boolean(res.success), text: res.message });
      await load();
    } catch (err: any) {
      setMsg({ ok: false, text: err?.message || 'HA cluster join failed' });
    } finally {
      setJoining(false);
    }
  };

  const handleSaveConfig = async () => {
    if (!state) return;
    const wasK3sEnabled = Boolean(state.capabilities?.k3sEnabled ?? state.k3s?.enabled);
    const next = structuredClone(state);
    next.capabilities = {
      firewallEnabled: next.capabilities?.firewallEnabled !== false,
      nasEnabled: Boolean(next.capabilities?.nasEnabled ?? next.nas?.enabled),
      k3sEnabled: true,
      virtEnabled: Boolean(next.capabilities?.virtEnabled ?? next.virt?.enabled),
      vigilanteEnabled: Boolean(next.capabilities?.vigilanteEnabled ?? next.vigilante?.enabled),
    };
    const nextPlugins = next.plugins ? [...next.plugins] : [];
    const k3sIdx = nextPlugins.findIndex((p) => p.id === 'core-k3s');
    if (k3sIdx >= 0) {
      nextPlugins[k3sIdx] = { ...nextPlugins[k3sIdx], id: 'core-k3s', enabled: true };
    } else {
      nextPlugins.push({ id: 'core-k3s', enabled: true });
    }
    next.plugins = nextPlugins;
    // C-M3: never invent a full K3s/OpenEBS config here. When no K3s
    // config exists yet, materialize the schema's own defaults (cluster /
    // service CIDRs, CNI) and leave openEbs unset — no pool names, replica
    // counts or forced replication the operator never chose. OpenEBS is
    // enabled from the Storage page, where the operator sees the values.
    next.k3s = next.k3s ? { ...next.k3s, enabled: true } : K3sConfigSchema.parse({ enabled: true });
    // C2: a fingerprint mismatch (or any apply failure) must be visible,
    // not an unhandled rejection — the save did not happen.
    try {
      if (!wasK3sEnabled) {
        const installRes = await executePluginAction('core-k3s', 'install');
        if (!installRes.success) {
          setMsg({
            ok: false,
            text: `Failed to install core-k3s binaries: ${installRes.message}`,
          });
          return;
        }
      }
      const res = await applyState(next);
      setState(next);
      setMsg({ ok: true, text: `K3s control plane configuration applied (${res.message})` });
      await load();
    } catch (err: any) {
      setMsg({ ok: false, text: err?.message || 'Failed to save K3s configuration.' });
    }
  };

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">Kubernetes (K3s) HA Control Plane</h1>
            <p className="text-sm text-slate-400">
              Combines an enterprise grade NAS foundation with lightweight K3s, WireGuard flannel mesh, and automatic 2-node HA cluster join.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            href="/k3s/explorer"
            className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-emerald-500/40 text-xs font-semibold text-emerald-300 flex items-center gap-2 transition"
          >
            <Terminal className="w-3.5 h-3.5" />
            Open K9s Live Explorer
          </Link>
          <Link
            href="/k3s/explorer?view=topology"
            className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-cyan-500/40 text-xs font-semibold text-cyan-300 flex items-center gap-2 transition"
          >
            <Network className="w-3.5 h-3.5" />
            Topology Map
          </Link>
          <button
            type="button"
            onClick={handleOpenPairModal}
            className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white flex items-center gap-2 transition shadow-lg shadow-cyan-950/50"
          >
            <KeyRound className="w-3.5 h-3.5" />
            Pair New Node
          </button>
          <button
            onClick={handleAutoJoin}
            disabled={joining}
            className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white flex items-center gap-2 transition"
          >
            <ArrowRightLeft className="w-3.5 h-3.5" />
            {joining ? 'Joining HA Peer Cluster...' : 'Auto-Join HA Peer Node'}
          </button>
          <button
            onClick={handleSaveConfig}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white transition"
          >
            Reconcile K3s Cluster
          </button>
        </div>
      </div>

      {msg && (
        <div
          className={`p-4 rounded-xl border text-xs ${
            msg.ok
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
          }`}
        >
          {msg.text}
        </div>
      )}

      {status?.daemonDown && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300">
          Daemon unreachable — K3s cluster state is unknown. The control plane, nodes and storage below are not live data.
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800">
          <span className="text-xs text-slate-400 block">Control Plane Status</span>
          <span
            className={`text-lg font-bold font-mono mt-1 block ${
              status?.daemonDown ? 'text-slate-400' : 'text-emerald-400'
            }`}
          >
            {status?.daemonDown ? 'UNKNOWN' : status?.serviceActive ? 'ACTIVE (Ready)' : 'STANDBY'}
          </span>
        </div>
        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800">
          <span className="text-xs text-slate-400 block">HA Cluster Role</span>
          <span className="text-lg font-bold text-white font-mono mt-1 block">
            {status?.role || 'primary-server'}
          </span>
        </div>
        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800">
          <span className="text-xs text-slate-400 block">CNI Backend</span>
          <span className="text-lg font-bold text-sky-400 font-mono mt-1 block">
            {state?.k3s?.cniPlugin === 'cilium-ebpf'
              ? 'cilium-ebpf (kube-proxy-less)'
              : state?.k3s?.flannelBackend || 'wireguard-native'}
          </span>
        </div>
        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800">
          <span className="text-xs text-slate-400 block">OpenEBS CSI Engine</span>
          <span
            className={`text-lg font-bold font-mono mt-1 block ${
              status?.daemonDown ? 'text-slate-400' : 'text-emerald-400'
            }`}
          >
            {status?.daemonDown ? 'UNKNOWN' : status?.openEbsHealthy ? 'HEALTHY (2 Classes)' : 'PENDING'}
          </span>
        </div>
      </div>

      {/* Live Cluster Capacity Rings & HA Architecture Map */}
      {pulse?.available && (
        <div className="space-y-5">
          <K3sCapacityRings pulse={pulse} />
          <K3sClusterArchitectureMap
            pulse={pulse}
            cniPlugin={state?.k3s?.cniPlugin || pulse.cniPlugin || 'flannel'}
            onConfigureNode={(nodeName) => {
              const found = (status?.nodes ?? []).find((x) => x.name === nodeName);
              if (found) openNodeModal(found);
            }}
          />
        </div>
      )}

      {/* Live Cluster Visualization & Resource Inventory Strip */}
      {pulse?.available && (
        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-400" />
              <span className="text-sm font-bold text-white">Live Cluster Pulse &amp; Workload Inventory</span>
              <span className="text-xs font-mono text-slate-400">
                ({pulse.counts.podsTotal} pods • ↻ {pulse.counts.totalRestarts} restarts)
              </span>
            </div>
            <div className="flex items-center gap-2 text-xs">
              <Link
                href="/k3s/explorer?view=pulse"
                className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 hover:border-emerald-500/40 text-emerald-300 font-mono"
              >
                Full Pulse &amp; Charts →
              </Link>
              <Link
                href="/k3s/explorer?view=topology"
                className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 hover:border-cyan-500/40 text-cyan-300 font-mono"
              >
                Traffic Topology →
              </Link>
            </div>
          </div>

          {/* Segmented Pod Health Bar */}
          {pulse.counts.podsTotal > 0 && (
            <div className="space-y-1.5">
              <div className="h-2.5 w-full rounded-full bg-slate-950 overflow-hidden flex border border-slate-800">
                {pulse.counts.podsRunning > 0 && (
                  <div
                    className="bg-emerald-500 h-full"
                    style={{ width: `${(pulse.counts.podsRunning / pulse.counts.podsTotal) * 100}%` }}
                    title={`Running: ${pulse.counts.podsRunning}`}
                  />
                )}
                {pulse.counts.podsPending > 0 && (
                  <div
                    className="bg-amber-500 h-full"
                    style={{ width: `${(pulse.counts.podsPending / pulse.counts.podsTotal) * 100}%` }}
                    title={`Pending: ${pulse.counts.podsPending}`}
                  />
                )}
                {pulse.counts.podsFailed + pulse.counts.podsUnknown > 0 && (
                  <div
                    className="bg-rose-500 h-full"
                    style={{
                      width: `${((pulse.counts.podsFailed + pulse.counts.podsUnknown) / pulse.counts.podsTotal) * 100}%`,
                    }}
                    title={`Failed/Unknown: ${pulse.counts.podsFailed + pulse.counts.podsUnknown}`}
                  />
                )}
                {pulse.counts.podsSucceeded > 0 && (
                  <div
                    className="bg-sky-500 h-full"
                    style={{ width: `${(pulse.counts.podsSucceeded / pulse.counts.podsTotal) * 100}%` }}
                    title={`Succeeded: ${pulse.counts.podsSucceeded}`}
                  />
                )}
              </div>
              <div className="flex flex-wrap gap-4 text-[11px] font-mono text-slate-400">
                <span className="text-emerald-400">● Running: {pulse.counts.podsRunning}</span>
                <span className="text-amber-300">● Pending: {pulse.counts.podsPending}</span>
                <span className="text-rose-400">● Failed/Unknown: {pulse.counts.podsFailed + pulse.counts.podsUnknown}</span>
                <span className="text-sky-400">● Succeeded: {pulse.counts.podsSucceeded}</span>
              </div>
            </div>
          )}

          {/* Clickable Resource Inventory Pills */}
          <div className="flex flex-wrap gap-2">
            {[
              { label: 'Deployments', val: `${pulse.counts.deploymentsReady}/${pulse.counts.deploymentsTotal}`, res: 'deployments', cls: 'text-emerald-300' },
              { label: 'StatefulSets', val: `${pulse.counts.statefulSetsReady}/${pulse.counts.statefulSetsTotal}`, res: 'statefulsets', cls: 'text-sky-300' },
              { label: 'DaemonSets', val: `${pulse.counts.daemonSetsReady}/${pulse.counts.daemonSetsTotal}`, res: 'daemonsets', cls: 'text-sky-300' },
              { label: 'Services', val: String(pulse.counts.servicesTotal), res: 'services', cls: 'text-cyan-300' },
              { label: 'Ingresses', val: String(pulse.counts.ingressesTotal), res: 'ingresses', cls: 'text-cyan-300' },
              { label: 'PVCs Bound', val: `${pulse.counts.pvcsBound}/${pulse.counts.pvcsTotal}`, res: 'persistentvolumeclaims', cls: 'text-amber-300' },
              { label: 'Warning Events', val: String(pulse.counts.warningEventsCount), res: 'events', cls: pulse.counts.warningEventsCount > 0 ? 'text-amber-300' : 'text-slate-300' },
            ].map((pill) => (
              <Link
                key={pill.res}
                href={`/k3s/explorer?resource=${pill.res}`}
                className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 hover:border-emerald-500/40 text-xs font-mono transition"
              >
                <span className="text-slate-400">{pill.label}: </span>
                <span className={`font-bold ${pill.cls}`}>{pill.val}</span>
              </Link>
            ))}
          </div>
        </div>
      )}

      <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="text-sm font-bold text-white">
              Linux 6.9+ User Namespaces &amp; Unprivileged <code className="text-emerald-400 font-mono">BPF_TOKEN</code> Delegation
            </span>
            <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
              K8s 1.33+ UserNamespacesSupport
            </span>
          </div>
          <p className="text-xs text-slate-400 max-w-3xl">
            Enables <code className="text-slate-200 font-mono">UserNamespacesSupport=true</code> across kube-apiserver and kubelet so{' '}
            <code className="text-slate-200 font-mono">hostUsers: false</code> pods can load safe networking eBPF programs via{' '}
            <code className="text-emerald-300 font-mono">LIBBPF_BPF_TOKEN_PATH=/sys/fs/bpf</code> while Axonwall CO-RE BPF-LSM blocks{' '}
            <code className="text-rose-300 font-mono">kprobe/tracepoint/lsm</code> Ring-0 memory reads.
          </p>
        </div>
        <label className="inline-flex items-center gap-2.5 px-3.5 py-2 rounded-xl bg-slate-950 border border-slate-800 cursor-pointer shrink-0">
          <input
            type="checkbox"
            checked={Boolean(state?.k3s?.enableUserNamespaces)}
            onChange={(e) => {
              if (!state) return;
              const next = structuredClone(state);
              if (next.k3s) {
                next.k3s.enableUserNamespaces = e.target.checked;
                setState(next);
              }
            }}
            className="accent-emerald-500 w-4 h-4"
          />
          <span className="text-xs font-semibold text-slate-200">
            {state?.k3s?.enableUserNamespaces ? 'UserNS Enabled' : 'Enable UserNS'}
          </span>
        </label>
      </div>

      {/* CNI Engine & Embedded Etcd Disaster-Recovery Snapshots */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-bold text-white">CNI Dataplane Engine</span>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30">
              Cilium eBPF + Hubble Ready
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Select Flannel WireGuard-Native mesh or full Cilium eBPF CNI (<code className="text-sky-300">--flannel-backend=none --disable-kube-proxy</code>) with socket-level Service LB and Hubble L7 flows.
          </p>
          <select
            value={state?.k3s?.cniPlugin || 'flannel'}
            onChange={(e) => {
              if (!state) return;
              const next = structuredClone(state);
              next.k3s = next.k3s || K3sConfigSchema.parse({ enabled: true });
              next.k3s!.cniPlugin = e.target.value as 'flannel' | 'cilium-ebpf';
              setState(next);
            }}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white font-mono"
          >
            <option value="flannel">Flannel WireGuard-Native (Encrypted Overlay)</option>
            <option value="cilium-ebpf">Cilium eBPF (Kube-Proxy Replacement + Hubble)</option>
          </select>
        </div>

        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-bold text-white flex items-center gap-2">
              <Database className="w-4 h-4 text-emerald-400" />
              Embedded Etcd Snapshots &amp; Cluster Recovery
            </span>
            <span className="text-xs font-mono text-slate-400">{etcdSnapshots.length} snapshots</span>
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              value={snapName}
              onChange={(e) => setSnapName(e.target.value)}
              placeholder="Snapshot name (e.g. pre-upgrade)"
              className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white font-mono"
            />
            <button
              type="button"
              onClick={async () => {
                try {
                  const res = await manageK3sEtcdSnapshotAction('save', snapName.trim());
                  setMsg({ ok: res.success, text: res.message });
                  if (res.success) {
                    setSnapName('');
                  }
                  await load();
                } catch (err: any) {
                  setMsg({ ok: false, text: err?.message || 'Failed to save etcd snapshot' });
                }
              }}
              className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
            >
              Save Snapshot
            </button>
          </div>
          {etcdSnapshots.length > 0 && (
            <div className="max-h-28 overflow-y-auto space-y-1.5 pt-1">
              {etcdSnapshots.map((s) => (
                <div key={s.name} className="flex items-center justify-between text-xs bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5">
                  <span className="font-mono text-slate-200 truncate">{s.name}</span>
                  <button
                    type="button"
                    onClick={async () => {
                      if (!confirm(`Trigger K3s --cluster-reset-restore-path recovery from '${s.name}'?`)) return;
                      try {
                        const res = await manageK3sEtcdSnapshotAction('restore', s.name);
                        setMsg({ ok: res.success, text: res.message });
                        await load();
                      } catch (err: any) {
                        setMsg({ ok: false, text: err?.message || `Failed to restore etcd snapshot '${s.name}'` });
                      }
                    }}
                    className="text-amber-300 hover:text-amber-200 inline-flex items-center gap-1 font-medium"
                  >
                    <RotateCcw className="w-3 h-3" /> Restore
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-white">
              Bare-Metal LoadBalancer IP Pools (Cilium LB-IPAM + FRR BGP Speaker)
            </h3>
            <p className="text-xs text-slate-400">
              Pools in <code className="font-mono text-sky-300">bgp</code> or <code className="font-mono text-sky-300">both</code> mode automatically peer Cilium with local FRRouting BGP (<code className="font-mono">127.0.0.1</code>) to advertise Service VIPs upstream.
            </p>
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={state?.k3s?.etcdSnapshots?.enabled !== false}
              onChange={(e) => {
                if (!state) return;
                const next = structuredClone(state);
                if (next.k3s) {
                  next.k3s.etcdSnapshots = {
                    enabled: e.target.checked,
                    scheduleCron: next.k3s.etcdSnapshots?.scheduleCron || '0 */6 * * *',
                    retention: next.k3s.etcdSnapshots?.retention || 14,
                    snapshotDir: next.k3s.etcdSnapshots?.snapshotDir || '/var/lib/rancher/k3s/server/db/snapshots',
                    s3Enabled: next.k3s.etcdSnapshots?.s3Enabled || false,
                    s3Region: next.k3s.etcdSnapshots?.s3Region || 'us-east-1',
                  };
                  setState(next);
                }
              }}
              className="accent-emerald-500"
            />
            Scheduled Etcd Snapshots (6h Cron)
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          <input
            type="text"
            value={lbName}
            onChange={(e) => setLbName(e.target.value)}
            placeholder="bgp-pool-0"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-white font-mono"
          />
          <input
            type="text"
            value={lbCidr}
            onChange={(e) => setLbCidr(e.target.value)}
            placeholder="192.168.1.240/28"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-white font-mono"
          />
          <select
            value={lbMode}
            onChange={(e) => setLbMode(e.target.value as 'bgp' | 'l2-arp' | 'both')}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-white font-mono"
          >
            <option value="both">BGP + L2 ARP/NDP</option>
            <option value="bgp">BGP Only (FRR Peering)</option>
            <option value="l2-arp">L2 ARP/NDP Only</option>
          </select>
          <button
            type="button"
            onClick={() => {
              if (!state || !lbName.trim() || !lbCidr.trim()) return;
              const next = structuredClone(state);
              // C-M3: staging a pool must not invent a cluster config.
              next.k3s = next.k3s || K3sConfigSchema.parse({ enabled: true });
              const existingPools = next.k3s!.serviceLbPools ?? [];
              next.k3s!.serviceLbPools = [
                ...existingPools.filter((p) => p.name !== lbName.trim()),
                {
                  name: lbName.trim().toLowerCase(),
                  cidr: lbCidr.trim(),
                  mode: lbMode,
                  autoAssign: true,
                },
              ];
              setState(next);
              setMsg({
                ok: true,
                text: `Staged ServiceLB pool '${lbName.trim()}' (${lbCidr.trim()}). Click Reconcile K3s Cluster to apply.`,
              });
            }}
            className="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white"
          >
            Add ServiceLB Pool
          </button>
        </div>

        {(state?.k3s?.serviceLbPools ?? []).length > 0 && (
          <div className="flex flex-wrap gap-2 pt-1">
            {(state?.k3s?.serviceLbPools ?? []).map((p) => (
              <span
                key={p.name}
                className="inline-flex items-center gap-2 px-3 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-sky-300"
              >
                {p.name}: {p.cidr} ({p.mode})
                <button
                  type="button"
                  onClick={() => {
                    if (!state?.k3s) return;
                    const next = structuredClone(state);
                    if (next.k3s) {
                      next.k3s.serviceLbPools = (next.k3s.serviceLbPools ?? []).filter((x) => x.name !== p.name);
                      setState(next);
                    }
                  }}
                  className="text-slate-500 hover:text-rose-400"
                >
                  ✕
                </button>
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-bold text-white">Cluster Nodes</h3>
          <span className="text-xs text-slate-400 font-mono">
            Auto-Join Endpoint: /api/v1/sync/k3s-token
          </span>
        </div>
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] font-semibold uppercase tracking-wider text-slate-400 bg-slate-950/60">
              <th className="py-3.5 px-4">Node Hostname</th>
              <th className="py-3.5 px-4">Roles</th>
              <th className="py-3.5 px-4">Taints</th>
              <th className="py-3.5 px-4">Internal IP</th>
              <th className="py-3.5 px-4">Capacity &amp; Allocation</th>
              <th className="py-3.5 px-4">K3s Version</th>
              <th className="py-3.5 px-4">Status</th>
              <th className="py-3.5 px-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-xs">
            {(status?.nodes ?? []).map((n) => {
              const roleTokens = (n.roles || '')
                .split(',')
                .map((r) => r.trim())
                .filter(Boolean);
              const taints = n.taints ?? [];
              const np = pulse?.nodes?.find((p) => p.name === n.name);
              const cpuPct =
                np && np.cpuAllocatableMillis > 0
                  ? Math.min(100, Math.round((((np.cpuUsageMillis ?? np.cpuRequestsMillis) || 0) / np.cpuAllocatableMillis) * 100))
                  : 0;
              const memPct =
                np && np.memAllocatableBytes > 0
                  ? Math.min(100, Math.round((((np.memUsageBytes ?? np.memRequestsBytes) || 0) / np.memAllocatableBytes) * 100))
                  : 0;
              return (
                <tr key={n.name} className="hover:bg-slate-800/40">
                  <td className="py-3.5 px-4 font-mono text-white font-semibold">
                    <div className="flex items-center gap-2">
                      <span>{n.name}</span>
                      {n.unschedulable && (
                        <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 text-[10px] font-semibold">
                          CORDONED
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-3.5 px-4">
                    <div className="flex flex-wrap gap-1">
                      {roleTokens.map((role) => {
                        const badgeClass =
                          role === 'edge'
                            ? 'bg-amber-500/15 border-amber-500/30 text-amber-300'
                            : role === 'control-plane' || role === 'master' || role === 'etcd'
                            ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                            : 'bg-sky-500/15 border-sky-500/30 text-sky-300';
                        return (
                          <span
                            key={role}
                            className={`px-2 py-0.5 rounded border text-[10px] font-mono ${badgeClass}`}
                          >
                            {role}
                          </span>
                        );
                      })}
                    </div>
                  </td>
                  <td className="py-3.5 px-4">
                    {taints.length === 0 ? (
                      <span className="text-slate-500 font-mono">&lt;none&gt;</span>
                    ) : (
                      <div className="flex flex-wrap gap-1">
                        {taints.map((t, idx) => (
                          <span
                            key={`${t.key}-${t.effect}-${idx}`}
                            className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-amber-200 text-[10px] font-mono"
                          >
                            {t.value ? `${t.key}=${t.value}:${t.effect}` : `${t.key}:${t.effect}`}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="py-3.5 px-4 font-mono text-slate-300">{n.internalIp}</td>
                  <td className="py-3.5 px-4 min-w-[170px]">
                    {np ? (
                      <div className="space-y-1 text-[10px] font-mono text-slate-400">
                        <div className="flex items-center gap-2">
                          <span className="w-7">CPU</span>
                          <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                            <div className="h-full bg-emerald-500" style={{ width: `${cpuPct}%` }} />
                          </div>
                          <span className="text-slate-200 w-7 text-right">{cpuPct}%</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="w-7">MEM</span>
                          <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                            <div className="h-full bg-sky-500" style={{ width: `${memPct}%` }} />
                          </div>
                          <span className="text-slate-200 w-7 text-right">{memPct}%</span>
                        </div>
                        <div className="text-slate-400">
                          Pods: <span className="text-slate-200">{np.podCount}/{np.podCapacity || '—'}</span>
                        </div>
                      </div>
                    ) : (
                      <span className="text-slate-500 font-mono">—</span>
                    )}
                  </td>
                  <td className="py-3.5 px-4 font-mono text-slate-400">{n.version}</td>
                  <td className="py-3.5 px-4">
                    <span
                      className={`inline-flex items-center gap-1 font-semibold ${
                        n.status === 'Ready' ? 'text-emerald-400' : 'text-amber-400'
                      }`}
                    >
                      {n.status === 'Ready' ? <CheckCircle2 className="w-3.5 h-3.5" /> : null} {n.status}
                    </span>
                  </td>
                  <td className="py-3.5 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <Link
                        href={`/k3s/explorer?resource=nodes&name=${encodeURIComponent(n.name)}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-medium transition"
                      >
                        <Terminal className="w-3.5 h-3.5" />
                        Inspect
                      </Link>
                      <button
                        type="button"
                        onClick={() => openNodeModal(n)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition"
                      >
                        <SlidersHorizontal className="w-3.5 h-3.5 text-sky-400" />
                        Roles &amp; Taints
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
            {status?.daemonDown && (status?.nodes ?? []).length === 0 && (
              <tr>
                <td colSpan={8} className="py-8 px-4 text-center text-slate-500">
                  Cluster nodes unknown — daemon unreachable.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {editingNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl bg-slate-900 border border-slate-700 shadow-2xl">
            <div className="flex items-start justify-between gap-4 p-5 border-b border-slate-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="text-base font-bold text-white font-mono">
                    {editingNode.name}
                  </h2>
                  {(editingNode.roles || '')
                    .split(',')
                    .map((r) => r.trim())
                    .filter((r) => r === 'control-plane' || r === 'etcd' || r === 'master')
                    .map((r) => (
                      <span
                        key={r}
                        className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-mono"
                      >
                        {r} (immutable)
                      </span>
                    ))}
                </div>
                <p className="text-xs text-slate-400 font-mono">
                  {editingNode.internalIp} • {editingNode.version}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditingNode(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-5 text-xs">
              {modalError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300">
                  {modalError}
                </div>
              )}

              {/* Presets */}
              <div className="space-y-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                  Workload Placement Presets
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <button
                    type="button"
                    onClick={() => applyPreset('edge')}
                    className="p-2.5 rounded-xl bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-left transition"
                  >
                    <div className="font-semibold text-amber-300">Edge Node (Networking)</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      role=edge + CriticalAddonsOnly:NoExecute
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => applyPreset('worker-storage')}
                    className="p-2.5 rounded-xl bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 text-left transition"
                  >
                    <div className="font-semibold text-sky-300">Worker + Storage</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      worker,storage roles • Clear scheduling taints
                    </div>
                  </button>
                  <button
                    type="button"
                    onClick={() => applyPreset('control-plane')}
                    className="p-2.5 rounded-xl bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-left transition"
                  >
                    <div className="font-semibold text-emerald-300">Control-Plane Dedicated</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      control-plane=true:NoSchedule
                    </div>
                  </button>
                </div>
                <p className="text-[11px] text-slate-400">
                  Note: K3s CoreDNS, Traefik, Cilium, and Klipper ServiceLB tolerate{' '}
                  <code className="text-amber-300 font-mono">CriticalAddonsOnly</code>, keeping edge
                  networking active while scheduling general jobs and apps off edge nodes.
                </p>
              </div>

              {/* Roles & Cordon */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1 border-t border-slate-800">
                <div className="space-y-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                    Adjustable Roles
                  </span>
                  <div className="flex flex-wrap gap-2">
                    {(['edge', 'worker', 'storage'] as const).map((r) => {
                      const active = editRoles.includes(r);
                      return (
                        <label
                          key={r}
                          className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border cursor-pointer ${
                            active
                              ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                              : 'bg-slate-950 border-slate-800 text-slate-400'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={active}
                            onChange={(e) => {
                              setEditRoles((prev) =>
                                e.target.checked
                                  ? Array.from(new Set([...prev, r]))
                                  : prev.filter((x) => x !== r)
                              );
                            }}
                            className="accent-sky-500"
                          />
                          <span className="font-mono">{r}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="space-y-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                    ServiceLB &amp; Cordon Controls
                  </span>
                  <div className="flex flex-col gap-2">
                    <select
                      value={editEnableLb}
                      onChange={(e) => setEditEnableLb(e.target.value as 'auto' | 'true' | 'false')}
                      className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-200 font-mono"
                    >
                      <option value="auto">ServiceLB: Auto (svccontroller.k3s.cattle.io/enablelb unset)</option>
                      <option value="true">ServiceLB: Pin Enabled (true)</option>
                      <option value="false">ServiceLB: Exclude (false)</option>
                    </select>
                    <label className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer text-slate-200">
                      <input
                        type="checkbox"
                        checked={editUnschedulable}
                        onChange={(e) => setEditUnschedulable(e.target.checked)}
                        className="accent-amber-500"
                      />
                      <span>Cordon Node (<code className="font-mono text-amber-300">spec.unschedulable</code>)</span>
                    </label>
                  </div>
                </div>
              </div>

              {/* Taints */}
              <div className="space-y-2.5 pt-2 border-t border-slate-800">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                  Kubernetes Taints
                </span>

                {(editingNode.taints ?? []).some((t) => SYSTEM_CONDITION_TAINT_KEYS.has(t.key)) && (
                  <div className="p-2.5 rounded-xl bg-slate-950 border border-slate-800 flex items-start gap-2 text-[11px] text-slate-400">
                    <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <div>
                      <span className="text-slate-300 font-semibold">System condition taints preserved:</span>{' '}
                      {(editingNode.taints ?? [])
                        .filter((t) => SYSTEM_CONDITION_TAINT_KEYS.has(t.key))
                        .map((t) => `${t.key}:${t.effect}`)
                        .join(', ')}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5">
                  {editTaints.length === 0 ? (
                    <div className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-500 font-mono">
                      No custom/operator taints configured.
                    </div>
                  ) : (
                    editTaints.map((t, idx) => (
                      <div
                        key={`${t.key}-${idx}`}
                        className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800"
                      >
                        <span className="font-mono text-amber-200 truncate">
                          {t.value ? `${t.key}=${t.value}` : t.key}
                        </span>
                        <div className="flex items-center gap-2 shrink-0">
                          <select
                            value={t.effect}
                            onChange={(e) => {
                              const eff = e.target.value as 'NoSchedule' | 'PreferNoSchedule' | 'NoExecute';
                              setEditTaints((prev) =>
                                prev.map((item, i) => (i === idx ? { ...item, effect: eff } : item))
                              );
                            }}
                            className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-200"
                          >
                            <option value="NoSchedule">NoSchedule</option>
                            <option value="PreferNoSchedule">PreferNoSchedule</option>
                            <option value="NoExecute">NoExecute</option>
                          </select>
                          <button
                            type="button"
                            onClick={() =>
                              setEditTaints((prev) => prev.filter((_, i) => i !== idx))
                            }
                            className="p-1 text-slate-400 hover:text-rose-400"
                            title="Remove taint"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                  <input
                    type="text"
                    value={newTaintKey}
                    onChange={(e) => setNewTaintKey(e.target.value)}
                    placeholder="Key (e.g. CriticalAddonsOnly)"
                    className="sm:col-span-5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-white font-mono"
                  />
                  <input
                    type="text"
                    value={newTaintVal}
                    onChange={(e) => setNewTaintVal(e.target.value)}
                    placeholder="Value (optional)"
                    className="sm:col-span-3 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-white font-mono"
                  />
                  <select
                    value={newTaintEffect}
                    onChange={(e) =>
                      setNewTaintEffect(e.target.value as 'NoSchedule' | 'PreferNoSchedule' | 'NoExecute')
                    }
                    className="sm:col-span-2 bg-slate-950 border border-slate-800 rounded-lg px-2 py-1.5 text-white font-mono"
                  >
                    <option value="NoSchedule">NoSchedule</option>
                    <option value="PreferNoSchedule">PreferNoSchedule</option>
                    <option value="NoExecute">NoExecute</option>
                  </select>
                  <button
                    type="button"
                    onClick={() => {
                      const key = newTaintKey.trim();
                      if (!key) return;
                      if (SYSTEM_CONDITION_TAINT_KEYS.has(key)) {
                        setModalError(`System condition taint '${key}' is managed automatically by Kubernetes.`);
                        return;
                      }
                      setModalError(null);
                      setEditTaints((prev) => [
                        ...prev.filter((t) => !(t.key === key && t.effect === newTaintEffect)),
                        { key, value: newTaintVal.trim(), effect: newTaintEffect },
                      ]);
                      setNewTaintKey('');
                      setNewTaintVal('');
                    }}
                    className="sm:col-span-2 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold"
                  >
                    <Plus className="w-3.5 h-3.5" /> Add
                  </button>
                </div>
              </div>

              {/* Custom Labels */}
              <div className="space-y-2.5 pt-2 border-t border-slate-800">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                  Custom Node Labels
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(editCustomLabels).length === 0 ? (
                    <span className="text-slate-500 font-mono">No custom user labels set.</span>
                  ) : (
                    Object.entries(editCustomLabels).map(([k, v]) => (
                      <span
                        key={k}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 font-mono text-sky-300"
                      >
                        {k}={v}
                        <button
                          type="button"
                          onClick={() => {
                            setEditCustomLabels((prev) => {
                              const next = { ...prev };
                              delete next[k];
                              return next;
                            });
                          }}
                          className="text-slate-500 hover:text-rose-400"
                        >
                          ✕
                        </button>
                      </span>
                    ))
                  )}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                  <input
                    type="text"
                    value={newLabelKey}
                    onChange={(e) => setNewLabelKey(e.target.value)}
                    placeholder="Label key (e.g. topology.kubernetes.io/zone)"
                    className="sm:col-span-6 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-white font-mono"
                  />
                  <input
                    type="text"
                    value={newLabelVal}
                    onChange={(e) => setNewLabelVal(e.target.value)}
                    placeholder="Value"
                    className="sm:col-span-4 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-white font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      const k = newLabelKey.trim();
                      if (!k) return;
                      if (!isEditableCustomLabelKey(k)) {
                        setModalError(`Label key '${k}' is protected or managed via role controls above.`);
                        return;
                      }
                      setModalError(null);
                      setEditCustomLabels((prev) => ({ ...prev, [k]: newLabelVal.trim() }));
                      setNewLabelKey('');
                      setNewLabelVal('');
                    }}
                    className="sm:col-span-2 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold"
                  >
                    <Plus className="w-3.5 h-3.5" /> Add
                  </button>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-end gap-3 p-5 border-t border-slate-800 bg-slate-950/60">
              <button
                type="button"
                onClick={() => setEditingNode(null)}
                disabled={savingNode}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleSaveNodeScheduling}
                disabled={savingNode}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
              >
                {savingNode ? 'Applying...' : `Apply to ${editingNode.name}`}
              </button>
            </div>
          </div>
        </div>
      )}

      {pairModalOpen && (() => {
        const displayHost =
          pairSession?.serverHost ||
          (typeof window !== 'undefined' ? window.location.host : 'axonwall.local:2966');
        const displayServerUrl =
          pairSession?.serverUrl ||
          (typeof window !== 'undefined' ? window.location.origin : `https://${displayHost}`);
        const displayCode = formatPairCodeDisplay(pairSession?.code);
        const rawCode = pairSession?.code || '';
        const cliOneLiner =
          pairSession?.pairCommand || `sudo axonwall-k3s-pair --server ${displayHost}`;
        const cloudInitSnippet =
          pairSession?.cloudInitSnippet ||
          [
            '#cloud-config',
            'axonwall:',
            '  edition: k3s-storage',
            '  k3s:',
            `    pair_server: ${displayServerUrl}`,
            `    pair_code: "${rawCode || displayCode}"`,
            ...(pairSession?.tlsSha256 ? [`    pair_tls_sha256: "${pairSession.tlsSha256}"`] : []),
          ].join('\n');
        const countdown = pairSession
          ? formatCountdown(pairSession.expiresAt, pairNowMs)
          : { label: '10:00', expired: false };
        const isWaitingState =
          pairSession?.state === 'pending' || pairSession?.state === 'waiting';
        const isTerminalState =
          pairSession?.state === 'revoked' ||
          pairSession?.state === 'expired' ||
          pairSession?.state === 'burned' ||
          pairSession?.state === 'joined' ||
          (isWaitingState && countdown.expired);
        const stepIdx = pairSession ? pairStateStepIndex(pairSession.state) : -1;

        return (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
            <div className="w-full max-w-3xl max-h-[92vh] overflow-y-auto rounded-2xl bg-slate-900 border border-slate-700 shadow-2xl">
              <div className="flex items-start justify-between gap-4 p-5 border-b border-slate-800">
                <div className="flex items-center gap-3">
                  <div className="w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                    <KeyRound className="w-4 h-4" />
                  </div>
                  <div>
                    <h2 className="text-base font-bold text-white">Pair New K3s Cluster Node</h2>
                    <p className="text-xs text-slate-400">
                      Generate a single-use 6-digit pairing code to stream the K3s binary and bootstrap a node over TLS.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setPairModalOpen(false)}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-5 space-y-5 text-xs">
                {pairError && (
                  <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300">
                    {pairError}
                  </div>
                )}

                {/* Preset Selector */}
                <div className="space-y-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                    Node Role Preset
                  </span>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    {(
                      [
                        {
                          id: 'worker-storage' as const,
                          title: 'Worker + ZFS Storage',
                          badge: 'Recommended',
                          desc: 'K3s agent with worker,storage roles & ZFS/OpenEBS storage.',
                          activeCls: 'bg-emerald-500/15 border-emerald-500/50 text-emerald-200',
                          badgeCls: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
                        },
                        {
                          id: 'worker-compute' as const,
                          title: 'Compute Worker',
                          badge: 'Agent',
                          desc: 'Stateless K3s agent node for application & ingress workloads.',
                          activeCls: 'bg-sky-500/15 border-sky-500/50 text-sky-200',
                          badgeCls: 'bg-sky-500/20 text-sky-300 border-sky-500/30',
                        },
                        {
                          id: 'ha-server' as const,
                          title: 'HA Control Plane',
                          badge: 'Server',
                          desc: 'Additional embedded-etcd server node for 3+ node quorum.',
                          activeCls: 'bg-amber-500/15 border-amber-500/50 text-amber-200',
                          badgeCls: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
                        },
                      ] as const
                    ).map((opt) => {
                      const selected = pairPreset === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => handleSelectPairPreset(opt.id)}
                          className={`p-3 rounded-xl border text-left transition ${
                            selected
                              ? opt.activeCls
                              : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1.5">
                            <span className="font-semibold">{opt.title}</span>
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-mono border ${opt.badgeCls}`}
                            >
                              {opt.badge}
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                            {opt.desc}
                          </p>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Provisioning Toggles */}
                <div className="space-y-2.5 pt-2 border-t border-slate-800">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                    Bootstrap Options
                  </span>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    <label className="flex items-center gap-2.5 p-2.5 rounded-xl bg-slate-950 border border-slate-800 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={pairPropagateSsh}
                        onChange={(e) => setPairPropagateSsh(e.target.checked)}
                        className="accent-cyan-500 w-4 h-4"
                      />
                      <div>
                        <div className="font-semibold text-slate-200">Propagate Admin SSH Keys</div>
                        <div className="text-[10px] text-slate-400">Sync authorized keys to node</div>
                      </div>
                    </label>
                    <label className="flex items-center gap-2.5 p-2.5 rounded-xl bg-slate-950 border border-slate-800 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={pairRegistryMirror}
                        onChange={(e) => setPairRegistryMirror(e.target.checked)}
                        className="accent-cyan-500 w-4 h-4"
                      />
                      <div>
                        <div className="font-semibold text-slate-200">Configure Local Registry Mirror</div>
                        <div className="text-[10px] font-mono text-slate-400">localhost:5001</div>
                      </div>
                    </label>
                    <label className="flex items-center gap-2.5 p-2.5 rounded-xl bg-slate-950 border border-slate-800 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={pairEnableServiceLb}
                        onChange={(e) => setPairEnableServiceLb(e.target.checked)}
                        className="accent-cyan-500 w-4 h-4"
                      />
                      <div>
                        <div className="font-semibold text-slate-200">Enable ServiceLB (svclb) on Worker</div>
                        <div className="text-[10px] font-mono text-slate-400">enablelb=true label</div>
                      </div>
                    </label>
                  </div>

                  {/* Advanced Remote/WAN Toggle */}
                  <div>
                    <button
                      type="button"
                      onClick={() => setPairAdvancedOpen((v) => !v)}
                      className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-slate-400 hover:text-slate-200"
                    >
                      {pairAdvancedOpen ? (
                        <ChevronUp className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronDown className="w-3.5 h-3.5" />
                      )}
                      Advanced Source Policy
                    </button>
                    {pairAdvancedOpen && (
                      <label className="mt-2 flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-950 border border-amber-500/30 cursor-pointer">
                        <div>
                          <div className="font-semibold text-amber-300">Allow Remote / WAN Source</div>
                          <div className="text-[11px] text-slate-400">
                            By default, pairing redemption is restricted to LAN / RFC1918 / WireGuard sources. Enable only for remote WAN nodes.
                          </div>
                        </div>
                        <input
                          type="checkbox"
                          checked={pairAllowRemote}
                          onChange={(e) => setPairAllowRemote(e.target.checked)}
                          className="accent-amber-500 w-4 h-4 shrink-0"
                        />
                      </label>
                    )}
                  </div>
                </div>

                {/* Active Pairing Code & Live Telemetry Card */}
                {pairSession ? (
                  <div className="p-4 rounded-2xl bg-slate-950 border border-cyan-500/30 space-y-4">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="space-y-1">
                        <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400 block">
                          One-Time 6-Digit Pairing Code
                        </span>
                        <div className="flex items-center gap-3">
                          <span className="text-3xl sm:text-4xl font-bold font-mono tracking-[0.2em] text-cyan-300">
                            {displayCode}
                          </span>
                          {rawCode && (
                            <button
                              type="button"
                              onClick={() => handleCopyText('code', rawCode)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200"
                            >
                              {pairCopiedKey === 'code' ? (
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              {pairCopiedKey === 'code' ? 'Copied' : 'Copy'}
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {pairSession.tlsSas && (
                          <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono font-semibold">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            TLS SAS: {pairSession.tlsSas}
                          </span>
                        )}
                        <span
                          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border font-mono font-semibold ${
                            countdown.expired || pairSession.state === 'revoked'
                              ? 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                              : pairSession.state === 'joined'
                                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                : 'bg-slate-900 border-slate-700 text-slate-200'
                          }`}
                        >
                          <Clock className="w-3.5 h-3.5" />
                          {pairSession.state === 'revoked'
                            ? 'Revoked'
                            : pairSession.state === 'joined'
                              ? 'Joined ✓'
                              : countdown.label}
                        </span>
                      </div>
                    </div>

                    {/* Live State Stepper */}
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                      {[
                        { label: 'Waiting', active: stepIdx >= 0, current: stepIdx === 0 },
                        {
                          label: pairSession.redeemedByHost
                            ? `Redeemed by ${pairSession.redeemedByHost}`
                            : pairSession.redeemedByIp
                              ? `Redeemed by ${pairSession.redeemedByIp}`
                              : 'Redeemed',
                          active: stepIdx >= 1,
                          current: stepIdx === 1,
                        },
                        { label: 'Binary Streamed', active: stepIdx >= 2, current: stepIdx === 2 },
                        {
                          label: pairSession.joinedNodeName
                            ? `Joined ✓ (${pairSession.joinedNodeName})`
                            : 'Joined ✓',
                          active: stepIdx >= 3,
                          current: stepIdx === 3,
                        },
                      ].map((step, idx) => (
                        <div
                          key={idx}
                          className={`px-3 py-2 rounded-xl border text-[11px] font-mono truncate ${
                            step.active
                              ? step.current && pairSession.state !== 'joined'
                                ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                                : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                              : 'bg-slate-900 border-slate-800 text-slate-500'
                          }`}
                          title={step.label}
                        >
                          {idx + 1}. {step.label}
                        </div>
                      ))}
                    </div>

                    {/* CLI One-Liner */}
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] font-semibold text-slate-300">
                          Run on Target Node (SSH / Console)
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopyText('cli', cliOneLiner)}
                          className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200"
                        >
                          {pairCopiedKey === 'cli' ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          {pairCopiedKey === 'cli' ? 'Copied' : 'Copy Command'}
                        </button>
                      </div>
                      <pre className="p-3 rounded-xl bg-slate-900 border border-slate-800 font-mono text-[11px] text-cyan-200 overflow-x-auto">
                        {cliOneLiner}
                      </pre>
                    </div>

                    {/* Cloud-Init Snippet */}
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] font-semibold text-slate-300">
                          Cloud-Init Unattended Snippet
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopyText('cloudinit', cloudInitSnippet)}
                          className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200"
                        >
                          {pairCopiedKey === 'cloudinit' ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          {pairCopiedKey === 'cloudinit' ? 'Copied' : 'Copy YAML'}
                        </button>
                      </div>
                      <pre className="p-3 rounded-xl bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-200 overflow-x-auto">
                        {cloudInitSnippet}
                      </pre>
                    </div>
                  </div>
                ) : (
                  <div className="p-5 rounded-2xl bg-slate-950 border border-slate-800 text-center space-y-3">
                    <p className="text-slate-300">
                      Select a node preset and options above, then generate a short-lived 6-digit pairing code.
                    </p>
                    <button
                      type="button"
                      disabled={pairBusy}
                      onClick={() => handleCreatePairSession()}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-xs font-semibold text-white transition"
                    >
                      <KeyRound className="w-3.5 h-3.5" />
                      {pairBusy ? 'Generating Code...' : 'Generate 6-Digit Pairing Code'}
                    </button>
                  </div>
                )}

                {pairSessionsList.length > 0 && (
                  <div className="space-y-2 pt-2 border-t border-slate-800">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                      Recent Pairing Sessions
                    </span>
                    <div className="max-h-32 overflow-y-auto space-y-1.5">
                      {pairSessionsList.map((s) => (
                        <div
                          key={s.id}
                          className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono"
                        >
                          <div className="flex items-center gap-2 truncate">
                            <span className="text-slate-200">{s.preset}</span>
                            <span className="text-slate-500">•</span>
                            <span className="text-cyan-300">{s.state}</span>
                            {s.redeemedByHost && (
                              <span className="text-slate-400 truncate">({s.redeemedByHost})</span>
                            )}
                          </div>
                          {(s.state === 'pending' || s.state === 'waiting') && (
                            <button
                              type="button"
                              disabled={pairBusy}
                              onClick={() => handleRevokePairSession(s.id)}
                              className="text-rose-400 hover:text-rose-300 shrink-0"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 p-5 border-t border-slate-800 bg-slate-950/60">
                <div className="flex items-center gap-2">
                  {pairSession && !isTerminalState && (
                    <button
                      type="button"
                      disabled={pairBusy}
                      onClick={() => handleRevokePairSession(pairSession.id)}
                      className="px-3.5 py-2 rounded-lg bg-rose-600/20 hover:bg-rose-600/30 border border-rose-500/40 text-xs font-semibold text-rose-300"
                    >
                      Revoke Code
                    </button>
                  )}
                  {pairSession && (
                    <button
                      type="button"
                      disabled={pairBusy}
                      onClick={() =>
                        handleCreatePairSession(!isTerminalState ? pairSession.id : undefined)
                      }
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-xs font-semibold text-white"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${pairBusy ? 'animate-spin' : ''}`} />
                      Regenerate
                    </button>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setPairModalOpen(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
