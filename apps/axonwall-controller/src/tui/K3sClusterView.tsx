import React from 'react';
import { Box, Text } from 'ink';

export type K3sSubPanel = 'nodes' | 'pods' | 'storage';

export interface K3sNodeTaintData {
  key?: string;
  value?: string;
  effect?: string;
}

export interface K3sNodeConditionData {
  type?: string;
  status?: string;
  reason?: string;
  message?: string;
}

export interface K3sNodePulseData {
  name: string;
  status?: string;
  roles?: string;
  role?: string;
  internalIp?: string;
  ipAddress?: string;
  version?: string;
  unschedulable?: boolean;
  podCount?: number;
  podCapacity?: number;
  cpuCapacityMillis?: number;
  cpuAllocatableMillis?: number;
  cpuRequestsMillis?: number;
  cpuLimitsMillis?: number;
  cpuUsageMillis?: number | null;
  memCapacityBytes?: number;
  memAllocatableBytes?: number;
  memRequestsBytes?: number;
  memLimitsBytes?: number;
  memUsageBytes?: number | null;
  ephemeralStorageCapacityBytes?: number;
  ephemeralStorageAllocatableBytes?: number;
  ephemeralStorageUsageBytes?: number | null;
  ephemeralDiskUsedPct?: number | null;
  ephemeralDisk?: string;
  diskPressure?: boolean;
  memoryPressure?: boolean;
  pidPressure?: boolean;
  conditions?: K3sNodeConditionData[];
  taints?: K3sNodeTaintData[];
}

export interface K3sPodIssueData {
  name: string;
  namespace?: string;
  restarts?: number;
  status?: string;
  reason?: string;
  message?: string;
  nodeName?: string;
  node?: string;
  ready?: string;
  age?: string;
}

export interface K3sNamespacePulseData {
  name: string;
  status?: string;
  podsRunning?: number;
  podsUnhealthy?: number;
  podsTotal?: number;
  services?: number;
  ingresses?: number;
  pvcs?: number;
}

export interface K3sStorageClassUsageData {
  name: string;
  provisioner?: string;
  pvcCount?: number;
  boundCount?: number;
  pendingCount?: number;
  totalBytes?: number;
  isDefault?: boolean;
}

export interface K3sPvcSummaryData {
  name: string;
  namespace?: string;
  status?: string;
  volumeName?: string;
  capacity?: string;
  capacityBytes?: number;
  storageClass?: string;
}

export interface K3sPvSummaryItem {
  name?: string;
  phase?: string;
  status?: string;
  capacity?: string;
  capacityBytes?: number;
  storageClass?: string;
  reclaimPolicy?: string;
  claim?: string;
}

export interface K3sPvSummaryAggregate {
  total?: number;
  bound?: number;
  available?: number;
  released?: number;
  failed?: number;
  pending?: number;
  totalBytes?: number;
  items?: K3sPvSummaryItem[];
}

export interface K3sEventItemData {
  type?: string;
  reason?: string;
  namespace?: string;
  involvedKind?: string;
  involvedName?: string;
  message?: string;
  count?: number;
  lastTimestamp?: string;
  source?: string;
}

export interface K3sClusterCountsData {
  nodesReady?: number;
  nodesTotal?: number;
  nodesCordoned?: number;
  podsRunning?: number;
  podsPending?: number;
  podsFailed?: number;
  podsSucceeded?: number;
  podsUnknown?: number;
  podsTotal?: number;
  totalRestarts?: number;
  deploymentsReady?: number;
  deploymentsTotal?: number;
  statefulSetsReady?: number;
  statefulSetsTotal?: number;
  daemonSetsReady?: number;
  daemonSetsTotal?: number;
  pvcsBound?: number;
  pvcsTotal?: number;
  pvsTotal?: number;
  storageClassesTotal?: number;
  namespacesTotal?: number;
  warningEventsCount?: number;
  normalEventsCount?: number;
}

export interface K3sEtcdQuorumData {
  ready?: number;
  total?: number;
  healthy?: boolean;
}

export interface K3sStatusData {
  enabled?: boolean;
  running?: boolean;
  serviceActive?: boolean;
  clusterJoined?: boolean;
  role?: string;
  cniPlugin?: string;
  haTopology?: string;
  haAutoJoined?: boolean;
  openEbsReady?: boolean;
  openEbsHealthy?: boolean;
  zfsLocalPvPool?: string;
  k3sVersion?: string;
  activePairingSessions?: number;
  pairingSessions?: unknown[];
  etcdQuorum?: K3sEtcdQuorumData;
  nodes?: K3sNodePulseData[];
  volumes?: Array<{
    name?: string;
    namespace?: string;
    storageClass?: string;
    capacity?: string;
    replicaState?: string;
    status?: string;
  }>;
  lastSyncMessage?: string;
  error?: string;
}

export interface K3sPulseData {
  available?: boolean;
  error?: string;
  timestamp?: string;
  metricsAvailable?: boolean;
  cniPlugin?: string;
  k3sVersion?: string;
  haTopology?: string;
  role?: string;
  activePairingSessions?: number;
  etcdQuorum?: K3sEtcdQuorumData;
  counts?: K3sClusterCountsData;
  namespaceStats?: K3sNamespacePulseData[];
  nodes?: K3sNodePulseData[];
  storageByClass?: K3sStorageClassUsageData[];
  unhealthyPods?: K3sPodIssueData[];
  topRestartingPods?: K3sPodIssueData[];
  warningEvents?: K3sEventItemData[];
  recentEvents?: K3sEventItemData[];
  pvcsSummary?: K3sPvcSummaryData[];
  pvsSummary?: K3sPvSummaryItem[] | K3sPvSummaryAggregate;
}

export interface K3sClusterMetricsSample {
  cpuPct: number;
  memPct: number;
  podPct: number;
  workloadPct: number;
  cpuFromMetrics: boolean;
  memFromMetrics: boolean;
}

export interface K3sClusterViewProps {
  status: K3sStatusData | null;
  pulse: K3sPulseData | null;
  subPanel: K3sSubPanel;
  cpuHistory: number[];
  memHistory: number[];
  podHistory: number[];
  workloadHistory: number[];
  lastUpdated?: string | null;
  error?: string | null;
  cursorIdx?: number;
}

const SPARK_BLOCKS = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'] as const;

export function computeK3sClusterMetrics(pulse: K3sPulseData | null): K3sClusterMetricsSample {
  const nodes = pulse?.nodes ?? [];
  let cpuAlloc = 0;
  let cpuUsage = 0;
  let cpuReq = 0;
  let hasCpuUsage = false;

  let memAlloc = 0;
  let memUsage = 0;
  let memReq = 0;
  let hasMemUsage = false;

  let podsUsed = 0;
  let podsCap = 0;

  for (const n of nodes) {
    cpuAlloc += n.cpuAllocatableMillis || n.cpuCapacityMillis || 0;
    cpuReq += n.cpuRequestsMillis || 0;
    if (typeof n.cpuUsageMillis === 'number' && Number.isFinite(n.cpuUsageMillis)) {
      cpuUsage += n.cpuUsageMillis;
      hasCpuUsage = true;
    }

    memAlloc += n.memAllocatableBytes || n.memCapacityBytes || 0;
    memReq += n.memRequestsBytes || 0;
    if (typeof n.memUsageBytes === 'number' && Number.isFinite(n.memUsageBytes)) {
      memUsage += n.memUsageBytes;
      hasMemUsage = true;
    }

    podsUsed += n.podCount || 0;
    podsCap += n.podCapacity || 0;
  }

  const cpuFromMetrics = Boolean(pulse?.metricsAvailable && hasCpuUsage);
  const memFromMetrics = Boolean(pulse?.metricsAvailable && hasMemUsage);

  const cpuPct =
    cpuAlloc > 0 ? clampPct(((cpuFromMetrics ? cpuUsage : cpuReq) / cpuAlloc) * 100) : 0;
  const memPct =
    memAlloc > 0 ? clampPct(((memFromMetrics ? memUsage : memReq) / memAlloc) * 100) : 0;

  const totalPods = podsUsed || pulse?.counts?.podsTotal || 0;
  const podPct = podsCap > 0 ? clampPct((totalPods / podsCap) * 100) : 0;

  const c = pulse?.counts;
  const wlReady =
    (c?.deploymentsReady || 0) + (c?.statefulSetsReady || 0) + (c?.daemonSetsReady || 0);
  const wlTotal =
    (c?.deploymentsTotal || 0) + (c?.statefulSetsTotal || 0) + (c?.daemonSetsTotal || 0);
  const workloadPct = wlTotal > 0 ? clampPct((wlReady / wlTotal) * 100) : pulse?.available ? 100 : 0;

  return {
    cpuPct,
    memPct,
    podPct,
    workloadPct,
    cpuFromMetrics,
    memFromMetrics,
  };
}

function clampPct(v: number): number {
  if (!Number.isFinite(v)) return 0;
  return Math.max(0, Math.min(100, Math.round(v)));
}

function renderBar(pct: number, width = 12): string {
  const clamped = clampPct(pct);
  const filled = Math.round((clamped / 100) * width);
  return '█'.repeat(filled) + '░'.repeat(Math.max(0, width - filled));
}

function renderSparkline(samples: number[], width = 16): string {
  if (!samples || samples.length === 0) {
    return '·'.repeat(width);
  }
  const tail = samples.slice(-width);
  const padCount = Math.max(0, width - tail.length);
  const chars = tail.map((val) => {
    const p = clampPct(val);
    const idx = Math.min(SPARK_BLOCKS.length - 1, Math.floor((p / 100) * (SPARK_BLOCKS.length - 1)));
    return SPARK_BLOCKS[idx]!;
  });
  return '·'.repeat(padCount) + chars.join('');
}

function barColor(pct: number, invertHealth = false): 'green' | 'yellow' | 'red' {
  if (invertHealth) {
    if (pct >= 95) return 'green';
    if (pct >= 75) return 'yellow';
    return 'red';
  }
  if (pct >= 85) return 'red';
  if (pct >= 65) return 'yellow';
  return 'green';
}

function formatBytesCompact(bytes?: number | null): string {
  if (bytes === undefined || bytes === null || !Number.isFinite(bytes) || bytes <= 0) return '—';
  const units = ['B', 'Ki', 'Mi', 'Gi', 'Ti'];
  let val = bytes;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u++;
  }
  return `${val >= 10 ? Math.round(val) : val.toFixed(1)}${units[u]}`;
}

function truncate(str: string, maxLen: number): string {
  if (str.length <= maxLen) return str;
  if (maxLen <= 1) return str.slice(0, maxLen);
  return str.slice(0, maxLen - 1) + '…';
}

function compactRoles(roles?: string): string {
  if (!roles || roles === '<none>') return 'worker';
  return roles
    .split(',')
    .map((r) => {
      const t = r.trim();
      if (t === 'control-plane') return 'cp';
      if (t === 'master') return 'mstr';
      return t;
    })
    .filter(Boolean)
    .join(',');
}

function isControlPlaneNode(node: K3sNodePulseData): boolean {
  const r = `${node.roles || ''} ${node.role || ''}`.toLowerCase();
  return r.includes('control-plane') || r.includes('master') || r.includes('etcd');
}

function isNodeReady(node: K3sNodePulseData): boolean {
  const s = (node.status || '').toLowerCase();
  return s === 'ready' || s.startsWith('ready,');
}

function extractPressureFlags(node: K3sNodePulseData): string[] {
  const flags: string[] = [];
  const conds = node.conditions || [];
  const hasCond = (t: string) =>
    conds.some((c) => c.type === t && (c.status || '').toLowerCase() === 'true');
  if (node.diskPressure || hasCond('DiskPressure')) flags.push('DiskP');
  if (node.memoryPressure || hasCond('MemoryPressure')) flags.push('MemP');
  if (node.pidPressure || hasCond('PIDPressure')) flags.push('PIDP');
  return flags;
}

function formatEphemeral(node: K3sNodePulseData): string {
  if (node.ephemeralDisk) return truncate(node.ephemeralDisk, 8);
  if (typeof node.ephemeralDiskUsedPct === 'number' && Number.isFinite(node.ephemeralDiskUsedPct)) {
    return `${clampPct(node.ephemeralDiskUsedPct)}%`;
  }
  const cap = node.ephemeralStorageAllocatableBytes || node.ephemeralStorageCapacityBytes || 0;
  if (
    cap > 0 &&
    typeof node.ephemeralStorageUsageBytes === 'number' &&
    Number.isFinite(node.ephemeralStorageUsageBytes)
  ) {
    return `${clampPct((node.ephemeralStorageUsageBytes / cap) * 100)}%`;
  }
  if (cap > 0) return formatBytesCompact(cap);
  return '—';
}

function podStatusTone(status?: string): 'red' | 'yellow' | 'magenta' | 'gray' {
  const s = (status || '').toLowerCase();
  if (
    s.includes('crashloop') ||
    s.includes('error') ||
    s.includes('failed') ||
    s.includes('oom') ||
    s.includes('imagepull') ||
    s.includes('errimagepull')
  ) {
    return 'red';
  }
  if (s.includes('pending') || s.includes('notready') || s.includes('init') || s.includes('terminating')) {
    return 'yellow';
  }
  if (s.includes('evicted') || s.includes('unknown')) return 'magenta';
  return 'gray';
}

function shortTimestamp(ts?: string): string {
  if (!ts) return '—';
  const tIdx = ts.indexOf('T');
  if (tIdx >= 0 && ts.length >= tIdx + 9) {
    return ts.slice(tIdx + 1, tIdx + 9);
  }
  return truncate(ts, 8);
}

export function K3sClusterView({
  status,
  pulse,
  subPanel,
  cpuHistory,
  memHistory,
  podHistory,
  workloadHistory,
  lastUpdated,
  error,
  cursorIdx = 0,
}: K3sClusterViewProps) {
  const nodes: K3sNodePulseData[] =
    (pulse?.nodes && pulse.nodes.length > 0 ? pulse.nodes : status?.nodes) || [];

  const metrics = computeK3sClusterMetrics(pulse);

  // Cluster Header Strip values
  const clusterOnline = Boolean(pulse?.available || status?.running || status?.serviceActive);
  const k3sStateLabel = clusterOnline
    ? pulse?.available
      ? 'ONLINE'
      : 'DEGRADED'
    : status?.enabled
      ? 'DOWN'
      : 'OFFLINE';
  const k3sStateColor: 'green' | 'yellow' | 'red' =
    k3sStateLabel === 'ONLINE' ? 'green' : k3sStateLabel === 'DEGRADED' ? 'yellow' : 'red';

  const k3sVersion =
    pulse?.k3sVersion || status?.k3sVersion || nodes[0]?.version || 'unknown';
  const haTopology = pulse?.haTopology || status?.haTopology || 'single';
  const nodeRole = pulse?.role || status?.role || 'server';

  // etcd quorum: prefer explicit quorum struct, else derive from control-plane nodes
  const cpNodes = nodes.filter(isControlPlaneNode);
  const cpTotal = pulse?.etcdQuorum?.total ?? status?.etcdQuorum?.total ?? cpNodes.length;
  const cpReady =
    pulse?.etcdQuorum?.ready ??
    status?.etcdQuorum?.ready ??
    cpNodes.filter(isNodeReady).length;
  const quorumHealthy =
    pulse?.etcdQuorum?.healthy ??
    status?.etcdQuorum?.healthy ??
    (cpTotal > 0 ? cpReady >= Math.floor(cpTotal / 2) + 1 : clusterOnline);

  const openEbsOk = Boolean(status?.openEbsHealthy ?? status?.openEbsReady);
  const openEbsPool = status?.zfsLocalPvPool || '—';
  const pairingCount =
    pulse?.activePairingSessions ??
    status?.activePairingSessions ??
    (Array.isArray(status?.pairingSessions) ? status.pairingSessions.length : 0);

  const counts = pulse?.counts;

  // Build deduplicated Unhealthy & Restarting Pods triage list
  const triagePods: K3sPodIssueData[] = [];
  const seenPods = new Set<string>();
  const pushPod = (p: K3sPodIssueData) => {
    const key = `${p.namespace || 'default'}/${p.name}`;
    if (seenPods.has(key)) return;
    seenPods.add(key);
    triagePods.push(p);
  };
  for (const p of pulse?.unhealthyPods || []) {
    pushPod(p);
  }
  for (const p of pulse?.topRestartingPods || []) {
    const st = (p.status || '').toLowerCase();
    const isUnhealthy =
      (p.restarts || 0) > 0 ||
      (st !== '' && st !== 'running' && st !== 'succeeded' && st !== 'completed');
    if (isUnhealthy) {
      pushPod(p);
    }
  }

  // Namespace breakdown sorted by unhealthy desc, then total pods desc
  const namespaces = [...(pulse?.namespaceStats || [])].sort(
    (a, b) =>
      (b.podsUnhealthy || 0) - (a.podsUnhealthy || 0) ||
      (b.podsTotal || 0) - (a.podsTotal || 0)
  );

  // Storage & Events data
  const storageClasses = pulse?.storageByClass || [];
  const pvcsSummary = pulse?.pvcsSummary || [];
  const pvcsBound = counts?.pvcsBound ?? pvcsSummary.filter((p) => (p.status || '').toLowerCase() === 'bound').length;
  const pvcsTotal = counts?.pvcsTotal ?? pvcsSummary.length;
  const pvcsPending = Math.max(0, pvcsTotal - pvcsBound);
  const pendingPvcs = pvcsSummary.filter((p) => (p.status || '').toLowerCase() !== 'bound');

  // PV health normalization (supports array or aggregate object in pulse.pvsSummary)
  const rawPvs = pulse?.pvsSummary;
  let pvStats = { total: counts?.pvsTotal ?? 0, bound: 0, available: 0, released: 0, failed: 0 };
  let pvItems: K3sPvSummaryItem[] = [];
  if (Array.isArray(rawPvs)) {
    pvItems = rawPvs;
    pvStats.total = rawPvs.length || pvStats.total;
    for (const pv of rawPvs) {
      const s = (pv.phase || pv.status || '').toLowerCase();
      if (s === 'bound') pvStats.bound++;
      else if (s === 'available') pvStats.available++;
      else if (s === 'released') pvStats.released++;
      else if (s === 'failed') pvStats.failed++;
    }
  } else if (rawPvs && typeof rawPvs === 'object') {
    pvStats = {
      total: rawPvs.total ?? counts?.pvsTotal ?? 0,
      bound: rawPvs.bound ?? 0,
      available: rawPvs.available ?? 0,
      released: rawPvs.released ?? 0,
      failed: rawPvs.failed ?? 0,
    };
    pvItems = rawPvs.items || [];
  } else if (status?.volumes && status.volumes.length > 0) {
    pvStats.total = pvStats.total || status.volumes.length;
    pvStats.bound = status.volumes.filter((v) => (v.status || '').toLowerCase() === 'bound').length;
  }

  const warningEvents =
    pulse?.warningEvents && pulse.warningEvents.length > 0
      ? pulse.warningEvents
      : (pulse?.recentEvents || []).filter((e) => (e.type || '').toLowerCase() === 'warning');
  const displayEvents =
    warningEvents.length > 0 ? warningEvents : (pulse?.recentEvents || []).slice(0, 8);
  const showingNormalFallback = warningEvents.length === 0 && displayEvents.length > 0;

  return (
    <Box flexDirection="column" gap={0}>
      {/* Cluster Header Strip */}
      <Box borderStyle="round" borderColor={k3sStateColor} paddingX={1} flexDirection="column">
        <Text wrap="truncate-end">
          <Text bold color={k3sStateColor}>● K3s {k3sStateLabel}</Text>
          <Text color="gray"> · </Text>
          <Text color="cyan">{k3sVersion}</Text>
          <Text color="gray"> · HA: </Text>
          <Text color="white" bold>{haTopology}</Text>
          <Text color="gray"> (</Text>
          <Text color="yellow">{nodeRole}</Text>
          <Text color="gray">) · etcd Quorum: </Text>
          <Text bold color={cpTotal === 0 ? 'gray' : quorumHealthy ? 'green' : 'red'}>
            {cpReady}/{cpTotal}
          </Text>
          <Text color="gray"> · OpenEBS ZFS: </Text>
          <Text bold color={openEbsOk ? 'green' : 'yellow'}>
            {openEbsOk ? 'READY' : 'WAIT'}
          </Text>
          <Text color="gray"> ({openEbsPool}) · Pairing: </Text>
          <Text bold color={pairingCount > 0 ? 'magenta' : 'gray'}>{pairingCount}</Text>
        </Text>
        <Text color="gray" wrap="truncate-end">
          Nodes: {counts?.nodesReady ?? nodes.filter(isNodeReady).length}/{counts?.nodesTotal ?? nodes.length} ready
          {counts?.nodesCordoned ? ` (${counts.nodesCordoned} cordoned)` : ''} · Pods: {counts?.podsRunning ?? 0}/{counts?.podsTotal ?? 0} running
          {counts?.podsPending ? `, ${counts.podsPending} pending` : ''}
          {counts?.podsFailed ? `, ${counts.podsFailed} failed` : ''} · Restarts: {counts?.totalRestarts ?? 0} · Warnings: {counts?.warningEventsCount ?? warningEvents.length}
          {lastUpdated ? ` · Updated ${shortTimestamp(lastUpdated)}` : ''}
        </Text>
      </Box>

      {(error || pulse?.error) && (
        <Text color="yellow" wrap="truncate-end">
          ⚠ Telemetry note: {error || pulse?.error}
        </Text>
      )}

      {/* Cluster Capacity Bars & Rolling Sparklines */}
      <Box flexDirection="column" marginTop={0} paddingX={1}>
        <Text wrap="truncate-end">
          <Text bold color="white">{'CPU  '.padEnd(9, ' ')}</Text>
          <Text color={barColor(metrics.cpuPct)}>{renderBar(metrics.cpuPct, 14)}</Text>
          <Text bold color={barColor(metrics.cpuPct)}>{` ${String(metrics.cpuPct).padStart(3, ' ')}% `}</Text>
          <Text color="cyan">{renderSparkline(cpuHistory, 16)}</Text>
          <Text color="gray">{metrics.cpuFromMetrics ? ' live   ' : ' req    '}</Text>

          <Text bold color="white">{'MEM  '.padEnd(6, ' ')}</Text>
          <Text color={barColor(metrics.memPct)}>{renderBar(metrics.memPct, 14)}</Text>
          <Text bold color={barColor(metrics.memPct)}>{` ${String(metrics.memPct).padStart(3, ' ')}% `}</Text>
          <Text color="magenta">{renderSparkline(memHistory, 16)}</Text>
          <Text color="gray">{metrics.memFromMetrics ? ' live' : ' req'}</Text>
        </Text>
        <Text wrap="truncate-end">
          <Text bold color="white">{'PODS '.padEnd(9, ' ')}</Text>
          <Text color={barColor(metrics.podPct)}>{renderBar(metrics.podPct, 14)}</Text>
          <Text bold color={barColor(metrics.podPct)}>{` ${String(metrics.podPct).padStart(3, ' ')}% `}</Text>
          <Text color="yellow">{renderSparkline(podHistory, 16)}</Text>
          <Text color="gray">{' slots  '}</Text>

          <Text bold color="white">{'WKLD '.padEnd(6, ' ')}</Text>
          <Text color={barColor(metrics.workloadPct, true)}>{renderBar(metrics.workloadPct, 14)}</Text>
          <Text bold color={barColor(metrics.workloadPct, true)}>{` ${String(metrics.workloadPct).padStart(3, ' ')}% `}</Text>
          <Text color="green">{renderSparkline(workloadHistory, 16)}</Text>
          <Text color="gray"> ready</Text>
        </Text>
      </Box>

      {/* Sub-panel Selector Bar */}
      <Box marginTop={0} paddingX={1}>
        <Text wrap="truncate-end">
          <Text bold={subPanel === 'nodes'} color={subPanel === 'nodes' ? 'black' : 'cyan'} backgroundColor={subPanel === 'nodes' ? 'cyan' : undefined}>
            {' [1] Nodes '}
          </Text>
          <Text> </Text>
          <Text bold={subPanel === 'pods'} color={subPanel === 'pods' ? 'black' : 'cyan'} backgroundColor={subPanel === 'pods' ? 'cyan' : undefined}>
            {' [2] Pods & Namespaces '}
          </Text>
          <Text> </Text>
          <Text bold={subPanel === 'storage'} color={subPanel === 'storage' ? 'black' : 'cyan'} backgroundColor={subPanel === 'storage' ? 'cyan' : undefined}>
            {' [3] Storage & Events '}
          </Text>
          <Text color="gray">  — [1/2/3 · ←/→ · v] Switch Panel · [n] Compute View · [d] Refresh</Text>
        </Text>
      </Box>

      {/* Sub-panel 1: Nodes */}
      {subPanel === 'nodes' && (
        <Box flexDirection="column" paddingX={1} marginTop={0}>
          <Text bold color="gray" wrap="truncate-end">
            {'ST     NODE                 ROLES       IP              CPU          MEM          PODS          DISK    PRESSURE   STATE'}
          </Text>
          {nodes.length === 0 ? (
            <Text color="gray">  No K3s nodes reported. Ensure core-k3s is enabled and axonwalld is reachable.</Text>
          ) : (
            nodes.slice(0, 12).map((node, idx) => {
              const ready = isNodeReady(node);
              const sel = idx === cursorIdx % Math.max(1, Math.min(nodes.length, 12));
              const cpuAlloc = node.cpuAllocatableMillis || node.cpuCapacityMillis || 0;
              const cpuVal =
                typeof node.cpuUsageMillis === 'number' && pulse?.metricsAvailable
                  ? node.cpuUsageMillis
                  : node.cpuRequestsMillis || 0;
              const cpuPct = cpuAlloc > 0 ? clampPct((cpuVal / cpuAlloc) * 100) : 0;

              const memAlloc = node.memAllocatableBytes || node.memCapacityBytes || 0;
              const memVal =
                typeof node.memUsageBytes === 'number' && pulse?.metricsAvailable
                  ? node.memUsageBytes
                  : node.memRequestsBytes || 0;
              const memPct = memAlloc > 0 ? clampPct((memVal / memAlloc) * 100) : 0;

              const podCap = node.podCapacity || 0;
              const podCnt = node.podCount || 0;
              const podPct = podCap > 0 ? clampPct((podCnt / podCap) * 100) : 0;

              const pressure = extractPressureFlags(node);
              const pressureStr = pressure.length > 0 ? pressure.join(',') : 'OK';

              const stateBadges: string[] = [];
              if (node.unschedulable) stateBadges.push('CORDON');
              if (node.taints && node.taints.length > 0) {
                stateBadges.push(`T:${node.taints.length}`);
              }
              const stateStr = stateBadges.length > 0 ? stateBadges.join(' ') : 'Sched';

              return (
                <Text key={node.name || idx} wrap="truncate-end">
                  <Text color={sel ? 'cyan' : ready ? 'green' : 'red'} bold>
                    {ready ? '● RDY ' : '✖ NRD '}
                  </Text>
                  <Text bold={sel} color={sel ? 'cyan' : 'white'}>
                    {truncate(node.name || 'node', 20).padEnd(21, ' ')}
                  </Text>
                  <Text color="yellow">
                    {truncate(compactRoles(node.roles || node.role), 11).padEnd(12, ' ')}
                  </Text>
                  <Text color="gray">
                    {truncate(node.internalIp || node.ipAddress || '—', 15).padEnd(16, ' ')}
                  </Text>
                  <Text color={barColor(cpuPct)}>{renderBar(cpuPct, 6)}</Text>
                  <Text color="white">{` ${String(cpuPct).padStart(3, ' ')}%  `}</Text>
                  <Text color={barColor(memPct)}>{renderBar(memPct, 6)}</Text>
                  <Text color="white">{` ${String(memPct).padStart(3, ' ')}%  `}</Text>
                  <Text color={barColor(podPct)}>{renderBar(podPct, 5)}</Text>
                  <Text color="white">{` ${`${podCnt}/${podCap || '—'}`.padEnd(7, ' ')} `}</Text>
                  <Text color="cyan">{formatEphemeral(node).padEnd(8, ' ')}</Text>
                  <Text color={pressure.length > 0 ? 'red' : 'gray'} bold={pressure.length > 0}>
                    {truncate(pressureStr, 10).padEnd(11, ' ')}
                  </Text>
                  <Text color={node.unschedulable ? 'yellow' : stateBadges.length > 0 ? 'magenta' : 'gray'}>
                    {stateStr}
                  </Text>
                </Text>
              );
            })
          )}
          {nodes.length > 12 && (
            <Text color="gray">  … and {nodes.length - 12} more nodes</Text>
          )}
        </Box>
      )}

      {/* Sub-panel 2: Pods & Namespaces */}
      {subPanel === 'pods' && (
        <Box flexDirection="column" paddingX={1} marginTop={0}>
          <Text bold color="yellow" wrap="truncate-end">
            Unhealthy &amp; Restarting Pods Triage ({triagePods.length})
          </Text>
          {triagePods.length === 0 ? (
            <Text color="green">  ✔ All pods healthy — no ImagePullBackOff, CrashLoopBackOff, Pending, or high-restart pods.</Text>
          ) : (
            <>
              <Text bold color="gray" wrap="truncate-end">
                {'STATUS             NAMESPACE/POD                        RST   NODE              REASON'}
              </Text>
              {triagePods.slice(0, 7).map((pod, idx) => {
                const st = pod.status || 'Unknown';
                const tone = podStatusTone(st);
                const fullName = `${pod.namespace || 'default'}/${pod.name}`;
                const reason = pod.reason || pod.message || (pod.restarts ? `${pod.restarts} restarts` : st);
                return (
                  <Text key={`${fullName}-${idx}`} wrap="truncate-end">
                    <Text bold color={tone}>{truncate(st, 18).padEnd(19, ' ')}</Text>
                    <Text color="white">{truncate(fullName, 36).padEnd(37, ' ')}</Text>
                    <Text color={(pod.restarts || 0) >= 5 ? 'red' : (pod.restarts || 0) > 0 ? 'yellow' : 'gray'}>
                      {String(pod.restarts ?? 0).padStart(3, ' ').padEnd(6, ' ')}
                    </Text>
                    <Text color="cyan">{truncate(pod.nodeName || pod.node || '—', 17).padEnd(18, ' ')}</Text>
                    <Text color="gray">{truncate(reason, 36)}</Text>
                  </Text>
                );
              })}
            </>
          )}

          <Box marginTop={1} flexDirection="column">
            <Text bold color="cyan" wrap="truncate-end">
              Namespace Health Breakdown ({namespaces.length}) — Running vs Unhealthy
            </Text>
            {namespaces.length === 0 ? (
              <Text color="gray">  No namespace telemetry available.</Text>
            ) : (
              namespaces.slice(0, 7).map((ns) => {
                const total = ns.podsTotal || (ns.podsRunning || 0) + (ns.podsUnhealthy || 0);
                const running = ns.podsRunning || 0;
                const unhealthy = ns.podsUnhealthy || 0;
                const healthyPct = total > 0 ? clampPct((running / total) * 100) : 100;
                const barWidth = 14;
                const okBlocks = total > 0 ? Math.round((running / total) * barWidth) : barWidth;
                const badBlocks = Math.max(0, barWidth - okBlocks);
                return (
                  <Text key={ns.name} wrap="truncate-end">
                    <Text color="white" bold>{truncate(ns.name, 22).padEnd(23, ' ')}</Text>
                    <Text color="green">{'█'.repeat(okBlocks)}</Text>
                    <Text color={unhealthy > 0 ? 'red' : 'gray'}>{'░'.repeat(badBlocks)}</Text>
                    <Text color="white">{` ${String(healthyPct).padStart(3, ' ')}%  `}</Text>
                    <Text color="green">{`${running} run`}</Text>
                    <Text color="gray"> / </Text>
                    <Text color={unhealthy > 0 ? 'red' : 'gray'} bold={unhealthy > 0}>
                      {`${unhealthy} unhlthy`}
                    </Text>
                    <Text color="gray">{` (${total} pods · ${ns.services ?? 0} svc · ${ns.pvcs ?? 0} pvc)`}</Text>
                  </Text>
                );
              })
            )}
          </Box>
        </Box>
      )}

      {/* Sub-panel 3: Storage & Events */}
      {subPanel === 'storage' && (
        <Box flexDirection="column" paddingX={1} marginTop={0}>
          <Text bold color="cyan" wrap="truncate-end">
            Storage Summary — PVCs: <Text color="green">{pvcsBound} Bound</Text>
            <Text color={pvcsPending > 0 ? 'yellow' : 'gray'}> / {pvcsPending} Pending</Text>
            <Text color="gray"> ({pvcsTotal} total) · PVs: </Text>
            <Text color="white">{pvStats.total} total</Text>
            {(pvStats.bound > 0 || pvStats.available > 0 || pvStats.released > 0 || pvStats.failed > 0) && (
              <Text color="gray">
                {' '}({pvStats.bound} bound, {pvStats.available} avail, {pvStats.released} rel
                {pvStats.failed > 0 ? `, ${pvStats.failed} failed` : ''})
              </Text>
            )}
          </Text>

          {storageClasses.length === 0 ? (
            <Text color="gray">  No StorageClasses reported.</Text>
          ) : (
            storageClasses.slice(0, 4).map((sc) => {
              const scTotal = sc.pvcCount || 0;
              const scBound = sc.boundCount || 0;
              const scPending = sc.pendingCount ?? Math.max(0, scTotal - scBound);
              const pct = scTotal > 0 ? clampPct((scBound / scTotal) * 100) : 100;
              return (
                <Text key={sc.name} wrap="truncate-end">
                  <Text color="white" bold>
                    {truncate(`${sc.name}${sc.isDefault ? '*' : ''}`, 22).padEnd(23, ' ')}
                  </Text>
                  <Text color={scPending > 0 ? 'yellow' : 'green'}>{renderBar(pct, 10)}</Text>
                  <Text color="white">{` ${scBound}/${scTotal} bound`}</Text>
                  {scPending > 0 && <Text color="yellow">{` (${scPending} pend)`}</Text>}
                  <Text color="cyan">{`  ${formatBytesCompact(sc.totalBytes).padEnd(8, ' ')}`}</Text>
                  <Text color="gray">{truncate(sc.provisioner || '', 28)}</Text>
                </Text>
              );
            })
          )}

          {pendingPvcs.length > 0 && (
            <Text color="yellow" wrap="truncate-end">
              ⚠ Pending PVCs: {pendingPvcs.slice(0, 3).map((p) => `${p.namespace || 'default'}/${p.name} (${p.status || 'Pending'})`).join(', ')}
            </Text>
          )}

          {pvItems.length > 0 && (
            <Text color="gray" wrap="truncate-end">
              PV Health: {pvItems.slice(0, 4).map((pv) => `${pv.name || 'pv'}[${pv.phase || pv.status || '?'} ${pv.capacity || formatBytesCompact(pv.capacityBytes)}]`).join(' · ')}
            </Text>
          )}

          <Box marginTop={1} flexDirection="column">
            <Text bold color={showingNormalFallback ? 'cyan' : 'yellow'} wrap="truncate-end">
              {showingNormalFallback
                ? `Recent Cluster Events (${displayEvents.length} — no Warning events)`
                : `Recent Warning Events (${warningEvents.length})`}
            </Text>
            {displayEvents.length === 0 ? (
              <Text color="green">  ✔ No recent cluster warning events.</Text>
            ) : (
              displayEvents.slice(0, 6).map((ev, idx) => {
                const isWarn = (ev.type || '').toLowerCase() === 'warning';
                const target = `${ev.namespace ? `${ev.namespace}/` : ''}${ev.involvedKind ? `${ev.involvedKind}/` : ''}${ev.involvedName || 'cluster'}`;
                return (
                  <Text key={`${ev.reason || 'ev'}-${ev.involvedName || idx}-${idx}`} wrap="truncate-end">
                    <Text color={isWarn ? 'yellow' : 'cyan'} bold>
                      {shortTimestamp(ev.lastTimestamp).padEnd(9, ' ')}
                    </Text>
                    <Text color={isWarn ? 'red' : 'green'} bold>
                      {truncate(ev.reason || ev.type || 'Event', 18).padEnd(19, ' ')}
                    </Text>
                    <Text color="white">{truncate(target, 28).padEnd(29, ' ')}</Text>
                    <Text color="gray">{`x${ev.count || 1} `.padEnd(5, ' ')}</Text>
                    <Text color="gray">{truncate((ev.message || '').replace(/\s+/g, ' '), 46)}</Text>
                  </Text>
                );
              })
            )}
          </Box>
        </Box>
      )}
    </Box>
  );
}
