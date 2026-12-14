import type { HaNode, HighAvailabilityConfig } from '../../schemas/index.js';
import { haDirectoryVip, type FencingEndpointState } from '../../ldap/shape.js';

// N-node topology assessment (capability program slice 4.13).
//
// Sound-without-a-live-cluster parts land here and in the daemon
// mirror (apps/axonwalld/ha_topology.go): quorum math, degraded
// labelling, peer derivation, keepalived unicast peer lists,
// multi-provider syncrepl stanzas, chrony peering, and PKI SANs for
// every declared node. Unsafe-to-generalize-blind remainder
// (flagged, not faked): conntrackd unicast multi-channel sync
// (multicast already fans out), Kea HA beyond a primary/standby
// pair, sqlite/state/ZFS sync-source repointing after a failover
// (backups poll the declared master; a promoted backup does not
// become the other backups' source until re-apply), and k3s etcd
// membership orchestration beyond peer derivation. Those need
// live-cluster proof.

export interface HaTopologyAssessment {
  nodeCount: number;
  /** Nodes that must agree for etcd quorum (floor(n/2)+1). */
  quorumSize: number;
  /** Node deaths tolerated while keeping quorum. */
  faultTolerance: number;
  degraded: boolean;
  label: string;
  warnings: string[];
}

export function haTopologyAssessment(
  ha: Pick<HighAvailabilityConfig, 'enabled' | 'nodes' | 'peerAddress'> | undefined | null,
  opts: { embeddedEtcd?: boolean } = {},
): HaTopologyAssessment {
  const declared = ha?.nodes?.length ?? 0;
  // Legacy 2-node shape: enabled + peerAddress, no declared nodes.
  const nodeCount = declared > 0 ? declared : ha?.enabled && ha?.peerAddress ? 2 : ha?.enabled ? 1 : 0;
  const quorumSize = nodeCount === 0 ? 0 : Math.floor(nodeCount / 2) + 1;
  const faultTolerance = nodeCount === 0 ? 0 : nodeCount - quorumSize;
  const warnings: string[] = [];
  let degraded = false;
  let label = 'single-node';

  if (nodeCount === 2) {
    degraded = true;
    label = 'degraded-2-node';
    warnings.push(
      '2-node topology is degraded, not HA: 2-member etcd loses quorum on either death (D3). Labelled degraded; warn, do not block (N5).',
    );
  } else if (nodeCount >= 3) {
    label = nodeCount === 3 ? 'ha-3-node' : `ha-${nodeCount}-node`;
    if (nodeCount % 2 === 0) {
      warnings.push(
        `even node count ${nodeCount} wastes a node: quorum ${quorumSize} tolerates ${faultTolerance} death(s), same as ${nodeCount - 1} nodes; prefer an odd count.`,
      );
    }
  }
  if (opts.embeddedEtcd && nodeCount === 2) {
    warnings.push(
      'embedded-etcd with 2 members: either death loses quorum and the k3s API; a third node (or external datastore) is the fix.',
    );
  }
  if (nodeCount > 2) {
    warnings.push(
      'N-node remainder is spike-gated: conntrackd unicast sync, Kea HA, and sqlite/state sync-source repointing after failover remain pair-shaped until live-cluster proof (4.13).',
    );
  }
  return { nodeCount, quorumSize, faultTolerance, degraded, label, warnings };
}

/** The local node within a declared topology, when nodeId resolves. */
export function haLocalNode(
  ha: Pick<HighAvailabilityConfig, 'nodes' | 'nodeId'> | undefined | null,
): HaNode | undefined {
  return ha?.nodes?.find((n) => n.id === ha?.nodeId);
}

/**
 * Effective HA role: a declared topology is the source of truth
 * (schemas/index.ts), so the local node's declared role wins over
 * the legacy nodeRole/role pair fields.
 */
export function haEffectiveRole(
  ha: Pick<HighAvailabilityConfig, 'nodes' | 'nodeId' | 'role' | 'nodeRole'> | undefined | null,
): 'master' | 'backup' {
  const local = haLocalNode(ha);
  if (local) return local.role;
  return ha?.role || ha?.nodeRole || 'master';
}

/** Peer addresses for the local node, in declared order. */
export function haPeerAddresses(
  ha: Pick<HighAvailabilityConfig, 'nodes' | 'nodeId' | 'peerAddress' | 'peerIp'> | undefined | null,
): string[] {
  const nodes = ha?.nodes ?? [];
  if (nodes.length > 0) {
    return nodes.filter((n) => n.id !== ha?.nodeId).map((n) => n.address);
  }
  const peer = ha?.peerIp || ha?.peerAddress || '';
  return peer ? [peer] : [];
}

/** Local node's declared address, when nodeId resolves. */
export function haLocalAddress(
  ha: Pick<HighAvailabilityConfig, 'nodes' | 'nodeId'> | undefined | null,
): string | undefined {
  return haLocalNode(ha)?.address;
}

/**
 * The single peer pair-shaped subsystems talk to. With a declared
 * topology: a backup's primary peer is the declared master (the
 * sync source it polls and enrolls from); the master's primary
 * peer is the highest-priority backup (next in the deterministic
 * failover order the unique vrrpPriority values exist to define).
 * Legacy shapes keep peerIp/peerAddress. An explicit peerIp/
 * peerAddress that names a declared peer is honoured over the
 * derivation (validation fences values outside the topology).
 */
export function haPrimaryPeerAddress(
  ha:
    | Pick<HighAvailabilityConfig, 'nodes' | 'nodeId' | 'peerAddress' | 'peerIp'>
    | undefined
    | null,
): string {
  const explicit = ha?.peerIp || ha?.peerAddress || '';
  const nodes = ha?.nodes ?? [];
  const local = haLocalNode(ha);
  if (nodes.length === 0 || !local) return explicit;
  if (explicit && explicit !== local.address && nodes.some((n) => n.address === explicit)) {
    return explicit;
  }
  if (local.role === 'backup') {
    return nodes.find((n) => n.role === 'master')?.address ?? '';
  }
  const backups = nodes
    .filter((n) => n.id !== local.id)
    .sort((a, b) => (b.vrrpPriority ?? 100) - (a.vrrpPriority ?? 100));
  return backups[0]?.address ?? '';
}

// ---------------------------------------------------------------------------
// Quorum write fencing model (grill-me F1-F10, slice 1).
//
// Types + pure helpers only; the daemon enforcement/reporting is
// slice 3 and mirrors HaFenceState. Locked semantics: no quorum ->
// no control-plane/directory writes, reads continue (F1/F4);
// quorum is a majority of declared nodes (F2); a 2-node survivor
// auto-promotes after promotionTimeoutSeconds (F2/F7); failback
// after failbackStabilitySeconds stable + zero replication lag
// (F8); flag default-off (F10).
// ---------------------------------------------------------------------------

export interface HaFenceState {
  /** ha.fencing.enabled as declared (requested, not yet validated). */
  fencingEnabled: boolean;
  declaredNodeCount: number;
  /** Majority of declared nodes: floor(n/2)+1. */
  quorumSize: number;
  /** Declared nodes currently live (unknown ids never count). */
  liveNodeCount: number;
  quorumMet: boolean;
  /** Writes are fenced: no effective authority may write. */
  fenced: boolean;
  /** 2-node survivor promoted after the promotion timeout (F2). */
  promoted: boolean;
  /** Node holding write authority; null while fenced. */
  effectiveAuthorityNodeId: string | null;
  /** Monotonic fencing epoch, carried through from the daemon. */
  epoch: number;
  promotionTimeoutSeconds: number;
  failbackStabilitySeconds: number;
}

export function haFencingAssessment(
  ha:
    | Pick<HighAvailabilityConfig, 'enabled' | 'nodes' | 'fencing' | 'peerAddress'>
    | undefined
    | null,
  liveNodeIds: Iterable<string>,
  opts: { epoch?: number; peerUnreachableForSeconds?: number } = {},
): HaFenceState {
  const declared = ha?.nodes ?? [];
  const liveIds = new Set(liveNodeIds);
  const live = declared.filter((n) => liveIds.has(n.id));
  const { quorumSize } = haTopologyAssessment(ha);
  const fencingEnabled = Boolean(ha?.fencing?.enabled);
  const promotionTimeoutSeconds = ha?.fencing?.promotionTimeoutSeconds ?? 90;
  const failbackStabilitySeconds = ha?.fencing?.failbackStabilitySeconds ?? 600;
  const quorumMet = declared.length > 0 && live.length >= quorumSize;
  const base: HaFenceState = {
    fencingEnabled,
    declaredNodeCount: declared.length,
    quorumSize,
    liveNodeCount: live.length,
    quorumMet,
    fenced: false,
    promoted: false,
    effectiveAuthorityNodeId: null,
    epoch: opts.epoch ?? 0,
    promotionTimeoutSeconds,
    failbackStabilitySeconds,
  };
  if (!fencingEnabled) {
    // Flag off: today's single writer, the declared master.
    base.effectiveAuthorityNodeId = declared.find((n) => n.role === 'master')?.id ?? null;
    return base;
  }
  if (!ha?.enabled || declared.length < 2) {
    // Schema fences this shape; assessment fails closed anyway --
    // fencing was requested and there is no quorum to take.
    base.fenced = true;
    return base;
  }
  if (quorumMet) {
    const authority =
      live.find((n) => n.role === 'master') ??
      [...live].sort((a, b) => (b.vrrpPriority ?? 100) - (a.vrrpPriority ?? 100))[0];
    base.effectiveAuthorityNodeId = authority?.id ?? null;
    base.fenced = base.effectiveAuthorityNodeId === null;
    return base;
  }
  // 2-node degraded topology: quorum (2) is unreachable after one
  // death, so the survivor auto-promotes once the peer has been
  // unreachable for the promotion timeout (F2/F7).
  if (
    declared.length === 2 &&
    live.length === 1 &&
    (opts.peerUnreachableForSeconds ?? 0) >= promotionTimeoutSeconds
  ) {
    base.promoted = true;
    base.effectiveAuthorityNodeId = live[0].id;
    return base;
  }
  base.fenced = true;
  return base;
}

/** Failback gate (F8): stable long enough AND replication caught up. */
export function haFailbackEligible(opts: {
  stableForSeconds: number;
  replicationLagSeconds: number;
  failbackStabilitySeconds?: number;
}): boolean {
  return (
    opts.replicationLagSeconds === 0 &&
    opts.stableForSeconds >= (opts.failbackStabilitySeconds ?? 600)
  );
}

/**
 * HA PKI node-certificate IP SANs (slice 4), compiler-side mirror
 * of the daemon's HaPkiSanIPs: every declared node address (the
 * #298 all-node set slapd/mTLS validate against), plus the
 * directory VIP when fencing is enabled so LDAPS to the VIP (F5
 * consumers) validates. Flag-off the set is exactly the declared
 * node addresses (F10 negative control). The daemon additionally
 * includes its local sync-interface address at apply time; a
 * CSR-enrolled node must re-enroll to pick up a VIP SAN added
 * after enrollment.
 */
export function haPkiSanIps(
  state:
    | (FencingEndpointState & {
        ha?: FencingEndpointState['ha'] & { nodes?: { address: string }[] };
      })
    | null
    | undefined,
): string[] {
  const sans = (state?.ha?.nodes ?? []).map((n) => n.address);
  if (!state?.ha?.enabled || !state?.ha?.fencing?.enabled) return sans;
  const vip = haDirectoryVip(state);
  if (vip && !sans.includes(vip)) sans.push(vip);
  return sans;
}
