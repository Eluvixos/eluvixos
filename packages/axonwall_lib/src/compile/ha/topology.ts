import type { HighAvailabilityConfig } from '../../schemas/index.js';

// N-node topology assessment (capability program slice 4.13).
//
// Sound-without-a-live-cluster parts land here: quorum math,
// degraded labelling, peer derivation, and keepalived unicast peer
// lists. Unsafe-to-generalize-blind remainder (flagged, not faked):
// daemon state-sync fan-out to >1 peer (apps/axonwalld/ha.go is a
// single-peer protocol), conntrackd multi-channel sync, Kea HA
// (pair-only upstream), and k3s server join orchestration beyond
// the declared topology. Those need live-cluster proof.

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
      'N-node remainder is spike-gated: daemon state-sync fan-out, conntrackd multi-channel, and Kea HA remain pair-shaped until live-cluster proof (4.13).',
    );
  }
  return { nodeCount, quorumSize, faultTolerance, degraded, label, warnings };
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
  return ha?.nodes?.find((n) => n.id === ha?.nodeId)?.address;
}
