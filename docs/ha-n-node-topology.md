# N-node HA topology (slice 4.13)

`ha.nodes[]` (`id`, `address`, `role`, `vrrpPriority`) + `ha.nodeId`
declare the topology; legacy `peerAddress`/`nodeRole` 2-node shapes
keep working byte-for-byte. Validation fences duplicate
ids/addresses/priorities, zero/multiple masters, unknown `nodeId`,
declared-but-disabled topologies, and 2-member embedded-etcd
claiming `ha-3-node`. `haTopologyAssessment` derives quorum math
and labels 2-node **degraded** (D3; warn, don't block, N5) and even
counts as wasteful.

Generalized now (sound without a live cluster): keepalived VRRP
unicast peer lists for >2 declared nodes, peer derivation, quorum
assessment.

**Flagged remainder — unsafe to generalize blind, needs
live-cluster proof:** daemon state-sync fan-out to more than one
peer (`apps/axonwalld/ha.go` is a single-peer protocol with
MASTER/BACKUP/FAULT semantics), conntrackd multi-channel sync,
Kea HA (pair-only upstream), sqlite sync fan-out, and k3s server
join orchestration beyond the declared topology. Until then an
N-node declaration gets correct VRRP + identity quorum, while
state-sync remains pair-shaped and the assessment says so.
