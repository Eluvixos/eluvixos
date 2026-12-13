# N-node HA topology (slice 4.13)

`ha.nodes[]` (`id`, `address`, `role`, `vrrpPriority`) + `ha.nodeId`
declare the topology; legacy `peerAddress`/`nodeRole` 2-node shapes
keep working byte-for-byte. When `nodes` is declared it is the
topology source of truth: the local node's declared role wins over
`nodeRole`/`role`, and pair-shaped subsystems derive their single
peer from it (a backup's primary peer is the declared master; the
master's is the highest-priority backup). Validation fences
duplicate ids/addresses/priorities, zero/multiple masters, unknown
or missing `nodeId`, `nodeId` without `nodes`, a single declared
node, non-IP node addresses, a peer outside the declared topology
or equal to the local node, declared-but-disabled topologies, and
any shape claiming `identity.topology: ha-3-node` with fewer than
3 declared nodes (including a legacy pair). `haTopologyAssessment`
(TS) and its daemon mirror derive quorum math and label 2-node
**degraded** (D3; warn, don't block, N5) and even counts as
wasteful. The HA console page shows the assessment and the
declared nodes.

Generalized (sound without a live cluster): daemon topology
parsing/validation/assessment (`apps/axonwalld/engine/ha_topology.go`),
keepalived VRRP unicast peer lists for >2 declared nodes in both
the TS compiler and the daemon renderer, deterministic failover
priorities (the daemon no longer caps every backup at priority
50 when a topology is declared), unique OpenLDAP `olcServerID`
per node (master 1, backups 2..N in declared order — previously
every backup was serverID 2), multi-provider syncrepl stanzas
(one `olcSyncrepl` per peer, `rid=001..`), SSSD failover URI
lists, chrony peering with every peer, HA PKI SANs covering every
declared node address, k3s join peer/role derivation, and HA peer
allowlists (MCP guard, VM migration targets) covering every
declared node.

**Flagged remainder — unsafe to generalize blind, needs
live-cluster proof or a design decision beyond D3:**

- conntrackd unicast multi-channel sync (multicast already fans
  out to N nodes; unicast stays single-destination).
- Kea HA beyond the primary/standby pair (master +
  highest-priority backup; a further backup fails closed rather
  than rendering as a second standby).
- sqlite/state/ZFS sync-source repointing after failover:
  backups poll the declared master, and the master server serves
  every poller, but a promoted backup does not become the other
  backups' source until the configuration is re-applied with a
  new declaration. Who the sync source is after failover, and
  whether writes fence on quorum loss (two VRRP MASTERs in a
  partition both accept directory writes today), are design
  decisions, not rendering.
- k3s etcd membership orchestration beyond peer derivation
  (adding/removing etcd members, witness nodes).
- Directory status compares contextCSN against the primary peer
  only; per-peer replication lag is not surfaced.
- FreeIPA replica/CA behaviour on a real 3-node cluster (D18
  spike-gated).
- Console topology editing: the HA page displays the declared
  topology read-only; its pair-shaped save form can still
  overwrite `peerAddress`/`nodeRole` (the schema fence rejects a
  peer outside the declaration, and the declared role wins at
  apply time, but a full topology editor is not built).

Until those land, an N-node declaration gets correct VRRP,
identity replication shape, and quorum labelling, while the
pair-shaped remainder above stays pair-shaped and the assessment
says so.
