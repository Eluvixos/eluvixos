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
  new declaration. (Write fencing on quorum loss has since
  landed behind `ha.fencing.enabled`, default off — see
  "Quorum write fencing" below; with the flag off, two VRRP
  MASTERs in a partition still both accept directory writes, as
  before. Epoch-guarded sync direction under fencing rejects
  stale-authority sources, but general sync-source repointing
  after failover remains gated.)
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

## Quorum write fencing (`ha.fencing`, default off)

Landed behind a flag (F10): with `ha.fencing.enabled` absent or
false, rendering, daemon behaviour, certificate SANs, and the
console are byte-identical to pre-fencing output, and the
degraded-topology labelling above still warns and never blocks
(N5). Fencing is opt-in per cluster and stays default-off until
the lab proof below passes on real hardware; only then is
default-on even a question.

Semantics (locked decisions F1–F10):

- **F1/F4 — no quorum, no writes.** Without a live majority of
  the declared nodes, control-plane writes (bundle apply) and
  directory writes are refused; reads continue everywhere.
- **F2 — majority quorum; 2-node promotion.** Quorum is
  `floor(n/2)+1` of declared nodes. A 2-node survivor cannot
  reach quorum (2) after one death, so it auto-promotes once
  the peer has been unreachable for
  `ha.fencing.promotionTimeoutSeconds` (default 90, 30–1800).
  **Partition risk, accepted and documented:** fencing cannot
  distinguish a dead peer from a partition, so a partition
  longer than the timeout promotes both sides and both accept
  writes until heal. 2-node fencing bounds split-brain to that
  window and reports it (F3); it does not eliminate it. Use 3+
  nodes where fencing must be partition-proof.
- **F3 — CSN last-writer-wins + conflict report.** Directory
  divergence heals by syncrepl CSN LWW. On heal after a window
  that fenced or promoted, the daemon enumerates entries
  modified on both sides during the window and records a
  conflict report (DN, both modify times, winner, deletions
  flagged), surfaced on the HA console page. Tombstone/accesslog
  enumeration is best-effort: an entry deleted on one side with
  no surviving tombstone snapshot may not be listed.
- **F5 — VIP consumers, all-peer replication.** With fencing on,
  directory consumers (SSSD, FreeRADIUS, DeckNexus, nft identity
  bindings) render `ldaps://<VIP>:636` — the first
  `ha.vrrpInstances[].virtualIps` entry, else the first top-level
  `virtualIps[].ip` — so they follow whichever node holds the
  VIP. Explicit per-consumer `ldap.url` overrides still win over
  the VIP. Syncrepl stays all-peer and never uses the VIP. State
  sync accepts only the effective authority at a current fencing
  epoch; stale-epoch sources are rejected. The HA PKI node
  certificate (which slapd serves) carries the VIP as an IP SAN
  when fencing is enabled, so LDAPS to the VIP validates.
- **F6 — daemon refusal + `olcReadOnly`.** A fenced node refuses
  writes in the daemon and sets slapd `olcReadOnly` so direct
  LDAP writes are refused too, while syncrepl apply must
  continue (lab-proof item below). FreeIPA/389 has no proven
  `olcReadOnly` equivalent that preserves replication: that
  layer is spike-gated, the daemon layer still fences, and the
  console status says so (`directoryNote`).
- **F7 — PKI heartbeat.** Liveness is probed over the existing
  HA PKI mTLS sync-status endpoint (no parallel PKI); a peer
  counts only over mTLS with a matching declared node id and
  fencing enabled on the peer. A token-http, unenrolled, or
  flag-off peer never counts — during a rolling upgrade nodes
  fence until every node runs fencing, which is the safe side.
- **F8 — delayed failback.** Authority returns to the declared
  master only after it has been stable for
  `ha.fencing.failbackStabilitySeconds` (default 600, 60–3600)
  and replication lag is zero. The CSN-lag probe is not wired
  yet (lag input is 0), so today the stability window alone
  gates failback — flagged, and the conservative direction is
  the window, not the lag.
- **F9 — local break-glass.** When a fenced node must write
  anyway (e.g. quorum is unrecoverable without a config change),
  an operator on the node itself opens a 30-minute audited
  window over the root-only local HA socket:

  ```
  axonwalld -ha-break-glass -ha-break-glass-actor <name> \
    -ha-break-glass-reason <why> \
    -ha-break-glass-confirm 'ENABLE BREAK-GLASS WRITES'
  axonwalld -ha-break-glass-end -ha-break-glass-actor <name>
  ```

  The typed phrase, actor, and reason are required; start,
  expiry, and early end are audit events
  (`/var/lib/axonwall/ha-fencing-audit.jsonl`). There is no
  remote break-glass: the console shows break-glass state and
  expiry only. Writes made under break-glass on both sides of a
  partition still reconcile by F3 on heal.
- **F10 — default off, lab proof before default-on.** See the
  checklist below.

Fencing requires `ha.enabled`, a declared topology
(`ha.nodes` ≥ 2 + `ha.nodeId`), and a VRRP VIP; the schema
refuses the flag without them rather than silently no-opping.
(The VIP requirement is a slice-1 fence beyond F1–F10: fenced
consumers render the VIP as the directory endpoint, so fencing
without one would strand them. Flagged for the maintainer's
call in the PR.)

Enablement steps:

1. Declare the topology (`ha.nodes`, `ha.nodeId`) and a VRRP VIP
   on every node; confirm the HA page shows the expected quorum.
2. Enroll HA PKI on every node (mTLS heartbeat requires it).
   **Re-enrollment:** enabling fencing adds the VIP SAN to the
   node certificate. A node holding the CA key reissues its leaf
   automatically on apply; a CSR-enrolled node cannot reissue
   and must re-enroll via CSR to pick the VIP SAN up — the
   daemon logs a warning naming the missing SANs until it does.
   Verify LDAPS to the VIP validates before relying on it.
3. Set `ha.fencing.enabled: true` (console HA page or
   DesiredState) on every node; tune the promotion timeout /
   failback stability if the defaults do not fit.
4. Confirm the console live fence state on each node: quorum
   met, effective authority = declared master, epoch stable.

Lab-proof checklist (required before default-on; none of this
is proven by the sandbox suites):

- [ ] 3-node partition: minority side fences (writes refused,
  reads continue), majority side keeps writing; heal unfences.
- [ ] 2-node promotion: peer death promotes the survivor after
  the timeout, not before; partition longer than the timeout
  promotes both sides (documented risk, observed not assumed).
- [ ] Heal conflict report: same entry modified on both sides
  during a partition is listed with the CSN winner; a
  delete-vs-modify is flagged as a deletion conflict.
- [ ] Failback catch-up: returning master does not reclaim
  authority until the stability window passes and replication
  has caught up.
- [ ] Break-glass: local typed-confirm window opens, writes
  succeed while fenced, expiry re-fences, audit events recorded;
  no remote path opens it.
- [ ] `olcReadOnly` under replication: fenced node's slapd
  refuses external writes while syncrepl from the authority
  still applies.
- [ ] VIP LDAPS SAN: `ldaps://<VIP>:636` validates against the
  HA PKI CA from a consumer on every node, including after a
  VIP move; CSR-enrolled node re-enrollment picks up the SAN.
- [ ] SSSD and FreeRADIUS via VIP: logins/auth keep working
  through a VIP move and while the non-authority node is fenced.
