# Lab-proof runbook

## Sequence (L2)

### 0. Preflight

```sh
export LAB_ENV_FILE=$PWD/lab.env
./scripts/00-preflight.sh
```

Pass: SSH/sudo, hostname/address safety checks, clock skew at most 2 seconds,
required driver tools, and evidence directory creation.

### 1. FreeIPA runtime gate (L3)

Install pinned k3s `v1.32.3+k3s1` on all three VMs. The installer verifies
the in-repo SHA-256 pin before executing the binary. It enables the
user-namespace feature gate explicitly because Kubernetes 1.32 does not
default it on; that is part of the gate evidence, not a workaround to hide.

```sh
./scripts/10-install-k3s.sh
./scripts/20-freeipa-minimal.sh
```

Minimal checkpoint assertions:

- one FreeIPA release reaches Ready without privileged/hostNetwork patches;
- admin can authenticate;
- a lab user can be created, read back, and deleted;
- `kinit admin` obtains a ticket;
- pod logs, events, `kubectl describe`, and resource usage are captured.

If minimal fails, stop. Record whether the failure is user namespaces,
cgroups, PVC idmapping, systemd, capabilities, DNS, or image architecture.
That readout triggers the D18 decision; do not bend the chart to privileged
or hostNetwork mode in the lab.

```sh
./scripts/21-freeipa-full.sh
```

Full gate assertions:

- three server releases Ready, one per VM where scheduling permits;
- replication agreements report healthy/no persistent errors;
- at least two CA replicas;
- integrated DNS resolves identity-zone SRV/A records;
- deleting the master pod recovers without manual data repair;
- a user created on one replica appears on the others;
- replica promotion/role evidence is captured. TODO: the exact supported
  promotion procedure must be confirmed from live FreeIPA output before it
  is automated destructively.

### 2. Fencing scenarios (L5)

Prerequisites: Axonwall installed on all nodes, declared 3-node topology,
VIP, HA PKI enrollment, LDAPS VIP SAN verified, then
`ha.fencing.enabled: true` on every node. The rendered fragments are in
`values/`; applying them is currently an operator step (see README TODO).

```sh
./scripts/30-fencing-scenarios.sh baseline
./scripts/30-fencing-scenarios.sh partition
./scripts/30-fencing-scenarios.sh kill
./scripts/30-fencing-scenarios.sh flap
./scripts/30-fencing-scenarios.sh pause
./scripts/30-fencing-scenarios.sh break-glass
```

Assertions include daemon fencing status, write refusal/acceptance through
the agent API, `olcReadOnly` state where readable, promotion timing, heal
conflict report presence, failback stability gate, and break-glass audit
events. The 2-node both-promote partition risk is documented behavior, not a
pass condition for the 3-node topology.

Scenario intent:

- `kill`: declared master death; majority remains, authority moves; a
  separate 2-node variant is TODO until a two-node lab declaration is added.
- `partition`: isolate C with nftables; C fences, A/B keep writing; heal and
  require a conflict report if both-side writes were made under break-glass.
- `flap`: isolate C for less than the 90-second promotion timeout; no
  promotion and no epoch churn beyond the observed partition window.
- `pause`: hypervisor-pause B, write on authority, resume B; stale state
  must not overwrite authority and epoch guard evidence is captured.
- `break-glass`: on a fenced node, local typed-confirm opens writes, audit
  JSONL records start/end, expiry or early end re-fences. There is no remote
  break-glass assertion to pass; attempting it remotely must remain absent.

### 3. Combined

`40-combined.sh` is an outline until the gate passes. It will run FreeIPA on
the fenced topology through partition/heal and assert daemon-layer fencing,
VIP consumer behavior, replication recovery, and the known 389
directory-layer limitation.

### 4. migrate-ds

`50-migrate-ds.sh` refuses to run until `LAB_FREEIPA_GATE_PASSED=1` is set
from a real evidence bundle. It outlines SSHA carry-over, first-login
Kerberos key generation, freeze/rollback window, and consumer repointing.

## Evidence bundle

Each run writes `evidence/<UTC timestamp>-<stage>/` containing:

- `assertions.tsv` (`PASS`/`FAIL`, name, detail);
- `commands.log` with timestamps and exit codes (secrets redacted by design:
  generated passwords live only in mode-0600 files and Kubernetes Secrets);
- stage logs, Kubernetes describes/events, daemon status JSON snapshots;
- `summary.txt` with git SHA, k3s version, chart version/digest, VM
  hostnames/IPs, and TODO/limitations encountered.

Send back the whole evidence directory. A green summary without raw logs is
not proof.

## Pass/fail and default-on (L6)

VM proof passes only when the FreeIPA full gate and all fencing scenarios
pass from clean snapshots, with no manual repair hidden between assertions.
Default-on additionally requires one hardware confirmation run of the
headline scenarios. Any storage-class substitution, feature-gate change, or
manual OTP/promotion step must be listed as a limitation in the summary.

## Reset

Restore the named snapshot for the stage, delete generated evidence secrets
only after the bundle is archived, and re-run preflight. Never reuse a
FreeIPA realm/domain/FQDN set after a failed install without wiping PVCs;
those identities are permanent.
