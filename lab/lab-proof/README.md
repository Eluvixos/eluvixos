# Axonwall lab-proof kit

> **LAB ONLY.** These scripts intentionally kill, partition, pause, and
> reconfigure identity/HA services. They refuse to run unless
> `LAB_CONFIRM=axonwall-lab-proof`, hostnames use the `axlab-` prefix, and
> node/VIP addresses are RFC1918. Do not point them at production.

This kit implements the locked lab plan:

- **L1:** all VMs first; hardware only if VM proof passes.
- **L2:** FreeIPA gate, fencing scenarios, combined scenario, migrate-ds.
- **L3:** minimal FreeIPA checkpoint, then full 3-replica criteria.
- **L4:** Josh provisions three VMs; the driver operates over SSH.
- **L5:** scripted kill, partition, pause, and flap scenarios.
- **L6:** default-on requires the VM suite plus one hardware confirmation.

The kit was authored and statically validated in a sandbox with no QEMU or
loop devices. Nothing here has executed against the lab VMs yet.

## Provision these three VMs

Use x86-64-v3-capable hosts (AlmaLinux 10 requirement), nested
virtualization is not required, and put all nodes on one shared L2 segment so
VRRP/VIP movement is real.

| VM | Hostname | Address | Minimum | Recommended |
|---|---|---:|---:|---:|
| A / declared master | `axlab-a` | `192.168.250.11/24` | 4 vCPU, 12 GiB, 100 GiB | 6 vCPU, 16 GiB, 160 GiB |
| B / backup | `axlab-b` | `192.168.250.12/24` | 4 vCPU, 12 GiB, 100 GiB | 6 vCPU, 16 GiB, 160 GiB |
| C / backup | `axlab-c` | `192.168.250.13/24` | 4 vCPU, 12 GiB, 100 GiB | 6 vCPU, 16 GiB, 160 GiB |

- VIP: `192.168.250.254/24`, initially unassigned.
- Identity domain: `identity.lab.home.arpa`; realm
  `IDENTITY.LAB.HOME.ARPA`.
- FreeIPA FQDNs: `ipa1`, `ipa2`, and `ipa3` under that domain. Add forward
  and reverse records in the lab resolver and in each VM's `/etc/hosts` for
  bootstrap. The integrated FreeIPA DNS assertions use the identity zone
  itself once it exists.
- OS: Debian 13, matching the appliance. Install from the Axonwall ISO for
  the fencing/combined stages. A plain Debian 13 VM is enough for the first
  FreeIPA runtime gate if k3s is installed by `10-install-k3s.sh`.
- One additional virtio disk per VM is strongly recommended for
  `axonwall-zfs-local`/PVC experiments; do not put the only copy of lab state
  on it.
- SSH: key-only login as `admin`, passwordless `sudo`, reachable from the
  driver. The driver needs `bash`, `ssh`, `curl`, `python3`, `kubectl`, and
  `helm` for the FreeIPA stage.
- Time: all VMs and the driver synchronized. Kerberos and CSN evidence are
  meaningless with drifting clocks.
- Internet egress or a preloaded image cache for the pinned k3s binary and
  `ghcr.io/axonwall/freeipa-server` digest (public mirror of upstream
  `quay.io/freeipa/freeipa-server`).

Snapshot points:

1. `00-clean-os` after OS/SSH/network setup.
2. `10-k3s-ready` after the pinned k3s install.
3. `20-freeipa-minimal-pass` after the minimal checkpoint.
4. `30-freeipa-full-pass` after the 3-replica gate.
5. `40-ha-fencing-ready` after topology, PKI enrollment, and flag enablement.
6. Restore `40-ha-fencing-ready` before each destructive fencing scenario
   unless the scenario explicitly tests heal/failback continuity.

## Configure the driver

```sh
cd lab/lab-proof
cp env.example lab.env
$EDITOR lab.env
export LAB_ENV_FILE=$PWD/lab.env
./scripts/00-preflight.sh
```

`lab.env` is ignored by the kit's `.gitignore`. Generated FreeIPA passwords
are written under the evidence directory with mode `0600`; they are lab-only
credentials and must never be reused.

## Current state / TODO

Implemented now: provisioning contract, safety guards, evidence/assertion
helpers, pinned k3s installer, FreeIPA minimal/full scripts, fencing
scenario driver, combined/migrate-ds outlines, and this runbook.

TODO before first execution:

- Wire the exact Axonwall DesiredState apply and HA PKI enrollment calls.
  The kit renders the HA fragments and checks daemon status, but applying
  them through the console/apply pipeline is still an explicit operator
  step. Do not invent a direct-to-daemon bypass.
- Confirm the FreeIPA replica OTP creation command/output against the live
  image. The full script attempts `ipa host-add --random` and fails loudly
  with captured output if that contract differs.
- Supply hypervisor pause/resume and optional kill commands in `lab.env`.
- Confirm storage class behavior. The chart default is
  `axonwall-zfs-local`; the gate script accepts `LAB_STORAGE_CLASS` so a
  plain k3s lab can use `local-path`, with that substitution recorded as a
  proof limitation.
- Combined and migrate-ds remain outlines until the FreeIPA gate passes.

See [RUNBOOK.md](RUNBOOK.md) for sequence, assertions, evidence, reset, and
pass/fail criteria.
