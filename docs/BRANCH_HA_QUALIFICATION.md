# Branch-in-a-Box 1U HA Pair — Qualification Sheet (Wave 2 D23)

Operator acceptance checklist for qualifying a 2-node EluvixOS 1U HA pair prior to production cutover.

## Automated Pre-Check (CI / Dev Host)

```bash
cd apps/eluvixd
CGO_ENABLED=1 go test -race -run "Test(HA|Fencing|Failover|Etcd|VRRP)" ./... ./engine/...
```

## Required Chaos & Fencing Scenarios

| # | Scenario | Pass Criterion | Observed Result | Operator / Date |
| :- | :--- | :--- | :--- | :--- |
| 1 | **VRRP master crash** | Standby node assumes VIP and routes WAN↔LAN traffic in **< 3 s** | `[ ] PASS  [ ] FAIL` | |
| 2 | **Commit-Confirm bad-rule rollback** | Watchdog auto-reverts candidate ruleset when control-plane ping fails | `[ ] PASS  [ ] FAIL` | |
| 3 | **Dual-node network partition** | Fenced node refuses directory/state writes (**zero split-brain writes**) | `[ ] PASS  [ ] FAIL` | |
| 4 | **`eluvixos-zbm-etcd-sync.service`** | Snapshot created, replicated, and cleanly restorable on peer node | `[ ] PASS  [ ] FAIL` | |
| 5 | **Power-cycle recovery** | Both nodes rejoin quorum cleanly with no manual SSH intervention | `[ ] PASS  [ ] FAIL` | |

## Lab Fencing Harness

Run the lab proof script (verify stale legacy unit names are mapped if running on post-split EluvixOS):

```bash
bash -n lab/lab-proof/scripts/30-fencing-scenarios.sh
```
