# Automatic Updates

Automatic updates are **on by default**. Every EluvixOS host checks its
configured release channel (`/etc/eluvixos/release-channel`) on a
jittered schedule and picks up a new release within 24 hours:
first check 5–65 minutes after daemon start, then every
`checkIntervalHours` (default 4, max 12) plus up to 1 hour of
deterministic per-host jitter so a fleet does not stampede GitHub.

## What happens when a release appears

1. **Health gate** — the running system must pass the watchdog
   health quorum (interfaces, nftables, control plane) before
   anything is staged. An unhealthy box defers and audits why.
2. **Stage** — the signed updater (`axonwall-update`, release
   signature verified) flashes the standby A/B slot, creates a new
   ZFS Boot Environment, or applies in place on rolling/btrfs.
   The previous slot/BE remains the armed fallback
   (`bootcount`/`bootlimit=3`).
3. **Warmboot via kexec** — where reboot policy allows, the daemon
   stages the new kernel/initrd with `kexec_file_load` and runs
   `systemctl kexec`, skipping BIOS POST. In-place (rolling/btrfs)
   updates kexec into the new kernel on the same root.
4. **Confirm or roll back** — after the boot, the health quorum
   must pass on the new version to confirm it. Failure leaves the
   watchdog bootcount rollback to return to the fallback slot/BE,
   and the version is not retried automatically.

A version that fails to stage 3 times is not retried until a newer
release appears or an operator toggles the setting.

## Reboot policy applies to warmboots too

kexec avoids POST, but it is still a reboot of a production
firewall, so policy gates it identically to a cold reboot:

- `auto-reboot` (default): warmboot as soon as staged.
- `maintenance-window`: warmboot only inside
  `maintenanceWindowStart`–`maintenanceWindowEnd` (local time,
  may wrap midnight); the staged update waits, then warmboots
  without re-staging.
- `stage-only`: stage and report; an operator reboots.

**Wizard boundary:** HP ProLiant DL380 hosts can stick at an
F1-to-boot screen, so they are detected from DMI product name and
treated as *reboot requires operator on site* — they stage
automatically but never auto-reboot, warm or cold. Override with
`"rebootRequiresOnSite": false` only if someone can reach the
console. The same flag can be set `true` on any host.

## Signed kexec requirement

Auto warmboot requires a signed-kexec posture
(`CONFIG_KEXEC_SIG_FORCE` or kernel lockdown integrity/
confidentiality) so the staged kernel/UKI signature is verified
by the kernel. Without it the update stays staged and pending;
set `"allowUnsignedKexec": true` to waive explicitly. If kexec
staging fails on a policy-allowed host, the armed fallback
slot/BE cold-boots instead unless `"coldRebootFallback": false`.

## Configuration

`/etc/eluvixos/auto-update.json` (seeded by postinst, never
overwritten on upgrade; a missing file means defaults):

```json
{
  "enabled": true,
  "rebootPolicy": "auto-reboot",
  "checkIntervalHours": 4,
  "maintenanceWindowStart": "02:00",
  "maintenanceWindowEnd": "04:00"
}
```

The System → Updates page exposes the toggle and reboot policy.
Daemon API: `GET/POST /v1/system/auto-update`
(`{"config": {...}}` or `{"checkNow": true}`).

State: `/var/lib/eluvixos/auto-update-state.json`.
Audit log (JSONL, one entry per check/stage/warmboot/confirm):
`/var/lib/eluvixos/auto-update-audit.jsonl`.
