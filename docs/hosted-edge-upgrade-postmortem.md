# Hosted Edge UKI Upgrade & Migration Postmortem (Hoffman & Oltorf)

**Date:** 2026-12-26  
**Affected Sites & Hosts:**
- **Hoffman DC:** `cosmo` (`10.46.49.2`, Hosted Edge UKI `axonwall-vm-100` / `zeus-hoffman`)
- **Oltorf DC:** `ichabod` (`10.11.5.2`, Hosted Edge UKI `axonwall-vm-100` / `zeus`, `10.11.5.1`)
- **Context:** Migrating ZFSBootMenu (`zbm`) appliances from legacy Axonwall `0.27.0` (`/etc/axonwall`, `/var/lib/axonwall`) to EluvixOS `0.30.0` → `0.34.1` (`/etc/eluvixos`, `/var/lib/eluvixos`).

This document records **every failure mode** encountered during both data-center migrations, the exact code/kernel root causes, and the **mandatory pre-reboot and post-reboot gates** required before touching or rebooting any Hosted Edge UKI appliance.

---

## 1. Failure Catalog (Hoffman & Oltorf)

### Failure 1: Ephemeral `/run/libvirt/qemu/axonwall-edge-100/` UKI Boot Files Lost on Reboot
- **Where:** Hoffman (`cosmo`, `0.27.0 -> 0.30.0`) and Oltorf (`ichabod`, `0.34.1` attempt 2)
- **Symptom:**
  ```text
  error: Failed to start domain 'axonwall-vm-100'
  error: unable to stat: /run/libvirt/qemu/axonwall-edge-100/user-data: No such file or directory
  ```
  Host boots with `axonwall-vm-100` in `shutoff` state, leaving the site with **no WAN gateway and no outbound internet**.
- **Root Cause:**  
  1. Legacy `0.27.0` stored pre-compiled VM specs in `/etc/axonwall/managed/virt_config.json` with `-pidfile /run/axonwall/pids/vm-100.pid`, `-kernel /usr/lib/axonwall/edge/...`, and `-fw_cfg ...,file=/run/axonwall/edge/user-data`. When copied to `/etc/eluvixos/managed/virt_config.json`, `validateAndNormalizeVMSpec()` rejected VM 100 (`disallowed QEMU -pidfile path: /run/axonwall/pids/vm-100.pid`), causing `ApplyVirtBundleJSON()` to skip `stageLibvirtBootAssets()`, skip `ensureUniqueDelegatedBridgeMemberMac()`, and skip VM 100 autostart.
  2. `axonwall-vm-100` uses direct-kernel UKI boot pointing to 4 files in `/run/libvirt/qemu/axonwall-edge-100/` (`axonwall-edge-sku-vm-virtio.efi`, `devnodes.cpio`, `meta-data`, `user-data`). `/run` is `tmpfs` and is wiped on every reboot, and OTA `.deb` builds without `packaging/edge-uki/output/*.efi` did not preserve `/usr/lib/axonwall/edge/*.efi`.
- **Fix / Requirement:**  
  1. Persist all 4 files on `zroot/data/axonwall` at `/var/lib/eluvixos/hosted-edge-100/` (visible as `/var/lib/axonwall/hosted-edge-100/` on `0.27.0`).
  2. `eluvixos-ensure-hosted-edge` (`eluvixos-hosted-edge-boot.service`) must copy `/var/lib/eluvixos/hosted-edge-100/.` → `/run/libvirt/qemu/axonwall-edge-100/` (`libvirt-qemu:kvm`, `0755`) **before** starting `axonwall-vm-100`.

---

### Failure 2: ZFS `zroot/data/axonwall` Mountpoint & `/etc/fstab` Mismatch After `axonwall` → `eluvixos` Rename
- **Where:** Hoffman (`cosmo`) and Oltorf (`ichabod`, `0.30.0` attempt 1)
- **Symptom:**  
  New Boot Environment (BE) boots with an empty `/var/lib/eluvixos/`, missing `/home`, missing `slot_versions.json`, missing persistent certificates, and missing `hosted-edge-100` stage files, while `zroot/data/axonwall` remains mounted on `/var/lib/axonwall`.
- **Root Cause:**  
  Legacy `0.27.0` mounts `zroot/data/axonwall` at `/var/lib/axonwall` and bind-mounts `/var/lib/axonwall/home` → `/home`. EluvixOS expects `/var/lib/eluvixos` and `/var/lib/eluvixos/home`. If the staged BE's `/etc/fstab` is not rewritten and `/var/lib/eluvixos` inside the staged BE is not emptied, the ZFS dataset fails to mount at `/var/lib/eluvixos`.
- **Fix / Requirement:**  
  `scripts/migrate-axonwall-to-eluvixos.sh` Step 7 must run and pass all hard gates on the staged BE:
  - Rewrite `/etc/fstab` **only inside the staged BE** (`zroot/data/axonwall /var/lib/eluvixos`, `/var/lib/eluvixos/home /home`, and bind `/var/lib/eluvixos /var/lib/axonwall none bind,nofail 0 0`).
  - Ensure `/var/lib/eluvixos` inside the staged BE dataset is an **empty mountpoint directory** (`rm -rf` + `mkdir -p`, verified with `[ -z "$(ls -A ...)" ]`).
  - Never modify the old BE's `/etc/fstab` so ZFSBootMenu rollback stays instant and clean.

---

### Failure 3: `br-wan` / Physical WAN NIC MAC Collision with Guest UKI MAC (Silent Kernel Bridge Drop)
- **Where:** Oltorf (`ichabod`, `0.34.1` attempt 3)
- **Symptom:**  
  - `axonwall-vm-100` (`zeus`) is `running`.
  - `ping 10.11.5.1` (`zeus` LAN IP) succeeds from `ichabod` (`0.06ms`).
  - `ip neigh show 10.11.5.1` confirms `lladdr bc:24:11:00:64:01`.
  - `enp2s0` carrier is `1`, `br-wan` is `UP`, `vnet0` is in `br-wan`.
  - **`ping 1.1.1.1` has 100% packet loss.**
  - Host kernel log (`dmesg` / `journalctl -k`) floods with:
    ```text
    br-wan: received packet on vnet0 with own address as source address (addr:60:be:b4:08:9c:34, vlan:0)
    ```
- **Root Cause (`apps/eluvixd/engine/netdev.go`):**  
  `hostedEdge.wan.macAddress` in `/etc/eluvixos/virt.yaml` clones the physical WAN NIC's permanent MAC (`60:be:b4:08:9c:34` on `ichabod`) onto the guest VM's WAN interface (`net0` inside `zeus`).  
  On the host side, libvirt creates `vnet0` with high byte `fe:` (`fe:be:b4:08:9c:34`). In `EnsureBridge()` (`apps/eluvixd/engine/netdev.go`), `ensureUniqueDelegatedBridgeMemberMac()` compares `enp2s0`'s MAC (`60:be:b4:08:9c:34`) against `vnet0`'s host-side TAP MAC (`fe:be:b4:08:9c:34`), sees no match, and **leaves `enp2s0` and `br-wan` on `60:be:b4:08:9c:34`**.  
  When `zeus` transmits frames with its guest MAC (`60:be:b4:08:9c:34`), the Linux bridge sees packets arriving on `vnet0` whose source MAC equals `br-wan`'s own MAC and **drops 100% of outbound WAN traffic**.
- **Verified Live Fix (`ichabod`):**  
  Setting the physical WAN NIC (`enp2s0`) to a locally-administered MAC (`62:be:b4:08:9c:34`, flipping bit 1 of the first octet) and `br-wan` to a distinct MAC (`12:72:4c:4a:91:d8`), then bouncing `virsh domif-setlink axonwall-vm-100 60:be:b4:08:9c:34 down/up`, immediately restored `ping 1.1.1.1` at `6.3ms` with 0% loss.
- **Fix / Requirement:**  
  1. `eluvixos-ensure-hosted-edge` must explicitly assign distinct non-colliding MACs to the physical WAN NIC (`62:...`) and `br-wan` **before** starting `axonwall-vm-100`, and re-assert them after `virsh start`.
  2. Fix `EnsureBridge()` / `ensureUniqueDelegatedBridgeMemberMac()` in `apps/eluvixd/engine/netdev.go` to also check against `hostedEdge.wan.macAddress` (the **guest** MAC, not just the host TAP `fe:` MAC).

---

### Failure 4: Legacy `0.27.0` AutoUpdate Hijacked `zpool bootfs` 1 Second Before Reboot
- **Where:** Oltorf (`ichabod`, `0.34.1` attempt 4, `2026-12-26 21:08:13–21:08:25 UTC`)
- **Symptom:**  
  After patching `zroot/ROOT/axonwall-0.34.1` and running `zpool set bootfs=zroot/ROOT/axonwall-0.34.1 zroot`, `ichabod` rebooted into **`zroot/ROOT/axonwall-0.30.0`** (unpatched, broken routing) instead of `zroot/ROOT/axonwall-0.34.1`.
- **Root Cause:**  
  Legacy `0.27.0` had `autoUpdate` enabled in `/etc/axonwall/system.yaml`. While `0.27.0` was running during our staging window, `axonwalld[833]` fired its background auto-update tick at `21:08:13 UTC`:
  ```text
  [AutoUpdate] staging 0.30.0 channel=stable slot=B current=0.27.0
  [AutoUpdate] staged 0.30.0 ... Watchdog bootcount armed (bootlimit=3)
  ```
  This created `@pre-update-v0.30.0-20261226210816`, staged `zroot/ROOT/axonwall-0.30.0`, and **overwrote `zpool bootfs` and `zroot/ROOT` `org.axonwall:active_be`** to `zroot/ROOT/axonwall-0.30.0` seconds before our `reboot` command executed.
- **Fix / Requirement:**  
  1. **Disable `autoUpdate` first** (`system.yaml` + live `axonwalld` reload) on the running host before staging any manual migration/upgrade BE.
  2. Immediately before running `reboot`, verify **both** `zpool get -H -o value bootfs zroot` **and** `zfs get -H -o value org.axonwall:active_be zroot/ROOT` match the intended target BE (`zroot/ROOT/axonwall-<TARGET_VER>`).

---

### Failure 5: Missing `eluvixos-wan-carrier-sync` Service & Service Naming Drift
- **Where:** Hoffman (`cosmo` originally) and Oltorf (`ichabod`)
- **Symptom:**  
  1. Physical WAN link bounce (modem/ONT renegotiation or bridge attach timing) leaves `zeus` with a stale or missing ISP DHCP lease even after link returns.
  2. `axonwalld.service` in `0.30.0` originally failed to start on fresh installs/upgrades due to `RuntimeDirectory=axonwall` / `LogsDirectory=axonwall` instead of `eluvixos` (fixed in `75115459` / `v0.34.1`) and missing `nfs-common` dependency.
- **Fix / Requirement:**  
  Install `eluvixos-wan-carrier-sync` + `eluvixos-wan-carrier-sync.service` (ordered `After=network.target libvirtd.service axonwalld.service eluvixos-hosted-edge-boot.service`) configured with the host's exact physical WAN NIC (`IFACE`), guest WAN MAC (`MAC`), and `VM="axonwall-vm-100"`.

---

### Failure 6: Agent Diagnostic & Operational Mistakes
1. **Guessing via chat instead of reading the offline BE journal:**  
   When `ichabod` rolled back from `0.34.1` to `0.27.0`, `zroot/ROOT/axonwall-0.34.1/var/log/journal` preserved the complete kernel and systemd logs from the failed boot. Checking `journalctl -D <mnt>/var/log/journal -k` immediately revealed `br-wan: received packet on vnet0 with own address as source address` on the first read. Always mount the failed BE and read its journal **first** before proposing guesses.
2. **Not re-checking `bootfs` and `ROOT=`:**  
   In attempt 4, assuming `zpool set bootfs=...` stuck without checking for concurrent `AutoUpdate` activity caused an unintended boot into `0.30.0`.
3. **Never declare a Hosted Edge host healthy until `1.1.1.1` passes:**  
   `ping <edge_lan_ip>` (`10.11.5.1`) only proves LAN/VM liveness (`vnet1` ↔ `br-lan`). It **does not** prove WAN routing (`vnet0` ↔ `br-wan` ↔ `enp2s0` ↔ ISP).

---

## 2. Mandatory Pre-Reboot Checklist (Hosted Edge UKI Upgrades)

Do **not** issue `reboot` on any Hosted Edge UKI appliance (`cosmo`, `ichabod`, or future edge-hosting nodes) until every gate below is verified:

1. **Quiesce Auto-Update on Live Host:**
   - Ensure `autoUpdate.enabled` is `false` (or stop the auto-updater) so the running OS cannot stage a competing BE and overwrite `bootfs`.
2. **Verify Persistent `hosted-edge-100` Stage Files:**
   - Confirm `/var/lib/axonwall/hosted-edge-100/` (and `/var/lib/eluvixos/hosted-edge-100/` in the target BE via `zroot/data/axonwall`) contains all 4 files: `axonwall-edge-sku-vm-virtio.efi`, `devnodes.cpio`, `meta-data`, `user-data`.
3. **Verify ZFS `/etc/fstab` & Empty Mountpoint in Staged BE:**
   - Mount the target BE (`mount -t zfs -o zfsutil <TARGET_BE> /tmp/mnt-be`).
   - Confirm `/tmp/mnt-be/etc/fstab` mounts `zroot/data/axonwall` on `/var/lib/eluvixos` (plus `/home` and `/var/lib/axonwall` bind), and `/tmp/mnt-be/var/lib/eluvixos` is **completely empty**.
4. **Verify `lockdown.nft` Syntax & Core Services in Staged BE:**
   - `nft -c -f /tmp/mnt-be/usr/share/eluvixos/lockdown.nft` passes.
   - `axonwalld.service` has `RuntimeDirectory=eluvixos` and `LogsDirectory=eluvixos`.
5. **Verify WAN MAC De-duplication & `eluvixos-ensure-hosted-edge`:**
   - Confirm the physical WAN NIC MAC in `eluvixos-ensure-hosted-edge` is distinct (locally-administered `62:...` or non-colliding) from `hostedEdge.wan.macAddress`, and `br-wan` is assigned a distinct bridge MAC (`12:...`) **before** `virsh start axonwall-vm-100`.
   - Confirm `eluvixos-hosted-edge-boot.service` and `eluvixos-wan-carrier-sync.service` are symlinked in `multi-user.target.wants/`.
6. **Verify Rollback BE Integrity:**
   - Confirm the known-good rollback BE (e.g., `zroot/ROOT/axonwall-0.27.0`) is untouched and `org.axonwall:fallback_be` points to it.
7. **Final Arming Check Immediately Before `reboot`:**
   - Unmount `/tmp/mnt-be`.
   - Run and verify **both**:
     ```bash
     zpool set bootfs=zroot/ROOT/axonwall-<TARGET_VER> zroot
     zfs set org.axonwall:active_be=zroot/ROOT/axonwall-<TARGET_VER> zroot/ROOT
     zfs set org.axonwall:bootcount=0 zroot/ROOT
     zpool get -H -o value bootfs zroot
     ```

---

## 3. Mandatory Post-Reboot Verification Gate

A Hosted Edge upgrade is **NOT complete** until **all** of the following pass on the rebooted host:

1. `findmnt -no SOURCE /` equals `zroot/ROOT/axonwall-<TARGET_VER>`.
2. `virsh domstate axonwall-vm-100` equals `running`.
3. `enp*` (WAN NIC), `br-wan`, and `vnet0` have **no duplicate MACs** with `hostedEdge.wan.macAddress`, and both `enp*` and `vnet0` are `master br-wan`.
4. `ping -c 3 -W 2 <EDGE_LAN_IP>` (e.g. `10.11.5.1`) succeeds with `0%` packet loss.
5. **`ping -c 3 -W 2 1.1.1.1` succeeds with `0%` packet loss** (proves real exterior WAN routing through `zeus`).
6. Core services are `active`: `axonwalld`, `axonwall-ui`, `axonwall-controller`, `axonwall-console`, `eluvix`, `keepalived`, `ssh`, `unbound`, `eluvixos-wan-carrier-sync`.

If the host rolls back after a failed boot, **mount the failed BE's `/var/log/journal` on the rollback OS** (`journalctl -D /tmp/mnt/var/log/journal -b 0 -k`) to read the exact kernel and systemd failure before attempting another reboot.

---

## 4. Autonomous Self-Healing Deadman Rollback Architecture

Because `axonwalld`'s built-in ZBM boot watchdog marks a Boot Environment healthy (`org.axonwall:bootcount=0`) as soon as local host daemons start — **even if `axonwall-vm-100` (`zeus`) or exterior WAN routing (`1.1.1.1`) is broken** — every Hosted Edge UKI upgrade BE must include three layers of zero-touch self-healing before rebooting:

1. **Hardware & Kernel Panic Watchdog (`/dev/watchdog0` + `sysctl`):**
   - `/etc/systemd/system.conf.d/99-eluvixos-hw-watchdog.conf`: `RuntimeWatchdogSec=60s`, `RebootWatchdogSec=2min`.
   - `/etc/sysctl.d/99-eluvixos-panic-reboot.conf`: `kernel.panic = 10`.
   - Paired with ZFSBootMenu `20-axonwall-watchdog.sh` (`zbm.timeout=5`, `bootcount=1`, `bootlimit=2`, `fallback_be=zroot/ROOT/axonwall-0.27.0`), any kernel hang or crash automatically resets and rolls `bootfs` back to the fallback BE without console input.
2. **Continuous WAN Bridge & Carrier Healer (`eluvixos-wan-carrier-sync.service`):**
   - Continuously checks every 2s that the physical WAN NIC (`enp2s0` -> `62:...`) and `br-wan` (`12:...`) never collide with `hostedEdge.wan.macAddress` (`60:...`), re-attaches `vnet0` to `br-wan` if detached, and bounces `virsh domif-setlink` (or restarts `axonwall-vm-100`) on WAN carrier flaps.
3. **Userspace End-to-End Deadman Rollback (`eluvixos-upgrade-deadman.service`):**
   - Hooked into `multi-user.target.wants`, `emergency.target.wants`, and `rescue.target.wants` (`DefaultDependencies=no`, `After=systemd-remount-fs.service`) so it runs even if `/etc/fstab` drops systemd into emergency mode.
   - Polls every 5s for up to **150s** requiring **3 consecutive passes (15s sustained)** of all four checks:
     1. `virsh domstate axonwall-vm-100 == running`
     2. `sshd` active AND host LAN IP (`10.11.5.2`) bound on `br-lan`
     3. Edge UKI LAN IP (`10.11.5.1`) reachable via `ping`
     4. Exterior internet (`1.1.1.1` / `8.8.8.8` / `9.9.9.9`) reachable via `ping`
   - If the 150s deadline expires without 3 consecutive passes, dumps full network/libvirt/`dmesg` diagnostics to `/var/log/eluvixos/deadman-rollback.log` (on persistent `zroot/data/axonwall`), sets `zpool bootfs` and `org.axonwall:active_be` back to `fallback_be`, sets `bootcount=0`, and forces an immediate unattended reboot (`systemctl --no-block reboot` + `reboot -f` fallback).

---

## 5. Permanent Codebase & Packaging Remediation

To ensure none of the Hoffman or Oltorf failures can recur on any appliance upgrade or fresh install, the following permanent fixes are built into `Eluvixos/eluvixos`:

1. **Legacy Axonwall Host-Path Normalization (`apps/eluvixd/engine/legacy_migration.go`, `virt.go`, `observability_buffer.go`, `threat_harvester.go`):**
   - `normalizeLegacyVMSpecPaths()` and `normalizeLegacyCTSpecPaths()` automatically upgrade `/run/axonwall/`, `/var/lib/axonwall/`, `/usr/lib/axonwall/`, and `/etc/axonwall/` host paths in `CompiledVmSpec` (`-pidfile`, `-kernel`, `-initrd`, `-fw_cfg file=...`, `-chardev`, `-serial`, `-vnc`) and `CompiledCtSpec` before strict confinement validation runs — while leaving guest `fw_cfg` identifiers (`name=opt/org.axonwall/user-data`) and guest cloud-init contents untouched.
   - `confineTelemetrySpoolDir()` and `validateHarvesterSpoolDir()` likewise upgrade legacy `/var/lib/axonwall/{telemetry-spool,threat-corpus}` roots before symlink confinement so disk spooling stays enabled across upgrades.
2. **Persistent Hosted Edge UKI Boot Asset Mirror (`apps/eluvixd/engine/virt_libvirt.go`, `packaging/debian/postinst`):**
   - `stageLibvirtBootAssets()` automatically mirrors VM 100's staged kernel, `devnodes.cpio`, `user-data`, and `meta-data` into `/var/lib/eluvixos/hosted-edge-100/` (`0700`) and falls back to `/var/lib/eluvixos/hosted-edge-100/` or `/usr/lib/axonwall/edge/` whenever `/usr/lib/eluvixos/edge/slot-A/*.efi` is absent after an OTA `.deb` upgrade.
   - `packaging/debian/postinst` preserves `/usr/lib/axonwall/edge/.` → `/usr/lib/eluvixos/edge/` and snapshots live `/run/libvirt/qemu/axonwall-edge-100/.` → `/var/lib/eluvixos/hosted-edge-100/` during package configuration.
3. **Native Guest-MAC & Libvirt `fe:`-TAP Bridge Collision Prevention (`apps/eluvixd/engine/legacy_migration.go`, `virt.go`):**
   - `macCollidesWithGuestOrLibvirtTap()` detects collisions against **both** the exact guest MAC (`60:be:b4:08:9c:34`) and libvirt's `fe:`-prefixed host TAP MAC (`fe:be:b4:08:9c:34`) while remaining idempotent once the physical NIC is reassigned to a locally-administered MAC (`62:be:b4:08:9c:34`).
   - `ensureUniqueDelegatedBridgeMemberMac()` now also checks `/sys/class/net/<bridgeName>/address` and reassigns the bridge device itself via `distinctLocallyAdministeredBridgeMac()` so `br-wan` never retains the guest MAC.
4. **Packaged Generic Hosted Edge Boot & WAN Carrier Healers (`packaging/debian/`, `packaging/iso/config/includes.chroot/`):**
   - `/usr/local/sbin/eluvixos-ensure-hosted-edge` (`eluvixos-hosted-edge-boot.service`) and `/usr/local/sbin/eluvixos-wan-carrier-sync` (`eluvixos-wan-carrier-sync.service`) dynamically parse `/etc/eluvixos/virt.yaml` (`hostedEdge`) with zero hardcoded interface names or MACs and ship natively in the NGFW `.deb` and ISO.
5. **Hardened Migration Script (`scripts/migrate-axonwall-to-eluvixos.sh`):**
   - Immediately freezes `/etc/axonwall/auto-update.json` and `/etc/eluvixos/auto-update.json` (`{"enabled":false,"rebootPolicy":"stage-only"}`) before staging so legacy `axonwalld` cannot overwrite `zpool bootfs`.
   - Persists `/usr/lib/axonwall/edge` and `/run/libvirt/qemu/axonwall-edge-100`, installs the 3-layer hardware/panic/150s-deadman ZFS rollback watchdog (`eluvixos-upgrade-deadman.service` across `multi-user`, `emergency`, and `rescue` targets), and synchronizes both `zpool bootfs` and `org.axonwall:active_be`.
6. **Regression Test Coverage (`apps/eluvixd/engine/hosted_edge_upgrade_regression_test.go`):**
   - Automated Go unit tests verify legacy `0.27.0` VM 100 spec migration, security confinement preservation, persistent `hosted-edge-100` backup & recovery across `/run` wipes, and `ichabod`'s exact `enp2s0`/`br-wan`/`vnet0` MAC collision & idempotency.


