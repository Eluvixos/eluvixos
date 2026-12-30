# EluvixOS Release Notes

All notable changes across **EluvixOS** appliance editions (`axonwall` Converged NGFW, `minimal` Reduced Attack Surface, `vault` / **Eluvix Permafrost** Immutable S3 & PBS Backup, and `k3s-storage` Barebones K3s + OpenZFS/OpenEBS), kernel pipelines, Ring-0 eBPF subsystems, and management consoles are documented in this file.

Official build artifacts, SHA-256 checksums, and detached RSA-4096 SHA-256 signatures (`.sha256.sig`) are published on [GitHub Releases](https://github.com/Eluvixos/eluvixos/releases) and the [EluvixOS Releases Portal](https://eluvix.com/releases).

---

## `v0.39.0` (2026-12-30) — Feature Release: Eluvix Permafrost GA, Fleet Vault Attestation, Storage/Guest Plugins & Engineering Journal

Consolidates the **Eluvix Permafrost** (`vault` Edition) `:8443` Glass Console and Fleet Central pinned-TLS attestation, expanded storage/guest/operator plugins (`qemu-guest-agent`, `smartmontools`, `/system/zfs`, `fclones`, `byobu`), Node.js `24.24.0` LTS and commit-signed Tri-BOM provenance, and the launch of [`blog.eluvix.com`](https://blog.eluvix.com/posts/eluvixos-v0-39-0-permafrost-glass-console-and-sovereign-ecosystem/).

### Highlights

- **Eluvix Permafrost GA (`:8443`, `axonwall-vault-ui`, `axonwall-vault-ratchet`, `axonwall-vault-firewall`)**: Zero-privilege pure-Go HTTPS Glass Console (`User=axonwall-vault`, empty `CapabilityBoundingSet`, zero S3/PBS admin secrets in memory), turnkey Day-0 client bootstrap snippets, one-way Day-0 sealing, monotonic `1–3650d` `COMPLIANCE` retention ratcheting (`HTTP 409` on decrease), dual-plane VLAN isolation (`:22`/`:8443` vs `:8333`/`:8007`) with dual-stack empty-set closure, and Fleet Central pinned-TLS SHA-256 attestation across `/fleet` and `/compute/backups`.
- **Storage, Guest & Operator Plugins**: Shipped `qemu-guest-agent` (`fsfreeze` quiescing & IP reporting), `smartmontools` (`/system/smart`), interactive `/system/zfs` pool manager, static `musl` `fclones` (`v0.35.0`) deduplicator, `byobu` in `cli-workstation` (`v1.3.0`), and first-admin LDAP/GitHub SSH key installer provisioning.
- **Sovereign Runtime & Supply-Chain Provenance**: Standardized on Node.js `24.24.0` LTS via `apt.eluvix.com` and commit-signed Tri-BOM attestation (CycloneDX 1.6 / SPDX 2.3 SBOM, AI-BOM, NIST PQC Crypto-BOM via keyless Sigstore Cosign OIDC).
- **Public Journal & Security Posture**: Launched [`blog.eluvix.com`](https://blog.eluvix.com) and linked it from `eluvix.com` alongside the Permafrost portal, RFC 9116 `security.txt`, and published PGP public key.

---

## `v0.38.3` (2026-12-29) — Patch Release: Eluvix Permafrost `:8443` Glass Console, Retention Ratchet & Fleet Attestation

Ships the zero-privilege **Eluvix Permafrost** (`eluvixos-vault`) Glass Console on `:8443`, monotonic WORM retention ratcheting, dual-plane subnet isolation firewalling, periodic status snapshots with console login banner integration, and Fleet Central pinned-TLS attestation across `/fleet` and `/compute/backups`, along with full documentation updates across `Eluvixos/docs`, `README.md`, and `PROXMOX_VAULT_QUICKSTART.md`.

### Highlights

- **Permafrost Glass Console (`:8443`, `apps/eluvixos-vault-ui`, `packaging/vault/axonwall-vault-ui.service`)**: Pure-Go stdlib HTTPS console running as `User=axonwall-vault` with an empty `CapabilityBoundingSet` and zero S3/PBS admin secrets in memory. Exposes `/api/v1/vault/{health,session,status,attestation,day0-bootstrap,seal-day0,ratchet-retention}` with `8h` `__Host-permafrost_sess` sessions, turnkey Day-0 client bootstrap snippets (Proxmox VE, TrueNAS, PBS 4.2+, Kopia/Restic, Fleet), and one-way Day-0 secret sealing.
- **Monotonic WORM Retention Ratchet (`packaging/vault/axonwall-vault-ratchet`, `.path`, `.service`)**: Enforces strictly upward `COMPLIANCE` retention increases (`1–3650` days; refuses decreases with exit `2` / `MONOTONIC_VIOLATION` / `HTTP 409`), atomically syncing S3 Object Lock default retention, `/etc/eluvixos/vault.env`, embedded PBS `--keep-daily`, and `/var/lib/eluvixos/vault/status.json`.
- **Dual-Plane Vault Firewall (`packaging/vault/axonwall-vault-firewall`, `nftables.conf`)**: Isolates Management & Attestation (`:22`, `:8443` via `VAULT_MGMT_SUBNETS`) from Backup Ingest (`:8333` S3, `:8007` PBS via `VAULT_INGEST_SUBNETS`), flushing the opposite address-family set empty so dual-stack traffic cannot bypass single-family VLAN locks.
- **Fleet Central Immutable Vault Registry (`apps/eluvixos-controller`, `apps/eluvixos`)**: Added `/api/v1/fleet/immutable-vaults` (`GET`/`POST`/`DELETE`) and `/api/v1/fleet/immutable-vaults/poll` (`POST`) with pinned leaf TLS SHA-256 verification, SSRF/DNS-rebinding IP guards, masked `attestToken` hints, multi-tenant `orgId`/`siteId` scoping, and the `ImmutableVaultFleetPanel` on `/fleet` and `/compute/backups`.
- **Status Timer & Console Banner (`axonwall-vault-status.{service,timer}`, `apps/eluvixos-console/vault_console.go`)**: Periodically refreshes non-secret `/var/lib/eluvixos/vault/status.json` and surfaces `:8333`, `:8443`, and `:8007` URLs on `eluvixos-console`.
- **Documentation & Provenance**: Updated `Eluvixos/docs`, `README.md`, `RELEASE_NOTES.md`, and `docs/PROXMOX_VAULT_QUICKSTART.md` to cover Permafrost Vault `:8443`, `qemu-guest-agent`, `byobu`, `/system/smart` & `/system/zfs`, Node.js `24.24.0` LTS (`apt.eluvix.com`), `kernel.axonwall.com`, and commit-signed Tri-BOM attestation.

---

## `v0.38.2` (2026-12-29) — Patch Release: Byobu in `cli-workstation` & Plugin Store Timeout UX

- Added `byobu` terminal multiplexer to the `cli-workstation` plugin (`v1.3.0`) across Debian, Alpine, and Arch.
- Improved Plugin Store error handling for long-running `apt` installs with auto-refresh status guidance on timeout.

---

## `v0.38.1` (2026-12-29) — Patch Release: Wire `qemu-guest-agent` into Plugin Store

- Wired the `qemu-guest-agent` plugin manifest into `@eluvixos/lib` and `eluvixd` embedded manifests so it appears in the Web Console Plugin Store.

---

## `v0.38.0` (2026-12-29) — Feature Release: `qemu-guest-agent`, ZFS Manager Updates & `eluvix.com` Security Page

- Added `qemu-guest-agent` plugin to `Eluvixos/plugins` for Proxmox VE, KVM/QEMU, and libvirt VMs (`qemu-ga`, `fsfreeze`, IP/hostname reporting).
- Added `eluvix.com` Security Consulting (`/security`) page and site-wide Dark/Light theme toggle.
- Updated ZFS pool management console (`/system/zfs`) and `eluvixd` ZFS engine handlers.

---

## `v0.37.2` (2026-12-29) — Patch Release: Fclones & S.M.A.R.T. Plugins, ZFS Pool Manager & First-Admin LDAP/SSH Provisioning

Adds the opt-in `fclones` duplicate file finder & deduplicator plugin (pinned static `musl` binary), the `smartmontools` disk health monitor plugin with `/system/smart` console, the `/system/zfs` pool manager, and installer provisioning for the first admin user with GitHub SSH key import and embedded/external LDAP backend support.

### Highlights

- **Fclones Duplicate File Finder & Deduplicator Plugin (`fclones`, `eluvixd`, `@eluvixos/lib`)**: Added opt-in `fclones` (`v0.35.0`) extension plugin distributed as a SHA-256-verified static `linux-musl-x86_64` tarball compatible with Debian, Alpine, and Arch.
- **S.M.A.R.T. Disk Health Monitor & ZFS Pool Manager (`smartmontools`, `/system/smart`, `/system/zfs`)**: Added `smartmontools` plugin with NVMe/SATA/SAS telemetry inspection, `smartd` supervision, self-test runner, and interactive ZFS pool management console.
- **First-Admin Provisioning, GitHub SSH Keys & LDAP Backend (`eluvixos-console`, `eluvixd`, `axonwall-install`, `axonwall-firstboot`)**: Added interactive first-admin user provisioning during installation with optional GitHub SSH public key retrieval (`https://github.com/<username>.keys`) into `~/.ssh/authorized_keys` or LDAP, plus end-to-end embedded OpenLDAP/SSSD and external OpenLDAP/FreeIPA provisioning.

---

## `v0.36.0` (2026-12-27) — Feature Release: Fleet Central GA, TrueNAS 25.10/26 SQLite Importer & Provider Agent Waterfall

Ships multi-tenant Fleet Central GA with staged rollout rings and bi-directional Multi-DC NetBox reconciliation, full read-only SQLite + archive import for TrueNAS SCALE 24.10/25.10/26, the opt-in unprivileged Zero-Idle Provider Agent worker, Cosign-signed VOW `v0.2.0` OCI chart integration, and Billama 4.1 app entitlement wiring.

### Highlights

- **Eluvixos Fleet Central GA & Bi-Directional Multi-DC NetBox Sync (`eluvixos-controller`, `eluvixd`)**: Multi-tenant `Organization -> Site -> Cluster/Node` RBAC isolation, `eluvixctl fleet drift` + read-only `fleet_get_drift` MCP tool, deterministic `canary -> pilot -> fleet` rollout rings with `PAUSED_HEALTH_FAILURE` auto-rollback, and concurrent 2-way `ReconcileMultiDcNetBox` reconciliation with per-field authority boundaries and `--dry-run`.
- **TrueNAS SCALE 25.10/26 Read-Only SQLite & DesiredState Importer (`packages/eluvixos_lib`)**: Added Node-isolated `@eluvixos/lib/import/truenas/sqlite` (`node:sqlite` `readOnly: true` + pure-Node `.tar`/`.tar.gz` extraction), falsy `"OFF"`/`"NONE"` encryption guard, recursive key redaction, and typed `DesiredState` compilation for OpenBao ZFS key refs, ACL policies, replication tasks, and NVMe-oF targets.
- **Zero-Idle Provider Agent & Branch HA Hardening (`eluvixos-controller`, `packaging/debian`)**: Bundled `/usr/lib/eluvixos/provider-agent/agent.mjs` running under unprivileged `User=eluvixos-provider` (`disabled` by default) with local `:3588`/`eluvixd` sovereign preemption and Ed25519 Proof-of-Telemetry signing, plus `eluvixd` Branch-in-a-Box HA fencing qualification.

## `v0.25.0` (2026-12-20) — Feature Release: Multi-DC NetBox Topology, Hosted Edge UKI Hardening & ACME DNS-01

Introduces the Bi-Directional Multi-DC NetBox Topology Manager, native Cloudflare and deSEC RFC 8555 ACME DNS-01 solvers, automatic HAProxy + K3s Traefik `ClusterIP` coexistence, predictable MAC-pinned interface naming, and comprehensive Hosted Edge UKI cutover and rollback hardening.

### Highlights

- **Bi-Directional Multi-DC NetBox Topology Manager (`topology-studio`, `axonwalld`, `apps/axonwall`)**: Render multiple remote NetBox instances as collapsible `dcZone` datacenter containers on the Topology Studio canvas, automatically infer inter-DC WireGuard/VPN links (`INTER-DC` edges), and push sites, devices, cables, and prefixes back bidirectionally via `POST /api/v1/topology/multidc` and `POST /v1/topology/multidc/netbox`.
- **Native Cloudflare & deSEC ACME DNS-01 Solvers (`axonwalld`, `packages/eluvixos_lib`)**: Added RFC 8555 DNS-01 solvers for Cloudflare (`cf`/`cloudflare`) and deSEC (`desec`), plus OPNsense importer parity mapping `update.dedyn.io` to native `desec` DDNS and importing `dns_cf_token`/`dns_desec_token` credentials.
- **Automatic HAProxy + K3s Traefik `ClusterIP` Coexistence**: Whenever HAProxy binds `:80` or `:443`, `axonwalld` automatically emits `/var/lib/rancher/k3s/server/manifests/axonwall-traefik-config.yaml` (`HelmChartConfig`) switching K3s Traefik to `type: ClusterIP` to avoid Klipper `ServiceLB` `PREROUTING` hijacks, and aligns bundled monitoring/beaver manifests on `ingressClassName: traefik`.
- **Hosted Edge UKI Cutover Hardening**: Added `axonwallctl edge init` canonical YAML generator, `axonwallctl edge preflight` with automatic `false -> true` apply gate, Hub TLS SAN rotation covering `hostedEdge.lan.hostAddress`, unknown YAML key warnings in `axonwallctl validate`, honest `[SubordinateSync]` satellite counts, explicit non-zero errors on `axonwallctl plugin enable`, `flush ruleset` netlink parity with cross-boundary TS→Go tests, and hardened rollback cleanup (stopping orphaned VM 100, removing `axonwall_wan`, unharden delegated WAN, bridge cleanup, and protecting LKG snapshots).
- **Predictable MAC-Pinned Interfaces & Reliability Fixes**: Resolved physical NICs by hardware MAC identity across kernel renames, restarted Unbound instead of reloading on interface IP changes, preserved default LAN rules on partial domain YAML initialization, and fixed plugin binary unit checks, Rosenpass `peers=[]`, and missing Debian `rsyslog-omhttp` references.

---

## `v0.22.12` (2026-12-15) — Patch Release: Hosted Edge UKI `SYNC_NFTABLES` & Diagnostics Fix

Fixes `SYNC_NFTABLES` rejection on Zero-Shell Hosted Edge UKIs (`allow-icmpv4-diag` rule compatibility), surfaces `lastNftSyncError` in `/api/v1/fleet/subordinate/diagnose`, and documents Hosted Edge UKI port forwarding (`hostedEdge.portForwards` in `/etc/eluvixos/virt.yaml`).

### Changes

- **Compiler (`packages/eluvixos_lib`)**: Emit `meta l4proto icmp accept comment "allow-icmpv4-diag"` instead of `icmp type { ... }` in `compileSatelliteNftables` so netlink-based Zero-Shell Edge UKIs apply the ruleset without token errors.
- **Controller (`apps/eluvixos-controller`)**: Track `lastNftSyncError` on `SatelliteState` across `SYNC_NFTABLES` `COMMAND_ACK` responses and surface it (with `healthy: false`) in `GET /api/v1/fleet/subordinate/diagnose`.
- **Documentation (`edge-uki-ngfw.mdx`, `AGENTS.md`)**: Documented the Hosted Edge UKI vs. Axonwall Host split and `hostedEdge.portForwards` configuration in `/etc/eluvixos/virt.yaml`.

---

## `v0.22.11` (2026-12-15) — Patch Release: HA Standby Read-Only Guard & Single-Node Edge VRRP Fix

Prevents accidental cluster-synced mutations on HA standby/backup hosts across the Web UI and server actions, and ensures single-node Hosted Edge UKI VRRP failover does not demote `axonwalld` to `BACKUP`.

### Changes

- **HA Standby Write Guard (`apps/axonwall`)**: Added centralized `ha-guard.ts` enforcing read-only behavior on HA `backup` hosts for user/group/directory mutations, Headscale/invite mutations, and cluster-synced desired-state sections (`firewall`, `nat`, `aliases`, `dhcp`, `dns`, `vpn`, `services`, `routing`, `security`), while keeping `/ha` and host-local sections editable. Surfaced an `HA Standby` indicator in `ConsoleHeader` and disabled write controls on `/system/users` and `/vpn/mesh`.
- **Single-Node Edge VRRP (`axonwall-ha-notify`)**: Updated `/usr/local/bin/axonwall-ha-notify` so single-node Hosted Edge VRRP `BACKUP` transitions (`HAS_HA_PEER=0`) notify `axonwalld -notify MASTER` instead of demoting identity/config authority to `BACKUP`.

---

## `v0.22.10` (2026-12-14) — Patch Release: Interactive First Admin Username Prompt

Adds an interactive prompt to configure the initial administrator username (defaulting to `admin`) alongside the required password during non-UKI, non-vault appliance installations.

### Changes

- **Installer (`axonwall-install`)**: Prompts `Enter the first admin username [admin]: ` before password setup, validating POSIX username format (`^[a-z_][a-z0-9_-]{0,31}$`) and persisting `LOCAL_ADMIN_USER` into `/etc/eluvixos/admin.env`.

---

## `v0.22.9` (2026-12-14) — Patch Release: Required Interactive Installer Admin Password

Requires operators to set a non-empty, confirmed administrator password during interactive appliance installation (except for `edge-uki` and `vault` deployments).

### Changes

- **Installer (`axonwall-install`)**: Removed the empty-input fallback to a random password during interactive `axonwall`, `minimal`, and `k3s-storage` installs; pressing Enter on an empty password now re-prompts and aborts after 3 failed attempts (`edge-uki` and `vault` remain exempt).

---

## `v0.22.8` (2026-12-14) — Patch Release: Executable Permissions & CI Test Timeout Fix

With the Hybrid Debian 13 ISO build (`v0.22.7` / `main`) now green through `lb installer` and `lb binary`, this patch restores lost executable modes needed by the Cloud Appliance QCOW2 builder and hardens 2000-iteration lockout flood tests against CI CPU contention.

### Changes

- **Packaging & Scripts**: Restore missing `0755` (`+x`) file modes on `packaging/iso/config/includes.chroot/usr/local/bin/{axonwall-firstboot,axonwall-install,axonwall-update}`, `packaging/alpine/overlay/usr/local/bin/axonwall-firstboot-alpine`, `packaging/debian/postinst`, `scripts/build-plugins-bundle.sh`, and `scripts/test-axonwall-update.sh` (fixing the `build-qcow2.sh` `-x` verification failure).
- **UI Security Tests (`apps/axonwall`)**: Give the 2000-iteration `performAuthentication` lockout cap tests in `track4-core-security.test.ts` and `wave2-backend-security.test.ts` explicit `60000ms` Vitest timeouts so parallel CI runs do not time out at `20000ms`.

---

## `v0.22.7` (2026-12-14) — Patch Release: ISO `chroot_apt` Snapshot Configuration Fix

Fixes the remaining `lb installer_debian-installer` `Valid-Until` failure in the Hybrid Debian 13 ISO build when building against pinned historical `snapshot.debian.org` archives.

### Changes

- **Packaging (`packaging/iso/build-iso.sh`)**: Write the build-time `Acquire::Check-Valid-Until "false";` setting to `config/apt/apt.conf` (rather than `config/apt/99snapshot-valid-until.conf`) so `live-build`'s `lb chroot_apt install` / `remove` hooks actually pick it up inside the fresh `cache/bootstrap` chroot created by `lb installer_chroot`—covering `live-build 1:20250814`'s bare `apt-get update` inside `installer_debian-installer` without leaking into the shipped `filesystem.squashfs`.
- **Workflows (`.github/workflows/build-iso.yml`)**: Add `-o Acquire::Check-Valid-Until=false` to the `Install ISO Build Dependencies` retry `apt-get update` path for Ubuntu `20261207T000000Z` snapshot resilience.

---

## `v0.22.6` (2026-12-14) — Patch Release: ISO Installer Snapshot Build Fix

### Highlights
- **Fix `live-build` `installer_debian-installer` snapshot expiry (`packaging/iso/build-iso.sh`)**: Execute `lb bootstrap`, `lb chroot`, `lb installer`, remove the temporary build-time `Acquire::Check-Valid-Until "false"` drop-in before squashfs packing, and run `lb binary` so Debian `installer_debian-installer`'s `appstream` index refresh respects the pinned `snapshot.debian.org` timestamp without shipping disabled `Valid-Until` checks on the live appliance.

---

## `v0.22.5` (2026-12-14) — Patch Release: Node 22 Compatible Per-File Test Execution

### Highlights
- **Node 22 compatible `vigilante_lib` test execution (`packages/vigilante_lib/package.json`)**: Execute each `test/*.test.js` file directly (`node test/<file>`) sequentially without `--test-isolation=none` (unsupported on Node `v22.23.5`) or `node --test` IPC process serialization.

---

## `v0.22.4` (2026-12-14) — Patch Release: CI `node:test` Runner Stability

### Highlights
- **Fix Node 22 `node:test` IPC deserialization flake (`packages/vigilante_lib/package.json`)**: Run each `test/*.test.js` suite sequentially in its own Node process with `--test-isolation=none` (avoiding Node 22 `FileTest.#processRawBuffer` IPC corruption under concurrent Turbo CI runs while preserving full per-file process isolation).

---

## `v0.22.3` (2026-12-14) — Patch Release: CI Helm Template & Debian Snapshot Fixes

### Highlights
- **Helm Chart CI Smoke Tests (`.github/workflows/containers.yml`)**: Pass `--set allowUnpinnedImages=true` to `helm template` CI checks for `axonwall` and `axonwall-analytics` while keeping production `allowUnpinnedImages: false` digest enforcement fail-closed.
- **Reproducible Debian/Ubuntu Snapshot Builds (`packaging/iso/build-iso.sh`, `.github/workflows/build-iso.yml`)**: Add `Acquire::Check-Valid-Until=false` (`lb config --apt-options`, `config/apt/99snapshot-valid-until.conf`, and Ubuntu snapshot `apt-get update`) so dated `snapshot.debian.org`/`snapshot.ubuntu.com` archives remain usable past their 7-day `Valid-Until` header while preserving full GPG signature verification.

---

## `v0.22.2` (2026-12-14) — Patch Release: Updater, Compiler Parity & Console/TUI Fixes

### Highlights
- **Release Channel Seeding, Updater Atomicity & `core-k3s` Manifests**: Seed `/etc/eluvixos/release-channel` (`stable`) in Debian postinst and ISO builds; include `kubectl`/`crictl`/`ctr` symlink records in `core-k3s/bundled.json`; defer live `/usr/local/bin` overwrites in `axonwall-update` until `STAGING_OK=1`, GRUB arming, and Slot-A mirroring succeed; use `detectRunningSlotFromCmdline` + `getInstalledVersion()` in `WatchdogEngine.ApplyFirmwareUpdate`; validate `powerAvailable` and `kexec` staging before calling `ActivateSlot` on reboot; propagate OpenLDAP service account/group errors in `EnsurePluginLDAPIntegration`.
- **Core Firewall, Fail2ban, K3s & Plugin Registry Compiler Fixes**: Emit `freeipa` and `enterprise-mail` plugin hook files and open FreeIPA HAProxy TCP fronting ports automatically; prevent dangling WireGuard `role: 'client'` outbound chains and compile per-instance outbound chains; harden `axonwall-slapd` regex, matching `recidive` `banaction`, and `Number.isFinite`/INI sanitization in Fail2ban; gate Cilium BGP on `frr-routing` (`frr.enabled && frr.bgp.enabled`) and Klipper `servicelb` disable on `cilium-ebpf`; align `barebones-storage` `k3s_config.json` `zfsLocalPvPool` (`tank/k8s`); map `gatus-ntfy`, `alert-stack`, `glitchtip`, and `enterprise-mail` across plugin lifecycle helpers and report invalid root YAML document types.
- **Web Console & Ink TUI Reliability**: Add auth guards on `getReleaseChannel()`, preserve selected release channel across `/api/system/update` + **System → Updates**, add offline `zbm` slot fallback, return `403` for unauthorized admin actions, and surface HTTP/ZBM/DDNS/Fail2ban errors; add `freemyip` + `customUpdateUrl` in **Services → DHCP & DDNS**; clear stale Browser K9s inspector data, reset YAML dirty state on apply, fix Kubernetes kind pluralization on event clicks, and align Ink TUI DDNS (`entries`), DNS blocklist (`blacklist`), and PV `phase` fields.

---

## Unreleased — Capability program: two-tier identity, DNS authority, mail gateway

Merged in PR #290 (monorepo), with axonwall/charts#1 and
axonwall/plugins#1. Full reference: `docs/capability-program.md`.
Items marked spike-gated are implemented as intent/configuration
surfaces only and are not live-verified; they are not shipped
services.

### Highlights
- **Two-tier capability model**: DesiredState backend enums
  (`identity.backend: openldap | freeipa`,
  `dnsAuthority.backend: bind9 | freeipa`,
  `mailGateway.backend: mail-gateway | enterprise`), manifest
  `provides`/`conflicts`, cross-field validation fencing illegal
  combinations, a directory-provider abstraction behind the
  existing consumer binding-file contract, and per-capability DNS
  record declarations (first-wins + warning on conflict) rendered
  into whichever DNS backend is active.
- **FreeIPA enterprise identity (spike-gated runtime)**: `freeipa`
  plugin deploying FreeIPA strictly as a Helm chart in k3s
  (chart 0.1.0, one release per server), super mode defined as a
  3-node cluster with 2-node explicitly labelled degraded,
  operator-optional integrated DNS and CA (`integrated` Dogtag /
  `external` sub-CA / `ca-less` leafs; mkcert refused as external
  signer), HAProxy exposure with SRV declarations, OTP replica
  join, backup wiring, and the `enterprise-identity` starter
  pack. Runtime under `hostUsers: false` on bundled k3s is
  unverified until the hardware spike reads out.
- **Migration in v1 (spike-gated execution)**: OpenLDAP → FreeIPA
  state machine with freeze, verified consumer cutover with
  automatic flip-back, first-login Kerberos key tracking, and a
  72h default rollback window. `migrate-ds` execution is refused
  until the lab proof (SSHA bind-through, pinned uid/gid, realm
  change) lands.
- **Naming policy**: new identity uses a real subdomain or
  `home.arpa`, never `.local`; realm/domain/base DN are permanent
  and schema-enforced. No lightweight Kerberos (Kerberos is
  FreeIPA-only, NFS `sec=krb5` super-mode-only); VOIP is not part
  of this program. RADIUS is EAP-TTLS/PAP + EAP-TLS bind-as-user;
  MS-CHAPv2 is deliberately not configured.
- **DNS authority**: `dns-authority` BIND9 authoritative-only
  plugin on side port 5354 with Kea D2 DDNS into a journalled
  dynamic subdomain; Unbound remains the client-facing resolver.
  Host BIND can second the FreeIPA identity zone.
- **Mail gateway extension**: authenticated submission (587/465,
  SASL `auth_bind` against the active directory, sender-login
  fencing, fail-closed), DKIM signing in Rspamd, smart-host
  relayhost with daemon-custodied credentials, ACME TLS wiring,
  and the `smtpPort` listener fix. No lightweight mailboxes; the
  gateway stays the edge MX filter in the enterprise tier.
  `enterprise-mail` is a scaffold only — engine spike-gated,
  compiler emits no deployable chart (`deployable: false`).
- **Quick certs**: `quick-certs` mkcert facility with
  daemon-custodied root and internal-only SAN policy by default.
  Name-unconstrained root, no revocation — not a production CA,
  and mkcert cannot sign a FreeIPA external CA.
- **Quorum write fencing (opt-in, default off)**: `ha.fencing`
  fences control-plane and directory writes when a declared
  N-node topology loses quorum (reads continue); 2-node survivor
  auto-promotion after a configurable timeout (partition risk
  documented), CSN last-writer-wins heal with a console conflict
  report, VIP directory endpoint for consumers with the VIP in
  the HA PKI SANs, `olcReadOnly` on fenced OpenLDAP nodes
  (FreeIPA/389 directory layer spike-gated), epoch-guarded sync
  direction, delayed failback, and local-only audited
  break-glass. Flag-off output is byte-identical; lab proof on
  real hardware is required before any default-on. See
  `docs/ha-n-node-topology.md`.
- **Alpine ISO builds stopped**: `BUILD_ALPINE_ISO` is `false` in
  CI; Alpine builder code is retained but no new Alpine ISOs are
  built until re-enabled. Debian 13 remains the published image.

## `v0.16.5` (2026-11-30) — Ring-0 eBPF Verifier Engineering, LLVM Barriers, Vault Edition & Route53 DDNS

### Highlights
- **Ring-0 eBPF Verifier Engineering & Multi-Architecture Hardening (`apps/eluvixd/ebpf`)**:
  - Integrated LLVM compiler barriers with shared `barrier_var()` (`asm volatile("" : "+r"(var))`) and `-mcpu=v3` across FlowTracker and ThreatHarvester eBPF programs.
  - Eliminated 32-bit register splitting and clamp BPF-LSM returns to `[-4095, 0]` returning 64-bit `long` to satisfy kernel verifier bounds.
  - Added double-masking before variable-length packet loads and enforced IPv4 pre-reassembly fragment gating (`(iph.frag_off & 0x1FFF) == 0`) to prevent port-spoofing and false dark-port hits.
  - Solved TC ingress `skb->sk == NULL` asymmetry via a 32,768-entry 4-tuple `harvester_sock_cgroup` LRU correlation map.
  - Hardened Go userspace managers (`LsmGuardManager`, `ThreatHarvesterManager`) with `objsMu sync.RWMutex` and clean ring-buffer drain before object closure.
  - Added pure-Go packet fixtures, `BPF_PROG_TEST_RUN` test runners, bytecode regression audits, and concurrent `-race` lifecycle stress tests.
- **Vault Edition Hardening & Operator Guide (`packaging/`, `docs/`)**:
  - Delivered standalone SeaweedFS S3 Object-Lock immutable backup appliance support across Debian 13 and Alpine 3.21.9 minimal ISOs with OpenRC services.
  - Bound admin listeners strictly to loopback (`127.0.0.1`) and hardened external firewall to drop all input except SSH (22) and S3 (8333).
  - Added fail-closed checks on unhashable admin passwords, loopback-only bindings, separate `backup-writer` (put-only) credentials, and comprehensive operator documentation in `docs/vault-operator-guide.md`.
- **NetFlow & Ingest Defense-in-Depth (`apps/eluvixd/engine`)**:
  - Bounded UDP ingest queues with per-exporter fairness to prevent template floods from starving legitimate telemetry flows (R5-C-S1).
  - Added exporter allowlisting, template cache caps, and overflow metrics.
- **Route53 Dynamic DNS (`apps/eluvixd/engine`)**:
  - Implemented a native AWS Route53 DDNS client with hand-rolled AWS Signature Version 4 (SigV4) request signing (zero heavy external AWS SDK dependencies), list-compare-UPSERT semantics, and fail-closed credential validation.
- **Enterprise Reliability & CI Enhancements**:
  - Hardened atomic btrfs rollback, Headscale WAN invite revocation, minimal purge tests, and daemon-down handling in virtualization and desired-state persistence locks.
  - Added `test-axonwall-k3s-verify.sh` and integrated `test-axonwall-update.sh` into `dm9-sim` CI with 61 sandboxed test cases, `go test -race`, and `GOARCH=arm64` cross-compile verification.

---

## `v0.16.4` (2026-11-27) — Comprehensive Defensive Security Hardening, Ring-0 BPF Bounds Verification & Supply-Chain Hardening

### Highlights
- **Ring-0 BPF-LSM, Threat Harvester & eBPF Engine Hardening (`apps/eluvixd`)**:
  - Eliminated `BPF_NEG` (`0x84`/`0x87`) operations across `lsm_guard.c` and compiler toolchains to prevent verifier rejections and boundary errors on Linux 6.12+ kernels; added bytecode regression test suites.
  - Hardened Threat Harvester uprobes against namespace injection, enforced strict binary path allowlisting, and guaranteed truncated TLS PEM key scrubbing in memory.
  - Implemented `http_safe.go` providing SSRF-resistant HTTP client transports with link-local, private IP, and IPv6 mapped metadata range blocks across daemon webhook and telemetry egress.
  - Restored `os.ModeSticky` (`1777`) on `/var/lib/eluvixos` shared runtime directories, confined QEMU/LXC socket paths, and prevented downgrade attacks in SQLite sync.
- **Console, Updater & Systemd Defense-in-Depth (`apps/eluvixos-console`, `packaging/`)**:
  - Validated network interface assignments and sanitized `interfaces.yaml` generation with `yaml.v3` AST marshaling; preserved `@wan_interfaces` configuration sets across transient carrier drop events.
  - Re-architected `axonwall-update` inside a self-contained `main()` wrapper with atomic binary installation (`mv -f`), strict `.sha256` filename/edition/version bindings, anti-downgrade protections, and secured `0700` staging directories under `/run`.
  - Configured `LimitCORE=0` across all K3s, Axonwall, and SeaweedFS systemd units, complemented by `DefaultLimitCORE=0` and `kernel.core_pattern = |/bin/false` to prevent process memory dump leaks; separated service execution identities across Vault, Headscale, and API daemons.
- **Satellite, Fleet Controller & Guardrailed MCP (`apps/axonwall-satellite`, `apps/eluvixos-controller`)**:
  - Hardened Satellite agent PID-1 initialization by gating IMDS probing on cloud/bare-metal detection, enforced fail-closed baseline `nftables` policies prior to network attachment, and passed Tailscale pre-auth keys strictly via secure file descriptors.
  - Enforced mutual TLS (mTLS) Subject Alternative Name (SAN) and Common Name (CN) binding on `/ws/satellite` controller WebSocket connections.
  - Implemented centralized MCP tool/resource role-based access control (RBAC), enforced ZFS, firewall, and migration guardrails, and sanitized outbound telemetry streams.
- **Web Console & API Gateway Hardening (`apps/axonwall`)**:
  - Added strict interactive session assertions (`assertInteractiveSession()`), DNS-pinned SSRF validation on remote webhook destinations, and sandboxed offline documentation `<iframe>` contexts with restrictive Content Security Policies.
  - Enforced S256 PKCE verification and validated `email_verified` claims across OIDC SSO authentication flows; converted sensitive preview endpoints to `POST` transactions and eliminated `'unsafe-eval'` script policies.
- **Vigilante Autonomous SOC & NastyMap Hardening (`packages/vigilante_lib`, `packages/nastymap`)**:
  - Implemented centralized MCP RBAC policies, masked scanning credentials, and restricted `/proc/<pid>/mem` inspection.
  - Enforced RFC 6962 Merkle tree domain separation and tamper-evident manifest signing in forensic evidence dossiers (`evidencepack.js`, `ledger.js`).
  - Added XML depth and 25 MB payload limits in NastyMap network import parsing; added scoped Kubernetes `NetworkPolicy` manifests across all Vigilante module charts.
- **Supply Chain, Release Automation & Single-Source Documentation**:
  - Isolated release signing keys to protected tag-only GitHub Actions jobs with SHA-256 pinned action references.
  - Automated `axonwall.com` release documentation synchronization via single-source `releases.json` and `@/lib/release`.

---

## `v0.16.3` (2026-11-27) — Post-`v0.16.2` Defensive Audit & Emergency Security Fixes

### Highlights
- **Full-Stack Security & Reliability Remediation (5 Waves)**: Enforced scoped `axw_svc_*` service-token RBAC and interactive-route exclusions, SSRF/origin/proxy guards across web APIs, MCP tools, and Vigilante scanners, atomic state/lockout/revocation persistence, secret redaction (WAN knock sequences, metadata sync tokens, harvester salts, DDNS custom URLs), LogsQL filter prepending before pipes, and HTTP 429/400/401 validation ordering.
- **Daemon, eBPF, Compilers & Web Console Stability**: Hardened QEMU/LXC allowlists, ZFSBootMenu/Btrfs/GRUB rollback guards, ClassID pending-cleanup reservations, bounded [-4095, 0] LSM eBPF returns, VyOS ! negation & custom BPF-token schema validation, topology peer targeted patching, Zod render/useMemo crash & XSS protections, and untouched-field preservation on save.
- **CI, ISO & Packaging Hardening**: Fixed unified Debian 13 ISO size under the 1.9 GiB GitHub Release asset limit, ensured world-readable ISO output permissions under sudo, fixed Alpine checksum loop exit codes in Compute Checksums, and hardened `extract_deb()` tar-slip/archive validation.

---

## `v0.16.2` (2026-11-25) — Edge-to-Central-Analytics Observability, Hardened WAN Headscale Invites & Port Knocking, Scoped Service Tokens & K3s Analytics Stack

### Highlights
- **Edge-to-Central Telemetry Offload (`packages/eluvixos_lib`, `apps/eluvixd`)**:
  - Added unified `observability.offload` in `system.yaml` alongside decoupled `netflow.mode` (`collector` | `exporter` | `both`) and `netflow.nodeId` in `netflow.yaml`, keeping empty/default edge installs zero-overhead.
  - Added `apps/eluvixd` non-blocking **Prometheus Remote-Write** (`snappy` + protobuf `WriteRequest` + optional `/metrics` scrape endpoint), **VictoriaLogs NDJSON/gzip** shipper (native `NETLINK_NETFILTER` NFLOG listener with token-bucket rate limit guard defaulting to `50/s`, `journald`, Suricata EVE, CrowdSec alerts, Kea DHCP lease logging, and strictly opt-in Unbound query logging), and **bounded RAM ring buffer + opt-in zstd disk spool**.
  - Fixed per-target eBPF/conntrack delta accounting (`selfPrevByTarget`), removed the 50-flow exporter cap (`GetAllFlowCounters(16384)`), added `ingress_ifindex` to `flow_tracker.c` eBPF maps, added IPFIX Enterprise PEN `62999` Options Templates `258`/`259` for remote node identity & interface names, added multi-node `node_id`/`node_name` ClickHouse schema & `node:` FQL filtering, and introduced unprivileged `--mode=collector` (`ModeCollector`) for containerized hub deployments.
  - Added SD-WAN ping RTT/jitter/loss extraction and opt-in `remoteEdgeMitigation` with anti-lockout `protectedCidrs` and bounded XDP block TTLs.
- **Hardened WAN Headscale Invite Access, Auto-Closing `nftables` Window & Optional Port Knocking (`packages/eluvixos_lib`, `apps/eluvixd`, `apps/axonwall`)**:
  - Added `headscale.wanInvite` in `vpn.yaml` (`packages/eluvixos_lib/src/schemas/index.ts`) and hardened HAProxy path allowlisting (`compileHaProxy`) injecting `fe_headscale_wan_invite` with strict TLS SNI + `Host` enforcement, path-traversal guards (`..`, `%2e`, `%2f`), proxy forwarding-header sanitization, optional Headscale control-plane co-hosting, and `http-request silent-drop` keeping `/login`, `/lobby`, `/vpn`, `/admin`, and `/metrics` unreachable from WAN.
  - Added `HeadscaleWanGateManager` (`apps/eluvixd/engine/headscale_wan_gate.go`) to reconcile the dynamic `headscale_wan_window_ports` `nftables` set automatically against pending unexpired invites (`autoWindow: true`) and manual admin arm/close overrides via `/v1/vpn/headscale/wan-window/{status,sync,arm}` (including a 15s expiry ticker and post-`nft -f` apply/rollback reconciliation), ensuring zero open WAN ports at rest.
  - Added optional kernel-native UDP/TCP stateful `nftables` port knocking (`headscale_knock_s*` → `headscale_knock_allow_v4/v6`), optional `allowedCidrs`, optional scrypt-hashed 6-digit out-of-band verification PINs with 5-attempt auto-revocation, single-page post-redeem CLI/QR onboarding directly on `/invite/[token]`, and WAN Invite & Port Knocking controls on `/vpn/mesh`.
- **Central Analytics Control Plane, Satellite Bridge & 29-Tool MCP (`apps/axonwall`, `apps/eluvixos-controller`)**:
  - Added HMAC-free scrypt-hashed **Scoped Service Tokens (`axw_svc_*`)** (`/api/v1/system/service-tokens*`) accepted over Bearer auth in `getSession()`.
  - Added VictoriaMetrics PromQL, VictoriaLogs LogsQL, ClickHouse `netflow_flows`, metadata-sync, node directory, status, and opt-in mitigation APIs plus bounded live observability context in AI Copilot.
  - Bridged satellite `TELEMETRY_REPORT` and `EDGE_FLOW_BATCH` streams to VictoriaMetrics, VictoriaLogs, and `axonwalld`, and expanded `axonwall-mcp` to **18 read-only resources** and **29 guardrailed tools** (`axonwall://observability/{offload-status,nodes}`, `mcp_query_metrics`, `mcp_query_logs`, `mcp_query_historical_flows`, `mcp_trigger_edge_mitigation`).
- **Multi-Node WebUI & K3s/Docker Deployment (`apps/axonwall`, `deploy/`, `packaging/k3s-storage/`)**:
  - Added `/reporting/observability` (Offload Control Center + Service Tokens), `/reporting/logs` (LogsQL Explorer), live VictoriaMetrics charts & node selectors on `/reporting/health` & `/reporting/insight`, multi-node FQL selector in NetFlow Studio, and live `axonwall-controller` telemetry/sync/block wiring on `/fleet`.
  - Added unprivileged multi-arch container images (`Dockerfile.axonwalld`, `Dockerfile.controller`), updated Docker Compose, added the `deploy/k8s/helm/axonwall-analytics` Helm chart targeting `axonwall-zfs-local` (`homelab`/`standard`/`enterprise` profiles), opt-in K3s storage firstboot analytics rules (without `flush ruleset`), and `.github/workflows/containers.yml`.

---

## `v0.16.1` (2026-11-25) — Commit-Confirm, Live Kernel Network Rollback & Systemd IPC Hardening

### Highlights
- **Commit-Confirm & Anti-Lockout Hardening**: Removed localhost `/v1/confirm` auto-confirm bypasses and pre-apply `/etc/eluvixos/*` disk writes across Web Console interface assignments, DesiredState apply pipelines, and WireGuard peer registration; added live+static overlapping subnet guards and restricted default gateway emission to WAN.
- **Live Kernel Network Rollback (`apps/eluvixd/net_rollback.go`)**: Added live IPv4/route/link snapshot and rollback with ECMP multipath nexthop restoration, virtual/overlay NIC exclusion (`tailscale*`, `wg*`, `veth*`, `tap*`, `cni*`, `flannel*`, `cilium*`, `br-*`), non-releasing `dhcpcd -x` / rebind, `promote_secondaries=1`, and resilient `executeRollback` even when `last-known-good.nft` is empty or `nft -f` fails.
- **Boot, SD-WAN, Topology & Systemd Reliability**: Fixed `--boot-apply` startup ordering for expired/live pending-confirm bundles, `prober.go` cancellation race before `evaluateFailover()`, `topology.go` premature peer auto-confirm, `getDesiredStateInternal()` read-clobber protection, `controlSystemService` critical-unit stop guards, and `RuntimeDirectoryPreserve=yes` on `axonwalld`/`headscale`/`axonwall-ui` systemd units.

---

## `v0.16.0` (2026-11-24) — Lean Router/NGFW Core, 47-Plugin On-Demand Architecture, Curated Starter Packs & Air-Gapped Plugin Cache

### Highlights
- **Lean Router/NGFW Core Default & Zero-Role `minimal` Edition (`packages/eluvixos_lib`, `apps/eluvixd`, `apps/axonwall`, `apps/eluvixos-controller`, `packaging/`)**:
  - Standard `axonwall` fresh installs now boot as a **Lean Router/NGFW Core** with **only `core-firewall` enabled by default** (`nftables`, Kea DHCPv4/v6, Unbound DNS + RPZ, WireGuard, ACME, QoS, GeoIP, Aliases, Static & Multi-WAN routing, local POSIX users, `/reporting/{health,flows,insight}`, `/diagnostics`, backups, updates, Services, Plugin Store, and Power).
  - **`axonwall-minimal`** boots as a zero-role hardened control-plane host (`core-firewall` disabled by default; local break-glass/POSIX authentication only without OpenLDAP/SSSD).
- **47 Built-In Plugins (`5` Core Roles + `42` Opt-In Extension Plugins) & 4 Curated Starter Packs**:
  - **On-Demand AI Copilot & Offline Docs**: Added `ai-copilot` (`/ai`) and `docs-portal` (`/docs`, ~1.1 MB RSA-4096 detached SHA-256 signature verified offline tarball bundle built via `scripts/build-docs-bundle.sh` and served via CSP-hardened `/api/docs-bundle`, failing over gracefully to `https://axonwall.com/docs` when uninstalled).
  - **18 New Opt-In Extension Plugins (`defaultEnabled: false`)**:
    - *Package-backed (10)*: `suricata-ids`, `crowdsec-bouncer`, `frr-routing`, `openvpn`, `ipsec-strongswan`, `directory-ldap`, `custom-kernel-studio`, `high-availability`, `etckeeper-audit`, `packet-diagnostics`.
    - *Control-plane / software-only (8)*: `captive-portal`, `tls-decryption`, `identity-aware-proxy`, `enterprise-sso`, `firewall-importer`, `mcp-ai-control`, `fleet-controller`, `web-terminal`.
  - **Flipped Opt-In Defaults (3) & Manifest Parity**: `cli-workstation`, `host-malware-rootkit`, and `coroot-ebpf-apm` (including `/reporting/ebpf`) now default to disabled on fresh installs, backed by automated TS↔Go manifest parity verification.
  - **4 Curated Starter Packs (`PLUGIN_STARTER_PACKS`, `getStarterPackPluginIdsWithDeps`, `/system/plugins`, `axonwallctl plugin pack list|install`)**: `enterprise-ngfw`, `remote-access-vpn`, `operator-diagnostics`, and `ai-observability` across Web UI (with category filter pills & impact/dependency confirmation modal), Ink TUI (`[p]` with input locking & fresh state reload), CLI (`--offline-config-only` opt-out; fails closed without `axonwalld`), bare-metal installers (`[P]` / `/etc/eluvixos/starter-packs.seed`), and Cloud-Init (`axonwall.starter_packs`).
- **Air-Gapped Offline Plugin Cache (`scripts/build-plugins-bundle.sh`, `apps/eluvixd/engine/plugins.go`, `axonwallctl`)**:
  - Builds self-contained Debian `.deb` and Alpine `.apk` offline repositories using an isolated empty dpkg `status` file and rich `package`/`provides`/`depends` metadata in `manifest.json`, enforced fail-closed in `axonwalld` (SHA-256 + `os.Lstat` regular-file verification, empty-manifest rejection, selective dependency closure) and `axonwallctl plugin cache-status`.
- **Fail-Closed Control Plane, Safe Uninstall & Local POSIX Identity Fallback**:
  - Added fail-closed plugin checks across `axonwalld` HTTP endpoints & diagnostics, `axonwall-controller` (`mcp-ai-control`, `fleet-controller`, and dormant `headscale` ZTP gating), `getOidcConfig`, and `apps/axonwall` (`<PluginDisabledGate>`, `PluginAwareLink` opt-in defaults, `checkPluginApiGuard`, and `assertPluginEnabled` across 32+ Server Actions), plus DesiredState cleanup on uninstall and a non-blocking batched async `systemctl show` supervisor (`/system/services`).
  - Added `protectedCoreOSPackages` + shared-plugin uninstall protection in `UninstallPlugin`, runtime `ResolveDirectoryBootstrapParams()` OpenLDAP bootstrap wiring, validated `/bin/bash` admin shell fallback, and local POSIX `UserManager` support (`/v1/system/users*`, `/v1/system/groups`) when `directory-ldap` is disabled.
- **Packaging Diet & Automatic Upgrade Preservation (`packaging/`, `apps/eluvixd/engine/plugins_upgrade.go`)**:
  - Removed heavy optional plugin daemons, scanners, CLI tools, OpenLDAP/SSSD, and default `headscale` enablement from base `.deb`/ISO/QCOW2 images while isolating `k3s`/`k9s` pre-staging strictly to `k3s-storage`.
  - Added idempotent boot-time upgrade preservation (`RunUpgradePreservation` with `.plugin-migration-v016-done` marker, legacy `DesiredState` inference, and `state.json` sync) so pre-existing `v0.15.x` appliances automatically keep active features enabled on upgrade.

---

## `v0.15.1` (2026-11-23) — Enterprise NetFlow / IPFIX / sFlow Collector & Analytics Studio (Phases 1–5)

### Highlights
- **Multi-Protocol Flow Collector, Transport Hardening & Replication (`netflow-collector`, `/etc/eluvixos/netflow.yaml`, `apps/eluvixd/engine/netflow_*.go`)**:
  - Added full decoding and session management for **NetFlow v5**, **NetFlow v9**, **IPFIX (RFC 7011)** over UDP, TCP, and **TLS 1.3 / optional mTLS**, plus **sFlow v5** sample extraction.
  - Enabled Linux `SO_REUSEPORT` multi-worker socket scaling for high-throughput UDP/IPFIX ingest and a UDP fan-out replicator with optional raw-socket source-IP spoofing (`CAP_NET_RAW`) for downstream SIEM/collectors.
- **Dual-Stack eBPF Self-Exporter & Kernel NPM Telemetry (`netflow_decoders.go`, `netflow_sockdiag.go`)**:
  - Built dual-stack IPFIX self-export emitting **Template 256 (IPv4)** and **Template 257 (IPv6)** with NAT/CGNAT Information Elements (`225`–`228`), VLAN/interface indexes, and kernel TCP NPM metrics sampled via Linux `NETLINK_SOCK_DIAG` (TCP RTT and retransmit counters).
- **Zero-CGO Pure-Go Enrichment Pipeline (`netflow_mmdb.go`, `netflow_enrich.go`)**:
  - Implemented a pure-Go MaxMind `.mmdb` v2 reader with scheduled and on-demand HTTPS GeoLite2/DB-IP updaters (`POST /api/v1/netflow/geoip/update`), live FRR BGP RIB longest-prefix-match (AS-Path / Next-Hop), live K3s Pod/Namespace/Service attribution, Linux `conntrack` NAT/CGNAT mapping, reverse DNS resolution, SNMP `ifAlias` tagging, and Suricata/CrowdSec/Threat-Intel correlation.
- **High-Speed Storage, Multi-Tier Rollups, ClickHouse SQL Pushdown & Prometheus (`netflow_store.go`, `netflow_clickhouse_sql.go`, `netflow_metrics.go`)**:
  - Added persisted `1m` / `5m` / `1h` Zstd rollups with multi-tier historical query merging across `[startMs, endMs]`, parameterized FQL-to-ClickHouse SQL pushdown, and native Prometheus text exposition at `/api/v1/netflow/metrics` (`/v1/netflow/metrics`).
- **Session Stitching, 95th-Pct Reports, Adaptive Baselines & Fleet Federation (`netflow_sessions.go`, `netflow_reports.go`, `netflow_baselines.go`, `netflow_federation.go`)**:
  - Added bidirectional biflow session stitching, Source×Dest & Port×Time heatmaps, and geo arc aggregation.
  - Added **95th/99th-percentile capacity & billing reports** exportable in CSV, Markdown, and JSON with scheduled snapshots (`/api/v1/netflow/reports`).
  - Added **168-slot (7d×24h) EWMA/Z-score baselines** and first-seen peer-pair anomaly detection (`/api/v1/netflow/baselines`), plus multi-host **Fleet Federation** queries across `topology.peers`.
- **Interactive Analytics Studio, API Routes & CLI (`/reporting/netflow`, `axonwallctl netflow`)**:
  - Shipped the 5-tab NetFlow Studio with `FqlInputBar` autocomplete, `FlowExplorerTab` interactive time-brush zoom, bidirectional sessions, `FlowHeatmapsPanel`, offline SVG `GeoTrafficMap`, `ReportsPanel`, `LiveTailTab` (SSE `/api/v1/netflow/stream`), `ExportersTemplatesTab`, `AlertsAnomaliesTab`, and `PipelineConfigTab`, plus 1-click pivots to XDP Drop, Packet Capture (`/diagnostics/packet-capture`), Firewall Alias, and Topology Studio (`/topology`).
  - Added 11 secret-redacted `/api/v1/netflow/*` REST endpoints (`status`, `query`, `stream`, `exporters`, `templates`, `alerts`, `reports`, `baselines`, `geoip/update`, `metrics`, `test-inject`) and `axonwallctl netflow status|query|fleet-query|report` + `axonwall-tui` integration.

---

## `v0.15.0` (2026-11-23) — NetBox v4 DCIM/IPAM, LibreNMS Monitoring & Interactive Topology Studio

### Highlights
- **Interactive Fabric Topology Studio (`topology-studio`, `/topology`, `/etc/eluvixos/topology.yaml`)**:
  - Added a browser-native `@xyflow/react` multi-host, WAN, K3s, and cable fabric topology editor (`TopologyStudioWorkspace`) with inspector, path tracer, cable cut sheet, staged diff, scenario manager, and Triad sync drawers, strict Green/Yellow/Red health probes (`/api/v1/topology/probe`), WAN-excluded `lldpd`, and phased transactional apply (`/api/v1/topology/apply`).
- **NetBox v4 DCIM/IPAM & LibreNMS Discovery Triad (`netbox`, `librenms`, `/services/netbox`, `/services/librenms`, `services.yaml`)**:
  - Added turnkey K3s-native deployment and idempotent inventory sync for **NetBox v4** and **LibreNMS** (SNMPv2c/v3, LLDP/CDP/FDB discovery, optical DOM, and alert webhooks) with zero-touch OpenLDAP SSO service accounts (`svc-netbox`, `svc-librenms`), Triad cross-sync (`/api/v1/services/{netbox,librenms}/*`), secret redaction suites, and `14` canonical YAML domains + `27` total plugins (`5` Core Roles + `22` Extensions).

---

## `v0.14.1` (2026-11-22) — Full-Suite K3s Telemetry Visualizations & Explorer Stability Hardening

### Highlights
- **Full-Suite Kubernetes (K3s) Live Telemetry Visualizations (`/k3s/explorer`, `/k3s/cluster`, `/k3s/storage`, `/k3s/workloads`, `/k3s/vow`)**:
  - **Cluster Capacity Rings & Signals (`K3sCapacityRings`)**: Five SVG radial gauges (`CPU`, `Memory`, `Pod Slots`, `Workloads`, `Storage`) with scheduler request inner-rings, overcommit/degraded badges, and a clickable `Cluster Signals` attention strip driven live from `/v1/k3s/pulse`.
  - **Expanded K9s Pulse Charts (`K3sPulseCharts`)**: Added a rolling `Live Cluster Telemetry Trend` area chart, centered pod-health donut overlay, namespace `Pods | Objects` toggle, node `Lim` limit-overcommit bar toggle, `Top Pod Resource Consumers` (`CPU × Mem Scatter`, `Top CPU`, `Top Memory`), and a clickable `Event Reasons` histogram filtering live cluster events.
  - **Barycenter 5-Column Topology & Node Bin-Packing Heatmap (`K3sTopologyMap`, `K3sNodeBinPackingMap`)**: Barycenter-ordered `Ingress → Service → Workload → Pod → Node / PVC` SVG flow map with directional arrowheads, `Issues Only` / `Hide Isolated` / `Fit` controls, click-to-lock trace banner with upstream/downstream hop counts, and per-node chassis pod-heatmap tiles.
  - **Dedicated K3s Page Visualizers**: Added `K3sClusterArchitectureMap` (HA Control Plane & Etcd Quorum SVG, Allocatable/Requested/Usage/Limits chart, Kubelet Conditions & Taints matrix) in `/k3s/cluster`, `K3sStorageVisuals` (`StorageClass` GiB allocation chart, namespace donut, and interactive `PVC → Pod → Node` attachment map) in `/k3s/storage`, `K3sWorkloadsVisuals` (Controller readiness, Namespace footprint, Service/Ingress TLS posture, and `Ingress → Service → Pod` traffic chains) in `/k3s/workloads`, and `K3sVowVisuals` (Cluster RAM headroom bar, Category memory footprint, and resolved app dependency graph) in `/k3s/vow`.
- **K9s Live Explorer Crash Fix & Resilience (`/k3s/explorer`, `apps/eluvixd/engine/k3s_explorer.go`)**:
  - Fixed a client-side `TypeError` crash when Kubernetes API resources without short names serialized `nil` Go slices as JSON `null` in `parseAPIResourcesTable` by initializing `verbs` and `shorts` as empty slices in Go and guarding `Array.isArray(api.shortNames)` in `K9sExplorerWorkbench`.
  - Added a dedicated React error boundary (`apps/axonwall/src/app/(console)/k3s/explorer/error.tsx`) and null-safe telemetry helpers (`apps/axonwall/src/lib/k3s-visuals.ts` with 9 Vitest unit tests in `k3s-visuals.test.ts`).

---

## `v0.14.0` (2026-11-22) — Turnkey Headscale Mesh & Self-Service Portal, Ring-0 eBPF Visualizations, and Appliance Packaging Hardening

### Highlights
- **Turnkey Headscale Mesh Onboarding, Magic Invite Links & User Self-Service Portal (`/vpn/mesh`, `/portal/vpn`, `/invite/[token]`)**:
  - **Magic Invite Links & Turnkey Onboarding**: Administrators can invite users with configurable expiration, device registration quotas, pre-assigned tags, and auto-registration flags. Generates single-use invite tokens with instant QR codes and direct links.
  - **Self-Service VPN Portal (`/portal/vpn`)**: Dedicated end-user interface (`MeshSelfServicePortal`) for non-root users to view active mesh nodes, generate authentication keys (reusable, ephemeral, pre-authenticated), register devices via interactive auth-key commands or machine registration keys, inspect WireGuard configs, and manage their credentials.
  - **Headscale Management Engine (`apps/eluvixd` & `apps/eluvixos-controller`)**:
    - Native `headscale` configuration reconciliation engine (`headscale_config.go`), automated SQLite/Postgres DB initialization, and secure server key management.
    - Endpoints for user lifecycle management (`/v1/vpn/mesh/people`, `/v1/vpn/mesh/invites/preview`, `/v1/vpn/mesh/invites/redeem`, `/v1/vpn/mesh/self/*`), machine tagging, routing advertisements, and session expiration tracking.
    - Full RBAC integration across OpenLDAP directory users, local accounts, and session revocation tracking.
- **Advanced Ring-0 eBPF Visualizations, Runtime Profiling & Dependency Topologies (`/reporting/ebpf`)**:
  - **Interactive XDP Packet Flow Sankey Diagram (`EbpfXdpPipelineVisualizer`)**: Real-time vector-based visualization of ingress packets traversing Ring-0 DMA RX rings, VLAN decapsulation, IPv4/IPv6 layer parsing, and final XDP verdicts (`PASS`, `DROP`, `TX`, `REDIRECT`), switchable between Cumulative Packets and Live PPS deltas.
  - **Kernel TCP State Machine Funnel & Traffic Heatmap Matrix (`EbpfSocketAndServiceVisualizer`)**: Funnel diagram detailing active TCP connections through kernel states (`LISTEN`, `SYN_SENT`, `ESTABLISHED`, `FIN_WAIT`, `TIME_WAIT`), paired with an interactive Source IP $\\times$ Destination Port traffic matrix supporting 1-click fast-drop defensive rules.
  - **eBPF Execution Profiler & SoftIRQ/NAPI Pressure Heatmap (`EbpfRuntimeProfilerVisualizer`)**: 1-click toggle for `/proc/sys/kernel/bpf_stats_enabled` runtime metric collection, 3-tier execution budget icicle flame-strip, rolling top-program CPU timeline, and per-CPU SoftIRQ/NAPI core pressure heatmap parsing `/proc/net/softnet_stat`.
  - **BPF Kernel Dependency Graph & Verifier Complexity Scatter Plot (`EbpfKernelGraphVisualizer`)**: Force-directed topology connecting BPF links, programs, and maps with type filters, coupled with a Verifier Complexity vs. JIT execution latency scatter plot for instant kernel performance auditing.
  - **Raw Link Enumeration & Socket Telemetry (`apps/eluvixd`)**: Enumerates `bpf_link` objects via raw `BPF_LINK_GET_NEXT_ID` syscalls (`unix.SYS_BPF`), maps program-to-map associations, and collects `/proc/net/{tcp,udp,raw}*` socket exposure telemetry.
- **Appliance ISO, Cloud Image & CI Packaging Hardening**:
  - **Merged-Usr `rsync -aK` Cloud Image Build Fix**: Replaced `cp -r` with `rsync -aK` (`--keep-dirlinks`) in `packaging/cloud-image/build-qcow2.sh` to safely preserve Debian 13 merged-usr `/lib -> usr/lib` symlinks without `cp: cannot overwrite non-directory` errors.
  - **Alpine BusyBox `mktemp` Compatibility**: Adjusted K9s download temporary file pattern in `packaging/alpine/build-alpine-iso.sh` to comply with BusyBox `mktemp` strict requirement that templates end with `XXXXXX`.
  - **Next.js 16 Runtime Standalone Validation**: Aligned Next.js standalone payload checks with Next.js 16 (`dist/shared/lib/errors/code-frame.js`).
  - **Automated CI & Packaging Preflight Suite**: Added `scripts/ci-preflight.sh` and `ci-preflight.test.ts` into monorepo preflight to statically test POSIX/bash syntax, duplicate script parity, BusyBox `mktemp`, merged-usr preservation, and bootloader cache before expensive image builds.

---

## `v0.13.1` (2026-11-22) — Headscale Turnkey Onboarding & Self-Service Portal, Advanced Ring-0 eBPF Visualizations, and Offline ISO Packaging Hardening

### Highlights
- **Turnkey Headscale Mesh Onboarding, Magic Invite Links & User Self-Service Portal (`/vpn/mesh`, `/portal/vpn`, `/invite/[token]`)**:
  - **Magic Invite Links & Turnkey Onboarding**: Administrators can invite users with configurable expiration, device registration quotas, pre-assigned tags, and auto-registration flags. Generates single-use invite tokens with instant QR codes and direct links.
  - **Self-Service VPN Portal (`/portal/vpn`)**: Dedicated end-user interface (`MeshSelfServicePortal`) for non-root users to view active mesh nodes, generate authentication keys (reusable, ephemeral, pre-authenticated), register devices via interactive auth-key commands or machine registration keys, inspect WireGuard configs, and manage their credentials.
  - **Headscale Management Engine (`apps/eluvixd` & `apps/eluvixos-controller`)**:
    - Native `headscale` configuration reconciliation engine (`headscale_config.go`), automated SQLite/Postgres DB initialization, and secure server key management.
    - Endpoints for user lifecycle management (`/v1/vpn/mesh/people`, `/v1/vpn/mesh/invites/preview`, `/v1/vpn/mesh/invites/redeem`, `/v1/vpn/mesh/self/*`), machine tagging, routing advertisements, and session expiration tracking.
    - Full RBAC integration across OpenLDAP directory users, local accounts, and session revocation tracking.
- **Advanced Ring-0 eBPF Visualizations, Runtime Profiling & Dependency Topologies (`/reporting/ebpf`)**:
  - **Interactive XDP Packet Flow Sankey Diagram (`EbpfXdpPipelineVisualizer`)**: Real-time vector-based visualization of ingress packets traversing Ring-0 DMA RX rings, VLAN decapsulation, IPv4/IPv6 layer parsing, and final XDP verdicts (`PASS`, `DROP`, `TX`, `REDIRECT`), switchable between Cumulative Packets and Live PPS deltas.
  - **Kernel TCP State Machine Funnel & Traffic Heatmap Matrix (`EbpfSocketAndServiceVisualizer`)**: Funnel diagram detailing active TCP connections through kernel states (`LISTEN`, `SYN_SENT`, `ESTABLISHED`, `FIN_WAIT`, `TIME_WAIT`), paired with an interactive Source IP $\times$ Destination Port traffic matrix supporting 1-click fast-drop defensive rules.
  - **eBPF Execution Profiler & SoftIRQ/NAPI Pressure Heatmap (`EbpfRuntimeProfilerVisualizer`)**: 1-click toggle for `/proc/sys/kernel/bpf_stats_enabled` runtime metric collection, 3-tier execution budget icicle flame-strip, rolling top-program CPU timeline, and per-CPU SoftIRQ/NAPI core pressure heatmap parsing `/proc/net/softnet_stat`.
  - **BPF Kernel Dependency Graph & Verifier Complexity Scatter Plot (`EbpfKernelGraphVisualizer`)**: Force-directed topology connecting BPF links, programs, and maps with type filters, coupled with a Verifier Complexity vs. JIT execution latency scatter plot for instant kernel performance auditing.
  - **Raw Link Enumeration & Socket Telemetry (`apps/eluvixd`)**: Enumerates `bpf_link` objects via raw `BPF_LINK_GET_NEXT_ID` syscalls (`unix.SYS_BPF`), maps program-to-map associations, and collects `/proc/net/{tcp,udp,raw}*` socket exposure telemetry.
- **Appliance ISO Offline Packaging & Bootloader Cache Hardening**:
  - Fixed offline Debian installer chroot cache validation in `packaging/iso/build-iso.sh` by ensuring both `grub-pc` (BIOS) and `grub-efi-amd64` (UEFI) packages are reliably downloaded and cached into `config/includes.chroot/var/cache/apt/archives/`.
  - Resolved `shim-unsigned` and `shim-helpers-amd64-signed` package resolution issues on Ubuntu/Debian runner environments.

---

## `v0.13.0` (2026-11-21) — Btrfs + Snapper Root, Minimal Edition, Bundled-Binary Plugins, Expanded eBPF Visuals, Browser K9s & Deep-Dive Hardening

### Highlights
- **Btrfs + Snapper Root Boot Architecture (`installMode: "btrfs"`)**:
  - In-kernel Copy-on-Write alternative to ZFSBootMenu (`zbm`) without external DKMS modules, built across kernel config (`CONFIG_BTRFS_FS=y`, `CONFIG_BTRFS_FS_POSIX_ACL=y` in `packaging/kernel/fragments/03-storage-zfs.config`), Debian 13 & Alpine ISOs (`btrfs-progs`, `snapper`), `axonwall-console --install` TUI, unified `axonwall-install` (`[3] Btrfs + Snapper Root`, shifting `rolling` to `[4]`), Cloud-Init, and `.deb` packaging.
  - Provisions single-disk `compress=zstd:1,noatime,space_cache=v2` or automatic multi-disk native Btrfs RAID-1 (`-d raid1 -m raid1`), flat subvolume isolation (`@`, `@snapshots`, `@var_log`, and `@var_lib_axonwall` or optional `4096 MiB` LUKS2 `axon_data`), plus optional dedicated extra ZFS `tank` disks (`ZFS_EXTRA_DISKS`).
  - Introduces [`axonwall-btrfs-grub`](packaging/iso/config/includes.chroot/usr/local/bin/axonwall-btrfs-grub) (`sync`, `rollback <N>`, `create-snapshot`) to populate the GRUB2 `Axonwall Btrfs Snapshots (Snapper Rollback)` submenu (omitting `grubenv`/`save_env` to prevent sparse-file boot halts) and perform atomic `subvolid=5` flat-subvolume rollbacks.
  - Wired end-to-end across `axonwall-update --btrfs` (fail-closed pre/post Snapper pairs + GRUB sync), `axonwalld` (`/v1/system/btrfs`), Custom Kernel Studio pre-kernel snapshots, `axonwall-tui` (`Btrfs Snapper` tab), `axonwallctl`, and Web Console (`/system/updates`, `/system/power`).
- **Minimal Reduced-Attack-Surface Edition (`minimal`) & On-Demand Role/Plugin Provisioning**:
  - Added `minimal` as the fourth unified edition alongside `axonwall`, `vault`, and `k3s-storage` across GRUB2/ISOLINUX boot menus, TUI & shell installers, Debian d-i (`preseed-minimal.cfg`), Cloud-Init, `axonwall-update`, and dedicated `axonwall-minimal_*.deb` packages.
  - Ships with a stripped boot/management baseline (DHCP, DNS, NAS, and KVM/LXC disabled by default; optional packages purged on target; `/bin/bash` fallback for directory/SSSD when `zsh` is absent) and supports clean on-demand installation of Core Roles & Plugins via `/system/plugins`, `axonwallctl plugin`, and `/v1/system/plugins/action`.
- **Plugin Bundled Binaries & 23-Plugin Catalog (5 Core Roles + 18 Extension Plugins)**:
  - Extension and core plugins now declare SHA-256-verified bundled binary archives extracted fail-closed into isolated per-plugin `bin/` directories with automatic interactive-shell `PATH` snippets (`plugin_shell.go`).
  - Migrated `k3s` & `k9s` into `core-k3s` and `vim` & `neovim` into `cli-workstation`; added `cli-emacs` (bundled Debian Emacs), `cli-emacs-doom`, and `cli-emacs-spacemacs` sharing the Emacs runtime.
- **Expanded Ring-0 eBPF Visualizations & Live Kernel BPF Inventory (`/reporting/ebpf`, `/reporting/flows`, `/security/threat-harvester`)**:
  - Added 6 interactive telemetry visualizers (`EbpfDataplaneCharts`, `EbpfFlowTopologyMap`, `EbpfKernelInventoryPanel`, `EbpfCrossDutyVisualizer`, `EbpfSecurityVisualizer` + `ThreatSketchWaveform`, `FlowsLiveVisualStrip`) powered by `CollectKernelBpfInventory()` inside `/v1/ebpf/overview` (`bpfInventory`).
  - Visualizes live loaded kernel BPF programs (JIT/translated bytes, verified instructions, BTF, run count/time) and BPF maps (key/value/max entries, memlock, frozen flags), real-time XDP verdict rates, per-CPU core load, protocol/dual-stack/VLAN mix, top services, CIDR blocklist impact, per-source SYN rate meter, flow topology, ZFS ARC/ZIL & KVM `vnet`/`tap` cross-duty metrics, and Threat-LLM packet sketch waveforms.
- **Multi-Round Full-Stack Security, Correctness & Platform Modernization (Bug Hunt Rounds 3, 4 & v0.12.4 Deep-Dive + Next.js 16 Stack Rollup)**:
  - **Web Console & API**: DNS/IP/redirect SSRF guard (`ssrf-guard.ts`), CSRF `X-Forwarded-Host` + same-origin proof checks, `/api/auth/gateway` bypass fix, live `.password_changed` enforcement across admin/API routes, OIDC nonce/proxy integration fixes, immediate break-glass MFA reset, 8-field secret redaction, authenticated `GET /api/v1/state`, live ClickHouse Data Lake metrics, and honest daemon-down/unknown states replacing fabricated telemetry.
  - **Go Daemons, Controller, Satellite & Terraform**: NSS shell escalation guards, SSSD `allowed_shells`/`shell_fallback`, fail-closed bundled-binary SHA-256/symlink validation, HelmChart/Samba/LIO/MinIO/QEMU/LXC validators, MCP audit secret redaction & cross-process rate-limit locking, pure-Go Netlink `over`/wildcard `ifname`/chunked sets/delete in `axonwall-satellite`, HA edge reconnect & VIP preservation, and Terraform TLS/timeout/`jobId` propagation.
  - **Packaging, CI & Dependencies**: Next.js 16 (`--webpack`), TypeScript 7, Turbo, Go & Docker dependency rollups; safe POSIX `awk` symlink validation in `axonwall-update`; `core-k3s` preservation over `axon_data` mounts; pinned Alpine `3.21.8` SHA-256 base ISO; `nodejs (>= 20.0.0)` Trixie dependency fix; CI duplicate-script parity and artifact size limits.

---

## `v0.12.4` (2026-11-20) — Serial Console Parity, `nftables` 1.1+ Floor & Installer Parity

### Highlights
- Enabled 9600-baud serial console output with dual `gfxterm`/`serial` terminal input/output across GRUB configurations.
- Raised the `nftables (>= 1.1.0)` dependency floor for `vault` and `k3s-storage` editions and synchronized installer hardening across Debian and Alpine copies of `axonwall-install`.
- Completed Round-4 fail-closed updater/watchdog, controller `dist`, and daemon test hardening.

---

## `v0.12.3` (2026-11-19) — Browser K9s Live Explorer, Cluster Pulse/Topology & Node Roles/Taints Modal

### Highlights
- **Browser K9s Live Explorer (`/k3s/explorer`, `/v1/k3s/*` APIs & `/api/k3s/logs/stream`)**: Full browser-native K9s workbench (`K9sExplorerWorkbench`, `K3sInspectorDrawer`, `K3sPulseCharts`, `K3sTopologyMap`) with `:po`/`:svc`/`:ing`/`:pulse`/`:topo` command navigation, live SSE pod logs, interactive container `exec`, server dry-run YAML editing, admin Secret decoding, and default CLI `k9s` (`v0.51.0`).
- **Node Roles & Taints Modal (`/k3s/cluster` & `/v1/k3s/nodes/scheduling`)**: Merge-patch scheduling controls with one-click edge node tainting and role presets.
- **Identity & HA Hardening**: Authenticated SSSD read bind account (`cn=svc-sssd`), OpenLDAP DIT glue verification, and local node identity preservation during HA SQLite replica promotion to prevent split-brain.

---

## `v0.12.2` (2026-11-18) — Keepalived Sync-Group & ZFS Installer Topology Fixes

### Highlights
- Moved Keepalived `notify_master`, `notify_backup`, and `notify_fault` hooks into `vrrp_sync_group VG1` so multi-instance VRRP transitions fire synchronously without demoting active MASTER directory/NAS services.
- Hoisted `resolve_zfs_topology()` definition before its call site in Debian and Alpine `axonwall-install`.

---

## `v0.12.1` (2026-11-18) — Full-Stack Security & Correctness Audit

### Highlights
- Completed comprehensive `v0.12.0` full-stack hardening across `@eluvixos/lib`, `axonwalld`, `axonwall-satellite`, `axonwall-controller`, `axonwall-console`, Web Console, and packaging/CI pipelines.

---

## `v0.12.0` (2026-11-17) — Axonwall Blackbox Threat-LLM Harvester, Custom Hardened Linux 6.12 LTS Kernels & Unified Rebrand

### Highlights
- **Unified Brand Refresh & Plymouth Boot Splash**: Applied the brick-wall, shield, and crossed-axes rebrand across Web Console, GRUB, ZFSBootMenu, and Plymouth splash screens; added Vigilante base domain URL configuration and HelmChart validation support.
- **Axonwall Blackbox: Extreme eBPF Threat-LLM Harvester (`ebpf-threat-harvester`)**:
  - **Multi-Plane CO-RE eBPF Capture**: `tc_harvester_ingress` and `tc_harvester_egress` (attached via Linux 6.6+ TCX) capture first-16 signed packet size/microsecond IAT flow sketches, TCP `JA4T` options, TLS SNI, DNS label Shannon entropy, and triggered Tier-1 L7 slices (`4096 B` default), joined in-kernel by `socket_cookie` / `cgroup_id` / `pid` with `tp_harvester_exec` (`sched_process_exec`), `tp_harvester_memfd` (`sys_enter_memfd_create`), and guarded `uprobe_harvester_ssl_write` (`uprobe/SSL_write`).
  - **Two-Tier Adaptive Flight Recorder & Firehose Modes**: Configurable `adaptive`, `firehose`, and `honeypot_only` modes with canary dark-ports (`23, 2323, 3389, 4444, 5900, 6379, 9200, 27017`), `memfd`/DNS-entropy escalation, stratified benign negative sampling, and a ring-buffer backpressure circuit breaker.
  - **Strict Opt-In & Pre-Disk Privacy Guardrails**: Disabled by default (`defaultEnabled: false`), enforces mandatory pre-disk `ScrubThreatPayload` structural secret/token redaction before writing to `/var/lib/eluvixos/threat-corpus`, applies prefix-preserving AES-128 Crypto-PAn IPv4/IPv6 + HMAC-SHA256 hostname anonymization on export/ship, and hardcodes control-plane TLS uprobe exclusions (`axonwalld`, `sshd`, `eluvix`, `slapd`, `vault`, `minio`, `k3s`, `containerd`, `systemd`, `postgres`, plus `*` wildcard rejection).
  - **45s Multi-Oracle Correlator, Teacher-LLM Distiller & Dual-Track Dataset Lake**: Joins Gold oracles (dark-port hits, MCP `dnat_honeypot` leases, `lsm_guard` `-EPERM`) and Silver oracles (Suricata `eve.json`, XDP/Vigilante blocks, `memfd_create`, DNS entropy) with an OpenAI-compatible Teacher-LLM annotator, OpenZFS `zstd` + `refquota` spooling (preserving `Pinned` Gold episodes), `.tar.zst` exports (`manifest.json`, ChatML SFT/RLVR `train.jsonl` / `val.jsonl`, Apache Parquet 1.0 `features.parquet`), stdlib AWS SigV4 S3/Vault shipping, `/security/threat-harvester` 4-tab console UI, and `axonwallctl harvester <status|episodes|simulate|export|ship>`.
- **Universal & Hardware-Stripped Hardened Linux 6.12 LTS Kernel Pipeline (`packaging/kernel/`)**:
  - Seven composable Kconfig fragments (`00-universal-hardware-base.config` through `06-strip-desktop-bloat.config`, now including `CONFIG_NET_CLS_ACT`, `CONFIG_NET_SCH_INGRESS`, `CONFIG_UPROBE_EVENTS`, and `CONFIG_FTRACE_SYSCALLS` for TCX/Uprobe harvesting) plus `95-axonwall-kernel-hardening.sysctl.conf` delivering Debian-13-equivalent server/cloud hardware compatibility layered with KSPP memory/slab/stack hardening, `integrity`-mode Lockdown LSM, `BPF_LSM`, `MODULE_SIG` (`sha512`), rootless Kubernetes `USER_NS` + cgroups v2, `# CONFIG_TRIM_UNUSED_KSYMS is not set` + `KALLSYMS=y` (preserving OpenZFS DKMS symbols), `nftables` flowtables + WireGuard, and eBPF CO-RE BTF + `BPF_UNPRIV_DEFAULT_OFF`.
  - Strips desktop bloat (`SOUND`, `DRM`, `WIRELESS`, `WLAN`, `BT`, `MEDIA_SUPPORT`, `INFINIBAND`) and legacy attack surfaces (`KEXEC`, `HIBERNATION`, `DCCP`, `RDS`, `TIPC`) without desktop `linux-hardened` regressions.
  - Reproducible `./packaging/kernel/build-kernel.sh` supporting `--mode universal`, `--mode stripped` (`localmodconfig` + `--march` ISA tuning), and `--mode config-only`; stages offline kernel tooling into `/usr/share/eluvixos/kernel-builder/` on unified ISO builds.
- **Interactive Hardware Detection, 25-Check Audit & Custom Kernel Studio**:
  - **Shared Engine (`@eluvixos/lib/kernel`)**: Synthesizes deterministic fragments & sysctl drops, infers optimal `-march` (`x86-64-v2`/`v3`/`v4`/`native`), and scores live `/boot/config-*` / `/proc/config.gz` + runtime LSM/sysctl posture against **25 hardened checks** (including `ebpf-tcx-uprobe-harvester`).
  - **Daemon (`axonwalld`)**: `KernelStudioManager` (`/v1/system/kernel/studio`, `/v1/system/kernel/build`, `/v1/system/kernel/install`) inventories live CPU flags, IOMMU, UEFI Secure Boot, TPM 2.0, hardware watchdogs, PCIe/NIC/NVMe hardware, and `lsmod`, compiles `.deb` packages asynchronously, and stages installs safely via cloned **ZFSBootMenu Boot Environments** (`zbm` mode) or side-by-side `dpkg -i` + `update-grub` (`ab` / `rolling`).
  - **Web Console & CLI**: **System → Custom Kernel Studio** (`/system/kernel`), documentation guide (`/docs/custom-kernel`), and `axonwallctl kernel <detect|audit|config>` commands.

---

## `v0.11.71` (2026-11-15) — Arch Linux Parity & Zero-Config Rootless Dev Sandbox

### Highlights
- **Zero-Config Rootless Dev Sandbox (`.axonwall-dev/`)**: Workspace-local runtime state, daemon sockets, and tokens allow running and developing `axonwalld`, `axonwall`, and `axonwallctl` locally without root privileges or host `/etc/eluvixos` contamination.
- **Arch & Omarchy Linux Parity**: Added Arch distro detection, service unit aliases, `pacman` package upgrade support, `/proc/config.gz` live kernel configuration fallback in Kernel Studio, Debian-specific network writer guards on non-Debian runtimes, Cloud-Init symlink traversal protections, and CSRF/dev auth cookie hardening.

---

## `v0.11.70` (2026-11-13) — Installer OS/Disk Detection & Reinstall Safety Guards

### Highlights
- **Booted-System & Disk Reinstall Guards**: Automatically hides installer menu entries on already-installed booted systems, detects existing OS installations and OpenZFS pools across candidate target disks, and requires explicit operator confirmation before wiping existing appliance drives.

---

## `v0.11.69` (2026-11-13) — First-Boot Password Recovery & Cross-Edition Credential Guarantees

### Highlights
- **Unprovisioned Password Setter Fix**: Resolved console login glitch loops when booting without a preconfigured admin password and guaranteed deterministic default credential initialization across `axonwall`, `vault`, and `k3s-storage` first-boot workflows.

---

## `v0.11.68` (2026-11-13) — Triple-Edition Live/Install Bootloader Menus

### Highlights
- **Unified 3-Edition Bootloader Menus Across Debian 13 & Alpine ISOs**:
  - Updated Debian 13 (`axonwall-debian13-amd64.iso`) UEFI GRUB, BIOS ISOLINUX, and Alpine (`build-alpine-iso.sh`) UEFI GRUB / BIOS Syslinux menus so operators can boot directly into **Axonwall NGFW (`axonwall`)**, **Axonwall Vault S3 (`vault`, Debian only — the Alpine builder stages no SeaweedFS payload, R5-E-M1)**, or **Barebones K3s + Storage (`k3s-storage`)** from the initial boot screen as well as inside `axonwall-console --install`.
- **CI Preseed & Branding Verification**:
  - Enforced preseed package/service parity checks across both Vault and K3s-Storage Debian installer configs in `.github/workflows/build-iso.yml`.

### Official `v0.11.68` Artifacts & SHA-256 Checksums
| Artifact | Size | SHA-256 |
| :--- | :--- | :--- |
| `axonwall-debian13-amd64.iso` | `1.27 GiB (1,299.2 MB)` | `dda4648fc20ba148b530cc87f55ecfff16329681a1ffb8265304ccfcfb8aa83b` |
| `axonwall-edge-sku-vm-virtio.efi` | `7.1 MB` | `81795473dfafad59db093b5c8d2a20bc1bf8e327e7edb3c6b1bf3ef7205298c9` |
| `axonwall-edge-sku-vm-virtio-initramfs.cpio.gz` | `3.6 MB` | `cfe81c1cd175a41ecf2dbb4c156c702aa95508cf8d9121c39d69ce780c35d7ba` |
| `axonwall-debian13-amd64-cloud.qcow2` | `1.17 GiB (1,194.9 MB)` | `10c4ec26051bfe130afe13be4a4a2c644f364c3167e5e2643f14bf596b359415` |
| `axonwall_0.11.68_amd64.deb` | `142.3 MB` | `17c8040dabf10dd716447c09a0ecbc61b5d2b6b0a0339a8a73bd940a0e19cfe9` |

---

## `v0.11.66 – v0.11.67` (2026-11-11 – 2026-11-12) — Barebones K3s + Storage Profile (`k3s-storage`)

### Highlights
- **Dedicated Barebones K3s + OpenZFS/OpenEBS Host Profile (`packaging/k3s-storage/`)**:
  - New `k3s-storage` edition enables `core-k3s` and `core-nas` in headless host mode (`core-firewall=false`), strips NGFW/Suricata/Samba/NFS overhead, pre-stages OpenEBS ZFS-LocalPV (`zfs-operator.yaml`), and reconciles `k3s`/`k3s-agent` roles cleanly via `axonwall-k3s-firstboot`, `axonwall-k3s-verify`, and `axonwall-k3s-status`.
  - Integrated into the 5-step `axonwall-console --install` TUI wizard, Debian `preseed-k3s-storage*.cfg` manifests, Alpine OpenRC firstboot (`axonwall-firstboot-alpine`), Cloud-Init seed synthesis, and `@eluvixos/lib` K3s/VOW compilers.

---

## `v0.11.64 – v0.11.65` (2026-11-10 – 2026-11-11) — `BPF_TOKEN_CREATE`, Dual-Stack XDP, 25-Tool MCP & 9-Vendor Migration

### Highlights
- **Linux 6.9+ `BPF_TOKEN_CREATE` Unprivileged UserNS Delegation & 5-Hook CO-RE BPF-LSM Mediator**: Added `lsm/bpf_token_create` and `lsm/bpf_token_cmd` hooks plus `/run/eluvixos/bpffs-tokens/<profile>` mounts so rootless K3s (`hostUsers: false`) and unprivileged LXC containers can load verified XDP/TC/Socket eBPF while blocking `kprobe`/`tracepoint`/`lsm` kernel memory reads.
- **Dual-Stack IPv4/IPv6 + 802.1Q/802.1ad QinQ VLAN, LPM CIDR & TCP SYN-Flood XDP Engine**: Ring-0 `XDP_DROP` blocklists, per-source SYN-flood PPS rate limiting, and full `axonwallctl ebpf` CLI telemetry.
- **25-Tool MCP Security Server & 9-Vendor Unified Migration Studio**: Expanded `axonwall-mcp` to 16 capability scopes, 16 read-only resources, and 25 guardrailed tools; added Proxmox VE 8.x and TrueNAS SCALE non-destructive migration importers alongside pfSense, OPNsense, Cisco IOS/ASA/FTD, VyOS, MikroTik, `iptables`, and `firewalld`.
- **Coroot-Grade eBPF APM & Cross-Duty Telemetry (`coroot-ebpf-apm`)**: Zero-instrumentation L7 service maps, TLS uprobes, 99 Hz FlameGraphs, OpenZFS SPL kstat ARC/L2ARC/ZIL telemetry, KVM `vnet`/`tap` counters, and Etckeeper `/system/etckeeper` Git diff inspection.

---

## `v0.11.62` (2026-11-08) — CO-RE BPF-LSM Exploit Guard & Restricted Operator Shell

- Ring-0 `lsm/socket_bind` block against **Copy Fail (CVE-2026-31431)** `AF_ALG` crypto socket heap overflows, paired with `lsm/bpf` and `lsm/uring_sqpoll` inode-keyed enforcement.
- Introduced `axonwall-opshell` restricted operator shell and custom Operator-CA certificate preservation across upgrades and HA sync.

---

## `v0.11.58` (2026-11-05) — Cloud QCOW2 Slot-B Sync, K3s Workstation & OpenLDAP Federation

- First-boot background Slot-B sync on `axonwall-debian13-amd64-cloud.qcow2` for full A/B Dual-Root rollback parity in KVM/Proxmox/cloud VMs.
- Zero-touch OpenLDAP RBAC federation across K3s, Vigilant Octo Waffle (VOW), Vigilante SOC, Eluvix AI Router, and FreeRADIUS; bundled `kubectl` & `helm` v3 and `axonwallctl cloudinit export --iso`.

---

## `v0.11.52` (2026-10-31) — Pure ZFSBootMenu v3.1.0 UEFI & Boot Palettes

- Replaced GRUB-on-ZFS chains with direct UEFI **ZFSBootMenu (`v3.1.0`)** EFISTUB booting, mirrored ESP sync, `axonwallctl zbm` snapshot/clone/activate CLI, and five pre-boot tactical ANSI themes (`axonwall-zbm-theme`).

---

## `v0.11.42` (2026-10-25) — Unified Installer, LUKS2 + TPM 2.0 & MCP Tactical Leases

- Unified Standard NGFW & Vault S3 editions inside `axonwall-debian13-amd64.iso` with Smart NVMe/SSD/HDD tiering and **LUKS2 + TPM 2.0 (`PCR 0+2+7`)** auto-unlock.
- Guardrailed `axonwall-mcp` engine behind a disabled-by-default kill switch, blast-radius validators, and auto-expiring TTL leases in isolated `table inet axonwall_mcp`.

---

## `v0.11.32` (2026-10-20) — Super-Slim Edge UKI & Canonical Repository

- **7.1 MB Zero-Shell Edge NGFW (`.efi` UEFI UKI)**: Static Go PID 1 (`axonwall-satellite`) on Linux 6.12 LTS (`CONFIG_MODULES=n`), pure-Go Cloud-Init, Dual-Stack IPv6 (`IA_NA`/`IA_PD` + `RA`), and Active-Standby hardware watchdog HA.
- Unified repository, Go module paths, and OTA updater endpoints under `github.com/axonwall/axonwall`.
