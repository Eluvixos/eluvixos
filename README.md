<div align="center">

# 🛡️ EluvixOS

### The Sovereign Linux Next-Generation Firewall, OpenZFS NAS, Hypervisor & Autonomous AI SecOps Platform

*Reimagining perimeter & infrastructure security: from legacy FreeBSD `pf` & PHP to **Linux 6.12+ LTS `nftables`**, **Hardened KSPP Universal & Hardware-Locked Kernels**, **Zero-Shell UEFI UKIs (Axonwall)**, **Post-Quantum Dual-KEM & Hardened WAN Mesh Invites**, **CO-RE BPF-LSM & Blackbox Threat-LLM Harvesting**, **Edge-to-Central NetFlow/Prometheus/VictoriaLogs Offload**, **OpenZFS**, **Btrfs + Snapper**, **K3s**, **KVM/LXC**, and **Guardrailed MCP AI**.*

[![Release](https://img.shields.io/github/v/release/Eluvixos/eluvixos?sort=semver&label=Release&color=10b981)](https://github.com/Eluvixos/eluvixos/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--2.0--or--later-blue.svg)](LICENSE)
[![Kernel](https://img.shields.io/badge/Kernel-Linux_6.12+_LTS-orange.svg)](https://www.kernel.org/)
[![Engine](https://img.shields.io/badge/Firewall-nftables_1.1+%20%26%20eBPF%2FXDP-red.svg)](https://netfilter.org/projects/nftables/)
[![Frontend](https://img.shields.io/badge/Console-Next.js_16_React_19-black.svg)](https://nextjs.org/)
[![Control Plane](https://img.shields.io/badge/Daemon-Go_1.26+%20%26%20TypeScript-00ADD8.svg)](https://golang.org/)
[![Appliance](https://img.shields.io/badge/Appliance-Debian_13_Trixie_%7C_ZFSBootMenu_&_Btrfs+Snapper-A80030.svg)](https://www.debian.org/)

[Website](https://eluvix.com) • [Blog](https://blog.eluvix.com) • [Documentation (26 Guides)](https://eluvix.com/docs) • [Releases & Checksums](https://eluvix.com/releases) • [Release Notes](RELEASE_NOTES.md) • [2-Host HA Setup Guide](https://eluvix.com/docs/high-availability) • [Proxmox Mini EFI Edge Guide](https://eluvix.com/docs/proxmox-mini-edge) • [Vault Operator Guide](https://eluvix.com/docs/vault-operator-guide) • [Terraform Provider](apps/terraform-provider-axonwall/README.md) • [Business Plan](business-plan.md)

</div>

---

## ⚡ Why EluvixOS?

For more than two decades, open-source firewalls relied on FreeBSD (`m0n0wall`, `pfSense®`, `OPNsense®`) and server-rendered PHP scripts. In modern 10G/25G/100G, cloud-native, and AI-assisted environments, that legacy stack creates severe bottlenecks: single-core `pf` state-table contention, multi-year NIC/Wi-Fi 7 driver lag, instant-lockout applies, and zero native container or hypervisor coexistence.

**EluvixOS** is the full sovereign appliance OS that replaces that legacy stack from the kernel up—unifying **5 modular Core Roles** and **64 first-party Extension Plugins** (69 plugins total, with SHA-256-verified bundled binary archives and on-demand provisioning) over a strictly validated, declarative **14-file YAML control plane** (`/etc/eluvixos/*.yaml`) with Junos-style **Commit-Confirm** automatic rollback. (**Axonwall** is the Zero-Shell UEFI UKI and pure-Go dataplane binary that powers Edge NGFW nodes and the Ring-0 firewall engine.)

> **Lean Router/NGFW Core Architecture (`v0.16.1+`):** Fresh standard `eluvixos` installations start lean with **only `core-firewall` enabled by default** (`nftables`, Kea DHCPv4/v6, Unbound DNS+RPZ, WireGuard, ACME, QoS, GeoIP, Aliases, static/multi-WAN routing, local POSIX users, health/flow/insight reporting, basic diagnostics, backups, updates, and the Plugin Store), while `minimal` starts zero-role (`core-firewall` disabled, local break-glass/POSIX auth only). Every advanced NGFW/routing/VPN/directory/HA/observability/AI module installs on demand individually or via **5 Curated Starter Packs** (`enterprise-ngfw`, `remote-access-vpn`, `operator-diagnostics`, `ai-observability`, `enterprise-identity`) or an **Air-Gapped Offline Plugin Cache** (`scripts/build-plugins-bundle.sh`)—while existing `v0.15.x` upgrades automatically preserve active features.

```
                   ┌──────────────────────────────────────────────────────────────────┐
                   │   Web Console (:2966) • Neovim TUI • Ink TUI • Terraform • MCP   │
                   └────────────────────────────────┬─────────────────────────────────┘
                                                    │ Declarative /etc/eluvixos/*.yaml (Zod + Linter)
                                                    ▼
                   ┌──────────────────────────────────────────────────────────────────┐
                   │         axonwall-controller (TS) + axonwalld (Go Ring-0)         │
                   │   Commit-Confirm Rollback • Etckeeper Git • OpenLDAP + OIDC SSO  │
                   └──────────┬─────────────────────┼─────────────────────┬───────────┘
                              ▼                     ▼                     ▼
               ┌────────────────────────┐ ┌────────────────────┐ ┌────────────────────────┐
               │ Networking & Ring-0    │ │ Converged Compute  │ │ Sovereign AI & SecOps  │
               │ • Atomic nftables      │ │ • OpenZFS NAS/Vault│ │ • Eluvix AI Router/DLP │
               │ • XDP Flow & DDoS Drop │ │ • K3s + OpenEBS HA │ │ • Guardrailed MCP AI   │
               │ • CO-RE BPF-LSM Guard  │ │ • KVM/QEMU + LXC   │ │ • Vigilante 12-Mod SOC │
               │ • Rosenpass PQ-KEM VPN │ │ • Edge UEFI UKI    │ │ • Coroot eBPF APM      │
               └────────────────────────┘ └────────────────────┘ └────────────────────────┘
```

---

## 🧩 Five Modular Core Roles & 69 Built-In Plugins

Run EluvixOS as a lean perimeter router/firewall (`core-firewall` only), deploy a **Minimal Zero-Role Control Plane** (`minimal`, no preinstalled OpenLDAP/SSSD or firewall role until enabled), run a dedicated **Vault** or **K3s-Storage** appliance, or activate additional roles & plugins on demand:

| Core Role ID | Default | Capabilities |
| :--- | :--- | :--- |
| **`core-firewall`** | **Enabled** (`axonwall`) / Opt-in (`minimal`) | Stateful `table inet axonwall` firewall, Dual-Stack IPv4/IPv6 + `802.1Q`/`802.1ad` QinQ VLAN, SNAT/DNAT/Hairpin/1:1 BINAT/NPTv6, Multi-WAN SD-WAN health prober, CAKE/FQ-CoDel QoS, Kea DHCPv4/v6 IA_PD + `radvd` SLAAC, Unbound DNS/RPZ sinkhole, GeoIP, Aliases, ACME, WireGuard VPN, local POSIX user administration, health/flows/insight reporting |
| **`core-nas`** | Opt-in | OpenZFS Stripe/Mirror/RAIDZ1-3/dRAID pools with Special NVMe VDEVs, SLOG/L2ARC/hot-spares, Checkpoints & NVMe TRIM, `/proc/spl/kstat/zfs` ARC/L2ARC/ZIL SPL kstat telemetry, Native AES-256-GCM encrypted datasets & ZVOLs, Samba SMB3 + VSS shadow copies + Time Machine mDNS + WSDD2, NFSv4, iSCSI targets, S.M.A.R.T. tests, `rclone` Cloud Sync, SeaweedFS S3 WORM Vault, and incremental HA `zfs send/recv` |
| **`core-k3s`** | Opt-in | Embedded single-node or 2-node HA K3s Kubernetes with selectable **Cilium eBPF CNI (`kubeProxyReplacement` + Hubble)** or WireGuard Flannel mesh (`k3s`/`k9s` downloaded on demand outside `k3s-storage`), **Browser K9s Live Explorer (`/k3s/explorer`)** with Capacity Rings, live Pulse charts, Node Bin-Packing heatmap & barycenter SVG Topology Map, **HA Quorum, OpenEBS Storage & Workloads visualizers**, **Node Roles & Taints Modal (`/k3s/cluster`)**, Embedded Etcd local & S3 snapshots/restore, Linux 6.9+ `UserNamespacesSupport` (`hostUsers: false`) + `BPF_TOKEN` Pod/DaemonSet profiles, OpenEBS ZFS-LocalPV & replicated Mayastor NVMe-oF storage |
| **`core-virt`** | Opt-in | Type-1 KVM/QEMU hypervisor (OVMF UEFI, Secure Boot, `swtpm` TPM 2.0, VirtioFS ZFS directory shares, CPU pinning/NUMA/Hugepages, ZFS zero-copy linked clones, QMP + ZFS live migration, canonical Libvirt Domain XML compiler, per-VM `nftables` security groups, HTML5 `noVNC` console), unprivileged LXC containers with Linux 6.9+ `BPF_TOKEN` delegation, PCIe VFIO & SR-IOV passthrough, VXLAN SDN, Hosted Virtual Edge UKI, and ZFS/S3/PBS backups |
| **`core-vigilante`** | Opt-in | Autonomous Cyber Defense & SOAR (`vigilante-soc` on K3s): 12 modular security stacks (VigilSOC, OpenSearch, Wazuh, Falco, Zeek, BloodHound, OpenVAS, kCTF, etc.), priority `-10` kernel nftables SOAR auto-containment, ransomware entropy freeze, honeytoken deception mesh, Merkle-chained ZFS forensic vault, and 78-tool Vigilante MCP |

### Opt-In Extension Plugins (64) & Curated Starter Packs (5)
- **All 64 Built-In Extensions Default to Opt-In (`defaultEnabled: false`):**
  - **Perimeter NGFW, Routing & VPN Extensions:** `suricata-ids`, `crowdsec-bouncer`, `fail2ban` (`/security/fail2ban`, `nftables`/`iptables` ban policies + extensible plugin jails), `frr-routing` (BGP/OSPF/BFD), `openvpn` (`ovpn-dco`), `ipsec-strongswan` (IKEv2), `rosenpass` (Post-Quantum KEM), `headscale`, `tailscale`, `captive-portal`, `tls-decryption`, `identity-aware-proxy`, `haproxy`, `bgp-looking-glass`, `caching-proxy`, `reverse-proxy-waf`, `netboot-pxe`, `decknexus`, `mail-gateway` (Postfix + Rspamd edge gateway: submission/SASL, DKIM, relayhost — no mailboxes), `dns-authority` (BIND9 authoritative-only + Kea D2 DDNS; Unbound stays the client-facing resolver).
  - **Identity, Audit, HA, Kernel & Operator Extensions:** `directory-ldap` (OpenLDAP + SSSD + syncrepl HA), `freeipa` (enterprise identity tier: FreeIPA directory/Kerberos/DNS/Dogtag CA strictly as a Helm chart in k3s super mode — 3-node definition, 2-node explicitly degraded; runtime spike-gated until hardware verification), `quick-certs` (mkcert lab/internal quick certs — name-unconstrained root, no revocation, not a production CA), `enterprise-mail` (mailbox-stack scaffold behind the mail-gateway edge; engine spike-gated, nothing deployable yet), `enterprise-sso` (OIDC/Entra/Okta/Google), `high-availability` (Keepalived + `conntrackd`), `etckeeper-audit`, `custom-kernel-studio`, `packet-diagnostics` (`tcpdump` + Packet Tracer), `cli-workstation` (Zsh, Oh My Zsh, Starship, Tmux, Byobu, `axonwall-config`), `fclones` (SHA-256-verified static `musl` duplicate file finder & deduplicator), `web-terminal`, `firewall-importer`, `docs-portal` (~1.1 MB offline docs bundle; falls back online to `eluvix.com/docs`), `nut-ups`, `freeradius`, `snmp`, `cli-emacs`, `cli-emacs-doom`, `cli-emacs-spacemacs`, `cli-diagnostics-nastymap`.
  - **AI, eBPF Observability, Fabric & SecOps Extensions:** `ai-copilot` (`/ai`), `mcp-ai-control` (`/system/mcp` + `axonwall-mcp`), `fleet-controller` (`/fleet` + ZTP satellites), `coroot-ebpf-apm` (`/reporting/ebpf`), `netflow-collector` (`/reporting/netflow`), `gatus-ntfy` (`/reporting/alerting` + Matrix/ntfy push), `alert-stack` (Alertmanager + vmalert + K8s Event Watcher), `glitchtip` (Sentry-compatible error tracker), `lxc`, `virt-manager`, `libvirt`, `qemu-guest-agent` (`qemu-ga`, `fsfreeze` quiescing & hypervisor IP reporting for Proxmox VE/KVM/libvirt guests), `topology-studio` (`/topology`), `ebpf-threat-harvester` (`/security/threat-harvester`), `host-malware-rootkit` (`/security/rootkit-hunter` + CO-RE BPF-LSM), `smartmontools` (`/system/smart` S.M.A.R.T. disk health monitor & self-test runner), `netbox`, `librenms`, `eluvix`, `vigilant-octo-waffle`, `ntopng`.
- **5 Curated Starter Packs (`/system/plugins` & `axonwallctl plugin pack list | install <pack-id>`):** `enterprise-ngfw`, `remote-access-vpn`, `operator-diagnostics`, `ai-observability`, `enterprise-identity` (`freeipa` + `dns-authority`).
- **SHA-256 Bundled Binary Supply Chain & Packaging Diet:** Base `.deb` and ISO images exclude optional plugin daemons, scanners, CLI tools, OpenLDAP/SSSD, and non-`k3s-storage` `k3s`/`k9s` binaries; every plugin installs on demand with OS package hooks and SHA-256 archive verification.

---

## 🔒 Signature Security & Engineering Highlights

- **Eluvix Permafrost (`vault` Edition) Glass Console (`:8443`), Retention Ratchet & Fleet Attestation:** Zero-privilege pure-Go HTTPS console (`axonwall-vault-ui.service`, `User=axonwall-vault`, empty `CapabilityBoundingSet`, zero S3/PBS admin secrets) serving turnkey Day-0 client bootstrap snippets and one-way Day-0 sealing, paired with the monotonic WORM retention ratchet (`axonwall-vault-ratchet` + `.path` queue enforcing upward-only `1–3650d` `COMPLIANCE` retention across S3 Object Lock and embedded PBS), dual-plane subnet firewall (`axonwall-vault-firewall` separating `:22`/`:8443` from `:8333`/`:8007` with dual-stack empty-set closure), periodic status snapshots (`axonwall-vault-status.timer`), and pinned-TLS SHA-256 Fleet Central attestation across `/fleet` and `/compute/backups`.
- **Sovereign Runtime & Supply-Chain Provenance:** Standardized on **Node.js 24 LTS (`24.24.0`)** via `https://apt.eluvix.com` (`node:sqlite` native control-plane runtime), precompiled signed Linux 6.12 LTS kernels & VirtIO UKIs at `https://kernel.axonwall.com`, and commit-signed **Tri-BOM** artifacts (`bom-attestation.yml`: CycloneDX 1.6 & SPDX 2.3 SBOM, AI-BOM, and NIST PQC Crypto-BOM with keyless Sigstore Cosign OIDC attestation).

- **Enterprise NetFlow / IPFIX / sFlow Collector & Analytics Studio (`netflow-collector`, `/reporting/netflow`, `/etc/eluvixos/netflow.yaml`):** Multi-protocol collector supporting NetFlow v5/v9, IPFIX (RFC 7011 over UDP, TCP & TLS 1.3 mTLS), and sFlow v5 with Linux `SO_REUSEPORT` multi-worker scaling, dual-stack IPv4/IPv6 eBPF self-exporter (Templates 256 & 257 with `NETLINK_SOCK_DIAG` kernel TCP RTT & retransmit NPM telemetry), UDP fan-out replicator with optional raw-socket source-IP spoofing (`CAP_NET_RAW`), pure-Go MaxMind `.mmdb` GeoIP/ASN + automated HTTPS updater, live FRR BGP RIB LPM AS-Path, live K3s Pod/Service & conntrack NAT/CGNAT (IEs 225–228) enrichment, persisted 1m/5m/1h Zstd rollups + parameterized ClickHouse FQL→SQL pushdown, 95th/99th-percentile capacity reports (CSV/Markdown/JSON + scheduled snapshots), 168-slot (7d×24h) EWMA/Z-score & first-seen pair baselines, multi-host Fleet Federation across `topology.peers`, Prometheus `/api/v1/netflow/metrics`, and an interactive FQL Studio with brush-zoom, bidirectional session stitching, heatmaps, offline world geo map, and 1-click pivots to XDP Drop, Packet Capture, Firewall Alias, and Topology Studio.
- **Edge-to-Central-Analytics Telemetry Offload & K3s Analytics Stack (`/reporting/observability`, `/reporting/logs`, `deploy/k8s/helm/axonwall-analytics/`):** Unified `observability.offload` (`system.yaml`) and decoupled `netflow.mode` (`collector`/`exporter`/`both`, `netflow.yaml`) keep edge routers lean while streaming snappy Prometheus Remote-Write metrics, VictoriaLogs NDJSON/gzip logs (native `NETLINK_NETFILTER` NFLOG rate-limited listener, `journald`, Suricata EVE, CrowdSec, Kea DHCP, opt-in Unbound), and IPFIX Enterprise PEN `62999` Options Templates (`258`/`259`) through a bounded RAM ring buffer + opt-in zstd disk spool. Paired with scrypt-hashed **Scoped Service Tokens (`axw_svc_*`)**, unprivileged `axonwalld --mode=collector`, opt-in `remoteEdgeMitigation` with `protectedCidrs`, and a turnkey K3s `axonwall-analytics` Helm chart (`homelab`/`standard`/`enterprise` profiles on `axonwall-zfs-local`).
- **Hardened WAN Headscale Invite Access & Optional Stateful `nftables` Port Knocking (`headscale.wanInvite`, `/vpn/mesh`, `/invite/[token]`):** Safely onboard remote Mesh VPN users from public WAN via a dedicated SNI/Host-pinned HAProxy path allowlist (`fe_headscale_wan_invite`, `http-request silent-drop` keeping `/login`, `/lobby`, `/vpn`, `/admin`, and `/metrics` off WAN), an auto-closing `headscale_wan_window_ports` `nftables` set reconciled by `HeadscaleWanGateManager` (zero open ports at rest once invites expire/redeem/revoke), optional kernel UDP/TCP stateful port knocking, optional scrypt-hashed 6-digit out-of-band PINs with 5-attempt lockout, and single-page post-redeem QR + `tailscale up` setup.
- **NetBox v4 DCIM/IPAM, LibreNMS Discovery & Interactive Multi-DC Topology Studio (`netbox`, `librenms`, `topology-studio`, `/topology`, `/etc/eluvixos/topology.yaml`):** K3s-native NetBox v4 (with embedded same-origin `/netbox/` UI inside `/services/netbox`, `Authorization: Token` proxy passthrough, local ClusterIP `Host` header override, `ldaps://` pod rewrite, and hierarchical `LDAPGroupQuery` RBAC) + LibreNMS Triad (`ReadWriteMany` `axonwall-zfs-rwx` PVC with `ReadWriteOnce` fallback on non-RWX storage classes and fast startup skipping redundant `vendor/` `chown`), OpenLDAP SSO (`svc-netbox`/`svc-librenms`), idempotent inventory/alert sync, and `@xyflow/react` multi-host/WAN/K3s/cable fabric topology studio with Bi-Directional Multi-DC NetBox Stitching (`dcZone` containers, `pull-all` auto-sync, border Edge UKI auto-detection, single-DC zoom/isolate drill-down), zoom-decoupled LOD (`Auto`/`Compact`/`Standard`/`Detailed`, `D`), Focus Spotlight (`1-Hop`/`2-Hop`, `F`), stack presets & granular `View` controls, persisted view preferences & saved bookmarks (*NOC Wallboard*, *Kaus K3s Debug*, *WAN & VPN Paths*), real-time kernel `rxBps`/`txBps` animated traffic flows (`Live`/`All`/`Off`, `T`) with bidirectional packets, `Health`/`Heatmap`/`Protocol` color modes (`H`), inline 60-sample RX/TX sparklines & NetFlow Top Talkers, Failure-Simulation ("Pull the Cable", `X`) with BFS blast-radius & HA backup detection, expandable K3s namespace grouping (`G`), live Inter-DC TCP RTT latency & rolling packet-loss badges, strict Green/Yellow/Red health probes, WAN-excluded `lldpd`, and phased transactional apply.

- **Btrfs + Snapper Root (`installMode: "btrfs"`):** In-kernel Copy-on-Write alternative to ZFSBootMenu without external DKMS modules—featuring single-disk `compress=zstd:1` or native multi-disk Btrfs RAID-1 (`-d raid1 -m raid1`), flat subvolume isolation (`@`, `@snapshots`, `@var_log`, `@var_lib_axonwall` or LUKS2 `axon_data`), pre/post Snapper update & Kernel Studio pairs (`axonwall-update --btrfs`), bootable GRUB2 `EluvixOS Btrfs Snapshots` rollback submenu, and atomic rollback via `axonwall-btrfs-grub`, Web UI, `/v1/system/btrfs`, and `axonwall-tui`.
- **Quad-Edition Unified ISO (`axonwall`, `minimal`, `vault`, & `k3s-storage`):** Select **Standard NGFW**, **Minimal Reduced Attack Surface** (bare-minimum boot/management surface with on-demand role/plugin installation via `/system/plugins`), **Immutable S3 Vault** (Debian ISO only; Alpine ISO builds are currently stopped — `BUILD_ALPINE_ISO: 'false'` in CI, builder code retained in `packaging/alpine/`), or **Barebones K3s + OpenZFS/OpenEBS Storage Host** directly from the Debian 13 UEFI/BIOS bootloader menus (all four editions) or the 5-step `axonwall-console --install` wizard.
- **Expanded Ring-0 eBPF Visualizations & Live Kernel BPF Inventory (`/reporting/ebpf`, `/reporting/flows`, `/v1/ebpf/overview`):** Six live telemetry visualizers (`EbpfDataplaneCharts`, `EbpfFlowTopologyMap`, `EbpfKernelInventoryPanel`, `EbpfCrossDutyVisualizer`, `EbpfSecurityVisualizer` + `ThreatSketchWaveform`, `FlowsLiveVisualStrip`) rendering real-time XDP verdict rates, per-CPU core load, dual-stack/VLAN mix, CIDR blocklist impact, SYN rate meter, loaded kernel BPF programs & maps, and ZFS/KVM cross-duty metrics.
- **Browser K9s Live Explorer, Telemetry Visualizations & Node Scheduling (`/k3s/explorer`, `/k3s/cluster`, `/k3s/storage`, `/k3s/workloads`, `/k3s/vow`):** Browser-native K9s resource inspector, `K3sCapacityRings`, live Cluster Pulse charts, Top Pod Resource Consumers scatter, Event Reasons histogram, barycenter 5-column SVG Traffic Topology + Node Bin-Packing chassis heatmap, HA Etcd Quorum & OpenEBS PVC→Pod→Node visualizers, live SSE log streaming, container `exec`, YAML dry-run, and interactive Node Roles & Taints Modal (`/v1/k3s/nodes/scheduling`).

- **EluvixOS Blackbox: Extreme eBPF Threat-LLM Harvester (`/security/threat-harvester` & `axonwallctl harvester`):** Strictly opt-in (`defaultEnabled: false`) Ring-0 flight recorder correlating `tc_harvester_ingress`/`egress` (TCX flow sketches, `JA4T`, DNS entropy, Tier-1 L7 slices) with `sched_process_exec`, `sys_enter_memfd_create`, and guarded `uprobe/SSL_write`. Enforces mandatory pre-disk DLP secret/PII scrubbing, prefix-preserving AES-128 Crypto-PAn IPv4/IPv6 + HMAC hostname anonymization, hardcoded control-plane TLS uprobe exclusions, 45s Gold/Silver oracle correlation, Teacher-LLM reasoning distillation, OpenZFS `zstd` spooling, Dual-Track `.tar.zst` (`train.jsonl`/`val.jsonl` + Apache Parquet 1.0 `features.parquet`) export, and AWS SigV4 S3/Vault lake shipping.
- **Universal & Hardware-Stripped Hardened Linux 6.12 LTS Kernels (`/system/kernel` & `axonwallctl kernel`):** Reproducible 7-fragment KSPP kernel pipeline (`packaging/kernel/`) tuned specifically for `k3s` rootless `USER_NS` + cgroups v2, OpenZFS DKMS symbol preservation (`CONFIG_TRIM_UNUSED_KSYMS=n`), `nftables` flowtable fastpath, and eBPF CO-RE BTF with `integrity` Lockdown LSM—plus an interactive **Custom Kernel Studio** (`/system/kernel`) that audits live host hardware (via `/boot/config-*` or `/proc/config.gz`) against 25 checks, compiles minimal `localmodconfig` kernels, and stages installs safely via ZFS Boot Environments or side-by-side GRUB entries.
- **Arch Linux Parity & Zero-Config Rootless Dev Sandbox (`.axonwall-dev/`):** Native Arch/Omarchy Linux distro detection, service aliases, `pacman` upgrades, and isolated workspace-local `.axonwall-dev/` daemon/UI execution alongside the Debian 13 bare-metal installer featuring booted-OS hiding (Alpine ISO builds are currently stopped) and existing-disk reinstall guards.
- **Super-Slim Zero-Shell Edge NGFW (`.efi` UEFI UKI):** 7.1 MB single-file Unified Kernel Image running static `axonwall-satellite` directly as **PID 1 (`/init`)** on Linux 6.12 LTS with **zero `/bin/sh`, zero coreutils, zero SSHD**, and `CONFIG_MODULES=n`.
- **5-Hook CO-RE BPF-LSM Guard & Linux 6.9+ `BPF_TOKEN_CREATE` Mediator:** Five kernel LSM hooks (`lsm/socket_bind`, `lsm/bpf`, `lsm/uring_sqpoll`, `lsm/bpf_token_create`, `lsm/bpf_token_cmd`) keyed by unspoofable `(s_dev, i_ino)` kernel inodes block **Copy Fail (CVE-2026-31431)** `AF_ALG` heap overflows, unauthorized `BPF_PROG_LOAD`, and `io_uring` `SQPOLL` syscall-less implants ("Ghost in the Ring"), while delegating verified networking eBPF (`XDP`, `SCHED_CLS`, `CGROUP_SKB`) to unprivileged UserNS containers and blocking Ring-0 `bpf_probe_read_kernel()` tracing types (`kprobe`, `tracepoint`, `lsm`).
- **Guardrailed 29-Tool MCP Security AI Server (`axonwall-mcp`):** **Disabled by default** behind a master kill-switch; enforces SHA-256 `axw_mcp_*` bearer keys, mTLS cert pinning, **16 granular capability scopes, 18 read-only MCP resources, and 29 guardrailed MCP tools** across Firewall, Central Observability (`metrics`/`logs`/`historical flows`/opt-in edge mitigation), Ring-0 eBPF & `BPF_TOKEN_CREATE`, KVM/Libvirt/LXC, K3s Etcd, OpenZFS NAS, and 9-Vendor Migration—backed by dual TS+Go blast-radius & anti-lockout guards, isolated TTL-bounded tactical leases (`table inet axonwall_mcp`), mandatory Commit-Confirm on DesiredState proposals, and a SHA-256 hash-chained audit trail (`mcp-audit.jsonl`).
- **Unbrickable Boot Architectures:** Choose at install time between **ZFSBootMenu (`v3.1.0`) Root-on-ZFS** (`axonwallctl zbm` snapshot/clone/activate + 5 boot palettes), **Btrfs + Snapper Root** (`axonwall-btrfs-grub` pre/post snapshots + GRUB2 snapshot rollback submenu + native Btrfs RAID-1), **Dual-Root A/B Slots** (`axon_root_a` / `axon_root_b` with hardware watchdog fallback), or **Rolling Single-Root**, with optional **LUKS2 + TPM 2.0 (`PCR 0+2+7`)** auto-unlock.
- **6-Plane 2-Host High Availability:** Synchronizes Keepalived VRRP VIPs, `conntrackd` FTFW state, mTLS ECDSA P-256 DesiredState & Kea DHCP leases, OpenLDAP multi-provider `syncrepl` (`ldaps:636`) + hot SQLite snapshots, incremental ZFS `send/recv`, and 2-node K3s + OpenEBS replicated volumes.
- **Unified Identity & Audit — two tiers:** Lightweight tier is embedded OpenLDAP (`slapd` + `sssd`) with automatic plugin service-account provisioning; enterprise tier is **FreeIPA strictly as a Helm chart in k3s** (`identity.backend: openldap | freeipa`, super mode defined as 3-node, 2-node explicitly degraded, operator-optional integrated DNS/Dogtag CA, migration in v1 with freeze/cutover/rollback — runtime and `migrate-ds` execution spike-gated until hardware/lab proof). Naming is permanent: real subdomain or `home.arpa`, never `.local` for new identity. **No lightweight Kerberos** (Kerberos is FreeIPA-only; NFS `sec=krb5` is super-mode-only) and **no VOIP** in this program. RADIUS is EAP-TTLS/PAP + EAP-TLS bind-as-user; **MS-CHAPv2 is deliberately not configured**. Plus hardened `axonwall-opshell`, Enterprise OIDC/Entra/Okta/Google SSO, GitOps bundle revisions, and **Etckeeper** `/etc` Git history. Full reference: [`docs/capability-program.md`](docs/capability-program.md).
- **9-Vendor Unified Appliance Migration Studio:** Deterministic import, rule-shadowing mathematical analysis, subnet collision detection, and non-destructive multi-appliance merge from **pfSense XML**, **OPNsense XML**, **Proxmox VE 8.x**, **TrueNAS SCALE**, **Cisco IOS/ASA/FTD**, **VyOS**, **MikroTik RouterOS**, **`iptables-save`**, and **`firewalld`**.

---

## 🗂️ Declarative Configuration (`/etc/eluvixos/*.yaml`)

Every subsystem compiles deterministically from 14 human-readable, Git-friendly YAML files (editable via the Web Console, `axonwall-config` 4-pane Neovim IDE, `axonwall-tui`, or `terraform-provider-axonwall`):

| File | Managed Top-Level Keys |
| :--- | :--- |
| `system.yaml` | `version`, `capabilities`, `system`, `identity`, `mcp`, `plugins`, `ai`, `eluvix`, `observability`, `snmp`, `ups`, `acme` |
| `interfaces.yaml` | `interfaces`, `vlans`, `bridges`, `bonds`, `virtualIps`, `vrfs` |
| `firewall.yaml` | `aliases`, `rules`, `nat`, `trafficShaper` |
| `routing.yaml` | `gateways`, `gatewayGroups`, `routes`, `frr` |
| `services.yaml` | `dhcp`, `dns`, `captivePortal`, `haproxy`, `freeradius`, `netbox`, `librenms` |
| `vpn.yaml` | `wireguard`, `rosenpass`, `ipsec`, `openvpn`, `headscale` |
| `security.yaml` | `suricata`, `crowdsec`, `geoip`, `zeroTrust`, `sso`, `tlsDecryption`, `hostDefense`, `threatHarvester` |
| `ha.yaml` | `ha`, `fleet` |
| `storage.yaml` | `nas` (pools, datasets, snapshots, SMB, NFS, iSCSI, S3) |
| `k3s.yaml` | `k3s`, `vow` |
| `virt.yaml` | `virt`, `hostedEdge` |
| `vigilante.yaml` | `vigilante` |
| `topology.yaml` | `topology` (fabric nodes, Multi-DC NetBox `dcZones`, inter-DC links, physical/VLAN links, `lldpd`, health probes & peer federation) |
| `netflow.yaml` | `netflow` (listeners, eBPF self-exporter, replicator, enrichment, rollups, ClickHouse, alerts, baselines, reports) |

---

## 📦 Monorepo Structure

```text
eluvixos/
├── apps/
│   ├── eluvixos/                     # Next.js 16 + React 19 Web Console & OpenAPI v3.1 gateway (:2966)
│   ├── eluvixos-controller/          # TypeScript control plane, eluvixctl, eluvix-tui (Ink), & eluvix-mcp
│   ├── eluvixd/                      # Privileged Go 1.26 daemon, eBPF/XDP/BPF-LSM, HA mTLS, ZFS, K3s, KVM/LXC, OpenLDAP
│   ├── eluvixos-console/             # Physical/serial console menu & 5-step BubbleTea bare-metal/Vault installer
│   └── terraform-provider-axonwall/  # Official Terraform / OpenTofu provider (DesiredState & Cloud-Init)
├── packages/
│   ├── eluvixos_lib/                 # Universal TS schemas (Zod), nftables/service compilers, 7x importers, linter
│   ├── nastymap/                     # Interactive Nmap XML topology, GeoIP world map & scan diff engine (v1.0.2)
│   └── vigilante_lib/                # Vigilante Cyber Defense charts, SOAR playbooks, & 78-tool SOC MCP server
├── packaging/
│   ├── iso/                          # Debian 13 Trixie live-build unified NGFW, Vault & K3s-Storage ISO + ZBM pipeline
│   ├── kernel/                       # Universal KSPP + k3s + ZFS + nftables + eBPF kernel pipeline & localmodconfig builder
│   ├── k3s-storage/                  # Barebones K3s + OpenZFS/OpenEBS storage host profile & CSI manifests
│   ├── cloud-image/                  # Cloud-Init QCOW2 image builder with Slot-B first-boot sync
│   ├── alpine/                       # Lightweight musl/OpenRC Alpine ISO builder (builds currently stopped: BUILD_ALPINE_ISO=false)
│   ├── vault/                        # EluvixOS Vault Edition immutable SeaweedFS S3 Object-Lock appliance
│   └── debian/                       # Standalone eluvixos_<ver>_amd64.deb packager (consumes pinned Axonwall UKI & satellite artifacts from axonwall/axonwall)
├── scripts/                          # Release, bundle & CI helpers (release-tagger.sh, build-docs-bundle.sh, build-plugins-bundle.sh, ci-preflight.sh, update-kubeconfig.sh)
├── deploy/                           # Docker Compose, multi-arch images, and K3s Helm charts (axonwall & axonwall-analytics)
├── docs/                             # Capability program reference + FreeIPA/HA runbooks, audit closeout; operational guides live at https://eluvix.com/docs
├── RELEASE_NOTES.md                  # Full changelog & SHA-256 build artifact release notes
├── eluvix.com/                       # Public website, releases portal, 26-guide docs & interactive demo
├── LICENSE                           # GNU General Public License v2.0 (GPL-2.0-or-later)
└── TRADEMARKS.md                     # EluvixOS & Axonwall trademark & branding guidelines
```

---

## 🛠️ Installation & Quickstart (latest release)

Download links below always resolve to the newest tagged release: the ISO, cloud image, and Edge UKI asset names are unversioned, so they use GitHub's `releases/latest/download/` pattern (the `.deb` file names carry the version and are resolved from the latest tag). Continuous `main` builds are published separately as the `rolling-latest` pre-release.

### Option 1: Bare-Metal / VM Unified UEFI ISO (`axonwall`, `minimal`, `vault`, or `k3s-storage` Edition)

```bash
wget https://github.com/Eluvixos/eluvixos/releases/latest/download/axonwall-debian13-amd64.iso
wget https://github.com/Eluvixos/eluvixos/releases/latest/download/axonwall-debian13-amd64.iso.sha256
sha256sum -c axonwall-debian13-amd64.iso.sha256

# Flash to USB drive:
sudo dd if=axonwall-debian13-amd64.iso of=/dev/sdX bs=4M status=progress conv=fsync
```

1. Boot UEFI media and choose **EluvixOS NGFW** (`axonwall`), **Minimal Reduced Attack Surface** (`minimal`), **EluvixOS Vault S3** (`vault`), or **Barebones K3s + Storage** (`k3s-storage`)—using **Express 1-Click Install** or the **5-Step Custom Wizard** (`ZFSBootMenu`, `Btrfs + Snapper`, `Dual-Root A/B`, or `Rolling`, optional `LUKS2 + TPM 2.0`, plus `[P]` Curated Starter Packs).
2. Connect to the LAN interface and open the TLS Web Console:
   - **URL:** `https://192.168.1.1:2966`
   - **Default Credentials:** `admin` / `axonwall` (prompted to rotate on first login)
   - **CLI TUIs:** `axonwall-config` (Neovim 4-pane IDE), `axonwall-tui` (live terminal dashboard + `Plugins` / `[p]` Starter Packs + `Btrfs Snapper`), `axonwallctl status`, `axonwallctl plugin pack list`, `axonwallctl plugin cache-status`, `axonwallctl kernel audit`, `axonwallctl ebpf overview`, `axonwallctl netflow status`, `axonwallctl netflow report --range 7d`, `axonwallctl netflow fleet-query`, `axonwallctl kubeconfig --vip`

### Option 2: Cloud QCOW2 Image, Edge UEFI UKI, or `.deb` Packages

- **KVM / Proxmox Cloud Image:** [`axonwall-debian13-amd64-cloud.qcow2`](https://github.com/Eluvixos/eluvixos/releases/latest/download/axonwall-debian13-amd64-cloud.qcow2)
- **Zero-Shell Edge NGFW UKI:** [`axonwall-edge-sku-vm-virtio.efi`](https://github.com/Eluvixos/eluvixos/releases/latest/download/axonwall-edge-sku-vm-virtio.efi)
- **Debian 12/13 & Ubuntu 24.04 Packages:** (`.deb` asset names embed the version, so resolve the latest tag first)
  ```bash
  VERSION="$(curl -fsSL https://api.github.com/repos/Eluvixos/eluvixos/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -1)"
  wget "https://github.com/Eluvixos/eluvixos/releases/download/v${VERSION}/axonwall_${VERSION}_amd64.deb"
  sudo apt-get update && sudo apt-get install -y "./axonwall_${VERSION}_amd64.deb"
  # Edition packages also published per release:
  #   axonwall-minimal_${VERSION}_amd64.deb | axonwall-vault_${VERSION}_amd64.deb | axonwall-k3s-storage_${VERSION}_amd64.deb
  ```

### Option 3: Local Developer Setup

```bash
git clone --recurse-submodules https://github.com/Eluvixos/eluvixos.git
cd eluvixos
pnpm install
pnpm test
pnpm dev
```

---

## 📄 License & Trademarks

- **Source Code:** Licensed under the [GNU General Public License v2.0 or later (`GPL-2.0-or-later`)](LICENSE). No Contributor License Agreement (CLA) required.
- **Trademarks:** **EluvixOS**, **Axonwall**, logos, and brand assets are governed by our [Trademark Policy](TRADEMARKS.md).
