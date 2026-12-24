# Axonwall Super-Slim Edge NGFW (`axonwall-edge` Single-File EFI UKI)

## 1. Overview
`packaging/edge-uki` builds a **Zero-Surface, Stateless Edge NGFW** designed to sit on the untrusted WAN perimeter while managed by a **Full Axonwall Host** running behind the firewall on the internal LAN.

> **Step-by-Step Proxmox Guide:** See [Proxmox Mini EFI Edge Guide](https://axonwall.com/docs/proxmox-mini-edge) for complete instructions on running the `sku-vm-virtio` Mini EFI VM at the WAN edge alongside an internal LAN-only Full Axonwall Hub VM on Proxmox VE.

Instead of shipping a traditional Linux distribution (Debian, Alpine, or OpenWrt) with shells, package managers, and thousands of loadable kernel modules, the Super-Slim Edge NGFW consists of:
1. **A Hardware-Specific Monolithic Linux Kernel (`CONFIG_MODULES=n`)**: Compiled specifically for the target hardware SKU with only the exact NIC, crypto, and netfilter drivers built-in.
2. **Our Static Go Binary as PID 1 (`/init`)**: Compiled with `CGO_ENABLED=0` and CPU microarchitecture optimizations (`GOAMD64=v3`), embedded directly inside the kernel via `CONFIG_INITRAMFS_SOURCE`.
3. **Single-File UEFI Unified Kernel Image (`BOOTX64.EFI`)**: Enabled via `CONFIG_EFI_STUB=y`, allowing the motherboard UEFI firmware to boot the signed `.efi` binary directly into RAM in **< 1.2 seconds** without GRUB or any writable disk filesystem.

---

## 2. Security & Performance Properties

- **Zero Shell / Zero LotL Surface**: No `/bin/sh`, `/bin/bash`, `busybox`, `sshd`, `curl`, `python`, or `libc.so` exists in the image.
- **Total LKM Rootkit Immunity (`CONFIG_MODULES=n`)**: Loadable kernel module support is compiled out of the kernel; `init_module` / `finit_module` syscalls do not exist.
- **Zero Storage Wear**: Runs 100% in RAM (`initramfs`). Conntrack flows (`/proc/net/nf_conntrack`) and `nftables` packet logs (`/dev/kmsg`) are harvested in memory and streamed over mTLS WebSockets (`EDGE_FLOW_BATCH`) to the internal Axonwall Hub.
- **Wire-Speed Fastpath (`CONFIG_NF_FLOW_TABLE_INET=y`)**: Established TCP/UDP connections are offloaded to the kernel/hardware flowtable, bypassing per-packet rule traversal.
- **Sub-Second Signed `kexec_file_load` Swaps (`CONFIG_KEXEC=n`, `CONFIG_KEXEC_FILE=y`, `CONFIG_KEXEC_SIG_FORCE=y`)**: Legacy unsigned `kexec_load(2)` stays permanently disabled, while signature-enforced `kexec_file_load(2)` lets `axonwall-satellite` jump directly from old kernel to new signed UKI via Hub command (`KEXEC_UPDATE` / `POST /api/v1/fleet/kexec`) without waiting for BIOS/UEFI POST.

---

## 3. Manufacturing Hardware SKU Profiles

| Profile | Target Hardware | Built-in NIC Drivers | Compiler Tuning |
| :--- | :--- | :--- | :--- |
| **`sku-vm-virtio` *(Default)*** | **KVM / QEMU / Proxmox / Cloud Virtual Edge** | **`virtio_net`, `virtio_pci` only (zero physical NIC/storage drivers)** | **`-march=x86-64`, `GOAMD64=v1`** |
| `sku-x86-intel-n100-i226` | Intel Alder Lake-N (N100/N305) Desktop/1U Branch Appliance | `igc` (2.5GbE i225/i226), `igb`, `e1000e` | `-march=x86-64-v3 -mtune=alderlake`, `GOAMD64=v3` |
| `sku-x86-enterprise-10g-25g` | 1U/2U Xeon / EPYC Rack NGFW | `ixgbe` (10G), `i40e` (25/40G), `ice` (100G), `mlx5_core` | `-march=x86-64-v3`, `GOAMD64=v3` |
| `sku-arm64-router` | ARM64 SoC Edge Gateway (MT7988A / Armada) | `mt7530_dsa`, `mtk_eth_soc`, `mvpp2` | `-mcpu=cortex-a73+crypto`, `GOARCH=arm64` |

---

## 4. Building & Booting an Edge NGFW UKI

```bash
# 1. Build the default minimalist Virtualization SKU (sku-vm-virtio) initramfs + kernel config (< 5 seconds):
./packaging/edge-uki/build-edge-uki.sh

# 2. Full UEFI Unified Kernel Image (.efi) compilation with Linux 6.12 LTS (and optional kexec signing key):
./packaging/edge-uki/build-edge-uki.sh \
  --sku sku-vm-virtio \
  --mode full-uki \
  --kexec-sign-cert /etc/axonwall/certs/uki-sign.pem \
  --kexec-sign-key /etc/axonwall/certs/uki-sign.key \
  --hub wss://10.0.0.2:2966/ws/satellite \
  --cmdline "axonwall.id=edge-vm-01 axonwall.token=ztp_axon_... axonwall.wan=eth0:dhcp axonwall.lan=eth1:10.0.0.1/24"
```

### UKI signing status (audit L-18, 2026-12-14)

Shipped UKIs are **unsigned by default**: `build-edge-uki.sh` only
PE-signs the UKI (`sbsign`) when `--kexec-sign-key` / `--kexec-sign-cert`
are passed, and CI (`.github/workflows/build-iso.yml`) passes them only
when the `AXONWALL_UKI_SIGNING_KEY` / `AXONWALL_UKI_SIGNING_CERT`
secrets are provisioned. No signing key is provisioned in this repo and
none is invented here.

Consequences of an unsigned UKI:

- **Secure Boot rejects it.** Do not enable Secure Boot enforcement for
  an unsigned build.
- **kexec signature enforcement has no key for it.** The satellite's
  `kexec_file_load` path verifies the release signature over the UKI
  bytes (`.efi.sha256` / `signatureBase64`) instead — that is the
  authentication layer for unsigned UKIs, not Secure Boot.

To ship signed UKIs, provision a Secure Boot/kexec keypair offline,
store the private key as the `AXONWALL_UKI_SIGNING_KEY` CI secret and
the certificate as `AXONWALL_UKI_SIGNING_CERT`, and enroll the
certificate in the target firmware / satellite trust store.

---

## 5. Autonomous Zero-Touch Deployment via Cloud-Init (Zero Python / Zero Shell)

The static Go PID 1 binary (`/init`, see [`cloudinit.go`](../../apps/axonwall-satellite/engine/cloudinit.go)) includes a native, pure-Go Cloud-Init engine so the standard release `axonwall-edge-sku-vm-virtio.efi` image can be deployed autonomously across any cloud or hypervisor without recompiling or modifying kernel command-line parameters:

### Supported Cloud-Init Datasources
1. **NoCloud (`cidata`) & ConfigDrive (`config-2`) Block/CD-ROM Seeds**:
   - Automatically scans `/sys/class/block` (`/dev/vd*`, `/dev/sr*`, `/dev/sd*`), mounts `iso9660` or `vfat` read-only (`MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`), ingests `user-data`, `meta-data`, and `network-config` (or `/openstack/latest/*`), and unmounts immediately.
2. **QEMU `fw_cfg` Sysfs**:
   - Reads `/sys/firmware/qemu_fw_cfg/by_name/opt/cloud-init/user-data/raw` (or `opt/org.axonwall/user-data/raw`).
3. **Cloud IMDS HTTP Metadata (`http://169.254.169.254`)**:
   - If no static boot interfaces are specified, PID 1 automatically discovers the primary NIC (`eth0`), acquires a DHCPv4 lease via the pure-Go RFC 2131 client, and probes:
     - **OpenStack / Hetzner / DigitalOcean**: `/openstack/latest/user_data`, `meta_data.json`, `network_data.json`
     - **AWS EC2 (IMDSv2 & IMDSv1)**: `/latest/api/token` + `/latest/user-data` & `/latest/meta-data/*`
     - **Google Cloud Platform (GCP)**: `/computeMetadata/v1/instance/attributes/user-data`
     - **Microsoft Azure**: `/metadata/instance/compute/userData`

### Example `#cloud-config` (`user-data`)
```yaml
#cloud-config
hostname: edge-fw-nyc-01
axonwall:
  hub: wss://10.0.0.2:2966/ws/satellite
  id: edge-fw-nyc-01
  token: ztp_axon_9f8e7d6c5b4a...
  sku: sku-vm-virtio
  ca_cert: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
  interfaces:
    - name: wan
      device: eth0
      address: dhcp
    - name: lan
      device: eth1
      address: 10.10.0.1/24
  routes:
    - destination: 10.20.0.0/16
      gateway: 10.10.0.254
      device: eth1
```
Standard Cloud-Init `network-config` (both Version 1 `config: - type: physical` used by Proxmox VE / OpenStack and Version 2 Netplan `ethernets:`) and `write_files:` (including `encoding: b64`) are also parsed natively in Go.

---

## 6. Opt-In Edge UKI Plugins (`ebpf-threat-harvester`)

Default slim Edge UKIs embed zero extra harvester code or ring buffers. To opt in to Ring-0 telemetry streaming on a Zero-Shell UKI (Sensor-on-UKI → Storage/Correlation-on-Host), pass `--with-plugin ebpf-threat-harvester` (or include `"ebpf-threat-harvester"` in `--recipe-json` `pluginIds`):

```bash
./packaging/edge-uki/build-edge-uki.sh \
  --sku sku-vm-virtio \
  --mode full-uki \
  --with-plugin ebpf-threat-harvester
```

When enabled:
- Merges `profiles/features/threat-harvester.config` (`CONFIG_NET_CLS_ACT=y`, `CONFIG_NET_SCHED=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y`, `CONFIG_DEBUG_INFO_BTF=y`).
- Compiles `apps/axonwall-satellite` with `CGO_ENABLED=0` and `-tags threat_harvester`.
- Records `"ebpf-threat-harvester"` in `/etc/axonwall/uki-manifest.json`.
- Buffers events in a bounded drop-oldest RAM ring (`4096` events default; zero JSONL/Parquet writes on the UKI) and streams `HARVESTER_EVENTS` batches over the existing `:2966` mTLS WebSocket to the pairing host's `axonwalld` engine.
- Gracefully degrades on slim UKIs built without the plugin (`harvesterSupported: false` in `/api/v1/fleet/subordinate/diagnose` without affecting `nftActive`, `nftConfirmed`, or `healthy`).

---

## 7. Axonwall Proper vs. Ecosystem OS (Standalone Architecture)

**Axonwall Proper** is the self-contained pure-Go dataplane binary (`apps/axonwall-satellite`, compiled with `CGO_ENABLED=0`) embedded as PID 1 (`/init`) inside the Zero-Shell UEFI UKI. It requires **zero Node.js, Python, shell, or loadable kernel modules**.

The **Ecosystem OS** (Next.js web console, Ink TUI, `axonwallctl`, `axonwall-controller`, `axonwalld`) acts as a **compliant configurator** interacting with Axonwall Proper through the versioned **Axonwall UKI API v1** (either over an inbound TLS 1.3 HTTPS listener or tunneled across the outbound mTLS Hub WebSocket). **Axonwall Studio** (`/fleet/uki-builder` + `/system/kernel`) builds custom UKIs and drives the live API.

---

## 8. Embedding Custom Static Binaries, Config Files & Companion Services

You can embed your own Go, Rust, or static C binaries alongside `/init` in any custom UKI. Zero-shell security invariants still apply:

- Binaries **must** be statically linked (`PT_INTERP` rejected unless `--allow-dynamic-libs` is passed).
- Destinations **must** reside under `/usr/bin/` or `/usr/libexec/axonwall/`.
- Config files **must** reside under `/etc/` or `/usr/share/`.
- Shells (`sh`, `bash`, `ash`, `dash`, `zsh`, `busybox`) are unconditionally forbidden.

### Compile & Verify a Custom Go Binary
```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ./my-metrics ./cmd/my-metrics
readelf -l ./my-metrics | grep INTERP || echo "OK: fully static ELF"
```

### Quick CLI Bundling
```bash
./packaging/edge-uki/build-edge-uki.sh \
  --sku sku-vm-virtio \
  --mode full-uki \
  --include-bin ./my-metrics:/usr/bin/my-metrics \
  --include-file ./my-metrics.json:/etc/my-metrics/config.json:0644
```

### Full `--recipe-json` with Supervised Companion Daemons
Save `custom-recipe.json`:
```json
{
  "name": "axonwall-edge-custom",
  "skuProfile": "sku-vm-virtio",
  "features": ["watchdog-hw", "nic-intel-all"],
  "pluginIds": ["ebpf-threat-harvester"],
  "binaries": [
    {
      "name": "my-metrics",
      "hostPath": "/var/lib/axonwall/edge-uki/uploads/my-metrics",
      "destPath": "/usr/bin/my-metrics"
    }
  ],
  "files": [
    {
      "destPath": "/etc/my-metrics/config.json",
      "content": "{\"listen\":\"127.0.0.1:9100\"}\n",
      "mode": "0644"
    }
  ],
  "services": [
    {
      "id": "my-metrics",
      "binary": "/usr/bin/my-metrics",
      "args": ["--config", "/etc/my-metrics/config.json"],
      "restart": "on-failure",
      "autoStart": true
    }
  ]
}
```
Build with:
```bash
./packaging/edge-uki/build-edge-uki.sh --mode full-uki --recipe-json ./custom-recipe.json
```
Everything bundled is recorded in `/etc/axonwall/uki-manifest.json` and supervised directly by PID 1 (`CompanionSupervisor`) without `/bin/sh`.

---

## 9. Standalone Boot & Dual-Mode UKI mTLS REST API v1

### Standalone Boot (No Hub Required)
```text
axonwall.hub=standalone axonwall.api=10.0.0.1:8443 axonwall.wan=eth0:dhcp axonwall.lan=eth1:10.0.0.1/24
```
Wildcard bindings (`0.0.0.0`, `::`, `:8443`) are refused unless `-api-allow-any` is explicitly passed. Authenticate via mTLS client certificate (`-api-ca /etc/axonwall/certs/ca.crt`) or constant-time Bearer token (`-api-token` / `AXONWALL_API_TOKEN` / `/etc/axonwall/api.token`).

### Key Endpoints (`/openapi.json` serves full OpenAPI 3.1.0)
| Method & Path | Purpose |
| :--- | :--- |
| `GET /openapi.json` | Full OpenAPI 3.1.0 specification |
| `GET /api/v1/status` | Node identity, dataplane, HA, harvester, metrics & companion states |
| `GET /api/v1/manifest` | Embedded `/etc/axonwall/uki-manifest.json` (SKU, binaries, SHA-256, services) |
| `POST /api/v1/config/compile` | Dry-run validate & compile `UkiDesiredConfig` natively in Go to `nftables` |
| `PUT /api/v1/config` | Apply declarative config with optional `confirmTimeoutSec` deadman rollback |
| `POST /api/v1/config/confirm` | Confirm pending config and disarm rollback timer |
| `POST /api/v1/config/rollback` | Immediately revert `nftables` to last-known-good |
| `GET / POST /api/v1/companions` | Inspect live companion status or enable/disable embedded static daemons |
| `PUT /api/v1/interfaces`, `PUT /api/v1/routes` | Direct netlink interface and route reconciliation |
| `PUT /api/v1/wireguard`, `PUT /api/v1/vrrp` | Generic Netlink WireGuard & VRRP configuration |
| `POST /api/v1/firewall/block`, `unblock` | TTL-bounded IP/CIDR/MAC blocking |
| `GET / PUT /api/v1/harvester`, `POST /drain` | Opt-in threat harvester control & batch drain |
| `GET /api/v1/diagnostics`, `POST /api/v1/repair` | Kernel diagnostics & deterministic self-repair |
| `POST /api/v1/kexec`, `POST /api/v1/slot/commit` | Signed `kexec_file_load` swap & A/B ESP slot commit |

### Quick `curl` & `axonwallctl uki` Examples
```bash
# Dry-run compile declarative firewall + DNAT directly on standalone UKI
curl -sk -X POST -H "Authorization: Bearer $AXONWALL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"wanInterface":"eth0","lanInterface":"eth1","portForwards":[{"proto":"tcp","wanPort":443,"targetIp":"10.0.0.10","targetPort":443,"comment":"web"}]}' \
  https://10.0.0.1:8443/api/v1/config/compile

# Toggle an embedded custom companion daemon
curl -sk -X POST -H "Authorization: Bearer $AXONWALL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"enable":["my-metrics"]}' \
  https://10.0.0.1:8443/api/v1/companions

# Use Ecosystem OS CLI in direct or Hub-tunneled mode
axonwallctl uki status --url https://10.0.0.1:8443 --token "$AXONWALL_API_TOKEN"
axonwallctl uki companions --satellite zeus
axonwallctl uki apply --satellite zeus --file ./uki-config.json
```
