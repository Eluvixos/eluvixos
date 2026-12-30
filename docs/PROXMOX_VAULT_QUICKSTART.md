# Eluvix Permafrost (`eluvixos-vault`) — Proxmox VE 8/9 Quickstart

This quickstart walks through deploying **Eluvix Permafrost** (EluvixOS Vault Edition, Spec `007-vault-proxmox-backup`) as an immutable backup target for **Proxmox VE 8 and 9** using:

- **Zero-privilege Permafrost Glass Console (`:8443`)** (`axonwall-vault-ui.service`) with Day-0 bootstrap snippets, one-way Day-0 sealing, and SHA-256 Fleet Central attestation.
- **Embedded Proxmox Backup Server (PBS) listener (`:8007`)** with a least-privilege append-only API token (`pve-writer@pbs!ingest`).
- **Dual-bucket SeaweedFS S3 (`:8333`)** isolating the COMPLIANCE Object-Lock WORM bucket (`backups`) from the unversioned GC-compatible PBS chunk bucket (`pbs-chunks`).
- **Daily ZFS WORM snapshot holds** (`axonwall-vault-zfs-hold.timer`, tag `eluvixos_worm`).
- **Monotonic WORM retention ratchet** (`axonwall-vault-ratchet`) and **dual-plane subnet isolation firewall** (`axonwall-vault-firewall`).

---

## 1. Deploy the `eluvixos-vault` Appliance

1. Boot the Debian 13 ISO (`vault` edition) on the target storage host (recommended: dedicated NVMe/HDD pool `vaultdata`).
2. Complete installation. On first boot, `axonwall-vault-firstboot.service` brings up the Vault network rules (`packaging/vault/nftables.conf`), `seaweedfs.service`, and `axonwall-vault-provision.service`.
3. Verify the node posture:

```bash
axonwall-vault-status
```

---

## 2. Provision Dual-Bucket S3 (`:8333`) & Verify Isolation

Provision the WORM bucket (`backups`) alongside an isolated unversioned PBS S3 bucket (`pbs-chunks`):

```bash
axonwall-vault-provision --pbs-bucket pbs-chunks
axonwall-vault-provision --verify
```

Confirm that:
- `backups` has **Object Lock (`COMPLIANCE 30d`)** enabled and refuses both writer and admin `DeleteObjectVersion` calls (`403`).
- `pbs-chunks` is **unversioned** (GC-compatible) and **cannot** access `backups` (cross-bucket access refused with `403`).
- Collision between `--pbs-bucket` and `VAULT_BUCKET` fails closed with exit code `2`.

---

## 3. Configure Embedded PBS (`:8007`) & Append-Only Token

Run the embedded PBS provisioner on the Vault host:

```bash
axonwall-vault-pbs --enable
axonwall-vault-pbs --verify
```

This creates:
- ZFS dataset `vaultdata/pbs` and PBS datastore `vault`.
- TLS certificate synced to `/etc/proxmox-backup/proxy.{pem,key}`.
- Least-privilege user `pve-writer@pbs` and append-only token `pve-writer@pbs!ingest` (`Datastore.Backup` only — **no** prune/delete).
- Client credential file `/etc/eluvixos/vault-pbs-client.env` (`0600`) — never paste the token secret into logs or chat.
- Firewall rule opening TCP `8007` in `inet vault_filter pbs_ports`.

Fetch the server's TLS SHA-256 fingerprint for pinning on Proxmox VE:

```bash
axonwall-vault-status | grep 'sha256 fpr'
```

---

## 4. Enable Daily ZFS WORM Snapshot Holds

Enable the systemd timer that snapshots `vaultdata` recursively and applies `zfs hold -r eluvixos_worm`:

```bash
systemctl enable --now axonwall-vault-zfs-hold.timer
systemctl status axonwall-vault-zfs-hold.timer
```

Run a one-shot verification:

```bash
systemctl start axonwall-vault-zfs-hold.service
zfs list -t snapshot -o name,creation,used vaultdata
```

---

## 5. Attach the Vault to Proxmox VE 8 / 9

On each Proxmox VE node, use `packaging/vault/pve-client-bootstrap.sh` (defaults to `--dry-run`, never prints secret tokens to stdout):

```bash
# 1. Preview the pvesm command safely (default --dry-run)
./packaging/vault/pve-client-bootstrap.sh \
  --storage eluvix-vault \
  --server <VAULT_IP_OR_FQDN> \
  --datastore vault \
  --username 'pve-writer@pbs!ingest' \
  --fingerprint '<SHA256_FINGERPRINT>' \
  --token-file /root/.config/eluvix-vault-token

# 2. Apply idempotently once verified
./packaging/vault/pve-client-bootstrap.sh \
  --apply \
  --storage eluvix-vault \
  --server <VAULT_IP_OR_FQDN> \
  --datastore vault \
  --username 'pve-writer@pbs!ingest' \
  --fingerprint '<SHA256_FINGERPRINT>' \
  --token-file /root/.config/eluvix-vault-token
```

Alternatively, add the storage directly via `pvesm` (reading the token from a `0600` file):

```bash
pvesm add pbs eluvix-vault \
  --server <VAULT_IP_OR_FQDN> \
  --port 8007 \
  --datastore vault \
  --username 'pve-writer@pbs!ingest' \
  --fingerprint '<SHA256_FINGERPRINT>' \
  --password "$(cat /root/.config/eluvix-vault-token)"
```

---

## 6. Verify Backup & Restore

1. Run a test backup of a small CT/VM:
   ```bash
   vzdump <VMID> --storage eluvix-vault --mode snapshot
   ```
2. List backups visible in the datastore:
   ```bash
   pvesm list eluvix-vault
   ```
3. Perform a non-destructive test restore to a temporary VMID and verify boot:
   ```bash
   qmrestore eluvix-vault:backup/<BACKUP_ID> <TEMP_VMID> --storage local-zfs
   ```
4. Confirm on the Vault host that `axonwall-vault-status` shows all three planes (`s3 endpoint`, `pbs s3 bucket`, `pbs (:8007)`) healthy.

---

## 7. Permafrost Glass Console (`:8443`), Day-0 Sealing & Plane Isolation

1. Open `https://<VAULT_IP>:8443` (`axonwall-vault-ui.service`) from your management network to copy turnkey Proxmox VE, TrueNAS, PBS 4.2+, Kopia/Restic, and Fleet Central snippets.
2. Once backup clients are attached, click **Seal Day-0** (`POST /api/v1/vault/seal-day0`) to permanently clear temporary bootstrap credentials from the Glass Console.
3. Isolate management (`:22`, `:8443`) from backup ingest (`:8333`, `:8007`) VLANs in `/etc/eluvixos/vault.env`:
   ```bash
   VAULT_MGMT_SUBNETS="10.80.10.0/24"
   VAULT_INGEST_SUBNETS="10.80.20.0/24"
   axonwall-vault-firewall --apply
   axonwall-vault-firewall --status
   ```
4. Raise `COMPLIANCE` retention monotonically (never downward):
   ```bash
   axonwall-vault-ratchet --days 90
   ```
5. Register the Vault in **EluvixOS Fleet Central** (`/fleet` or `/compute/backups` → **Immutable Vaults**) using `https://<VAULT_IP>:8443`, the leaf TLS SHA-256 fingerprint, and the read-only `attestToken`.
