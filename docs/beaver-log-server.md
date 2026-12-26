# Beaver Log Server

Beaver eats logs. It is the centralized log destination for an EluvixOS
network: syslog consumption (rsyslog or syslog-ng, TLS-first) into
Grafana Loki alongside monitoring, with an immutable S3 archive
(object lock) as the final destination.

## Variant preset, not a lock-in

Beaver ships two ways, same capability:

1. **Installer variant** — choose **Beaver** in the installer edition
   selector (or `AXONWALL_FLAVOR=beaver` ISO, `edition: beaver`
   cloud-init, `axonwall_edition=beaver` cmdline). The full EluvixOS
   stack installs and the `beaver-log-server` starter pack is seeded.
   Hostname defaults to `axonwall-beaver`.
2. **Mix-and-match plugins** — on any full EluvixOS host, enable the
   `beaver-log-server` starter pack, or the plugins individually:
   `beaver-log-ingest` (host daemon, no k3s needed) and `beaver-loki`
   (Loki in k3s + archive posture). A home network can run ingest-only;
   an SLA network runs the whole pack.

## Profiles: home vs SLA

`beaver.profile` changes defaults/posture, never capability:

| | `home` (default) | `sla` |
|---|---|---|
| Ingest | TLS 6514 + TCP 514, UDP optional | TLS required, UDP forbidden |
| Loki storage | filesystem or S3 | S3 archive required |
| Archive | optional | required, object lock on |
| Retention | Loki 90d default | archive retention ≥ Loki retention |

The SLA fences are fail-closed in DesiredState validation: a declared
SLA intent cannot silently degrade to home defaults.

## DesiredState

```yaml
beaver:
  enabled: true
  profile: sla
  ingest:
    engine: rsyslog        # or syslog-ng
    tlsEnabled: true
    tlsPort: 6514
    tcpEnabled: true
    udpEnabled: false
    requireClientCert: true
    allowedSources: ["10.11.5.0/24"]
  loki:
    enabled: true
    hostname: logs.axonwall.local
    storage: s3
    retentionDays: 90
  archive:
    enabled: true
    endpoint: https://s3.example.com
    bucket: beaver-logs
    objectLockEnabled: true
    objectLockMode: compliance
    retentionDays: 365
    credentialsSecretName: beaver-s3-credentials
```

S3 credentials live in the named k8s secret
(`BEAVER_S3_ACCESS_KEY` / `BEAVER_S3_SECRET_KEY`), never in
DesiredState. The compiler emits the archive posture document
(bucket, object-lock mode/retention, deny-delete bucket policy) to
`/etc/eluvixos/managed/beaver_archive_policy.json` for the
provisioner; creating the bucket with object lock enabled is a
provisioning step (object lock must be set at bucket creation).

## Data path

```
senders ──TLS 6514 / TCP 514──▶ rsyslog (host)
                                  ├─▶ /var/log/eluvixos-beaver/<host>/<date>.log
                                  └─▶ Loki push API (disk-assisted queue)
                                        └─▶ S3 chunks + immutable archive
```

The per-host local archive is written even if Loki is down; the
forwarding queue is disk-assisted and resumes indefinitely.

## Why Loki, not OpenSearch

OpenSearch is heavy for an appliance. Loki is label-indexed and
S3-native: chunks are immutable objects, which matches the Vault
object-lock model. Full-text SIEM search remains a vigilante concern;
Beaver is the durable destination feeding it.

## Identity isolation (vault lockdown)

Most machines allow group-authorized users via the central LDAP
replicated across HA masters. A Beaver (like any vault) can instead
be identity-isolated — very few org people able to log in:

```yaml
identity:
  isolation:
    mode: separate            # central | separate | none | single
    separateDomain: vault.example.com
    allowedGroups: [vault-keepers]   # vault-local groups only
    breakGlassUsers: [josh]          # local POSIX, never synced
```

- `central` (default): central LDAP, `allowedGroups` names the
  authorized central groups (empty = legacy unrestricted).
- `separate`: the vault runs its own LDAP under `separateDomain`
  (must differ from the central domain), `allowedGroups` required.
- `none`: no LDAP participation at all — local break-glass users
  only; directory plugins/backend are fenced off.
- `single`: single-node unified — one LDAP on this node serves
  everything, vaults included. Fully supported; no HA masters, and
  identity stays host-local if the node later joins a cluster.

Validation is fail-closed, and HA sync scope excludes vault identity:
if either side is `separate`/`none`, the `identity` section and
directory plugin records never sync, so a central master cannot
overwrite a vault's identity (or vice versa). The `sla` Beaver
profile requires `separate`, `none`, or `single` — an SLA log vault
never takes central (HA-master) LDAP logins.

## Flashing a test drive

Build the beaver ISO flavor and flash it like any EluvixOS image:

```sh
AXONWALL_FLAVOR=beaver packaging/iso/build-iso.sh
# -> axonwall-beaver-debian13-amd64.iso
```

Or install from the standard ISO and pick **Beaver** in the edition
selector. First boot seeds the pack; verify ingest with:

```sh
logger --server <beaver-ip> --port 6514 --tcp "beaver smoke test"
# then query Loki: {job="beaver"}
```
