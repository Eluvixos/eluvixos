# Capability program — identity, DNS, and mail tiers

Reference for the two-tier Directory / DNS / SMTP capability program
merged in monorepo PR #290 (with axonwall/charts#1 and
axonwall/plugins#1). This describes what the merged code does.
Anything spike-gated is labelled as such; enabling a spike-gated
surface records operator intent, it does not claim a live service.

## The two tiers

Every capability has a lightweight host tier (the default) and an
enterprise tier. A DesiredState backend enum selects the active
backend; manifest `provides`/`conflicts` make the choice legible in
the console; cross-field validation fences illegal combinations.

| Capability | Lightweight tier (default) | Enterprise tier | Backend enum |
|---|---|---|---|
| Directory | `directory-ldap` — host OpenLDAP slapd + SSSD | `freeipa` — FreeIPA as a Helm chart in k3s | `identity.backend: openldap \| freeipa` |
| DNS authority | `dns-authority` — BIND9 authoritative-only | FreeIPA integrated BIND (identity zone) | `dnsAuthority.backend: bind9 \| freeipa` |
| Mail | `mail-gateway` — Postfix + Rspamd edge gateway | `enterprise-mail` — mailbox stack in k3s (scaffold, see below) | `mailGateway.backend: mail-gateway \| enterprise` |
| Kerberos | — none — | FreeIPA Kerberos only | (rides `identity.backend`) |
| CA | ACME + `quick-certs` (mkcert, lab/internal) | FreeIPA Dogtag / external / ca-less | `freeipa.caMode` |

There is **no lightweight Kerberos**: no host KDC, no lightweight
realm or keytab on-ramp. Kerberos exists only in the enterprise
tier via FreeIPA, and NFS `sec=krb5*` is super-mode-only.

**VOIP is not part of this program.** No SIP/RTP plugin, DesiredState
section, or chart ships here; it is handled separately. DNS record
declarations and directory sync are shaped so a future VOIP plugin
can declare its records without redesign.

## Identity tiers and super mode

- `identity.backend` defaults to `openldap`; legacy DesiredState
  documents parse unchanged.
- Super mode is a runtime mode, not an edition: the `freeipa`
  plugin (depends on `core-k3s`), the `identity.topology` /
  `identity.superMode` flags, and the `enterprise-identity`
  starter pack (`freeipa` + `dns-authority`).
- `identity.topology: single | degraded-2-node | ha-3-node`.
  Super mode is **defined as a 3-node cluster**; a 2-node pair may
  enter only as explicitly labelled degraded (2-member etcd loses
  quorum on either node's death; 2 FreeIPA replicas leave the CA
  as a single point of failure). `single` makes no HA claim.
  See `docs/ha-n-node-topology.md` for what is generalized now
  (VRRP unicast, quorum assessment) and what remains pair-shaped
  pending live-cluster proof (state-sync fan-out, conntrackd,
  Kea HA, k3s join orchestration).
- Validation fences: `identity.backend: freeipa` requires
  `core-k3s` enabled, a topology, a valid identity domain, and
  `freeipa.enabled` with LDAP/LDAPS exposure; host OpenLDAP
  (`identity.ldapEnabled` / the `directory-ldap` plugin) cannot be
  co-enabled — directory-ldap is shadowed at cutover, never
  co-resident on host 389/636.
- Consumers bind through the directory-provider abstraction: the
  binding-file contract (`/etc/axonwall/ldap-plugins/<id>.{json,env}`)
  is stable, only the values inside change per backend. Unbound
  provider state errors loudly rather than silently skipping.

### Naming policy (permanent — choose once)

Realm, DNS domain, and LDAP base DN are permanent identity:
FreeIPA cannot rename them, and the realm salts every Kerberos
key. New identity uses a **real customer subdomain**, with
**`home.arpa` as the fallback**, and **never `.local`**
(`axonwall.local` collides with mDNS and FreeIPA rules). The
schema enforces this for `identity.domain`, `freeipa.domain`,
DNS zone names, and `quickCerts.internalDomain`; an explicitly
supplied realm must equal the domain derivation (upper-cased).
Existing `.local` installs stay lightweight-only, or migrate as a
rebuild into a new realm (see migration below). Permanence against
the previously applied state is checked on the console/daemon
apply path.

## FreeIPA plugin

- Strictly a Helm chart in k3s — no host-package shape, no
  privileged/hostNetwork workaround. Chart `freeipa` **0.1.2**
  (appVersion 4.13.4; 0.1.3 with the ghcr image-mirror flip
  publishes on axonwall/charts PR #4 merge, bump the pin then)
  from `oci://ghcr.io/axonwall/charts`,
  version-pinned in the HelmChart CR and allowlisted in the
  daemon bundle validator; one Helm release per FreeIPA server
  (`freeipa`, `freeipa-2`, …), never `replicas: N` of identical
  masters. `freeipa.mode: single | ha`, `freeipa.replicas` 1–5.
- Sizing floors are schema-enforced: ≥20 GiB PVC per replica
  (default storage class `axonwall-zfs-local`), memory request
  floor 4 GiB (Dogtag installs fail below ~4 GiB).
- **DNS and CA scope are operator-optional**, with fail-closed
  validation on illegal combinations:
  - DNS: `freeipa.dnsEnabled` (default on) runs integrated BIND
    for the identity zone only; off means Axonwall publishes the
    SRV/`ipa-ca` records into host BIND instead. Clients never
    point at IPA BIND directly — Unbound stays client-facing.
    With DNS on, host BIND can run as a **secondary** of the IPA
    zone (`freeipa.dnsSecondary`) so identity DNS survives a k3s
    outage, and the Unbound forward flips to the IPA zone.
  - CA: `freeipa.caMode: integrated | external | ca-less`
    (default `integrated` Dogtag). `external` is a subordinate CA
    signed by a real CA — **mkcert is refused as the signer**
    (leaf-only issuance, root pathlen 0; it cannot sign a sub-CA).
    `ca-less` uses operator-supplied leaf certs
    (`caLessLeafSource: operator | mkcert`); mkcert-minted leaves
    are acceptable there. Secret material is referenced by k8s
    Secret name only, never by value in DesiredState.
  - Kerberos and the FreeIPA web UI cannot be disabled — there is
    no LDAP-only FreeIPA.
- Exposure is per-protocol (`freeipa.exposure`: ldap, ldaps,
  kerberos, kpasswd, webUi; all default on) fronted for host
  consumers via HAProxy, with SRV/TXT record declarations
  (`_ldap`, `_kerberos`, `_kpasswd`, `ipa-ca`) published into the
  active DNS backend and Unbound overrides for the server FQDNs.
  Consumers reach LDAPS by FQDN so cert SANs validate.
- Replica join is OTP-based with rotation; anti-affinity is a
  knob (`preferred | required | none`). Backup wiring passes
  through to the chart on the master release only and is disabled
  until the operator supplies both a destination and an
  encryption-key Secret; restore is a documented operator
  procedure, not automation. See
  `docs/freeipa-roles-backup-restore.md`.
- **Spike-gated / unverified:** FreeIPA runtime under
  `hostUsers: false` on Axonwall's bundled k3s (user-namespace
  gate, writable cgroups, idmapped PVC mounts, UDP 88/464
  exposure) is **not yet proven on hardware**. CA-renewal/CRL
  role surfacing reports `unknown (spike-gated)` until a live
  realm proves the probe shape. Enabling `freeipa` describes
  intent until that spike reads out; if it fails outright,
  FreeIPA waits — the strictly-Helm rule is not bent.

### Migration (OpenLDAP → FreeIPA, in v1)

Migration is in v1 by design, driven by a console/daemon state
machine: freeze (directory read-only, OpenLDAP frozen-intact as
the rollback target) → `migrate-ds` import with pinned uid/gid
into the new realm → consumer cutover with verified bindings and
automatic flip-back on failure → first-login tracking (Kerberos
keys generate at each user's first cleartext login; they cannot
be derived from migrated hashes) → rollback window (default 72h)
→ complete (directory-ldap disabled, host 389/636 released).
Full narrative: `docs/freeipa-migration-runbook.md`.

**Spike-gated / unverified:** `migrate-ds` execution is refused
until the lab proof lands (SSHA bind-through in the shipped
389 DS, pinned uid/gid, realm change, first-login key
generation). The state machine, freeze, cutover, rollback, and
tracking are implemented and tested; the import step itself is
flagged, never faked. There is no continuous OpenLDAP↔FreeIPA
sync and no delta re-import; password changes made in FreeIPA
during the rollback window do not flow back.

## DNS authority (lightweight) and record declarations

- `dns-authority` is BIND9 authoritative-only on a side port
  (default 5354), no recursion, LAN-scoped queries. **Unbound
  stays the client-facing resolver** (filtering, DoT, DNSSEC
  validation unchanged) and forwards internal zones to BIND.
- Kea gains D2 DDNS: DHCP lease hostnames register via RFC 2136
  into a journalled dynamic subdomain (default label `dhcp`,
  empty disables) plus reverse zones, kept separate from
  compiler-generated static zones so regeneration never overwrites
  dynamic data. The TSIG secret is daemon-generated and
  persisted; only the key name (`tsigKeyName`, default
  `axonwall-ddns`) appears in DesiredState.
- Zone names follow the naming policy: real subdomain or
  `home.arpa`, never `.local`.
- **Record declarations** are the one mechanism by which plugins
  publish DNS records into whichever backend is active: a plugin
  declares `{zone?, name, type, value, ttl?, owner, priority?}`
  (types A, AAAA, CNAME, MX, NS, PTR, SRV, TXT, CAA), ownership is
  per-capability, and the collector renders declarations into the
  active backend. Conflict policy is **first-wins + warning**:
  two owners declaring the same name+type with different values
  keep the first and warn — a capability's records are never
  silently overwritten. Declarations with no matching static zone
  are dropped with a warning; CNAME exclusivity is enforced.
  Mail (MX/SPF/DKIM/DMARC/autoconfig) and FreeIPA
  (`_ldap`/`_kerberos`/`_kpasswd`/`ipa-ca`) declare through this
  mechanism today, so a backend takeover re-renders the same
  declarations into the new backend.
- `dnsAuthority.backend: freeipa` requires
  `identity.backend: freeipa` — FreeIPA DNS exists only in the
  enterprise identity tier.

## Mail: gateway extension and the enterprise scaffold

`mail-gateway` (Postfix + Rspamd + Redis) is extended in place —
same plugin, grown DesiredState section:

- Authenticated **submission** on 587 (and implicit-TLS 465),
  SASL via auth-only Dovecot `auth_bind` against the active
  directory provider (one mechanism for both backends), TLS
  required, and `senderLogins` fencing each login to its own
  addresses. Empty `senderLogins` with submission enabled blocks
  all authenticated sending — fail-closed, never open relay.
- **DKIM** signing in Rspamd (`dkimSelector`, default `axonwall`;
  requires Rspamd enabled; key custody is daemon-side, rotation
  by selector), smart-host **relayhost** (credential is the
  daemon-persisted secret named by `relaySecretRef`, never a
  DesiredState value; a credentialed relay forces outbound TLS),
  ACME/managed TLS wiring, and `master.cf` generation.
  `smtpPort` now drives both the Postfix listener and the nft
  rule (it previously drove only the rule).
- **No mailboxes** in the lightweight tier: relay + submission
  only, no IMAP/local delivery. That keeps takeover a routing
  change.
- In the enterprise tier the gateway **stays the edge MX filter**
  in front of the mailbox stack: queue absorbs k3s downtime,
  single Rspamd policy, SPF/DKIM/PTR anchored at the gateway;
  submission terminates on the enterprise stack. MX/SPF/DKIM
  selector/autoconfig flips go through record declarations.
- **`enterprise-mail` is a scaffold, not a deployable stack.**
  The engine choice (mailcow vs docker-mailserver) is spike-gated
  and deliberately unchosen; the manifest and DesiredState
  section (`enterpriseMail`: namespace, domain, mailbox storage,
  DKIM selector) record operator intent, and the compiler emits
  **no deployable HelmChart reference** (`deployable: false`,
  pinned by test) until the spike winner lands. Enabling it
  deploys no mailboxes. BillionMail was evaluated and
  disqualified (no LDAP auth, telemetry phone-home, stale
  releases) and is not used.

## Quick certs (mkcert)

`quick-certs` mints lab/internal TLS certificates from a
daemon-custodied mkcert root (0700 CAROOT, 0600 key, lazy
generation, never in backups), with an audit registry and console
mint page with trust instructions.

Caveats, stated plainly:

- The root is **name-unconstrained with no revocation** and
  leaves are long-lived. This is **not a production CA** and not
  the production cert pipeline (ACME / Dogtag / step-ca are).
- mkcert **cannot sign a FreeIPA external CA** (leaf-only
  issuance, root pathlen 0); the daemon refuses CA purposes.
  mkcert-minted leaves are acceptable only for FreeIPA's ca-less
  mode.
- SAN policy defaults to `internal` (configured internal domain +
  `home.arpa` + private IPs). Widening to `unrestricted` requires
  the explicit `widenedAcknowledged` acknowledgement, because it
  lets the name-unconstrained root issue for any name.

## RADIUS positioning

FreeRADIUS authenticates against the active directory backend by
**bind-as-user PAP** (`rlm_ldap` from the provider shape).
Supported 802.1X methods are **EAP-TTLS/PAP and EAP-TLS**.
**MS-CHAPv2 is deliberately not configured** — against either
backend. It would require AD-trust NT hashes and per-user
password changes, which upstream discourages; CHAP-family methods
cannot work against the lightweight tier's `{SSHA}` hashes either.
Product copy must not imply PEAP/MS-CHAPv2 support.

## Plugin manifests: provides/conflicts

Manifests carry optional `provides: string[]` (capability rows)
and `conflicts: string[]` (plugin ids), mirrored in the TS schema
and the Go reader with parity tests. Current capability rows:

| Plugin | provides | conflicts |
|---|---|---|
| `core-firewall` | `dns-resolver`, `dhcp` | — |
| `core-k3s` | `kubernetes` | — |
| `directory-ldap` | `directory` | — |
| `dns-authority` | `dns-authority` | — |
| `quick-certs` | `quick-certs` | — |
| `freeipa` | `directory`, `kerberos`, `dns-authority`, `ca` | `directory-ldap` |
| `enterprise-mail` | `mail` | — (gateway stays edge filter) |
| `mail-gateway` | `mail` | — |

Multiple providers per row is the two-tier model: the DesiredState
backend enum picks the active one, and the console surfaces the
shadowed tier (e.g. directory-ldap shadowed in super mode).
`provides`/`conflicts` alone do not select a backend.
Capability names are validated (lowercase slug, no duplicates).

## DesiredState reference (capability sections)

Authoritative shapes live in
`packages/axonwall_lib/src/schemas/index.ts`; defaults below are
the schema defaults. Secrets never appear as values — only
secret names/references.

- `identity`: `backend` (`openldap`), `domain` (optional on the
  lightweight tier), `realm` (derived when omitted), `topology`,
  `superMode` (false), `ldapEnabled`, `baseDn`,
  `passwordPolicy` (min length 12, history 5, 5 failures → 900s
  lockout, no max age by default).
- `freeipa`: `enabled` (false), `namespace` (`freeipa`), `mode`
  (`single`), `replicas` (1), `domain`, `realm`, `serverFqdns`,
  `storageClass` (`axonwall-zfs-local`), `pvcSizeGiB` (20),
  `resources` (2 CPU / 4 GiB request floors), `dnsEnabled`
  (true), `dnsForwarders`, `caMode` (`integrated`),
  `caExternalSigner`, `caExternalChainSecretName`,
  `caLessLeafSecretName`, `caLessLeafSource` (`operator`),
  `exposure` (all on), `antiAffinity`, `dnsSecondary`
  (disabled), `backup` (disabled; schedule `17 3 * * *`,
  retention 7), `migration` (freeze read-only, 72h rollback
  window).
- `dnsAuthority`: `enabled` (false), `backend` (`bind9`),
  `listenPort` (5354), `zones[]` (name + record declarations),
  `dynamicSubdomain` (`dhcp`), `reverseZones`, `tsigKeyName`
  (`axonwall-ddns`), `allowQueryNetworks`, `secondaryServers`,
  `defaultTtl` (3600), `soa`.
- `mailGateway`: `enabled` (false), `backend` (`mail-gateway`),
  `myhostname`, `mydomain`, `relayDomains`, `mynetworks`,
  `rspamdEnabled` (true), `smtpPort` (25), `submissionEnabled`
  (false), `submissionPort` (587), `smtpsEnabled` (false),
  `smtpsPort` (465), `senderLogins`, `dkimEnabled` (false),
  `dkimSelector` (`axonwall`), `relayhost`, `relayPort` (587),
  `relayUsername`, `relaySecretRef`, `tlsCertPath`, `tlsKeyPath`,
  `outboundTlsSecurityLevel` (`may`), `spfValue`
  (`v=spf1 mx -all`), `dmarcPolicy` (`none`).
- `enterpriseMail`: `enabled` (false), `namespace`
  (`enterprise-mail`), `domain`, `mailboxStorageGiB` (50),
  `dkimSelector` (`enterprise`). Scaffold only — see above.
- `quickCerts`: `enabled` (false), `sanPolicy` (`internal`),
  `internalDomain`, `widenedAcknowledged` (false).

## Alpine builds are stopped

Alpine ISO builds are currently **stopped**: `BUILD_ALPINE_ISO`
is `'false'` in `.github/workflows/build-iso.yml`, and the Alpine
build/handoff/release-check steps are skipped. The Alpine builder
code remains in `packaging/alpine/`, and previously published
Alpine artifacts may still exist on the rolling release, but no
new Alpine ISOs are being built until the toggle is flipped back.
Debian 13 is the built and published appliance image.

## Verification boundaries

Implemented and locally tested: schemas and cross-field
validation, compilers (BIND9 zones, mail-gateway, FreeIPA
HelmChart CR, record declarations), provider abstraction and
consumer binding regeneration, migration state machine, console
surfaces, manifest parity.

Not verified live (hardware/cluster steps, never claimed here):
FreeIPA runtime on Axonwall k3s, `migrate-ds` import against a
live realm, replica join/role handover against live Dogtag,
enterprise-mail engine selection and deployment, N-node
state-sync fan-out. Each is flagged in code and in the runbooks
above rather than documented as shipped.
