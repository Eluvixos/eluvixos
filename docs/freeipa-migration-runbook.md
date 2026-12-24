# FreeIPA migration runbook (capability program Phase 4, slice 4.10)

Migration from the lightweight OpenLDAP directory to FreeIPA is in v1
(design D4). The console/daemon state machine
(`engine/freeipa_migration.go`) drives it; this runbook is the
operator narrative behind the buttons.

**Spike gate (0B/D18):** `migrate-ds` execution is refused until the
lab proof lands (SSHA bind-through, pinned uid/gid, realm change,
first-login Kerberos key generation). The state machine, freeze,
cutover, rollback, and tracking below are implemented and tested;
the import step itself is flagged, never faked.

## Preconditions

- FreeIPA chart deployed and healthy (`freeipa.enabled`, wizard
  applied; realm/domain permanent and chosen).
- Backup of the OpenLDAP DIT and `/etc/eluvixos` taken.
- Maintenance window: directory writes freeze for the duration.

## Steps

1. **Freeze** (`freeze`): directory becomes console-enforced
   read-only (N8 default). Auth and reads continue; mutations are
   refused loudly. OpenLDAP is frozen-intact from here until
   completion — it is the rollback target.
2. **Migrate** (`migrate`): `ipa migrate-ds` import into
   `cn=accounts` with pinned uid/gid and the new realm. SSHA hashes
   carry over; Kerberos keys generate at each user's first login.
   Failure leaves the freeze in place; rollback unfreezes.
3. **Cutover** (`cutover`): consumer bindings regenerate from the
   FreeIPA provider shape and every consumer is verified bound
   (slice 4.9). Any failure flips back automatically. Writes resume
   against FreeIPA. `identity.backend` in DesiredState flips to
   `freeipa` at this point (console), directory-ldap is shadowed.
4. **First-login tracking** (`first-login <user>`): record each
   migrated user as their Kerberos keys generate. The status
   surface lists pending users; chase stragglers before completion.
5. **Rollback window** (default 72h, `freeipa.migration.
   rollbackWindowHours`): OpenLDAP stays frozen-intact. Rollback
   (`rollback`) flips consumers back and unfreezes. After the
   deadline, rollback is refused.
6. **Complete** (`complete`, after the window): directory-ldap is
   disabled and slapd host ports 389/636 are released to the
   FreeIPA HAProxy fronting. This is the only step that releases
   them.

## Rollback

- Before cutover: `rollback` unfreezes; nothing else changed.
- During the window: `rollback` regenerates bindings from OpenLDAP
  and unfreezes. Users who changed passwords in FreeIPA during the
  window must reset them in OpenLDAP (SSHA hashes do not flow back).
- After completion: no rollback; restore from backup is a rebuild.

## Failure modes

- migrate-ds partial import: state `failed`, freeze held; fix and
  re-freeze/retry, or rollback to unfreeze.
- Consumer unbound at cutover: automatic rollback, report names the
  consumers.
- Daemon restart mid-migration: state persists in
  `<freeipa config dir>/migration.json`; the machine resumes.
