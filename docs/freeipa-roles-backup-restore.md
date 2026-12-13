# FreeIPA roles, backup, and restore (slice 4.12)

## Role surfacing

Two singleton roles matter in a FreeIPA realm, and both are surfaced
in the console status (`caRenewalMaster`, `crlMaster`, `rolesKnown`)
— currently `unknown (spike-gated)` until the D18 spike proves the
probe shape (`ipa config-show` / Dogtag APIs) against a live realm.
Unknown is reported as unknown, never guessed.

- **CA renewal master**: the one replica whose certmonger renews the
  IPA CA certificate. If it dies, CA renewal stalls silently until
  expiry — handover is `ipa-cacert-manage` / certmonger role
  reassignment on a surviving replica with CA installed
  (`setupCa: true`), then verify the next renewal window.
- **CRL master**: the replica generating CRLs. Handover follows the
  same shape; verify CRL freshness in status after reassignment.

Handover procedure (operator, spike-gated commands): confirm a
surviving replica has CA installed, reassign renewal/CRL roles to
it, confirm status fields flip, and record the change. Never run
two renewal masters concurrently.

## Backup wiring

`freeipa.backup` in DesiredState passes through to the chart's
backup values on the **master release only** (replicas restore from
the master backup). N6 default: disabled until the operator
supplies both `destination` and `encryptionKeySecretName`; enabling
without either is refused by validation. The key is a Secret
reference (key `passphrase`) — values never enter DesiredState.
Default schedule `17 3 * * *`, retention 7.

## Restore (documented operator procedure)

Restore is deliberately not automated in v1:

1. Freeze directory writes (migration freeze surface) and stop
   consumer cutover activity.
2. Deploy a fresh master release with the same realm/domain
   (permanence rules apply) and restore the encrypted backup into
   it (`ipa-restore` shape, spike-gated).
3. Re-join replicas with fresh OTPs (rotation surface, slice 4.11);
   old replica PVCs are discarded, never rejoined as-is.
4. Verify replication agreements, CA expiry, CRL freshness, and
   role ownership in status before unfreezing.
5. Re-run consumer binding regeneration and verify every consumer
   bound (slice 4.9 report).
