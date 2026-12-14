# Axonwall security audit — close-out (December 2026)

Read-only security audit of `axonwall/axonwall` at commit
`4e65186f` (2026-11-29/30): 74 findings — 3 Critical, 18 High,
27 Medium, 26 Low. 66 were filed as issues #171–#236 (B5 was
disproven on re-check and never filed; B30–B37 were fixed without
separate issues). Fixes landed in PR #241 (56 files, merged
2026-12-02) and PR #249 (the 2 workflow files, merged 2026-12-03).

## Outcome

- **66 issues filed.** 58 closed by 2026-12-06 (49 fix comments,
  #176, and the 8 below via PR #258); 8 left open at that point.
- #192, #196, #226 closed by PR #262 (merged 2026-12-07).
- #199, #212 closed by the final wrap-up PR (this file's
  update). #218 was claimed closed there, but the 2026-12-14 audit
  showed the claim was wrong (no caller sent a `revision`, and the
  daemon HA path had no versioning); it is fixed in code by the
  2026-12-14 audit fix PR instead (see "Still open" table).
- 2 left open: #173, #205 — both need operator provisioning, not
  code (see below).
- #176 (C3, unsigned rolling releases) closed by PR #249.
- 49 issues closed with a fix comment on 2026-12-05 after each fix
  was verified present on `main`:
  - Slice A: #175, #177, #179, #185, #187, #191
  - Slice B: #180, #183, #190, #193, #197, #198, #201, #203, #207,
    #209, #213, #214, #216, #220, #222, #223, #225
  - Slice C: #171, #172, #178, #182, #186, #189, #194, #200, #204
  - Slice D: #174, #181, #184, #188, #195, #202, #206, #208, #210,
    #215, #217, #219, #221, #224, #229, #231, #232
- 8 issues closed by PR #258 (see below).

## Closed by PR #258

Merging PR #258 closed these 8 issues. Each fix was verified
present on `main` before closing.

| Issue | Finding | Fix (in PR #241, verified on `main`) |
|---|---|---|
| #211 | B14 — Privileged actions proceed unaudited when audit recording fails | Mutating tools call `requireAuditWritable` before acting and are denied when the audit log is not writable or the HMAC key is unloadable; a post-action audit failure is returned as an error, never `success: true`. |
| #227 | B23 — K3s BPF `profileId` unvalidated before manifest rendering | `profileId` (plus `workloadName`/`namespace`) is validated against the strict `isSafeVirtName` allowlist before the daemon call or offline render, and is JSON-escaped in the generated YAML. |
| #228 | B24 — `/metrics` readable with any valid mTLS client certificate alone | `/metrics` now requires both a valid fleet mTLS client certificate (`isMetricsMtlsAuthorized`) and the fleet-admin token (`verifyFleetAuth`); a certificate alone is denied 401. |
| #230 | B25 — No per-tool or concurrency limit in `server.ts` | Long-running daemon tools are capped at 2 concurrent runs per key per tool (`MCP_MAX_CONCURRENT_PER_KEY_TOOL`); further calls fail fast instead of piling up 120 s daemon calls. |
| #233 | B26 — Dev-mode auto-detection + fallback to the production daemon socket lets a dev controller drive prod | Dev mode now requires explicit `AXONWALL_DEV=1` (no more auto-detection from a missing `/etc/axonwall`); falling back to the production daemon socket requires explicit `AXONWALL_ALLOW_SYSTEM_SOCKET=1` and logs loudly. |
| #234 | B27 — Telemetry DNS guard is fail-open and check-then-fetch (TOCTOU) | The DNS guard fails closed on lookup error, and fetches dial the validated IP directly (`requestObservabilityPinned`) with Host/SNI preserved. |
| #235 | B28 — `mcp:telemetry:read` unlocks the audit trail and full firewall ruleset | `axonwall://firewall/ruleset-summary` and `axonwall://audit/mcp-trail` now require a firewall operator scope (`telemetry:read` no longer unlocks them), and the trail is filtered to the caller's own key. |
| #236 | B29 — `auditMetadata` stored verbatim, bypassing the secret redaction applied to args | `auditMetadata` is run through `redactSensitiveArgs` at every audit call site, the redaction regex is now substring-matching (so `bearerToken`/`agentToken`/`clientSecret` are caught), with the same redaction defence-in-depth inside `recordMcpAuditEntry`. |

## Closed by PR #262 (merged 2026-12-07)

| Issue | Finding | Fix |
|---|---|---|
| #192 | A7 — Weak admin password policy | Last-5 scrypt password-history store in `auth-internal.ts`, wired into both password-change callers (break-glass admin and mesh self-service route); reuse of any of the last 5 rejected. |
| #196 | A8 — Backup restore still accepts v1 (AXB1) archives | The one restore caller is upload-based (no stored file to overwrite), so a v1 restore now returns the re-encrypted v2 archive in the response for the operator to swap in. No disk-backed restore caller exists in-repo (traced). |
| #226 | D17 — Unpinned apt packages | All 18 `build-iso.yml` install packages pinned to exact ubuntu-24.04 (noble) versions captured from the Ubuntu archive on 2026-12-06. |

## Closed by the final wrap-up

| Issue | Finding | Resolution |
|---|---|---|
| #199 | D6 — Docs-bundle signature verification inert without a key | A real RSA-4096 public key is shipped at `packaging/iso/config/includes.chroot/etc/axonwall/release-signing.pub` and packaged to `/etc/axonwall/release-signing.pub`; verified 2026-12-14 to match the key held on file by the maintainers byte-for-byte. (The audit's Ed25519 premise was wrong: the verifier accepts RSA/ECDSA only.) Verification is fail-closed in `plugins_docs.go`, and CI fails closed if the `AXONWALL_RELEASE_SIGNING_KEY` secret is missing. Residual check for the key holder: confirm a published `.sha256.sig` verifies against the shipped anchor. The placeholder file header was updated to record this. |
| #212 | D11 — No SECURITY.md / vulnerability-disclosure policy | `SECURITY.md` on `main` already carries a real contact — `security@axonwall.com` plus the GitHub private vulnerability reporting link; the placeholder is gone. (Owner to confirm the private-reporting toggle is on under Settings → Code security.) |
| #218 | B18 — Fleet sync has no state version / sequence | PR #300 recorded this as closed with "no in-repo change needed" — that was wrong. The 2026-12-14 audit found no in-repo caller sent a `revision` (server-side enforcement existed but was unenforced end-to-end) and the daemon HA sync path had no versioning at all. Fixed in code by the 2026-12-14 audit fix PR: the fleet-sync caller now sends a monotonically increasing `revision` (M-19) and the daemon HA path carries a persisted `stateVersion` and refuses stale peer state (H-03). |

## Left open — operator provisioning

These two are not code changes. The code is in `main` and fails
closed until an operator provisions the credential; they stay open
until that is done on a live deployment.

Updated 2026-12-14 (audit of `main` at `b778dfda`, fixed by the
2026-12-14 audit fix PR): #199 and #212 are fixed in-repo, #226
pinning is closed, #205 provisioning is automated in
firstboot/postinst (re-anchor still needs the controller up), #218
is fixed in code, and #196 is improved (v1 restores with a
passphrase under 8 characters are refused). 1 issue remains open
for operator provisioning: #173.

## Fixed in-repo since this doc was written (verified on `main` at `b778dfda` by the 2026-12-14 audit)

| Issue | Finding | Fix (verified on `main`) |
|---|---|---|
| #199 | D6 — Docs-bundle signature verification inert without a key | Closed in-repo. The private key is not in git; CI requires `AXONWALL_RELEASE_SIGNING_KEY` and verifies it matches the shipped RSA-4096 public key (`.github/workflows/build-iso.yml`), and the public key ships at `packaging/iso/config/includes.chroot/etc/axonwall/release-signing.pub`. Whether the GitHub secret is actually provisioned cannot be verified from the clone. |
| #212 | D11 — No SECURITY.md / vulnerability-disclosure policy | Closed in-repo. `SECURITY.md` lists `security@axonwall.com` plus GitHub Private Vulnerability Reporting. Whether the PVR toggle is actually enabled in repo settings cannot be verified from the clone (owner confirmation still pending). |

## Still open

| Issue | Finding | What remains |
|---|---|---|
| #173 | B1 — One shared ZTP token is both satellite-enrollment and fleet-admin credential | Code split is in `main`, but an operator must still provision the separate `AXONWALL_FLEET_ADMIN_TOKEN` (unset → 503 on fleet-admin routes). No appliance-side generator for `fleet-admin.token` was found in Go/TS code (only the Helm chart generates one). One open question: the read-only UKI-image download route still accepts the ZTP token as an alternative credential — confirm that exception is accepted design or remove it. |
| #192 | A7 — Weak admin password policy | Reported closed by PR #262 (12-char/complexity/current-password-reuse policy + password history); not re-verified in the 2026-12-14 audit. |
| #196 | A8 — Backup restore still accepts v1 (AXB1) archives at 100k PBKDF2 | Partially closed (PR #262). v2 uses PBKDF2 600k + AES-256-GCM; v1 restores do re-encrypt — but only if the passphrase is ≥8 chars, and the operator must manually save the returned v2 archive and delete the v1 copy. The 2026-12-14 audit fix (L-29) now refuses v1 restores with a passphrase shorter than 8 characters and surfaces a persistent legacy-v1 warning until the copy is replaced. |
| #205 | B11 — Audit hash chain is an unkeyed SHA-256 | Code closed; provisioning now automated. HMAC-SHA256 chain is in `main` with strict key-file checks, and the key (`/etc/axonwall/mcp-audit-hmac.key`, 0600, controller-owner-only, ≥32 bytes) is now provisioned by Debian firstboot/postinst and Alpine firstboot/init.d, with `axonwallctl mcp reanchor-audit` run on fresh installs (audit M-18, 2026-12-14 fix). The test-mode deterministic key is now gated behind `AXONWALL_ALLOW_TEST_AUDIT_KEY=1` (audit L-01). |
| #218 | B18 — Fleet sync has no state version / sequence | Fixed by the 2026-12-14 audit fix PR: the fleet-sync caller now sends a monotonically increasing `revision` with every non-empty sync (audit M-19), and the daemon HA sync path carries a persisted `stateVersion` and refuses peer state with `version <= localVersion` (audit H-03). PR #300's claim that no in-repo change was needed was wrong — see "Closed by the final wrap-up" below. |
| #226 | D17 — Unpinned apt packages + broad pnpm cache `restore-keys` | Closed by the 2026-12-14 audit fix. `restore-keys` was removed from both workflows in PR #249. The remaining pinning gaps are closed by this fix: ISO payload pinned to a dated snapshot.debian.org timestamp (M-09), plugin-bundle builder resolves pinned `pkg=version` and fails closed on update failure (M-11), Alpine APK packages pinned (M-13). |
