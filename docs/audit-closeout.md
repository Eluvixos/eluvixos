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
- #199, #212, #218 closed by the final wrap-up PR (this file's
  update).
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
| #218 | B18 — Fleet sync has no state version / sequence | No in-repo change needed: the only in-repo sync caller (`triggerFleetSyncAction` in `apps/axonwall/src/server/fleet.ts`) posts an empty body to re-sync from on-disk state, which needs no `revision`. Server-side enforcement (missing → 400, stale → 409) is in `main`. External senders of a non-empty DesiredState must persist a strictly increasing `revision` and handle 409 by re-reading current state. |

## Left open — operator provisioning

These two are not code changes. The code is in `main` and fails
closed until an operator provisions the credential; they stay open
until that is done on a live deployment.

| Issue | Finding | What remains |
|---|---|---|
| #173 | B1 — One shared ZTP token is both satellite-enrollment and fleet-admin credential | Provision a separate `AXONWALL_FLEET_ADMIN_TOKEN` on the controller (unset → 503 on fleet-admin routes; no fallback to the ZTP token). One open question: the read-only UKI-image download route still accepts the ZTP token as an alternative credential — confirm that exception is accepted design or remove it. |
| #205 | B11 — Audit hash chain is an unkeyed SHA-256 | Provision `/etc/axonwall/mcp-audit-hmac.key` (0600, controller-owner-only) and re-anchor the chain: archive the old unkeyed log, start a fresh HMAC chain from the genesis hash, record a checkpoint anchoring the old head. Gotchas: the key is loaded once per process (restart after provisioning/rotation), every rotation invalidates verification of the prior chain, there is no startup self-check, and `NODE_ENV=test` uses a public fallback key. |
