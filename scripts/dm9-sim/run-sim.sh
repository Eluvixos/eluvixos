#!/bin/bash
# D-M9 updater simulation harness (hunt style).
#
# Runs axonwall-update in an unprivileged mount namespace with:
#   - a fake /etc/eluvixos (edition marker + version file + a TEST
#     release-signing keypair generated per run) bind-mounted over the
#     real one, so the hardened updater's signature branch is taken:
#     the stub curl serves a .deb + matching .sha256 + a detached
#     .sha256.sig made with the test private key, and the updater
#     verifies it against the test public key in the fake root.
#     (Before the signature gate, the fake root carried NO pubkey and
#     the SHA-256-only branch was taken; since the no-key refusal the
#     updater exits 1 with "no release signing key found" instead.)
#   - a fake /proc/cmdline bind-mounted over the real one,
#   - a stub curl first in PATH that logs every URL it is asked for
#     and serves a fake .deb + matching .sha256 (+ .sig), or fails
#     every fetch (SIM_MODE=fail), or serves a .sig made with the
#     WRONG key (SIM_MODE=badsig). It never touches the network.
#
# Expected sandbox stop: after a successful download the updater
# reaches the rolling branch and extract_deb fails on the fake .deb
# (dpkg-deb rejects it; the node ar-parser exits 1), so the update
# aborts with "Failed to extract firmware archive" before ANY apply.
# Nothing is ever written to the live root: the fake /etc/eluvixos
# absorbs the version-file writes, and /tmp debris is cleaned per case.
set -u
SIMDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Repo root: two levels up from scripts/dm9-sim/. WT overrides it, so the
# scripts can still run against another checkout/worktree when needed.
REPO_ROOT="$(cd "$SIMDIR/../.." && pwd)"
# Updater under test; AXONWALL_UPDATE_SCRIPT overrides the path outright.
UPDATER="${AXONWALL_UPDATE_SCRIPT:-${REPO_ROOT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-update}"
# Generated outputs (per-run signing keys, fake /etc/eluvixos roots, fake
# /proc/cmdline files, stub curl, per-case logs, results) live OUTSIDE the
# repo tree, under $TMPDIR -- or $DM9_SIM_OUTDIR when set, e.g. by CI to
# collect them as artifacts -- so a run never dirties the checkout and
# nothing it writes is ever committed. Defaults to a per-run dir so
# concurrent runs cannot clash; old runs under /tmp can just be deleted.
OUTDIR="${DM9_SIM_OUTDIR:-${TMPDIR:-/tmp}/dm9-sim-$$}"
mkdir -p "$OUTDIR"
STUBBIN="${OUTDIR}/stub-bin"
RESULTS="${OUTDIR}/results.txt"
: > "$RESULTS"
PASS=0; FAIL=0

# Preflight: every case bind-mounts its fake root over /etc/eluvixos, so the
# mount point must exist on the host. On a clean machine it does not (a
# GitHub-hosted runner has no /etc/eluvixos; the sandbox only has one as a
# leftover) — the CI workflow creates it with `sudo mkdir -p /etc/eluvixos`
# before running the sims. Fail fast here instead of letting all 61 checks
# run against the real (absent) /etc/eluvixos and fail with misleading
# messages (the first CI run on PR #159 went 32/27 for exactly this reason).
if [ ! -d /etc/eluvixos ]; then
  echo "ERROR: mount point /etc/eluvixos does not exist on this host; create it (e.g. sudo mkdir -p /etc/eluvixos) and re-run." >&2
  exit 1
fi

# --- fixtures -------------------------------------------------------------
# Test release-signing keypair, generated fresh per run (same pattern as
# the repo's scripts/test-axonwall-update.sh §5). The private key never
# leaves OUTDIR; the public key is installed into every fake
# /etc/eluvixos as release-signing.pub — the first keyring location the
# updater checks — so the hardened updater's signature branch is taken
# instead of the no-key refusal. A second keypair backs SIM_MODE=badsig.
openssl genrsa -out "${OUTDIR}/signing.key" 2048 >/dev/null 2>&1
openssl rsa -in "${OUTDIR}/signing.key" -pubout -out "${OUTDIR}/signing.pub" >/dev/null 2>&1
openssl genrsa -out "${OUTDIR}/signing-bad.key" 2048 >/dev/null 2>&1
mkdir -p "${STUBBIN}" "${OUTDIR}/etc-vault" "${OUTDIR}/etc-k3s" "${OUTDIR}/etc-ngfw" "${OUTDIR}/etc-both"
mkdir -p "${OUTDIR}/etc-vault-file" "${OUTDIR}/etc-vault-file-only" "${OUTDIR}/etc-file-wins" "${OUTDIR}/etc-contradict" "${OUTDIR}/etc-garbage" "${OUTDIR}/etc-nosignal" "${OUTDIR}/etc-empty-file"
for d in etc-vault etc-k3s etc-ngfw etc-both etc-vault-file etc-vault-file-only etc-file-wins etc-contradict etc-garbage etc-nosignal etc-empty-file; do
  printf '0.11.67\n' > "${OUTDIR}/${d}/version"
  printf 'stable\n' > "${OUTDIR}/${d}/release-channel"
  cp "${OUTDIR}/signing.pub" "${OUTDIR}/${d}/release-signing.pub"
  # Fail-closed release channels (#168): since that change the updater
  # refuses to run without /etc/eluvixos/release-channel (or --channel).
  # A real appliance always has the file (firstboot/installer writes
  # it), so every fake root carries one; without it every download case
  # aborts with "cannot determine release channel" and the sims go
  # 37/61. 'stable' is the default channel; the value is only validated,
  # never used to build the download URL.
  printf 'stable\n' > "${OUTDIR}/${d}/release-channel"
done
touch "${OUTDIR}/etc-vault/.vault-edition"
touch "${OUTDIR}/etc-k3s/.k3s-edition"
touch "${OUTDIR}/etc-both/.vault-edition" "${OUTDIR}/etc-both/.k3s-edition"
# D-M9 marker fixtures: the canonical edition file.
printf 'vault\n' > "${OUTDIR}/etc-vault-file/edition"
touch "${OUTDIR}/etc-vault-file/.vault-edition"
printf 'vault\n' > "${OUTDIR}/etc-vault-file-only/edition"
printf 'vault\n' > "${OUTDIR}/etc-file-wins/edition"
printf 'vault\n' > "${OUTDIR}/etc-contradict/edition"
touch "${OUTDIR}/etc-contradict/.k3s-edition"
printf 'bogus\n' > "${OUTDIR}/etc-garbage/edition"
: > "${OUTDIR}/etc-empty-file/edition"
touch "${OUTDIR}/etc-empty-file/.vault-edition"

# Plain cmdline: no slot=, no zfs=, no edition -> rolling mode, axonwall.
# NOTE: the root label must NOT be axon_root_a/b — the updater's
# rolling-mode regex matches `axon_root_[ab]`, so that label would
# (correctly, on a real box) mean a dual-root install.
printf 'BOOT_IMAGE=/vmlinuz root=LABEL=debian-root ro quiet\n' > "${OUTDIR}/cmdline-plain"
printf 'BOOT_IMAGE=/vmlinuz root=LABEL=debian-root ro quiet axonwall.edition=vault\n' > "${OUTDIR}/cmdline-vault"
printf 'BOOT_IMAGE=/vmlinuz root=LABEL=debian-root ro quiet axonwall_edition=k3s-storage\n' > "${OUTDIR}/cmdline-k3s"
printf 'BOOT_IMAGE=/vmlinuz root=LABEL=debian-root ro quiet axonwall.edition=edge\n' > "${OUTDIR}/cmdline-edge"

cat > "${STUBBIN}/curl" <<'STUB_EOF'
#!/bin/sh
# Stub curl: logs the URL, serves a fake .deb + matching .sha256 +
# detached .sha256.sig (SIM_MODE=ok), fails every fetch when
# SIM_MODE=fail, or serves a .sig made with the WRONG key when
# SIM_MODE=badsig. Never touches the network.
log="${SIM_LOG:?SIM_LOG unset}"
out=""; url=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  case "$a" in http*|https*) url="$a" ;; esac
  prev="$a"
done
printf '%s\n' "$url" >> "$log"
if [ "${SIM_MODE:-ok}" = "fail" ]; then exit 22; fi
case "$url" in
  *.deb.sha256)
    payload="${out%.sha256}"
    h="$(sha256sum "$payload" | awk '{print $1}')"
    printf '%s  %s\n' "$h" "$(basename "$payload")" > "$out"
    ;;
  *.deb.sha256.sig)
    # Detached signature over the .sha256 manifest. $out is
    # <deb>.sha256.sig, so ${out%.sig} is the manifest itself.
    # badsig signs with the wrong key, so openssl verify fails.
    if [ "${SIM_MODE:-ok}" = "badsig" ]; then key="${SIM_SIGNING_BAD_KEY:?SIM_SIGNING_BAD_KEY unset}";
    else key="${SIM_SIGNING_KEY:?SIM_SIGNING_KEY unset}"; fi
    openssl dgst -sha256 -sign "$key" -out "$out" "${out%.sig}"
    ;;
  *.deb)
    printf 'FAKE-AXONWALL-DEB %s\n' "$url" > "$out"
    ;;
  *) exit 22 ;;
esac
exit 0
STUB_EOF
chmod 755 "${STUBBIN}/curl"

# --- runner ---------------------------------------------------------------
# run_case <name> <etc-dir> <cmdline-file> <sim-mode> [updater-args] [sbin-mode]
# sbin-mode: none (default, real /usr/sbin) | empty (tmpfs over /usr/sbin,
# so no axonwalld can exist) | with-axonwalld (tmpfs over /usr/sbin plus
# a fake executable /usr/sbin/axonwalld — the positive NGFW evidence).
# The tmpfs mount is inside the private mount namespace, so the host's
# /usr/sbin is untouched. The updater's download decision needs no
# /usr/sbin tool (curl stub, sha256sum, awk, grep, head, findmnt all
# live in /usr/bin or the stub dir), so hiding /usr/sbin does not
# disturb the assertions.
# Each mount is checked explicitly (no set -e here: the updater's own exit
# code is captured in the EXIT: line below, and set -e would skip it). A
# failed mount aborts the case loudly instead of letting the updater run
# against the real host paths and failing 27 checks with misleading
# messages — the first CI run on PR #159 did exactly that.
run_case() {
  local name="$1" etcdir="$2" cmdline="$3" mode="$4" args="${5:---version 0.11.68}" sbin="${6:-none}"
  local log="${OUTDIR}/log-${name}.txt" out="${OUTDIR}/out-${name}.txt"
  : > "$log"
  rm -f /tmp/axonwall-*.deb /tmp/axonwall-*.deb.sha256 /tmp/axonwall-*.deb.sha256.sig /tmp/eluvixos-*.deb /tmp/eluvixos-*.deb.sha256 /tmp/eluvixos-*.deb.sha256.sig
  SIM_LOG="$log" SIM_MODE="$mode" SIM_SIGNING_KEY="${OUTDIR}/signing.key" SIM_SIGNING_BAD_KEY="${OUTDIR}/signing-bad.key" unshare -rm sh -c '
    mount --bind "$1" /etc/eluvixos || { echo "ERROR: bind-mount of fake /etc/eluvixos failed" >&2; exit 1; }
    mount --bind "$2" /proc/cmdline || { echo "ERROR: bind-mount of fake /proc/cmdline failed" >&2; exit 1; }
    # The updater creates its secure workspace with mktemp -d under /run
    # (0700). /run is root-owned, so inside an unprivileged user namespace
    # that mktemp fails (EACCES) and the updater aborts before any download
    # — the other half of the first CI run on PR #159 (32/27). Cover /run
    # with a tmpfs the namespace owns, the same pattern as the /usr/sbin
    # tmpfs below; nothing in the sims reads the real /run.
    mount -t tmpfs tmpfs /run || { echo "ERROR: tmpfs mount over /run failed" >&2; exit 1; }
    if [ "$9" != "none" ]; then
      mount -t tmpfs tmpfs /usr/sbin || { echo "ERROR: tmpfs mount over /usr/sbin failed" >&2; exit 1; }
      if [ "$9" = "with-axonwalld" ]; then
        printf "#!/bin/sh\nexit 0\n" > /usr/sbin/axonwalld
        chmod 755 /usr/sbin/axonwalld
      fi
    fi
    PATH="$3:$PATH" SIM_LOG="$4" SIM_MODE="$5" sh "$6" $7 > "$8" 2>&1
    echo "EXIT:$?" >> "$8"
  ' _ "$etcdir" "$cmdline" "$STUBBIN" "$log" "$mode" "$UPDATER" "$args" "$out" "$sbin"
  rm -f /tmp/axonwall-*.deb /tmp/axonwall-*.deb.sha256 /tmp/axonwall-*.deb.sha256.sig /tmp/eluvixos-*.deb /tmp/eluvixos-*.deb.sha256 /tmp/eluvixos-*.deb.sha256.sig
}

check() { # check <case> <description> <command...>
  local name="$1"; shift
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "PASS [$name] $desc" | tee -a "$RESULTS"; PASS=$((PASS+1))
  else
    echo "FAIL [$name] $desc" | tee -a "$RESULTS"; FAIL=$((FAIL+1))
  fi
}

has()    { grep -qF "$1" "$2"; }   # has <needle> <file>
hasnt()  { ! grep -qF "$1" "$2"; } # hasnt <needle> <file>
empty()  { [ ! -s "$1" ]; }
one_line() { [ "$(wc -l < "$1")" = "1" ]; }

# --- cases ----------------------------------------------------------------
# 1. Vault, marker detection: requests the flavor URL, never the NGFW one.
run_case vault-marker "${OUTDIR}/etc-vault" "${OUTDIR}/cmdline-plain" ok
check vault-marker "requests eluvixos-vault_0.11.68_amd64.deb" has 'releases/download/v0.11.68/eluvixos-vault_0.11.68_amd64.deb' "${OUTDIR}/log-vault-marker.txt"
check vault-marker "never requests the NGFW eluvixos_0.11.68 URL" hasnt 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-vault-marker.txt"
check vault-marker "banner reports Edition vault" has 'Edition       : vault' "${OUTDIR}/out-vault-marker.txt"
check vault-marker "download verified (SHA-256 + release signature, test key in fake root)" has 'Verified SHA-256 integrity hash and release signature:' "${OUTDIR}/out-vault-marker.txt"
check vault-marker "stops at the sandbox extract step, not at download" has 'Failed to extract firmware archive' "${OUTDIR}/out-vault-marker.txt"

# 2. K3s-storage, marker detection.
run_case k3s-marker "${OUTDIR}/etc-k3s" "${OUTDIR}/cmdline-plain" ok
check k3s-marker "requests eluvixos-k3s-storage_0.11.68_amd64.deb" has 'releases/download/v0.11.68/eluvixos-k3s-storage_0.11.68_amd64.deb' "${OUTDIR}/log-k3s-marker.txt"
check k3s-marker "never requests the NGFW eluvixos_0.11.68 URL" hasnt 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-k3s-marker.txt"
check k3s-marker "banner reports Edition k3s-storage" has 'Edition       : k3s-storage' "${OUTDIR}/out-k3s-marker.txt"
check k3s-marker "download verified (SHA-256 + release signature, test key in fake root)" has 'Verified SHA-256 integrity hash and release signature:' "${OUTDIR}/out-k3s-marker.txt"

# 3. Vault, cmdline-only detection (no marker; axonwall.edition= form).
run_case vault-cmdline "${OUTDIR}/etc-ngfw" "${OUTDIR}/cmdline-vault" ok
check vault-cmdline "cmdline axonwall.edition=vault requests the flavor URL" has 'releases/download/v0.11.68/eluvixos-vault_0.11.68_amd64.deb' "${OUTDIR}/log-vault-cmdline.txt"
check vault-cmdline "never requests the NGFW URL" hasnt 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-vault-cmdline.txt"

# 4. K3s-storage, cmdline-only detection (axonwall_edition= underscore form).
run_case k3s-cmdline "${OUTDIR}/etc-ngfw" "${OUTDIR}/cmdline-k3s" ok
check k3s-cmdline "cmdline axonwall_edition=k3s-storage requests the flavor URL" has 'releases/download/v0.11.68/eluvixos-k3s-storage_0.11.68_amd64.deb' "${OUTDIR}/log-k3s-cmdline.txt"

# 5. NGFW edition unchanged: historic URL, historic behaviour.
# The fixture has no edition signal, so it takes the positive-evidence
# path (sbin=with-axonwalld): a real NGFW box always has /usr/sbin/axonwalld.
# The no-signal fail-closed side is covered by case 10h below.
run_case ngfw "${OUTDIR}/etc-ngfw" "${OUTDIR}/cmdline-plain" ok "--version 0.11.68" with-axonwalld
check ngfw "requests the eluvixos_0.11.68_amd64.deb URL" has 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-ngfw.txt"
check ngfw "banner reports Edition axonwall" has 'Edition       : axonwall' "${OUTDIR}/out-ngfw.txt"
check ngfw "download verified (SHA-256 + release signature, test key in fake root)" has 'Verified SHA-256 integrity hash and release signature:' "${OUTDIR}/out-ngfw.txt"
check ngfw "loud warning: no edition signal found" has 'no edition signal found' "${OUTDIR}/out-ngfw.txt"

# 6. Fail closed: flavor package unavailable -> E-M1 abort, no NGFW fallback.
run_case vault-fail "${OUTDIR}/etc-vault" "${OUTDIR}/cmdline-plain" fail
check vault-fail "exactly one fetch attempt (the flavor .deb, no .sha256 retry)" one_line "${OUTDIR}/log-vault-fail.txt"
check vault-fail "the one attempt is the flavor URL" has 'releases/download/v0.11.68/eluvixos-vault_0.11.68_amd64.deb' "${OUTDIR}/log-vault-fail.txt"
check vault-fail "never attempts the NGFW URL" hasnt 'eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-vault-fail.txt"
check vault-fail "E-M1 abort message" has 'Could not download or verify release package for v0.11.68' "${OUTDIR}/out-vault-fail.txt"
check vault-fail "no download was verified" hasnt 'Verified SHA-256' "${OUTDIR}/out-vault-fail.txt"
check vault-fail "exits 1" has 'EXIT:1' "${OUTDIR}/out-vault-fail.txt"

# 6b. Bad signature -> fail closed, no extract, no fallback.
# The stub serves a .sig made with the WRONG key, so openssl verify
# fails even though the .deb + .sha256 are fine. This is the negative
# control for the signature branch the other ok-mode cases exercise:
# it proves the updater actually verifies, rather than skipping the
# check. (NEW in the hardened-updater harness update.)
run_case vault-badsig "${OUTDIR}/etc-vault" "${OUTDIR}/cmdline-plain" badsig
check vault-badsig "signature verification failure" has 'release signature verification failed' "${OUTDIR}/out-vault-badsig.txt"
check vault-badsig "no download was verified" hasnt 'Verified SHA-256' "${OUTDIR}/out-vault-badsig.txt"
check vault-badsig "exits 1" has 'EXIT:1' "${OUTDIR}/out-vault-badsig.txt"

# 7. Both markers -> ambiguous, aborts before any fetch.
run_case both-markers "${OUTDIR}/etc-both" "${OUTDIR}/cmdline-plain" ok
check both-markers "ambiguous-marker error" has 'multiple conflicting edition markers exist under /etc/eluvixos/' "${OUTDIR}/out-both-markers.txt"
check both-markers "no fetch attempted" empty "${OUTDIR}/log-both-markers.txt"
check both-markers "exits 1" has 'EXIT:1' "${OUTDIR}/out-both-markers.txt"

# 8. Unknown cmdline edition (edge, vault-branch only) -> fails closed.
run_case edge-cmdline "${OUTDIR}/etc-ngfw" "${OUTDIR}/cmdline-edge" ok
check edge-cmdline "unknown-edition error names edge" has "unknown edition 'edge' in kernel cmdline" "${OUTDIR}/out-edge-cmdline.txt"
check edge-cmdline "no fetch attempted" empty "${OUTDIR}/log-edge-cmdline.txt"
check edge-cmdline "exits 1" has 'EXIT:1' "${OUTDIR}/out-edge-cmdline.txt"

# 9. D-L1 arg parsing still holds (no namespace needed: parsing precedes detection).
OUT9="${OUTDIR}/out-dl1.txt"
sh "$UPDATER" --versoin 0.11.68 > "$OUT9" 2>&1; echo "EXIT:$?" >> "$OUT9"
check dl1 "unknown option --versoin rejected" has "unknown option '--versoin'" "$OUT9"
check dl1 "unknown option exits 1" has 'EXIT:1' "$OUT9"
# D-L1 remainder: a bare invocation (no --version) must fail closed, not
# stage-and-arm the running tree while leaving slot_versions.json stale.
OUT9B="${OUTDIR}/out-dl1-nover.txt"
sh "$UPDATER" > "$OUT9B" 2>&1; echo "EXIT:$?" >> "$OUT9B"
check dl1 "no --version rejected" has "ERROR: --version is required" "$OUT9B"
check dl1 "no --version exits 1" has 'EXIT:1' "$OUT9B"
sh "$UPDATER" --help > "${OUTDIR}/out-help.txt" 2>&1; echo "EXIT:$?" >> "${OUTDIR}/out-help.txt"
check help "--help exits 0" has 'EXIT:0' "${OUTDIR}/out-help.txt"
check help "--help prints usage" has 'Usage: axonwall-update' "${OUTDIR}/out-help.txt"

# 10. D-M9 marker extension: the canonical edition file is read first.
# 10a. Vault box WITH the edition file (and its legacy marker agreeing).
run_case marker-vault-file "${OUTDIR}/etc-vault-file" "${OUTDIR}/cmdline-plain" ok
check marker-vault-file "requests the flavor package" has 'releases/download/v0.11.68/eluvixos-vault_0.11.68_amd64.deb' "${OUTDIR}/log-marker-vault-file.txt"
check marker-vault-file "never requests the NGFW URL" hasnt 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-marker-vault-file.txt"
check marker-vault-file "banner reports Edition vault" has 'Edition       : vault' "${OUTDIR}/out-marker-vault-file.txt"

# 10b. Edition file ALONE (no legacy marker) is enough for the flavor package.
run_case marker-vault-file-only "${OUTDIR}/etc-vault-file-only" "${OUTDIR}/cmdline-plain" ok
check marker-vault-file-only "requests the flavor package" has 'releases/download/v0.11.68/eluvixos-vault_0.11.68_amd64.deb' "${OUTDIR}/log-marker-vault-file-only.txt"
check marker-vault-file-only "never requests the NGFW URL" hasnt 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-marker-vault-file-only.txt"

# 10c. Edition file (vault) wins over a cmdline saying k3s-storage.
run_case marker-file-wins "${OUTDIR}/etc-file-wins" "${OUTDIR}/cmdline-k3s" ok
check marker-file-wins "requests the vault flavor package, not k3s-storage" has 'releases/download/v0.11.68/eluvixos-vault_0.11.68_amd64.deb' "${OUTDIR}/log-marker-file-wins.txt"
check marker-file-wins "no k3s-storage URL fetched" hasnt 'k3s-storage' "${OUTDIR}/log-marker-file-wins.txt"

# 10d. Edition file vs legacy marker contradiction -> fail closed, no fetch.
run_case marker-contradict "${OUTDIR}/etc-contradict" "${OUTDIR}/cmdline-plain" ok
check marker-contradict "contradiction error" has "a legacy edition marker disagrees" "${OUTDIR}/out-marker-contradict.txt"
check marker-contradict "no fetch attempted" empty "${OUTDIR}/log-marker-contradict.txt"
check marker-contradict "exits 1" has 'EXIT:1' "${OUTDIR}/out-marker-contradict.txt"

# 10e. Garbage edition file -> fail closed, no fetch.
run_case marker-garbage "${OUTDIR}/etc-garbage" "${OUTDIR}/cmdline-plain" ok
check marker-garbage "garbage-value error names bogus" has "contains 'bogus'" "${OUTDIR}/out-marker-garbage.txt"
check marker-garbage "no fetch attempted" empty "${OUTDIR}/log-marker-garbage.txt"
check marker-garbage "exits 1" has 'EXIT:1' "${OUTDIR}/out-marker-garbage.txt"

# 10f. Empty edition file falls through to the legacy marker (vault).
run_case marker-empty-file "${OUTDIR}/etc-empty-file" "${OUTDIR}/cmdline-plain" ok
check marker-empty-file "requests the flavor package via the legacy marker" has 'releases/download/v0.11.68/eluvixos-vault_0.11.68_amd64.deb' "${OUTDIR}/log-marker-empty-file.txt"
check marker-empty-file "never requests the NGFW URL" hasnt 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-marker-empty-file.txt"

# 10g. No signal at all, but positive NGFW evidence (fake /usr/sbin/axonwalld
# over a tmpfs, so the host's /usr/sbin is untouched): the NGFW path is
# taken LOUDLY, telling the operator to create the edition file.
run_case nosignal-evidence "${OUTDIR}/etc-nosignal" "${OUTDIR}/cmdline-plain" ok "--version 0.11.68" with-axonwalld
check nosignal-evidence "takes the NGFW URL on positive evidence" has 'releases/download/v0.11.68/eluvixos_0.11.68_amd64.deb' "${OUTDIR}/log-nosignal-evidence.txt"
check nosignal-evidence "loud warning: no edition signal found" has 'no edition signal found' "${OUTDIR}/out-nosignal-evidence.txt"
check nosignal-evidence "warning tells the operator to create the edition file" has 'Create /etc/eluvixos/edition' "${OUTDIR}/out-nosignal-evidence.txt"
check nosignal-evidence "download verified (SHA-256 + release signature, test key in fake root)" has 'Verified SHA-256 integrity hash and release signature:' "${OUTDIR}/out-nosignal-evidence.txt"
check nosignal-evidence "stops at the sandbox extract step, not at download" has 'Failed to extract firmware archive' "${OUTDIR}/out-nosignal-evidence.txt"

# 10h. No signal at all and no axonwalld: fail closed, never the NGFW download.
run_case nosignal-fail "${OUTDIR}/etc-nosignal" "${OUTDIR}/cmdline-plain" ok "--version 0.11.68" empty
check nosignal-fail "cannot-determine-edition error" has 'cannot determine the installed edition' "${OUTDIR}/out-nosignal-fail.txt"
check nosignal-fail "error tells the operator to create the edition file" has 'Create /etc/eluvixos/edition' "${OUTDIR}/out-nosignal-fail.txt"
check nosignal-fail "no fetch attempted" empty "${OUTDIR}/log-nosignal-fail.txt"
check nosignal-fail "exits 1" has 'EXIT:1' "${OUTDIR}/out-nosignal-fail.txt"

echo "---"
echo "Outputs in: $OUTDIR"
echo "PASS: $PASS  FAIL: $FAIL"
[ "$FAIL" = "0" ]
