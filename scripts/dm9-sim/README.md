# D-M9 updater simulation harness

Self-contained checks for the D-M9 edition-aware updater
(`packaging/iso/config/includes.chroot/usr/local/bin/axonwall-update`)
and the flavor `.deb` builds (`packaging/debian/build-deb.sh`).

Promoted from the scratch harness used in the round-5 follow-up batch
(`~/scratch/axonwall-bughunt5-followups/dm9-harness/`); the scripts are
unchanged apart from the repo-relative paths (see below) and still carry
the same checks and expectations. No fixture files are committed: both
scripts generate everything they need per run (test signing keypairs,
fake `/etc/eluvixos` roots, fake `/proc/cmdline` files, stub `curl`,
fake upstream binaries) and write it outside the repo tree.

## What it proves

- `run-sim.sh` — **61 checks.** Runs the updater in an unprivileged
  mount namespace (`unshare -rm`) with a fake `/etc/eluvixos` (edition
  marker + version file + a per-run test release-signing keypair) and a
  stub `curl` that serves a fake `.deb` + matching `.sha256` + detached
  `.sha256.sig`, fails every fetch (`SIM_MODE=fail`), or serves a `.sig`
  made with the wrong key (`SIM_MODE=badsig`). It never touches the
  network. Covers: flavor-URL selection by marker, by canonical
  `/etc/eluvixos/edition` file, and by kernel cmdline; the NGFW path on
  positive evidence; fail-closed on download failure, bad signature,
  ambiguous markers, contradictory markers, garbage/empty edition
  files, unknown cmdline editions, and no-signal-no-evidence; plus the
  `--help`/unknown-option parsing checks.
- `run-build-test.sh` — **71 checks** (66 + 5 `ngfw-deb` content checks
  that only run when the NGFW `.deb` builds; see below). Builds the
  vault and k3s-storage `.deb`s with a throwaway copy of
  `build-deb.sh` whose seven pinned upstream SHA-256s are replaced with
  the SHAs of local fake binaries served by a stub `curl`, then inspects
  both `.deb`s (control fields, payload lists, the canonical edition
  file, and the absence of every other edition's payload). The real
  `build-deb.sh` is never modified. No network is touched.

## Running it

From anywhere (the scripts anchor on their own directory, never the
caller's cwd):

```sh
./scripts/dm9-sim/run-sim.sh
./scripts/dm9-sim/run-build-test.sh
```

Each script prints `PASS: N  FAIL: 0` and exits non-zero on any failure.
Per-run outputs (results, logs, keys, fixtures, `.deb` inspections) go
to `${DM9_SIM_OUTDIR:-${TMPDIR:-/tmp}/dm9-sim-<pid>}` — never into the
checkout, so nothing a run writes is ever committed. Old runs under
`/tmp` can just be deleted.

## Prerequisites

- `bash`, `openssl`, `unshare` (util-linux), `dpkg-deb`, `tar`, `node`
  (only used to read the version from the root `package.json`).
- The mount point `/etc/eluvixos` must exist on the host: every sim case
  bind-mounts its fake root over it, and a bind mount needs its target.
  A clean machine has no `/etc/eluvixos` — create it once with
  `sudo mkdir -p /etc/eluvixos` (the CI workflow does this before the
  sims). `run-sim.sh` fails fast with a clear error when it is missing.
  Inside each case the updater also gets a tmpfs over `/run`, because the
  updater creates its secure workspace with `mktemp -d` under `/run` and
  `/run` is not writable inside an unprivileged user namespace.
- `run-build-test.sh` needs the real daemon binary built first — the
  `.deb` builder fails closed without it (section 4 of
  `packaging/debian/build-deb.sh`):
  ```sh
  cd apps/eluvixd && CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/axonwalld .
  ```
- The NGFW leg of the build test only builds — and only then runs its
  5 `ngfw-deb` content checks — when `apps/axonwall/.next/standalone`
  exists (a Next.js production build, e.g. `pnpm build`). Without it
  the harness takes its documented `ui-gate` outcome and reports
  66 checks instead of 71; that is the harness's own accepted outcome,
  not a skipped check. CI builds the JS apps first so all 71 run.

## Overrides (environment)

- `WT` — alternate repo root (another checkout/worktree) for both
  scripts. Default: the repo containing `scripts/dm9-sim/`.
- `AXONWALL_UPDATE_SCRIPT` — path of the updater binary `run-sim.sh`
  tests. Default: `${WT}/packaging/iso/config/includes.chroot/usr/local/bin/axonwall-update`.
- `DM9_SIM_OUTDIR` — where a run writes its outputs. Default:
  `${TMPDIR:-/tmp}/dm9-sim-<pid>`.
- `TMPDIR` — base for the default per-run output dir.

## CI

`.github/workflows/dm9-sim.yml` runs both scripts on `ubuntu-24.04`
on pushes to `main` and on pull requests touching the updater, the
`.deb` builder, the daemon, the Next.js app, or this harness. It builds
the JS apps (so the NGFW leg runs) and `apps/eluvixd/bin/axonwalld`
first, and asserts the exact counts (`PASS: 61  FAIL: 0` /
`PASS: 71  FAIL: 0`) so a future change that silently drops checks
fails the job instead of going green on fewer checks. Bump those
numbers in the workflow when a check is intentionally added or removed.

Runner capability: the sims need unprivileged user+mount namespaces
(`unshare -rm`). The workflow probes for that first; on Ubuntu 24.04
the AppArmor restriction `kernel.apparmor_restrict_unprivileged_userns`
can block it, in which case the job relaxes that one sysctl with `sudo`
and re-probes, and fails closed if namespaces are still unavailable.
Verified on the first CI run (PR #159, run 46175079255): `unshare -rm`
works on the GitHub-hosted runner after the sysctl relaxation. That run
also caught the two environment gaps the harness now covers — the missing
`/etc/eluvixos` mount point (created by the workflow) and the updater's
`/run` workspace not being writable inside the namespace (tmpfs over
`/run` per case) — which had failed 27 of the 59 checks with no updater
defect involved.
