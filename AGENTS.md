<!-- BEGIN:turborepo-agent-rules -->

# This is NOT the Turborepo you know

Turborepo configuration, task behavior, and CLI commands can vary between installed versions and may differ from your training data. Resolve the `turbo` package from this file's directory or relevant workspace; in monorepos, it may not be visible from the repository root. For example, run `node -p "require.resolve('turbo/package.json')"` from a workspace that depends on `turbo`.

Read `docs/README.md` inside that installed package first, then read the relevant pages from its `docs/` directory before changing Turborepo configuration or commands. Heed deprecation notices. These bundled docs match the installed package version and are available without network access.

This block is written and re-added by `turbo` before repository-scoped commands when an AI agent is detected. In the Turborepo source repository, its template is defined in `crates/turborepo-cli/src/cli/agent_guidance.rs`. Removing the managed block while updates are enabled means a later qualifying invocation will add it again. Set `"agentGuidance": false` in the root `turbo.json` or `turbo.jsonc` to opt out; this does not remove an existing block. Keep the block committed with your work to avoid an uncommitted change on the next agent invocation.
<!-- END:turborepo-agent-rules -->

## Releases & `eluvix.com` Submodule

Always update and push the `eluvix.com/` git submodule whenever releasing a new tag (`vX.Y.Z`).

- **Single source of truth**: `eluvix.com/src/data/releases.json` (`releases[0]` drives `RELEASE_VERSION`, `RELEASE_TAG`, `RELEASE_DATE`, asset download URLs, and the active changelog entry exported by `eluvix.com/src/lib/release.ts` via `@/lib/release`). Import from `@/lib/release` rather than hardcoding current version strings or dates in components or docs.
- **Release workflow**:
  1. Update feature documentation in `eluvix.com/docs/src/content/docs/` (the `Eluvixos/docs` MDX submodule) if user-facing docs changed.
  2. Prepare or pass release highlights for `X.Y.Z` using `eluvix.com/src/data/releases.json` directly, `--notes-file <file.md>`, `--highlight "<bullet>"`, or `--edit-notes` (omitting notes flags drafts highlights automatically from `git log` commits since the previous tag).
  3. Run `./scripts/release-tagger.sh <patch|minor|major|X.Y.Z> --push` — it syncs `eluvix.com` via `scripts/sync-website-release.mjs`, typechecks `eluvix.com`, commits and pushes `eluvix.com` first, then commits the updated `eluvix.com` gitlink and pushes `main` + tag `vX.Y.Z`.
- **Completion criteria**: `eluvix.com` has a pushed commit on `origin/main` whose `src/data/releases.json[0].version` matches `X.Y.Z`, the parent release commit records that `eluvix.com` gitlink, and tag `vX.Y.Z` is pushed to `origin`.


## Lab & Cluster Inventory (`.hosts`)

- Read `.hosts` (gitignored; template in `.hosts.example`) for SSH targets, usernames, roles, WireGuard networks, floating HA VIPs, and Edge UKI addresses.
- **Floating HA VIPs**: Never SSH directly to a floating VIP when targeting a specific HA master — use the node's own static IP from `.hosts`.
- **Edge UKIs (Zero-Shell)**: Edge UKIs have no SSH daemon and are never configured directly. Use the paired `full-eluvixos` host listed under `Managed By` in `.hosts`.

## Hosted Edge UKI Architecture (AI Agent Instructions)

When working on an EluvixOS Host paired with a Hosted Axonwall Edge UKI VM (e.g. `host-01` hosting `edge-01`):

- **Zero-Shell Edge UKI**: The Hosted Edge UKI owns the WAN interface and active LAN gateway VIP, but has **no SSH** and is **never configured directly**.
- **Configure via the EluvixOS Host**: All firewall, NAT/port-forward, and routing changes must be made on the **EluvixOS Host** (`/etc/eluvixos/virt.yaml` + `/etc/eluvixos/firewall.yaml`, then `axonwallctl validate && axonwallctl apply`, or via the host Web UI). `axonwalld` automatically pushes `DesiredState` over mTLS to the Hosted Edge UKI (`[SubordinateSync] Pushed updated DesiredState over mTLS to Hosted Edge UKI`), and `axonwall-controller`'s `syncSatelliteDesiredState` compiles the Edge UKI's `nftables` ruleset from `hostedEdge.portForwards` in `/etc/eluvixos/virt.yaml` (`POST /api/v1/fleet/sync`).
- **Port Forwards Require `hostedEdge.portForwards` (Edge UKI) + Host Firewall Rules**: Adding rules only to `/etc/eluvixos/firewall.yaml` does NOT open WAN port forwards on the Hosted Edge UKI — you must add `{ proto, wanPort, targetIp, targetPort }` under `hostedEdge.portForwards` in `/etc/eluvixos/virt.yaml` for the Hosted Edge UKI to forward WAN traffic, plus any matching `nat:` `type: dnat` and post-DNAT `wan` `pass` rules in `/etc/eluvixos/firewall.yaml` if also forwarding via the host.
- **Single-Node Edge VRRP vs. Host Authority**: On a single EluvixOS Host with Hosted Edge UKI failover (`peerAddress: ""`), Keepalived `BACKUP` only means the Edge UKI holds the LAN VIP — the host's `/etc/eluvixos/ha.yaml` and `/etc/eluvixos/managed/ha_config.json` must remain `nodeRole: master` / `role: master` so OpenLDAP/identity and config writes are not blocked.

### Mandatory Hosted Edge UKI Cutover Pre-Flight Checklist

Before promoting any EluvixOS Host to run a Hosted Edge UKI (`hostedEdge.enabled: false -> true`), always complete these steps in order:

1. **Plugins & hypervisor**: Enable `libvirt`, `high-availability`, `fleet-controller`, and `core-virt`, and verify `virsh uri` succeeds. Check daemon errors — `axonwallctl plugin enable` fails non-zero if the daemon rejects the action.
2. **Generate canonical YAML**: Run `axonwallctl edge init --hostname <host> --edge-hostname <edge> --wan <wan> --lan <lan> --lan-cidr <cidr> --runtime libvirt --clone-wan-mac` (use `--dry-run` first) to prevent schema typos (`ipv4Gateway`, `hostDevice`, `hostDevices`).
3. **Rotate Hub TLS cert SANs**: Run `axonwall-rotate-hub-cert` and verify `hub.crt` contains `DNS:<hostname>` and `IP:<hostAddress>`.
4. **Run preflight & validate**: Run `axonwallctl edge preflight` and `axonwallctl validate` (resolve any unknown-key warnings). `axonwallctl apply` runs preflight automatically on `false -> true` transitions unless `--skip-preflight` is passed.
5. **Verify post-cutover state**: Confirm `virsh list --all` shows the Edge UKI running, confirm `ha.nodeRole` remains `master`, and confirm `[SubordinateSync]` reports `>= 1` connected Hosted Edge UKI subordinate (not `0`).

### Mandatory Hosted Edge UKI Upgrade & Migration Gates

Before upgrading, migrating, or rebooting **any** Hosted Edge UKI appliance (`cosmo`, `ichabod`, or any `hostedEdge.enabled: true` host), you **MUST** read and follow [`docs/hosted-edge-upgrade-postmortem.md`](docs/hosted-edge-upgrade-postmortem.md). Specifically:

- **Disable `autoUpdate` first** on the running host so an old `axonwalld` cannot stage a competing BE and overwrite `zpool bootfs` during your staging window.
- **Prevent `br-wan` / WAN NIC MAC collisions**: `hostedEdge.wan.macAddress` is used inside the guest UKI while libvirt gives host-side `vnet0` an `fe:` prefix; ensure the physical WAN NIC and `br-wan` have distinct MACs so the Linux bridge does not drop frames with `received packet on vnet0 with own address as source address`.
- **Verify persistent `/var/lib/eluvixos/hosted-edge-100/` files** and `/etc/fstab` (`zroot/data/axonwall` -> `/var/lib/eluvixos`, empty mountpoint) inside the staged BE before reboot.
- **Never declare success without `ping 1.1.1.1` AND `ROOT=<target_be>`**: Pinging the Edge UKI's LAN IP only proves LAN reachability, not WAN routing. If a boot fails and rolls back, mount the failed BE and inspect `journalctl -D <mnt>/var/log/journal` before touching anything else.

<!-- repospec:start -->
## RepoSpec Immutable Specification Rules (axonwall)

1. **Immutable Spec Rule (Code Mode)**:
   - `SPEC.md`, `specs/`, `.specify/memory/constitution.md`, and `.spec-repo` are governed in a separate specification repository (`strategy: submodule`).
   - While working on code implementation, you MUST NOT edit, delete, chmod, or unlink specification files or symlinks, and you MUST NOT weaken worked input/output examples to make failing code pass.
2. **Vigil Self-Verification Rule**:
   - Check your implementation directly by running the program's real entrypoints against every **Worked Input/Output Example** in `SPEC.md` and `specs/*/spec.md`.
   - Keep functions cohesive and modular (`<= 80` lines) to prevent codebase erosion.
3. **Spec-First Escalation Workflow (Spec Kit + RepoSpec)**:
   - If a requirement is impossible, ambiguous, or needs to change, STOP coding and report the discrepancy.
   - To legitimately evolve the specification:
     1. Unlock Spec Mode: `repospec mode spec --branch spec/<feature>`
     2. Update the spec using Spec Kit: `/speckit.specify` -> `/speckit.clarify` -> `/speckit.plan`
     3. Validate & re-lock before coding: `repospec lint --strict && repospec mode code --commit -m "spec: <summary>"`
     4. Implement against the locked spec: `/speckit.implement`
<!-- repospec:end -->
