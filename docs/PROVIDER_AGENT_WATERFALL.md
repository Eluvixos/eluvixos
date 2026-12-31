# EluvixProviderAgent — Zero-Idle GPU Waterfall (Wave 3 D29)

Opt-in unprivileged worker unit connecting idle EluvixOS rack GPUs to **Billama 4.1** compute clearinghouse jobs with local-workload preemption.

## Runtime Artifacts

- **Worker bundle:** `/usr/lib/eluvixos/provider-agent/agent.mjs` (self-contained ESM bundle, zero native addon dependencies)
- **Systemd unit:** `eluvix-provider-agent.service` (disabled by default; never auto-enabled in `postinst`)
- **Service account:** `eluvixos-provider` via `/usr/lib/sysusers.d/eluvix-provider-agent.conf` (`StateDirectory=eluvixos-provider`)
- **Configuration template:** `/etc/eluvixos/provider-agent.env.example` (mode `0640`)

## Activation (Disabled by Default)

1. Provision credentials in `/etc/eluvixos/provider-agent.env` (`0640`, `root:eluvixos-provider`) from `/etc/eluvixos/provider-agent.env.example`:
   - `BILLAMA_API_URL`
   - `BILLAMA_NODE_ID`
   - `BILLAMA_NODE_TOKEN`
   - `BILLAMA_TELEMETRY_SIGNING_KEY` (Ed25519 PEM private key or HMAC-SHA256 secret for signed Proof-of-Telemetry)
   - `ELUVIX_ROUTER_HEALTH_URL` (default `http://127.0.0.1:3588/health`)
   - `ELUVIX_DAEMON_SOCKET_OR_URL` (default `http://127.0.0.1:9440/api/v1/status`)
   - `ELUVIX_GPU_VENDOR` (`nvidia`, `amd`, or `cpu`; default `cpu`)
   - `ELUVIX_LASTKV_PORT` (default `8008` — probed on `nvidia` hosts to advertise `lastkv-1l` & `ctx-256k`)
   - `ELUVIX_PREEMPT_ACTIVE_REQUESTS_MAX` (default `1`)
   - `ELUVIX_POLL_INTERVAL_MS` (default `5000`)
   - `ELUVIX_RESUME_COOLDOWN_MS` (default `15000`)
2. Enable and start the unit:
   ```bash
   systemctl enable --now eluvix-provider-agent.service
   ```

## Preemption, Settlement & Canary Audits

- **Local-Workload Preemption:** Polls local `:3588` / `eluvixd` utilization. Whenever local sovereign requests are active or load crosses threshold, transitions immediately to `PAUSED_LOCAL_PREEMPTION`, aborts external grid claim polling, and notifies Billama via signed heartbeat. Resumes `IDLE_AVAILABLE` only after `ELUVIX_RESUME_COOLDOWN_MS`.
- **LastKV Capability Advertisement:** On `ELUVIX_GPU_VENDOR=nvidia` hosts, each heartbeat probes `http://127.0.0.1:${ELUVIX_LASTKV_PORT:-8008}/health` (`1500 ms` timeout) and appends `capabilities: ["lastkv-1l", "ctx-256k"]` when healthy so Billama prefers the node for `>=16K` prompt streams (leaving the signed `TelemetryPayload` canonical fields unchanged).
- **Signed Proof-of-Telemetry (PoT):** Signs each heartbeat/completion payload (`nodeId`, `timestamp`, `zeroIdleState`, `jobId`, `outputDigest`) with Ed25519 (or HMAC-SHA256 fallback) over canonical sorted JSON.
- **Exact Settlement Split:** **18%** platform take / **82%** provider payout computed in integer micro-units (`1e6` per USD, zero floating-point drift) in `billama/lib/nodes/settlement.ts`.
- **2% Canary Audits:** Deterministic SHA-256 2% sampling writes `CanaryAudit` rows; mismatches atomically trigger `CanaryClawback` inside a Prisma transaction.
