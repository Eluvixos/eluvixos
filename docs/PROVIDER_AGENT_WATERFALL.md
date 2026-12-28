# EluvixProviderAgent — Zero-Idle GPU Waterfall (Wave 3 D29)

Opt-in worker unit connecting idle EluvixOS rack GPUs to **Billama 4.1** compute clearinghouse jobs with local-workload preemption.

## Activation (Disabled by Default)

1. Provision credentials in `/etc/eluvixos/provider-agent.env` (`0600`):
   - `BILLAMA_API_URL`
   - `BILLAMA_API_KEY`
   - `BILLAMA_NODE_SIGNING_KEY_PATH` (for signed PoT telemetry)
2. Enable and start the unit:
   ```bash
   systemctl enable --now eluvix-provider-agent.service
   ```

## Preemption, Settlement & Canary Audits

- **Local-Workload Preemption:** Sets `ENABLE_ZERO_IDLE_YIELD=1` and pauses/drains external jobs whenever local EluvixOS inference demand spikes.
- **Exact Settlement Split:** **18%** platform take / **82%** provider payout computed in integer micro-units (`1e6` per USD, zero floating-point drift) in `billama/lib/nodes/settlement.ts`.
- **2% Canary Audits:** Deterministic SHA-256 2% sampling writes `CanaryAudit` rows; mismatches atomically trigger `CanaryClawback` inside a Prisma transaction.
