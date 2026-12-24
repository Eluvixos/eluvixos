// VOW "ACTIVE PLATFORM" badge gating (R4-C-M1 residual).
//
// The badge used to render from the `vigilant-octo-waffle` DesiredState
// flag alone; the round-4 fix gated it on the live K3s cluster pulse.
// But `pulse.available` proves only that the Kubernetes API answers —
// it says nothing about ArgoCD or FluxCD, which is what the badge
// advertises ("Dual ArgoCD + FluxCD Engine"). The daemon now reports a
// dedicated probe, `pulse.gitOpsEngines`, with the live availability of
// each engine's core deployments (see `gitOpsEnginesFromDeployments` in
// `apps/eluvixd/engine/k3s_explorer.go`). This module is the UI half:
// 'live' requires the pulse AND every GitOps engine the user actually
// enabled to be ready. Anything else is 'unknown' — never live.

import type { K3sClusterPulse, K3sGitOpsEnginePulse } from '@/components/k3s/types';

export type VowLiveState = 'standby' | 'checking' | 'live' | 'unknown';

/** VOW catalog app ids that are GitOps engines (see `VOW_APP_CATALOG`). */
export const VOW_GITOPS_ENGINE_IDS = ['argocd', 'flux'] as const;

const ENGINE_LABELS: Record<string, string> = {
  argocd: 'ArgoCD',
  flux: 'FluxCD',
};

export function gitOpsEngineLabel(engine: string): string {
  return ENGINE_LABELS[engine] ?? engine;
}

/**
 * Human-readable problems with the enabled GitOps engines, from the
 * daemon's dedicated probe. Empty means every enabled engine is ready.
 * A missing probe field (daemon older than the probe) or a missing
 * engine entry is a problem, not a pass — fail closed.
 */
export function gitOpsEngineIssues(
  pulse: K3sClusterPulse,
  enabledApps: readonly string[],
): string[] {
  const enabledEngines = VOW_GITOPS_ENGINE_IDS.filter((id) => enabledApps.includes(id));
  if (enabledEngines.length === 0) {
    return [];
  }
  if (!pulse.gitOpsEngines) {
    return ['GitOps engine probe unavailable (daemon predates the probe)'];
  }
  const byEngine = new Map<string, K3sGitOpsEnginePulse>();
  for (const eng of pulse.gitOpsEngines) {
    byEngine.set(eng.engine, eng);
  }
  const issues: string[] = [];
  for (const id of enabledEngines) {
    const label = gitOpsEngineLabel(id);
    const eng = byEngine.get(id);
    if (!eng) {
      issues.push(`${label} probe missing from the cluster pulse`);
      continue;
    }
    if (eng.status === 'ready') {
      continue;
    }
    if (eng.status === 'notInstalled') {
      issues.push(`${label} is enabled but not installed`);
      continue;
    }
    const down = eng.deployments.filter((d) => !d.ready).map((d) => d.name);
    issues.push(
      down.length > 0
        ? `${label} is degraded (${down.join(', ')} not available)`
        : `${label} is degraded`,
    );
  }
  return issues;
}

export function resolveVowLiveState(input: {
  vowEnabled: boolean;
  pulse: K3sClusterPulse | null;
  pulseFailed: boolean;
  enabledApps: readonly string[];
}): { state: VowLiveState; gitOpsIssues: string[] } {
  const { vowEnabled, pulse, pulseFailed, enabledApps } = input;
  if (!vowEnabled) {
    return { state: 'standby', gitOpsIssues: [] };
  }
  if (pulseFailed) {
    return { state: 'unknown', gitOpsIssues: [] };
  }
  if (pulse === null) {
    return { state: 'checking', gitOpsIssues: [] };
  }
  if (!pulse.available) {
    return { state: 'unknown', gitOpsIssues: [] };
  }
  const gitOpsIssues = gitOpsEngineIssues(pulse, enabledApps);
  if (gitOpsIssues.length > 0) {
    return { state: 'unknown', gitOpsIssues };
  }
  return { state: 'live', gitOpsIssues: [] };
}
