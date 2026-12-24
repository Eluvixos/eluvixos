import { describe, expect, it } from 'vitest';
import type { K3sClusterPulse, K3sGitOpsEnginePulse } from '@/components/k3s/types';
import { gitOpsEngineIssues, resolveVowLiveState } from '@/lib/vow-live';

function engine(
  id: string,
  status: K3sGitOpsEnginePulse['status'],
  down: string[] = [],
): K3sGitOpsEnginePulse {
  const core = id === 'argocd'
    ? ['argocd-server', 'argocd-application-controller', 'argocd-repo-server']
    : ['source-controller', 'kustomize-controller', 'helm-controller'];
  return {
    engine: id,
    namespace: id === 'argocd' ? 'argocd' : 'flux-system',
    status,
    deployments: core.map((name) => ({
      name,
      desired: 1,
      available: down.includes(name) ? 0 : 1,
      ready: !down.includes(name),
    })),
  };
}

function pulse(overrides: Partial<K3sClusterPulse> = {}): K3sClusterPulse {
  return {
    available: true,
    timestamp: '2026-11-29T00:00:00Z',
    metricsAvailable: false,
    cniPlugin: 'flannel',
    k3sVersion: 'v1.32.3+k3s1',
    counts: {
      nodesReady: 1,
      nodesTotal: 1,
      nodesCordoned: 0,
      podsRunning: 1,
      podsPending: 0,
      podsFailed: 0,
      podsSucceeded: 0,
      podsUnknown: 0,
      podsTotal: 1,
      totalRestarts: 0,
      deploymentsReady: 0,
      deploymentsTotal: 0,
      statefulSetsReady: 0,
      statefulSetsTotal: 0,
      daemonSetsReady: 0,
      daemonSetsTotal: 0,
      jobsActive: 0,
      jobsSucceeded: 0,
      jobsFailed: 0,
      cronJobsTotal: 0,
      servicesTotal: 0,
      ingressesTotal: 0,
      pvcsBound: 0,
      pvcsTotal: 0,
      pvsTotal: 0,
      storageClassesTotal: 0,
      namespacesTotal: 0,
      configMapsTotal: 0,
      secretsTotal: 0,
      networkPoliciesTotal: 0,
      hpasTotal: 0,
      crdsTotal: 0,
      warningEventsCount: 0,
      normalEventsCount: 0,
    },
    podPhaseDistribution: [],
    namespaceStats: [],
    nodes: [],
    storageByClass: [],
    topRestartingPods: [],
    topResourcePods: [],
    recentEvents: [],
    workloadsSummary: [],
    servicesSummary: [],
    ingressesSummary: [],
    pvcsSummary: [],
    topology: { nodes: [], edges: [] },
    gitOpsEngines: [engine('argocd', 'ready'), engine('flux', 'ready')],
    ...overrides,
  };
}

describe('resolveVowLiveState (R4-C-M1 residual: dedicated GitOps probe)', () => {
  it('is live only when the pulse is up AND every enabled engine is ready', () => {
    expect(
      resolveVowLiveState({
        vowEnabled: true,
        pulse: pulse(),
        pulseFailed: false,
        enabledApps: ['argocd', 'certmanager'],
      }).state,
    ).toBe('live');
  });

  it('is unknown when an enabled engine is degraded, even with a live pulse', () => {
    const res = resolveVowLiveState({
      vowEnabled: true,
      pulse: pulse({
        gitOpsEngines: [engine('argocd', 'degraded', ['argocd-server']), engine('flux', 'ready')],
      }),
      pulseFailed: false,
      enabledApps: ['argocd', 'certmanager'],
    });
    expect(res.state).toBe('unknown');
    expect(res.gitOpsIssues).toEqual(['ArgoCD is degraded (argocd-server not available)']);
  });

  it('is unknown when an enabled engine is not installed, even with a live pulse', () => {
    const res = resolveVowLiveState({
      vowEnabled: true,
      pulse: pulse({ gitOpsEngines: [engine('argocd', 'notInstalled'), engine('flux', 'ready')] }),
      pulseFailed: false,
      enabledApps: ['argocd', 'certmanager'],
    });
    expect(res.state).toBe('unknown');
    expect(res.gitOpsIssues).toEqual(['ArgoCD is enabled but not installed']);
  });

  it('is unknown when the daemon predates the probe (no gitOpsEngines field)', () => {
    const p = pulse();
    delete (p as Partial<K3sClusterPulse>).gitOpsEngines;
    const res = resolveVowLiveState({
      vowEnabled: true,
      pulse: p,
      pulseFailed: false,
      enabledApps: ['argocd'],
    });
    expect(res.state).toBe('unknown');
    expect(res.gitOpsIssues).toEqual([
      'GitOps engine probe unavailable (daemon predates the probe)',
    ]);
  });

  it('does not require an engine the user did not enable', () => {
    // Flux is down, but only ArgoCD is enabled: still live.
    expect(
      resolveVowLiveState({
        vowEnabled: true,
        pulse: pulse({ gitOpsEngines: [engine('argocd', 'ready'), engine('flux', 'degraded')] }),
        pulseFailed: false,
        enabledApps: ['argocd'],
      }).state,
    ).toBe('live');
  });

  it('needs no engine when none is enabled — the pulse alone gates live', () => {
    expect(
      resolveVowLiveState({
        vowEnabled: true,
        pulse: pulse({ gitOpsEngines: [engine('argocd', 'notInstalled')] }),
        pulseFailed: false,
        enabledApps: ['certmanager'],
      }).state,
    ).toBe('live');
  });

  it('keeps the pre-existing standby / checking / unknown states', () => {
    expect(
      resolveVowLiveState({ vowEnabled: false, pulse: pulse(), pulseFailed: false, enabledApps: ['argocd'] })
        .state,
    ).toBe('standby');
    expect(
      resolveVowLiveState({ vowEnabled: true, pulse: null, pulseFailed: false, enabledApps: ['argocd'] })
        .state,
    ).toBe('checking');
    expect(
      resolveVowLiveState({ vowEnabled: true, pulse: pulse({ available: false }), pulseFailed: false, enabledApps: ['argocd'] })
        .state,
    ).toBe('unknown');
    expect(
      resolveVowLiveState({ vowEnabled: true, pulse: pulse(), pulseFailed: true, enabledApps: ['argocd'] })
        .state,
    ).toBe('unknown');
  });
});

describe('gitOpsEngineIssues', () => {
  it('names the down core deployment', () => {
    expect(
      gitOpsEngineIssues(
        pulse({
          gitOpsEngines: [engine('argocd', 'ready'), engine('flux', 'degraded', ['helm-controller'])],
        }),
        ['argocd', 'flux'],
      ),
    ).toEqual(['FluxCD is degraded (helm-controller not available)']);
  });
});
