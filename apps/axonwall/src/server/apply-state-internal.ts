import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { compileNftables, type CompileNftablesOptions } from '@axonwall/lib/compile/nft';
import { lintRuleset } from '@axonwall/lib/lint';
import type { DesiredState } from '@axonwall/lib/schemas';
import { callAgentApi, callAgentApiDetailed } from './agent-client';
import { getEtcConfigDir, getPersistConfigDir, isApplianceRuntime, isDevRuntime, readHostOSRelease } from './dev-paths';
import {
  getDesiredStateInternal,
  invalidateDesiredStateCacheInternal,
  persistDesiredStateToDisk,
  prepareDesiredStateBundle,
  readAllYamlConfigFiles,
} from './desired-state-internal';
import { assertHaMasterForWrite, getHaWriteStatusFromState } from './ha-guard';

const HA_SYNCED_SECTIONS = [
  'firewall',
  'nat',
  'aliases',
  'dhcp',
  'dns',
  'vpn',
  'services',
  'routing',
  'security',
] as const;

function readFirstNonEmptyFile(candidates: string[]): string | undefined {
  for (const candidate of Array.from(new Set(candidates))) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const val = fs.readFileSync(candidate, 'utf8').trim();
      if (val) return val;
    } catch {}
  }
  return undefined;
}

function readEnvFileVar(filePath: string, key: string): string | undefined {
  try {
    if (!fs.existsSync(filePath)) return undefined;
    const raw = fs.readFileSync(filePath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const clean = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
      if (!clean.startsWith(`${key}=`)) continue;
      const val = clean.slice(key.length + 1).trim().replace(/^(['"])(.*)\1$/, '$2').trim();
      if (val) return val;
    }
  } catch {}
  return undefined;
}

export function resolveHostedEdgeCompileOptions(): CompileNftablesOptions {
  const etcDir = getEtcConfigDir();
  const persistDir = getPersistConfigDir();
  const envCandidates = Array.from(
    new Set([
      path.join(etcDir, 'controller.env'),
      path.join(persistDir, 'controller.env'),
    ]),
  );
  const ztpToken =
    process.env.AXONWALL_ZTP_TOKEN?.trim() ||
    readFirstNonEmptyFile([
      path.join(etcDir, 'ztp.token'),
      path.join(persistDir, 'ztp.token'),
    ]) ||
    envCandidates.map((p) => readEnvFileVar(p, 'AXONWALL_ZTP_TOKEN')).find(Boolean);
  const caCertPem = readFirstNonEmptyFile([
    path.join(etcDir, 'certs', 'ca.crt'),
    path.join(persistDir, 'certs', 'ca.crt'),
  ]);
  return {
    ...(ztpToken ? { hostedEdgeZtpToken: ztpToken } : {}),
    ...(caCertPem ? { hostedEdgeCaCertPem: caCertPem } : {}),
  };
}

export type DaemonBundleFile = {
  path: string;
  content: string;
  fileMode: number;
  file_mode: number;
};

/**
 * Builds the ordered list of files submitted to `axonwalld /v1/apply` from an
 * already-prepared desire-state bundle without performing any disk writes.
 */
export function buildDaemonBundleFiles(params: {
  preparedState: DesiredState;
  compiledFiles: any[];
  yamlDaemonFiles: Record<string, string>;
  confContent: string;
  ifacesContent: string;
}): DaemonBundleFile[] {
  const { preparedState, compiledFiles, yamlDaemonFiles, confContent, ifacesContent } = params;
  return [
    ...compiledFiles.map((f: any) => ({
      ...f,
      fileMode: f.fileMode ?? f.file_mode ?? 0o600,
      file_mode: f.file_mode ?? f.fileMode ?? 0o600,
    })),
    ...Object.entries(yamlDaemonFiles).map(([filePath, content]) => ({
      path: filePath,
      content,
      fileMode: 0o660,
      file_mode: 0o660,
    })),
    {
      path: '/etc/axonwall/interfaces.conf',
      content: confContent,
      fileMode: 0o664,
      file_mode: 0o664,
    },
    ...(isApplianceRuntime() && readHostOSRelease().family === 'debian'
      ? [
          {
            path: '/etc/network/interfaces',
            content: ifacesContent,
            fileMode: 0o644,
            file_mode: 0o644,
          },
        ]
      : []),
    {
      path: '/etc/axonwall/state.json',
      content: JSON.stringify(preparedState, null, 2),
      fileMode: 0o660,
      file_mode: 0o660,
    },
  ];
}

export function isDevModeRuntimeInternal(): boolean {
  return (
    isDevRuntime() ||
    process.env.AXONWALL_DEV_MODE === '1' ||
    process.env.AXONWALL_DEV_MODE === 'true' ||
    process.env.NODE_ENV === 'development'
  );
}

let mockPendingConfirm = false;
let mockDeadline = 0;
let mockActiveRuleset = '';
let lastPendingJobId = '';

export function getLastPendingJobId(): string {
  return lastPendingJobId;
}

export function setLastPendingJobId(jobId: string): void {
  lastPendingJobId = jobId;
}

export function getMockApplyState() {
  return {
    pendingConfirm: mockPendingConfirm,
    confirmDeadlineUnix: mockDeadline,
    activeBundleHash: mockActiveRuleset ? 'hash-active-ruleset' : 'hash-initial-default',
  };
}

export function clearMockPendingConfirm(): void {
  mockPendingConfirm = false;
  mockDeadline = 0;
}

export async function runDesiredStateApplyPipeline(
  normalizedState: DesiredState,
  confirmTimeoutSeconds = 120,
  options?: { expectedFingerprint?: string; actorUsername?: string }
): Promise<{ success: boolean; message: string; nftScript: string; warnings: string[]; jobId?: string; devMode?: boolean }> {
  if (options?.expectedFingerprint) {
    const { fingerprint: currentFingerprint } = readAllYamlConfigFiles();
    if (currentFingerprint !== options.expectedFingerprint) {
      throw new Error(
        'Configuration changed since it was loaded; reload the latest configuration and retry instead of overwriting it.'
      );
    }
  }

  const currentState = await getDesiredStateInternal().catch(() => null);
  const currentHa = getHaWriteStatusFromState(currentState);
  const nextHa = (normalizedState as any)?.ha;
  const promotesOrDisablesHa =
    nextHa?.enabled === false ||
    (nextHa?.nodeRole === 'master' && nextHa?.role !== 'backup');
  if (currentState && currentHa.isStandby && !promotesOrDisablesHa) {
    for (const section of HA_SYNCED_SECTIONS) {
      if (
        JSON.stringify((currentState as any)?.[section] ?? null) !==
        JSON.stringify((normalizedState as any)?.[section] ?? null)
      ) {
        await assertHaMasterForWrite(section);
      }
    }
  }

  // Build all candidate files strictly in memory before contacting axonwalld.
  // Writing candidate files beforehand would poison axonwalld's LKG snapshot.
  const { normalizedState: preparedState, yamlDaemonFiles, confContent, ifacesContent } =
    prepareDesiredStateBundle(normalizedState);

  const lintIssues = lintRuleset(preparedState);
  const { nftScript, files, reloadServices, warnings: compileWarnings } = compileNftables(
    preparedState,
    resolveHostedEdgeCompileOptions(),
  );
  const warnings = [...lintIssues.map((i) => i.message), ...(compileWarnings || [])];
  const bundleHash = crypto.createHash('sha256').update(nftScript).digest('hex');

  const allFiles = buildDaemonBundleFiles({
    preparedState,
    compiledFiles: files,
    yamlDaemonFiles,
    confContent,
    ifacesContent,
  });

  const jobId = `ui-${Date.now()}`;
  const applyRes = await callAgentApiDetailed<any>(
    '/v1/apply',
    'POST',
    {
      job_id: jobId,
      bundle_hash: bundleHash,
      nft_script: nftScript,
      files: allFiles,
      reload_services: reloadServices,
      confirm_timeout_seconds: confirmTimeoutSeconds,
    },
    120_000
  );

  if (applyRes.kind === 'ok') {
    const daemonResp = applyRes.data;
    if (!daemonResp.success) {
      invalidateDesiredStateCacheInternal();
      if (lastPendingJobId === jobId) lastPendingJobId = '';
      throw new Error(daemonResp.message || 'Ruleset validation failed on daemon');
    }
    // Lab 2026-12-15: the daemon issues its own JobID (L-17);
    // track/return that, not the client-generated one.
    const serverJobId = String(daemonResp.jobId || daemonResp.job_id || jobId);
    lastPendingJobId = serverJobId;
    invalidateDesiredStateCacheInternal();
    try {
      const { recordGitOpsChangeInternal } = await import('./gitops-internal');
      await recordGitOpsChangeInternal(
        preparedState,
        options?.actorUsername || 'admin',
        `Configuration applied to /etc/axonwall/*.yaml (SHA256: ${bundleHash.slice(0, 12)})`
      );
    } catch {}
    return {
      success: true,
      jobId: serverJobId,
      message: daemonResp.message,
      nftScript,
      warnings,
      devMode: false,
    };
  }

  if (applyRes.kind === 'http_error') {
    invalidateDesiredStateCacheInternal();
    if (lastPendingJobId === jobId) lastPendingJobId = '';
    throw new Error(applyRes.message || 'Ruleset validation failed on daemon');
  }

  if (applyRes.kind === 'timeout') {
    try {
      const status = await callAgentApi<any>('/v1/status', 'GET', undefined, 5000);
      const livePending = status?.pending_job_id || status?.pendingJobId;
      if (livePending) {
        lastPendingJobId = livePending;
      }
    } catch {}
    throw new Error(
      'axonwalld apply request timed out after 120s — the configuration may still be committing or awaiting confirm/rollback on axonwalld. Check pending commit-confirm status before retrying.'
    );
  }

  const devMode = isDevModeRuntimeInternal();
  if (!devMode) {
    invalidateDesiredStateCacheInternal();
    if (lastPendingJobId === jobId) lastPendingJobId = '';
    throw new Error(
      'axonwalld is unreachable — the configuration was NOT applied and no commit-confirm is active. On-disk configuration was left unchanged.'
    );
  }

  persistDesiredStateToDisk(preparedState);

  try {
    const { recordGitOpsChangeInternal } = await import('./gitops-internal');
    await recordGitOpsChangeInternal(
      preparedState,
      options?.actorUsername || 'admin',
      `Configuration applied to /etc/axonwall/*.yaml (SHA256: ${bundleHash.slice(0, 12)})`
    );
  } catch {}

  try {
    const routes = preparedState.routes || [];
    for (const r of routes) {
      if (!r.network || !r.gateway) continue;
      const isV6 = r.network.includes(':') || r.gateway.includes(':');
      const family = isV6 ? '-6' : '-4';
      if (r.enabled ?? true) {
        const args = [family, 'route', 'replace', r.network, 'via', r.gateway, 'proto', 'static'];
        try {
          execFileSync('ip', args, { stdio: 'ignore', timeout: 2000 });
        } catch {}
      } else {
        const args = [family, 'route', 'del', r.network, 'proto', 'static'];
        try {
          execFileSync('ip', args, { stdio: 'ignore', timeout: 2000 });
        } catch {}
      }
    }
  } catch {}

  mockPendingConfirm = true;
  mockDeadline = Math.floor(Date.now() / 1000) + confirmTimeoutSeconds;
  mockActiveRuleset = nftScript;

  return {
    success: true,
    message: `Configuration saved to /etc/axonwall/*.yaml and applied (DEV MODE — no daemon running). Commit-confirm active for ${confirmTimeoutSeconds}s.`,
    nftScript,
    warnings,
    devMode: true,
  };
}
