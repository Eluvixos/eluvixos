import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { DesiredStateSchema, type DesiredState } from '@eluvixos/lib/schemas';
import { AXONWALL_YAML_FILENAMES, serializeDesiredStateToYamlFiles } from '@eluvixos/lib/yaml';

export const GITOPS_DIR = process.env.GITOPS_DIR || '/var/lib/eluvixos/gitops';

export const GIT_BASE_ARGS = [
  '-c',
  `safe.directory=${GITOPS_DIR}`,
  '-c',
  'user.name=Axonwall System',
  '-c',
  'user.email=gitops@axonwall.internal',
];

export function ensureGitOpsRepo(): void {
  try {
    if (!fs.existsSync(GITOPS_DIR)) {
      fs.mkdirSync(GITOPS_DIR, { recursive: true, mode: 0o775 });
    }
    const gitDir = path.join(GITOPS_DIR, '.git');
    if (!fs.existsSync(gitDir)) {
      execFileSync('git', [...GIT_BASE_ARGS, 'init', '--initial-branch=main'], {
        cwd: GITOPS_DIR,
        stdio: 'ignore',
      });
      execFileSync('git', [...GIT_BASE_ARGS, 'config', 'user.name', 'Axonwall System'], {
        cwd: GITOPS_DIR,
        stdio: 'ignore',
      });
      execFileSync('git', [...GIT_BASE_ARGS, 'config', 'user.email', 'gitops@axonwall.internal'], {
        cwd: GITOPS_DIR,
        stdio: 'ignore',
      });
      execFileSync('git', [...GIT_BASE_ARGS, 'config', 'core.sharedRepository', 'group'], {
        cwd: GITOPS_DIR,
        stdio: 'ignore',
      });
    }
  } catch {}
}

/**
 * Internal GitOps commit helper callable by already-authorized server pipelines
 * (e.g. operator WireGuard peer mutations) without exposing a public Server Action.
 */
export async function recordGitOpsChangeInternal(
  state: DesiredState,
  author = 'admin',
  commitMsg = 'Firewall state updated (/etc/eluvixos/*.yaml)'
): Promise<string | null> {
  try {
    // Audit D1: GitOps used to commit the full unredacted DesiredState
    // — every credential in the appliance — into local git history.
    // Redact a clone before anything is written or committed, so the
    // history is config-only. The redactor lives in the shared
    // redact-secrets module and is loaded dynamically: if the import
    // fails, refuse to commit rather than risk writing secrets.
    let redactedState: DesiredState;
    try {
      const validState = DesiredStateSchema.parse(state);
      const { redactDesiredStateSecrets } = await import('./redact-secrets');
      redactedState = redactDesiredStateSecrets(validState);
    } catch {
      console.error('[gitops] Refusing to commit: secret redactor unavailable (Audit D1)');
      return null;
    }
    ensureGitOpsRepo();
    const yamlFiles = serializeDesiredStateToYamlFiles(redactedState, { skipSchemaValidation: true });
    for (const [filename, content] of Object.entries(yamlFiles)) {
      fs.writeFileSync(path.join(GITOPS_DIR, filename), content, { mode: 0o660 });
    }

    const stateFile = path.join(GITOPS_DIR, 'state.json');
    fs.writeFileSync(stateFile, JSON.stringify(redactedState, null, 2), { mode: 0o660 });

    execFileSync('git', [...GIT_BASE_ARGS, 'add', ...AXONWALL_YAML_FILENAMES, 'state.json'], {
      cwd: GITOPS_DIR,
      stdio: 'ignore',
    });
    const safeAuthor = (author || 'admin').replace(/[^a-zA-Z0-9._-]/g, '') || 'admin';
    const safeMsg = (commitMsg || 'Firewall state updated').replace(/[\r\n]+/g, ' ').slice(0, 200);
    execFileSync(
      'git',
      [...GIT_BASE_ARGS, 'commit', '-m', safeMsg, `--author=${safeAuthor} <${safeAuthor}@axonwall.local>`],
      {
        cwd: GITOPS_DIR,
        stdio: 'ignore',
      }
    );

    const hash = execFileSync('git', [...GIT_BASE_ARGS, 'rev-parse', 'HEAD'], {
      cwd: GITOPS_DIR,
      encoding: 'utf8',
    }).trim();
    return hash;
  } catch {
    return null;
  }
}
