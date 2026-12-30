import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('Vault Proxmox Backup integration (Spec 007)', () => {
  it('passes dual-bucket S3 isolation, embedded PBS (:8007), ZFS holds, and status checks', () => {
    const repoRoot = path.resolve(import.meta.dirname, '../../../..');
    const script = path.join(repoRoot, 'scripts/test-vault-proxmox.sh');
    const out = execFileSync('bash', [script], {
      cwd: repoRoot,
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(out).toContain('PASS: all Vault Proxmox Backup & Permafrost Control Plane checks passed!');
  }, 60_000);
});
