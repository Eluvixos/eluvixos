import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// Audit 2026-12-24 Batch A regression tests: #1 fleet pairing list,
// #5 redactor registry + PEM catch, #7 password-reset session epoch.
// (#6 shared revocation is covered in @axonwall/lib/session-revocation
// tests; #13 NetBox gate/CSRF in netbox-proxy.test.ts.)

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-audit-batch-a-'));
const etcDir = path.join(root, 'etc');
const stateDir = path.join(root, 'var');
for (const dir of [etcDir, stateDir]) fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(stateDir, '.password_changed'), 'test\n');
process.env.AXONWALL_ETC_DIR = etcDir;
process.env.AXONWALL_STATE_DIR = stateDir;

const hoisted = vi.hoisted(() => ({
  sessionRef: { current: null as any },
  callAgentApiDetailedMock: vi.fn(async () => ({ kind: 'ok', data: {} }) as any),
}));

vi.mock('../auth', () => ({
  getSession: vi.fn(async () => hoisted.sessionRef.current),
}));

vi.mock('../agent-client', () => ({
  clearCachedAgentToken: vi.fn(),
  getAgentToken: vi.fn(() => 'test-agent-token'),
  isApplianceRuntime: vi.fn(() => false),
  callAgentApi: vi.fn(async () => null),
  callAgentApiResponse: vi.fn(async () => ({ success: true })),
  callAgentApiDetailed: hoisted.callAgentApiDetailedMock,
}));

vi.mock('../plugin-guard', () => ({
  assertPluginEnabled: vi.fn(async () => {}),
}));

import { listFleetPairSessionsAction } from '../fleet';
import {
  REDACT_MASK,
  redactDesiredStateSecrets,
  restoreRedactedSecrets,
} from '../redact-secrets';
import { currentUserSessionEpoch, isSessionRevoked, stampSessionEpoch } from '../session-revocation';
import { POST as resetPasswordPost } from '../../app/api/auth/reset-password/route';

function session(role: string) {
  return {
    userId: `${role}-1`,
    username: role,
    roles: [role],
    privileges: role === 'admin' ? ['*'] : [],
    source: 'local',
    passwordChangeRequired: false,
    exp: Math.floor(Date.now() / 1000) + 3600,
  };
}

describe('audit Batch A #1: fleet pairing list admin-gate + mask', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    hoisted.callAgentApiDetailedMock.mockResolvedValue({
      kind: 'ok',
      data: {
        sessions: [
          { id: 'fpair-1', code: '123-456', status: 'pending' },
          { id: 'fpair-2', code: '•••-•••', status: 'redeemed' },
        ],
      },
    });
  });

  it.each(['readonly', 'operator'])('rejects %s sessions', async (role) => {
    hoisted.sessionRef.current = session(role);
    await expect(listFleetPairSessionsAction()).rejects.toThrow(/admin role required/);
    expect(hoisted.callAgentApiDetailedMock).not.toHaveBeenCalled();
  });

  it('admin list never returns a pending code, even from an old daemon', async () => {
    hoisted.sessionRef.current = session('admin');
    const list = await listFleetPairSessionsAction();
    expect(list.map((s) => s.code)).toEqual(['•••-•••', '•••-•••']);
  });
});

describe('audit Batch A #5: redactor registry + PEM catch', () => {
  const tlsKey = '-----BEGIN PRIVATE KEY-----\nKEYMATERIAL\n-----END PRIVATE KEY-----';
  const staticKey = '-----BEGIN OpenVPN Static key V1-----\nSTATIC\n-----END OpenVPN Static key V1-----';
  const cert = '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----';

  it('redacts keyPem and tlsCryptKey, keeps certPem/caPem readable', () => {
    const state = {
      acme: {
        importedCertificates: [{ name: 'site', certPem: cert, keyPem: tlsKey, caPem: cert }],
      },
      openvpn: { servers: [{ name: 'srv', tlsCryptKey: staticKey, serverCert: cert }] },
    };
    const redacted = redactDesiredStateSecrets(state) as any;
    expect(redacted.acme.importedCertificates[0].keyPem).toBe(REDACT_MASK);
    expect(redacted.acme.importedCertificates[0].certPem).toBe(cert);
    expect(redacted.acme.importedCertificates[0].caPem).toBe(cert);
    expect(redacted.openvpn.servers[0].tlsCryptKey).toBe(REDACT_MASK);
    expect(JSON.stringify(redacted)).not.toContain('KEYMATERIAL');
    expect(JSON.stringify(redacted)).not.toContain('STATIC');
  });

  it('redacts a PEM private key under any field name, incl. arrays', () => {
    const state = {
      plugins: { custom: { anything: tlsKey, list: [staticKey, 'plain'] } },
    };
    const redacted = redactDesiredStateSecrets(state) as any;
    expect(redacted.plugins.custom.anything).toBe(REDACT_MASK);
    expect(redacted.plugins.custom.list).toEqual([REDACT_MASK, 'plain']);
  });

  it('restores masked keyPem/tlsCryptKey/PEM values from live state on apply', () => {
    const live = {
      acme: { importedCertificates: [{ name: 'site', certPem: cert, keyPem: tlsKey }] },
      openvpn: { servers: [{ name: 'srv', tlsCryptKey: staticKey }] },
      plugins: { custom: { anything: tlsKey } },
    };
    const candidate = redactDesiredStateSecrets(structuredClone(live)) as any;
    const restored = restoreRedactedSecrets(candidate, live) as any;
    expect(restored.acme.importedCertificates[0].keyPem).toBe(tlsKey);
    expect(restored.openvpn.servers[0].tlsCryptKey).toBe(staticKey);
    expect(restored.plugins.custom.anything).toBe(tlsKey);
  });
});

describe('audit Batch A #7: password reset revokes sessions', () => {
  it('bumps the user session epoch on successful reset-link redeem', async () => {
    const before = currentUserSessionEpoch('resetuser');
    const liveSession: any = {
      userId: 'u1',
      username: 'resetuser',
      roles: ['operator'],
      privileges: [],
      source: 'local',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    stampSessionEpoch(liveSession);
    expect(isSessionRevoked(liveSession)).toBe(false);

    hoisted.callAgentApiDetailedMock.mockResolvedValue({
      kind: 'ok',
      data: { success: true, username: 'resetuser', message: 'done' },
    });
    const res = await resetPasswordPost(
      new Request('http://localhost/api/auth/reset-password', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: 'tok', newPassword: 'NewPassword123!' }),
      })
    );
    expect(res.status).toBe(200);
    expect(currentUserSessionEpoch('resetuser')).toBeGreaterThan(before);
    expect(isSessionRevoked(liveSession)).toBe(true);
  });

  it('does not bump on failed redeem', async () => {
    const before = currentUserSessionEpoch('otheruser');
    hoisted.callAgentApiDetailedMock.mockResolvedValue({
      kind: 'ok',
      data: { success: false, username: 'otheruser' },
    });
    const res = await resetPasswordPost(
      new Request('http://localhost/api/auth/reset-password', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: 'tok', newPassword: 'NewPassword123!' }),
      })
    );
    expect(res.status).toBe(400);
    expect(currentUserSessionEpoch('otheruser')).toBe(before);
  });
});
