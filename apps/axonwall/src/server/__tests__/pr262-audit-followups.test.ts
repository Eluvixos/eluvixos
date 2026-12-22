import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import type { UserSession } from '@axonwall/lib/rbac';
import { DesiredStateSchema } from '@axonwall/lib/schemas';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-pr262-test-'));
const etcDir = path.join(root, 'etc');
const stateDir = path.join(root, 'var');
const persistDir = path.join(stateDir, 'etc-axonwall');
for (const dir of [etcDir, stateDir, persistDir]) {
  fs.mkdirSync(dir, { recursive: true });
}
fs.writeFileSync(path.join(stateDir, '.password_changed'), 'test\n');
process.env.AXONWALL_ETC_DIR = etcDir;
process.env.AXONWALL_STATE_DIR = stateDir;
process.env.AXONWALL_PERSIST_YAML_DIR = persistDir;
process.env.AXONWALL_STATE_JSON_PATH = path.join(stateDir, 'state.json');
process.env.FORCE_PASSWORD_CHANGE = 'false';
process.env.JWT_SECRET =
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const hoisted = vi.hoisted(() => {
  const sessionRef: { current: UserSession | null } = { current: null };
  const cookieJar = new Map<string, string>();
  const callAgentApiResponseMock = vi.fn(async () => ({ success: true, message: 'ok' }) as any);
  const applyDesiredStateMock = vi.fn(async () => ({
    success: true,
    message: 'Applied',
    nftScript: '',
    warnings: [],
    state: {},
  }));
  return {
    sessionRef,
    cookieJar,
    callAgentApiResponseMock,
    applyDesiredStateMock,
  };
});

vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: (name: string) =>
      hoisted.cookieJar.has(name) ? { name, value: hoisted.cookieJar.get(name)! } : undefined,
    set: (name: string, value: string) => {
      hoisted.cookieJar.set(name, value);
    },
    delete: (name: string) => {
      hoisted.cookieJar.delete(name);
    },
  })),
  headers: vi.fn(async () => new Headers()),
}));

vi.mock('next/navigation', () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT:${url}`);
  }),
}));

vi.mock('../auth', async () => {
  const actual = await vi.importActual<typeof import('../auth')>('../auth');
  return {
    ...actual,
    getSession: vi.fn(async () => hoisted.sessionRef.current),
  };
});

vi.mock('../agent-client', () => ({
  clearCachedAgentToken: vi.fn(),
  getAgentToken: vi.fn(() => 'test-agent-token'),
  isApplianceRuntime: vi.fn(() => false),
  callAgentApi: vi.fn(async () => null),
  callAgentApiResponse: hoisted.callAgentApiResponseMock,
  callAgentApiDetailed: vi.fn(async () => ({ kind: 'ok', data: { success: true } })),
}));

vi.mock('../agent', () => ({
  applyDesiredState: hoisted.applyDesiredStateMock,
}));

vi.mock('../plugin-guard', () => ({
  assertPluginEnabled: vi.fn(async () => undefined),
  checkPluginApiGuard: vi.fn(async () => null),
}));

import {
  checkPasswordHistory,
  clearPasswordHistory,
  getPasswordHistory,
  hashPasswordScrypt,
  PASSWORD_HISTORY_LENGTH,
  recordPasswordHistoryHash,
  recordPasswordHistoryPassword,
  resetPasswordChangeRateLimitsForTests,
  verifyPasswordAgainstScryptHash,
} from '../auth-internal';
import { POST as meshSelfPasswordPost } from '../../app/api/v1/vpn/mesh/self/password/route';
import { POST as backupRestorePost } from '../../app/api/system/backup/restore/route';
import { restoreEncryptedBackup } from '../backup';

function createLegacyV1Backup(payloadObj: unknown, passphrase: string): Buffer {
  const salt = crypto.randomBytes(16);
  const key = crypto.pbkdf2Sync(passphrase, salt, 100000, 32, 'sha256');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(payloadObj), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from('AXB1'), salt, iv, tag, encrypted]);
}

describe('PR #262 audit follow-up regressions (#192, #196)', () => {
  beforeEach(() => {
    for (const dir of [etcDir, stateDir, persistDir]) {
      for (const name of ['password-history.json', 'admin.env']) {
        fs.rmSync(path.join(dir, name), { force: true });
      }
    }
    hoisted.callAgentApiResponseMock.mockReset();
    hoisted.callAgentApiResponseMock.mockResolvedValue({ success: true, message: 'ok' });
    hoisted.applyDesiredStateMock.mockClear();
    hoisted.cookieJar.clear();
    resetPasswordChangeRateLimitsForTests();
  });

  afterAll(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('#192 async password history store deduplicates, caps at 5, merges newest timestamp first, and clears on delete', async () => {
    const pws = [
      'AlphaPassword#1',
      'BravoPassword#2',
      'CharliePassword#3',
      'DeltaPassword#4',
      'EchoPassword#5',
      'FoxtrotPassword#6',
    ];
    for (const pw of pws) {
      await recordPasswordHistoryPassword('alice', 'local', pw);
    }

    const hist = getPasswordHistory('Alice', 'local');
    expect(hist).toHaveLength(PASSWORD_HISTORY_LENGTH);
    // Oldest password (AlphaPassword#1) should be evicted; last 5 remain
    expect(await checkPasswordHistory(pws[0]!, 'alice', 'local')).toBeNull();
    expect(await checkPasswordHistory(pws[1]!, 'alice', 'local')).toContain('last 5 passwords');
    expect(await verifyPasswordAgainstScryptHash(pws[5]!, hist[0]!)).toBe(true);

    // Simulate stale stateDir vs newer etcDir with updatedAt: newer entry must NOT be truncated
    const stateHistPath = path.join(stateDir, 'password-history.json');
    const etcHistPath = path.join(etcDir, 'password-history.json');
    const newestHash = await hashPasswordScrypt('GolfPassword#7');
    const stalePayload = fs.readFileSync(stateHistPath, 'utf8');
    const etcParsed = JSON.parse(fs.readFileSync(etcHistPath, 'utf8'));
    etcParsed.updatedAt = Date.now() + 60_000;
    etcParsed.users['local:alice'] = [newestHash, ...etcParsed.users['local:alice']].slice(0, 5);
    fs.writeFileSync(etcHistPath, JSON.stringify(etcParsed, null, 2));
    // Re-write stale stateDir with older timestamp
    const staleParsed = JSON.parse(stalePayload);
    staleParsed.updatedAt = Date.now() - 60_000;
    fs.writeFileSync(stateHistPath, JSON.stringify(staleParsed, null, 2));

    expect(await checkPasswordHistory('GolfPassword#7', 'alice', 'local')).toContain('last 5 passwords');

    await clearPasswordHistory('alice', 'local');
    expect(getPasswordHistory('alice', 'local')).toEqual([]);
  });

  it('#192 /api/v1/vpn/mesh/self/password verifies currentPassword before checking history (prevents oracle)', async () => {
    hoisted.sessionRef.current = {
      userId: 'local:vpnuser',
      username: 'vpnuser',
      displayName: 'VPN User',
      roles: ['vpn_user'],
      privileges: [],
      passwordChangeRequired: false,
      source: 'local',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };

    const historicalPw = 'OldStrongPass#2026!';
    await recordPasswordHistoryHash('vpnuser', 'local', await hashPasswordScrypt(historicalPw));

    // Daemon says currentPassword is wrong on /v1/system/users/auth
    hoisted.callAgentApiResponseMock.mockResolvedValueOnce({
      success: false,
      error: 'Invalid credentials',
    });

    const req = new NextRequest('http://localhost/api/v1/vpn/mesh/self/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        currentPassword: 'WrongCurrentPassword!',
        newPassword: historicalPw,
        confirmPassword: historicalPw,
      }),
    });
    const res = await meshSelfPasswordPost(req);
    const json = await res.json();

    // Must fail with 401 for wrong currentPassword, NOT 400 leaking that newPassword is in history!
    expect(res.status).toBe(401);
    expect(json.error).not.toContain('last 5 passwords');
    expect(hoisted.callAgentApiResponseMock).toHaveBeenCalledWith(
      '/v1/system/users/auth',
      'POST',
      { username: 'vpnuser', password: 'WrongCurrentPassword!' }
    );

    // When /v1/system/users/auth succeeds, history check blocks reuse with 400
    hoisted.callAgentApiResponseMock.mockResolvedValueOnce({ success: true });
    const req2 = new NextRequest('http://localhost/api/v1/vpn/mesh/self/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        currentPassword: 'CorrectCurrentPassword#1',
        newPassword: historicalPw,
        confirmPassword: historicalPw,
      }),
    });
    const res2 = await meshSelfPasswordPost(req2);
    const json2 = await res2.json();
    expect(res2.status).toBe(400);
    expect(json2.error).toContain('last 5 passwords');
  });

  it('#196 v1 backup restore returns valid AXB2 archive, sanitizes metadata.id, and sets Cache-Control: no-store', async () => {
    hoisted.sessionRef.current = {
      userId: 'local_admin:admin',
      username: 'admin',
      displayName: 'Admin',
      roles: ['admin'],
      privileges: ['*'],
      passwordChangeRequired: false,
      source: 'local_admin',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };

    const validState = DesiredStateSchema.parse({});
    const evilV1 = createLegacyV1Backup(
      {
        metadata: {
          id: '../../etc/evil-cron',
          timestamp: '2025-01-01T00:00:00.000Z',
          version: 1,
          hostname: 'axonwall',
          rulesCount: 0,
          interfacesCount: 0,
          encrypted: true,
        },
        state: validState,
      },
      'StrongPass#1234'
    );

    // Bughunt 2026-12-21 DI-10: this backup (2025-01-01) predates the
    // live config, so an unconfirmed restore is refused 409 stale;
    // the operator resubmits with confirmStaleRestore=true.
    fs.writeFileSync(path.join(etcDir, 'firewall.yaml'), 'rules: []\n', 'utf8');
    const submitRestore = async (confirmStaleRestore: boolean) => {
      const form = new FormData();
      form.append('file', new File([new Uint8Array(evilV1)], 'legacy.axb', { type: 'application/octet-stream' }));
      form.append('passphrase', 'StrongPass#1234');
      if (confirmStaleRestore) form.append('confirmStaleRestore', 'true');
      const req = new NextRequest('http://localhost/api/system/backup/restore', {
        method: 'POST',
        body: form,
      });
      const res = await backupRestorePost(req);
      return { res, json: await res.json() };
    };

    const stale = await submitRestore(false);
    expect(stale.res.status).toBe(409);
    expect(stale.res.headers.get('cache-control')).toBe('no-store');
    expect(stale.json.success).toBe(false);
    expect(stale.json.stale).toBe(true);
    expect(hoisted.applyDesiredStateMock).not.toHaveBeenCalled();

    const { res, json } = await submitRestore(true);

    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(json.success).toBe(true);
    expect(json.wasV1).toBe(true);
    // Audit 2026-12-14 L-29: every v1 restore carries the persistent
    // legacy-v1 warning flag until the operator replaces the v1 copy.
    expect(json.legacyV1Warning).toBe(true);
    expect(json.reencryptedBackupFilename).toMatch(/^axonwall-backup-.*\.axb$/);
    expect(json.reencryptedBackupFilename).not.toContain('..');
    expect(json.reencryptedBackupFilename).not.toContain('/');
    expect(typeof json.reencryptedBackupBase64).toBe('string');

    const reencBuf = Buffer.from(json.reencryptedBackupBase64, 'base64');
    expect(reencBuf.subarray(0, 4).toString('utf8')).toBe('AXB2');
    const verifiedV2 = await restoreEncryptedBackup(reencBuf, 'StrongPass#1234');
    expect(verifiedV2.wasV1).toBeUndefined();
    expect(verifiedV2.state.system.hostname).toBe(validState.system.hostname);
  });

  it('#196 v1 backup with <8-char passphrase is refused (audit 2026-12-14 L-29) instead of restoring the weak archive', async () => {
    hoisted.sessionRef.current = {
      userId: 'local_admin:admin',
      username: 'admin',
      displayName: 'Admin',
      roles: ['admin'],
      privileges: ['*'],
      passwordChangeRequired: false,
      source: 'local_admin',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };

    const validState = DesiredStateSchema.parse({});
    const shortPwV1 = createLegacyV1Backup({ state: validState }, 'short5');

    const form = new FormData();
    form.append('file', new File([new Uint8Array(shortPwV1)], 'legacy-short.axb'));
    form.append('passphrase', 'short5');

    const req = new NextRequest('http://localhost/api/system/backup/restore', {
      method: 'POST',
      body: form,
    });
    const res = await backupRestorePost(req);
    const json = await res.json();

    // Refused, not restored: no weak archive is applied and no v2
    // replacement is issued for a passphrase that cannot secure one.
    expect(res.status).toBe(400);
    expect(json.success).toBe(false);
    expect(json.error).toContain('shorter than 8 characters');
    expect(json.reencryptedBackupBase64).toBeUndefined();
  });
});
