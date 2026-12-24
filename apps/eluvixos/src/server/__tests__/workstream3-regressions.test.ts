import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { DesiredStateSchema } from '@eluvixos/lib/schemas';
import { enablePluginWithDependencies } from '@eluvixos/lib/plugins';
import type { UserSession } from '@eluvixos/lib/rbac';

const hoisted = vi.hoisted(() => {
  const mockSessionState: { current: UserSession | null } = {
    current: {
      userId: 'admin-1',
      username: 'admin',
      displayName: 'Admin',
      roles: ['admin'],
      privileges: ['*'],
      passwordChangeRequired: false,
      source: 'local_admin',
      exp: Math.floor(Date.now() / 1000) + 3600,
    },
  };
  const mockReqHeaders: { current: Headers } = { current: new Headers() };
  const mockCookieSet = vi.fn();
  const mockCookieDelete = vi.fn();
  const mockAgentToken: { current: string | undefined } = { current: 'agent-fallback-token' };
  const mockCallAgentApi = vi.fn(async (..._args: unknown[]): Promise<any> => null);
  const mockCallAgentApiResponse = vi.fn(async (..._args: unknown[]): Promise<any> => ({ success: true, message: 'ok' }));
  const mockCallAgentApiDetailed = vi.fn(async (..._args: unknown[]): Promise<any> => ({ kind: 'daemon_down' }));
  const mockRunPipeline = vi.fn(async (state: unknown, ..._rest: unknown[]) => ({
    success: true,
    message: 'ok',
    nftScript: '',
    warnings: [],
    state,
  }));

  return {
    mockSessionState,
    mockReqHeaders,
    mockCookieSet,
    mockCookieDelete,
    mockAgentToken,
    mockCallAgentApi,
    mockCallAgentApiResponse,
    mockCallAgentApiDetailed,
    mockRunPipeline,
  };
});

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-ws3-'));
const etcDir = path.join(root, 'etc');
const stateDir = path.join(root, 'var');
const persistDir = path.join(stateDir, 'etc-axonwall');
const gitopsDir = path.join(stateDir, 'gitops');
for (const d of [etcDir, stateDir, persistDir, gitopsDir]) {
  fs.mkdirSync(d, { recursive: true });
}
process.env.AXONWALL_ETC_DIR = etcDir;
process.env.AXONWALL_STATE_DIR = stateDir;
process.env.AXONWALL_PERSIST_YAML_DIR = persistDir;
process.env.AXONWALL_STATE_JSON_PATH = path.join(stateDir, 'state.json');
process.env.GITOPS_DIR = gitopsDir;
process.env.JWT_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: () => undefined,
    set: hoisted.mockCookieSet,
    delete: hoisted.mockCookieDelete,
  })),
  headers: vi.fn(async () => hoisted.mockReqHeaders.current),
}));

vi.mock('next/navigation', () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT:${url}`);
  }),
}));

vi.mock('../agent-client', () => ({
  clearCachedAgentToken: vi.fn(),
  getAgentToken: vi.fn(() => hoisted.mockAgentToken.current),
  callAgentApi: (...args: unknown[]) => hoisted.mockCallAgentApi(...args),
  callAgentApiResponse: (...args: unknown[]) => hoisted.mockCallAgentApiResponse(...args),
  callAgentApiDetailed: (...args: unknown[]) => hoisted.mockCallAgentApiDetailed(...args),
}));

vi.mock('../apply-state-internal', async () => {
  const actual = await vi.importActual<typeof import('../apply-state-internal')>(
    '../apply-state-internal'
  );
  return {
    ...actual,
    runDesiredStateApplyPipeline: (state: unknown, ...rest: unknown[]) =>
      hoisted.mockRunPipeline(state, ...rest),
  };
});

vi.mock('../auth', async () => {
  const actual = await vi.importActual<typeof import('../auth')>('../auth');
  return {
    ...actual,
    getSession: vi.fn(async () => hoisted.mockSessionState.current),
  };
});

const authMod = await import('../auth');
const authInternalMod = await import('../auth-internal');
const { POST: loginPost } = await import('../../app/api/auth/login/route');
const usersMod = await import('../users');
const sessionRevMod = await import('../session-revocation');
const redactMod = await import('../redact-secrets');
const gitopsInternalMod = await import('../gitops-internal');
const gitopsMod = await import('../gitops');
const backupMod = await import('../backup');
const agentMod = await import('../agent');
const fleetMod = await import('../fleet');
const applyInternalMod = await import('../apply-state-internal');
const desiredStateInternalMod = await import('../desired-state-internal');

afterAll(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

function writeAdminPassword(password: string): void {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  fs.writeFileSync(
    path.join(etcDir, 'admin.env'),
    `LOCAL_ADMIN_USER=admin\nLOCAL_ADMIN_PASSWORD=scrypt$${salt}$${hash}\n`,
    'utf8'
  );
}

describe('Workstream 3 Web Console & Security Regressions', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useRealTimers();
    authInternalMod.resetLoginFailuresForTests();
    for (const file of [
      path.join(stateDir, 'login-failures.json'),
      path.join(etcDir, 'login-failures.json'),
      path.join(etcDir, 'mfa.env'),
      path.join(persistDir, 'mfa.env'),
      path.join(etcDir, 'fleet-admin.token'),
      path.join(persistDir, 'fleet-admin.token'),
      path.join(etcDir, 'controller.env'),
      path.join(etcDir, 'ztp.token'),
      path.join(persistDir, 'ztp.token'),
      path.join(persistDir, 'controller.env'),
    ]) {
      fs.rmSync(file, { force: true });
    }
    fs.rmSync(path.join(etcDir, 'certs'), { recursive: true, force: true });
    delete process.env.AXONWALL_TRUST_PROXY;
    delete process.env.LOCAL_ADMIN_MFA_SECRET;
    delete process.env.AXONWALL_FLEET_ADMIN_TOKEN;
    delete process.env.AXONWALL_FLEET_TOKEN;
    delete process.env.AXONWALL_ZTP_TOKEN;
    delete process.env.CONTROLLER_URL;
    hoisted.mockReqHeaders.current = new Headers();
    hoisted.mockAgentToken.current = 'agent-fallback-token';
    hoisted.mockCallAgentApi.mockResolvedValue(null);
    hoisted.mockCallAgentApiResponse.mockResolvedValue({ success: true, message: 'ok' });
    hoisted.mockRunPipeline.mockImplementation(async (state: unknown) => ({
      success: true,
      message: 'ok',
      nftScript: '',
      warnings: [],
      state,
    }));
    fs.writeFileSync(path.join(stateDir, '.password_changed'), 'done\n', 'utf8');
    hoisted.mockSessionState.current = {
      userId: 'admin-1',
      username: 'admin',
      displayName: 'Admin',
      roles: ['admin'],
      privileges: ['*'],
      passwordChangeRequired: false,
      source: 'local_admin',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
  });

  it('extractClientIpFromHeaders honors AXONWALL_TRUST_PROXY and feeds both loginAction and /api/auth/login', async () => {
    writeAdminPassword('correct-horse-battery');
    const hdrs = new Headers({
      'x-forwarded-for': '198.51.100.1, 203.0.113.77',
      'x-real-ip': '192.0.2.50',
    });

    // Untrusted proxy by default -> ignores X-Forwarded-For / X-Real-IP
    expect(authInternalMod.extractClientIpFromHeaders(hdrs)).toBeUndefined();

    // Trusted when AXONWALL_TRUST_PROXY='1' or 'true'
    process.env.AXONWALL_TRUST_PROXY = '1';
    expect(authInternalMod.extractClientIpFromHeaders(hdrs)).toBe('203.0.113.77');
    process.env.AXONWALL_TRUST_PROXY = 'true';
    expect(
      authInternalMod.extractClientIpFromHeaders(new Headers({ 'x-real-ip': '::ffff:192.0.2.55' }))
    ).toBe('192.0.2.55');

    // loginAction extracts clientIp from headers() so 5 failed action logins lock out the IP on /api/auth/login too
    hoisted.mockReqHeaders.current = new Headers({ 'x-forwarded-for': '203.0.113.88' });
    for (let i = 0; i < 5; i += 1) {
      const fd = new FormData();
      fd.set('username', `spray-action-${i}`);
      fd.set('password', 'wrong-pass');
      await authMod.loginAction(fd);
    }

    const blockedRouteRes = await loginPost(
      new NextRequest('http://localhost/api/auth/login', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '203.0.113.88',
        },
        body: JSON.stringify({ username: 'admin', password: 'correct-horse-battery' }),
      })
    );
    expect(blockedRouteRes.status).toBe(429);

    // Without AXONWALL_TRUST_PROXY, spoofed X-Forwarded-For does NOT inherit another IP's lockout
    delete process.env.AXONWALL_TRUST_PROXY;
    const unproxiedRouteRes = await loginPost(
      new NextRequest('http://localhost/api/auth/login', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '203.0.113.88',
        },
        body: JSON.stringify({ username: 'admin', password: 'correct-horse-battery' }),
      })
    );
    expect(unproxiedRouteRes.status).toBe(200);
  });

  it('enforces concurrent IP in-flight limit, preserves active IP lockouts, and fails closed at LOGIN_FAILURE_MAX_ENTRIES', async () => {
    writeAdminPassword('correct-horse-battery');

    // Delay inner daemon check so 8 different usernames from one IP overlap in-flight
    let releaseFirst!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });
    hoisted.mockCallAgentApi.mockImplementation(async () => {
      await gate;
      return { success: false };
    });

    const batch = Array.from({ length: 8 }, (_, idx) =>
      authInternalMod.performAuthentication(`spray-u-${idx}`, 'wrong-pass', undefined, '198.51.100.44')
    );
    // Let first 5 enter performAuthenticationInner; release them together
    await new Promise((r) => setTimeout(r, 30));
    releaseFirst();
    const results = await Promise.all(batch);
    const rateLimited = results.filter((r) => r.statusCode === 429).length;
    expect(rateLimited).toBeGreaterThanOrEqual(3);

    // Subsequent attempt from locked IP is still 429 and NEVER resets lockedUntil to 0
    const followUp = await authInternalMod.performAuthentication(
      'admin',
      'correct-horse-battery',
      undefined,
      '198.51.100.44'
    );
    expect(followUp.success).toBe(false);
    expect(followUp.statusCode).toBe(429);

    // Verify loginIpFailures map cap (2000 active IPs) fails closed with 429 on 2001st IP
    authInternalMod.resetLoginFailuresForTests();
    for (const p of [
      path.join(stateDir, 'login-failures.json'),
      path.join(etcDir, 'login-failures.json'),
    ]) {
      fs.rmSync(p, { force: true });
    }
    hoisted.mockCallAgentApi.mockResolvedValue({ success: false });

    const preSeededIps: Record<string, { count: number; lockedUntil: number; lastAttemptAt: number }> = {};
    const now = Date.now();
    for (let i = 0; i < 2000; i += 1) {
      preSeededIps[`10.${(i >> 8) & 255}.${i & 255}.1`] = {
        count: 1,
        lockedUntil: 0,
        lastAttemptAt: now,
      };
    }
    fs.writeFileSync(
      path.join(stateDir, 'login-failures.json'),
      JSON.stringify({ users: {}, ips: preSeededIps }),
      'utf8'
    );

    const overflowIpRes = await authInternalMod.performAuthentication(
      'brand-new-user',
      'wrong-pass',
      undefined,
      '203.0.113.250'
    );
    expect(overflowIpRes.success).toBe(false);
    expect(overflowIpRes.statusCode).toBe(429);
  });

  it('bijectively encodes per-user MFA keys and preserves process.env.LOCAL_ADMIN_MFA_SECRET unless explicitly disabled', () => {
    process.env.LOCAL_ADMIN_MFA_SECRET = 'ENVADMINSECRET32';

    authInternalMod.writeUserMfaSecret('alice-bob', 'ldap', 'SECRET_HYPHEN');
    authInternalMod.writeUserMfaSecret('alice_bob', 'ldap', 'SECRET_UNDER');
    authInternalMod.writeUserMfaSecret('alice.bob', 'ldap', 'SECRET_DOT');

    expect(authInternalMod.getUserMfaSecret('alice-bob', 'ldap')).toBe('SECRET_HYPHEN');
    expect(authInternalMod.getUserMfaSecret('alice_bob', 'ldap')).toBe('SECRET_UNDER');
    expect(authInternalMod.getUserMfaSecret('alice.bob', 'ldap')).toBe('SECRET_DOT');
    expect(authInternalMod.getUserMfaSecret('ALICE.BOB', 'ldap')).toBe('SECRET_DOT');
    expect(authInternalMod.userMfaLastStepKey('alice-bob', 'ldap')).not.toBe(
      authInternalMod.userMfaLastStepKey('alice_bob', 'ldap')
    );

    // Writing per-user LDAP/local entries to mfa.env must NOT disable env LOCAL_ADMIN_MFA_SECRET
    expect(authInternalMod.getMfaSecret()).toBe('ENVADMINSECRET32');

    // Explicit break-glass disable writes LOCAL_ADMIN_MFA_DISABLED=1 and disables getMfaSecret()
    authInternalMod.disableLocalAdminMfa();
    expect(authInternalMod.getMfaSecret()).toBeUndefined();
    expect(fs.readFileSync(path.join(etcDir, 'mfa.env'), 'utf8')).toContain(
      'LOCAL_ADMIN_MFA_DISABLED=1'
    );

    // Re-enrolling local_admin clears LOCAL_ADMIN_MFA_DISABLED=1
    authInternalMod.writeUserMfaSecret('admin', 'local_admin', 'NEWDISKSECRET32');
    expect(authInternalMod.getMfaSecret()).toBe('NEWDISKSECRET32');
    expect(fs.readFileSync(path.join(etcDir, 'mfa.env'), 'utf8')).not.toContain(
      'LOCAL_ADMIN_MFA_DISABLED'
    );
  });

  it('updateLocalUser and deleteLocalUser revoke both local and LDAP session epochs', async () => {
    const localBefore = sessionRevMod.currentUserSessionEpoch('jdoe');
    const ldapBefore = sessionRevMod.currentUserSessionEpoch('jdoe', 'ldap');

    await usersMod.updateLocalUser('jdoe', { fullName: 'Jane Doe' } as any);
    const localAfterUpdate = sessionRevMod.currentUserSessionEpoch('jdoe');
    const ldapAfterUpdate = sessionRevMod.currentUserSessionEpoch('jdoe', 'ldap');
    expect(localAfterUpdate).toBeGreaterThan(localBefore);
    expect(ldapAfterUpdate).toBeGreaterThan(ldapBefore);

    await usersMod.deleteLocalUser('jdoe', false);
    expect(sessionRevMod.currentUserSessionEpoch('jdoe')).toBeGreaterThan(localAfterUpdate);
    expect(sessionRevMod.currentUserSessionEpoch('jdoe', 'ldap')).toBeGreaterThan(ldapAfterUpdate);
  });

  it('redacts community/URI/knocking secrets, restores redacted GitOps rollbacks before Zod parse, and surfaces rollback apply failures', async () => {
    const liveState = DesiredStateSchema.parse({
      interfaces: [{ name: 'wan', device: 'eth0', role: 'wan', type: 'dhcp', enabled: true }],
      wireguard: {
        enabled: true,
        listenPort: 51820,
        privateKey: '0123456789abcdef0123456789abcdef0123456789ab',
        address: '10.90.0.1/24',
        peers: [
          {
            name: 'peer-alpha',
            publicKey: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            presharedKey: 'psk-alpha-secret',
            allowedIps: ['10.90.0.2/32'],
          },
          {
            name: 'peer-beta',
            publicKey: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            presharedKey: 'psk-beta-secret',
            allowedIps: ['10.90.0.3/32'],
          },
        ],
      },
      headscale: {
        enabled: true,
        wanInvite: {
          enabled: true,
          bindPort: 8443,
          portKnocking: { enabled: true, protocol: 'udp', sequence: [41001, 42002] },
        },
      },
      librenms: {
        enabled: true,
        apiToken: 'lnms-token-live',
        snmpDefaults: { version: 'v2c', community: 'corp-snmp-ro' },
      },
      snmp: { enabled: true, community: 'appliance-ro-secret' },
      observability: {
        victoriaMetrics: { enabled: true, url: 'https://vm.internal:8428?api_key=vm-query-secret' },
      },
    });

    desiredStateInternalMod.persistDesiredStateToDisk(liveState);
    desiredStateInternalMod.invalidateDesiredStateCacheInternal();

    // Shared redactor masks community, portKnocking.sequence, and query URI secrets
    const redacted = redactMod.redactDesiredStateSecrets(liveState);
    expect(redacted.snmp?.community).toBe('********');
    expect(redacted.librenms?.snmpDefaults?.community).toBe('********');
    expect(redacted.headscale?.wanInvite?.portKnocking?.sequence).toEqual([]);
    expect(redacted.observability?.victoriaMetrics?.url).toBe(
      'https://vm.internal:8428/?api_key=********'
    );

    // backup.ts uses shared redactor
    const snapshot = backupMod.generateGitOpsSnapshot(liveState);
    expect(snapshot.content).not.toContain('corp-snmp-ro');
    expect(snapshot.content).not.toContain('appliance-ro-secret');
    expect(snapshot.content).not.toContain('vm-query-secret');

    // restoreRedactedSecrets matches reordered array items by stable key and refuses cross-key leak
    const reordered = structuredClone(redacted) as any;
    reordered.wireguard.peers = [
      reordered.wireguard.peers[1],
      reordered.wireguard.peers[0],
      {
        name: 'brand-new-peer',
        publicKey: 'cccccccccccccccccccccccccccccccccccccccccccc',
        presharedKey: '********',
        allowedIps: ['10.90.0.4/32'],
      },
    ];
    const restored = redactMod.restoreRedactedSecrets(reordered, liveState);
    expect(restored.wireguard.privateKey).toBe(liveState.wireguard!.privateKey);
    expect(restored.wireguard.peers[0].presharedKey).toBe('psk-beta-secret');
    expect(restored.wireguard.peers[1].presharedKey).toBe('psk-alpha-secret');
    expect(restored.wireguard.peers[2].presharedKey).toBe('********');
    expect(restored.headscale.wanInvite.portKnocking.sequence).toEqual([41001, 42002]);
    expect(restored.librenms.snmpDefaults.community).toBe('corp-snmp-ro');
    expect(restored.observability.victoriaMetrics.url).toBe(
      'https://vm.internal:8428/?api_key=vm-query-secret'
    );

    // GitOps commit (with 44-char wireguard.privateKey + portKnocking.sequence) & rollback restoration
    const commitHash = await gitopsInternalMod.recordGitOpsChangeInternal(
      liveState,
      'admin',
      'Baseline commit'
    );
    expect(commitHash).toBeTruthy();

    const rollbackOk = await gitopsMod.rollbackToGitOpsCommit(commitHash!);
    expect(rollbackOk.success).toBe(true);
    const rolledApplied = hoisted.mockRunPipeline.mock.calls.at(-1)?.[0] as any;
    expect(rolledApplied.wireguard.privateKey).toBe(liveState.wireguard!.privateKey);
    expect(rolledApplied.headscale.wanInvite.portKnocking.sequence).toEqual([41001, 42002]);
    expect(rolledApplied.librenms.snmpDefaults.community).toBe('corp-snmp-ro');

    // Rollback surfaces failure if applyDesiredState returns success: false
    hoisted.mockRunPipeline.mockResolvedValueOnce({
      success: false,
      message: 'Daemon rejected rollback',
      nftScript: '',
      warnings: [],
      state: liveState,
    });
    const rollbackFail = await gitopsMod.rollbackToGitOpsCommit(commitHash!);
    expect(rollbackFail.success).toBe(false);
    expect(rollbackFail.message).toContain('Daemon rejected rollback');

    // applyDesiredState restores masked wireguard.privateKey before DesiredStateSchema.parse
    await agentMod.applyDesiredState(redacted);
    const appliedFromMasked = hoisted.mockRunPipeline.mock.calls.at(-1)?.[0] as any;
    expect(appliedFromMasked.wireguard.privateKey).toBe(liveState.wireguard!.privateKey);
  });

  it('fleet.ts uses AXONWALL_FLEET_ADMIN_TOKEN / fleet-admin.token / AXONWALL_FLEET_TOKEN / agentToken and NEVER AXONWALL_ZTP_TOKEN', async () => {
    const seenAuthHeaders: Array<string | undefined> = [];
    const srv = http.createServer((req, res) => {
      seenAuthHeaders.push(req.headers.authorization);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ satellites: [] }));
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const port = (srv.address() as { port: number }).port;
    process.env.CONTROLLER_URL = `http://127.0.0.1:${port}`;
    desiredStateInternalMod.persistDesiredStateToDisk(
      enablePluginWithDependencies('fleet-controller', DesiredStateSchema.parse({})).state
    );
    desiredStateInternalMod.invalidateDesiredStateCacheInternal();

    try {
      // ZTP token alone must NOT be used when agent token is unavailable
      hoisted.mockAgentToken.current = undefined;
      process.env.AXONWALL_ZTP_TOKEN = 'ztp-enrollment-only-secret';
      await fleetMod.getLiveFleetSatellitesAction();
      expect(seenAuthHeaders.at(-1)).toBeUndefined();

      // Disk fleet-admin.token wins over AXONWALL_FLEET_TOKEN and agentToken
      process.env.AXONWALL_FLEET_TOKEN = 'legacy-fleet-env-token';
      hoisted.mockAgentToken.current = 'agent-fallback-token';
      fs.writeFileSync(path.join(etcDir, 'fleet-admin.token'), 'disk-fleet-admin-token\n', 'utf8');
      await fleetMod.getLiveFleetSatellitesAction();
      expect(seenAuthHeaders.at(-1)).toBe('Bearer disk-fleet-admin-token');

      // AXONWALL_FLEET_ADMIN_TOKEN wins over disk
      process.env.AXONWALL_FLEET_ADMIN_TOKEN = 'env-fleet-admin-token';
      await fleetMod.getLiveFleetSatellitesAction();
      expect(seenAuthHeaders.at(-1)).toBe('Bearer env-fleet-admin-token');
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });

  it('resolveHostedEdgeCompileOptions uses getEtcConfigDir() and MCP page uses updated axonwall-mcp.js path', () => {
    fs.writeFileSync(
      path.join(etcDir, 'controller.env'),
      'AXONWALL_ZTP_TOKEN=ztp-from-etc-dir\n',
      'utf8'
    );
    fs.mkdirSync(path.join(etcDir, 'certs'), { recursive: true });
    fs.writeFileSync(path.join(etcDir, 'certs', 'ca.crt'), '---CA-PEM---', 'utf8');

    const opts = applyInternalMod.resolveHostedEdgeCompileOptions();
    expect(opts.hostedEdgeZtpToken).toBe('ztp-from-etc-dir');
    expect(opts.hostedEdgeCaCertPem).toBe('---CA-PEM---');

    // ztp.token fallback works even when controller.env is absent (B-12 split permission boundary)
    fs.rmSync(path.join(etcDir, 'controller.env'), { force: true });
    fs.writeFileSync(path.join(persistDir, 'ztp.token'), 'ztp-from-split-file\n', 'utf8');
    const splitOpts = applyInternalMod.resolveHostedEdgeCompileOptions();
    expect(splitOpts.hostedEdgeZtpToken).toBe('ztp-from-split-file');

    const mcpPageSrc = fs.readFileSync(
      path.resolve(import.meta.dirname, '../../app/(console)/system/mcp/page.tsx'),
      'utf8'
    );
    expect(mcpPageSrc).toContain('/opt/eluvixos/apps/eluvixos-controller/dist/axonwall-mcp.js');
    expect(mcpPageSrc).not.toContain('/opt/eluvixos/controller/dist/axonwall-mcp.js');

    // Confirm 'use server' files do not export sync functions
    expect('extractClientIpFromHeaders' in authMod).toBe(false);
    expect('redactDesiredStateSecrets' in agentMod).toBe(false);
    expect('restoreRedactedSecrets' in agentMod).toBe(false);
    expect('readFleetAdminTokenFromDisk' in fleetMod).toBe(false);
  });
});
