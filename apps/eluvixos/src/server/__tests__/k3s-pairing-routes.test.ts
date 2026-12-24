import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { mintSupabaseToken } from '@eluvixos/lib/ldap';
import { DEFAULT_ROLES, type UserSession } from '@eluvixos/lib/rbac';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-k3s-pair-test-'));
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

const mockSocketPath = path.join(root, 'axonwalld.sock');

const hoisted = vi.hoisted(() => {
  const sessionRef: { current: UserSession | null } = { current: null };
  const pluginEnabledRef: { current: boolean } = { current: true };
  const agentTokenRef: { current: string | undefined } = { current: 'initial-agent-token' };
  const callAgentApiDetailedMock = vi.fn(async () => ({ kind: 'ok', data: {} }) as any);
  const callAgentApiMock = vi.fn(async () => null as any);
  const callAgentApiResponseMock = vi.fn(async () => null);
  const clearCachedAgentTokenMock = vi.fn(() => {
    agentTokenRef.current = 'refreshed-agent-token';
  });

  return {
    sessionRef,
    pluginEnabledRef,
    agentTokenRef,
    callAgentApiDetailedMock,
    callAgentApiMock,
    callAgentApiResponseMock,
    clearCachedAgentTokenMock,
  };
});

vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: () => undefined,
    set: () => {},
    delete: () => {},
  })),
  headers: vi.fn(async () => new Headers()),
}));

vi.mock('../auth', async () => {
  const actual = await vi.importActual<typeof import('../auth')>('../auth');
  return {
    ...actual,
    getSession: vi.fn(async () => hoisted.sessionRef.current),
  };
});

vi.mock('../dev-paths', async () => {
  const actual = await vi.importActual<typeof import('../dev-paths')>('../dev-paths');
  return {
    ...actual,
    getAgentApiSocketPath: vi.fn(() => mockSocketPath),
  };
});

vi.mock('../agent-client', () => ({
  clearCachedAgentToken: hoisted.clearCachedAgentTokenMock,
  getAgentToken: vi.fn(() => hoisted.agentTokenRef.current),
  callAgentApiDetailed: hoisted.callAgentApiDetailedMock,
  callAgentApi: hoisted.callAgentApiMock,
  callAgentApiResponse: hoisted.callAgentApiResponseMock,
}));

vi.mock('../plugin-guard', async () => {
  const { NextResponse } = await import('next/server');
  return {
    assertPluginEnabled: vi.fn(async (pluginId: string) => {
      if (!hoisted.pluginEnabledRef.current) {
        throw new Error(
          `Forbidden: Plugin '${pluginId}' is not enabled. Enable it in System -> Plugins.`
        );
      }
    }),
    checkPluginApiGuard: vi.fn(async (pluginId: string) => {
      if (!hoisted.pluginEnabledRef.current) {
        return NextResponse.json(
          { error: `Forbidden: Plugin '${pluginId}' is not enabled. Enable it in System -> Plugins.` },
          { status: 403 }
        );
      }
      return null;
    }),
  };
});

import { middleware } from '../../middleware';
import { POST as redeemPost } from '../../app/api/v1/k3s/pair/redeem/route';
import { GET as binaryGet } from '../../app/api/v1/k3s/pair/binary/route';
import { GET as k3sGet, POST as k3sPost } from '../../app/api/k3s/route';

function makeSession(
  role: 'admin' | 'operator' | 'readonly' | 'vpn_user',
  overrides: Partial<UserSession> = {}
): UserSession {
  const def = DEFAULT_ROLES[role];
  return {
    userId: `local:${role}`,
    username: role,
    displayName: role,
    source: 'local',
    roles: [role],
    privileges: Array.from(def.privileges),
    exp: Math.floor(Date.now() / 1000) + 3600,
    ...overrides,
  };
}

let binaryServer: http.Server | null = null;
let binaryHandler: ((req: http.IncomingMessage, res: http.ServerResponse) => void) | null = null;

async function startUnixSocketServer() {
  if (fs.existsSync(mockSocketPath)) {
    fs.unlinkSync(mockSocketPath);
  }
  binaryServer = http.createServer((req, res) => {
    if (binaryHandler) {
      binaryHandler(req, res);
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise<void>((resolve) => {
    binaryServer!.listen(mockSocketPath, resolve);
  });
}

describe('K3s 6-digit node pairing routes & middleware', () => {
  beforeEach(async () => {
    hoisted.sessionRef.current = null;
    hoisted.pluginEnabledRef.current = true;
    hoisted.agentTokenRef.current = 'initial-agent-token';
    hoisted.callAgentApiDetailedMock.mockReset();
    hoisted.callAgentApiDetailedMock.mockResolvedValue({ kind: 'ok', data: {} });
    hoisted.callAgentApiMock.mockReset();
    hoisted.callAgentApiMock.mockResolvedValue(null);
    hoisted.callAgentApiResponseMock.mockReset();
    hoisted.clearCachedAgentTokenMock.mockClear();
    binaryHandler = null;
    if (!binaryServer) {
      await startUnixSocketServer();
    }
  });

  afterAll(async () => {
    if (binaryServer) {
      await new Promise<void>((resolve) => binaryServer!.close(() => resolve()));
      binaryServer = null;
    }
    fs.rmSync(root, { recursive: true, force: true });
  });

  describe('middleware exemptions', () => {
    it('exempts /api/v1/k3s/pair/redeem and /api/v1/k3s/pair/binary as public API endpoints', async () => {
      const secret = process.env.JWT_SECRET!;
      const pwdPendingJwt = await mintSupabaseToken(
        makeSession('admin', { passwordChangeRequired: true }),
        secret
      );
      const vpnUserJwt = await mintSupabaseToken(makeSession('vpn_user'), secret);

      // Non-public /api/k3s rejects pwd_change_required and vpn_user
      const blockedAdmin = await middleware(
        new NextRequest('https://localhost/api/k3s', {
          method: 'GET',
          headers: { cookie: `axonwall_session=${pwdPendingJwt}` },
        })
      );
      expect(blockedAdmin.status).toBe(403);

      const blockedVpn = await middleware(
        new NextRequest('https://localhost/api/k3s', {
          method: 'GET',
          headers: { cookie: `axonwall_session=${vpnUserJwt}` },
        })
      );
      expect(blockedVpn.status).toBe(403);

      // Public pairing endpoints pass middleware even with pwd_change_required or vpn_user or unauthenticated
      for (const [pathname, method] of [
        ['/api/v1/k3s/pair/redeem', 'POST'],
        ['/api/v1/k3s/pair/binary', 'GET'],
      ] as const) {
        const unauthRes = await middleware(
          new NextRequest(`https://localhost${pathname}`, { method })
        );
        expect(unauthRes.status).toBe(200);

        const pwdRes = await middleware(
          new NextRequest(`https://localhost${pathname}`, {
            method,
            headers: {
              host: 'localhost',
              cookie: `axonwall_session=${pwdPendingJwt}`,
              origin: 'https://localhost',
            },
          })
        );
        expect(pwdRes.status).toBe(200);

        const vpnRes = await middleware(
          new NextRequest(`https://localhost${pathname}`, {
            method,
            headers: {
              host: 'localhost',
              cookie: `axonwall_session=${vpnUserJwt}`,
              origin: 'https://localhost',
            },
          })
        );
        expect(vpnRes.status).toBe(200);
      }
    });
  });

  describe('POST /api/v1/k3s/pair/redeem', () => {
    it('returns 403 with Cache-Control: no-store when core-k3s plugin is disabled', async () => {
      hoisted.pluginEnabledRef.current = false;
      const req = new NextRequest('https://localhost/api/v1/k3s/pair/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: '123-456' }),
      });
      const res = await redeemPost(req);
      expect(res.status).toBe(403);
      expect(res.headers.get('Cache-Control')).toBe('no-store');
    });

    it('rejects oversized (>32KB) payloads and invalid pairing codes', async () => {
      const bigHeaderReq = new NextRequest('https://localhost/api/v1/k3s/pair/redeem', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(32 * 1024 + 1),
        },
        body: JSON.stringify({ code: '123-456' }),
      });
      expect((await redeemPost(bigHeaderReq)).status).toBe(413);

      const bigBodyReq = new NextRequest('https://localhost/api/v1/k3s/pair/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: '123-456', pad: 'x'.repeat(33 * 1024) }),
      });
      expect((await redeemPost(bigBodyReq)).status).toBe(413);

      const badCodeReq = new NextRequest('https://localhost/api/v1/k3s/pair/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: 'abc-def' }),
      });
      const badCodeRes = await redeemPost(badCodeReq);
      expect(badCodeRes.status).toBe(400);
      expect(badCodeRes.headers.get('Cache-Control')).toBe('no-store');
      expect(hoisted.callAgentApiDetailedMock).not.toHaveBeenCalled();
    });

    it('resolves client IP, proxies to daemon /v1/k3s/pair/redeem, and propagates status/JSON', async () => {
      hoisted.callAgentApiDetailedMock.mockResolvedValueOnce({
        kind: 'ok',
        data: {
          success: true,
          ticket: 'pair-ticket-xyz',
          serverUrl: 'https://192.168.10.1:6443',
          role: 'agent',
        },
      });

      const req = new NextRequest('https://localhost/api/v1/k3s/pair/redeem', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-forwarded-for': '192.168.10.55',
        },
        body: JSON.stringify({ code: '482-917', hostname: 'worker-02' }),
      });
      // Simulate loopback socket peer so resolveClientIp trusts X-Forwarded-For
      Object.defineProperty(req, 'ip', { value: '127.0.0.1' });

      const res = await redeemPost(req);
      expect(res.status).toBe(200);
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      const json = await res.json();
      expect(json.ticket).toBe('pair-ticket-xyz');

      expect(hoisted.callAgentApiDetailedMock).toHaveBeenCalledWith(
        '/v1/k3s/pair/redeem',
        'POST',
        { code: '482-917', hostname: 'worker-02' },
        15_000,
        { 'X-Axonwall-Client-IP': '192.168.10.55' }
      );

      // Propagates daemon http_error status and body
      hoisted.callAgentApiDetailedMock.mockResolvedValueOnce({
        kind: 'http_error',
        status: 429,
        message: 'Too many failed attempts',
        data: { error: 'Too many failed attempts', retryAfterSec: 60 },
      });
      const errReq = new NextRequest('https://localhost/api/v1/k3s/pair/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: '111222' }),
      });
      const errRes = await redeemPost(errReq);
      expect(errRes.status).toBe(429);
      expect(errRes.headers.get('Cache-Control')).toBe('no-store');
      expect(await errRes.json()).toEqual({
        error: 'Too many failed attempts',
        retryAfterSec: 60,
      });

      // Propagates 503 when daemon unreachable
      hoisted.callAgentApiDetailedMock.mockResolvedValueOnce({ kind: 'unreachable' });
      const unreachReq = new NextRequest('https://localhost/api/v1/k3s/pair/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: '111-222' }),
      });
      expect((await redeemPost(unreachReq)).status).toBe(503);
    });
  });

  describe('GET /api/v1/k3s/pair/binary', () => {
    it('requires core-k3s plugin enabled and Authorization: Bearer <ticket>', async () => {
      hoisted.pluginEnabledRef.current = false;
      const disabledRes = await binaryGet(
        new NextRequest('https://localhost/api/v1/k3s/pair/binary', {
          headers: { Authorization: 'Bearer ticket-123' },
        })
      );
      expect(disabledRes.status).toBe(403);
      expect(disabledRes.headers.get('Cache-Control')).toBe('no-store');

      hoisted.pluginEnabledRef.current = true;
      const missingAuthRes = await binaryGet(
        new NextRequest('https://localhost/api/v1/k3s/pair/binary')
      );
      expect(missingAuthRes.status).toBe(401);

      const emptyBearerRes = await binaryGet(
        new NextRequest('https://localhost/api/v1/k3s/pair/binary', {
          headers: { Authorization: 'Bearer   ' },
        })
      );
      expect(emptyBearerRes.status).toBe(401);
    });

    it('streams binary over Unix socket forwarding Authorization, X-Axonwall-Agent-Token, and X-Axonwall-Client-IP', async () => {
      const seenHeaders: Array<http.IncomingHttpHeaders> = [];
      const seenUrls: string[] = [];
      let attempt = 0;

      binaryHandler = (req, res) => {
        attempt += 1;
        seenHeaders.push(req.headers);
        seenUrls.push(req.url || '');

        // First attempt returns 401 to verify agent-token refresh retry
        if (attempt === 1) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'stale agent token' }));
          return;
        }

        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'X-Axonwall-K3s-SHA256': 'deadbeef'.repeat(8),
          'Content-Length': '11',
        });
        res.write(Buffer.from('hello-'));
        setTimeout(() => {
          res.end(Buffer.from('world'));
        }, 10);
      };

      const req = new NextRequest('https://localhost/api/v1/k3s/pair/binary?arch=amd64', {
        headers: {
          Authorization: 'Bearer pair-ticket-abc',
          'x-forwarded-for': '10.20.30.40',
        },
      });
      Object.defineProperty(req, 'ip', { value: '127.0.0.1' });

      const res = await binaryGet(req);
      expect(res.status).toBe(200);
      expect(res.headers.get('Content-Type')).toBe('application/octet-stream');
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      expect(res.headers.get('X-Axonwall-K3s-SHA256')).toBe('deadbeef'.repeat(8));

      const bodyText = await res.text();
      expect(bodyText).toBe('hello-world');

      expect(hoisted.clearCachedAgentTokenMock).toHaveBeenCalledTimes(1);
      expect(seenUrls).toEqual([
        '/v1/k3s/pair/binary?arch=amd64',
        '/v1/k3s/pair/binary?arch=amd64',
      ]);
      expect(seenHeaders[0]['authorization']).toBe('Bearer pair-ticket-abc');
      expect(seenHeaders[0]['x-axonwall-agent-token']).toBe('initial-agent-token');
      expect(seenHeaders[0]['x-axonwall-client-ip']).toBe('10.20.30.40');
      expect(seenHeaders[1]['x-axonwall-agent-token']).toBe('refreshed-agent-token');
    });
  });

  describe('/api/k3s pairing actions', () => {
    it('enforces admin role and plugin guard on GET ?pairing=1 and POST pair-* actions', async () => {
      // Unauthenticated
      hoisted.sessionRef.current = null;
      expect(
        (await k3sGet(new NextRequest('https://localhost/api/k3s?pairing=1'))).status
      ).toBe(401);
      expect(
        (
          await k3sPost(
            new NextRequest('https://localhost/api/k3s', {
              method: 'POST',
              body: JSON.stringify({ action: 'pair-list' }),
            })
          )
        ).status
      ).toBe(401);

      // Operator/readonly denied for admin-only pairing actions
      hoisted.sessionRef.current = makeSession('operator');
      expect(
        (await k3sGet(new NextRequest('https://localhost/api/k3s?pairing=1'))).status
      ).toBe(403);
      expect(
        (
          await k3sPost(
            new NextRequest('https://localhost/api/k3s', {
              method: 'POST',
              body: JSON.stringify({ action: 'pair-create', preset: 'worker-storage' }),
            })
          )
        ).status
      ).toBe(403);

      // Admin succeeds when core-k3s enabled
      hoisted.sessionRef.current = makeSession('admin');
      hoisted.callAgentApiDetailedMock.mockResolvedValueOnce({
        kind: 'ok',
        data: {
          success: true,
          session: {
            id: 'pair-1',
            code: '123-456',
            preset: 'worker-storage',
            state: 'waiting',
            tlsSas: 'AB12-CD34',
            createdAt: '2026-12-13T00:00:00Z',
            expiresAt: '2026-12-13T00:10:00Z',
          },
        },
      });

      const createRes = await k3sPost(
        new NextRequest('https://localhost/api/k3s', {
          method: 'POST',
          body: JSON.stringify({
            action: 'pair-create',
            preset: 'worker-storage',
            propagateSshKeys: true,
            configureRegistryMirror: true,
            enableServiceLb: true,
          }),
        })
      );
      expect(createRes.status).toBe(200);
      expect(createRes.headers.get('Cache-Control')).toBe('no-store');
      const createdJson = await createRes.json();
      expect(createdJson.success).toBe(true);
      expect(createdJson.session.code).toBe('123-456');
      expect(createdJson.session.tlsSas).toBe('AB12-CD34');
      expect(hoisted.callAgentApiDetailedMock).toHaveBeenCalledWith(
        '/v1/k3s/pair/sessions',
        'POST',
        expect.objectContaining({
          preset: 'worker-storage',
          propagateSshKeys: true,
          configureRegistryMirror: true,
          enableServiceLb: true,
          allowRemoteSource: false,
        }),
        15_000
      );

      // pair-list
      hoisted.callAgentApiDetailedMock.mockResolvedValueOnce({
        kind: 'ok',
        data: {
          sessions: [
            {
              id: 'pair-1',
              preset: 'worker-storage',
              state: 'redeemed',
              redeemedByHost: 'worker-02',
              createdAt: '2026-12-13T00:00:00Z',
              expiresAt: '2026-12-13T00:10:00Z',
            },
          ],
        },
      });
      const listRes = await k3sPost(
        new NextRequest('https://localhost/api/k3s', {
          method: 'POST',
          body: JSON.stringify({ action: 'pair-list' }),
        })
      );
      expect(listRes.status).toBe(200);
      expect(listRes.headers.get('Cache-Control')).toBe('no-store');
      const listJson = await listRes.json();
      expect(listJson.success).toBe(true);
      expect(listJson.sessions[0].redeemedByHost).toBe('worker-02');

      // pair-revoke
      hoisted.callAgentApiDetailedMock.mockResolvedValueOnce({
        kind: 'ok',
        data: { success: true, message: 'Revoked' },
      });
      const revokeRes = await k3sPost(
        new NextRequest('https://localhost/api/k3s', {
          method: 'POST',
          body: JSON.stringify({ action: 'pair-revoke', sessionId: 'pair-1' }),
        })
      );
      expect(revokeRes.status).toBe(200);
      expect(revokeRes.headers.get('Cache-Control')).toBe('no-store');
      expect(hoisted.callAgentApiDetailedMock).toHaveBeenCalledWith(
        '/v1/k3s/pair/sessions?id=pair-1',
        'DELETE',
        undefined,
        10_000
      );

      // GET /api/k3s?pairing=1
      hoisted.callAgentApiMock.mockResolvedValueOnce({ enabled: true, nodes: [] });
      hoisted.callAgentApiDetailedMock.mockResolvedValueOnce({
        kind: 'ok',
        data: { sessions: [{ id: 'pair-2', preset: 'ha-server', state: 'waiting', createdAt: '', expiresAt: '' }] },
      });
      const getPairRes = await k3sGet(new NextRequest('https://localhost/api/k3s?pairing=1'));
      expect(getPairRes.status).toBe(200);
      expect(getPairRes.headers.get('Cache-Control')).toBe('no-store');
      const getPairJson = await getPairRes.json();
      expect(getPairJson.pairingSessions).toHaveLength(1);
      expect(getPairJson.pairingSessions[0].id).toBe('pair-2');

      // Disabled plugin returns 403
      hoisted.pluginEnabledRef.current = false;
      expect(
        (
          await k3sPost(
            new NextRequest('https://localhost/api/k3s', {
              method: 'POST',
              body: JSON.stringify({ action: 'pair-list' }),
            })
          )
        ).status
      ).toBe(403);
    });
  });
});
