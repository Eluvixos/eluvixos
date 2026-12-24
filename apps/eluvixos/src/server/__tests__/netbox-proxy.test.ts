import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';

const mockGetSession = vi.fn();
const mockCallAgentApiDetailed = vi.fn();

vi.mock('@/server/auth', () => ({
  getSession: (...args: unknown[]) => mockGetSession(...args),
}));

vi.mock('@/server/agent-client', () => ({
  callAgentApiDetailed: (...args: unknown[]) => mockCallAgentApiDetailed(...args),
}));

let GET: typeof import('@/app/netbox/[[...path]]/route').GET;
let POST: typeof import('@/app/netbox/[[...path]]/route').POST;
let activeServers: http.Server[] = [];

async function startUpstreamServer(
  handler: http.RequestListener,
): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(handler);
  activeServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, port };
}

describe('/netbox reverse proxy route', () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    vi.resetModules();
    const mod = await import('@/app/netbox/[[...path]]/route');
    GET = mod.GET;
    POST = mod.POST;
  });

  afterEach(async () => {
    await Promise.all(
      activeServers.map(
        (server) =>
          new Promise<void>((resolve) => {
            server.close(() => resolve());
          }),
      ),
    );
    activeServers = [];
  });

  it('rejects unauthenticated API requests with 401', async () => {
    mockGetSession.mockResolvedValue(null);
    const req = new NextRequest('https://portal.axonwall.com/netbox/api/status/', {
      headers: { accept: 'application/json' },
    });
    const res = await GET(req);
    expect(res.status).toBe(401);
  });

  it('rejects /netbox/api/* Token requests without a console session, forwards with one (audit #13)', async () => {
    let seenAuth = '';
    let seenPath = '';
    const { port } = await startUpstreamServer((req, res) => {
      seenAuth = String(req.headers.authorization || '');
      seenPath = req.url || '';
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ count: 1, results: [] }));
    });
    mockGetSession.mockResolvedValue(null);
    mockCallAgentApiDetailed.mockResolvedValue({
      kind: 'ok',
      data: {
        enabled: true,
        clusterIp: '127.0.0.1',
        internalServiceUrl: `http://127.0.0.1:${port}`,
      },
    });
    const req = new NextRequest('https://portal.axonwall.com/netbox/api/dcim/sites/', {
      headers: {
        accept: 'application/json',
        authorization: 'Token nbt_cross_dc_secret',
      },
    });
    // No console session: the NetBox token alone no longer suffices.
    const denied = await GET(req);
    expect(denied.status).toBe(401);
    expect(seenAuth).toBe('');

    // With a console session the Token still reaches NetBox upstream.
    mockGetSession.mockResolvedValue({
      username: 'admin',
      roles: ['admin'],
      privileges: ['*'],
      source: 'local',
      passwordChangeRequired: false,
    });
    const res = await GET(req);
    expect(res.status).toBe(200);
    expect(seenAuth).toBe('Token nbt_cross_dc_secret');
    expect(seenPath).toBe('/netbox/api/dcim/sites/');
  });

  it('rejects non-console sessions (vpn_user, service token) with 403 (audit #13)', async () => {
    for (const session of [
      { username: 'vpnuser', roles: ['vpn_user'], privileges: [], source: 'local', passwordChangeRequired: false },
      { username: 'svc:x', roles: ['admin'], privileges: ['*'], source: 'service_token', scopes: ['*'], passwordChangeRequired: false },
    ]) {
      mockGetSession.mockResolvedValue(session);
      const req = new NextRequest('https://portal.axonwall.com/netbox/api/dcim/sites/', {
        headers: { accept: 'application/json' },
      });
      const res = await GET(req);
      expect(res.status).toBe(403);
    }
  });

  it('requires same-origin proof for mutations (CSRF, audit #13)', async () => {
    mockGetSession.mockResolvedValue({
      username: 'admin',
      roles: ['admin'],
      privileges: ['*'],
      source: 'local',
      passwordChangeRequired: false,
    });
    // Cross-origin POST: rejected before any upstream call.
    const crossOrigin = new NextRequest('https://portal.axonwall.com/netbox/api/dcim/sites/', {
      method: 'POST',
      headers: { origin: 'https://evil.example', 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'HQ' }),
    });
    expect((await POST(crossOrigin)).status).toBe(403);
    // No origin/referer/sec-fetch proof at all: also rejected.
    const noProof = new NextRequest('https://portal.axonwall.com/netbox/api/dcim/sites/', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'HQ' }),
    });
    expect((await POST(noProof)).status).toBe(403);
    expect(mockCallAgentApiDetailed).not.toHaveBeenCalled();
  });

  it('redirects unauthenticated HTML GET requests to /login', async () => {
    mockGetSession.mockResolvedValue(null);
    const req = new NextRequest('https://portal.axonwall.com/netbox/', {
      headers: { accept: 'text/html' },
    });
    const res = await GET(req);
    expect(res.status).toBe(307);
    expect(res.headers.get('location')).toBe('https://portal.axonwall.com/login');
  });

  it('sends explicit Host/Origin/Referer headers over node:http, strips proxy host headers, rewrites Location and Set-Cookie, and sets SAMEORIGIN framing headers', async () => {
    let seenUrl = '';
    let seenHost = '';
    let seenOrigin = '';
    let seenReferer = '';
    let seenXForwardedHost: string | string[] | undefined;
    let seenForwarded: string | string[] | undefined;
    let seenXForwardedProto: string | string[] | undefined;

    const { port } = await startUpstreamServer((req, res) => {
      seenUrl = req.url || '';
      seenHost = req.headers.host || '';
      seenOrigin = String(req.headers.origin || '');
      seenReferer = String(req.headers.referer || '');
      seenXForwardedHost = req.headers['x-forwarded-host'];
      seenForwarded = req.headers['forwarded'];
      seenXForwardedProto = req.headers['x-forwarded-proto'];
      res.writeHead(302, {
        'Content-Type': 'text/html; charset=utf-8',
        Location: `http://127.0.0.1:${port}/netbox/login/`,
        'X-Frame-Options': 'DENY',
        'Content-Security-Policy': "frame-ancestors 'none'",
        'Set-Cookie': [
          'sessionid=abc123; Domain=127.0.0.1; Path=/netbox/; HttpOnly; SameSite=Lax; Secure',
        ],
      });
      res.end('<html>ok</html>');
    });

    mockGetSession.mockResolvedValue({ username: 'admin', roles: ['admin'], privileges: ['*'], source: 'local', passwordChangeRequired: false });
    mockCallAgentApiDetailed.mockResolvedValue({
      kind: 'ok',
      data: {
        enabled: true,
        clusterIp: '127.0.0.1',
        internalServiceUrl: `http://127.0.0.1:${port}`,
        endpointUrl: 'https://netbox.axonwall.local',
      },
    });

    const req = new NextRequest('https://portal.axonwall.com/netbox/dcim/devices/?status=active', {
      headers: {
        accept: 'text/html',
        origin: 'https://portal.axonwall.com',
        referer: 'https://portal.axonwall.com/netbox/',
        'x-forwarded-host': 'evil.or.external:2966',
        forwarded: 'host=external',
        'x-forwarded-proto': 'https',
      },
    });
    const res = await GET(req);

    expect(seenUrl).toBe('/netbox/dcim/devices/?status=active');
    expect(seenHost).toBe(`127.0.0.1:${port}`);
    expect(seenOrigin).toBe(`http://127.0.0.1:${port}`);
    expect(seenReferer).toBe(`http://127.0.0.1:${port}/netbox/`);
    expect(seenXForwardedHost).toBeUndefined();
    expect(seenForwarded).toBeUndefined();
    expect(seenXForwardedProto).toBe('http');

    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/netbox/login/');
    expect(res.headers.get('x-frame-options')).toBe('SAMEORIGIN');
    expect(res.headers.get('content-security-policy')).toBe("frame-ancestors 'self'");
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    const setCookie = res.headers.get('set-cookie') || '';
    expect(setCookie).toContain('sessionid=abc123');
    expect(setCookie).not.toMatch(/Domain=/i);
  });

  it('blocks mutations when passwordChangeRequired is true', async () => {
    mockGetSession.mockResolvedValue({ username: 'admin', roles: ['admin'], privileges: ['*'], source: 'local', passwordChangeRequired: true });
    const req = new NextRequest('https://portal.axonwall.com/netbox/api/dcim/sites/', {
      method: 'POST',
      body: JSON.stringify({ name: 'HQ' }),
    });
    const res = await POST(req);
    expect(res.status).toBe(403);
  });

  it('deduplicates concurrent /v1/netbox/status lookups and strips /netbox prefix for static assets', async () => {
    const seenUrls: string[] = [];
    const { port } = await startUpstreamServer((req, res) => {
      seenUrls.push(req.url || '');
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
    });

    mockGetSession.mockResolvedValue({ username: 'admin', roles: ['admin'], privileges: ['*'], source: 'local', passwordChangeRequired: false });
    mockCallAgentApiDetailed.mockImplementation(
      () =>
        new Promise((resolve) =>
          setTimeout(
            () =>
              resolve({
                kind: 'ok',
                data: {
                  enabled: true,
                  clusterIp: '127.0.0.1',
                  internalServiceUrl: `http://127.0.0.1:${port}`,
                  endpointUrl: 'https://netbox.axonwall.local',
                },
              }),
            25,
          ),
        ),
    );

    const req1 = new NextRequest('https://portal.axonwall.com/netbox/static/a.css?v=1');
    const req2 = new NextRequest('https://portal.axonwall.com/netbox/media/logo.png');
    const [res1, res2] = await Promise.all([GET(req1), GET(req2)]);

    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);
    expect(mockCallAgentApiDetailed).toHaveBeenCalledTimes(1);
    expect(seenUrls.sort()).toEqual(['/media/logo.png', '/static/a.css?v=1']);
  });

  it('returns null body for upstream 304 Not Modified responses', async () => {
    const { port } = await startUpstreamServer((_req, res) => {
      res.writeHead(304, { ETag: '"68130bdf-522"' });
      res.end();
    });

    mockGetSession.mockResolvedValue({ username: 'admin', roles: ['admin'], privileges: ['*'], source: 'local', passwordChangeRequired: false });
    mockCallAgentApiDetailed.mockResolvedValue({
      kind: 'ok',
      data: {
        enabled: true,
        clusterIp: '127.0.0.1',
        internalServiceUrl: `http://127.0.0.1:${port}`,
        endpointUrl: 'https://netbox.axonwall.local',
      },
    });

    const req = new NextRequest('https://portal.axonwall.com/netbox/static/setmode.js?v=4.2.9', {
      headers: { 'if-none-match': '"68130bdf-522"' },
    });
    const res = await GET(req);
    expect(res.status).toBe(304);
    expect(res.body).toBeNull();
    expect(res.headers.get('etag')).toBe('"68130bdf-522"');
  });
});
