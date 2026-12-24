import http from 'node:http';
import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { isConsoleUser, isPasswordChangeEnforced } from '@/server/auth-guard';
import { callAgentApiDetailed } from '@/server/agent-client';
import type { NetBoxStatusSnapshot } from '@/server/agent';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const DEFAULT_NETBOX_HOST = 'netbox.netbox.svc.cluster.local';
const DEFAULT_NETBOX_PORT = 8080;
const CACHE_TTL_MS = 60_000;
const STATUS_TIMEOUT_MS = 15_000;
const UPSTREAM_TIMEOUT_MS = 30_000;

const SAFE_IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const SAFE_IPV6_RE = /^[0-9a-fA-F:]+$/;

const SKIP_REQUEST_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'proxy-authorization',
  'te',
  'trailers',
  'content-length',
  'accept-encoding',
  'host',
  'x-forwarded-host',
  'forwarded',
  'x-forwarded-port',
  'x-forwarded-server',
  'x-forwarded-proto',
  'x-real-ip',
  'x-forwarded-for',
]);

const SKIP_RESPONSE_HEADERS = new Set([
  'transfer-encoding',
  'connection',
  'content-encoding',
  'content-length',
  'x-frame-options',
  'content-security-policy',
  'set-cookie',
]);

interface CachedTarget {
  host: string;
  port: number;
  enabled: boolean;
  expiresAt: number;
}

interface UpstreamHttpResponse {
  statusCode: number;
  statusMessage: string;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

let cachedTarget: CachedTarget | null = null;
let inflightTarget: Promise<{ host: string; port: number; enabled: boolean }> | null = null;

function isValidIpLiteral(value: string): boolean {
  if (SAFE_IPV4_RE.test(value)) {
    return value.split('.').every((octet) => {
      const n = Number(octet);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }
  return value.includes(':') && SAFE_IPV6_RE.test(value);
}

function formatHostHeader(host: string, port: number): string {
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}

async function resolveNetBoxTarget(): Promise<{ host: string; port: number; enabled: boolean }> {
  const now = Date.now();
  if (cachedTarget && cachedTarget.expiresAt > now) {
    return {
      host: cachedTarget.host,
      port: cachedTarget.port,
      enabled: cachedTarget.enabled,
    };
  }

  if (inflightTarget) {
    return inflightTarget;
  }

  inflightTarget = (async () => {
    const res = await callAgentApiDetailed<NetBoxStatusSnapshot>(
      '/v1/netbox/status',
      'GET',
      undefined,
      STATUS_TIMEOUT_MS,
    );

    if (res.kind !== 'ok' || !res.data) {
      return {
        host: DEFAULT_NETBOX_HOST,
        port: DEFAULT_NETBOX_PORT,
        enabled: true,
      };
    }

    const data = res.data;
    const rawIp = String(data.clusterIp || '').trim();
    const host = isValidIpLiteral(rawIp) ? rawIp : DEFAULT_NETBOX_HOST;

    let port = DEFAULT_NETBOX_PORT;
    const candidates = [data.internalServiceUrl, data.endpointUrl];
    for (const candidate of candidates) {
      if (!candidate) continue;
      try {
        const parsed = new URL(candidate);
        const parsedPort = Number(parsed.port);
        if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
          port = parsedPort;
          break;
        }
      } catch {
        // Ignore malformed URLs and fall back to default port.
      }
    }

    const enabled = Boolean(data.enabled);
    cachedTarget = {
      host,
      port,
      enabled,
      expiresAt: Date.now() + CACHE_TTL_MS,
    };

    return { host, port, enabled };
  })().finally(() => {
    inflightTarget = null;
  });

  return inflightTarget;
}

function sendUpstreamHttpRequest(
  options: http.RequestOptions,
  body: Buffer | undefined,
  collectBody: boolean,
): Promise<UpstreamHttpResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      const chunks: Buffer[] = [];
      if (!collectBody) {
        res.resume();
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 502,
            statusMessage: res.statusMessage ?? '',
            headers: res.headers,
            body: Buffer.alloc(0),
          });
        });
        return;
      }

      res.on('data', (chunk: Buffer | string) => {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      });
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode ?? 502,
          statusMessage: res.statusMessage ?? '',
          headers: res.headers,
          body: Buffer.concat(chunks),
        });
      });
      res.on('error', reject);
    });

    req.setTimeout(UPSTREAM_TIMEOUT_MS, () => {
      req.destroy(new Error('Upstream NetBox request timed out'));
    });

    req.on('error', reject);

    if (body && body.length > 0) {
      req.write(body);
    }
    req.end();
  });
}

function serviceUnavailableResponse(message: string): NextResponse {
  const escaped = message
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>NetBox Unavailable</title>
  <style>
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: #020617; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; }
    .card { max-width: 480px; padding: 24px; border-radius: 16px; border: 1px solid #1e293b; background: #0f172a; }
    h1 { margin: 0 0 8px; font-size: 16px; color: #f8fafc; }
    p { margin: 0; font-size: 13px; color: #94a3b8; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="card">
    <h1>NetBox UI Unavailable</h1>
    <p>${escaped}</p>
  </div>
</body>
</html>`;
  return new NextResponse(html, {
    status: 503,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Frame-Options': 'SAMEORIGIN',
      'Content-Security-Policy': "frame-ancestors 'self'",
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function rewriteLocation(location: string, targetHost: string, targetPort: number): string {
  const prefixes = [
    `http://127.0.0.1:${targetPort}`,
    `https://127.0.0.1:${targetPort}`,
    `http://${formatHostHeader(targetHost, targetPort)}`,
    `https://${formatHostHeader(targetHost, targetPort)}`,
  ];
  for (const prefix of prefixes) {
    if (location.startsWith(prefix)) {
      return location.slice(prefix.length) || '/netbox/';
    }
  }
  return location;
}

function rewriteSetCookie(cookie: string, isHttps: boolean): string {
  let out = cookie.replace(/;\s*Domain=[^;]*/gi, '');
  if (!isHttps) {
    out = out.replace(/;\s*Secure\b/gi, '');
  }
  return out;
}


// Audit 2026-12-24 #13: /netbox/* sits outside the /api middleware
// matcher, so it bypassed the RBAC/service-token/CSRF checks every
// /api route gets. The checks are applied here instead: a console
// session is always required (a NetBox API token alone no longer
// suffices), and cookie-authenticated mutations need same-origin
// proof, mirroring middleware.ts (x-forwarded-host only counts
// behind an explicitly trusted proxy).
function hasSameOriginProof(request: NextRequest): boolean {
  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite === 'cross-site') return false;
  const SAFE_HOST_RE = /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::\d{1,5})?$/;
  const trustProxy =
    process.env.AXONWALL_TRUST_PROXY === '1' || process.env.AXONWALL_TRUST_PROXY === 'true';
  const trustedHosts = new Set(
    (process.env.AXONWALL_TRUSTED_HOSTS || '')
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
  );
  const rawFwdHost = request.headers.get('x-forwarded-host')?.split(',')[0]?.trim();
  const fwdHostTrusted =
    Boolean(rawFwdHost) &&
    SAFE_HOST_RE.test(rawFwdHost!) &&
    (trustProxy || trustedHosts.has(rawFwdHost!.toLowerCase()));
  const host = fwdHostTrusted ? rawFwdHost! : request.headers.get('host');
  const expectedHost = host ? host.split(',')[0].trim().toLowerCase() : '';
  const origin = request.headers.get('origin');
  if (origin === 'null') return false;
  if (origin) {
    try {
      return Boolean(expectedHost) && new URL(origin).host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }
  if (secFetchSite === 'same-origin') return true;
  const referer = request.headers.get('referer');
  if (referer) {
    try {
      return Boolean(expectedHost) && new URL(referer).host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }
  return false;
}

async function proxyNetBox(request: NextRequest): Promise<NextResponse> {
  const { pathname, search, protocol } = request.nextUrl;

  // Audit 2026-12-24 #13: always require a console session. The old
  // NetBox-API-token bypass let anyone holding (or guessing) a NetBox
  // token reach the proxy with no Axonwall RBAC at all; NetBox's own
  // auth still applies upstream, on top of this gate. Service tokens
  // and VPN-portal-only accounts are not console sessions.
  const session = await getSession();
  if (!session) {
    const accept = (request.headers.get('accept') || '').toLowerCase();
    if (request.method === 'GET' && accept.includes('text/html')) {
      return NextResponse.redirect(new URL('/login', request.url));
    }
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (session.source === 'service_token' || !isConsoleUser(session)) {
    return NextResponse.json(
      { error: 'Forbidden: console session required before accessing NetBox.' },
      { status: 403 },
    );
  }
  if (isPasswordChangeEnforced(session)) {
    return NextResponse.json(
      { error: 'Forbidden: password change required before accessing NetBox.' },
      { status: 403 },
    );
  }
  const isMutation = !['GET', 'HEAD', 'OPTIONS'].includes(request.method.toUpperCase());
  if (isMutation && !hasSameOriginProof(request)) {
    return NextResponse.json(
      { error: 'Forbidden: Cross-origin request rejected.' },
      { status: 403 },
    );
  }

  const target = await resolveNetBoxTarget();
  if (!target.enabled) {
    return serviceUnavailableResponse(
      'NetBox is currently disabled in Axonwall services configuration. Enable the NetBox plugin to access the embedded UI.',
    );
  }

  const forwardedProto = request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim();
  const incomingProto = (forwardedProto || protocol.replace(':', '') || 'https').toLowerCase();
  const isHttps = incomingProto === 'https';
  const loopbackOrigin = `http://127.0.0.1:${target.port}`;

  const outHeaders: http.OutgoingHttpHeaders = {};
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (SKIP_REQUEST_HEADERS.has(lower)) return;
    if (lower === 'cookie') {
      // Never leak the Axonwall console session to the NetBox
      // upstream; NetBox's own cookies pass through.
      const kept = value
        .split(';')
        .map((part) => part.trim())
        .filter((part) => part && !part.startsWith('axonwall_session='));
      if (kept.length > 0) outHeaders['cookie'] = kept.join('; ');
      return;
    }
    if (lower === 'authorization' && /^Bearer\s+/i.test(value)) {
      // A Bearer credential here is the Axonwall session/service
      // token, not NetBox auth (NetBox uses `Token ...`).
      return;
    }
    if (lower === 'origin') {
      outHeaders['origin'] = loopbackOrigin;
      return;
    }
    if (lower === 'referer') {
      try {
        const ref = new URL(value);
        outHeaders['referer'] = `${loopbackOrigin}${ref.pathname}${ref.search}`;
      } catch {
        outHeaders['referer'] = `${loopbackOrigin}/netbox/`;
      }
      return;
    }
    outHeaders[lower] = value;
  });

  // node:http sends the explicit Host header over the wire (unlike undici fetch).
  // Use x-forwarded-proto: http to match the rewritten http://127.0.0.1 Origin/Referer
  // so Django CsrfViewMiddleware accepts POST requests even when the browser used HTTPS.
  outHeaders['host'] = `127.0.0.1:${target.port}`;
  outHeaders['x-forwarded-proto'] = 'http';

  const method = request.method.toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD';
  const bodyBuffer = hasBody ? Buffer.from(await request.arrayBuffer()) : undefined;
  if (bodyBuffer && bodyBuffer.length > 0) {
    outHeaders['content-length'] = String(bodyBuffer.length);
  }

  // NetBox's NGINX Unit serves static & media files at /static/ and /media/
  // rather than under BASE_PATH (/netbox/static/, /netbox/media/).
  const upstreamPath =
    pathname.startsWith('/netbox/static/') || pathname.startsWith('/netbox/media/')
      ? pathname.slice('/netbox'.length)
      : pathname;

  let upstreamRes: UpstreamHttpResponse;
  try {
    upstreamRes = await sendUpstreamHttpRequest(
      {
        hostname: target.host,
        port: target.port,
        path: `${upstreamPath}${search}`,
        method,
        headers: outHeaders,
      },
      bodyBuffer,
      method !== 'HEAD',
    );
  } catch {
    cachedTarget = null;
    return serviceUnavailableResponse(
      'NetBox is still starting or unreachable from the portal. Wait for the NetBox pods to become Ready and reload.',
    );
  }

  const responseHeaders = new Headers();
  for (const [key, rawValue] of Object.entries(upstreamRes.headers)) {
    if (rawValue === undefined) continue;
    const lower = key.toLowerCase();
    if (SKIP_RESPONSE_HEADERS.has(lower)) continue;
    const value = Array.isArray(rawValue) ? rawValue.join(', ') : rawValue;
    if (lower === 'location') {
      responseHeaders.set('location', rewriteLocation(value, target.host, target.port));
      continue;
    }
    responseHeaders.set(key, value);
  }

  const setCookies = upstreamRes.headers['set-cookie'];
  if (Array.isArray(setCookies)) {
    for (const cookie of setCookies) {
      responseHeaders.append('set-cookie', rewriteSetCookie(cookie, isHttps));
    }
  } else if (typeof setCookies === 'string') {
    responseHeaders.append('set-cookie', rewriteSetCookie(setCookies, isHttps));
  }

  responseHeaders.set('X-Frame-Options', 'SAMEORIGIN');
  responseHeaders.set('Content-Security-Policy', "frame-ancestors 'self'");
  responseHeaders.set('X-Content-Type-Options', 'nosniff');

  const isNullBodyStatus =
    upstreamRes.statusCode === 204 ||
    upstreamRes.statusCode === 205 ||
    upstreamRes.statusCode === 304;
  const responseBody = method === 'HEAD' || isNullBodyStatus ? null : new Uint8Array(upstreamRes.body);
  return new NextResponse(responseBody, {
    status: upstreamRes.statusCode,
    statusText: upstreamRes.statusMessage,
    headers: responseHeaders,
  });
}

export const GET = proxyNetBox;
export const POST = proxyNetBox;
export const PUT = proxyNetBox;
export const PATCH = proxyNetBox;
export const DELETE = proxyNetBox;
export const HEAD = proxyNetBox;
export const OPTIONS = proxyNetBox;
