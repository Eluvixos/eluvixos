import { NextRequest, NextResponse } from 'next/server';
import { callAgentApiDetailed } from '@/server/agent-client';
import { resolveClientIp } from '@/server/headscale-network';
import { checkPluginApiGuard } from '@/server/plugin-guard';

export const dynamic = 'force-dynamic';

const MAX_REDEEM_BODY_BYTES = 32 * 1024;
const NO_STORE_HEADERS = { 'Cache-Control': 'no-store' };
const PAIR_CODE_RE = /^\d{3}-?\d{3}$/;

export async function POST(req: NextRequest) {
  const pluginGuard = await checkPluginApiGuard('core-k3s');
  if (pluginGuard) {
    pluginGuard.headers.set('Cache-Control', 'no-store');
    return pluginGuard;
  }

  const rawContentLength = req.headers.get('content-length');
  if (rawContentLength !== null) {
    const parsedLength = Number(rawContentLength);
    if (!Number.isFinite(parsedLength) || parsedLength < 0 || parsedLength > MAX_REDEEM_BODY_BYTES) {
      return NextResponse.json(
        { error: 'Payload too large (maximum 32KB)' },
        { status: 413, headers: NO_STORE_HEADERS }
      );
    }
  }

  let rawBody = '';
  try {
    rawBody = await req.text();
  } catch {
    return NextResponse.json(
      { error: 'Invalid request body' },
      { status: 400, headers: NO_STORE_HEADERS }
    );
  }

  if (Buffer.byteLength(rawBody, 'utf8') > MAX_REDEEM_BODY_BYTES) {
    return NextResponse.json(
      { error: 'Payload too large (maximum 32KB)' },
      { status: 413, headers: NO_STORE_HEADERS }
    );
  }

  let body: Record<string, unknown>;
  try {
    const parsed = rawBody ? JSON.parse(rawBody) : null;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return NextResponse.json(
        { error: 'JSON object body is required' },
        { status: 400, headers: NO_STORE_HEADERS }
      );
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return NextResponse.json(
      { error: 'Invalid JSON request body' },
      { status: 400, headers: NO_STORE_HEADERS }
    );
  }

  const rawCode = typeof body.code === 'string' ? body.code.trim() : '';
  if (!PAIR_CODE_RE.test(rawCode)) {
    return NextResponse.json(
      { error: 'Valid 6-digit pairing code is required (e.g. 123-456)' },
      { status: 400, headers: NO_STORE_HEADERS }
    );
  }

  const clientIp = resolveClientIp(req);
  const res = await callAgentApiDetailed<Record<string, unknown>>(
    '/v1/k3s/pair/redeem',
    'POST',
    { ...body, code: rawCode },
    15_000,
    { 'X-Axonwall-Client-IP': clientIp }
  );

  if (res.kind === 'ok') {
    return NextResponse.json(res.data, { status: 200, headers: NO_STORE_HEADERS });
  }
  if (res.kind === 'http_error') {
    const payload =
      res.data && typeof res.data === 'object' ? res.data : { error: res.message };
    return NextResponse.json(payload, { status: res.status, headers: NO_STORE_HEADERS });
  }
  if (res.kind === 'timeout') {
    return NextResponse.json(
      { error: 'Daemon request timed out while redeeming pairing code' },
      { status: 504, headers: NO_STORE_HEADERS }
    );
  }
  return NextResponse.json(
    { error: 'K3s pairing unavailable: axonwalld daemon unreachable.' },
    { status: 503, headers: NO_STORE_HEADERS }
  );
}
