import { NextRequest, NextResponse } from 'next/server';
import { isPluginEnabled } from '@eluvixos/lib/plugins';
import { extractClientIpFromHeaders } from '@/server/auth-internal';
import { getDesiredStateInternal } from '@/server/desired-state-internal';
import {
  checkPublicLookingGlassRateLimit,
  forwardLookingGlassQuery,
  LOOKING_GLASS_QUERIES,
  LookingGlassQuerySchema,
  PROBE_QUERIES,
  resolveLookingGlassMetadata,
} from '@/server/looking-glass';

async function loadPublicLookingGlassState() {
  const state = await getDesiredStateInternal();
  if (!isPluginEnabled('bgp-looking-glass', state) || state.lookingGlass?.publicEnabled !== true) {
    return null;
  }
  return resolveLookingGlassMetadata(state);
}

export async function GET() {
  const meta = await loadPublicLookingGlassState();
  if (!meta) {
    return NextResponse.json(
      { error: 'Public BGP Looking Glass is disabled' },
      { status: 404 },
    );
  }

  return NextResponse.json({
    siteName: meta.siteName,
    asn: meta.asn,
    peeringDbUrl: meta.peeringDbUrl,
    probesEnabled: meta.allowPublicProbes,
    rateLimitPerMinute: meta.rateLimitPerMinute,
    supportedQueries: meta.allowPublicProbes
      ? [...LOOKING_GLASS_QUERIES]
      : LOOKING_GLASS_QUERIES.filter((q) => !PROBE_QUERIES.has(q)),
  });
}

export async function POST(req: NextRequest) {
  const meta = await loadPublicLookingGlassState();
  if (!meta) {
    return NextResponse.json(
      { ok: false, error: 'Public BGP Looking Glass is disabled', output: '' },
      { status: 404 },
    );
  }

  const clientIp = extractClientIpFromHeaders(req.headers) || 'global';
  const rate = checkPublicLookingGlassRateLimit(clientIp, meta.rateLimitPerMinute);
  if (!rate.allowed) {
    return NextResponse.json(
      {
        ok: false,
        error: `Rate limit exceeded. Try again in ${rate.retryAfterSeconds}s.`,
        output: '',
      },
      {
        status: 429,
        headers: { 'Retry-After': String(rate.retryAfterSeconds) },
      },
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = LookingGlassQuerySchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      {
        ok: false,
        error: parsed.error.issues[0]?.message || 'Invalid Looking Glass query payload',
        output: '',
      },
      { status: 400 },
    );
  }

  if (PROBE_QUERIES.has(parsed.data.query) && !meta.allowPublicProbes) {
    return NextResponse.json(
      {
        ok: false,
        error: 'Network probes (ping, traceroute, mtr) are disabled on the public Looking Glass',
        output: '',
      },
      { status: 403 },
    );
  }

  return await forwardLookingGlassQuery({ ...parsed.data, publicOrigin: true });
}
