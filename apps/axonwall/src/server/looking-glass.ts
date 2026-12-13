import { NextResponse } from 'next/server';
import { z } from 'zod';
import type { DesiredState } from '@axonwall/lib/schemas';
import { callAgentApiDetailed } from './agent-client';

export const LOOKING_GLASS_QUERIES = [
  'bgp_summary',
  'bgp_prefix',
  'bgp_as_path',
  'bgp_community',
  'bgp_neighbor',
  'rpki_status',
  'ping',
  'traceroute',
  'mtr',
] as const;

export type LookingGlassQueryType = (typeof LOOKING_GLASS_QUERIES)[number];

export const PROBE_QUERIES = new Set<LookingGlassQueryType>(['ping', 'traceroute', 'mtr']);

export const LookingGlassQuerySchema = z.object({
  query: z.enum(LOOKING_GLASS_QUERIES),
  family: z.enum(['ipv4', 'ipv6']).default('ipv4'),
  target: z.string().trim().max(253).optional().default(''),
  neighborView: z
    .enum(['routes', 'advertised-routes', 'received-routes'])
    .optional()
    .default('routes'),
  jsonOutput: z.boolean().optional().default(false),
});

export type LookingGlassQueryInput = z.infer<typeof LookingGlassQuerySchema>;

export interface LookingGlassDaemonResponse {
  ok: boolean;
  query: string;
  family: string;
  target?: string;
  output: string;
  durationMs: number;
  error?: string;
}

export function resolveLookingGlassMetadata(state: Partial<DesiredState>) {
  const lg = state.lookingGlass;
  return {
    siteName: lg?.siteName?.trim() || state.system?.hostname?.trim() || 'Axonwall BGP Looking Glass',
    asn: lg?.asn ?? state.frr?.bgp?.asNumber ?? null,
    peeringDbUrl: lg?.peeringDbUrl?.trim() || null,
    publicEnabled: lg?.publicEnabled === true,
    publicDomain: lg?.publicDomain?.trim() || null,
    allowProbes: lg?.allowProbes !== false,
    allowPublicProbes: lg?.allowPublicProbes === true,
    rateLimitPerMinute: lg?.rateLimitPerMinute ?? 30,
    exposeWanHttps: lg?.exposeWanHttps === true,
  };
}

// Per-IP sliding-window timestamps (1-minute window), bounded to prevent unbounded map growth.
const RATE_LIMIT_WINDOW_MS = 60_000;
const MAX_TRACKED_IPS = 4096;
const publicRateLimitBuckets = new Map<string, number[]>();

export function checkPublicLookingGlassRateLimit(
  clientKey: string,
  limitPerMinute: number,
  now = Date.now(),
): { allowed: true } | { allowed: false; retryAfterSeconds: number } {
  const limit = Math.max(1, Math.min(300, Math.trunc(limitPerMinute || 30)));
  const cutoff = now - RATE_LIMIT_WINDOW_MS;

  const existing = publicRateLimitBuckets.get(clientKey) ?? [];
  const recent = existing.filter((ts) => ts > cutoff);

  if (recent.length >= limit) {
    const oldest = recent[0] ?? now;
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + RATE_LIMIT_WINDOW_MS - now) / 1000));
    publicRateLimitBuckets.set(clientKey, recent);
    return { allowed: false, retryAfterSeconds };
  }

  recent.push(now);
  if (publicRateLimitBuckets.size >= MAX_TRACKED_IPS && !publicRateLimitBuckets.has(clientKey)) {
    for (const [key, stamps] of publicRateLimitBuckets) {
      if (stamps.every((ts) => ts <= cutoff)) {
        publicRateLimitBuckets.delete(key);
      }
      if (publicRateLimitBuckets.size < MAX_TRACKED_IPS) break;
    }
    while (publicRateLimitBuckets.size >= MAX_TRACKED_IPS) {
      const oldestKey = publicRateLimitBuckets.keys().next().value;
      if (oldestKey === undefined) break;
      publicRateLimitBuckets.delete(oldestKey);
    }
  }
  publicRateLimitBuckets.set(clientKey, recent);
  return { allowed: true };
}

export async function forwardLookingGlassQuery(
  input: LookingGlassQueryInput & { publicOrigin?: boolean },
): Promise<NextResponse> {
  const res = await callAgentApiDetailed<LookingGlassDaemonResponse>(
    '/v1/routing/looking-glass',
    'POST',
    { ...input, publicOrigin: input.publicOrigin === true },
    18_000,
  );

  if (res.kind === 'ok') {
    return NextResponse.json(res.data);
  }
  if (res.kind === 'http_error') {
    const data = res.data && typeof res.data === 'object' ? res.data : undefined;
    return NextResponse.json(
      data ?? { ok: false, error: res.message, output: '' },
      { status: res.status === 400 ? 400 : 502 },
    );
  }
  if (res.kind === 'timeout') {
    return NextResponse.json(
      { ok: false, error: 'Looking Glass query timed out', output: '' },
      { status: 504 },
    );
  }
  return NextResponse.json(
    { ok: false, error: 'Axonwall daemon unavailable', output: '' },
    { status: 503 },
  );
}
