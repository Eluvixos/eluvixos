export interface EntitlementDecision {
  allowed: boolean;
  source: 'community' | 'billama' | 'cache' | 'unconfigured' | 'error';
  status: string;
  planSlug: string | null;
  expiresAt: string | null;
}

interface CacheEntry {
  decision: EntitlementDecision;
  cachedAt: number;
}

const DEFAULT_TTL_MS = 5 * 60 * 1000;
const cache = new Map<string, CacheEntry>();

export function clearEntitlementCache(): void {
  cache.clear();
}

/**
 * Verify a feature entitlement against Billama 4.1.
 * - Community features (`paid: false`) fail open.
 * - Paid features (`paid: true`) fail closed when unconfigured, denied, or unreachable
 *   beyond the short-TTL cache window.
 */
export async function verifyEluvixEntitlement(
  featureKey: string,
  options: {
    orgId?: string;
    paid?: boolean;
    ttlMs?: number;
    appSlug?: string;
  } = {},
): Promise<EntitlementDecision> {
  const paid = options.paid ?? true;
  if (!paid) {
    return {
      allowed: true,
      source: 'community',
      status: 'COMMUNITY',
      planSlug: 'community',
      expiresAt: null,
    };
  }

  const baseUrl = process.env.BILLAMA_API_URL?.replace(/\/+$/, '');
  const apiKey = process.env.BILLAMA_API_KEY;
  if (!baseUrl || !apiKey) {
    return {
      allowed: false,
      source: 'unconfigured',
      status: 'BILLAMA_UNCONFIGURED',
      planSlug: null,
      expiresAt: null,
    };
  }

  const appSlug = options.appSlug || 'eluvixos';
  const orgId = options.orgId || process.env.BILLAMA_ORG_ID || '';
  const cacheKey = `${appSlug}:${orgId}:${featureKey}`;
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const now = Date.now();
  const cached = cache.get(cacheKey);
  if (cached && now - cached.cachedAt < ttlMs) {
    return { ...cached.decision, source: 'cache' };
  }

  try {
    const res = await fetch(`${baseUrl}/api/v1/apps/${encodeURIComponent(appSlug)}/entitlements/check`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({ orgId, featureKey }),
    });
    if (!res.ok) {
      return {
        allowed: false,
        source: 'error',
        status: `HTTP_${res.status}`,
        planSlug: null,
        expiresAt: null,
      };
    }
    const body = (await res.json()) as {
      allowed?: boolean;
      status?: string;
      planSlug?: string | null;
      expiresAt?: string | null;
    };
    const decision: EntitlementDecision = {
      allowed: Boolean(body.allowed),
      source: 'billama',
      status: body.status || (body.allowed ? 'ACTIVE' : 'DENIED'),
      planSlug: body.planSlug ?? null,
      expiresAt: body.expiresAt ?? null,
    };
    cache.set(cacheKey, { decision, cachedAt: now });
    return decision;
  } catch {
    return {
      allowed: false,
      source: 'error',
      status: 'NETWORK_ERROR',
      planSlug: null,
      expiresAt: null,
    };
  }
}
