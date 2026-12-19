import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { isConsoleUser, isPasswordChangeEnforced, isVpnPortalOnlyUser } from '@/server/auth-guard';
import { getDesiredStateInternal } from '@/server/desired-state-internal';
import { checkPluginApiGuard } from '@/server/plugin-guard';

function normalizeGatewayHost(raw: string | null): string {
  if (!raw) return '';
  const first = raw.split(',')[0]?.trim() || '';
  const noScheme = first.replace(/^https?:\/\//i, '');
  let hostPart = noScheme;
  if (hostPart.startsWith('[')) {
    const closeIdx = hostPart.indexOf(']');
    hostPart = closeIdx > 0 ? hostPart.slice(1, closeIdx) : hostPart;
  } else {
    hostPart = hostPart.split(':')[0] || '';
  }
  return hostPart.trim().replace(/\.+$/, '').toLowerCase();
}

export async function GET(req: NextRequest) {
  try {
    const session = await getSession();
    const pwdEnforced = isPasswordChangeEnforced(session);

    if (!session || pwdEnforced) {
      return NextResponse.json(
        { error: pwdEnforced ? 'Password change required' : 'Unauthorized' },
        { status: pwdEnforced ? 403 : 401 }
      );
    }
    if (session.source === 'service_token') {
      return NextResponse.json(
        { error: 'Forbidden: Service tokens cannot authenticate ZeroTrust gateway sessions' },
        { status: 403 }
      );
    }
    if (isVpnPortalOnlyUser(session) || !isConsoleUser(session)) {
      return NextResponse.json(
        { error: 'Forbidden: VPN self-service accounts cannot access ZeroTrust gateway applications' },
        { status: 403 }
      );
    }

    const guard = await checkPluginApiGuard('identity-aware-proxy');
    if (guard) return guard;

    const state = await getDesiredStateInternal().catch(() => null);
    if (!state?.zeroTrust?.enabled) {
      return NextResponse.json(
        { error: 'Forbidden: Zero-Trust Identity-Aware Proxy is disabled' },
        { status: 403 }
      );
    }

    const searchParams =
      req.nextUrl?.searchParams ?? new URL(req.url, 'http://localhost').searchParams;
    const rolesParam = searchParams.get('roles');
    const requiredRoles = rolesParam
      ? rolesParam
          .split(',')
          .map((r) => r.trim())
          .filter(Boolean)
      : [];
    if (rolesParam !== null && requiredRoles.length === 0) {
      return NextResponse.json({ error: 'Invalid roles parameter' }, { status: 400 });
    }
    const hasExplicitRolesParam = requiredRoles.length > 0;

    if (hasExplicitRolesParam) {
      const userRoles = Array.isArray(session.roles) ? session.roles : [];
      const hasRequiredRole =
        userRoles.includes('admin') ||
        requiredRoles.some((reqRole) => userRoles.includes(reqRole as any));
      if (!hasRequiredRole) {
        return NextResponse.json({ error: 'Forbidden: Insufficient privileges' }, { status: 403 });
      }
    }

    // Check roles and app identity based on the app host. Hunt
    // S1B-11: X-Forwarded-Host is honored only behind a trusted proxy
    // (AXONWALL_TRUST_PROXY=1/true, mirroring middleware/oidc);
    // otherwise the Host header selects the app, so a direct caller
    // cannot pick another app's context by forging the header.
    const trustProxy =
      process.env.AXONWALL_TRUST_PROXY === '1' || process.env.AXONWALL_TRUST_PROXY === 'true';
    const rawHost =
      (trustProxy ? req.headers.get('x-forwarded-host') : null) || req.headers.get('host');
    if (!rawHost) {
      return NextResponse.json({ error: 'Missing Host' }, { status: 400 });
    }

    const host = normalizeGatewayHost(rawHost);
    if (!host) {
      return NextResponse.json({ error: 'Invalid Host' }, { status: 400 });
    }

    const appId = searchParams.get('app_id')?.trim() || '';
    const matchedApp = state.zeroTrust.apps?.find(
      (a) =>
        normalizeGatewayHost(a.publicHostname) === host &&
        (a.id ? a.id === appId : !appId)
    );

    if (!matchedApp || !matchedApp.enabled) {
      return NextResponse.json({ error: 'Forbidden: Application not configured or disabled' }, { status: 403 });
    }

    if (!matchedApp.allowAnyAuthenticated) {
      // Fail closed (audit B-S3): an app with no role list admits only
      // admins rather than every authenticated session; open access is
      // the explicit allowAnyAuthenticated choice instead.
      const effectiveRoles =
        matchedApp.allowedRoles && matchedApp.allowedRoles.length > 0 ? matchedApp.allowedRoles : ['admin'];
      const userRoles = Array.isArray(session.roles) ? session.roles : [];
      const hasRole =
        userRoles.includes('admin') || userRoles.some((r) => effectiveRoles.includes(r as any));
      if (!hasRole) {
        return NextResponse.json({ error: 'Forbidden: Insufficient privileges' }, { status: 403 });
      }
    }

    const response = new NextResponse('OK', { status: 200 });
    const rolesHeader = (session.roles || []).join(',');
    // Pass user info downstream to the internal app
    response.headers.set('X-Remote-User', session.username);
    response.headers.set('X-Remote-Roles', rolesHeader);
    response.headers.set('X-Remote-Source', session.source || 'unknown');
    response.headers.set('X-Axonwall-User', session.username);
    response.headers.set('X-Axonwall-Roles', rolesHeader);

    return response;
  } catch (err: any) {
    // Hunt S1B-8: internal error detail stays server-side.
    console.error(`[auth/gateway] ${err?.message || err}`);
    return NextResponse.json({ error: 'Internal Server Error' }, { status: 500 });
  }
}
