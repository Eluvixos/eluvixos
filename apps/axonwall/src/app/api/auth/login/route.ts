import { NextResponse } from 'next/server';
import { cookies } from 'next/headers';
import {
  extractClientIpFromHeaders,
  performAuthentication,
  resolveSessionCookieSecurity,
} from '../../../../server/auth-internal';
import { getJwtSecret, SESSION_COOKIE } from '../../../../server/auth-constants';
import { isVpnPortalOnlyUser } from '../../../../server/auth-guard';
import { mintSupabaseToken } from '@axonwall/lib/ldap';

export async function POST(req: Request) {
  try {
    let body: unknown;
    try {
      body = await req.json();
    } catch {
      return NextResponse.json(
        { success: false, error: 'Invalid JSON request body' },
        { status: 400 }
      );
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return NextResponse.json(
        { success: false, error: 'Invalid JSON request body' },
        { status: 400 }
      );
    }
    const { username, password, totpCode } = body as Record<string, unknown>;

    if (
      typeof username !== 'string' ||
      !username ||
      typeof password !== 'string' ||
      !password ||
      (totpCode !== undefined && typeof totpCode !== 'string')
    ) {
      return NextResponse.json(
        { success: false, error: 'Username and password must be non-empty strings' },
        { status: 400 }
      );
    }

    // Audit A4: pass the client IP (only trusting proxy forwarding headers
    // when AXONWALL_TRUST_PROXY=1/true) so failed logins count toward the
    // per-IP spray lockout as well as the per-username one.
    const clientIp = extractClientIpFromHeaders(req.headers);

    const authRes = await performAuthentication(username, password, totpCode, clientIp);
    if (!authRes.success || !authRes.session) {
      return NextResponse.json(
        { success: false, error: authRes.error || 'Authentication failed' },
        { status: authRes.statusCode === 429 ? 429 : 401 }
      );
    }

    const token = await mintSupabaseToken(authRes.session, getJwtSecret());
    // Audit 2026-12-14 L-08: Secure whenever the request is HTTPS;
    // fail closed (no session cookie) over plain HTTP in production.
    const cookieSecurity = resolveSessionCookieSecurity(req.headers);
    if (cookieSecurity.refuse) {
      return NextResponse.json(
        { success: false, error: 'Sign-in is only available over HTTPS in production' },
        { status: 403 }
      );
    }
    const cookieStore = await cookies();
    cookieStore.set(SESSION_COOKIE, token, {
      httpOnly: true,
      secure: cookieSecurity.secure,
      sameSite: 'lax',
      path: '/',
      maxAge: 8 * 3600,
    });

    return NextResponse.json({
      success: true,
      redirectTo: isVpnPortalOnlyUser(authRes.session) ? '/vpn' : '/lobby',
      // The session token travels only in the httpOnly cookie above;
      // it is not returned in the body (audit B-09).
      user: {
        userId: authRes.session.userId,
        username: authRes.session.username,
        displayName: authRes.session.displayName,
        roles: authRes.session.roles,
        privileges: authRes.session.privileges,
      },
    });
  } catch (err: any) {
    return NextResponse.json(
      { success: false, error: err.message || 'Internal server error' },
      { status: 500 }
    );
  }
}
