import { NextRequest, NextResponse } from 'next/server';
import { callAgentApiDetailed } from '@/server/agent-client';

export async function GET(req: NextRequest) {
  const token = req.nextUrl.searchParams.get('token')?.trim();
  if (!token) {
    return NextResponse.json({ valid: false, error: 'Missing reset token' }, { status: 400 });
  }

  const res = await callAgentApiDetailed<{ valid?: boolean; username?: string; expiresAt?: number }>(
    '/v1/system/directory/reset-links/validate',
    'POST',
    { token },
    5000,
  );
  if (res.kind !== 'ok' || !res.data?.valid) {
    // Hunt S1B-8: daemon detail stays server-side (unauthenticated route).
    if (res.kind === 'http_error' && res.message) {
      console.error(`[auth/reset-password] validate: ${res.message}`);
    }
    return NextResponse.json(
      { valid: false, error: 'Invalid or expired reset link' },
      { status: 400 },
    );
  }
  return NextResponse.json({
    valid: true,
    username: res.data.username,
    expiresAt: res.data.expiresAt,
  });
}

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as { token?: string; newPassword?: string };
    const token = typeof body.token === 'string' ? body.token.trim() : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
    if (!token || !newPassword) {
      return NextResponse.json(
        { success: false, error: 'Token and newPassword are required' },
        { status: 400 },
      );
    }

    const res = await callAgentApiDetailed<{ success?: boolean; username?: string; message?: string }>(
      '/v1/system/directory/reset-links/redeem',
      'POST',
      { token, newPassword },
      8000,
    );
    if (res.kind !== 'ok' || !res.data?.success) {
      // Hunt S1B-8: daemon detail stays server-side (unauthenticated route).
      if (res.kind === 'http_error' && res.message) {
        console.error(`[auth/reset-password] redeem: ${res.message}`);
      }
      return NextResponse.json(
        {
          success: false,
          error: 'Failed to reset password with this link. The link may be expired, already used, or the new password may not meet the password policy.',
        },
        { status: 400 },
      );
    }

    return NextResponse.json({
      success: true,
      username: res.data.username,
      message: res.data.message || 'Password reset complete. You can now sign in.',
    });
  } catch (err: unknown) {
    console.error(
      `[auth/reset-password] ${err instanceof Error ? err.message : String(err)}`
    );
    return NextResponse.json(
      { success: false, error: 'Invalid request' },
      { status: 400 },
    );
  }
}
