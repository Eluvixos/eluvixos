import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getSession } from '@/server/auth';
import { assertActionPermitted } from '@/server/auth-guard';
import { callAgentApiDetailed } from '@/server/agent-client';
import { getDesiredStateInternal } from '@/server/desired-state-internal';
import { assertHaMasterForWrite } from '@/server/ha-guard';

const CreateResetLinkSchema = z.object({
  username: z.string().trim().min(1).max(64).regex(/^[a-z_][a-z0-9_.-]*$/),
  ttlMinutes: z.number().int().min(5).max(1440).optional(),
  channel: z.enum(['decknexus', 'console']).default('decknexus'),
});

export async function GET() {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'admin');

    const res = await callAgentApiDetailed<{ tokens?: unknown[] }>(
      '/v1/system/directory/reset-links',
      'GET',
      undefined,
      5000,
    );
    if (res.kind !== 'ok') {
      return NextResponse.json(
        { error: res.kind === 'http_error' ? res.message : 'Daemon unreachable', tokens: [] },
        { status: res.kind === 'http_error' ? 502 : 503 },
      );
    }
    return NextResponse.json({ tokens: res.data?.tokens ?? [] });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to list reset links';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ error: message }, { status });
  }
}

export async function POST(req: NextRequest) {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'admin');
    await assertHaMasterForWrite('one-time password reset link generation');

    const body = CreateResetLinkSchema.parse(await req.json());
    const state = await getDesiredStateInternal();
    const policyTtl = state.identity?.passwordPolicy?.resetLinkTtlMinutes ?? 30;
    const ttlMinutes = body.ttlMinutes ?? policyTtl;

    const res = await callAgentApiDetailed<{
      success?: boolean;
      token?: {
        id: string;
        token: string;
        username: string;
        createdBy: string;
        createdAt: number;
        expiresAt: number;
      };
    }>('/v1/system/directory/reset-links', 'POST', {
      username: body.username,
      createdBy: session.username,
      ttlMinutes,
    }, 5000);

    if (res.kind !== 'ok' || !res.data?.token) {
      return NextResponse.json(
        { error: res.kind === 'http_error' ? res.message : 'Failed to create one-time reset link' },
        { status: 500 },
      );
    }

    const rawToken = res.data.token.token;
    const decknexusDomain = state.decknexus?.domain || 'portal.axonwall.local';
    const hostOrigin = req.nextUrl.origin;
    const decknexusUrl = `https://${decknexusDomain}/reset-password?token=${encodeURIComponent(rawToken)}`;
    const consoleUrl = `${hostOrigin}/reset-password?token=${encodeURIComponent(rawToken)}`;

    return NextResponse.json({
      success: true,
      resetUrl: body.channel === 'console' ? consoleUrl : decknexusUrl,
      decknexusUrl,
      consoleUrl,
      tokenInfo: {
        id: res.data.token.id,
        username: res.data.token.username,
        createdBy: res.data.token.createdBy,
        createdAt: res.data.token.createdAt,
        expiresAt: res.data.token.expiresAt,
      },
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to create reset link';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 400;
    return NextResponse.json({ error: message }, { status });
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'admin');
    await assertHaMasterForWrite('revoke one-time password reset link');

    const id = req.nextUrl.searchParams.get('id')?.trim();
    if (!id || !/^rst_[a-f0-9]{16}$/.test(id)) {
      return NextResponse.json({ error: 'Invalid reset token id' }, { status: 400 });
    }

    const res = await callAgentApiDetailed<{ success?: boolean }>(
      `/v1/system/directory/reset-links/${encodeURIComponent(id)}`,
      'DELETE',
      undefined,
      5000,
    );
    if (res.kind !== 'ok') {
      return NextResponse.json(
        { error: res.kind === 'http_error' ? res.message : 'Failed to revoke reset link' },
        { status: res.kind === 'http_error' ? 404 : 500 },
      );
    }
    return NextResponse.json({ success: true });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to revoke reset link';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ error: message }, { status });
  }
}
