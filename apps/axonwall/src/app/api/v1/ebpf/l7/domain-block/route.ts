import { NextRequest, NextResponse } from 'next/server';
import { manageRustL7DomainBlockAction } from '@/server/agent';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json().catch(() => ({}));
    const res = await manageRustL7DomainBlockAction({
      action: 'block',
      domain: String(body?.domain || ''),
      ttlSeconds: body?.ttlSeconds != null ? Number(body.ttlSeconds) : undefined,
      reason: typeof body?.reason === 'string' ? body.reason : undefined,
    });
    if (!res.success) {
      return NextResponse.json({ status: 'error', error: res.error }, { status: 400 });
    }
    return NextResponse.json({ status: 'ok', ...res });
  } catch (err: any) {
    const msg = err?.message || 'Internal server error';
    const code = msg.includes('Unauthorized') ? 401 : msg.includes('Forbidden') ? 403 : 500;
    return NextResponse.json({ status: 'error', error: msg }, { status: code });
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const domain = req.nextUrl.searchParams.get('domain') || '';
    const res = await manageRustL7DomainBlockAction({
      action: 'unblock',
      domain,
    });
    if (!res.success) {
      return NextResponse.json({ status: 'error', error: res.error }, { status: 400 });
    }
    return NextResponse.json({ status: 'ok', ...res });
  } catch (err: any) {
    const msg = err?.message || 'Internal server error';
    const code = msg.includes('Unauthorized') ? 401 : msg.includes('Forbidden') ? 403 : 500;
    return NextResponse.json({ status: 'error', error: msg }, { status: code });
  }
}
