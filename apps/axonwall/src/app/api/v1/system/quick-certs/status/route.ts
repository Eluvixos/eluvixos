import { NextResponse } from 'next/server';
import { getQuickCertsStatusAction } from '@/server/agent';

export async function GET() {
  try {
    const data = await getQuickCertsStatusAction();
    return NextResponse.json({ status: 'ok', data });
  } catch (err: unknown) {
    const msg = (err as { message?: string })?.message || 'Internal server error';
    const status = msg.includes('Forbidden') ? 403 : msg.includes('Unauthorized') ? 401 : 500;
    return NextResponse.json({ status: 'error', error: msg }, { status });
  }
}
