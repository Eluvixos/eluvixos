import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted, assertInteractiveSession } from '@/server/auth-guard';
import { createEncryptedBackup } from '@/server/backup';
import { getCurrentDesiredState } from '@/server/agent';

export async function POST(request: NextRequest) {
  const session = await getSession();
  try {
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Unauthorized';
    return new NextResponse(msg, { status: msg === 'Unauthorized' ? 401 : 403 });
  }

  let body: any = {};
  try {
    body = await request.json();
  } catch {
    body = {};
  }

  const passphrase = body.passphrase;
  if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 12) {
    return new NextResponse('Passphrase is required and must be at least 12 characters long', { status: 400 });
  }

  try {
    const liveState = await getCurrentDesiredState();
    const { id, buffer } = await createEncryptedBackup(liveState, passphrase);

    return new NextResponse(new Uint8Array(buffer), {
      status: 200,
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${id}.axb"`,
        'Content-Length': buffer.length.toString(),
        // Audit 2026-12-14 L-30: an encrypted backup must never sit
        // in a cache. (The restore route already sets no-store.)
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
      },
    });
  } catch (err: any) {
    return new NextResponse(err?.message || 'Failed to generate backup', { status: 500 });
  }
}

