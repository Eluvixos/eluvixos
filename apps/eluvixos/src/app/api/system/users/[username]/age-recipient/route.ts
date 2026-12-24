import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted, assertInteractiveSession } from '@/server/auth-guard';
import { assertHaMasterForWrite, isHaStandbyError } from '@/server/ha-guard';
import {
  getAgeRecipient,
  isValidHandoffUsername,
  removeAgeRecipient,
  setAgeRecipient,
} from '@/server/age-handoff-internal';

/**
 * Per-user age recipient (public key) for encrypted credential handoff.
 * Admins manage any user's recipient; a user may manage their own (so
 * the WireGuard portal can offer age-encrypted config downloads).
 * Only the public `age1...` recipient is ever stored — a pasted private
 * identity is rejected by validateAgeRecipient.
 */
async function authorize(username: string) {
  const session = await getSession();
  assertInteractiveSession(session);
  if (session.username !== username) {
    assertActionPermitted(session, 'admin');
  }
  if (!isValidHandoffUsername(username)) {
    throw new Error('Invalid username format');
  }
  return session;
}

function errorStatus(err: any): number {
  const message = err?.message || '';
  if (message === 'Unauthorized') return 401;
  if (message.startsWith('Forbidden')) return 403;
  if (isHaStandbyError(err)) return 409;
  return 400;
}

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ username: string }> }
) {
  try {
    const { username } = await params;
    await authorize(username);
    const record = getAgeRecipient(username);
    return NextResponse.json({
      username,
      recipient: record?.recipient ?? null,
      fingerprint: record?.fingerprint ?? null,
      updatedAt: record?.updatedAt ?? null,
      updatedBy: record?.updatedBy ?? null,
    });
  } catch (err: any) {
    return NextResponse.json({ error: err.message }, { status: errorStatus(err) });
  }
}

export async function PUT(
  req: NextRequest,
  { params }: { params: Promise<{ username: string }> }
) {
  try {
    const { username } = await params;
    const session = await authorize(username);
    await assertHaMasterForWrite('age recipient update');
    const body = await req.json().catch(() => ({}));
    const recipient = typeof body?.recipient === 'string' ? body.recipient : '';
    const record = setAgeRecipient(username, recipient, session.username);
    return NextResponse.json({
      success: true,
      username: record.username,
      recipient: record.recipient,
      fingerprint: record.fingerprint,
      updatedAt: record.updatedAt,
      updatedBy: record.updatedBy,
    });
  } catch (err: any) {
    return NextResponse.json({ error: err.message }, { status: errorStatus(err) });
  }
}

export async function DELETE(
  _req: NextRequest,
  { params }: { params: Promise<{ username: string }> }
) {
  try {
    const { username } = await params;
    const session = await authorize(username);
    await assertHaMasterForWrite('age recipient removal');
    const removed = removeAgeRecipient(username, session.username);
    return NextResponse.json({ success: true, removed });
  } catch (err: any) {
    return NextResponse.json({ error: err.message }, { status: errorStatus(err) });
  }
}
