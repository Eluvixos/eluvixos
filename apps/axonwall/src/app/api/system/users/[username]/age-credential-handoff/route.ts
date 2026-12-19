import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted, assertInteractiveSession } from '@/server/auth-guard';
import { assertHaMasterForWrite, isHaStandbyError } from '@/server/ha-guard';
import { callAgentApiDetailed } from '@/server/agent-client';
import { updateLocalUser } from '@/server/users';
import {
  appendAgeHandoffAudit,
  buildCredentialSheet,
  encryptTextForAgeRecipient,
  generateHandoffPassword,
  getAgeRecipient,
  isValidHandoffUsername,
} from '@/server/age-handoff-internal';

/**
 * Admin password reset with age-encrypted credential handoff.
 *
 * Generates a fresh password, encrypts a credential sheet (username,
 * password, login URL) to the user's stored age recipient, audits the
 * issuance (no secret), then sets the password via the daemon and
 * returns the `.age` file as a download. The plaintext password exists
 * only in memory here: it is never persisted, logged, or returned —
 * the admin only ever receives ciphertext they cannot read.
 *
 * Ordering matters: encrypt + audit happen before the password change,
 * so an encryption/audit failure leaves the account untouched, and a
 * password-change failure discards the ciphertext (with a failure
 * audit event) instead of handing out credentials that do not work.
 */
export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ username: string }> }
) {
  try {
    const session = await getSession();
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');
    await assertHaMasterForWrite('age credential handoff password reset');

    const { username } = await params;
    if (!isValidHandoffUsername(username)) {
      return NextResponse.json({ error: 'Invalid username format' }, { status: 400 });
    }
    if (username === 'root') {
      return NextResponse.json(
        { error: 'Root credentials are managed through the break-glass flow, not age handoff' },
        { status: 400 }
      );
    }

    const record = getAgeRecipient(username);
    if (!record) {
      return NextResponse.json(
        {
          error: `No age recipient stored for '${username}'. Set the user's age1... public key first, then reset.`,
        },
        { status: 409 }
      );
    }

    const body = await req.json().catch(() => ({}));
    let loginUrl = `${req.nextUrl.origin}/login`;
    if (typeof body?.loginUrl === 'string' && body.loginUrl.trim()) {
      let parsed: URL;
      try {
        parsed = new URL(body.loginUrl.trim());
      } catch {
        return NextResponse.json({ error: 'loginUrl must be a valid URL' }, { status: 400 });
      }
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        return NextResponse.json({ error: 'loginUrl must be http(s)' }, { status: 400 });
      }
      loginUrl = parsed.toString();
    }

    // Respect the directory password policy minimum length when the
    // daemon reports one; never generate below 20 characters.
    let minLength = 20;
    const statusRes = await callAgentApiDetailed<{
      passwordPolicy?: { minLength?: number };
    }>('/v1/system/directory/status', 'GET', undefined, 5000);
    if (
      statusRes.kind === 'ok' &&
      typeof statusRes.data?.passwordPolicy?.minLength === 'number'
    ) {
      minLength = Math.max(20, statusRes.data.passwordPolicy.minLength);
    }

    const secret = generateHandoffPassword(minLength);
    const sheet = buildCredentialSheet({
      username,
      secret,
      loginUrl,
      issuedBy: session.username,
    });
    const ciphertext = await encryptTextForAgeRecipient(record.recipient, sheet);

    appendAgeHandoffAudit({
      kind: 'credential_reset',
      actor: session.username,
      username,
      recipientFingerprint: record.fingerprint,
    });

    try {
      const password = secret;
      await updateLocalUser(username, { password });
    } catch (err: any) {
      try {
        appendAgeHandoffAudit({
          kind: 'credential_reset_failed',
          actor: session.username,
          username,
          recipientFingerprint: record.fingerprint,
        });
      } catch {}
      return NextResponse.json(
        { error: err?.message || 'Failed to set the new password; no credential file was issued' },
        { status: 502 }
      );
    }

    return new NextResponse(Buffer.from(ciphertext), {
      status: 200,
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="axonwall-${username}-credentials.txt.age"`,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Age-Recipient-Fingerprint': record.fingerprint,
      },
    });
  } catch (err: any) {
    const message = err?.message || 'Failed to issue age-encrypted credentials';
    const status =
      message === 'Unauthorized'
        ? 401
        : message.startsWith('Forbidden')
          ? 403
          : isHaStandbyError(err)
            ? 409
            : 400;
    return NextResponse.json({ error: message }, { status });
  }
}
