import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted, assertInteractiveSession } from '@/server/auth-guard';
import { restoreEncryptedBackup, sanitizeBackupId } from '@/server/backup';
import { applyDesiredState } from '@/server/agent';
import { getDesiredStateInternal, getLiveConfigModifiedAt } from '@/server/desired-state-internal';
import { DesiredStateSchema } from '@axonwall/lib/schemas';

export async function POST(request: NextRequest) {
  const session = await getSession();
  try {
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Unauthorized';
    return NextResponse.json(
      { success: false, error: msg },
      { status: msg === 'Unauthorized' ? 401 : 403 }
    );
  }

  try {
    const formData = await request.formData();
    const file = formData.get('file') as File | null;
    const passphrase = formData.get('passphrase') as string;

    if (!file) {
      return NextResponse.json({ success: false, error: 'No backup file provided' }, { status: 400 });
    }

    if (file.size > 10 * 1024 * 1024) {
      return NextResponse.json(
        { success: false, error: 'Backup file exceeds maximum allowed size (10 MB)' },
        { status: 413 }
      );
    }

    if (!passphrase) {
      return NextResponse.json({ success: false, error: 'Passphrase is required for decryption' }, { status: 400 });
    }

    const arrayBuffer = await file.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);

    // Audit A8 (#196): restoreEncryptedBackup returns wasV1 + a fresh v2
    // reencryptedBuffer for v1 (AXB1, 100k PBKDF2) archives. The previous
    // code destructured only { metadata, state }, silently dropping both,
    // so the weak v1 archive stayed in use. There is no server-side stored
    // backup file in this flow — the archive arrives as an operator upload
    // and lives on the operator's machine — so the server cannot overwrite
    // it directly. Instead the v2 archive is returned in the response (only
    // when wasV1 is true) so the operator/client can replace the stored v1
    // copy with it. The deprecation warning is still logged by
    // restoreEncryptedBackup in @/server/backup. Audit 2026-12-14 L-29:
    // a v1 restore with a <8-char passphrase is now refused by
    // restoreEncryptedBackup, and every v1 restore carries
    // legacyV1Warning so the client keeps warning until the operator
    // replaces the v1 copy.
    const {
      metadata,
      state,
      wasV1,
      reencryptedBuffer,
      reencryptedBackupId,
      legacyV1Warning,
    } = await restoreEncryptedBackup(buffer, passphrase);
    const parsedState = DesiredStateSchema.parse(state);

    // Bughunt 2026-12-21 DI-10: staleness guard. A restore silently
    // rolling the live configuration backwards (backup predates the
    // current config, or came from a different host) now needs an
    // explicit confirmation -- the client resubmits with
    // confirmStaleRestore=true after showing the operator what would
    // be lost.
    const confirmStaleRestore = formData.get('confirmStaleRestore') === 'true';
    if (!confirmStaleRestore) {
      const backupTime = metadata?.timestamp ? new Date(metadata.timestamp) : null;
      const liveModifiedAt = getLiveConfigModifiedAt();
      const liveState = await getDesiredStateInternal().catch(() => null);
      const liveHostname = liveState?.system?.hostname;
      const backupIsOlder =
        backupTime !== null &&
        !Number.isNaN(backupTime.getTime()) &&
        liveModifiedAt !== null &&
        liveModifiedAt.getTime() > backupTime.getTime();
      const hostnameMismatch =
        Boolean(metadata?.hostname) && Boolean(liveHostname) && metadata.hostname !== liveHostname;
      if (backupIsOlder || hostnameMismatch) {
        const reasons: string[] = [];
        if (backupIsOlder) {
          reasons.push(
            `this backup was created at ${backupTime!.toISOString()} but the live configuration was modified later at ${liveModifiedAt!.toISOString()}`,
          );
        }
        if (hostnameMismatch) {
          reasons.push(
            `this backup is from host '${metadata.hostname}' but the live host is '${liveHostname}'`,
          );
        }
        return NextResponse.json(
          {
            success: false,
            stale: true,
            error: `Stale backup restore refused: ${reasons.join('; ')}. Restoring would roll the live configuration backwards. Confirm explicitly to restore it anyway.`,
            backupTimestamp: metadata?.timestamp ?? null,
            liveModifiedAt: liveModifiedAt?.toISOString() ?? null,
            backupHostname: metadata?.hostname ?? null,
            liveHostname: liveHostname ?? null,
          },
          { status: 409, headers: { 'Cache-Control': 'no-store' } },
        );
      }
    }

    const applyResult = await applyDesiredState(parsedState, 120);

    const safeBackupId = sanitizeBackupId(reencryptedBackupId ?? metadata?.id);
    // Bughunt 2026-12-21 DI-10: applyDesiredState only stages the
    // bundle -- the daemon holds it in a 120s commit-confirm window
    // and rolls back if nobody confirms. Do NOT report "applied":
    // report pending-confirmation with the job id so the operator
    // confirms it (console header / lobby pending-confirm banner).
    return NextResponse.json(
      {
        success: true,
        status: 'pending-confirmation',
        jobId: applyResult.jobId ?? null,
        confirmTimeoutSeconds: 120,
        message:
          wasV1 === true
            ? `Backup ${metadata.id} decrypted and validated; restore staged and awaiting confirmation (job ${applyResult.jobId ?? 'unknown'}). Confirm within 120s in the pending-confirm banner or the firewall rolls back to the previous configuration. ` +
              'This was a deprecated v1 (100k PBKDF2) archive; a re-encrypted v2 (600k) replacement is ready to download. ' +
              'Save the v2 backup and delete the legacy v1 copy.'
            : `Backup ${metadata.id} decrypted and validated; restore staged and awaiting confirmation (job ${applyResult.jobId ?? 'unknown'}). Confirm within 120s in the pending-confirm banner or the firewall rolls back to the previous configuration.`,
        metadata,
        wasV1: wasV1 === true,
        // Audit 2026-12-14 L-29: persistent legacy-v1 warning flag —
        // the stored v1 copy is still in use until the operator saves
        // the v2 archive and deletes it.
        ...(legacyV1Warning ? { legacyV1Warning: true } : {}),
        // Only present for v1 restores, when a re-encrypted v2 archive exists.
        ...(wasV1 === true && reencryptedBuffer
          ? {
              reencryptedBackupBase64: reencryptedBuffer.toString('base64'),
              reencryptedBackupFilename: `${safeBackupId}.axb`,
            }
          : {}),
        stateSummary: {
          hostname: parsedState.system.hostname,
          rulesCount: parsedState.rules.length,
          interfacesCount: parsedState.interfaces.length,
        },
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err: any) {
    // Audit 2026-12-14 L-27: internal errors (daemon/apply failures,
    // unexpected exceptions) are logged server-side and answered with
    // a generic message — err.message used to be returned verbatim,
    // leaking paths and internal state to API clients. Only the
    // client-safe validation failures from restoreEncryptedBackup
    // (bad archive, wrong passphrase, refused legacy v1) keep their
    // specific message, so the operator still knows what to fix.
    const msg = err?.message || 'Restore failed';
    const isClientSafe =
      /^(Invalid backup|Backup file exceeds|Decryption failed|Corrupted backup archive|Legacy v1 backup)/.test(msg);
    if (!isClientSafe) {
      console.error(`[backup-restore] Restore failed: ${msg}`);
    }
    const status = /too many requests|rate limit/i.test(msg)
      ? 429
      : /timed out/i.test(msg)
        ? 504
        : /unreachable|unavailable/i.test(msg)
          ? 503
          : 400;
    return NextResponse.json(
      { success: false, error: isClientSafe ? msg : 'Backup restore failed' },
      { status, headers: { 'Cache-Control': 'no-store' } }
    );
  }
}
