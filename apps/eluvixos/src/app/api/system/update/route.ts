import { NextRequest, NextResponse } from 'next/server';
import {
  getReleaseInfo,
  getReleaseChannel,
  setReleaseChannel,
  getAutoUpdateStatus,
  setAutoUpdateConfig,
  getSystemPartitionsTelemetry,
  applySystemFirmwareUpdate,
  activatePartitionSlot,
  verifySystemHealthQuorum,
  createZbmSnapshot,
  cloneZbmSnapshot,
  activateZbmBootEnvironment,
  deleteZbmBootEnvironment,
  deleteZbmSnapshot,
  rollbackZbmSnapshot,
  createBtrfsSnapshot,
  deleteBtrfsSnapshot,
  rollbackBtrfsSnapshot,
  syncBtrfsGrubSnapshots,
} from '@/server/agent';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  try {
    const forceRefresh = req.nextUrl.searchParams.get('refresh') === '1';
    const [releaseInfo, telemetry, releaseChannel, autoUpdate] = await Promise.all([
      getReleaseInfo(forceRefresh),
      getSystemPartitionsTelemetry(),
      getReleaseChannel(),
      getAutoUpdateStatus().catch(() => ({ status: null })),
    ]);
    return NextResponse.json({
      success: true,
      releaseInfo,
      telemetry,
      releaseChannel,
      autoUpdate,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    const status = message.includes('Unauthorized')
      ? 401
      : message.includes('Forbidden') || message.toLowerCase().includes('admin')
        ? 403
        : 500;
    return NextResponse.json({ success: false, message }, { status });
  }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    // C14: a bare POST used to default to a firmware update of slot B
    // (`body?.action || 'update'`, any slot other than exactly 'A'
    // coerced to 'B'). Destructive defaults must fail closed: the
    // action is required and must be known, and update/activate
    // require an explicit slot of exactly 'A' or 'B'. The other
    // actions (verify, zbm-*) take no slot.
    const action = body?.action;
    const knownActions = [
      'update',
      'activate',
      'verify',
      'set-channel',
      'set-auto-update',
      'zbm-snapshot',
      'zbm-delete-snapshot',
      'zbm-rollback-snapshot',
      'zbm-clone',
      'zbm-activate',
      'zbm-delete',
      'btrfs-snapshot',
      'btrfs-delete-snapshot',
      'btrfs-rollback-snapshot',
      'btrfs-sync-grub',
    ];
    if (typeof action !== 'string' || !knownActions.includes(action)) {
      return NextResponse.json(
        { success: false, message: `Missing or unknown action: ${typeof action === 'string' ? action : 'none'}. An explicit action is required.` },
        { status: 400 }
      );
    }
    if (action === 'update' || action === 'activate') {
      if (body?.slot !== 'A' && body?.slot !== 'B') {
        return NextResponse.json(
          { success: false, message: `Invalid slot: ${JSON.stringify(body?.slot ?? null)}. An explicit slot of 'A' or 'B' is required for action '${action}'.` },
          { status: 400 }
        );
      }
    }
    const slot: 'A' | 'B' = body?.slot;

    const statusForResult = (result: { success: boolean; message?: string }) => {
      if (result.success) return 200;
      const msg = result.message || '';
      if (msg.includes('Administrator') || msg.includes('Admin') || msg.includes('Forbidden')) return 403;
      if (msg.includes('Unauthorized')) return 401;
      return 400;
    };

    if (action === 'set-channel') {
      const result = await setReleaseChannel(typeof body?.channel === 'string' ? body.channel : '');
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'set-auto-update') {
      const c = (body?.config && typeof body.config === 'object') ? body.config : {};
      const config: Record<string, unknown> = {};
      if (typeof c.enabled === 'boolean') config.enabled = c.enabled;
      if (['stage-only', 'auto-reboot', 'maintenance-window'].includes(c.rebootPolicy)) {
        config.rebootPolicy = c.rebootPolicy;
      }
      if (typeof c.checkIntervalHours === 'number') config.checkIntervalHours = c.checkIntervalHours;
      if (typeof c.maintenanceWindowStart === 'string') config.maintenanceWindowStart = c.maintenanceWindowStart;
      if (typeof c.maintenanceWindowEnd === 'string') config.maintenanceWindowEnd = c.maintenanceWindowEnd;
      if (typeof c.rebootRequiresOnSite === 'boolean') config.rebootRequiresOnSite = c.rebootRequiresOnSite;
      const result = await setAutoUpdateConfig(config as never);
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'update') {
      const result = await applySystemFirmwareUpdate(slot);
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'activate') {
      const result = await activatePartitionSlot(slot);
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'verify') {
      // C-B3: a failed quorum used to be wrapped as success: true, which
      // made the page's `if (!data.success)` check dead. Surface the
      // failure so the page reports the actual check statuses.
      try {
        const result = await verifySystemHealthQuorum();
        return NextResponse.json({ success: true, ...result });
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        return NextResponse.json(
          { success: false, message },
          { status: statusForResult({ success: false, message }) }
        );
      }
    }

    if (action === 'zbm-snapshot') {
      const result = await createZbmSnapshot(
        body?.beName || '',
        body?.label || '',
        body?.newBeName || undefined
      );
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'zbm-delete-snapshot') {
      const result = await deleteZbmSnapshot(body?.snapshot || '');
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'zbm-rollback-snapshot') {
      const result = await rollbackZbmSnapshot(body?.snapshot || '');
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'zbm-clone') {
      const result = await cloneZbmSnapshot(body?.snapshot || '', body?.newBeName || '');
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'zbm-activate') {
      const result = await activateZbmBootEnvironment(body?.beName || '');
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'zbm-delete') {
      const result = await deleteZbmBootEnvironment(body?.beName || '');
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'btrfs-snapshot') {
      const result = await createBtrfsSnapshot(String(body?.description || ''), Boolean(body?.important));
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'btrfs-delete-snapshot') {
      const result = await deleteBtrfsSnapshot(Number(body?.snapshotId));
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'btrfs-rollback-snapshot') {
      const result = await rollbackBtrfsSnapshot(Number(body?.snapshotId));
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    if (action === 'btrfs-sync-grub') {
      const result = await syncBtrfsGrubSnapshots();
      return NextResponse.json(result, { status: statusForResult(result) });
    }

    // Unreachable: `action` was validated against knownActions above,
    // so every known action has returned by here.
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    // C14: an unparseable (including empty) body is a client error,
    // not a 500 — a bare POST must fail closed with a 400.
    if (err instanceof SyntaxError || message.toLowerCase().includes('json')) {
      return NextResponse.json({ success: false, message: 'Invalid JSON body' }, { status: 400 });
    }
    const status = message.includes('Unauthorized')
      ? 401
      : message.includes('Forbidden') || message.toLowerCase().includes('admin')
        ? 403
        : 500;
    return NextResponse.json({ success: false, message }, { status });
  }
}
