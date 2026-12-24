import { NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted } from '@/server/auth-guard';
import { checkPluginApiGuard } from '@/server/plugin-guard';
import {
  getK3sRuntimeStatus,
  triggerK3sHaAutoJoin,
  getK3sEtcdSnapshotsAction,
  manageK3sEtcdSnapshotAction,
  createK3sPairSession,
  listK3sPairSessions,
  revokeK3sPairSession,
} from '@/server/agent';

const NO_STORE_HEADERS = { 'Cache-Control': 'no-store' };

function resolveErrorStatus(err: unknown): number {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  if (msg.includes('Unauthorized')) return 401;
  if (msg.includes('Forbidden') || msg.toLowerCase().includes('admin')) return 403;
  if (msg.startsWith('Invalid ')) return 400;
  return 500;
}

export async function GET(): Promise<NextResponse>;
export async function GET(req: Request): Promise<NextResponse>;
export async function GET(req?: Request): Promise<NextResponse> {
  try {
    const session = await getSession();
    assertActionPermitted(session);

    const searchParams = req?.url ? new URL(req.url).searchParams : null;
    const includePairing =
      searchParams?.get('pairing') === '1' || searchParams?.get('pairing') === 'true';
    if (includePairing) {
      assertActionPermitted(session, 'admin');
    }

    const guard = await checkPluginApiGuard('core-k3s');
    if (guard) return guard;

    const [status, etcdSnapshots, pairRes] = await Promise.all([
      getK3sRuntimeStatus(),
      getK3sEtcdSnapshotsAction().catch(() => []),
      includePairing ? listK3sPairSessions() : Promise.resolve(null),
    ]);
    return NextResponse.json(
      {
        ...status,
        etcdSnapshots,
        ...(includePairing
          ? {
              pairingSessions: pairRes?.sessions ?? [],
              pairingDaemonDown: Boolean(pairRes?.daemonDown),
              ...(pairRes?.error ? { pairingError: pairRes.error } : {}),
            }
          : {}),
      },
      includePairing ? { headers: NO_STORE_HEADERS } : undefined
    );
  } catch (err: any) {
    const status = resolveErrorStatus(err);
    return NextResponse.json({ error: err?.message || 'Failed to fetch K3s status' }, { status });
  }
}

export async function POST(req: Request) {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'admin');
    const guard = await checkPluginApiGuard('core-k3s');
    if (guard) return guard;

    const body = await req.json();
    if (body.action === 'join') {
      const res = await triggerK3sHaAutoJoin();
      return NextResponse.json(res);
    }
    if (body.action === 'etcd-save' || body.action === 'etcd-restore') {
      const res = await manageK3sEtcdSnapshotAction(
        body.action === 'etcd-save' ? 'save' : 'restore',
        body.name || ''
      );
      return NextResponse.json(res);
    }
    if (body.action === 'pair-create') {
      const res = await createK3sPairSession({
        preset: body.preset,
        propagateSshKeys: body.propagateSshKeys,
        propagateAdminSshKeys: body.propagateAdminSshKeys,
        configureRegistryMirror: body.configureRegistryMirror,
        enableServiceLb: body.enableServiceLb,
        allowRemoteSource: body.allowRemoteSource,
        ttlSeconds: body.ttlSeconds,
        label: body.label,
      });
      return NextResponse.json(res, { headers: NO_STORE_HEADERS });
    }
    if (body.action === 'pair-list') {
      const res = await listK3sPairSessions();
      return NextResponse.json(res, { headers: NO_STORE_HEADERS });
    }
    if (body.action === 'pair-revoke') {
      const res = await revokeK3sPairSession(body.sessionId ?? body.id ?? '');
      return NextResponse.json(res, { headers: NO_STORE_HEADERS });
    }
    return NextResponse.json({ error: 'Unknown K3s action' }, { status: 400 });
  } catch (err: any) {
    const status = resolveErrorStatus(err);
    return NextResponse.json({ error: err?.message || 'K3s action failed' }, { status });
  }
}
