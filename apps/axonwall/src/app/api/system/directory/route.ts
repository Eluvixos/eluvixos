import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted, assertInteractiveSession } from '@/server/auth-guard';
import { checkPluginApiGuard } from '@/server/plugin-guard';
import { isHaStandbyError } from '@/server/ha-guard';
import {
  getDirectoryStatus,
  updateDirectoryPasswordPolicy,
  migrateLocalUsersToLdap,
} from '@/server/users';

export async function GET() {
  try {
    const session = await getSession();
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');
    const guard = await checkPluginApiGuard('directory-ldap');
    if (guard) return guard;

    const status = await getDirectoryStatus();
    return NextResponse.json({ status });
  } catch (err: any) {
    const status = err.message === 'Unauthorized' ? 401 : err.message?.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ error: err.message }, { status });
  }
}

export async function PUT(req: NextRequest) {
  try {
    const session = await getSession();
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');
    const guard = await checkPluginApiGuard('directory-ldap');
    if (guard) return guard;

    const body = await req.json();
    const result = await updateDirectoryPasswordPolicy(body);
    return NextResponse.json(result);
  } catch (err: any) {
    const status =
      err.message === 'Unauthorized'
        ? 401
        : err.message?.startsWith('Forbidden')
          ? 403
          : isHaStandbyError(err)
            ? 409
            : 400;
    return NextResponse.json({ error: err.message }, { status });
  }
}

export async function POST() {
  try {
    const session = await getSession();
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');
    const guard = await checkPluginApiGuard('directory-ldap');
    if (guard) return guard;

    const result = await migrateLocalUsersToLdap();
    return NextResponse.json(result);
  } catch (err: any) {
    const status =
      err.message === 'Unauthorized'
        ? 401
        : err.message?.startsWith('Forbidden')
          ? 403
          : isHaStandbyError(err)
            ? 409
            : 400;
    return NextResponse.json({ error: err.message }, { status });
  }
}
