import fs from 'node:fs';
import { NextRequest, NextResponse } from 'next/server';
import { isPluginEnabled } from '@axonwall/lib/plugins';
import { getSession } from '@/server/auth';
import { assertActionPermitted, assertInteractiveSession } from '@/server/auth-guard';
import { getDesiredStateInternal } from '@/server/desired-state-internal';
import { getHaWriteStatusFromState, isHaStandbyError } from '@/server/ha-guard';
import { getLocalUsers, getLocalGroups, createLocalUser, getDirectoryStatus } from '@/server/users';

export async function GET() {
  try {
    const session = await getSession();
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');

    const state = await getDesiredStateInternal();
    const haStatus = getHaWriteStatusFromState(state);
    const ldapEnabled = isPluginEnabled('directory-ldap', state);
    const zshInstalled = fs.existsSync('/usr/bin/zsh');
    const [users, groups, directoryStatus] = await Promise.all([
      getLocalUsers(),
      getLocalGroups(),
      ldapEnabled ? getDirectoryStatus() : Promise.resolve(null),
    ]);
    return NextResponse.json({
      users,
      groups,
      directoryStatus,
      ldapEnabled,
      zshInstalled,
      haReadOnly: haStatus.isStandby,
      haMasterHint: haStatus.masterHint,
    });
  } catch (err: any) {
    const status = err.message === 'Unauthorized' ? 401 : err.message?.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ error: err.message }, { status });
  }
}

export async function POST(req: NextRequest) {
  try {
    const session = await getSession();
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');

    const body = await req.json();
    const result = await createLocalUser(body);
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
