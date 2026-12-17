import { NextResponse } from 'next/server';
import {
  DeckNexusConfigSchema,
  DeckNexusPortKnockSchema,
  PasswordPolicySchema,
} from '@axonwall/lib/schemas';
import { compilePasswordPolicyBundle } from '@axonwall/lib/compile/password-policy';
import { compileDecknexusPortKnockNft } from '@axonwall/lib/compile/nft/plugin-hooks';
import { getSession } from '@/server/auth';
import { assertActionPermitted } from '@/server/auth-guard';
import { callAgentApiDetailed } from '@/server/agent-client';
import { getDesiredStateInternal } from '@/server/desired-state-internal';
import { applyDesiredState } from '@/server/agent';
import { assertHaMasterForWrite } from '@/server/ha-guard';

export async function GET() {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'admin');

    const state = await getDesiredStateInternal();
    const compiled = compilePasswordPolicyBundle(state);
    const decknexus = DeckNexusConfigSchema.parse(state.decknexus ?? {});
    const knockPreview = compileDecknexusPortKnockNft(decknexus);

    const [dirRes, usersRes] = await Promise.all([
      callAgentApiDetailed<Record<string, unknown>>('/v1/system/directory/status', 'GET', undefined, 5000),
      callAgentApiDetailed<{ users?: Array<{ username: string; applianceRole?: string; mustChangePassword?: boolean; passwordLocked?: boolean }> }>(
        '/v1/system/users',
        'GET',
        undefined,
        5000,
      ),
    ]);

    return NextResponse.json({
      policy: compiled.policy,
      disableRootSshWhenAdminExists: state.identity?.disableRootSshWhenAdminExists ?? true,
      compiled,
      decknexus,
      portKnockPreview: knockPreview,
      directoryStatus: dirRes.kind === 'ok' ? dirRes.data : null,
      users: usersRes.kind === 'ok' && Array.isArray(usersRes.data?.users)
        ? usersRes.data.users.map((u) => ({
            username: u.username,
            role: u.applianceRole,
            mustChangePassword: Boolean(u.mustChangePassword),
            passwordLocked: Boolean(u.passwordLocked),
          }))
        : [],
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to load password policy';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ error: message }, { status });
  }
}

export async function PUT(req: Request) {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'admin');
    await assertHaMasterForWrite('password policy update');

    const body = (await req.json()) as Record<string, unknown>;
    const current = await getDesiredStateInternal();
    const nextState = structuredClone(current);

    if (body.policy !== undefined) {
      const parsedPolicy = PasswordPolicySchema.parse(body.policy);
      nextState.identity = {
        ...(nextState.identity ?? { backend: 'openldap' as const, superMode: false, disableRootSshWhenAdminExists: true, isolation: { mode: 'central' as const, allowedGroups: [], breakGlassUsers: [] } }),
        passwordPolicy: parsedPolicy,
        disableRootSshWhenAdminExists:
          typeof body.disableRootSshWhenAdminExists === 'boolean'
            ? body.disableRootSshWhenAdminExists
            : (nextState.identity?.disableRootSshWhenAdminExists ?? true),
      };
    }

    if (body.decknexus !== undefined) {
      const dnRaw = body.decknexus as Record<string, unknown>;
      const mergedDn = {
        ...(nextState.decknexus ?? {}),
        ...(typeof dnRaw.enabled === 'boolean' ? { enabled: dnRaw.enabled } : {}),
        ...(typeof dnRaw.domain === 'string' && dnRaw.domain.trim() ? { domain: dnRaw.domain.trim() } : {}),
        ...(typeof dnRaw.exposeWanHttps === 'boolean' ? { exposeWanHttps: dnRaw.exposeWanHttps } : {}),
        ...(dnRaw.portKnock !== undefined
          ? { portKnock: DeckNexusPortKnockSchema.parse(dnRaw.portKnock) }
          : {}),
      };
      nextState.decknexus = DeckNexusConfigSchema.parse(mergedDn);
    }

    const applyResult = await applyDesiredState(nextState);

    // Push live OpenLDAP/FreeIPA password policy to axonwalld when directory-ldap is active
    const policyPayload = {
      ...(nextState.identity?.passwordPolicy ?? {}),
      disableRootSshWhenAdminExists: nextState.identity?.disableRootSshWhenAdminExists ?? true,
    };
    const policyRes = await callAgentApiDetailed<{ success?: boolean; message?: string }>(
      '/v1/system/directory/policy',
      'PUT',
      policyPayload,
      8000,
    );

    const compiled = compilePasswordPolicyBundle(nextState);
    const decknexus = DeckNexusConfigSchema.parse(nextState.decknexus ?? {});

    return NextResponse.json({
      success: applyResult.success,
      message: applyResult.message,
      directorySync:
        policyRes.kind === 'ok'
          ? { synced: true, message: policyRes.data?.message || 'Directory policy synced' }
          : { synced: false, message: policyRes.kind === 'http_error' ? policyRes.message : 'Directory sync skipped' },
      policy: compiled.policy,
      compiled,
      decknexus,
      portKnockPreview: compileDecknexusPortKnockNft(decknexus),
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to update password policy';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 400;
    return NextResponse.json({ error: message }, { status });
  }
}
