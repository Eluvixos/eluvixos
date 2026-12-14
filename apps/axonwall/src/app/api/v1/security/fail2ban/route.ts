import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { compileFail2banBundle } from '@axonwall/lib/compile/fail2ban';
import { collectHookFail2banContributions } from '@axonwall/lib/compile/nft/plugin-hooks';
import { getSession } from '@/server/auth';
import { assertActionPermitted } from '@/server/auth-guard';
import { callAgentApiDetailed } from '@/server/agent-client';
import { getDesiredStateInternal } from '@/server/desired-state-internal';
import { checkPluginApiGuard } from '@/server/plugin-guard';

const Fail2banActionSchema = z.object({
  action: z.enum(['ban', 'unban']),
  jail: z
    .string()
    .trim()
    .regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/, 'Invalid jail name'),
  ip: z
    .string()
    .trim()
    .regex(/^[0-9a-fA-F.:/]{2,64}$/, 'Invalid IP or CIDR'),
});

export interface LiveFail2banStatus {
  installed: boolean;
  running: boolean;
  activeJails: string[];
  jails: Array<{
    name: string;
    currentlyFailed: number;
    totalFailed: number;
    currentlyBanned: number;
    totalBanned: number;
    bannedIps: string[];
  }>;
  totalBanned: number;
  error?: string;
}

export async function GET() {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'readonly', 'security:read');
    const guard = await checkPluginApiGuard('fail2ban');
    if (guard) return guard;

    const state = await getDesiredStateInternal();
    const contributions = collectHookFail2banContributions(state);
    const compiled = compileFail2banBundle(state, contributions);

    const daemonRes = await callAgentApiDetailed<LiveFail2banStatus>(
      '/v1/security/fail2ban/status',
      'GET',
      undefined,
      8000,
    );

    const status: LiveFail2banStatus =
      daemonRes.kind === 'ok'
        ? daemonRes.data
        : {
            installed: false,
            running: false,
            activeJails: [],
            jails: [],
            totalBanned: 0,
            error: daemonRes.kind === 'http_error' ? daemonRes.message : 'Daemon unreachable',
          };

    return NextResponse.json({
      status,
      compiled: {
        jailConf: compiled.jailConf,
        filterPaths: compiled.filterFiles.map((f) => f.path),
        jails: compiled.jails,
      },
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to load Fail2ban status';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ error: message }, { status });
  }
}

export async function POST(req: NextRequest) {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'operator', 'security:write');
    const guard = await checkPluginApiGuard('fail2ban');
    if (guard) return guard;

    const body = await req.json().catch(() => null);
    const parsed = Fail2banActionSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { success: false, message: parsed.error.issues[0]?.message || 'Invalid action payload' },
        { status: 400 },
      );
    }

    const endpoint =
      parsed.data.action === 'ban'
        ? '/v1/security/fail2ban/ban'
        : '/v1/security/fail2ban/unban';

    const daemonRes = await callAgentApiDetailed<{ success?: boolean; message?: string }>(
      endpoint,
      'POST',
      { jail: parsed.data.jail, ip: parsed.data.ip },
      10_000,
    );

    if (daemonRes.kind === 'ok') {
      return NextResponse.json(daemonRes.data);
    }
    if (daemonRes.kind === 'http_error') {
      return NextResponse.json(
        { success: false, message: daemonRes.message },
        { status: daemonRes.status === 400 ? 400 : 502 },
      );
    }
    return NextResponse.json(
      { success: false, message: 'Axonwall daemon unavailable' },
      { status: 503 },
    );
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Fail2ban action failed';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ success: false, message }, { status });
  }
}
