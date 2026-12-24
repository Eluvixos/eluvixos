import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted } from '@/server/auth-guard';
import { getDesiredStateInternal } from '@/server/desired-state-internal';
import { checkPluginApiGuard } from '@/server/plugin-guard';
import {
  forwardLookingGlassQuery,
  LOOKING_GLASS_QUERIES,
  LookingGlassQuerySchema,
  PROBE_QUERIES,
  resolveLookingGlassMetadata,
} from '@/server/looking-glass';

export async function GET() {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'readonly', 'routing:read');
    const guard = await checkPluginApiGuard('bgp-looking-glass');
    if (guard) return guard;

    const state = await getDesiredStateInternal();
    const meta = resolveLookingGlassMetadata(state);

    return NextResponse.json({
      config: meta,
      supportedQueries: meta.allowProbes
        ? [...LOOKING_GLASS_QUERIES]
        : LOOKING_GLASS_QUERIES.filter((q) => !PROBE_QUERIES.has(q)),
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to load Looking Glass configuration';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ error: message }, { status });
  }
}

export async function POST(req: NextRequest) {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'readonly', 'routing:read');
    const guard = await checkPluginApiGuard('bgp-looking-glass');
    if (guard) return guard;

    const body = await req.json().catch(() => null);
    const parsed = LookingGlassQuerySchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        {
          ok: false,
          error: parsed.error.issues[0]?.message || 'Invalid Looking Glass query payload',
          output: '',
        },
        { status: 400 },
      );
    }

    const state = await getDesiredStateInternal();
    const meta = resolveLookingGlassMetadata(state);
    if (PROBE_QUERIES.has(parsed.data.query) && !meta.allowProbes) {
      return NextResponse.json(
        { ok: false, error: 'Network probes are disabled by Looking Glass policy', output: '' },
        { status: 403 },
      );
    }

    return await forwardLookingGlassQuery(parsed.data);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Looking Glass query failed';
    const status = message === 'Unauthorized' ? 401 : message.startsWith('Forbidden') ? 403 : 500;
    return NextResponse.json({ ok: false, error: message, output: '' }, { status });
  }
}
