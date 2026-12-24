import { NextRequest, NextResponse } from 'next/server';
import { UkiTunnelRequestSchema } from '@eluvixos/lib/uki-api';
import { checkPluginApiGuard } from '@/server/plugin-guard';
import {
  getLiveFleetSatellitesAction,
  invokeUkiApiAction,
  translateCurrentStateToUkiConfigAction,
} from '@/server/fleet';

export const dynamic = 'force-dynamic';

function mapStatus(msg: string): number {
  if (msg.includes('Unauthorized')) return 401;
  if (msg.includes('Forbidden') || msg.toLowerCase().includes('admin')) return 403;
  return 400;
}

export async function GET(req: NextRequest): Promise<Response> {
  const guard = await checkPluginApiGuard('fleet-controller');
  if (guard) return guard;

  try {
    if (req.nextUrl.searchParams.get('action') === 'translate') {
      const satId = req.nextUrl.searchParams.get('satelliteId') || undefined;
      const config = await translateCurrentStateToUkiConfigAction(satId);
      return NextResponse.json({ success: true, config });
    }
    const satellites = await getLiveFleetSatellitesAction();
    return NextResponse.json({ success: true, satellites });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ success: false, message }, { status: mapStatus(message) });
  }
}

export async function POST(req: NextRequest): Promise<Response> {
  const guard = await checkPluginApiGuard('fleet-controller');
  if (guard) return guard;

  try {
    const raw = await req.json();
    const parsed = UkiTunnelRequestSchema.safeParse(raw);
    if (!parsed.success) {
      return NextResponse.json(
        { success: false, message: parsed.error.issues[0]?.message || 'Invalid UKI API request' },
        { status: 400 },
      );
    }
    const env = await invokeUkiApiAction(parsed.data);
    if (!env.reachable) {
      return NextResponse.json({ success: false, message: env.error || 'Fleet controller unreachable' }, { status: 502 });
    }
    return NextResponse.json(env.data ?? { success: false, message: env.error || 'Request failed' }, {
      status: env.status && env.status >= 200 && env.status < 600 ? env.status : 200,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ success: false, message }, { status: mapStatus(message) });
  }
}
