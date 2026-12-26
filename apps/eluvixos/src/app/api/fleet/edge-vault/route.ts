import { NextRequest, NextResponse } from 'next/server';
import { checkPluginApiGuard } from '@/server/plugin-guard';
import {
  getEdgeVaultAction,
  invokeEdgeVaultAction,
  updateEdgeVaultPolicyAction,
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
    const satId = req.nextUrl.searchParams.get('satelliteId') || '';
    if (!satId) {
      return NextResponse.json({ success: false, error: 'satelliteId is required' }, { status: 400 });
    }
    const env = await getEdgeVaultAction(satId);
    if (!env.reachable) {
      return NextResponse.json({ success: false, error: env.error || 'Fleet controller unreachable' }, { status: 502 });
    }
    return NextResponse.json(env.data ?? { success: false }, {
      status: env.status && env.status >= 200 && env.status < 600 ? env.status : 200,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ success: false, error: message }, { status: mapStatus(message) });
  }
}

export async function PUT(req: NextRequest): Promise<Response> {
  const guard = await checkPluginApiGuard('fleet-controller');
  if (guard) return guard;
  try {
    const body = await req.json();
    const env = await updateEdgeVaultPolicyAction(body);
    if (!env.reachable) {
      return NextResponse.json({ success: false, error: env.error || 'Fleet controller unreachable' }, { status: 502 });
    }
    return NextResponse.json(env.data ?? { success: false }, {
      status: env.status && env.status >= 200 && env.status < 600 ? env.status : 200,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ success: false, error: message }, { status: mapStatus(message) });
  }
}

export async function POST(req: NextRequest): Promise<Response> {
  const guard = await checkPluginApiGuard('fleet-controller');
  if (guard) return guard;
  try {
    const body = await req.json();
    const action = String(body?.action || 'push');
    if (action !== 'push' && action !== 'pull' && action !== 'witness') {
      return NextResponse.json({ success: false, error: `Unknown action ${action}` }, { status: 400 });
    }
    const env = await invokeEdgeVaultAction(action, body);
    if (!env.reachable) {
      return NextResponse.json({ success: false, error: env.error || 'Fleet controller unreachable' }, { status: 502 });
    }
    return NextResponse.json(env.data ?? { success: false }, {
      status: env.status && env.status >= 200 && env.status < 600 ? env.status : 200,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ success: false, error: message }, { status: mapStatus(message) });
  }
}
