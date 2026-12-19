import http from 'node:http';
import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted } from '@/server/auth-guard';
import { clearCachedAgentToken, getAgentToken } from '@/server/agent-client';
import { getAgentApiSocketPath } from '@/server/dev-paths';
import { checkPluginApiGuard } from '@/server/plugin-guard';
import {
  deleteUkiArtifactAction,
  getUkiStudioCatalogAction,
  previewUkiBuildAction,
  startUkiBuildAction,
} from '@/server/uki-studio';

export const dynamic = 'force-dynamic';

function mapStatus(msg: string): number {
  if (msg.includes('Unauthorized')) return 401;
  if (msg.includes('Forbidden') || msg.toLowerCase().includes('admin')) return 403;
  return 400;
}

export async function GET(req: NextRequest): Promise<Response> {
  const guard = await checkPluginApiGuard('fleet-controller');
  if (guard) return guard;

  const downloadId = req.nextUrl.searchParams.get('download')?.trim();
  if (downloadId) {
    try {
      const session = await getSession();
      // Hunt S1B-3: built UKI artifacts can embed the fleet ZTP token
      // in the kernel cmdline — download is admin-only, not readonly.
      assertActionPermitted(session, 'admin');
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      return NextResponse.json({ success: false, message }, { status: mapStatus(message) });
    }
    return streamDownloadFromAgent(downloadId);
  }

  try {
    const upid = req.nextUrl.searchParams.get('upid') || undefined;
    const catalog = await getUkiStudioCatalogAction(upid);
    return NextResponse.json({ success: true, studio: catalog });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ success: false, message }, { status: mapStatus(message) });
  }
}

export async function POST(req: NextRequest) {
  const guard = await checkPluginApiGuard('fleet-controller');
  if (guard) return guard;

  try {
    const body = await req.json();
    const action = body?.action;
    if (action === 'preview') {
      const preview = await previewUkiBuildAction(body.spec);
      return NextResponse.json({ success: true, preview });
    }
    if (action === 'build') {
      const result = await startUkiBuildAction(body.spec);
      return NextResponse.json({ success: true, ...result });
    }
    if (action === 'delete') {
      const result = await deleteUkiArtifactAction(String(body.id || ''));
      return NextResponse.json({ success: true, ...result });
    }
    return NextResponse.json({ success: false, message: 'Unknown action' }, { status: 400 });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ success: false, message }, { status: mapStatus(message) });
  }
}

function streamDownloadFromAgent(id: string): Promise<Response> {
  return new Promise<Response>((resolve) => {
    const attempt = (retry401: boolean) => {
      const token = getAgentToken();
      const req = http.request(
        {
          socketPath: getAgentApiSocketPath(),
          path: `/v1/fleet/uki/download?id=${encodeURIComponent(id)}`,
          method: 'GET',
          headers: token ? { 'X-Axonwall-Agent-Token': token } : {},
        },
        (res) => {
          const status = res.statusCode || 500;
          if (status === 401 && retry401) {
            res.resume();
            clearCachedAgentToken();
            attempt(false);
            return;
          }
          if (status < 200 || status >= 300) {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => {
              resolve(
                NextResponse.json(
                  { error: Buffer.concat(chunks).toString('utf8') || `HTTP ${status}` },
                  { status }
                )
              );
            });
            return;
          }
          const headers = new Headers();
          headers.set('Content-Type', 'application/octet-stream');
          headers.set('Cache-Control', 'no-store');
          if (typeof res.headers['content-disposition'] === 'string') {
            headers.set('Content-Disposition', res.headers['content-disposition']);
          }
          if (typeof res.headers['x-axonwall-uki-sha256'] === 'string') {
            headers.set('X-Axonwall-UKI-SHA256', res.headers['x-axonwall-uki-sha256']);
          }
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              res.on('data', (c: Buffer) => controller.enqueue(new Uint8Array(c)));
              res.on('end', () => controller.close());
              res.on('error', (err) => controller.error(err));
            },
          });
          resolve(new Response(stream, { status: 200, headers }));
        }
      );
      req.on('error', (err) => {
        resolve(NextResponse.json({ error: err.message }, { status: 503 }));
      });
      req.end();
    };
    attempt(true);
  });
}
