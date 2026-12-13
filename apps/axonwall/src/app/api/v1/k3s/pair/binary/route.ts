import http from 'node:http';
import { NextRequest, NextResponse } from 'next/server';
import { clearCachedAgentToken, getAgentToken } from '@/server/agent-client';
import { getAgentApiSocketPath } from '@/server/dev-paths';
import { resolveClientIp } from '@/server/headscale-network';
import { checkPluginApiGuard } from '@/server/plugin-guard';

export const dynamic = 'force-dynamic';

const NO_STORE_HEADERS = { 'Cache-Control': 'no-store' };

export async function GET(req: NextRequest): Promise<Response> {
  const pluginGuard = await checkPluginApiGuard('core-k3s');
  if (pluginGuard) {
    pluginGuard.headers.set('Cache-Control', 'no-store');
    return pluginGuard;
  }

  const authHeader = req.headers.get('authorization')?.trim() || '';
  if (!authHeader || /[\r\n\0]/.test(authHeader)) {
    return NextResponse.json(
      { error: 'Unauthorized: Bearer pairing ticket is required' },
      { status: 401, headers: NO_STORE_HEADERS }
    );
  }
  const bearerMatch = /^Bearer\s+(.+)$/i.exec(authHeader);
  const ticket = bearerMatch?.[1]?.trim() || '';
  if (!ticket) {
    return NextResponse.json(
      { error: 'Unauthorized: Bearer pairing ticket is required' },
      { status: 401, headers: NO_STORE_HEADERS }
    );
  }

  const clientIp = resolveClientIp(req);
  const url = new URL(req.url);
  const arch = url.searchParams.get('arch')?.trim();
  const daemonPath = arch
    ? `/v1/k3s/pair/binary?arch=${encodeURIComponent(arch)}`
    : '/v1/k3s/pair/binary';

  return new Promise<Response>((resolve) => {
    let settled = false;
    let cleanedUp = false;
    let activeReq: http.ClientRequest | null = null;

    const cleanup = () => {
      if (cleanedUp) return;
      cleanedUp = true;
      if (activeReq) {
        try {
          activeReq.destroy();
        } catch {}
        activeReq = null;
      }
    };

    const onAbort = () => cleanup();
    req.signal?.addEventListener('abort', onAbort, { once: true });

    const resolveOnce = (response: Response) => {
      if (settled) return;
      settled = true;
      resolve(response);
    };

    const connect = (canRetry401: boolean) => {
      if (cleanedUp) {
        req.signal?.removeEventListener('abort', onAbort);
        resolveOnce(
          NextResponse.json({ error: 'Client disconnected' }, { status: 499, headers: NO_STORE_HEADERS })
        );
        return;
      }

      const agentToken = getAgentToken();
      const unixReq = http.request(
        {
          socketPath: getAgentApiSocketPath(),
          path: daemonPath,
          method: 'GET',
          headers: {
            Authorization: `Bearer ${ticket}`,
            'X-Axonwall-Client-IP': clientIp,
            ...(agentToken ? { 'X-Axonwall-Agent-Token': agentToken } : {}),
          },
        },
        (res) => {
          const status = res.statusCode || 500;
          if (status === 401 && canRetry401 && !cleanedUp) {
            res.resume();
            clearCachedAgentToken();
            connect(false);
            return;
          }

          if (status >= 200 && status < 300) {
            const headers = new Headers();
            headers.set('Content-Type', 'application/octet-stream');
            headers.set('Cache-Control', 'no-store');
            const sha256 = res.headers['x-axonwall-k3s-sha256'];
            if (typeof sha256 === 'string' && sha256) {
              headers.set('X-Axonwall-K3s-SHA256', sha256);
            }
            const contentLength = res.headers['content-length'];
            if (typeof contentLength === 'string' && contentLength) {
              headers.set('Content-Length', contentLength);
            }
            const contentDisposition = res.headers['content-disposition'];
            if (typeof contentDisposition === 'string' && contentDisposition) {
              headers.set('Content-Disposition', contentDisposition);
            }

            const stream = new ReadableStream<Uint8Array>({
              start(controller) {
                res.on('data', (chunk: Buffer | Uint8Array) => {
                  if (cleanedUp) return;
                  try {
                    const bytes =
                      chunk instanceof Uint8Array
                        ? chunk
                        : new Uint8Array(chunk);
                    controller.enqueue(bytes);
                    if (
                      controller.desiredSize !== null &&
                      controller.desiredSize <= 0 &&
                      typeof res.pause === 'function'
                    ) {
                      res.pause();
                    }
                  } catch {
                    cleanup();
                  }
                });
                res.on('end', () => {
                  req.signal?.removeEventListener('abort', onAbort);
                  cleanup();
                  try {
                    controller.close();
                  } catch {}
                });
                res.on('error', (err) => {
                  req.signal?.removeEventListener('abort', onAbort);
                  cleanup();
                  try {
                    controller.error(err);
                  } catch {}
                });
              },
              pull() {
                if (!cleanedUp && typeof res.resume === 'function') {
                  res.resume();
                }
              },
              cancel() {
                req.signal?.removeEventListener('abort', onAbort);
                cleanup();
              },
            });

            resolveOnce(new Response(stream, { status, headers }));
            return;
          }

          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          });
          res.on('error', () => {
            req.signal?.removeEventListener('abort', onAbort);
            cleanup();
            resolveOnce(
              NextResponse.json(
                { error: `Daemon returned HTTP ${status}` },
                { status, headers: NO_STORE_HEADERS }
              )
            );
          });
          res.on('end', () => {
            req.signal?.removeEventListener('abort', onAbort);
            cleanup();
            const raw = Buffer.concat(chunks).toString('utf8').trim();
            let parsed: unknown = null;
            try {
              parsed = raw ? JSON.parse(raw) : null;
            } catch {}
            if (parsed && typeof parsed === 'object') {
              resolveOnce(NextResponse.json(parsed, { status, headers: NO_STORE_HEADERS }));
            } else {
              resolveOnce(
                NextResponse.json(
                  { error: raw || `Daemon returned HTTP ${status}` },
                  { status, headers: NO_STORE_HEADERS }
                )
              );
            }
          });
        }
      );

      unixReq.on('error', () => {
        if (unixReq === activeReq && !cleanedUp) {
          req.signal?.removeEventListener('abort', onAbort);
          cleanup();
          resolveOnce(
            NextResponse.json(
              { error: 'K3s binary stream unavailable: axonwalld daemon unreachable.' },
              { status: 503, headers: NO_STORE_HEADERS }
            )
          );
        }
      });

      activeReq = unixReq;
      unixReq.end();
    };

    connect(true);
  });
}
