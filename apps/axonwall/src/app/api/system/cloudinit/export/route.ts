import { NextRequest, NextResponse } from 'next/server';
import { getSession } from '@/server/auth';
import { assertActionPermitted, assertInteractiveSession } from '@/server/auth-guard';
import { exportCloudInitConfigAction } from '@/server/agent';
import { buildNoCloudIso, type CloudInitExportOptions } from '@axonwall/lib/cloudinit';

export async function POST(request: NextRequest) {
  const session = await getSession();
  try {
    assertInteractiveSession(session);
    assertActionPermitted(session, 'admin');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Unauthorized';
    return new NextResponse(msg, { status: msg === 'Unauthorized' ? 401 : 403 });
  }

  let body: any = {};
  try {
    body = await request.json();
  } catch {
    body = {};
  }

  const format: 'yaml' | 'iso' | 'metadata' =
    body.format === 'iso' ? 'iso' : body.format === 'metadata' ? 'metadata' : 'yaml';

  const options: CloudInitExportOptions = {
    redactSecrets: body.redactSecrets !== false,
    templateMode: Boolean(body.templateMode),
    includeStorage: body.includeStorage !== false,
    includeUsers: body.includeUsers !== false,
    includePackages: body.includePackages !== false,
    hostnameOverride:
      typeof body.hostnameOverride === 'string' && body.hostnameOverride.trim()
        ? body.hostnameOverride.trim()
        : undefined,
  };

  // Hunt S1B-13: an unredacted export carries live secrets — leave an
  // audit trail naming the admin who took it.
  if (!options.redactSecrets) {
    console.warn(
      `[cloudinit/export] UNREDACTED export (secrets included) by ${session?.username || 'unknown'} format=${format}`
    );
  }

  try {
    const snapshot = await exportCloudInitConfigAction(options);
    const dateSuffix = new Date().toISOString().slice(0, 10);
    const safeHost =
      (snapshot.hostname || 'axonwall').replace(/[^a-zA-Z0-9._-]/g, '-').replace(/^-+|-+$/g, '') ||
      'axonwall';

    if (format === 'iso') {
      const isoBytes = buildNoCloudIso(snapshot.yaml, snapshot.metaData);
      const filename = `axonwall-${safeHost}-cidata-${dateSuffix}.iso`;
      return new NextResponse(new Uint8Array(isoBytes), {
        status: 200,
        headers: {
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': `attachment; filename="${filename}"`,
          // Hunt S1B-13: exports can contain secrets; never cache.
          'Cache-Control': 'no-store',
          Pragma: 'no-cache',
          'Content-Length': isoBytes.byteLength.toString(),
        },
      });
    }

    if (format === 'metadata') {
      return new NextResponse(snapshot.metaData, {
        status: 200,
        headers: {
          'Content-Type': 'text/yaml;charset=utf-8',
          'Content-Disposition': `attachment; filename="meta-data"`,
          // Hunt S1B-13: exports can contain secrets; never cache.
          'Cache-Control': 'no-store',
          Pragma: 'no-cache',
        },
      });
    }

    const filename = `axonwall-${safeHost}-cloud-config-${dateSuffix}.yaml`;
    return new NextResponse(snapshot.yaml, {
      status: 200,
      headers: {
        'Content-Type': 'text/yaml;charset=utf-8',
        'Content-Disposition': `attachment; filename="${filename}"`,
        // Hunt S1B-13: exports can contain secrets; never cache.
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
      },
    });
  } catch (err: any) {
    return new NextResponse(err?.message || 'Failed to generate Cloud-Init export', {
      status: 500,
    });
  }
}
