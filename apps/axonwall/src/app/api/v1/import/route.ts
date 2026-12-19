import { NextResponse } from 'next/server';
import { importFirewallConfig, detectFirewallType, type FirewallVendor } from '@axonwall/lib/import';
import { compileNftables } from '@axonwall/lib/compile/nft';
import { applyDesiredState } from '../../../../server/agent';
import { parseConfirmTimeoutSeconds } from '../../../../server/confirm-timeout';
import { getSession } from '../../../../server/auth';
import { assertActionPermitted } from '../../../../server/auth-guard';
import { checkPluginApiGuard } from '../../../../server/plugin-guard';

const MAX_IMPORT_BYTES = 10 * 1024 * 1024;

// Hunt S1B-12: read the request body with a hard byte cap enforced
// while streaming, before any formData()/json() buffering. The old
// content-length check was absent under chunked encoding and the
// real length check ran only after the payload was in memory.
async function readBodyWithCap(req: Request, maxBytes: number): Promise<ArrayBuffer | null> {
  if (!req.body) return new ArrayBuffer(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {}
        return null;
      }
      chunks.push(value);
    }
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out.buffer as ArrayBuffer;
}

export async function POST(req: Request) {
  try {
    const session = await getSession();
    assertActionPermitted(session, 'operator');
    const pluginGuard = await checkPluginApiGuard('firewall-importer');
    if (pluginGuard) return pluginGuard;

    // Limit incoming request size to 10MB to prevent memory exhaustion.
    // Fast-path reject on a declared length, then enforce the cap
    // while streaming the body in (chunked bodies declare no length).
    const contentLength = Number(req.headers.get('content-length') || '0');
    if (contentLength > MAX_IMPORT_BYTES) {
      return NextResponse.json({ error: 'Payload too large (maximum 10MB)' }, { status: 413 });
    }
    const rawBody = await readBodyWithCap(req, MAX_IMPORT_BYTES);
    if (rawBody === null) {
      return NextResponse.json({ error: 'Payload too large (maximum 10MB)' }, { status: 413 });
    }
    const bufferedReq = new Request(req.url, {
      method: 'POST',
      headers: req.headers,
      body: rawBody,
    });

    let configText = '';
    let vendor: FirewallVendor | undefined;
    let shouldApply = false;
    let confirmTimeoutSeconds = 120;

    const contentType = req.headers.get('content-type') || '';

    if (contentType.includes('multipart/form-data')) {
      const formData = await bufferedReq.formData();
      const file = formData.get('file') as File | null;
      if (file) {
        if (file.size > 10 * 1024 * 1024) {
          return NextResponse.json({ error: 'Uploaded file exceeds 10MB limit' }, { status: 413 });
        }
        configText = await file.text();
      } else {
        configText = (formData.get('config') as string) || '';
      }
      const vendorParam = formData.get('vendor') as string | null;
      if (vendorParam && vendorParam !== 'auto') {
        vendor = vendorParam as FirewallVendor;
      }
      shouldApply = formData.get('apply') === 'true' || formData.get('apply') === '1';
      const timeoutParam = formData.get('confirmTimeoutSeconds') as string | null;
      if (timeoutParam) {
        // C26: same validation as the apply route; invalid values are
        // a 400 via the catch below, not a coerced window.
        confirmTimeoutSeconds = parseConfirmTimeoutSeconds(timeoutParam);
      }
    } else {
      const body = await bufferedReq.json();
      configText = body.config || '';
      if (body.vendor && body.vendor !== 'auto') {
        vendor = body.vendor;
      }
      shouldApply = Boolean(body.apply);
      if (body.confirmTimeoutSeconds !== undefined && body.confirmTimeoutSeconds !== null) {
        confirmTimeoutSeconds = parseConfirmTimeoutSeconds(body.confirmTimeoutSeconds);
      }
    }

    if (shouldApply) {
      assertActionPermitted(session, 'admin');
    }

    if (!configText || configText.trim() === '') {
      return NextResponse.json(
        {
          status: 'error',
          error: 'No firewall configuration content provided. Send config text or upload a file.',
        },
        { status: 400 }
      );
    }

    if (configText.length > 10 * 1024 * 1024) {
      return NextResponse.json(
        {
          status: 'error',
          error: 'Configuration content exceeds 10MB limit.',
        },
        { status: 413 }
      );
    }

    // 1. Run Parser & Importer
    const report = importFirewallConfig(configText, vendor);

    // 2. Compile to Linux nftables
    const { nftScript } = compileNftables(report.state);

    // 3. Optional Apply to Live System
    let applyResult = null;
    if (shouldApply) {
      applyResult = await applyDesiredState(report.state, confirmTimeoutSeconds);
    }

    return NextResponse.json({
      status: 'ok',
      report,
      compiledNft: nftScript,
      applied: shouldApply,
      applyResult,
    });
  } catch (err: any) {
    const statusCode = err.message?.includes('Unauthorized')
      ? 401
      : err.message?.includes('Forbidden') || err.message?.toLowerCase().includes('admin')
        ? 403
        : 400;

    return NextResponse.json(
      {
        status: 'error',
        error: err.message || 'Failed to process firewall configuration',
      },
      { status: statusCode }
    );
  }
}
