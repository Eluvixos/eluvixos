import { NextResponse } from 'next/server';
import { downloadQuickCertsRootCaAction } from '@/server/agent';

// Root CA cert download (slice 1.11). The root CERT is public; the
// action still requires an admin session so root generation (lazy,
// first use) is an explicit operator act, not an anonymous trigger.
export async function GET() {
  try {
    const pem = await downloadQuickCertsRootCaAction();
    return new NextResponse(pem, {
      headers: {
        'Content-Type': 'application/x-pem-file',
        'Content-Disposition': 'attachment; filename="axonwall-quick-certs-rootCA.pem"',
      },
    });
  } catch (err: unknown) {
    const msg = (err as { message?: string })?.message || 'Internal server error';
    const status = msg.includes('Forbidden') ? 403 : msg.includes('Unauthorized') ? 401 : 500;
    return NextResponse.json({ status: 'error', error: msg }, { status });
  }
}
