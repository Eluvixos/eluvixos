import { NextRequest, NextResponse } from 'next/server';
import { runEbpfPacketSimAction } from '@/server/agent';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json().catch(() => ({}));
    const res = await runEbpfPacketSimAction({
      family: Number(body?.family) === 6 ? 6 : 4,
      srcIp: String(body?.srcIp || ''),
      dstIp: String(body?.dstIp || ''),
      protocol: body?.protocol || 'tcp',
      srcPort: body?.srcPort != null ? Number(body.srcPort) : undefined,
      dstPort: body?.dstPort != null ? Number(body.dstPort) : undefined,
      vlanId: body?.vlanId != null ? Number(body.vlanId) : undefined,
      tcpFlags: typeof body?.tcpFlags === 'string' ? body.tcpFlags : undefined,
      l7Preset: body?.l7Preset || 'none',
      l7Target: typeof body?.l7Target === 'string' ? body.l7Target : undefined,
      repeat: body?.repeat != null ? Number(body.repeat) : 1,
      applyActiveRules: typeof body?.applyActiveRules === 'boolean' ? body.applyActiveRules : true,
    });
    if (!res.success) {
      return NextResponse.json({ status: 'error', error: res.error }, { status: 400 });
    }
    return NextResponse.json({ status: 'ok', result: res.result });
  } catch (err: any) {
    const msg = err?.message || 'Internal server error';
    const code = msg.includes('Unauthorized') ? 401 : msg.includes('Forbidden') ? 403 : 500;
    return NextResponse.json({ status: 'error', error: msg }, { status: code });
  }
}
