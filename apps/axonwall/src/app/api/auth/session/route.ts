import { NextResponse } from 'next/server';
import { getSession } from '../../../../server/auth';

export async function GET() {
  const session = await getSession();
  if (!session) {
    return NextResponse.json(
      { authenticated: false },
      { status: 401, headers: { 'Cache-Control': 'no-store' } }
    );
  }
  return NextResponse.json(
    { authenticated: true },
    { status: 200, headers: { 'Cache-Control': 'no-store' } }
  );
}
