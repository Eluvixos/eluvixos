import { redirect } from 'next/navigation';
import { getSession, isPasswordChangeRequired } from '../../server/auth';
import { isVpnPortalOnlyUser } from '../../server/auth-guard';
import { ConsoleSidebar } from '../../components/ConsoleSidebar';
import { ConsoleHeader } from '../../components/ConsoleHeader';
import { ForcePasswordChangeModal } from '../../components/ForcePasswordChangeModal';
import { SessionExpiryGuard } from '../../components/SessionExpiryGuard';
import { getAgentStatus } from '../../server/agent';
import { getHaWriteStatus } from '../../server/ha-guard';

export default async function ConsoleLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const session = await getSession();
  if (!session) {
    redirect('/login');
  }
  if (isVpnPortalOnlyUser(session)) {
    redirect('/vpn');
  }

  const passwordChangeRequired = await isPasswordChangeRequired();
  const [status, haStatus] = await Promise.all([
    getAgentStatus(),
    getHaWriteStatus(),
  ]);

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <SessionExpiryGuard />
      {passwordChangeRequired && <ForcePasswordChangeModal />}
      <ConsoleSidebar />
      <div className="flex-1 flex flex-col min-w-0">
        <ConsoleHeader
          session={{
            displayName: session.displayName || session.username,
            primaryRole: session.roles[0] || 'admin',
          }}
          pendingConfirm={status.pendingConfirm}
          confirmDeadlineUnix={status.confirmDeadlineUnix}
          daemonDown={status.daemonDown}
          haStandby={haStatus.isStandby}
          haMasterHint={haStatus.masterHint}
        />
        <main className="flex-1 p-6 overflow-y-auto">{children}</main>
      </div>
    </div>
  );
}
