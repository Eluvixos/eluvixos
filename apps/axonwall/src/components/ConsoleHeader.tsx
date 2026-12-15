'use client';

import { Shield, Clock, RotateCcw, CheckCircle2, LogOut, UserCheck, Loader2, ShieldAlert } from 'lucide-react';
import { logoutAction } from '../server/auth';
import { confirmActiveRuleset, rollbackActiveRuleset, getAgentStatus } from '../server/agent';
import { useState, useEffect, useCallback, useRef } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ThemeSwitcher } from './ThemeSwitcher';

export interface ConsoleHeaderSessionSummary {
  displayName: string;
  primaryRole: string;
}

interface ConsoleHeaderProps {
  session: ConsoleHeaderSessionSummary | null;
  pendingConfirm?: boolean;
  confirmDeadlineUnix?: number;
  // R4-C-H1: true when axonwalld did not answer — the header shows a
  // daemon-unavailable chip instead of implying a healthy daemon.
  daemonDown?: boolean;
  haStandby?: boolean;
  haMasterHint?: string;
  onConfirm?: () => Promise<void>;
  onRollback?: () => Promise<void>;
}

export function ConsoleHeader({
  session,
  pendingConfirm: initialPending = false,
  confirmDeadlineUnix: initialDeadline = 0,
  daemonDown: initialDaemonDown = false,
  haStandby = false,
  haMasterHint,
  onConfirm,
  onRollback,
}: ConsoleHeaderProps) {
  const router = useRouter();
  const [isPending, setIsPending] = useState<boolean>(initialPending);
  const [deadline, setDeadline] = useState<number>(initialDeadline);
  const [daemonDown, setDaemonDown] = useState<boolean>(initialDaemonDown);
  const [timeLeft, setTimeLeft] = useState<number | null>(null);
  const [isOperating, setIsOperating] = useState<boolean>(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  // C23: once the deadline passes, the expiry re-check fires once and
  // the 1s loop stops; this flag renders the expired-pending state
  // until the next poll cycle (3s when pending) refreshes the status.
  const [expiryChecked, setExpiryChecked] = useState<boolean>(false);
  const wasPendingRef = useRef<boolean>(initialPending);

  // Sync with prop updates from Server Component and compute remaining seconds
  // strictly on the client so SSR and initial hydration never diverge across a
  // second boundary.
  useEffect(() => {
    setIsPending(initialPending);
    wasPendingRef.current = initialPending;
    setDeadline(initialDeadline);
    setDaemonDown(initialDaemonDown);
    setExpiryChecked(false);
    if (initialDeadline) {
      setTimeLeft(Math.max(0, initialDeadline - Math.floor(Date.now() / 1000)));
    } else {
      setTimeLeft(0);
    }
  }, [initialPending, initialDeadline, initialDaemonDown]);

  // Status check function
  const checkStatus = useCallback(async () => {
    try {
      const status = await getAgentStatus();
      const wasPending = wasPendingRef.current;
      const nextPending = Boolean(status.pendingConfirm);
      wasPendingRef.current = nextPending;
      setIsPending(nextPending);
      setDaemonDown(Boolean(status.daemonDown));
      const newDeadline = Number(status.confirmDeadlineUnix || 0);
      setDeadline(newDeadline);
      if (nextPending && newDeadline) {
        setTimeLeft(Math.max(0, newDeadline - Math.floor(Date.now() / 1000)));
      } else {
        setTimeLeft(0);
      }
      if (wasPending && !nextPending) {
        window.dispatchEvent(new Event('axonwall:config-changed'));
        router.refresh();
      }
    } catch {}
  }, [router]);

  // Countdown timer
  useEffect(() => {
    if (!isPending || !deadline) return;
    setExpiryChecked(false);

    const interval = setInterval(() => {
      const remaining = Math.max(0, deadline - Math.floor(Date.now() / 1000));
      setTimeLeft(remaining);

      // If timer hits zero, verify status with daemon/server exactly
      // once, then stop this interval: if the daemon keeps reporting
      // pendingConfirm with a past deadline, the old loop fired a
      // server action + full router refresh every second forever.
      // The 3s poll cycle below is what refreshes the status next.
      if (remaining === 0) {
        setExpiryChecked(true);
        clearInterval(interval);
        checkStatus().then(() => router.refresh());
      }
    }, 1000);

    return () => clearInterval(interval);
  }, [isPending, deadline, checkStatus, router]);

  // Polling & Window event listener for status updates
  useEffect(() => {
    const handleRefreshEvent = () => {
      checkStatus();
    };

    window.addEventListener('axonwall:status-refresh', handleRefreshEvent);

    // Poll more frequently when pending confirm, slower when idle
    const pollInterval = setInterval(() => {
      checkStatus();
    }, isPending ? 3000 : 15000);

    return () => {
      window.removeEventListener('axonwall:status-refresh', handleRefreshEvent);
      clearInterval(pollInterval);
    };
  }, [isPending, checkStatus]);

  const handleConfirmAction = async () => {
    if (isOperating) return;
    setIsOperating(true);
    try {
      if (onConfirm) {
        await onConfirm();
      } else {
        const res = await confirmActiveRuleset();
        if (!res.success) {
          throw new Error(res.message || 'Confirmation failed');
        }
      }
      setIsPending(false);
      wasPendingRef.current = false;
      setTimeLeft(0);
      setFeedback('Configuration confirmed and promoted to Last-Known-Good.');
      setTimeout(() => setFeedback(null), 4000);
      window.dispatchEvent(new Event('axonwall:config-changed'));
      router.refresh();
    } catch (err: any) {
      if (err?.message?.includes('Failed to find Server Action')) {
        window.location.reload();
        return;
      }
      alert(`Confirm failed: ${err?.message || 'Unknown error'}`);
    } finally {
      setIsOperating(false);
    }
  };

  const handleRollbackAction = async () => {
    if (isOperating) return;
    if (!confirm('Are you sure you want to rollback to the last-known-good configuration?')) {
      return;
    }
    setIsOperating(true);
    try {
      if (onRollback) {
        await onRollback();
      } else {
        const res = await rollbackActiveRuleset();
        if (!res.success) {
          throw new Error(res.message || 'Rollback failed');
        }
      }
      setIsPending(false);
      wasPendingRef.current = false;
      setTimeLeft(0);
      setFeedback('Rolled back to Last-Known-Good configuration.');
      setTimeout(() => setFeedback(null), 4000);
      window.dispatchEvent(new Event('axonwall:config-changed'));
      router.refresh();
    } catch (err: any) {
      if (err?.message?.includes('Failed to find Server Action')) {
        window.location.reload();
        return;
      }
      alert(`Rollback failed: ${err?.message || 'Unknown error'}`);
    } finally {
      setIsOperating(false);
    }
  };

  return (
    <header className="bg-slate-900 border-b border-slate-800 px-6 py-3 sticky top-0 z-40">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <span
              className={`w-2.5 h-2.5 rounded-full ${daemonDown ? 'bg-rose-500' : 'bg-emerald-500 animate-pulse'}`}
            />
            <span className="font-semibold text-sm text-slate-200">axonwall-appliance</span>
            <span className="text-xs bg-slate-800 text-slate-400 px-2 py-0.5 rounded border border-slate-700">
              v0.22.10
            </span>
            {daemonDown && (
              <span
                className="text-xs bg-rose-500/15 text-rose-300 px-2 py-0.5 rounded border border-rose-500/30"
                title="axonwalld is not responding — daemon-sourced status on this page is unknown"
              >
                Daemon unavailable
              </span>
            )}
            {haStandby && (
              <Link
                href="/ha"
                className="flex items-center gap-1.5 text-xs bg-amber-500/10 text-amber-300 border border-amber-500/30 hover:bg-amber-500/20 px-2.5 py-0.5 rounded-full transition"
                title={
                  haMasterHint
                    ? `HA Standby node: cluster-synced settings (Users, Firewall, DHCP, DNS, VPN, Services) are read-only here. Manage on ${haMasterHint} or promote on /ha.`
                    : 'HA Standby node: cluster-synced settings (Users, Firewall, DHCP, DNS, VPN, Services) are read-only here. Manage on the HA Config Master or promote on /ha.'
                }
              >
                <ShieldAlert className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                <span>HA Standby (Read-Only Synced Sections)</span>
              </Link>
            )}
          </div>

          {feedback && (
            <div className="flex items-center gap-2 bg-emerald-500/15 border border-emerald-500/30 px-3 py-1.5 rounded-lg text-xs text-emerald-300">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{feedback}</span>
            </div>
          )}

          {!feedback && isPending && (
            <div className="flex items-center gap-3 bg-amber-500/10 border border-amber-500/30 px-3 py-1.5 rounded-lg text-xs text-amber-300 animate-pulse">
              <Clock className="w-4 h-4 text-amber-400 shrink-0" />
              <span>
                {expiryChecked && timeLeft === 0 ? (
                  <>
                    <strong>Commit-Confirm Active:</strong> Deadline passed — status pending re-check.
                  </>
                ) : timeLeft === null ? (
                  <>
                    <strong>Commit-Confirm Active:</strong> Syncing rollback timer…
                  </>
                ) : (
                  <>
                    <strong>Commit-Confirm Active:</strong> Auto-rollback in {timeLeft}s unless confirmed!
                  </>
                )}
              </span>
              <button
                type="button"
                onClick={handleConfirmAction}
                disabled={isOperating}
                className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white px-2.5 py-1 rounded flex items-center gap-1 font-medium transition cursor-pointer shadow-sm"
                title="Confirm and promote this configuration to Last-Known-Good"
              >
                {isOperating ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                )}
                <span>Confirm</span>
              </button>
              <button
                type="button"
                onClick={handleRollbackAction}
                disabled={isOperating}
                className="bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white px-2.5 py-1 rounded flex items-center gap-1 font-medium transition cursor-pointer shadow-sm"
                title="Revert to previous Last-Known-Good configuration"
              >
                {isOperating ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <RotateCcw className="w-3.5 h-3.5" />
                )}
                <span>Rollback</span>
              </button>
            </div>
          )}
        </div>

        <div className="flex items-center gap-3">
          <ThemeSwitcher />

          {session && (
            <div className="flex items-center gap-2 text-xs text-slate-300">
              <UserCheck className="w-4 h-4 text-emerald-400" />
              <span>{session.displayName}</span>
              <span className="bg-slate-800 px-1.5 py-0.5 rounded text-slate-400 border border-slate-700">
                {session.primaryRole}
              </span>
            </div>
          )}

          <form action={logoutAction}>
            <button
              type="submit"
              className="text-slate-400 hover:text-red-400 text-xs flex items-center gap-1.5 py-1.5 px-3 rounded-lg hover:bg-slate-800/80 transition cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign out</span>
            </button>
          </form>
        </div>
      </div>
    </header>
  );
}

