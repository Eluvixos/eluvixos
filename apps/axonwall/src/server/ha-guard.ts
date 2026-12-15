import { getDesiredStateInternal } from './desired-state-internal';

export interface HaWriteStatus {
  haEnabled: boolean;
  isStandby: boolean;
  role: string;
  masterHint?: string;
}

/** Derive HA write readiness from a desired-state snapshot. */
export function getHaWriteStatusFromState(state: any): HaWriteStatus {
  const haEnabled = Boolean(state?.ha?.enabled);
  const isStandby =
    haEnabled &&
    (state?.ha?.nodeRole === 'backup' || state?.ha?.role === 'backup');
  const role = isStandby
    ? 'backup'
    : state?.ha?.nodeRole || state?.ha?.role || 'master';
  const masterHint =
    state?.ha?.peerAddress || state?.ha?.peers?.[0]?.address || undefined;

  return {
    haEnabled,
    isStandby,
    role,
    masterHint,
  };
}

/** Read current desired state and compute HA write status conservatively. */
export async function getHaWriteStatus(): Promise<HaWriteStatus> {
  try {
    const state = await getDesiredStateInternal();
    return getHaWriteStatusFromState(state);
  } catch {
    return {
      haEnabled: false,
      isStandby: false,
      role: 'master',
      masterHint: undefined,
    };
  }
}

/** Reject cluster-synced mutations when running on a non-master HA host. */
export async function assertHaMasterForWrite(section: string): Promise<void> {
  const status = await getHaWriteStatus();
  if (status.isStandby) {
    const guidance = status.masterHint
      ? ` Make this change on the HA Config Master (${status.masterHint}) or promote this node on /ha.`
      : ' Make this change on the HA Config Master or promote this node on /ha.';
    throw new Error(
      `HA Standby Read-Only: cannot modify ${section} on a non-master HA host.${guidance}`
    );
  }
}

/** Identify errors thrown by assertHaMasterForWrite. */
export function isHaStandbyError(err: unknown): boolean {
  return err instanceof Error && err.message.startsWith('HA Standby Read-Only:');
}
