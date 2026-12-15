import { beforeEach, describe, expect, it, vi } from 'vitest';

const hoisted = vi.hoisted(() => ({
  getDesiredStateInternal: vi.fn(),
  callAgentApiResponse: vi.fn(),
  getSession: vi.fn(),
  assertInteractiveSession: vi.fn(),
  assertActionPermitted: vi.fn(),
  assertPluginEnabled: vi.fn(),
  clearPasswordHistory: vi.fn(),
  bumpUserSessionEpoch: vi.fn(),
}));

vi.mock('../desired-state-internal', () => ({
  getDesiredStateInternal: hoisted.getDesiredStateInternal,
}));

vi.mock('../agent-client', () => ({
  callAgentApi: vi.fn(),
  callAgentApiResponse: hoisted.callAgentApiResponse,
}));

vi.mock('../auth', () => ({
  getSession: hoisted.getSession,
}));

vi.mock('../auth-guard', () => ({
  assertInteractiveSession: hoisted.assertInteractiveSession,
  assertActionPermitted: hoisted.assertActionPermitted,
}));

vi.mock('../plugin-guard', () => ({
  assertPluginEnabled: hoisted.assertPluginEnabled,
}));

vi.mock('../auth-internal', () => ({
  clearPasswordHistory: hoisted.clearPasswordHistory,
}));

vi.mock('../session-revocation', () => ({
  bumpUserSessionEpoch: hoisted.bumpUserSessionEpoch,
}));

import {
  assertHaMasterForWrite,
  getHaWriteStatusFromState,
  isHaStandbyError,
} from '../ha-guard';
import { createLocalGroup, createLocalUser, deleteLocalUser } from '../users';

describe('HA standby write guard', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    hoisted.getSession.mockResolvedValue({
      userId: 'local_admin:admin',
      username: 'admin',
      roles: ['admin'],
      source: 'local_admin',
    });
    hoisted.callAgentApiResponse.mockResolvedValue({ success: true });
  });

  it('derives isStandby=false when HA is disabled or node is master', () => {
    expect(getHaWriteStatusFromState({ ha: { enabled: false, nodeRole: 'backup', role: 'backup' } }).isStandby).toBe(false);
    expect(getHaWriteStatusFromState({ ha: { enabled: true, nodeRole: 'master', role: 'master' } }).isStandby).toBe(false);
  });

  it('derives isStandby=true when HA is enabled and either nodeRole or role is backup', () => {
    const s1 = getHaWriteStatusFromState({
      ha: { enabled: true, nodeRole: 'backup', role: 'master', peerAddress: '10.11.5.2' },
    });
    expect(s1.isStandby).toBe(true);
    expect(s1.masterHint).toBe('10.11.5.2');

    const s2 = getHaWriteStatusFromState({
      ha: { enabled: true, nodeRole: 'master', role: 'backup', peers: [{ address: '10.80.0.200' }] },
    });
    expect(s2.isStandby).toBe(true);
    expect(s2.masterHint).toBe('10.80.0.200');
  });

  it('resolves assertHaMasterForWrite on master and fails closed on standby', async () => {
    hoisted.getDesiredStateInternal.mockResolvedValueOnce({
      ha: { enabled: true, nodeRole: 'master', role: 'master' },
    });
    await expect(assertHaMasterForWrite('users')).resolves.toBeUndefined();

    hoisted.getDesiredStateInternal.mockResolvedValueOnce({
      ha: { enabled: true, nodeRole: 'backup', role: 'backup', peerAddress: '10.11.5.2' },
    });
    let caught: unknown;
    try {
      await assertHaMasterForWrite('users');
    } catch (err) {
      caught = err;
    }
    expect(isHaStandbyError(caught)).toBe(true);
    expect((caught as Error).message).toMatch(/HA Standby Read-Only:.*users.*10\.11\.5\.2/);
  });

  it('blocks createLocalUser, deleteLocalUser, and createLocalGroup on HA backup hosts without calling axonwalld', async () => {
    hoisted.getDesiredStateInternal.mockResolvedValue({
      ha: { enabled: true, nodeRole: 'backup', role: 'backup' },
    });

    await expect(
      createLocalUser({ username: 'alice', shell: '/bin/bash', groups: [], sshAuthorizedKeys: [] } as any)
    ).rejects.toThrow(/HA Standby Read-Only:/);
    await expect(deleteLocalUser('alice')).rejects.toThrow(/HA Standby Read-Only:/);
    await expect(createLocalGroup('netops')).rejects.toThrow(/HA Standby Read-Only:/);
    expect(hoisted.callAgentApiResponse).not.toHaveBeenCalled();
  });
});
