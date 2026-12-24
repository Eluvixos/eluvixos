import { describe, it, expect, vi, beforeEach } from 'vitest';
import { DesiredStateSchema } from '@eluvixos/lib/schemas';
import { enablePluginWithDependencies } from '@eluvixos/lib/plugins';

// R4-C-H1 / R4-C-M2: daemon-down paths of the UI server actions must
// surface "daemon unavailable" explicitly — never a fabricated healthy
// node, and never an empty snapshot list standing in for "unknown".

const { mockCallAgentApi, mockGetDesiredStateInternal } = vi.hoisted(() => ({
  mockCallAgentApi: vi.fn(),
  mockGetDesiredStateInternal: vi.fn(),
}));

vi.mock('../agent-client', () => ({
  callAgentApi: (...args: unknown[]) => mockCallAgentApi(...args),
  callAgentApiDetailed: vi.fn(),
  callAgentApiResponse: vi.fn(),
}));

vi.mock('../desired-state-internal', async () => {
  const actual = await vi.importActual<typeof import('../desired-state-internal')>('../desired-state-internal');
  return {
    ...actual,
    getDesiredStateInternal: () => mockGetDesiredStateInternal(),
  };
});

// Admin session so the real assertActionPermitted passes. (NODE_ENV is
// 'test' under vitest, so isDevRuntime() is false and the production
// daemon-down branches are exercised, not the dev-mode demo fallbacks.)
vi.mock('../auth', () => ({
  getSession: vi.fn(async () => ({
    username: 'admin',
    displayName: 'admin',
    roles: ['admin'],
    privileges: ['*'],
    passwordChangeRequired: false,
    source: 'local_admin',
  })),
}));

import { getAgentStatus, getLocalTopologyProbeAction, getNasSnapshotsRuntime } from '../agent';
import { callAgentApiDetailed } from '../agent-client';

describe('getAgentStatus daemon-down (R4-C-H1)', () => {
  beforeEach(() => {
    mockCallAgentApi.mockReset();
  });

  it('reports daemonDown with UNKNOWN placeholders when the daemon does not answer', async () => {
    mockCallAgentApi.mockResolvedValue(null);

    const status = await getAgentStatus();

    expect(status.daemonDown).toBe(true);
    expect(status.version).toBe('UNKNOWN');
    expect(status.uptimeSeconds).toBe(0);
    expect(status.activeBundleHash).toBe('UNKNOWN');
    expect(status.pendingConfirm).toBe(false);
    expect(status.confirmDeadlineUnix).toBe(0);
    // No interfaces fabricated from os.networkInterfaces(): the host
    // has interfaces, but carrier state was never measured.
    expect(status.interfaces).toEqual([]);
  });

  it('returns live daemon data with daemonDown:false when the daemon answers', async () => {
    mockCallAgentApi.mockResolvedValue({
      node_id: 'axonwall-test',
      version: '0.12.2',
      uptime_seconds: 12345,
      active_bundle_hash: 'abc123',
      pending_confirm: true,
      confirm_deadline_unix: 999,
      interfaces: [
        { name: 'lan', device: 'eth0', is_up: true, ip_addresses: ['10.0.0.1/24'] },
      ],
    });

    const status = await getAgentStatus();

    expect(status.daemonDown).toBe(false);
    expect(status.version).toBe('0.12.2');
    expect(status.uptimeSeconds).toBe(12345);
    expect(status.activeBundleHash).toBe('abc123');
    expect(status.pendingConfirm).toBe(true);
    expect(status.confirmDeadlineUnix).toBe(999);
    expect(status.interfaces).toEqual([
      { name: 'lan', device: 'eth0', isUp: true, ipAddresses: ['10.0.0.1/24'] },
    ]);
  });

  it('does not stamp UI literals or host uptime onto a daemon answer missing those fields', async () => {
    mockCallAgentApi.mockResolvedValue({});

    const status = await getAgentStatus();

    expect(status.daemonDown).toBe(false);
    expect(status.version).toBe('UNKNOWN');
    expect(status.version).not.toBe('0.12.3');
    expect(status.activeBundleHash).toBe('UNKNOWN');
    expect(status.activeBundleHash).not.toBe('hash-active');
    // 0, not the UI host's os.uptime().
    expect(status.uptimeSeconds).toBe(0);
  });
});

describe('getNasSnapshotsRuntime daemon-down (R4-C-M2)', () => {
  beforeEach(() => {
    mockCallAgentApi.mockReset();
    mockGetDesiredStateInternal.mockResolvedValue(
      enablePluginWithDependencies('core-nas', DesiredStateSchema.parse({ version: 1 })).state
    );
  });

  it('fails closed when core-nas plugin is disabled', async () => {
    mockGetDesiredStateInternal.mockResolvedValueOnce(DesiredStateSchema.parse({ version: 1 }));
    await expect(getNasSnapshotsRuntime()).rejects.toThrow(/Forbidden: Plugin 'core-nas'/);
  });

  it('throws instead of returning an empty list when the daemon does not answer', async () => {
    mockCallAgentApi.mockResolvedValue(null);

    await expect(getNasSnapshotsRuntime()).rejects.toThrow(/Daemon unavailable/);
  });

  it('throws when the daemon answers without a snapshots array', async () => {
    mockCallAgentApi.mockResolvedValue({});

    await expect(getNasSnapshotsRuntime()).rejects.toThrow(/Daemon unavailable/);
  });

  it('returns the live snapshot list when the daemon answers', async () => {
    const snaps = [
      { dataset: 'tank/shares', name: 'pre-upgrade', createdAt: '2026-11-20T00:00:00Z', usedBytes: 1024 },
    ];
    mockCallAgentApi.mockResolvedValue({ snapshots: snaps });

    await expect(getNasSnapshotsRuntime()).resolves.toEqual(snaps);
  });
});

describe('getLocalTopologyProbeAction daemon-down (R5-E-L2)', () => {
  const mockDetailed = vi.mocked(callAgentApiDetailed);

  beforeEach(() => {
    mockDetailed.mockReset();
    mockGetDesiredStateInternal.mockResolvedValue(
      enablePluginWithDependencies('topology-studio', DesiredStateSchema.parse({ version: 1 })).state
    );
  });

  it('returns daemonDown:true with an error instead of an empty-but-current snapshot when the daemon answers with an HTTP error', async () => {
    mockDetailed.mockResolvedValue({ kind: 'http_error', status: 502, message: 'Bad Gateway' });

    const snap = await getLocalTopologyProbeAction();

    expect(snap.daemonDown).toBe(true);
    expect(snap.error).toBe('Bad Gateway');
    // Arrays are empty because nothing was measured — the flag, not the
    // contents, is what distinguishes this from a healthy empty host.
    expect(snap.nics).toEqual([]);
    expect(snap.vms).toEqual([]);
    expect(snap.localHostId).toBe('axonwall-local');
  });

  it('returns daemonDown:true with a timeout error when the probe times out', async () => {
    mockDetailed.mockResolvedValue({ kind: 'timeout' });

    const snap = await getLocalTopologyProbeAction();

    expect(snap.daemonDown).toBe(true);
    expect(snap.error).toMatch(/Timed out probing local topology/);
  });

  it('returns daemonDown:false with live data when the daemon answers', async () => {
    mockDetailed.mockResolvedValue({
      kind: 'ok',
      data: {
        timestamp: '2026-11-28T00:00:00.000Z',
        localHostId: 'axonwall-local',
        nics: [{ hostId: 'axonwall-local', device: 'eth0', adminUp: true, carrierUp: true }],
        tunnels: [],
        transceivers: [],
        vms: [],
        containers: [],
      },
    });

    const snap = await getLocalTopologyProbeAction();

    expect(snap.daemonDown).toBe(false);
    expect(snap.error).toBeUndefined();
    expect(snap.nics).toHaveLength(1);
    expect(snap.nics[0].device).toBe('eth0');
  });
});
