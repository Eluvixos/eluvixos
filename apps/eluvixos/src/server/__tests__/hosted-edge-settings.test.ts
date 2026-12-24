import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DesiredStateSchema,
  HostedEdgeConfigSchema,
  type DesiredState,
} from '@eluvixos/lib/schemas';
import type { UserSession } from '@eluvixos/lib/rbac';

const hoisted = vi.hoisted(() => {
  const mockSession: { current: UserSession } = {
    current: {
      userId: 'admin-1',
      username: 'admin',
      displayName: 'Admin',
      roles: ['admin'],
      privileges: ['*'],
      passwordChangeRequired: false,
      source: 'local_admin',
      exp: Math.floor(Date.now() / 1000) + 3600,
    },
  };
  const mockState: { current: DesiredState | null } = { current: null };
  const mockFingerprint = { current: 'fp-edge-1' };
  const mockCallAgentApi = vi.fn(async (..._args: unknown[]): Promise<any> => null);
  const mockCallAgentApiResponse = vi.fn(async (..._args: unknown[]): Promise<any> => ({
    success: true,
    message: 'ok',
  }));
  const mockApplyDesiredState = vi.fn(async (nextState: DesiredState) => {
    mockState.current = nextState;
    return { success: true, message: 'applied' };
  });

  return {
    mockSession,
    mockState,
    mockFingerprint,
    mockCallAgentApi,
    mockCallAgentApiResponse,
    mockApplyDesiredState,
  };
});

vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({ get: () => undefined, set: vi.fn(), delete: vi.fn() })),
  headers: vi.fn(async () => new Headers()),
}));

vi.mock('../auth', () => ({
  getSession: vi.fn(async () => hoisted.mockSession.current),
}));

vi.mock('../agent', () => ({
  getCurrentDesiredState: vi.fn(async () => hoisted.mockState.current),
  getDesiredStateFingerprint: vi.fn(async () => ({ fingerprint: hoisted.mockFingerprint.current })),
  applyDesiredState: (...args: unknown[]) =>
    hoisted.mockApplyDesiredState(args[0] as DesiredState),
}));

vi.mock('../agent-client', () => ({
  callAgentApi: (...args: unknown[]) => hoisted.mockCallAgentApi(...args),
  callAgentApiResponse: (...args: unknown[]) => hoisted.mockCallAgentApiResponse(...args),
}));

const edgeMod = await import('../hosted-edge');

describe('Hosted Edge settings server actions', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    hoisted.mockFingerprint.current = 'fp-edge-1';
    hoisted.mockState.current = DesiredStateSchema.parse({
      plugins: [
        { id: 'core-virt', enabled: true },
        { id: 'libvirt', enabled: true },
      ],
      hostedEdge: {
        enabled: true,
        runtime: 'libvirt',
        hostname: 'zeus',
        ukiSlot: 'A',
        vcpus: 1,
        memoryMiB: 1024,
        ztpToken: 'super-secret-ztp-token',
        wan: {
          hostDevice: 'enp2s0',
          bridgeName: 'br-wan',
          macAddress: '60:be:b4:08:9c:34',
        },
        lan: {
          bridgeName: 'br-lan',
          edgeAddress: '10.11.5.1/24',
          hostAddress: '10.11.5.2/24',
        },
      },
    });
  });

  it('getHostedEdgeSettingsAction redacts ztpToken and returns live VM 100 status', async () => {
    hoisted.mockCallAgentApi.mockResolvedValue({
      vms: [
        {
          vmid: 100,
          name: 'axonwall-edge-ngfw',
          runtime: 'libvirt',
          status: 'running',
          pid: 146319,
          cores: 1,
          memoryMb: 1024,
          uptimeSeconds: 120,
          qmpSocket: '',
          vncSocket: '/run/libvirt/qemu/axonwall-vm-100.vnc.sock',
          serialSocket: '/run/libvirt/qemu/axonwall-vm-100.serial.sock',
          agentRunning: false,
        },
      ],
    });

    const payload = await edgeMod.getHostedEdgeSettingsAction();
    expect(payload.hasZtpToken).toBe(true);
    expect(payload.config.ztpToken).toBeUndefined();
    expect(payload.config.hostname).toBe('zeus');
    expect(payload.config.runtime).toBe('libvirt');
    expect(payload.libvirtPluginEnabled).toBe(true);
    expect(payload.live?.pid).toBe(146319);
    expect(payload.fingerprint).toBe('fp-edge-1');
  });

  it('saveHostedEdgeSettingsAction preserves existing ztpToken when blank and applies updated sizing', async () => {
    hoisted.mockCallAgentApi.mockResolvedValue({
      vms: [{ vmid: 100, status: 'running' }],
    });

    const nextCfg = HostedEdgeConfigSchema.parse({
      ...hoisted.mockState.current!.hostedEdge,
      vcpus: 2,
      memoryMiB: 2048,
      ztpToken: undefined,
    });

    const res = await edgeMod.saveHostedEdgeSettingsAction(nextCfg, {
      expectedFingerprint: 'fp-edge-1',
    });

    expect(res.success).toBe(true);
    expect(res.restartRequired).toBe(true);
    expect(hoisted.mockApplyDesiredState).toHaveBeenCalledTimes(1);
    const applied = hoisted.mockApplyDesiredState.mock.calls[0][0] as DesiredState;
    expect(applied.hostedEdge?.vcpus).toBe(2);
    expect(applied.hostedEdge?.memoryMiB).toBe(2048);
    expect(applied.hostedEdge?.ztpToken).toBe('super-secret-ztp-token');
  });

  it('saveHostedEdgeSettingsAction blocks libvirt runtime when libvirt plugin is disabled', async () => {
    hoisted.mockState.current = DesiredStateSchema.parse({
      plugins: [{ id: 'core-virt', enabled: true }],
      hostedEdge: { enabled: true, runtime: 'native' },
    });

    const res = await edgeMod.saveHostedEdgeSettingsAction(
      HostedEdgeConfigSchema.parse({ enabled: true, runtime: 'libvirt' }),
      { expectedFingerprint: 'fp-edge-1' }
    );

    expect(res.success).toBe(false);
    expect(res.message).toMatch(/libvirt/i);
    expect(hoisted.mockApplyDesiredState).not.toHaveBeenCalled();
  });

  it('migrateHostedEdgeRuntimeAction calls /v1/virt/migrate-runtime for VM 100 and persists runtime', async () => {
    hoisted.mockCallAgentApiResponse.mockResolvedValue({
      success: true,
      restarted: true,
      message: 'Migrated VM 100 runtime from libvirt to native.',
    });

    const res = await edgeMod.migrateHostedEdgeRuntimeAction('native', {
      expectedFingerprint: 'fp-edge-1',
    });

    expect(res.success).toBe(true);
    expect(hoisted.mockCallAgentApiResponse).toHaveBeenCalledWith(
      '/v1/virt/migrate-runtime',
      'POST',
      { vmid: 100, targetRuntime: 'native', restart: true },
      60_000
    );
    const applied = hoisted.mockApplyDesiredState.mock.calls[0][0] as DesiredState;
    expect(applied.hostedEdge?.runtime).toBe('native');
  });

  it('restartHostedEdgeAction stops and starts VM 100', async () => {
    const res = await edgeMod.restartHostedEdgeAction();
    expect(res.success).toBe(true);
    expect(hoisted.mockCallAgentApiResponse).toHaveBeenNthCalledWith(
      1,
      '/v1/virt/vms',
      'POST',
      { action: 'stop', vmid: 100, force: false },
      45_000
    );
    expect(hoisted.mockCallAgentApiResponse).toHaveBeenNthCalledWith(
      2,
      '/v1/virt/vms',
      'POST',
      { action: 'start', vmid: 100 },
      45_000
    );
  });
});
