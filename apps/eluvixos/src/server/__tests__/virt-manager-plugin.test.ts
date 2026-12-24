import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DesiredStateSchema,
  VirtualMachineSchema,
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
  const mockState: { current: DesiredState | null } = {
    current: null,
  };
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
    mockCallAgentApi,
    mockCallAgentApiResponse,
    mockApplyDesiredState,
  };
});

vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({ get: () => undefined, set: vi.fn(), delete: vi.fn() })),
  headers: vi.fn(async () => new Headers()),
}));

vi.mock('next/navigation', () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`NEXT_REDIRECT:${url}`);
  }),
}));

vi.mock('../auth', () => ({
  getSession: vi.fn(async () => hoisted.mockSession.current),
}));

vi.mock('../desired-state-internal', () => ({
  getDesiredStateInternal: vi.fn(async () => hoisted.mockState.current),
}));

vi.mock('../agent', () => ({
  getCurrentDesiredState: vi.fn(async () => hoisted.mockState.current),
  applyDesiredState: (...args: unknown[]) =>
    hoisted.mockApplyDesiredState(args[0] as DesiredState),
}));

vi.mock('../agent-client', () => ({
  callAgentApi: (...args: unknown[]) => hoisted.mockCallAgentApi(...args),
  callAgentApiResponse: (...args: unknown[]) => hoisted.mockCallAgentApiResponse(...args),
}));

const virtMod = await import('../virt');

function makeSampleVm(overrides: Record<string, unknown> = {}) {
  const base = {
    vmid: 201,
    name: 'lab-vm',
    osType: 'linux',
    cores: 2,
    sockets: 1,
    memoryMb: 2048,
    bios: 'ovmf',
    disks: [
      {
        id: 'virtio0',
        name: 'disk0',
        bus: 'virtio',
        pool: 'tank',
        sizeGb: 32,
      },
    ],
    nics: [
      {
        id: 'net0',
        mac: '52:54:00:12:34:56',
        model: 'virtio',
        bridge: 'br-lan',
        firewall: true,
      },
    ],
  };
  return VirtualMachineSchema.parse({
    ...base,
    ...overrides,
  });
}

describe('virt-manager plugin server actions', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    hoisted.mockState.current = DesiredStateSchema.parse({
      plugins: [
        { id: 'core-virt', enabled: true },
        { id: 'virt-manager', enabled: true },
      ],
      virt: {
        enabled: true,
        vms: [makeSampleVm()],
      },
    });
  });

  it('rejects getVmDetailAction and updateVmAction when virt-manager plugin is disabled', async () => {
    hoisted.mockState.current = DesiredStateSchema.parse({
      plugins: [{ id: 'core-virt', enabled: true }],
      virt: { enabled: true, vms: [makeSampleVm()] },
    });

    await expect(virtMod.getVmDetailAction(201)).rejects.toThrow(/virt-manager/i);
    await expect(virtMod.updateVmAction(makeSampleVm())).rejects.toThrow(/virt-manager/i);
  });

  it('updateVmAction rejects unknown vmid', async () => {
    await expect(
      virtMod.updateVmAction(makeSampleVm({ vmid: 999, name: 'missing-vm' }))
    ).rejects.toThrow(/999|does not exist/i);
    expect(hoisted.mockApplyDesiredState).not.toHaveBeenCalled();
  });

  it('updateVmAction rejects Hosted Edge VM 100', async () => {
    hoisted.mockState.current = DesiredStateSchema.parse({
      plugins: [
        { id: 'core-virt', enabled: true },
        { id: 'virt-manager', enabled: true },
      ],
      virt: {
        enabled: true,
        vms: [],
      },
      hostedEdge: { enabled: true },
    });

    await expect(
      virtMod.updateVmAction(
        makeSampleVm({ vmid: 100, name: 'axonwall-edge-ngfw', cores: 4 })
      )
    ).rejects.toThrow(/Hosted Edge|100/i);
    expect(hoisted.mockApplyDesiredState).not.toHaveBeenCalled();
  });

  it('updateVmAction updates existing VM cores/memoryMb and registers spec with daemon', async () => {
    hoisted.mockCallAgentApi.mockResolvedValue({
      vms: [{ vmid: 201, name: 'lab-vm', status: 'running', pid: 1234, cpuPct: 2.1, memUsedMb: 512, uptimeSeconds: 90 }],
    });

    const updatedVm = makeSampleVm({ cores: 4, memoryMb: 4096 });
    const res = await virtMod.updateVmAction(updatedVm);

    expect(res.success).toBe(true);
    expect(res.restartRequired).toBe(true);
    expect(hoisted.mockApplyDesiredState).toHaveBeenCalledTimes(1);
    const applied = hoisted.mockApplyDesiredState.mock.calls[0][0] as DesiredState;
    const saved = applied.virt?.vms.find((v) => v.vmid === 201);
    expect(saved?.cores).toBe(4);
    expect(saved?.memoryMb).toBe(4096);
    expect(hoisted.mockCallAgentApiResponse).toHaveBeenCalledWith(
      '/v1/virt/vms',
      'POST',
      expect.objectContaining({
        action: 'register',
        spec: expect.objectContaining({ vmid: 201 }),
      })
    );
  });

  it('getVmListAction appends live-only VMs such as Hosted Edge VM 100', async () => {
    hoisted.mockCallAgentApi.mockResolvedValue({
      vms: [
        { vmid: 100, name: 'axonwall-edge-ngfw', status: 'running', pid: 900, cpuPct: 1.5, memUsedMb: 1024, uptimeSeconds: 500 },
        { vmid: 201, name: 'lab-vm', status: 'stopped', pid: 0, cpuPct: 0, memUsedMb: 0, uptimeSeconds: 0 },
      ],
    });

    const list = await virtMod.getVmListAction();
    expect(list.map((v) => v.vmid)).toEqual([201, 100]);
    expect(list.find((v) => v.vmid === 100)?.name).toBe('axonwall-edge-ngfw');
    expect(list.find((v) => v.vmid === 100)?.status).toBe('running');
  });

  it('exportVmLibvirtXmlAction accepts daemonResp.libvirtXml fallback', async () => {
    hoisted.mockCallAgentApi.mockResolvedValue({
      success: true,
      libvirtXml: "<domain type='kvm'><name>axonwall-edge-ngfw</name></domain>",
    });

    const res = await virtMod.exportVmLibvirtXmlAction(100);
    expect(res).toEqual({
      success: true,
      xml: "<domain type='kvm'><name>axonwall-edge-ngfw</name></domain>",
    });
  });

  it('getVmDetailAction marks live-only Hosted Edge VM 100 as readOnly', async () => {
    hoisted.mockCallAgentApi.mockResolvedValue({
      vms: [
        { vmid: 100, name: 'axonwall-edge-ngfw', status: 'running', pid: 900, cpuPct: 1.5, memUsedMb: 1024, uptimeSeconds: 500 },
      ],
    });

    const detail = await virtMod.getVmDetailAction(100);
    expect(detail.vm).toBeNull();
    expect(detail.managedBy).toBe('hostedEdge');
    expect(detail.readOnly).toBe(true);
    expect(detail.live?.vmid).toBe(100);
    expect(detail.live?.status).toBe('running');
  });

  it('migrateVmRuntimeAction refuses VM 100 and unsupported features, migrates eligible VM', async () => {
    hoisted.mockState.current = DesiredStateSchema.parse({
      plugins: [
        { id: 'core-virt', enabled: true },
        { id: 'virt-manager', enabled: true },
        { id: 'libvirt', enabled: true },
      ],
      virt: {
        enabled: true,
        vms: [
          makeSampleVm({ vmid: 201, name: 'lab-vm', runtime: 'native' }),
          makeSampleVm({
            vmid: 202,
            name: 'vfs-vm',
            runtime: 'native',
            virtioFsShares: [{ tag: 's0', hostPath: '/mnt/tank/s0' }],
          }),
        ],
      },
    });

    const edgeRes = await virtMod.migrateVmRuntimeAction(100, 'libvirt');
    expect(edgeRes.success).toBe(false);
    expect(edgeRes.message).toMatch(/Hosted Edge|100/i);

    const blockedRes = await virtMod.migrateVmRuntimeAction(202, 'libvirt');
    expect(blockedRes.success).toBe(false);
    expect(blockedRes.message).toMatch(/virtiofs/i);

    hoisted.mockCallAgentApiResponse.mockResolvedValue({
      success: true,
      nvramCopied: true,
      restarted: false,
      message: 'Migrated VM 201 runtime from native to libvirt.',
    });

    const okRes = await virtMod.migrateVmRuntimeAction(201, 'libvirt');
    expect(okRes.success).toBe(true);
    expect(okRes.nvramCopied).toBe(true);
    expect(hoisted.mockCallAgentApiResponse).toHaveBeenCalledWith(
      '/v1/virt/migrate-runtime',
      'POST',
      expect.objectContaining({ vmid: 201, targetRuntime: 'libvirt' }),
      60_000
    );
    const applied = hoisted.mockApplyDesiredState.mock.calls.at(-1)?.[0] as DesiredState;
    expect(applied.virt?.vms.find((v) => v.vmid === 201)?.runtime).toBe('libvirt');
  });
});
