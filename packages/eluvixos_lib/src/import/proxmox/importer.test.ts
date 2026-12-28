import { describe, expect, it } from 'vitest';
import { importProxmoxConfig } from './index.js';

const SAMPLE_PROXMOX_BUNDLE = `
# === /etc/pve/storage.cfg ===
zfspool: local-zfs
  pool tank
  content images,rootdir

# === /etc/network/interfaces ===
auto vmbr0
iface vmbr0 inet static
  address 10.10.0.1/24
  bridge-ports eno1
  bridge-vlan-aware yes

# === /etc/pve/qemu-server/100.conf ===
name: edge-fw-100
cores: 4
sockets: 2
memory: 8192
bios: ovmf
cpu: host
ostype: l26
agent: 1
onboot: 1
net0: virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=20,firewall=1
net1: e1000=BC:24:11:AA:BB:CD,bridge=vmbr0
ide2: local:iso/debian-13.iso,media=cdrom
scsi0: local-zfs:vm-100-disk-0,size=64G
virtio1: tank:vm-100-disk-1,size=1T

# === /etc/pve/qemu-server/101.conf ===
name: legacy-app-101
cores: 2
memory: 4096
bios: seabios
net0: virtio=BC:24:11:11:22:33,bridge=vmbr0
sata0: local-zfs:vm-101-disk-0,size=32.5G

# === /etc/pve/lxc/200.conf ===
hostname: dns-cache-200
cores: 2
memory: 1024
swap: 512
unprivileged: 1
onboot: 1
rootfs: local-zfs:subvol-200-disk-0,size=16G
net0: name=eth0,bridge=vmbr0,hwaddr=BC:24:11:44:55:66,ip=10.10.0.200/24,gw=10.10.0.1,tag=10

# === /etc/pve/firewall/100.fw ===
[RULES]
IN ACCEPT -p tcp -dport 443
IN DROP -p tcp -dport 23
`;

describe('importProxmoxConfig', () => {
  it('parses QEMU (ovmf/seabios), LXC, bridges, ZFS disks, and firewall rules', () => {
    const report = importProxmoxConfig(SAMPLE_PROXMOX_BUNDLE);
    expect(report.state.virt).toBeDefined();

    const vms = report.state.virt?.vms ?? [];
    expect(vms.length).toBe(2);

    const vm100 = vms.find((v) => v.vmid === 100);
    expect(vm100).toBeDefined();
    expect(vm100?.name).toBe('edge-fw-100');
    expect(vm100?.cores).toBe(4);
    expect(vm100?.memoryMb).toBe(8192);
    expect(vm100?.disks.some((d) => d.sizeGb === 64)).toBe(true);
    expect(vm100?.disks.some((d) => d.sizeGb === 1024)).toBe(true);
    expect(vm100?.nics[0]?.bridge).toBe('vmbr0');
    expect(vm100?.nics[0]?.vlanTag).toBe(20);

    const vm101 = vms.find((v) => v.vmid === 101);
    expect(vm101).toBeDefined();
    expect(vm101?.name).toBe('legacy-app-101');
    expect(vm101?.disks.some((d) => d.sizeGb >= 32)).toBe(true);

    const cts = report.state.virt?.containers ?? [];
    expect(cts.length).toBe(1);
    expect(cts[0]?.ctid).toBe(200);
    expect(cts[0]?.hostname).toBe('dns-cache-200');
    expect(cts[0]?.unprivileged).toBe(true);

    const pools = report.state.nas?.pools ?? [];
    expect(pools.some((p) => p.name === 'tank')).toBe(true);
  });

  it('auto-infers unheadered single VM config', () => {
    const report = importProxmoxConfig(`
name: standalone-vm
cores: 2
memory: 2048
bios: ovmf
scsi0: local-zfs:vm-100-disk-0,size=40G
net0: virtio=BC:24:11:AA:00:01,bridge=vmbr0
`);
    expect(report.state.virt?.vms.length).toBe(1);
    expect(report.state.virt?.vms[0]?.name).toBe('standalone-vm');
  });

  it('auto-infers unheadered single LXC config', () => {
    const report = importProxmoxConfig(`
hostname: standalone-ct
cores: 1
memory: 512
rootfs: local-zfs:subvol-100-disk-0,size=8G
net0: name=eth0,bridge=vmbr0,ip=dhcp
`);
    expect(report.state.virt?.containers.length).toBe(1);
    expect(report.state.virt?.containers[0]?.hostname).toBe('standalone-ct');
  });
});
