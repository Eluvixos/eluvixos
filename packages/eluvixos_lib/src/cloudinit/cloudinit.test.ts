import { describe, it, expect } from 'vitest';
import { DesiredStateSchema } from '../schemas/index.js';
import {
  parseStorageFromLsblk,
  buildCloudInitFromSystem,
  exportCloudInitYaml,
  parseCloudInitYaml,
  parseCloudInitNetworkConfig,
  generateCloudInitMetaData,
  buildNoCloudIso,
  cloudInitStorageToInstallerChoices,
  formatInstallerChoicesEnv,
  formatInstallerSecretFiles,
  applyCloudInitStarterPacks,
  inferCloudInitPackages,
  CloudInitStorageSchema,
  REDACTED_KEY32_PLACEHOLDER,
  REDACTED_SECRET_PLACEHOLDER,
} from './index.js';

describe('Cloud-Init Exporter & System Replicator', () => {
  const sampleLsblk = {
    blockdevices: [
      {
        name: 'sda',
        size: 68719476736, // 64 GB
        type: 'disk',
        fstype: null,
        label: null,
        mountpoint: null,
        children: [
          {
            name: 'sda1',
            size: 536870912, // 512 MB
            type: 'part',
            fstype: 'vfat',
            label: 'EFI',
            mountpoint: '/boot/efi',
          },
          {
            name: 'sda2',
            size: 17179869184, // 16 GB
            type: 'part',
            fstype: 'ext4',
            label: 'axon_root_a',
            mountpoint: null,
          },
          {
            name: 'sda3',
            size: 17179869184, // 16 GB
            type: 'part',
            fstype: 'ext4',
            label: 'axon_root_b',
            mountpoint: '/',
          },
          {
            name: 'sda4',
            size: 2147483648, // 2 GB
            type: 'part',
            fstype: 'swap',
            label: null,
            mountpoint: '[SWAP]',
          },
          {
            name: 'sda5',
            size: 31675383808, // ~29.5 GB
            type: 'part',
            fstype: 'ext4',
            label: 'axon_data',
            mountpoint: '/var/lib/eluvixos',
          },
        ],
      },
      {
        name: 'zram0',
        size: 1073741824,
        type: 'disk',
        fstype: 'swap',
        label: null,
        mountpoint: '[SWAP]',
      },
    ],
  };

  it('introspects A/B dual-root partition layout from lsblk JSON', () => {
    const storage = parseStorageFromLsblk(sampleLsblk);
    expect(storage.layout_mode).toBe('standard_ab');
    expect(storage.target_disks).toEqual(['/dev/sda']);
    expect(storage.partitions.efi_size_mb).toBe(512);
    expect(storage.partitions.slot_a).toEqual({ size_gb: 16, filesystem: 'ext4' });
    expect(storage.partitions.slot_b).toEqual({ size_gb: 16, filesystem: 'ext4' });
    expect(storage.partitions.swap).toEqual({ size_gb: 2, zram_enabled: true });
    expect(storage.partitions.data.allocate_remaining).toBe(true);

    const choices = cloudInitStorageToInstallerChoices(storage);
    expect(choices.STANDBY_ENABLED).toBe(true);
    expect(choices.ROOT_GB).toBe(16);
    expect(choices.ZRAM_ENABLED).toBe(true);
  });

  it('builds a valid #cloud-config YAML with redacted secrets and round-trips through parseCloudInitYaml', () => {
    const desiredState = DesiredStateSchema.parse({
      system: {
        hostname: 'edge-fw-01',
        domain: 'corp.axonwall.io',
        timezone: 'America/Chicago',
      },
      interfaces: [
        {
          name: 'wan',
          device: 'eth0',
          type: 'static',
          ipv4Address: '203.0.113.10/24',
          ipv4Gateway: '203.0.113.1',
        },
        {
          name: 'lan',
          device: 'eth1',
          type: 'static',
          ipv4Address: '10.80.0.1/24',
        },
      ],
      frr: {
        enabled: true,
        bgp: {
          enabled: true,
          asNumber: 65001,
          routerId: '10.80.0.1',
          neighbors: [
            {
              peerIp: '203.0.113.1',
              remoteAs: 65000,
              password: 'super-secret-bgp-md5-password',
            },
          ],
        },
      },
      wireguard: {
        enabled: true,
        listenPort: 51820,
        privateKey: 'LIVE_WG_PRIVATE_KEY_SECRET_32_CHARS_LONG_1234',
        address: '10.99.0.1/24',
      },
    });

    const storage = parseStorageFromLsblk(sampleLsblk);
    const yamlText = exportCloudInitYaml(
      {
        desiredState,
        hostname: 'edge-fw-01',
        timezone: 'America/Chicago',
        storage,
        adminUsername: 'admin',
        adminPassword: 'real-admin-password',
        ztp: {
          enabled: true,
          controllerUrl: 'https://ctrl.corp.axonwall.io:2966',
          enrollmentToken: 'real-ztp-token',
        },
        osUsers: [
          {
            name: 'thoth',
            gecos: 'Thoth Admin',
            sudo: 'ALL=(ALL) NOPASSWD:ALL',
            shell: '/usr/bin/zsh',
            sshAuthorizedKeys: [
              'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl thoth@workstation',
              '# comment line that should be filtered out',
            ],
          },
        ],
      },
      {
        redactSecrets: true,
        templateMode: false,
      }
    );

    expect(yamlText.startsWith('#cloud-config\n')).toBe(true);
    expect(yamlText).not.toContain('super-secret-bgp-md5-password');
    expect(yamlText).not.toContain('LIVE_WG_PRIVATE_KEY_SECRET_32_CHARS_LONG_1234');
    expect(yamlText).not.toContain('real-admin-password');
    expect(yamlText).not.toContain('real-ztp-token');

    // Audit H-05: this round-trips a *redacted export for display*, so the
    // placeholder-credential rejection is explicitly opted out here. Any
    // deploy/apply path parses with the default strict mode and refuses
    // these placeholders.
    const parsed = parseCloudInitYaml(yamlText, { rejectPlaceholderCredentials: false });
    expect(parsed.hostname).toBe('edge-fw-01');
    expect(parsed.packages).toContain('frr');
    expect(parsed.packages).toContain('wireguard-tools');
    expect(parsed.users?.length).toBe(1);
    expect(parsed.users?.[0]?.name).toBe('thoth');
    expect(parsed.users?.[0]?.ssh_authorized_keys.length).toBe(1);
    expect(parsed.axonwall?.auth?.admin_password).toBe(REDACTED_SECRET_PLACEHOLDER);
    expect(parsed.axonwall?.desired_state?.wireguard?.privateKey).toBe(REDACTED_KEY32_PLACEHOLDER);
    expect(parsed.axonwall?.desired_state?.frr?.bgp?.neighbors?.[0]?.password).toBe(
      REDACTED_SECRET_PLACEHOLDER
    );
  });

  it('supports templateMode by appending -clone and converting static WAN interfaces to DHCP', () => {
    const desiredState = DesiredStateSchema.parse({
      system: {
        hostname: 'hq-fw-01',
        domain: 'axonwall.local',
      },
      interfaces: [
        {
          name: 'wan',
          device: 'eth0',
          type: 'static',
          ipv4Address: '198.51.100.42/24',
          ipv4Gateway: '198.51.100.1',
          macAddress: '52:54:00:12:34:56',
        },
        {
          name: 'lan',
          device: 'eth1',
          type: 'static',
          ipv4Address: '192.168.1.1/24',
        },
      ],
    });

    const config = buildCloudInitFromSystem(
      { desiredState, hostname: 'hq-fw-01' },
      { redactSecrets: true, templateMode: true }
    );

    expect(config.hostname).toBe('hq-fw-01-clone');
    expect(config.axonwall?.desired_state?.system?.hostname).toBe('hq-fw-01-clone');
    const wan = config.axonwall?.desired_state?.interfaces?.find((i) => i.name === 'wan');
    const lan = config.axonwall?.desired_state?.interfaces?.find((i) => i.name === 'lan');
    expect(wan?.type).toBe('dhcp');
    expect(wan?.ipv4Address).toBeUndefined();
    expect(wan?.macAddress).toBeUndefined();
    expect(lan?.ipv4Address).toBe('192.168.1.1/24');
  });

  it('generates a valid ISO9660 + Rock Ridge NoCloud cidata.iso image', () => {
    const userData = '#cloud-config\nhostname: axonwall-clone\n';
    const metaData = generateCloudInitMetaData('i-axonwall-01', 'axonwall-clone');
    const isoBytes = buildNoCloudIso(userData, metaData);

    expect(isoBytes.byteLength).toBeGreaterThanOrEqual(180 * 2048);
    // Check Primary Volume Descriptor at sector 16 (offset 32768)
    const pvdOffset = 16 * 2048;
    expect(isoBytes[pvdOffset]).toBe(0x01);
    const cd001 = new TextDecoder().decode(isoBytes.subarray(pvdOffset + 1, pvdOffset + 6));
    expect(cd001).toBe('CD001');
    const volId = new TextDecoder()
      .decode(isoBytes.subarray(pvdOffset + 40, pvdOffset + 72))
      .trim();
    expect(volId).toBe('cidata');

    // Verify embedded payload and Rock Ridge RRIP_1991A ER extension record exist
    const fullText = new TextDecoder().decode(isoBytes);
    expect(fullText).toContain('RRIP_1991A');
    expect(fullText).toContain('#cloud-config\nhostname: axonwall-clone');
    expect(fullText).toContain('instance-id: i-axonwall-01');
  });

  it('parses Proxmox VE and KVM Cloud-Init user-data formats cleanly', () => {
    const proxmoxUserData = `#cloud-config
hostname: pve-axonwall
manage_etc_hosts: true
fqdn: pve-axonwall.local
user: admin
password: $6$rounds=4096$saltsalt$hashedpassword
chpasswd:
  expire: false
users:
  - default
ssh_authorized_keys:
  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@pve
package_upgrade: true
`;
    const parsed = parseCloudInitYaml(proxmoxUserData);
    expect(parsed.hostname).toBe('pve-axonwall');
    expect(parsed.user).toBe('admin');
    expect(parsed.password).toContain('$6$');
    expect(parsed.ssh_authorized_keys?.length).toBe(1);
    expect(parsed.users).toEqual([]);
  });

  it('parses Cloud-Init network-config v1 (Proxmox) and v2 (Netplan)', () => {
    const v1Yaml = `version: 1
config:
  - type: physical
    name: eth0
    subnets:
      - type: static
        address: '10.10.20.5'
        netmask: '255.255.255.0'
        gateway: '10.10.20.1'
  - type: physical
    name: eth1
    subnets:
      - type: dhcp4
  - type: nameserver
    address:
      - '1.1.1.1'
      - '9.9.9.9'
    search:
      - 'lab.internal'
`;
    const net1 = parseCloudInitNetworkConfig(v1Yaml, ['ens18', 'ens19']);
    expect(net1).not.toBeNull();
    expect(net1?.interfaces).toHaveLength(2);
    expect(net1?.interfaces[0]).toMatchObject({
      name: 'wan',
      role: 'wan',
      device: 'ens18',
      type: 'static',
      ipv4Address: '10.10.20.5/24',
      ipv4Gateway: '10.10.20.1',
    });
    expect(net1?.interfaces[1]).toMatchObject({
      name: 'lan',
      role: 'lan',
      device: 'ens19',
      type: 'dhcp',
    });
    expect(net1?.dnsServers).toEqual(['1.1.1.1', '9.9.9.9']);
    expect(net1?.searchDomain).toBe('lab.internal');

    const v2Yaml = `version: 2
ethernets:
  eth0:
    dhcp4: false
    addresses: [192.168.50.10/24]
    gateway4: 192.168.50.1
    nameservers:
      addresses: [8.8.8.8]
      search: [axonwall.lan]
`;
    const net2 = parseCloudInitNetworkConfig(v2Yaml, ['enp1s0']);
    expect(net2).not.toBeNull();
    expect(net2?.interfaces[0]).toMatchObject({
      name: 'wan',
      device: 'enp1s0',
      type: 'static',
      ipv4Address: '192.168.50.10/24',
      ipv4Gateway: '192.168.50.1',
    });
    expect(net2?.dnsServers).toEqual(['8.8.8.8']);
    expect(net2?.searchDomain).toBe('axonwall.lan');
  });

  it('parses edition: k3s-storage and k3s_storage bootstrap options and formats shell-escaped installer choices', () => {
    const yamlText = `#cloud-config
hostname: k3s-zfs-node-01
axonwall:
  edition: k3s-storage
  k3s_storage:
    role: agent
    server_url: https://10.10.20.5:6443
    join_token: "K10secret'token::server:abcdef"
    datastore: sqlite
    zfs_arc_max_mb: 8192
  storage:
    layout_mode: single_root
    target_disks:
      - /dev/nvme0n1
    zfs:
      enabled: true
      pool_name: tank
      allocate_system_disk_remainder: true
      extra_disks:
        - /dev/nvme1n1
      topology: mirror
`;
    const parsed = parseCloudInitYaml(yamlText);
    expect(parsed.axonwall?.edition).toBe('k3s-storage');
    expect(parsed.axonwall?.k3s_storage).toEqual({
      role: 'agent',
      server_url: 'https://10.10.20.5:6443',
      join_token: "K10secret'token::server:abcdef",
      datastore: 'sqlite',
      zfs_arc_max_mb: 8192,
    });

    const storage = parsed.axonwall!.storage ?? CloudInitStorageSchema.parse({});
    const choices = cloudInitStorageToInstallerChoices(storage, parsed.axonwall);
    expect(choices.INSTALL_EDITION).toBe('k3s-storage');
    expect(choices.K3S_ROLE).toBe('agent');
    expect(choices.K3S_SERVER_URL).toBe('https://10.10.20.5:6443');
    expect(choices.K3S_JOIN_TOKEN).toBe("K10secret'token::server:abcdef");
    expect(choices.ZFS_ARC_MAX_MB).toBe(8192);
    expect(choices.ZFS_ALLOC_MODE).toBe('remainder');

    const envStr = formatInstallerChoicesEnv(choices);
    expect(envStr).toContain("INSTALL_EDITION='k3s-storage'");
    expect(envStr).toContain("INSTALL_MODE='rolling'");
    expect(envStr).toContain("PARTITION_MODE='rolling'");
    expect(envStr).toContain('STANDBY_ENABLED=0');
    expect(envStr).toContain("K3S_ROLE='agent'");
    expect(envStr).toContain("K3S_SERVER_URL='https://10.10.20.5:6443'");
    expect(envStr).not.toContain('K3S_JOIN_TOKEN=');
    expect(envStr).not.toContain('LUKS_PASSPHRASE=');
    expect(envStr).toContain('ZFS_ARC_MAX_MB=8192');
    const secrets = formatInstallerSecretFiles(choices);
    expect(secrets.k3sJoinToken).toBe("K10secret'token::server:abcdef");
  });

  it('rejects k3s_storage.join_token containing newlines or null bytes', () => {
    const badNewlineYaml = `#cloud-config
axonwall:
  edition: k3s-storage
  k3s_storage:
    role: agent
    server_url: https://10.0.0.1:6443
    join_token: "K10bad\\ntoken"
`;
    expect(() => parseCloudInitYaml(badNewlineYaml)).toThrow(/Token cannot contain newlines or null bytes/);

    const badNullYaml = {
      axonwall: {
        edition: 'k3s-storage',
        k3s_storage: {
          join_token: 'K10bad\0token',
        },
      },
    };
    expect(() => parseCloudInitYaml(JSON.stringify(badNullYaml))).toThrow(/Token cannot contain newlines or null bytes/);
  });

  it('parses edition: minimal and formats INSTALL_EDITION=minimal', () => {
    const yamlText = `#cloud-config
hostname: minimal-gw-01
axonwall:
  edition: minimal
  storage:
    layout_mode: standard_ab
    target_disks:
      - /dev/sda
`;
    const parsed = parseCloudInitYaml(yamlText);
    expect(parsed.axonwall?.edition).toBe('minimal');

    const storage = parsed.axonwall!.storage ?? CloudInitStorageSchema.parse({});
    const choices = cloudInitStorageToInstallerChoices(storage, parsed.axonwall);
    expect(choices.INSTALL_EDITION).toBe('minimal');

    const envStr = formatInstallerChoicesEnv(choices);
    expect(envStr).toContain("INSTALL_EDITION='minimal'");
    expect(envStr).toContain('STANDBY_ENABLED=1');
    expect(envStr).toContain("INSTALL_MODE='ab'");

    const exported = buildCloudInitFromSystem({
      desiredState: DesiredStateSchema.parse({}),
      edition: 'minimal',
      osUsers: [{ name: 'ops', sshAuthorizedKeys: [] }],
    });
    expect(exported.axonwall?.edition).toBe('minimal');
    expect(exported.users?.[0]?.shell).toBe('/bin/bash');

    const leanExported = buildCloudInitFromSystem({
      desiredState: DesiredStateSchema.parse({}),
      edition: 'axonwall',
      osUsers: [{ name: 'admin', sshAuthorizedKeys: [] }],
    });
    expect(leanExported.users?.[0]?.shell).toBe('/bin/bash');
  });

  it('parses starter_packs, formats INSTALL_STARTER_PACKS, and infers pack OS packages', () => {
    const yamlText = `#cloud-config
hostname: ngfw-ent-01
axonwall:
  edition: axonwall
  starter_packs:
    - enterprise-ngfw
    - operator-diagnostics
`;
    const parsed = parseCloudInitYaml(yamlText);
    expect(parsed.axonwall?.starter_packs).toEqual(['enterprise-ngfw', 'operator-diagnostics']);

    const choices = cloudInitStorageToInstallerChoices(
      CloudInitStorageSchema.parse({}),
      parsed.axonwall
    );
    expect(choices.INSTALL_STARTER_PACKS).toBe('enterprise-ngfw,operator-diagnostics');
    expect(formatInstallerChoicesEnv(choices)).toContain(
      "INSTALL_STARTER_PACKS='enterprise-ngfw,operator-diagnostics'"
    );

    const leanPkgs = inferCloudInitPackages(DesiredStateSchema.parse({ version: 1 }));
    expect(leanPkgs).not.toContain('suricata');
    expect(leanPkgs).not.toContain('slapd');

    const upgraded = applyCloudInitStarterPacks(
      DesiredStateSchema.parse({ version: 1 }),
      parsed.axonwall?.starter_packs
    );
    const entPkgs = inferCloudInitPackages(upgraded);
    expect(entPkgs).toContain('suricata');
    expect(entPkgs).toContain('frr');
    expect(entPkgs).toContain('slapd');
    expect(entPkgs).toContain('etckeeper');
    expect(entPkgs).toContain('zsh');
  });

  it('redacts k3s.externalDatastoreEndpoint and credentials in *Url fields while enforcing top-level validators and 0o100600 ISO mode', () => {
    const state = DesiredStateSchema.parse({
      k3s: {
        enabled: true,
        externalDatastoreEndpoint: 'postgres://k3s_user:pg-super-secret@10.0.0.50:5432/k3s',
        s3Endpoint: 'https://s3user:s3pass@minio.internal:9000/k3s?X-Amz-Security-Token=amz-tok',
      },
      ddns: {
        enabled: true,
        entries: [
          {
            provider: 'custom',
            hostname: 'gw.example.com',
            interface: 'wan',
            customUpdateUrl: 'https://dyn.example.com/update?token=ddns-secret-tok',
          },
          {
            provider: 'route53',
            hostname: 'edge.example.com',
            interface: 'wan',
            zone: 'Z1234567890ABC',
            apiToken: 'AKIDROUTE53TEST',
            apiSecret: 'route53-secret-key',
          },
        ],
      },
      netflow: {
        enabled: true,
        reporting: {
          enabled: true,
          webhookUrl: 'https://hooks.slack.com/services/T0001/B0002/slack-webhook-secret',
        },
      },
      threatHarvester: {
        enabled: true,
        webhookUrl: 'https://whuser:whpass@hooks.example.com/alert?api_key=alert-secret',
      },
      ha: {
        enabled: true,
        sqliteSync: {
          litestreamEndpoint: 'https://lsuser:lspass@s3.example.com/bucket?token=ls-tok',
        },
      },
    });

    const redactedYaml = exportCloudInitYaml({ desiredState: state }, { redactSecrets: true });
    for (const secret of [
      'pg-super-secret',
      'k3s_user',
      's3user',
      's3pass',
      'amz-tok',
      'ddns-secret-tok',
      'AKIDROUTE53TEST',
      'route53-secret-key',
      'slack-webhook-secret',
      'whuser',
      'whpass',
      'alert-secret',
      'lsuser',
      'lspass',
      'ls-tok',
    ]) {
      expect(redactedYaml).not.toContain(secret);
    }
    const parsedRedacted = parseCloudInitYaml(redactedYaml, { rejectPlaceholderCredentials: false });
    expect(parsedRedacted.axonwall?.desired_state?.k3s?.externalDatastoreEndpoint).toBe(
      REDACTED_SECRET_PLACEHOLDER,
    );

    // Embedded credentials in customUpdateUrl are rejected outright (fail-closed)
    expect(() =>
      DesiredStateSchema.parse({
        ddns: {
          enabled: true,
          entries: [
            {
              provider: 'custom',
              hostname: 'gw.example.com',
              interface: 'wan',
              customUpdateUrl: 'https://user:pass@dyn.example.com/update',
            },
          ],
        },
      }),
    ).toThrow();

    // Top-level FullCloudInitSchema enforces LINUX_USERNAME and OPENSSH_PUBKEY
    expect(() => parseCloudInitYaml('#cloud-config\nuser: "bad user;rm"\n')).toThrow();
    expect(() =>
      parseCloudInitYaml('#cloud-config\nssh_authorized_keys:\n  - "not-a-valid-ssh-key"\n'),
    ).toThrow();

    // Rock Ridge PX mode on user-data is 0o100600 (0x8180) and meta-data is 0o100644 (0x81a4)
    const isoBytes = buildNoCloudIso('#cloud-config\nhostname: mode-test\n', 'instance-id: i-1\n');
    const findPxModeAfter = (name: string): number | null => {
      const nameBytes = new TextEncoder().encode(name);
      for (let i = 0; i < isoBytes.length - nameBytes.length; i++) {
        let match = true;
        for (let j = 0; j < nameBytes.length; j++) {
          if (isoBytes[i + j] !== nameBytes[j]) {
            match = false;
            break;
          }
        }
        if (match) {
          // Search backwards up to 64 bytes inside this directory record for 'PX'
          for (let k = i - 4; k >= Math.max(0, i - 64); k--) {
            if (isoBytes[k] === 0x50 && isoBytes[k + 1] === 0x58 && isoBytes[k + 2] === 36) {
              return (
                (isoBytes[k + 4]! |
                  (isoBytes[k + 5]! << 8) |
                  (isoBytes[k + 6]! << 16) |
                  (isoBytes[k + 7]! << 24)) >>>
                0
              );
            }
          }
        }
      }
      return null;
    };
    expect(findPxModeAfter('user-data')).toBe(0o100600);
    expect(findPxModeAfter('meta-data')).toBe(0o100644);
  });

  it('parses k3s pairing fields under axonwall.k3s and axonwall.k3s_storage and keeps k3sPairCode out of world-readable env', () => {
    const sha = 'a'.repeat(64);
    const yamlText = `#cloud-config
hostname: k3s-worker-02
axonwall:
  edition: k3s-storage
  k3s_storage:
    role: agent
  k3s:
    pair_server: https://10.10.20.1:2966
    pair_code: "482-917"
    pair_tls_sha256: "${sha}"
`;
    const parsed = parseCloudInitYaml(yamlText);
    expect(parsed.axonwall?.k3s).toEqual({
      pair_server: 'https://10.10.20.1:2966',
      pair_code: '482-917',
      pair_tls_sha256: sha,
    });

    const choices = cloudInitStorageToInstallerChoices(
      CloudInitStorageSchema.parse({}),
      parsed.axonwall
    );
    expect(choices.K3S_ROLE).toBe('agent');
    expect(choices.K3S_PAIR_SERVER).toBe('https://10.10.20.1:2966');
    expect(choices.K3S_PAIR_CODE).toBe('482-917');
    expect(choices.K3S_PAIR_TLS_SHA256).toBe(sha);

    const envStr = formatInstallerChoicesEnv(choices);
    expect(envStr).toContain("K3S_PAIR_SERVER='https://10.10.20.1:2966'");
    expect(envStr).toContain(`K3S_PAIR_TLS_SHA256='${sha}'`);
    expect(envStr).not.toContain('K3S_PAIR_CODE');
    expect(envStr).not.toContain('482-917');

    const secrets = formatInstallerSecretFiles(choices);
    expect(secrets.k3sPairCode).toBe('482-917');

    // Also supports pair fields directly under k3s_storage (when TLS pin is provided)
    const legacyPlacedYaml = `#cloud-config
axonwall:
  k3s_storage:
    role: agent
    pair_server: 10.10.20.1:2966
    pair_code: "654321"
    pair_tls_sha256: "${sha}"
`;
    expect(() =>
      parseCloudInitYaml('#cloud-config\naxonwall:\n  k3s_storage:\n    role: agent\n    pair_server: 10.10.20.1:2966\n    pair_code: "654321"\n')
    ).toThrow(/pair_tls_sha256 is required/);
    const parsedLegacy = parseCloudInitYaml(legacyPlacedYaml);
    const legacyChoices = cloudInitStorageToInstallerChoices(
      CloudInitStorageSchema.parse({}),
      parsedLegacy.axonwall
    );
    expect(legacyChoices.K3S_PAIR_SERVER).toBe('10.10.20.1:2966');
    expect(legacyChoices.K3S_PAIR_CODE).toBe('654321');
    expect(formatInstallerSecretFiles(legacyChoices).k3sPairCode).toBe('654321');
    expect(formatInstallerChoicesEnv(legacyChoices)).not.toContain('654321');

    // Rejects malformed or newline-injected pair_code / pair_tls_sha256
    expect(() =>
      parseCloudInitYaml('#cloud-config\naxonwall:\n  k3s:\n    pair_code: "not-a-code"\n')
    ).toThrow(/Pair code must be a 6-digit code/);
    expect(() =>
      parseCloudInitYaml('#cloud-config\naxonwall:\n  k3s:\n    pair_code: "123-456\\nEVIL"\n')
    ).toThrow(/Pair code cannot contain newlines or null bytes/);
    expect(() =>
      parseCloudInitYaml('#cloud-config\naxonwall:\n  k3s:\n    pair_tls_sha256: "xyz"\n')
    ).toThrow(/64-character hex digest/);
  });
});
