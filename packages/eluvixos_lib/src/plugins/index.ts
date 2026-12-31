import {
  PluginManifestSchema,
  VowConfigSchema,
  VigilanteConfigSchema,
  HostMalwareDefenseConfigSchema,
  ThreatHarvesterConfigSchema,
  EluvixConfigSchema,
  NetBoxConfigSchema,
  LibreNmsConfigSchema,
  TopologyConfigSchema,
  NetFlowConfigSchema,
  AiConfigSchema,
  NasConfigSchema,
  VirtConfigSchema,
  HaProxyPluginConfigSchema,
  RosenpassConfigSchema,
  FreeRadiusPluginConfigSchema,
  SnmpPluginConfigSchema,
  NutUpsConfigSchema,
  HeadscaleConfigSchema,
  ObservabilityConfigSchema,
  SuricataConfigSchema,
  CrowdSecConfigSchema,
  Fail2banConfigSchema,
  FrrConfigSchema,
  OpenVpnConfigSchema,
  IpsecConfigSchema,
  CaptivePortalConfigSchema,
  TlsDecryptionSchema,
  ZeroTrustConfigSchema,
  IdentityConfigSchema,
  SsoConfigSchema,
  HighAvailabilityConfigSchema,
  SatelliteFleetConfigSchema,
  McpServerConfigSchema,
  LookingGlassConfigSchema,
  DeckNexusConfigSchema,
  DnsAuthorityConfigSchema,
  QuickCertsConfigSchema,
  EnterpriseMailConfigSchema,
  FreeIpaConfigSchema,
  GatusNtfyConfigSchema,
  AlertStackConfigSchema,
  GlitchTipConfigSchema,
  BeaverConfigSchema,
  type PluginManifest,
  type DesiredState,
  type CoreCapabilities,
} from '../schemas/index.js';
import {
  PLUGIN_STARTER_PACKS,
  findStarterPackById,
  type PluginStarterPack,
} from './starter-packs.js';
// Batch 1 completion: the nft-four manifests are loaded from the
// canonical `plugin.json` in the `axonwall/plugins` submodule —
// `catalog/<id>.json` is a symlink to `plugins/plugins/<id>/plugin.json`
// (same pattern as the `src/compile/<id>/` symlinks: the import stays
// under the lib's rootDir so tsc resolves it; see tsconfig
// `preserveSymlinks`). The hand-written literals they replace are
// deleted below; `plugin.json` is now the single source of truth for
// these four. NodeNext requires the import attribute for JSON modules.
import cachingProxyManifest from './catalog/caching-proxy.json' with { type: 'json' };
import mailGatewayManifest from './catalog/mail-gateway.json' with { type: 'json' };
import netbootPxeManifest from './catalog/netboot-pxe.json' with { type: 'json' };
import reverseProxyWafManifest from './catalog/reverse-proxy-waf.json' with { type: 'json' };
import decknexusManifest from './catalog/decknexus.json' with { type: 'json' };
import dnsAuthorityManifest from './catalog/dns-authority.json' with { type: 'json' };
import qemuGuestAgentManifest from './catalog/qemu-guest-agent.json' with { type: 'json' };
export type { PluginManifest, PluginStarterPack };
export { PLUGIN_STARTER_PACKS, findStarterPackById };

export const CORE_ROLE_PLUGIN_IDS = new Set([
  'core-firewall',
  'core-nas',
  'core-k3s',
  'core-virt',
  'core-vigilante',
]);

export const BUILTIN_PLUGINS: PluginManifest[] = [
  {
    id: 'lxc',
    name: 'LXC Linux Containers (Kea-backed)',
    version: '0.1.0',
    category: 'extension',
    description:
      'Optional Linux Containers (LXC) runtime using Kea DHCPv4 on lxcbr0 (10.0.3.0/24) instead of dnsmasq to avoid UDP/67 conflicts.',
    author: 'EluvixOS Core',
    systemdUnits: ['lxc.service'],
    privileges: ['virt.admin', 'network.routing'],
    packages: {
      debian: ['lxc', 'lxc-templates'],
      alpine: ['lxc', 'lxc-templates'],
      arch: ['lxc'],
    },
  },
  {
    id: 'virt-manager',
    name: 'Virt Manager Studio (VM Hardware Editor)',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-virt'],
    description:
      'virt-manager-style per-VM hardware editor (CPU, memory, boot, disks, NICs, firmware/TPM, watchdog, PCI/USB passthrough, VirtioFS, Cloud-Init, libvirt XML) backed by /etc/eluvixos/virt.yaml.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['virt.admin'],
    menuEntry: { title: 'VM Hardware Editor', path: '/compute/vms', icon: 'Cpu' },
  },
  {
    id: 'libvirt',
    name: 'Libvirt QEMU/KVM Runtime Backend',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-virt'],
    description:
      'Opt-in per-VM libvirt (virtqemud / virsh) runtime backend driven declaratively from /etc/eluvixos/virt.yaml alongside native QEMU VMs.',
    author: 'EluvixOS Core',
    systemdUnits: ['libvirtd.socket', 'virtlogd.socket'],
    privileges: ['virt.admin'],
    packages: {
      debian: ['libvirt-daemon-driver-qemu', 'libvirt-daemon-system', 'libvirt-clients'],
      alpine: ['libvirt-daemon', 'libvirt-client'],
      arch: ['libvirt'],
    },
    menuEntry: { title: 'Libvirt Runtime', path: '/compute/vms', icon: 'Cpu' },
  },
  {
    id: 'core-firewall',
    name: 'EluvixOS Lean NGFW & Router Core',
    version: '0.3.1',
    category: 'core_role',
    description:
      'Stateful Linux nftables firewall, NAT/PAT, Multi-WAN failover, aliases, GeoIP, traffic shaping (QoS), Kea DHCPv4, Unbound DNS + RPZ sinkhole, ACME TLS, and WireGuard VPN.',
    author: 'EluvixOS Core',
    provides: ['dns-resolver', 'dhcp'],
    systemdUnits: ['nftables.service', 'kea-dhcp4-server.service', 'unbound.service'],
    privileges: ['firewall.rules', 'network.routing', 'vpn.admin'],
    packages: {
      debian: ['nftables', 'kea-dhcp4-server', 'unbound', 'wireguard-tools'],
      alpine: ['nftables', 'kea-dhcp4', 'unbound', 'wireguard-tools'],
      arch: ['nftables', 'kea', 'unbound', 'wireguard-tools'],
    },
    nftHooks: [
      { table: 'inet axonwall', chain: 'forward', priority: 0 },
      { table: 'ip axonwall_nat', chain: 'postrouting', priority: 100 },
    ],
    menuEntry: {
      title: 'Firewall Rules',
      path: '/firewall',
      icon: 'Shield',
    },
  },
  {
    id: 'core-nas',
    name: 'EluvixOS Enterprise Grade OpenZFS Storage & Shares',
    version: '0.3.1',
    category: 'core_role',
    description: 'Full OpenZFS pool/vdev manager (Stripe, Mirror, RAID-Z1/2/3, dRAID), datasets, zvols, automated snapshots, real-time HA ZFS replication, and SMB/NFSv4/iSCSI/S3 sharing.',
    author: 'EluvixOS Core',
    systemdUnits: ['zfs-import.target', 'zfs-mount.service', 'zfs-zed.service', 'smbd.service', 'nfs-server.service', 'iscsid.service'],
    privileges: ['storage.zfs', 'storage.shares', 'system.hardware'],
    packages: {
      debian: ['zfsutils-linux', 'zfs-zed', 'samba', 'nfs-kernel-server', 'open-iscsi'],
      alpine: ['zfs', 'samba', 'nfs-utils', 'open-iscsi'],
      arch: ['zfs-utils', 'samba', 'nfs-utils', 'open-iscsi'],
    },
    nftHooks: [
      { table: 'inet axonwall', chain: 'input', priority: 0 },
    ],
    menuEntry: {
      title: 'ZFS Storage Pools',
      path: '/storage/pools',
      icon: 'HardDrive',
    },
  },
  {
    id: 'core-k3s',
    name: 'Kubernetes (K3s) & OpenEBS Distributed Storage',
    version: '1.31.2',
    category: 'core_role',
    defaultEnabled: false,
    description: 'Lightweight multi-node Kubernetes control plane with automatic HA second-node cluster join, OpenEBS ZFS-LocalPV, and synchronous 2-node Replicated Persistent Volumes.',
    author: 'CNCF / OpenEBS / EluvixOS Core',
    provides: ['kubernetes'],
    systemdUnits: ['k3s.service'],
    privileges: ['k3s.cluster', 'storage.openebs'],
    packages: {
      debian: ['curl', 'iptables', 'open-iscsi'],
      alpine: ['curl', 'iptables', 'open-iscsi'],
      arch: ['curl', 'iptables-nft', 'open-iscsi'],
    },
    // Bundled binaries (k3s + k9s), shipped in the plugin's own
    // directory (<baseDataDir>/core-k3s/bin/) instead of
    // /usr/local/bin — see the Go-side definition in
    // GetCorePluginDefinitions (apps/axonwalld/engine/plugins.go),
    // which is the daemon's copy of this entry. The two must stay in
    // sync (same versions, URLs and sha256s). No distroPackage
    // entries: both binaries are upstream release artifacts.
    //
    // k3s v1.32.3+k3s1 is a raw single-file download (kind
    // 'binary'); its sha256 is the upstream-published digest from
    // https://github.com/k3s-io/k3s/releases/download/v1.32.3%2Bk3s1/sha256sum-amd64.txt
    // and matches the pin the builders carried before this move.
    // k9s v0.51.0 is a tarball (kind 'archive', format 'tar.gz');
    // its sha256 is the upstream-published digest for
    // k9s_Linux_amd64.tar.gz from
    // https://github.com/derailed/k9s/releases/download/v0.51.0/checksums.sha256.
    // The tarball's members sit at the top level (LICENSE,
    // README.md, k9s — no wrapping directory), so pathInArchive
    // defaults to the binary name 'k9s'.
    binaries: [
      {
        kind: 'binary',
        name: 'k3s',
        url: 'https://github.com/k3s-io/k3s/releases/download/v1.32.3%2Bk3s1/k3s',
        sha256: 'b19216803650b567bf980888dec39035edaf664339c55bc4462f7a003edbef83',
      },
      {
        kind: 'archive',
        name: 'k9s',
        url: 'https://github.com/derailed/k9s/releases/download/v0.51.0/k9s_Linux_amd64.tar.gz',
        sha256: 'c3752ad51a5a4015a113819c4eeb6e55a4d0e4b8e652494797532f6fc8161dd7',
        format: 'tar.gz',
      },
    ],
    binDirs: ['bin'],
    nftHooks: [
      { table: 'inet axonwall', chain: 'input', priority: 0 },
    ],
    menuEntry: {
      title: 'K3s & OpenEBS Cluster',
      path: '/k3s/cluster',
      icon: 'Boxes',
    },
  },
  {
    id: 'core-virt',
    name: 'EluvixOS Hypervisor (KVM/QEMU & LXC Containers)',
    version: '0.3.1',
    category: 'core_role',
    description: 'Proxmox VE parity hypervisor with KVM hardware virtualization, Cloud-Init, LXC system containers, PCIe VFIO passthrough, and deduplicated backup engine.',
    author: 'EluvixOS Core',
    systemdUnits: ['lxc.service'],
    privileges: ['virt.vms', 'virt.containers', 'system.hardware'],
    packages: {
      debian: ['qemu-system-x86', 'ovmf', 'swtpm', 'lxc', 'dnsmasq-base'],
      alpine: ['qemu-system-x86_64', 'ovmf', 'swtpm', 'lxc', 'dnsmasq'],
      arch: ['qemu-full', 'edk2-ovmf', 'swtpm', 'lxc', 'dnsmasq'],
    },
    nftHooks: [
      { table: 'inet axonwall', chain: 'forward', priority: 0 },
    ],
    menuEntry: {
      title: 'Virtual Machines',
      path: '/compute/vms',
      icon: 'Cpu',
    },
  },
  {
    id: 'core-vigilante',
    name: 'Vigilante Cyber Defense, SOAR & Autonomous SOC',
    version: '0.1.0',
    category: 'core_role',
    description: 'Autonomous Cyber Defense Operations, real-time SOAR active containment, honeynet deception mesh, embedded security data lake, PCAP forensics, eBPF lineage, and 12 modular security packages.',
    author: 'DeployCoop / EluvixOS Core',
    dependencies: ['core-k3s'],
    systemdUnits: ['axonwall-vigilante.service', 'k3s.service'],
    privileges: ['security.vigilante', 'security.soar', 'security.forensics', 'k3s.cluster', 'firewall.rules'],
    ldapIntegration: {
      enabledByDefault: true,
      serviceAccountCn: 'svc-vigilante',
      inheritApplianceRoleGroups: true,
      envPrefix: 'VIGILANTE_LDAP_',
      groups: [
        {
          cn: 'vigilante-admin',
          gidNumber: 10230,
          description: 'Vigilante SOC & SOAR Administrators',
          role: 'admin',
        },
        {
          cn: 'vigilante-operator',
          gidNumber: 10231,
          description: 'Vigilante SOC Analysts, Threat Hunters & Incident Responders',
          role: 'operator',
        },
        {
          cn: 'vigilante-readonly',
          gidNumber: 10232,
          description: 'Vigilante SOC Read-Only Auditors & Observers',
          role: 'readonly',
        },
        {
          cn: 'vigil',
          gidNumber: 10233,
          description: 'VigilSOC Authorized Users (synced to Vigil SOC via SCIM 2.0)',
          role: 'vigil',
        },
      ],
    },
    nftHooks: [
      { table: 'inet axonwall', chain: 'input', priority: -10 },
      { table: 'inet axonwall', chain: 'forward', priority: -10 },
    ],
    menuEntry: {
      title: 'Vigilante SOC & SOAR',
      path: '/vigilante/battlestation',
      icon: 'Radar',
    },
  },
  {
    id: 'haproxy',
    name: 'HAProxy Load Balancer & Reverse Proxy',
    version: '2.8.3',
    category: 'extension',
    description: 'High performance TCP/HTTP load balancer, reverse proxy, and SSL/TLS termination with ACME integration.',
    author: 'HAProxy Technologies / EluvixOS Core',
    systemdUnits: ['haproxy.service'],
    privileges: ['services.haproxy', 'system.certificates'],
    packages: {
      debian: ['haproxy'],
      alpine: ['haproxy'],
      arch: ['haproxy'],
    },
    cliBinaries: ['haproxy'],
    nftHooks: [
      { table: 'inet axonwall', chain: 'input', priority: 0 },
    ],
    menuEntry: {
      title: 'HAProxy Reverse Proxy',
      path: '/system/services',
      icon: 'Network',
    },
  },
  {
    id: 'freeradius',
    name: 'FreeRADIUS AAA Suite',
    version: '3.2.3',
    category: 'extension',
    description: 'RADIUS AAA bound to the active directory backend (bind-as-user PAP; EAP-TTLS/PAP and EAP-TLS, no MS-CHAPv2).',
    author: 'Network RADIUS / EluvixOS Core',
    systemdUnits: ['freeradius.service'],
    privileges: ['services.freeradius', 'system.users'],
    packages: {
      debian: ['freeradius', 'freeradius-ldap', 'freeradius-utils'],
      alpine: ['freeradius', 'freeradius-ldap'],
      arch: ['freeradius'],
    },
    cliBinaries: ['freeradius', 'radtest'],
    ldapIntegration: {
      enabledByDefault: true,
      serviceAccountCn: 'svc-freeradius',
      inheritApplianceRoleGroups: true,
      envPrefix: 'FREERADIUS_LDAP_',
      groups: [
        {
          cn: 'radius-users',
          gidNumber: 10210,
          description: 'FreeRADIUS 802.1X and VPN Authenticated Users',
          role: 'operator',
        },
      ],
    },
    menuEntry: {
      title: 'FreeRADIUS Server',
      path: '/system/services',
      icon: 'ShieldCheck',
    },
  },
  {
    id: 'snmp',
    name: 'Net-SNMP Daemon & MIBs',
    version: '5.9.3',
    category: 'extension',
    description: 'SNMPv2c and SNMPv3 monitoring agent with standard MIBs for network management systems.',
    author: 'Net-SNMP Team / EluvixOS Core',
    systemdUnits: ['snmpd.service'],
    privileges: ['system.monitoring'],
    packages: {
      debian: ['snmpd', 'snmp'],
      alpine: ['net-snmp', 'net-snmp-tools'],
      arch: ['net-snmp'],
    },
    cliBinaries: ['snmpd', 'snmpwalk'],
    menuEntry: {
      title: 'SNMP Monitoring',
      path: '/system/services',
      icon: 'Radio',
    },
  },
  {
    id: 'nut-ups',
    name: 'Network UPS Tools (NUT)',
    version: '2.8.0',
    category: 'extension',
    description: 'Reliable UPS monitoring and automated graceful shutdown for battery backups over USB and serial.',
    author: 'NUT Project / EluvixOS Core',
    systemdUnits: ['nut-server.service', 'nut-client.service'],
    privileges: ['system.hardware', 'system.power'],
    packages: {
      debian: ['nut', 'nut-server', 'nut-client'],
      alpine: ['nut'],
      arch: ['nut'],
    },
    cliBinaries: ['upsc', 'upsd', 'upsmon'],
    menuEntry: {
      title: 'UPS Battery (NUT)',
      path: '/system/ups',
      icon: 'BatteryCharging',
    },
    edgeUki: {
      description: 'USB HID UPS monitoring kernel support for Edge UKI appliances',
      kconfig: ['CONFIG_USB_HID=y', 'CONFIG_USB_HIDDEV=y', 'CONFIG_HIDRAW=y'],
    },
  },
  {
    id: 'headscale',
    name: 'Headscale Mesh VPN Coordination Server',
    version: '0.29.4',
    category: 'extension',
    description: 'Self-hosted, open source WireGuard mesh coordination server with MagicDNS, multi-tenant namespaces, and route distribution.',
    author: 'Juan Font / EluvixOS Core',
    systemdUnits: ['headscale.service'],
    privileges: ['vpn.admin', 'network.interfaces'],
    cliBinaries: ['headscale', 'wg'],
    menuEntry: {
      title: 'Mesh VPN (Headscale)',
      path: '/vpn/mesh',
      icon: 'Network',
    },
  },
  {
    id: 'tailscale',
    name: 'Tailscale Mesh VPN',
    version: '1.74.0',
    category: 'extension',
    description: 'Zero-config WireGuard mesh VPN for secure fleet connectivity and subnet routing.',
    author: 'Tailscale Inc. / EluvixOS Community',
    systemdUnits: ['tailscaled.service'],
    privileges: ['vpn.tailscale', 'network.interfaces'],
    packages: {
      debian: ['tailscale'],
      alpine: ['tailscale'],
      arch: ['tailscale'],
    },
    cliBinaries: ['tailscale', 'tailscaled'],
    menuEntry: {
      title: 'Tailscale Mesh',
      path: '/vpn/mesh',
      icon: 'Globe',
    },
  },
  {
    id: 'ntopng',
    name: 'ntopng High-Speed Flow Analysis',
    version: '5.6.0',
    category: 'extension',
    description: 'Next-generation web-based traffic analysis and flow visibility.',
    author: 'ntop / EluvixOS Community',
    systemdUnits: ['ntopng.service'],
    privileges: ['reporting.flows', 'system.monitoring'],
    packages: {
      debian: ['ntopng'],
      alpine: ['ntopng'],
      arch: ['ntopng'],
    },
    cliBinaries: ['ntopng', 'tcpdump'],
    menuEntry: {
      title: 'ntopng Flow Analyzer',
      path: '/reporting/flows',
      icon: 'Activity',
    },
  },
  {
    id: 'cli-workstation',
    name: 'Modern Operator Shell & Editor (ZSH, Oh My Zsh, Starship, VIM & Neovim Super Configurator)',
    version: '1.3.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Opt-in operator shell environment with ZSH, Oh My Zsh (https://ohmyz.sh), Starship cyber-emerald prompt, Neovim Super Configurator (axonwall-config / nui — zero-chrome Lua form TUI with full Vim motions), VIM syntax defaults, Tmux & Byobu multiplexers, and deep stack autocompletions (kubectl, helm, k3s, zfs/zpool, nftables, wireguard, rosenpass, virsh, lxc, axonwallctl, axonwall-tui, axonwall-config).',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.users', 'system.hardware'],
    packages: {
      debian: [
        'zsh',
        'starship',
        'tmux',
        'byobu',
        'zsh-autosuggestions',
        'zsh-syntax-highlighting',
        'fzf',
        'zoxide',
        'bat',
        'ripgrep',
        'fd-find',
        'git',
        'kubectl',
      ],
      alpine: [
        'zsh',
        'vim',
        'neovim',
        'starship',
        'tmux',
        'byobu',
        'zsh-vcs',
        'fzf',
        'zoxide',
        'bat',
        'ripgrep',
        'fd',
        'git',
        'kubectl',
      ],
      arch: [
        'zsh',
        'vim',
        'neovim',
        'starship',
        'tmux',
        'byobu',
        'zsh-autosuggestions',
        'zsh-syntax-highlighting',
        'fzf',
        'zoxide',
        'bat',
        'ripgrep',
        'fd',
        'git',
        'kubectl',
        'helm',
      ],
    },
    cliBinaries: ['zsh', 'vim', 'nvim', 'starship', 'tmux', 'byobu'],
    // VIM + NEOVIM ARE BUNDLED, NOT SYSTEM-INSTALLED — Debian only.
    // vim is DROPPED entirely: vi/vim become symlinks to the bundled
    // nvim in the plugin's bin/ dir, so the vim .deb set is not
    // bundled. packages.debian therefore drops 'vim'/'neovim';
    // alpine/arch keep them (old behavior) because the nvim tarball
    // is glibc-linked and cannot run on Alpine (musl), and the
    // archive entry is gated to debian via `oses` — on Alpine/Arch
    // it is skipped at install and ignored by verification.
    // CHECKSUM CAVEAT: neovim publishes NO checksum for this tarball;
    // the sha256 below was computed locally from the bytes GitHub
    // served on 2026-11-20 (asset size 11,404,582 bytes) and re-fetched
    // on 2026-11-28 — same bytes, same size, same sha256 (R5-A-S1:
    // the pin is anchored to a second fetch; the v0.12.6 asset list
    // still contains no checksum file as of 2026-11-28). Do NOT claim
    // it is an official published checksum. Audit 2026-12-14 L-21:
    // trust-on-first-use pin, last re-verified out-of-band
    // 2026-12-14 (same bytes/size/sha256); re-verify periodically
    // and switch to an upstream-published checksum if neovim ever
    // publishes one for this tarball. TREE extraction: the
    // tarball wraps everything under 'nvim-linux-x86_64/', so
    // stripComponents 1 lands bin/nvim, lib/... and share/... at the
    // plugin root (nvim needs its runtime + parsers from the same
    // tree). cliBinaries keeps 'vim'/'nvim': both resolve via the
    // plugin-local bin dir (vi/vim symlinks to the executable nvim),
    // or from the system PATH on Alpine/Arch.
    binaries: [
      {
        kind: 'archive',
        name: 'nvim',
        sha256: '474430d53e6264f6d6dd18db42d6dc9df3a1b56ca9e88a325bbf860e1a811d87',
        url: 'https://github.com/neovim/neovim/releases/download/v0.12.6/nvim-linux-x86_64.tar.gz',
        format: 'tar.gz',
        extract: 'tree',
        stripComponents: 1,
        oses: ['debian'],
      },
    ],
    binDirs: ['bin'],
  },
  {
    // GNU Emacs, bundled — not system-installed. The trixie amd64
    // .debs are downloaded, sha256-verified, and extracted
    // (dpkg-deb -x layout) into the plugin's own directory; nothing
    // is installed into the system, so `packages` is deliberately
    // OMITTED here (the os_and_fixes test requires any present
    // packages.arch to be non-empty, and an empty packages block
    // would also invite InstallPlugin to apt-get install it).
    // VERSION DEVIATION (coordinator decision): pinned
    // 1:30.1+1-6+deb13u1, the current trixie security update, NOT
    // the 1:30.1+1-6 named in the original plan — 1:30.1+1-6 is
    // superseded and only available from snapshot.debian.org now.
    // All sha256s below were verified by downloading the .debs and
    // hashing locally against the live trixie Packages index.
    // The three emacs .debs alone do NOT run: the extracted binary
    // is usr/bin/emacs-nox (no /usr/bin/emacs alternatives symlink
    // under dpkg-deb -x — bin/emacs is a launcher written at
    // install time) and it hard-links libgccjit.so.0,
    // libasound.so.2 and liblcms2.so.2, none of which are in the
    // base image. The bundle also carries libgccjit0 (+ its .so
    // deps libisl23, libmpc3, libmpfr6), libasound2t64 (+ tiny
    // libasound2-data) and liblcms2-2; the lib .debs' binary
    // packages are built from differently-named source packages,
    // hence the `source` field on each. Full bundle: ~35.6 MB
    // download, ~169 MB on disk. emacs-el is deliberately SKIPPED:
    // only the .el sources (19.5 MB) — the .elc files live in
    // emacs-common itself. Native-comp: VERIFIED live 2026-11-20
    // that JIT-compiling new code FAILS at the link step ("ld:
    // cannot find crtbeginS.o", a gcc-14 file, not bundled), so the
    // plugin ships byte-compiled-only — init.el sets
    // native-comp-jit-compilation to nil; the prebuilt .eln files
    // for the preloaded libs still load.
    id: 'cli-emacs',
    name: 'Emacs Editor (GNU Emacs, no-X) for /etc/eluvixos',
    version: '0.1.0',
    category: 'extension',
    description:
      'GNU Emacs (no-X) for editing /etc/eluvixos configuration files, bundled with the plugin: the Debian emacs-nox 30.1 tree plus its missing shared libraries are downloaded, checksum-verified, and extracted into the plugin\'s own directory, and its bin directory is added to PATH for daemon invocations and interactive shells. Nothing is installed into the system.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.users', 'system.config.write'],
    cliBinaries: ['emacs', 'emacs-nox'],
    binaries: [
      {
        kind: 'distroPackage',
        name: 'emacs-nox',
        sha256: 'fee9e5bc5d4c0da716e3e12eee8e1b063bd24a58a6ca6755be2516b377d50364',
        distro: 'debian',
        package: 'emacs-nox',
        source: 'emacs',
        version: '1:30.1+1-6+deb13u1',
        arch: 'amd64',
      },
      {
        kind: 'distroPackage',
        name: 'emacs-bin-common',
        sha256: '86ad88ffb8d0024fe22a4b95863918655ecb10523c4bcdd199540da75f67c4db',
        distro: 'debian',
        package: 'emacs-bin-common',
        source: 'emacs',
        version: '1:30.1+1-6+deb13u1',
        arch: 'amd64',
      },
      {
        kind: 'distroPackage',
        name: 'emacs-common',
        sha256: '1a20b06410720a432bd6c82a455a919b7083011e02a3c7b46243e65d8582791b',
        distro: 'debian',
        package: 'emacs-common',
        source: 'emacs',
        version: '1:30.1+1-6+deb13u1',
        arch: 'all',
      },
      {
        kind: 'distroPackage',
        name: 'libgccjit0',
        sha256: 'cab79f341f9b1ee14a03bc6ca1c1ecdb2d52b2a346d1e011c47682e5f45453f9',
        distro: 'debian',
        package: 'libgccjit0',
        source: 'gcc-14',
        version: '14.2.0-19',
        arch: 'amd64',
      },
      {
        kind: 'distroPackage',
        name: 'libisl23',
        sha256: 'ac8518042e81c00de1effb72bba7e88ac4ecd488f7ea8b9e3ebc63159cb53b35',
        distro: 'debian',
        package: 'libisl23',
        source: 'isl',
        version: '0.27-1',
        arch: 'amd64',
      },
      {
        kind: 'distroPackage',
        name: 'libmpc3',
        sha256: '2af0a5c128e03694a41c0b011bd8a958b7297436cdb3a15ddad7866dae8c300b',
        distro: 'debian',
        package: 'libmpc3',
        source: 'mpclib3',
        version: '1.3.1-1+b3',
        arch: 'amd64',
      },
      {
        kind: 'distroPackage',
        name: 'libmpfr6',
        sha256: '75dddce11dabc7fc543712c33dc27b7f2ee66a111763eb5eac654d010b42cd92',
        distro: 'debian',
        package: 'libmpfr6',
        source: 'mpfr4',
        version: '4.2.2-1',
        arch: 'amd64',
      },
      {
        kind: 'distroPackage',
        name: 'libasound2t64',
        sha256: '5495496142d57e5ad6d581ac5456ec3c87f872c109a2bfb815d154b673eebc67',
        distro: 'debian',
        package: 'libasound2t64',
        source: 'alsa-lib',
        version: '1.2.14-1+deb13u1',
        arch: 'amd64',
      },
      {
        kind: 'distroPackage',
        name: 'libasound2-data',
        sha256: '04688afdff3769c0f685541daed7b2f6f0cb946799ddf1d5847ddf11fe245559',
        distro: 'debian',
        package: 'libasound2-data',
        source: 'alsa-lib',
        version: '1.2.14-1+deb13u1',
        arch: 'all',
      },
      {
        kind: 'distroPackage',
        name: 'liblcms2-2',
        sha256: '32e53c2002ccea8c60c02779bea0ba49ac132fef702988a30d64af79b6617806',
        distro: 'debian',
        package: 'liblcms2-2',
        source: 'lcms2',
        version: '2.16-2+deb13u2',
        arch: 'amd64',
      },
    ],
    // bin/ first: the bin/emacs launcher (written at install time)
    // wins over the raw usr/bin/emacs-nox for PATH resolution.
    binDirs: ['bin', 'usr/bin'],
    env: {
      // EMACSDATA is the *etc* directory, not the version
      // directory: data-directory IS the etc dir (GNU Emacs FAQ),
      // and the startup charsets check looks for
      // <EMACSDATA>/charsets. Pointing it at the version dir makes
      // that check fail; verified live 2026-11-20.
      EMACSDATA: '${PLUGIN_DIR}/usr/share/emacs/30.1/etc',
      // EMACSPATH is the arch-dependent (libexec) dir. It does NOT
      // redirect the pdmp lookup — install time symlinks the dump
      // to usr/bin/emacs-nox.pdmp for that.
      EMACSPATH: '${PLUGIN_DIR}/usr/libexec/emacs/30.1/x86_64-linux-gnu',
      // EMACSLOADPATH is the lisp tree: the dumped load-path still
      // names the compiled-in /usr/share/emacs/30.1/lisp, so
      // without this emacs cannot find simple.el or any mode.
      // Startup adds the lisp subdirectories automatically.
      EMACSLOADPATH: '${PLUGIN_DIR}/usr/share/emacs/30.1/lisp:${PLUGIN_DIR}/usr/share/emacs/site-lisp',
      // NOTE: no LD_LIBRARY_PATH here, deliberately. The bundled
      // lib .debs extract to <plugindir>/usr/lib/x86_64-linux-gnu/,
      // which the loader does NOT search by default, but
      // PluginEnvSchema forbids loader/interpreter injection
      // variables (LD_LIBRARY_PATH included) in plugin manifests
      // (Hunt #2 S5-10), so this manifest must not declare it. The
      // bin/emacs launcher written at install time sets
      // LD_LIBRARY_PATH to that directory itself before exec'ing
      // usr/bin/emacs-nox (plugin_emacs_config.go), which covers
      // interactive shells (the shell PATH snippets carry PATH
      // only, not Env) and daemon invocations of `emacs`, which
      // resolve through bin/ first.
    },
  },
  {
    // Doom Emacs, sharing the cli-emacs binary — no second copy of
    // the emacs binary/data tree (no `binaries` entry for emacs here,
    // by design; bin/emacs-doom execs the sibling cli-emacs plugin's
    // usr/bin/emacs-nox). `dependencies: ['cli-emacs']` activates
    // the generic guard (cli-emacs cannot be disabled/uninstalled
    // while this plugin is enabled) and the DesiredState
    // auto-enable. `packages` is deliberately OMITTED (like
    // cli-emacs): nothing is system-installed.
    // PINS (observed by cloning upstream 2026-11-20):
    //   doomemacs/core    eab52d2fe5e58303696e129717553ec5bf031bb0 (2026-11-15)
    //   doomemacs/modules f054be8fcdd2a0446eb8259d76dd4f6f76acc0b7 (2026-11-03)
    // Doom pins are real: every package carries a :pin and `doom sync`
    // (run at install time) respects them. DECISIONS: no evil
    // (operators are emacs-preferring; one-line change to add it); no
    // +lsp, no vterm, no flycheck (no Node/cmake/checkers on the box);
    // no -nw forced. Module set: completion corfu+vertico, ui doom
    // hl-todo, emacs dired electric undo vc, term eshell, tools magit
    // editorconfig, os tty, lang data emacs-lisp json sh yaml, config
    // default+bindings+smartparens. UNVERIFIED: non-interactive
    // `doom sync`, `doom doctor` on Emacs 30.1, magit full clone,
    // installed size, fd/fdfind — live first launch still mandatory.
    id: 'cli-emacs-doom',
    name: 'Doom Emacs for /etc/eluvixos',
    version: '0.1.0',
    category: 'extension',
    description:
      'Doom Emacs for editing /etc/eluvixos configuration files, sharing the cli-emacs bundled GNU Emacs 30.1 binary: the Doom core and modules are cloned at pinned commits and packages installed with doom sync at install time. No evil mode (operators are emacs-preferring), no LSP or vterm (no language servers or C toolchain on the box).',
    author: 'EluvixOS Core',
    dependencies: ['cli-emacs'],
    systemdUnits: [],
    privileges: ['system.users', 'system.config.write'],
    cliBinaries: ['emacs-doom'],
    binDirs: ['bin'],
  },
  {
    // Spacemacs (develop branch), sharing the cli-emacs binary — no
    // second copy of the emacs binary/data tree (no `binaries` entry
    // for emacs here, by design). `dependencies: ['cli-emacs']`
    // activates the generic guard and the DesiredState auto-enable.
    // `packages` is deliberately OMITTED: nothing is
    // system-installed.
    // PIN (observed by cloning upstream 2026-11-20):
    //   syl20bnr/spacemacs develop
    //     1f69b2a854a7a46f709def08412dbd5d6dc073a1 (2026-11-09)
    // LATEST-AT-INSTALL, NOT PINNED: Spacemacs has no per-package
    // version pinning (upstream issue #6531). Only the Spacemacs
    // commit is pinned; first start downloads the latest snapshot of
    // every layer package from MELPA/GNU ELPA and needs network. Do
    // not describe this install as pinned. The vendored-elpa-snapshot
    // follow-up is what would make it reproducible; it is NOT done
    // on this branch. Install does no first start and no package
    // install; the pre-seeded dotfile is the attempt at suppressing
    // the first-start wizard, and whether it fully suppresses it is
    // UNVERIFIED. DECISIONS: editing style 'emacs, NOT vim; shell
    // layer uses eshell, NEVER vterm; prettier-js/web-beautify
    // excluded (need Node). Layer set: helm, auto-completion,
    // better-defaults, emacs-lisp, git, version-control, shell
    // (eshell), syntax-checking, yaml, json. No -nw forced. Install
    // fails closed if ~/.spacemacs exists (it always wins over
    // SPACEMACSDIR). No explicit upstream "supports Emacs 30.1"
    // statement — first-start smoke test on the box is mandatory.
    id: 'cli-emacs-spacemacs',
    name: 'Spacemacs for /etc/eluvixos',
    version: '0.1.0',
    category: 'extension',
    description:
      'Spacemacs (develop branch) for editing /etc/eluvixos configuration files, sharing the cli-emacs bundled GNU Emacs 30.1 binary. The Spacemacs core is cloned at a pinned commit; its packages are downloaded from MELPA/GNU ELPA on first start (latest versions — Spacemacs cannot pin package versions), so a first start needs network. Emacs editing style, not vim.',
    author: 'EluvixOS Core',
    dependencies: ['cli-emacs'],
    systemdUnits: [],
    privileges: ['system.users', 'system.config.write'],
    cliBinaries: ['emacs-spacemacs'],
    binDirs: ['bin'],
  },
  {
    id: 'cli-diagnostics-nastymap',
    name: 'NastyMap & Live CLI Telemetry Suite',
    version: '1.0.0',
    category: 'extension',
    description: 'Autonomous host discovery and vulnerability auditing with NastyMap & Nmap, plus real-time system/network monitors (btop, htop, iftop, iotop, ncdu, gdu, slurm, sysstat, dnsutils).',
    author: 'EluvixOS Core / NastyMap',
    systemdUnits: [],
    privileges: ['system.monitoring', 'network.interfaces'],
    packages: {
      debian: ['nmap', 'dnsutils', 'net-tools', 'btop', 'htop', 'iftop', 'iotop', 'ncdu', 'gdu', 'slurm', 'sysstat'],
      alpine: ['nmap', 'bind-tools', 'net-tools', 'btop', 'htop', 'iftop', 'iotop', 'ncdu', 'gdu', 'sysstat'],
      arch: ['nmap', 'bind', 'net-tools', 'btop', 'htop', 'iftop', 'iotop-c', 'ncdu', 'gdu', 'sysstat'],
    },
    cliBinaries: ['nmap', 'dig', 'netstat', 'btop', 'htop', 'iftop', 'ncdu', 'gdu', 'iostat', 'mpstat'],
    menuEntry: {
      title: 'Diagnostics & NastyMap',
      path: '/diagnostics',
      icon: 'Terminal',
    },
  },
  {
    id: 'rosenpass',
    name: 'Rosenpass Post-Quantum WireGuard (McEliece + ML-KEM)',
    version: '0.2.3',
    category: 'extension',
    description:
      'Hybrid Dual-KEM post-quantum key exchange daemon (Classic McEliece 460896 static authentication + ephemeral ML-KEM-512 forward secrecy) that rotates kernel WireGuard pre-shared keys every 120s with fail-closed boot protection.',
    author: 'Rosenpass Project / EluvixOS Core',
    systemdUnits: ['rosenpass.service'],
    privileges: ['vpn.admin', 'network.interfaces'],
    nftHooks: [{ table: 'inet axonwall', chain: 'input', priority: 0 }],
    packages: {
      debian: ['wireguard-tools'],
      alpine: ['rosenpass', 'wireguard-tools'],
      arch: ['rosenpass', 'wireguard-tools'],
    },
    cliBinaries: ['rosenpass', 'wg'],
    // Bundled (was: unverified `curl | tar` into /usr/local/bin at
    // install time). The v0.2.3 release tarball is now downloaded,
    // sha256-verified, and extracted into the plugin's own directory
    // (<plugindir>/bin/rosenpass); the systemd unit's ExecStart
    // points there. Behaviour change: the binary moves from
    // /usr/local/bin to the plugin dir; same version (0.2.3), same
    // unit semantics. Uninstall removes the legacy
    // /usr/local/bin/rosenpass and /usr/local/bin/rp if present.
    // CHECKSUM CAVEAT: rosenpass publishes NO checksum for this
    // tarball — the sha256 below was computed locally from the bytes
    // GitHub served for that asset URL on 2026-11-20 (asset size
    // 4,802,560 bytes) and re-fetched on 2026-11-28 — same bytes, same
    // size, same sha256 (R5-A-S1: the pin is anchored to a second
    // fetch; the v0.2.3 asset list still contains no checksum file as
    // of 2026-11-28). Do NOT claim it is an official published
    // checksum. Audit 2026-12-14 L-21: trust-on-first-use pin, last
    // re-verified out-of-band 2026-12-14 (same bytes/size/sha256);
    // re-verify periodically and switch to an upstream-published
    // checksum if rosenpass ever publishes one for this tarball.
    // No second entry for `rp`: the tarball also contains
    // bin/rp, but `rp` is used nowhere in the codebase, so it is not
    // bundled.
    binaries: [
      {
        kind: 'archive',
        name: 'rosenpass',
        sha256: '53158a8c339e3be1a9520b91c33a9e83eab05ea49af346cdb7e6eec522f2318b',
        url: 'https://github.com/rosenpass/rosenpass/releases/download/v0.2.3/rosenpass-x86_64-linux-0.2.3.tar',
        format: 'tar',
        pathInArchive: 'bin/rosenpass',
      },
    ],
    binDirs: ['bin'],
    edgeUki: {
      description: 'Bundles static rosenpass PQ WireGuard PSK exchange binary and PID 1 companion service',
      kconfig: ['CONFIG_WIREGUARD=y', 'CONFIG_CRYPTO_CHACHA20POLY1305=y'],
      binaries: [
        {
          name: 'rosenpass',
          fromBundledBinary: 'rosenpass',
          destPath: '/usr/bin/rosenpass',
          sha256: '53158a8c339e3be1a9520b91c33a9e83eab05ea49af346cdb7e6eec522f2318b',
        },
      ],
      services: [
        {
          id: 'rosenpass-pq',
          binary: '/usr/bin/rosenpass',
          args: ['exchange-config', '/etc/eluvixos/rosenpass.toml'],
          restart: 'on-failure',
          autoStart: false,
        },
      ],
    },
    menuEntry: {
      title: 'Post-Quantum (Rosenpass)',
      path: '/vpn/rosenpass',
      icon: 'ShieldCheck',
    },
  },
  {
    id: 'vigilant-octo-waffle',
    name: 'Vigilant Octo Waffle (K8s GitOps & App Platform)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    description:
      'Cloud-native Kubernetes GitOps & App Platform for K3s with dual ArgoCD + FluxCD runners (automatic Argo-to-Flux synthesis), 45+ curated apps (Harbor, Rancher, Keycloak, OpenBao, Supabase, Kubeflow, Ollama, vLLM, Nextcloud), Waffle Blueprints, local mkcert TLS + Unbound DNS auto-zones, and 33-permission CASL authorization.',
    author: 'DeployCoop / EluvixOS Core',
    // R5-A-M4: VOW must NOT declare k3s.service (mirrors the Go
    // definition). It shares the cluster with core-k3s; declaring the
    // unit here meant disabling VOW stopped Kubernetes for every
    // other dependent. Ownership of the unit lives with core-k3s alone.
    systemdUnits: [],
    privileges: ['k3s.cluster', 'services.vow', 'security.certificates', 'services.dns'],
    menuEntry: {
      title: 'Vigilant Octo Waffle',
      path: '/k3s/vow',
      icon: 'Layers',
    },
    packages: {
      debian: ['kubectl', 'mkcert', 'libnss3-tools', 'gettext-base', 'git', 'curl', 'jq'],
      alpine: ['mkcert', 'nss-tools', 'gettext', 'git', 'curl', 'jq'],
      arch: ['kubectl', 'mkcert', 'nss', 'gettext', 'git', 'curl', 'jq'],
    },
    cliBinaries: ['vow', 'kubectl', 'helm', 'mkcert'],
    ldapIntegration: {
      enabledByDefault: true,
      serviceAccountCn: 'svc-vow',
      inheritApplianceRoleGroups: true,
      envPrefix: 'VOW_LDAP_',
      groups: [
        {
          cn: 'vow-admin',
          gidNumber: 10220,
          description: 'Vigilant Octo Waffle Platform Administrators',
          role: 'admin',
        },
        {
          cn: 'vow-operator',
          gidNumber: 10221,
          description: 'Vigilant Octo Waffle GitOps & Workload Operators',
          role: 'operator',
        },
        {
          cn: 'vow-readonly',
          gidNumber: 10222,
          description: 'Vigilant Octo Waffle Read-Only Viewers',
          role: 'readonly',
        },
      ],
    },
  },
  {
    id: 'host-malware-rootkit',
    name: 'Host Malware, Rootkit & Ghost-in-the-Ring Kernel Hunter',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Defense-in-depth host malware, rootkit, and Ring-0 implant suite combining classic scanners (rkhunter, chkrootkit, ClamAV, AIDE, Lynis, YARA, unhide, debsums) with Ghost-in-the-Ring telemetry: io_uring SQPOLL/FIXED_FILE implant hunting (Curing/RingReaper), drgn /proc/kcore prog_idr XArray vs sys_bpf diffing for self-hiding eBPF rootkits (TripleCross/Boopkit/Symbiote), Silicon PMU LBR/BRS branch tracing, and preventive BPF_LSM + sysctl kernel lockdown.',
    author: 'Tekromancy / EluvixOS Core',
    systemdUnits: ['clamav-freshclam.service'],
    privileges: ['security.forensics', 'system.hardware', 'system.monitoring'],
    menuEntry: {
      title: 'Rootkit & Kernel Hunter',
      path: '/security/rootkit-hunter',
      icon: 'ShieldAlert',
    },
    packages: {
      debian: [
        'rkhunter',
        'chkrootkit',
        'clamav',
        'clamav-freshclam',
        'lynis',
        'aide',
        'yara',
        'unhide',
        'debsums',
        'bpftool',
        'bpftrace',
        'python3-drgn',
        'linux-perf',
      ],
      alpine: [
        'rkhunter',
        'chkrootkit',
        'clamav',
        'lynis',
        'aide',
        'yara',
        'bpftool',
        'bpftrace',
        'perf',
      ],
      arch: [
        'rkhunter',
        'clamav',
        'lynis',
        'aide',
        'yara',
        'bpf',
        'bpftrace',
        'drgn',
        'perf',
      ],
    },
    cliBinaries: [
      'rkhunter',
      'chkrootkit',
      'clamscan',
      'lynis',
      'aide',
      'yara',
      'unhide',
      'debsums',
      'bpftool',
      'bpftrace',
      'drgn',
      'perf',
      'axonwall-hunt-rootkits',
      'hunt-io-uring-implants.sh',
      'hunt-ebpf-rootkits.sh',
      'audit_hidden_bpf_prog_idr.py',
    ],
  },
  {
    id: 'eluvix',
    name: 'Eluvix Three-Pillar Sovereign AI (Brain + Switchyard Router & DLP)',
    version: '2.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Three-Pillar Sovereign AI stack pairing Eluvix Brain v2.0 (https://github.com/Eluvixos/eluvix.git — :3590 HTTPS Cockpit/API & :3591 WatchTalk WSS Voice/Push Mux with WebAuthn passkey gates and Vigilante SOC bridge) with Eluvix Switchyard Router (https://github.com/Eluvixos/router.git — :3588 TLS demux, 24-route ELUVIX_BRAIN_URL proxy shim, up to 85% tokenomics savings, sub-2ms Semantic Caching, DeepSeek MLA FP8 / RDMA KV disaggregation, PromptGuard/PrivacyGuard DLP, and 8-harness agent mesh).',
    author: 'EluvixOS Core',
    systemdUnits: ['eluvix.service', 'eluvix-brain.service'],
    privileges: ['system.ai', 'security.forensics', 'services.dns'],
    ldapIntegration: {
      enabledByDefault: true,
      serviceAccountCn: 'svc-eluvix',
      inheritApplianceRoleGroups: true,
      envPrefix: 'ELUVIX_LDAP_',
      groups: [
        {
          cn: 'eluvix-admin',
          gidNumber: 10200,
          description: 'Eluvix AI Router Full Administrators',
          role: 'admin',
        },
        {
          cn: 'eluvix-operator',
          gidNumber: 10201,
          description: 'Eluvix AI Router Operators (Chat & Playground)',
          role: 'operator',
        },
        {
          cn: 'eluvix-readonly',
          gidNumber: 10202,
          description: 'Eluvix AI Router Read-Only Auditors',
          role: 'readonly',
        },
      ],
    },
    nftHooks: [{ table: 'inet axonwall', chain: 'input', priority: 0 }],
    menuEntry: {
      title: 'Eluvix AI Router & DLP',
      path: '/ai/eluvix',
      icon: 'Sparkles',
    },
    packages: {
      debian: ['nodejs', 'git', 'curl', 'jq', 'sqlite3'],
      alpine: ['nodejs', 'git', 'curl', 'jq', 'sqlite'],
      arch: ['nodejs', 'git', 'curl', 'jq', 'sqlite'],
    },
    cliBinaries: ['eluvix', 'opencode', 'agy'],
  },
  {
    id: 'coroot-ebpf-apm',
    name: 'Coroot eBPF APM, L7 RED Dissector, Continuous Profiler & Automated RCA',
    version: '1.14.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Zero-instrumentation eBPF APM & Root-Cause Analysis engine (inspired by coroot/coroot & coroot-node-agent): automatic Service Dependency Map, L7 protocol RED metrics (HTTP, gRPC, PostgreSQL, MySQL, Redis, Kafka, ClickHouse, DNS), optional OpenSSL/Go TLS uprobes, 99 Hz perf_event continuous CPU & Disk I/O FlameGraph profiling, and 35+ deterministic SLO/RCA health inspections.',
    author: 'Coroot / EluvixOS Core',
    systemdUnits: ['coroot-node-agent.service'],
    privileges: ['system.monitoring', 'reporting.flows', 'system.hardware'],
    packages: {
      debian: ['bpftool', 'linux-perf'],
      alpine: ['bpftool', 'perf'],
      arch: ['bpf', 'perf'],
    },
    cliBinaries: ['coroot-node-agent', 'bpftool', 'perf'],
    menuEntry: {
      title: 'eBPF & K3s Observability',
      path: '/reporting/ebpf',
      icon: 'Cpu',
    },
    edgeUki: {
      description: 'Enables BPF syscall, JIT hardening, CO-RE BTF, and XDP sockets in the monolithic UKI kernel',
      kconfig: [
        'CONFIG_BPF_SYSCALL=y',
        'CONFIG_BPF_JIT=y',
        'CONFIG_BPF_JIT_ALWAYS_ON=y',
        'CONFIG_DEBUG_INFO_BTF=y',
        'CONFIG_XDP_SOCKETS=y',
      ],
    },
  },
  {
    id: 'ebpf-threat-harvester',
    name: 'EluvixOS Blackbox: Extreme eBPF Threat-LLM Harvester',
    version: '0.3.1',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Opt-in Ring-0 eBPF flight recorder & dataset harvester capturing correlated wire flows (TCX), execve/memfd_create process lineage, and guarded TLS uprobes into Causal Episode SFT/RLVR JSONL + Apache Parquet corpora for training threat-detection LLMs.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['firewall.rules', 'system.monitoring', 'reporting.flows'],
    nftHooks: [
      { table: 'inet axonwall', chain: 'forward', priority: 0 },
    ],
    menuEntry: {
      title: 'Blackbox Harvester',
      path: '/security/threat-harvester',
      icon: 'Binary',
    },
    packages: {
      debian: ['bpftool', 'zstd'],
      alpine: ['bpftool', 'zstd'],
      arch: ['bpf', 'zstd'],
    },
    cliBinaries: ['axonwallctl'],
    edgeUki: {
      description:
        'Opt-in Ring-0 TCX wire-flow & process lineage sensor for Zero-Shell Edge UKIs (streams bounded event batches over mTLS to host axonwalld; zero local UKI storage).',
      featurePack: 'threat-harvester',
      goBuildTag: 'threat_harvester',
      kconfig: [
        'CONFIG_NET_CLS_ACT=y',
        'CONFIG_NET_SCHED=y',
        'CONFIG_BPF_SYSCALL=y',
        'CONFIG_BPF_JIT=y',
        'CONFIG_BPF_JIT_ALWAYS_ON=y',
        'CONFIG_DEBUG_INFO_BTF=y',
      ],
    },
  },
  {
    id: 'netbox',
    name: 'NetBox DCIM & IPAM Source of Truth',
    version: '4.2.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    description:
      'Industry-standard IP Address Management (IPAM) and Data Center Infrastructure Management (DCIM) running cleanly inside K3s (with PostgreSQL 16 + Valkey 8, OpenEBS PVCs, OpenLDAP SSO via svc-netbox, Unbound Auto-DNS, and automated live EluvixOS inventory sync).',
    author: 'NetBox Community / EluvixOS Core',
    systemdUnits: [],
    privileges: ['k3s.cluster', 'services.netbox', 'network.interfaces', 'services.dns'],
    ldapIntegration: {
      enabledByDefault: true,
      serviceAccountCn: 'svc-netbox',
      inheritApplianceRoleGroups: true,
      envPrefix: 'NETBOX_LDAP_',
      groups: [
        {
          cn: 'netbox-admin',
          gidNumber: 10240,
          description: 'NetBox DCIM & IPAM Superusers',
          role: 'admin',
        },
        {
          cn: 'netbox-operator',
          gidNumber: 10241,
          description: 'NetBox DCIM & IPAM Editors and Inventory Operators',
          role: 'operator',
        },
        {
          cn: 'netbox-readonly',
          gidNumber: 10242,
          description: 'NetBox DCIM & IPAM Read-Only Viewers',
          role: 'readonly',
        },
      ],
    },
    menuEntry: {
      title: 'NetBox DCIM & IPAM',
      path: '/services/netbox',
      icon: 'Network',
    },
  },
  {
    id: 'librenms',
    name: 'LibreNMS SNMP, LLDP & Health Monitoring',
    version: '25.11.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    description:
      'Full-featured SNMP, LLDP/CDP/FDB topology discovery, optical DOM/sensor telemetry, and real-time alerting running cleanly inside K3s (MariaDB + Valkey + RRDcached + Dispatcher + Syslog/Trap receivers, OpenLDAP SSO via svc-librenms, Unbound Auto-DNS, and NetBox Triad sync).',
    author: 'LibreNMS Community / EluvixOS Core',
    systemdUnits: [],
    privileges: ['k3s.cluster', 'services.librenms', 'network.interfaces', 'services.dns'],
    ldapIntegration: {
      enabledByDefault: true,
      serviceAccountCn: 'svc-librenms',
      inheritApplianceRoleGroups: true,
      envPrefix: 'LIBRENMS_LDAP_',
      groups: [
        {
          cn: 'librenms-admin',
          gidNumber: 10250,
          description: 'LibreNMS Global Administrators',
          role: 'admin',
        },
        {
          cn: 'librenms-operator',
          gidNumber: 10251,
          description: 'LibreNMS Device & Alert Operators',
          role: 'operator',
        },
        {
          cn: 'librenms-readonly',
          gidNumber: 10252,
          description: 'LibreNMS Read-Only Monitoring Viewers',
          role: 'readonly',
        },
      ],
    },
    menuEntry: {
      title: 'LibreNMS Monitoring',
      path: '/services/librenms',
      icon: 'Activity',
    },
  },
  {
    id: 'topology-studio',
    name: 'Topology Studio (Multi-Host Fabric & Cable Editor)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: [],
    description:
      'Interactive Eluvix-style node & physical cable fabric editor linking WAN circuits, Edge NGFWs, K3s/Storage/Vault/Satellite hosts, VLANs, VPN overlays, and Kubernetes Ingress/CRDs with strict Green/Yellow/Red health detection, LibreNMS LLDP telemetry, and NetBox Triad sync.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['network.interfaces', 'system.config.write'],
    menuEntry: {
      title: 'Topology Studio',
      path: '/topology',
      icon: 'GitBranch',
    },
  },
  {
    id: 'netflow-collector',
    name: 'NetFlow, IPFIX & sFlow Collector Studio',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: [],
    description:
      'High-speed native NetFlow v5/v9, IPFIX (RFC 7011), and sFlow v5 collector with eBPF/conntrack self-export, UDP fan-out replication, compressed Zstd/ClickHouse analytics, multi-source DNS/SNMP/GeoIP/K3s/Threat enrichment, FQL query engine, and real-time anomaly SOAR/XDP mitigation.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['reporting.flows', 'system.config.write'],
    menuEntry: {
      title: 'NetFlow Collector',
      path: '/reporting/netflow',
      icon: 'Activity',
    },
  },
  {
    id: 'ai-copilot',
    name: 'AI Network Copilot',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Multi-provider AI Network Copilot supporting Antigravity (Gemini), Ollama, Claude Code, Codex (OpenAI), and vLLM for interactive nftables rule synthesis, configuration security auditing, and Suricata/syslog threat log explanation.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['firewall.rules', 'system.config.write'],
    menuEntry: {
      title: 'AI Copilot',
      path: '/ai',
      icon: 'Sparkles',
    },
  },
  {
    id: 'docs-portal',
    name: 'Offline Documentation Portal (26 Guides)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'On-demand offline copy of all 26 EluvixOS documentation guides (~1.2 MB compressed) installed into /var/lib/eluvixos/docs-portal. Not shipped in base images; falls back to https://eluvix.com/docs when not installed.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.status.read'],
    menuEntry: {
      title: 'Documentation',
      path: '/docs',
      icon: 'BookOpen',
    },
  },
  {
    id: 'suricata-ids',
    name: 'Suricata IDS/IPS Engine',
    version: '7.0.8',
    category: 'extension',
    defaultEnabled: false,
    description:
      'High-speed multi-threaded Suricata 7 IDS/IPS engine with NFQUEUE inline bypass/fail-open protection, Emerging Threats Open rulesets, and Eve JSON alerts.',
    author: 'OISF / EluvixOS Core',
    systemdUnits: ['suricata.service'],
    privileges: ['firewall.rules', 'security.forensics'],
    packages: {
      debian: ['suricata'],
      alpine: ['suricata'],
      arch: ['suricata'],
    },
    cliBinaries: ['suricata', 'suricatasc'],
    menuEntry: {
      title: 'Suricata IDS/IPS',
      path: '/security/ids',
      icon: 'ShieldAlert',
    },
  },
  {
    id: 'crowdsec-bouncer',
    name: 'CrowdSec Collaborative IPS & nftables Bouncer',
    version: '1.6.4',
    category: 'extension',
    defaultEnabled: false,
    description:
      'CrowdSec behavior analysis engine and real-time nftables remediation bouncer fed by Suricata, SSH, and web logs.',
    author: 'CrowdSec / EluvixOS Core',
    systemdUnits: ['crowdsec.service', 'crowdsec-firewall-bouncer.service'],
    privileges: ['firewall.rules', 'system.monitoring'],
    packages: {
      debian: ['crowdsec', 'crowdsec-firewall-bouncer'],
      alpine: ['crowdsec'],
      arch: ['crowdsec'],
    },
    cliBinaries: ['cscli'],
    menuEntry: {
      title: 'CrowdSec Bouncer',
      path: '/security/crowdsec',
      icon: 'Radio',
    },
  },
  {
    id: 'fail2ban',
    name: 'Fail2ban Intrusion Prevention',
    version: '1.1.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Automated nftables brute-force and intrusion prevention covering SSH, EluvixOS Console/Controller, OpenLDAP, Headscale, and pluggable service jails.',
    author: 'Fail2ban / EluvixOS Core',
    systemdUnits: ['fail2ban.service'],
    privileges: ['firewall.rules', 'security.ids'],
    packages: {
      debian: ['fail2ban', 'python3-systemd'],
      alpine: ['fail2ban'],
      arch: ['fail2ban'],
    },
    cliBinaries: ['fail2ban-client'],
    menuEntry: {
      title: 'Fail2ban Intrusion Ban',
      path: '/security/fail2ban',
      icon: 'Ban',
    },
  },
  {
    id: 'frr-routing',
    name: 'FRRouting Dynamic Routing (BGP / OSPF / BFD)',
    version: '10.2.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Enterprise BGPv4/MP-BGP, OSPFv2/OSPFv3, and BFD control plane via FRRouting, including automated K3s ServiceLB BGP peer stitching.',
    author: 'FRRouting / EluvixOS Core',
    systemdUnits: ['frr.service'],
    privileges: ['network.routing'],
    packages: {
      debian: ['frr', 'frr-pythontools'],
      alpine: ['frr'],
      arch: ['frr'],
    },
    cliBinaries: ['vtysh'],
    menuEntry: {
      title: 'Dynamic Routing (FRR)',
      path: '/routing/dynamic',
      icon: 'Compass',
    },
    edgeUki: {
      description: 'Enables policy routing multiple tables, ECMP multipath, and VRF kernel support in Edge UKI builds',
      kconfig: [
        'CONFIG_IP_MULTIPLE_TABLES=y',
        'CONFIG_IP_ROUTE_MULTIPATH=y',
        'CONFIG_IPV6_MULTIPLE_TABLES=y',
        'CONFIG_NET_VRF=y',
      ],
    },
  },
  {
    id: 'bgp-looking-glass',
    name: 'BGP Looking Glass',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['frr-routing'],
    description:
      'Interactive BGP Looking Glass (route lookup, AS-path/community search, RPKI status, and ping/traceroute/mtr probes) with optional public read-only portal & JSON API.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['network.routing'],
    packages: {
      debian: ['iputils-ping', 'traceroute', 'mtr-tiny'],
      alpine: ['iputils', 'traceroute', 'mtr'],
      arch: ['iputils', 'traceroute', 'mtr'],
    },
    cliBinaries: ['vtysh'],
    menuEntry: {
      title: 'BGP Looking Glass',
      path: '/routing/looking-glass',
      icon: 'Search',
    },
  },
  {
    id: 'openvpn',
    name: 'OpenVPN 2.6 Data Channel Offload (DCO) Server',
    version: '2.6.12',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Kernel-accelerated OpenVPN 2.6 DCO server with per-client CSO overrides, automated PKI profile export, and TLS authentication.',
    author: 'OpenVPN / EluvixOS Core',
    systemdUnits: ['openvpn-server@axonwall.service'],
    privileges: ['vpn.admin', 'network.interfaces'],
    packages: {
      debian: ['openvpn'],
      alpine: ['openvpn'],
      arch: ['openvpn'],
    },
    cliBinaries: ['openvpn'],
    menuEntry: {
      title: 'OpenVPN (DCO)',
      path: '/vpn/openvpn',
      icon: 'KeyRound',
    },
  },
  {
    id: 'ipsec-strongswan',
    name: 'strongSwan IKEv2 / IPsec Site-to-Site & Roadwarrior',
    version: '5.9.14',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Hardware-accelerated strongSwan swanctl IKEv2 IPsec tunnel orchestrator with VTI routed tunnels, DPD, and PSK/X.509 authentication.',
    author: 'strongSwan / EluvixOS Core',
    systemdUnits: ['strongswan-starter.service'],
    privileges: ['vpn.admin', 'network.routing'],
    packages: {
      debian: ['strongswan', 'strongswan-swanctl'],
      alpine: ['strongswan'],
      arch: ['strongswan'],
    },
    cliBinaries: ['swanctl'],
    menuEntry: {
      title: 'IPsec (strongSwan)',
      path: '/vpn/ipsec',
      icon: 'ShieldCheck',
    },
  },
  {
    id: 'captive-portal',
    name: 'Captive Portal & Guest Network Gateway',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Zone-scoped captive portal authentication gateway with per-client session/idle timeouts, MAC/IP bypass lists, and bandwidth quotas.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['firewall.rules', 'system.users'],
    menuEntry: {
      title: 'Captive Portal',
      path: '/security/captive-portal',
      icon: 'Users',
    },
  },
  {
    id: 'tls-decryption',
    name: 'TLS Inspection & MITM Decryption Proxy',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Transparent TLS inspection proxy for deep Suricata L7 inspection with configurable internal CA signing and healthcare/banking bypass allowlists.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['security.certificates', 'firewall.rules'],
    menuEntry: {
      title: 'TLS Decryption',
      path: '/security/tls-decryption',
      icon: 'Eye',
    },
  },
  {
    id: 'identity-aware-proxy',
    name: 'Zero-Trust Identity-Aware Proxy (IAP)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Session-verified Zero-Trust reverse proxy exposing internal web applications behind EluvixOS RBAC roles and SSO policies.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    packages: {
      debian: ['caddy'],
      alpine: ['caddy'],
      arch: ['caddy'],
    },
    privileges: ['system.users', 'firewall.rules'],
    menuEntry: {
      title: 'Identity-Aware Proxy',
      path: '/security/iap',
      icon: 'Lock',
    },
  },
  {
    id: 'directory-ldap',
    name: 'Embedded OpenLDAP & SSSD Identity Directory',
    version: '2.5.18',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Embedded OpenLDAP (slapd) + SSSD identity provider federating Linux/SSH, console RBAC, HA Syncrepl replication, FreeRADIUS, NetBox, LibreNMS, and VOW.',
    author: 'OpenLDAP / SSSD / EluvixOS Core',
    provides: ['directory'],
    systemdUnits: ['slapd.service', 'sssd.service'],
    privileges: ['system.users', 'system.config.write'],
    packages: {
      debian: ['slapd', 'ldap-utils', 'sssd-ldap', 'sssd-tools', 'libnss-sss', 'libpam-sss'],
      alpine: [
        'openldap',
        'openldap-back-mdb',
        'openldap-clients',
        'openldap-overlay-syncprov',
        'openldap-overlay-ppolicy',
        'openldap-overlay-unique',
        'openldap-overlay-accesslog',
        'sssd',
      ],
      arch: ['openldap', 'sssd'],
    },
    cliBinaries: ['slapd', 'ldapsearch', 'sssctl'],
    menuEntry: {
      title: 'OpenLDAP Directory',
      path: '/system/users',
      icon: 'Users',
    },
  },
  {
    id: 'enterprise-sso',
    name: 'Enterprise OIDC SSO (Okta / Entra ID / Google)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'OpenID Connect single sign-on integration mapping identity provider groups directly onto EluvixOS RBAC roles.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.users', 'system.config.write'],
    menuEntry: {
      title: 'Enterprise SSO',
      path: '/system/sso',
      icon: 'Building2',
    },
  },
  {
    id: 'firewall-importer',
    name: 'Firewall Migration Studio (7-Platform Importer)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'On-demand configuration importer translating OPNsense, pfSense, VyOS, MikroTik, Cisco ASA, iptables, and firewalld backups into EluvixOS DesiredState.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.config.write', 'firewall.rules'],
    menuEntry: {
      title: 'Firewall Importer',
      path: '/system/import',
      icon: 'FileText',
    },
  },
  {
    id: 'mcp-ai-control',
    name: 'MCP Security AI Control Plane & Tactical Leases',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Model Context Protocol (MCP) server, scoped API keys, time-bounded tactical firewall leases, and cryptographic audit chain for autonomous AI operators.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['firewall.rules', 'system.config.write'],
    menuEntry: {
      title: 'MCP Security AI Control',
      path: '/system/mcp',
      icon: 'KeyRound',
    },
  },
  {
    id: 'custom-kernel-studio',
    name: 'Axonwall Studio (Custom UKI & Hardened Kernel Builder)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Axonwall Studio combines custom Zero-Shell UKI image building (with static binaries, configs, and companion services), live UKI API configuration, and KSPP-hardened host kernel compilation.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.hardware', 'system.config.write'],
    packages: {
      debian: ['build-essential', 'bc', 'bison', 'flex', 'libssl-dev', 'libelf-dev', 'dwarves', 'zstd'],
      alpine: ['alpine-sdk', 'bc', 'bison', 'flex', 'openssl-dev', 'elfutils-dev'],
      arch: ['base-devel', 'bc', 'pahole'],
    },
    cliBinaries: ['make', 'pahole'],
    menuEntry: {
      title: 'Axonwall Studio',
      path: '/system/kernel',
      icon: 'Cpu',
    },
  },
  {
    id: 'high-availability',
    name: '2-Host High Availability (Keepalived + conntrackd)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Active/Passive 2-node clustering with VRRP v2/v3 virtual IPs, stateful conntrackd flow synchronization, mTLS PKI state push, and SQLite/ZFS/K3s sync.',
    author: 'Keepalived / Netfilter / EluvixOS Core',
    systemdUnits: ['keepalived.service', 'conntrackd.service'],
    privileges: ['network.routing', 'firewall.rules', 'system.config.write'],
    packages: {
      debian: ['keepalived', 'conntrackd'],
      alpine: ['keepalived', 'conntrack-tools'],
      arch: ['keepalived', 'conntrack-tools'],
    },
    cliBinaries: ['keepalived', 'conntrackd'],
    menuEntry: {
      title: 'High Availability (HA)',
      path: '/ha',
      icon: 'ArrowRightLeft',
    },
  },
  {
    id: 'fleet-controller',
    name: 'Multi-Appliance Fleet & Satellite Hub',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Centralized hub controller for enrolling, monitoring, pushing DesiredState updates, and orchestrating Edge UKI & remote EluvixOS satellites.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.config.write', 'system.monitoring'],
    menuEntry: {
      title: 'Fleet & Satellites',
      path: '/fleet',
      icon: 'Wifi',
    },
  },
  {
    id: 'etckeeper-audit',
    name: 'Etckeeper (/etc Git Audit & Rollback)',
    version: '1.18.22',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Automatic Git versioning of /etc configuration mutations with commit diffs, history browser, and pre/post-apply change attribution.',
    author: 'Etckeeper / EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.config.write', 'system.status.read'],
    packages: {
      debian: ['etckeeper', 'git'],
      alpine: ['etckeeper', 'git'],
      arch: ['etckeeper', 'git'],
    },
    cliBinaries: ['etckeeper', 'git'],
    menuEntry: {
      title: 'Etckeeper (/etc Audit & Diffs)',
      path: '/system/etckeeper',
      icon: 'GitBranch',
    },
  },
  {
    id: 'smartmontools',
    name: 'S.M.A.R.T. Disk Health Monitor (smartmontools)',
    version: '7.4.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: [],
    description:
      'Hardware NVMe, SATA, SAS, and USB-SAT S.M.A.R.T. telemetry inspector, attribute & wear-level monitor, smartd supervisor, and short/long self-test runner.',
    author: 'smartmontools / EluvixOS Core',
    systemdUnits: ['smartmontools.service'],
    privileges: ['system.hardware', 'system.status.read'],
    packages: {
      debian: ['smartmontools'],
      alpine: ['smartmontools'],
      arch: ['smartmontools'],
    },
    cliBinaries: ['smartctl'],
    menuEntry: {
      title: 'S.M.A.R.T. Disk Health',
      path: '/system/smart',
      icon: 'HardDrive',
    },
  },
  {
    id: 'fclones',
    name: 'Fclones Duplicate File Finder & Deduplicator',
    version: '0.35.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: [],
    description:
      'Fast parallel duplicate file finder and deduplicator (https://github.com/pkolaczk/fclones). Scans directories for identical files and safely removes, hard-links, soft-links, or reflinks duplicates to reclaim disk space on ZFS, ext4, XFS, and Btrfs.',
    author: 'Piotr Kołaczkowski / EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.hardware', 'system.status.read'],
    cliBinaries: ['fclones'],
  },
  {
    id: 'zfs-tools',
    name: 'OpenZFS Snapshot, Replication & Usage Tools (Sanoid / Syncoid)',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-nas'],
    description:
      'Extended OpenZFS operations suite on top of core-nas: policy-driven snapshots & health monitoring (sanoid), resilient incremental SSH replication (syncoid), snapshot search (findoid), and stream helpers (mbuffer, pv, lzop, zstd). Companion standalone CDDL zfsdu TUI (https://gitlab.datazone.de/kidev/zfsdu) can be added as a pinned external binary once published.',
    author: 'Jim Salter / EluvixOS Core',
    systemdUnits: ['sanoid.timer'],
    privileges: ['storage.zfs'],
    packages: {
      debian: ['sanoid', 'mbuffer', 'pv', 'lzop', 'zstd'],
      alpine: ['sanoid', 'mbuffer', 'pv', 'lzop', 'zstd'],
      arch: ['sanoid', 'mbuffer', 'pv', 'lzop', 'zstd'],
    },
    cliBinaries: ['sanoid', 'syncoid', 'findoid', 'mbuffer', 'pv', 'lzop', 'zstd'],
  },
  {
    id: 'web-terminal',
    name: 'Browser Web Shell & PTY Console',
    version: '1.0.0',
    category: 'extension',
    defaultEnabled: false,
    description:
      'Interactive browser-based PTY terminal and hardware sensor console. Disable in high-security deployments to enforce SSH-only operator access.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.hardware', 'system.superuser'],
    menuEntry: {
      title: 'Web Shell & Sensors',
      path: '/system/terminal',
      icon: 'Terminal',
    },
  },
  {
    id: 'packet-diagnostics',
    name: 'Packet Capture & Rule Path Tracer',
    version: '4.99.5',
    category: 'extension',
    defaultEnabled: false,
    description:
      'On-demand live tcpdump PCAP capture engine, downloadable capture buffer, and nftables synthetic packet rule-path tracer.',
    author: 'Tcpdump / EluvixOS Core',
    systemdUnits: [],
    privileges: ['diagnostics.read', 'network.interfaces'],
    packages: {
      debian: ['tcpdump'],
      alpine: ['tcpdump'],
      arch: ['tcpdump'],
    },
    cliBinaries: ['tcpdump'],
    menuEntry: {
      title: 'Live Packet Capture',
      path: '/diagnostics/packet-capture',
      icon: 'Binary',
    },
  },
  // Batch 1 completion: the nft four are loaded from their canonical
  // `plugin.json` in the `axonwall/plugins` submodule (see the
  // `catalog/*.json` imports above). The literals are deleted; the
  // manifests are validated against PluginManifestSchema at module load
  // so a malformed `plugin.json` fails loudly instead of silently
  // dropping a plugin from the catalog.
  // quick-certs (capability program slices 1.9-1.11): mkcert is
  // already in the Debian/Alpine flavor package lists; this manifest
  // makes the facility a first-class opt-in plugin. The root key is
  // daemon-custodied (0700 CAROOT, 0600 key, lazy generation, never
  // in backups) -- see engine/quickcerts.go.
  {
    id: 'quick-certs',
    name: 'mkcert Quick Certificates',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: [],
    provides: ['quick-certs'],
    description:
      'Lab/internal quick TLS certificates from a daemon-custodied mkcert root. Name-unconstrained root with no revocation: not a production CA, and it cannot sign a FreeIPA external CA.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.certificates'],
    packages: {
      debian: ['mkcert', 'libnss3-tools'],
      alpine: ['mkcert', 'nss-tools'],
      arch: ['mkcert', 'nss'],
    },
    cliBinaries: ['mkcert'],
    menuEntry: { title: 'Quick Certificates', path: '/system/quick-certs', icon: 'ShieldCheck' },
  },
  // freeipa (capability program Phase 4, slice 4.4, plugin id per
  // D7): enterprise identity tier, strictly a Helm chart in k3s
  // (axonwall/charts freeipa 0.1.3, one release per server). Provides
  // the directory/kerberos/dns-authority/ca rows; conflicts with
  // directory-ldap (shadowed at cutover, never co-resident on host
  // 389/636 -- the fence is the identity.backend flip, so migration
  // can install FreeIPA while OpenLDAP stays frozen-intact).
  // SPIKE-GATED (D18): runtime under hostUsers:false unverified
  // until the hardware spike reads out; enabling describes intent.
  {
    id: 'freeipa',
    name: 'FreeIPA Enterprise Identity',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    provides: ['directory', 'kerberos', 'dns-authority', 'ca'],
    conflicts: ['directory-ldap'],
    description:
      'FreeIPA directory, Kerberos, integrated DNS, and Dogtag CA as a Helm chart in k3s (super mode). Realm/domain are permanent; CA is operator-optional (integrated Dogtag, external subordinate CA, or ca-less leafs; mkcert cannot sign the external CA). Runtime spike-gated until hardware verification.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.users', 'system.config.write'],
    menuEntry: { title: 'FreeIPA Identity', path: '/services/freeipa', icon: 'KeyRound' },
  },
  // enterprise-mail (capability program Phase 5 scaffold): mailbox
  // stack as a Helm chart in k3s behind the mail-gateway edge
  // (D16). Engine SPIKE-GATED on the 0C spike (mailcow vs
  // docker-mailserver deliberately unchosen); the manifest and
  // DesiredState section record intent, the compiler emits no
  // deployable chart reference until 5.1 lands. No conflicts:
  // mail-gateway remains the edge MX filter in this tier.
  {
    id: 'enterprise-mail',
    name: 'Enterprise Mail (scaffold)',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    provides: ['mail'],
    conflicts: [],
    description:
      'Enterprise mailbox stack in k3s behind the mail-gateway edge. SCAFFOLD: engine selection is spike-gated (0C) and no chart deploys yet; enabling records intent only.',
    author: 'EluvixOS Core',
    systemdUnits: [],
    privileges: ['services.mail', 'system.config.write'],
    menuEntry: { title: 'Enterprise Mail', path: '/services/enterprise-mail', icon: 'Mail' },
  },
  validatePluginManifest(mailGatewayManifest),
  validatePluginManifest(cachingProxyManifest),
  validatePluginManifest(netbootPxeManifest),
  validatePluginManifest(reverseProxyWafManifest),
  validatePluginManifest(decknexusManifest),
  validatePluginManifest(dnsAuthorityManifest),
  validatePluginManifest(qemuGuestAgentManifest),
  {
    id: 'gatus-ntfy',
    name: 'Gatus Synthetic Probing + ntfy Push Alerts',
    version: '5.16.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    description:
      'Automated blackbox HTTP/TLS-expiry/TCP/ICMP probing (Gatus) wired to self-hosted ntfy push notifications, Discord/Slack, and AxonWall DesiredState auto-discovery.',
    author: 'TwiN / binwiederhier / EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.monitoring', 'system.config.write'],
    menuEntry: {
      title: 'Alerting & Status',
      path: '/reporting/alerting',
      icon: 'BellRing',
    },
  },
  {
    id: 'alert-stack',
    name: 'Alertmanager + vmalert + K8s Event Watcher',
    version: '0.28.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    description:
      'Central Prometheus/VictoriaMetrics alert correlation (Alertmanager), vmalert SLO/VIP/disk rules, and K8s event watcher alerting on CrashLoopBackOff, FailedMount, OOMKilled, and Certificate failures.',
    author: 'Prometheus / VictoriaMetrics / EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.monitoring', 'system.config.write'],
    menuEntry: {
      title: 'Alerting & Status',
      path: '/reporting/alerting',
      icon: 'BellRing',
    },
  },
  {
    id: 'glitchtip',
    name: 'GlitchTip Application Error Tracking (Sentry-Compatible)',
    version: '4.2.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s'],
    description:
      'Self-hosted Sentry-SDK-compatible error and performance tracker capturing Next.js/Go frontend & API exceptions (like React #441 or TLS errors) with PostgreSQL and Valkey.',
    author: 'GlitchTip / EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.monitoring', 'system.config.write'],
    menuEntry: {
      title: 'Alerting & Status',
      path: '/reporting/alerting',
      icon: 'BellRing',
    },
  },
  {
    id: 'beaver-log-ingest',
    name: 'Beaver Log Ingest (rsyslog/syslog-ng, TLS)',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    provides: ['log-ingest'],
    description:
      'Centralized syslog consumption for the Beaver log server: TLS (6514) first, TCP/UDP 514 optional, per-host local archive plus disk-assisted forwarding to Loki. Runs on the host daemon, no k3s required, so a home network can ingest without the full stack.',
    author: 'EluvixOS Core',
    systemdUnits: ['rsyslog.service'],
    privileges: ['system.monitoring', 'system.config.write'],
    packages: {
      debian: ['rsyslog', 'rsyslog-gnutls'],
      alpine: ['rsyslog', 'rsyslog-tls'],
      arch: ['rsyslog'],
    },
    menuEntry: {
      title: 'Log Server',
      path: '/reporting/logs',
      icon: 'ScrollText',
    },
  },
  {
    id: 'beaver-loki',
    name: 'Beaver Loki + Immutable S3 Archive',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: ['core-k3s', 'beaver-log-ingest'],
    provides: ['log-archive'],
    description:
      'Grafana Loki in k3s (label-indexed, S3-native chunks) as the queryable log destination alongside monitoring, with an immutable S3 archive (object lock, deny-delete bucket policy) as the final destination. OpenSearch is deliberately not the lean default.',
    author: 'Grafana Labs / EluvixOS Core',
    systemdUnits: [],
    privileges: ['system.monitoring', 'system.config.write'],
    menuEntry: {
      title: 'Log Server',
      path: '/reporting/logs',
      icon: 'ScrollText',
    },
  },
];

export function resolveCapabilities(state?: Partial<DesiredState>): CoreCapabilities {
  return {
    firewallEnabled: isPluginEnabled('core-firewall', state),
    nasEnabled: isPluginEnabled('core-nas', state),
    k3sEnabled: isPluginEnabled('core-k3s', state),
    virtEnabled: isPluginEnabled('core-virt', state),
    vigilanteEnabled: isPluginEnabled('core-vigilante', state),
  };
}

export function validatePluginManifest(manifest: unknown): PluginManifest {
  return PluginManifestSchema.parse(manifest);
}

export function findPluginById(id: string): PluginManifest | undefined {
  return BUILTIN_PLUGINS.find((p) => p.id === id);
}

/**
 * Capability rows and the plugins that can fill them (slice 1.2).
 * Multiple providers per row is the two-tier model: the DesiredState
 * backend enum picks the active one; this map makes the choice (and
 * the shadowed tier) legible to the console and to validation.
 */
export function capabilityProviders(
  plugins: PluginManifest[] = BUILTIN_PLUGINS,
): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const plugin of plugins) {
    for (const cap of plugin.provides ?? []) {
      const ids = out.get(cap) ?? [];
      ids.push(plugin.id);
      out.set(cap, ids);
    }
  }
  return out;
}

export interface ShadowedPlugin {
  pluginId: string;
  capability: string;
  shadowedBy: string;
  reason: string;
}

/**
 * Plugins shadowed by the active backend selection: present in the
 * catalog, but the selected tier owns their capability row. Today
 * that is directory-ldap under the FreeIPA backend (and, once the
 * dns-authority backend enum lands, the lightweight DNS row under
 * FreeIPA DNS). Shadowing is display + validation input, never a
 * silent disable: DesiredState validation rejects co-enabling them.
 */
export function shadowedPluginsForState(
  state?: Partial<DesiredState> | null,
): ShadowedPlugin[] {
  const out: ShadowedPlugin[] = [];
  if (state?.identity?.backend === 'freeipa') {
    out.push({
      pluginId: 'directory-ldap',
      capability: 'directory',
      shadowedBy: 'freeipa',
      reason: 'FreeIPA provides Directory; directory-ldap is shadowed in super mode',
    });
  }
  return out;
}

const PLUGIN_PRIVILEGE_ALIASES: Record<string, string[]> = {
  'firewall.rules': ['firewall.rules.write'],
  'network.routing': ['routing.write'],
  'network.interfaces': ['interfaces.write'],
  'vpn.admin': ['vpn.wireguard.write'],
  'vpn.tailscale': ['vpn.wireguard.write'],
  'system.monitoring': ['system.config.write'],
  'system.power': ['system.reboot'],
  'system.hardware': ['system.config.write'],
  'system.certificates': ['system.config.write'],
  'reporting.flows': ['system.config.write'],
  'services.haproxy': ['system.config.write'],
  'services.freeradius': ['system.config.write'],
  'services.netbox': ['system.config.write'],
  'services.librenms': ['system.config.write'],
  'services.dns': ['system.config.write'],
  'services.mail': ['system.config.write'],
};

export function isPluginAllowed(manifest: PluginManifest, grantedPrivileges: string[]): boolean {
  if (grantedPrivileges.includes('system.superuser') || grantedPrivileges.includes('*')) {
    return true;
  }
  return manifest.privileges.every((priv) => {
    if (grantedPrivileges.includes(priv)) return true;
    // Hunt #2 S5-S1: a granted parent prefix ('system', 'firewall')
    // used to satisfy every child privilege. Grants must now be exact
    // (or via the explicit alias table above); only system.superuser /
    // '*' are wildcards.
    const mapped = PLUGIN_PRIVILEGE_ALIASES[priv];
    if (mapped && mapped.some((m) => grantedPrivileges.includes(m))) return true;
    return false;
  });
}

export function getPluginDependencies(pluginId: string): string[] {
  const manifest = findPluginById(pluginId);
  return manifest?.dependencies ?? [];
}

export function getDependentPlugins(pluginId: string): PluginManifest[] {
  return BUILTIN_PLUGINS.filter((p) => (p.dependencies ?? []).includes(pluginId));
}

export function arePluginDependenciesMet(
  pluginId: string,
  state?: Partial<DesiredState> | null
): { met: boolean; missing: string[] } {
  const deps =
    pluginId === 'librenms' && state?.librenms?.mode === 'external'
      ? []
      : getPluginDependencies(pluginId);
  if (deps.length === 0) {
    return { met: true, missing: [] };
  }
  const missing = deps.filter((depId) => !isPluginEnabled(depId, state));
  return {
    met: missing.length === 0,
    missing,
  };
}

function isCoreRoleEnabledState(
  capEnabled: boolean | undefined,
  svcEnabled: boolean | undefined,
  plugins: DesiredState['plugins'],
  pluginId: string,
): boolean {
  const entry = plugins?.find((p) => p.id === pluginId);
  if (entry?.enabled === false) return false;
  if (capEnabled === false || svcEnabled === false) return false;
  if (capEnabled === true || svcEnabled === true) return true;
  return Boolean(entry?.enabled);
}

function isServiceExtensionEnabled(
  svcEnabled: boolean | undefined,
  plugins: DesiredState['plugins'],
  pluginId: string,
): boolean {
  const entry = plugins?.find((p) => p.id === pluginId);
  if (entry?.enabled === false) return false;
  if (svcEnabled !== undefined) return svcEnabled;
  return Boolean(entry?.enabled);
}

export function isPluginEnabled(pluginId: string, state?: Partial<DesiredState> | null): boolean {
  if (!state) {
    return pluginId === 'core-firewall';
  }

  // Enforce plugin dependencies first (e.g., vigilant-octo-waffle requires core-k3s)
  const deps =
    pluginId === 'librenms' && state.librenms?.mode === 'external'
      ? []
      : getPluginDependencies(pluginId);
  for (const depId of deps) {
    if (depId !== pluginId && !isPluginEnabled(depId, state)) {
      return false;
    }
  }

  // Check core roles
  if (pluginId === 'core-firewall') {
    const entry = state.plugins?.find((p) => p.id === 'core-firewall');
    return state.capabilities?.firewallEnabled !== false && (entry ? entry.enabled !== false : true);
  }
  if (pluginId === 'core-nas') {
    return isCoreRoleEnabledState(state.capabilities?.nasEnabled, state.nas?.enabled, state.plugins, 'core-nas');
  }
  if (pluginId === 'core-k3s') {
    return isCoreRoleEnabledState(state.capabilities?.k3sEnabled, state.k3s?.enabled, state.plugins, 'core-k3s');
  }
  if (pluginId === 'core-virt') {
    return isCoreRoleEnabledState(state.capabilities?.virtEnabled, state.virt?.enabled, state.plugins, 'core-virt');
  }
  if (pluginId === 'core-vigilante') {
    return isCoreRoleEnabledState(
      state.capabilities?.vigilanteEnabled,
      state.vigilante?.enabled,
      state.plugins,
      'core-vigilante',
    );
  }

  if (pluginId === 'cli-workstation') {
    return Boolean(state.plugins?.some((p) => p.id === 'cli-workstation' && p.enabled));
  }

  if (pluginId === 'host-malware-rootkit') {
    return isServiceExtensionEnabled(state.hostDefense?.enabled, state.plugins, 'host-malware-rootkit');
  }

  // EluvixOS Blackbox: Extreme eBPF Threat-LLM Harvester is strictly opt-in
  if (pluginId === 'ebpf-threat-harvester') {
    return isServiceExtensionEnabled(state.threatHarvester?.enabled, state.plugins, 'ebpf-threat-harvester');
  }

  // Check specific service/extension plugins (auto-preserving pre-existing DesiredState configs)
  if (pluginId === 'vigilant-octo-waffle') {
    return isServiceExtensionEnabled(state.vow?.enabled, state.plugins, 'vigilant-octo-waffle');
  }
  if (pluginId === 'eluvix') {
    return isServiceExtensionEnabled(state.eluvix?.enabled, state.plugins, 'eluvix');
  }
  if (pluginId === 'netbox') {
    return isServiceExtensionEnabled(state.netbox?.enabled, state.plugins, 'netbox');
  }
  if (pluginId === 'librenms') {
    return isServiceExtensionEnabled(state.librenms?.enabled, state.plugins, 'librenms');
  }
  if (pluginId === 'topology-studio') {
    return isServiceExtensionEnabled(state.topology?.enabled, state.plugins, 'topology-studio');
  }
  if (pluginId === 'netflow-collector') {
    return isServiceExtensionEnabled(state.netflow?.enabled, state.plugins, 'netflow-collector');
  }
  if (pluginId === 'ai-copilot') {
    return isServiceExtensionEnabled(state.ai?.enabled, state.plugins, 'ai-copilot');
  }
  if (pluginId === 'nut-ups') {
    return isServiceExtensionEnabled(state.ups?.enabled, state.plugins, 'nut-ups');
  }
  if (pluginId === 'headscale') {
    return isServiceExtensionEnabled(state.headscale?.enabled, state.plugins, 'headscale');
  }
  if (pluginId === 'rosenpass') {
    return isServiceExtensionEnabled(state.rosenpass?.enabled, state.plugins, 'rosenpass');
  }
  if (pluginId === 'haproxy') {
    return isServiceExtensionEnabled(state.haproxy?.enabled, state.plugins, 'haproxy');
  }
  if (pluginId === 'freeradius') {
    return isServiceExtensionEnabled(state.freeradius?.enabled, state.plugins, 'freeradius');
  }
  if (pluginId === 'snmp') {
    return isServiceExtensionEnabled(state.snmp?.enabled, state.plugins, 'snmp');
  }
  if (pluginId === 'coroot-ebpf-apm') {
    return isServiceExtensionEnabled(state.observability?.ebpfApm?.enabled, state.plugins, 'coroot-ebpf-apm');
  }
  if (pluginId === 'suricata-ids') {
    return isServiceExtensionEnabled(state.suricata?.enabled, state.plugins, 'suricata-ids');
  }
  if (pluginId === 'crowdsec-bouncer') {
    return isServiceExtensionEnabled(state.crowdsec?.enabled, state.plugins, 'crowdsec-bouncer');
  }
  if (pluginId === 'fail2ban') {
    return isServiceExtensionEnabled(state.fail2ban?.enabled, state.plugins, 'fail2ban');
  }
  if (pluginId === 'frr-routing') {
    return isServiceExtensionEnabled(state.frr?.enabled, state.plugins, 'frr-routing');
  }
  if (pluginId === 'bgp-looking-glass') {
    return isServiceExtensionEnabled(state.lookingGlass?.enabled, state.plugins, 'bgp-looking-glass');
  }
  if (pluginId === 'openvpn') {
    return isServiceExtensionEnabled(state.openvpn?.enabled, state.plugins, 'openvpn');
  }
  if (pluginId === 'ipsec-strongswan') {
    return isServiceExtensionEnabled(state.ipsec?.enabled, state.plugins, 'ipsec-strongswan');
  }
  if (pluginId === 'captive-portal') {
    return isServiceExtensionEnabled(state.captivePortal?.enabled, state.plugins, 'captive-portal');
  }
  if (pluginId === 'tls-decryption') {
    return isServiceExtensionEnabled(
      state.tlsDecryption?.enabled ?? state.suricata?.tlsDecryption?.enabled,
      state.plugins,
      'tls-decryption',
    );
  }
  if (pluginId === 'identity-aware-proxy') {
    return isServiceExtensionEnabled(state.zeroTrust?.enabled, state.plugins, 'identity-aware-proxy');
  }
  if (pluginId === 'directory-ldap') {
    return isServiceExtensionEnabled(state.identity?.ldapEnabled, state.plugins, 'directory-ldap');
  }
  if (pluginId === 'enterprise-sso') {
    return isServiceExtensionEnabled(state.sso?.enabled, state.plugins, 'enterprise-sso');
  }
  if (pluginId === 'high-availability') {
    return isServiceExtensionEnabled(state.ha?.enabled, state.plugins, 'high-availability');
  }
  if (pluginId === 'fleet-controller') {
    const hasNodes = (state.fleet?.nodes?.length ?? 0) > 0;
    return isServiceExtensionEnabled(
      state.fleet?.enabled ?? (hasNodes ? true : undefined),
      state.plugins,
      'fleet-controller',
    );
  }
  if (pluginId === 'mcp-ai-control') {
    return isServiceExtensionEnabled(state.mcp?.enabled, state.plugins, 'mcp-ai-control');
  }
  if (pluginId === 'decknexus') {
    return isServiceExtensionEnabled(state.decknexus?.enabled, state.plugins, 'decknexus');
  }
  if (pluginId === 'dns-authority') {
    return isServiceExtensionEnabled(state.dnsAuthority?.enabled, state.plugins, 'dns-authority');
  }
  if (pluginId === 'quick-certs') {
    return isServiceExtensionEnabled(state.quickCerts?.enabled, state.plugins, 'quick-certs');
  }
  if (pluginId === 'freeipa') {
    return isServiceExtensionEnabled(state.freeipa?.enabled, state.plugins, 'freeipa');
  }
  if (pluginId === 'enterprise-mail') {
    return isServiceExtensionEnabled(state.enterpriseMail?.enabled, state.plugins, 'enterprise-mail');
  }
  if (pluginId === 'gatus-ntfy') {
    return isServiceExtensionEnabled(state.gatusNtfy?.enabled, state.plugins, 'gatus-ntfy');
  }
  if (pluginId === 'alert-stack') {
    return isServiceExtensionEnabled(state.alertStack?.enabled, state.plugins, 'alert-stack');
  }
  if (pluginId === 'glitchtip') {
    return isServiceExtensionEnabled(state.glitchtip?.enabled, state.plugins, 'glitchtip');
  }
  if (pluginId === 'beaver-log-ingest') {
    return isServiceExtensionEnabled(state.beaver?.enabled, state.plugins, 'beaver-log-ingest');
  }
  if (pluginId === 'beaver-loki') {
    return Boolean(
      state.beaver?.enabled &&
        state.beaver.loki?.enabled !== false &&
        isServiceExtensionEnabled(true, state.plugins, 'beaver-loki'),
    );
  }

  // Generic extension plugin check
  return Boolean(state.plugins?.some((p) => p.id === pluginId && p.enabled));
}

/**
 * Enables a plugin in DesiredState and automatically enables any required plugin dependencies
 * (such as enabling `core-k3s` when `vigilant-octo-waffle` is enabled).
 */
export function isHaConfigured(ha?: Partial<NonNullable<DesiredState['ha']>> | null): boolean {
  if (!ha) return false;
  if (Array.isArray(ha.vrrpInstances) && ha.vrrpInstances.length > 0) return true;
  if (typeof ha.syncInterface === 'string' && ha.syncInterface.trim() !== '') return true;
  if (typeof ha.peerAddress === 'string' && ha.peerAddress.trim() !== '') return true;
  if (typeof ha.peerIp === 'string' && ha.peerIp.trim() !== '') return true;
  return false;
}

export function enablePluginWithDependencies(
  pluginId: string,
  inputState: DesiredState
): { state: DesiredState; autoEnabledDependencies: string[] } {
  const next = structuredClone(inputState);
  const autoEnabledDependencies: string[] = [];

  const ensureCapabilities = (): CoreCapabilities => ({
    firewallEnabled: next.capabilities?.firewallEnabled !== false,
    nasEnabled: Boolean(next.capabilities?.nasEnabled ?? next.nas?.enabled),
    k3sEnabled: Boolean(next.capabilities?.k3sEnabled ?? next.k3s?.enabled),
    virtEnabled: Boolean(next.capabilities?.virtEnabled ?? next.virt?.enabled),
    vigilanteEnabled: Boolean(next.capabilities?.vigilanteEnabled ?? next.vigilante?.enabled),
  });

  const enableSingle = (id: string, isAutoDep = false) => {
    // Recursively enable dependencies first (external LibreNMS mode does not require K3s)
    const deps =
      id === 'librenms' && next.librenms?.mode === 'external' ? [] : getPluginDependencies(id);
    for (const depId of deps) {
      if (!isPluginEnabled(depId, next)) {
        enableSingle(depId, true);
      }
    }

    if (isAutoDep && !autoEnabledDependencies.includes(id)) {
      autoEnabledDependencies.push(id);
    }

    if (id === 'core-firewall') {
      next.capabilities = { ...ensureCapabilities(), firewallEnabled: true };
    } else if (id === 'core-nas') {
      next.capabilities = { ...ensureCapabilities(), nasEnabled: true };
      next.nas = next.nas ? { ...next.nas, enabled: true } : NasConfigSchema.parse({ enabled: true });
    } else if (id === 'core-virt') {
      next.capabilities = { ...ensureCapabilities(), virtEnabled: true };
      next.virt = next.virt ? { ...next.virt, enabled: true } : VirtConfigSchema.parse({ enabled: true });
    } else if (id === 'core-k3s') {
      next.capabilities = { ...ensureCapabilities(), k3sEnabled: true };
      next.k3s = next.k3s || {
        enabled: true,
        clusterCidr: '10.42.0.0/16',
        serviceCidr: '10.43.0.0/16',
        nodeIpInterface: 'lan',
        flannelBackend: 'wireguard-native',
        disableTraefik: false,
        disableLocalStorage: true,
        autoJoinHaPeer: true,
        enableUserNamespaces: true,
        bpfTokenProfiles: [],
        openEbs: {
          enabled: true,
          zfsLocalPvEnabled: true,
          zfsLocalPvPool: 'tank',
          zfsCompression: 'lz4',
          replicatedStorageEnabled: false,
          mayastorReady: false,
          defaultReplicaCount: 2,
          replicatedBackingPool: 'tank/openebs-replicated',
        },
        workloads: [],
      };
      next.k3s.enabled = true;
    } else if (id === 'core-vigilante') {
      next.capabilities = { ...ensureCapabilities(), vigilanteEnabled: true };
      next.vigilante = next.vigilante
        ? { ...next.vigilante, enabled: true }
        : VigilanteConfigSchema.parse({ enabled: true });
    } else if (id === 'vigilant-octo-waffle') {
      next.vow = next.vow ? { ...next.vow, enabled: true } : VowConfigSchema.parse({ enabled: true });
    } else if (id === 'host-malware-rootkit') {
      next.hostDefense = next.hostDefense
        ? { ...next.hostDefense, enabled: true }
        : HostMalwareDefenseConfigSchema.parse({ enabled: true });
    } else if (id === 'ebpf-threat-harvester') {
      next.threatHarvester = next.threatHarvester
        ? { ...next.threatHarvester, enabled: true }
        : ThreatHarvesterConfigSchema.parse({ enabled: true });
    } else if (id === 'eluvix') {
      next.eluvix = next.eluvix
        ? { ...next.eluvix, enabled: true }
        : EluvixConfigSchema.parse({ enabled: true });
    } else if (id === 'netbox') {
      next.netbox = next.netbox
        ? { ...next.netbox, enabled: true }
        : NetBoxConfigSchema.parse({ enabled: true });
    } else if (id === 'librenms') {
      next.librenms = next.librenms
        ? { ...next.librenms, enabled: true }
        : LibreNmsConfigSchema.parse({ enabled: true });
    } else if (id === 'topology-studio') {
      next.topology = next.topology
        ? { ...next.topology, enabled: true }
        : TopologyConfigSchema.parse({ enabled: true });
    } else if (id === 'netflow-collector') {
      next.netflow = next.netflow
        ? { ...next.netflow, enabled: true }
        : NetFlowConfigSchema.parse({ enabled: true });
    } else if (id === 'ai-copilot') {
      next.ai = next.ai
        ? { ...next.ai, enabled: true }
        : AiConfigSchema.parse({ enabled: true });
    } else if (id === 'haproxy') {
      next.haproxy = next.haproxy
        ? { ...next.haproxy, enabled: true }
        : HaProxyPluginConfigSchema.parse({ enabled: true });
    } else if (id === 'rosenpass') {
      next.rosenpass = next.rosenpass
        ? { ...next.rosenpass, enabled: true }
        : RosenpassConfigSchema.parse({ enabled: true });
    } else if (id === 'freeradius') {
      next.freeradius = next.freeradius
        ? { ...next.freeradius, enabled: true }
        : FreeRadiusPluginConfigSchema.parse({ enabled: true });
    } else if (id === 'snmp') {
      next.snmp = next.snmp
        ? { ...next.snmp, enabled: true }
        : SnmpPluginConfigSchema.parse({ enabled: true });
    } else if (id === 'nut-ups') {
      next.ups = next.ups
        ? { ...next.ups, enabled: true }
        : NutUpsConfigSchema.parse({ enabled: true });
    } else if (id === 'headscale') {
      next.headscale = next.headscale
        ? { ...next.headscale, enabled: true }
        : HeadscaleConfigSchema.parse({ enabled: true });
    } else if (id === 'coroot-ebpf-apm') {
      const obs = next.observability ?? ObservabilityConfigSchema.parse({});
      next.observability = {
        ...obs,
        ebpfApm: {
          ...(obs.ebpfApm ?? ObservabilityConfigSchema.parse({}).ebpfApm),
          enabled: true,
        },
      };
    } else if (id === 'suricata-ids') {
      next.suricata = next.suricata
        ? { ...next.suricata, enabled: true }
        : SuricataConfigSchema.parse({ enabled: true });
    } else if (id === 'crowdsec-bouncer') {
      next.crowdsec = next.crowdsec
        ? { ...next.crowdsec, enabled: true }
        : CrowdSecConfigSchema.parse({ enabled: true });
    } else if (id === 'fail2ban') {
      next.fail2ban = next.fail2ban
        ? { ...next.fail2ban, enabled: true }
        : Fail2banConfigSchema.parse({ enabled: true });
    } else if (id === 'frr-routing') {
      next.frr = next.frr ? { ...next.frr, enabled: true } : FrrConfigSchema.parse({ enabled: true });
    } else if (id === 'openvpn') {
      next.openvpn = next.openvpn
        ? { ...next.openvpn, enabled: true }
        : OpenVpnConfigSchema.parse({ enabled: true });
    } else if (id === 'ipsec-strongswan') {
      next.ipsec = next.ipsec
        ? { ...next.ipsec, enabled: true }
        : IpsecConfigSchema.parse({ enabled: true });
    } else if (id === 'captive-portal') {
      next.captivePortal = next.captivePortal
        ? { ...next.captivePortal, enabled: true }
        : CaptivePortalConfigSchema.parse({ enabled: true });
    } else if (id === 'tls-decryption') {
      next.tlsDecryption = next.tlsDecryption
        ? { ...next.tlsDecryption, enabled: true }
        : TlsDecryptionSchema.parse({ enabled: true });
    } else if (id === 'identity-aware-proxy') {
      next.zeroTrust = next.zeroTrust
        ? { ...next.zeroTrust, enabled: true }
        : ZeroTrustConfigSchema.parse({ enabled: true });
    } else if (id === 'directory-ldap') {
      next.identity = next.identity
        ? { ...next.identity, ldapEnabled: true }
        : IdentityConfigSchema.parse({ ldapEnabled: true });
    } else if (id === 'enterprise-sso') {
      next.sso = next.sso ? { ...next.sso, enabled: true } : SsoConfigSchema.parse({ enabled: true });
    } else if (id === 'high-availability') {
      if (isHaConfigured(next.ha)) {
        next.ha = { ...next.ha!, enabled: true };
      } else if (next.ha) {
        next.ha = { ...next.ha, enabled: false };
      }
    } else if (id === 'fleet-controller') {
      next.fleet = next.fleet
        ? { ...next.fleet, enabled: true }
        : SatelliteFleetConfigSchema.parse({ enabled: true });
    } else if (id === 'mcp-ai-control') {
      next.mcp = next.mcp ? { ...next.mcp, enabled: true } : McpServerConfigSchema.parse({ enabled: true });
    } else if (id === 'bgp-looking-glass') {
      next.lookingGlass = next.lookingGlass
        ? { ...next.lookingGlass, enabled: true }
        : LookingGlassConfigSchema.parse({ enabled: true });
    } else if (id === 'decknexus') {
      next.decknexus = next.decknexus
        ? { ...next.decknexus, enabled: true }
        : DeckNexusConfigSchema.parse({ enabled: true });
    } else if (id === 'dns-authority') {
      next.dnsAuthority = next.dnsAuthority
        ? { ...next.dnsAuthority, enabled: true }
        : DnsAuthorityConfigSchema.parse({ enabled: true });
    } else if (id === 'quick-certs') {
      next.quickCerts = next.quickCerts
        ? { ...next.quickCerts, enabled: true }
        : QuickCertsConfigSchema.parse({ enabled: true });
    } else if (id === 'enterprise-mail') {
      // Scaffold: arming the section records intent; mailGateway
      // backend flip is the operator's explicit enum change and
      // nothing deploys until the 0C spike winner chart lands.
      next.enterpriseMail = next.enterpriseMail
        ? { ...next.enterpriseMail, enabled: true }
        : EnterpriseMailConfigSchema.parse({ enabled: true });
    } else if (id === 'freeipa') {
      // Enabling the plugin only arms the section; the wizard must
      // still supply the permanent realm/domain and topology, and
      // identity.backend flips at cutover (slice 4.9), not here.
      next.freeipa = next.freeipa
        ? { ...next.freeipa, enabled: true }
        : FreeIpaConfigSchema.parse({ enabled: true });
    } else if (id === 'gatus-ntfy') {
      next.gatusNtfy = next.gatusNtfy
        ? { ...next.gatusNtfy, enabled: true }
        : GatusNtfyConfigSchema.parse({ enabled: true });
    } else if (id === 'alert-stack') {
      next.alertStack = next.alertStack
        ? { ...next.alertStack, enabled: true }
        : AlertStackConfigSchema.parse({ enabled: true });
    } else if (id === 'glitchtip') {
      next.glitchtip = next.glitchtip
        ? { ...next.glitchtip, enabled: true }
        : GlitchTipConfigSchema.parse({ enabled: true });
    } else if (id === 'beaver-log-ingest') {
      const k3sOn = Boolean(next.capabilities?.k3sEnabled);
      const lokiOn = k3sOn && isPluginEnabled('beaver-loki', next);
      next.beaver = next.beaver
        ? {
            ...next.beaver,
            enabled: true,
            loki: { ...next.beaver.loki, enabled: k3sOn ? (next.beaver.loki?.enabled ?? lokiOn) : false },
          }
        : BeaverConfigSchema.parse({ enabled: true, loki: { enabled: lokiOn } });
    } else if (id === 'beaver-loki') {
      const beaver = next.beaver ?? BeaverConfigSchema.parse({ enabled: true });
      next.beaver = { ...beaver, enabled: true, loki: { ...beaver.loki, enabled: true } };
    }

    const plugins = next.plugins || [];
    const idx = plugins.findIndex((p) => p.id === id);
    if (idx >= 0) {
      plugins[idx].enabled = true;
    } else {
      plugins.push({ id, enabled: true, installedAt: new Date().toISOString() });
    }
    next.plugins = plugins;
  };

  enableSingle(pluginId, false);
  return { state: next, autoEnabledDependencies };
}

/**
 * Disables a plugin in DesiredState and automatically disables any plugins that depend on it
 * (such as disabling `vigilant-octo-waffle` and `core-vigilante` when `core-k3s` is disabled).
 */
export function disablePluginWithDependents(
  pluginId: string,
  inputState: DesiredState
): { state: DesiredState; autoDisabledDependents: string[] } {
  const next = structuredClone(inputState);
  const autoDisabledDependents: string[] = [];

  const disableSingle = (id: string, isAutoDependent = false) => {
    for (const depPlugin of getDependentPlugins(id)) {
      if (depPlugin.id === 'librenms' && next.librenms?.mode === 'external') {
        continue;
      }
      if (
        isPluginEnabled(depPlugin.id, next) ||
        (depPlugin.id === 'vigilant-octo-waffle' && next.vow?.enabled) ||
        (depPlugin.id === 'netbox' && next.netbox?.enabled) ||
        (depPlugin.id === 'librenms' && next.librenms?.enabled) ||
        (depPlugin.id === 'decknexus' && next.decknexus?.enabled) ||
        (depPlugin.id === 'core-vigilante' && (next.capabilities?.vigilanteEnabled || next.vigilante?.enabled))
      ) {
        disableSingle(depPlugin.id, true);
      }
    }

    if (isAutoDependent && !autoDisabledDependents.includes(id)) {
      autoDisabledDependents.push(id);
    }

    if (id === 'core-firewall') {
      if (next.capabilities) {
        next.capabilities.firewallEnabled = false;
      }
    } else if (id === 'core-nas') {
      if (next.capabilities) {
        next.capabilities.nasEnabled = false;
      }
      if (next.nas) {
        next.nas.enabled = false;
      }
    } else if (id === 'core-virt') {
      if (next.capabilities) {
        next.capabilities.virtEnabled = false;
      }
      if (next.virt) {
        next.virt.enabled = false;
      }
    } else if (id === 'core-k3s') {
      if (next.capabilities) {
        next.capabilities.k3sEnabled = false;
      }
      if (next.k3s) {
        next.k3s.enabled = false;
      }
    } else if (id === 'core-vigilante') {
      if (next.capabilities) {
        next.capabilities.vigilanteEnabled = false;
      }
      if (next.vigilante) {
        next.vigilante.enabled = false;
      }
    } else if (id === 'vigilant-octo-waffle') {
      if (next.vow) {
        next.vow.enabled = false;
      }
    } else if (id === 'host-malware-rootkit') {
      if (next.hostDefense) {
        next.hostDefense.enabled = false;
      }
    } else if (id === 'ebpf-threat-harvester') {
      if (next.threatHarvester) {
        next.threatHarvester.enabled = false;
      }
    } else if (id === 'eluvix') {
      if (next.eluvix) {
        next.eluvix.enabled = false;
      }
    } else if (id === 'netbox') {
      if (next.netbox) {
        next.netbox.enabled = false;
      }
    } else if (id === 'librenms') {
      if (next.librenms) {
        next.librenms.enabled = false;
      }
    } else if (id === 'topology-studio') {
      if (next.topology) {
        next.topology.enabled = false;
      }
    } else if (id === 'netflow-collector') {
      if (next.netflow) {
        next.netflow.enabled = false;
      }
    } else if (id === 'ai-copilot') {
      if (next.ai) {
        next.ai.enabled = false;
      }
    } else if (id === 'haproxy') {
      if (next.haproxy) {
        next.haproxy.enabled = false;
      }
    } else if (id === 'rosenpass') {
      if (next.rosenpass) {
        next.rosenpass.enabled = false;
      }
    } else if (id === 'freeradius') {
      if (next.freeradius) {
        next.freeradius.enabled = false;
      }
    } else if (id === 'snmp') {
      if (next.snmp) {
        next.snmp.enabled = false;
      }
    } else if (id === 'nut-ups') {
      if (next.ups) {
        next.ups.enabled = false;
      }
    } else if (id === 'headscale') {
      if (next.headscale) {
        next.headscale.enabled = false;
      }
    } else if (id === 'coroot-ebpf-apm') {
      if (next.observability?.ebpfApm) {
        next.observability.ebpfApm.enabled = false;
      }
    } else if (id === 'suricata-ids') {
      if (next.suricata) next.suricata.enabled = false;
    } else if (id === 'crowdsec-bouncer') {
      if (next.crowdsec) next.crowdsec.enabled = false;
    } else if (id === 'fail2ban') {
      if (next.fail2ban) next.fail2ban.enabled = false;
    } else if (id === 'frr-routing') {
      if (next.frr) next.frr.enabled = false;
    } else if (id === 'openvpn') {
      if (next.openvpn) next.openvpn.enabled = false;
    } else if (id === 'ipsec-strongswan') {
      if (next.ipsec) next.ipsec.enabled = false;
    } else if (id === 'captive-portal') {
      if (next.captivePortal) next.captivePortal.enabled = false;
    } else if (id === 'tls-decryption') {
      if (next.tlsDecryption) next.tlsDecryption.enabled = false;
      if (next.suricata?.tlsDecryption) next.suricata.tlsDecryption.enabled = false;
    } else if (id === 'identity-aware-proxy') {
      if (next.zeroTrust) next.zeroTrust.enabled = false;
    } else if (id === 'directory-ldap') {
      if (next.identity) next.identity.ldapEnabled = false;
    } else if (id === 'enterprise-sso') {
      if (next.sso) next.sso.enabled = false;
    } else if (id === 'high-availability') {
      if (next.ha) next.ha.enabled = false;
    } else if (id === 'fleet-controller') {
      if (next.fleet) next.fleet.enabled = false;
    } else if (id === 'mcp-ai-control') {
      if (next.mcp) next.mcp.enabled = false;
    } else if (id === 'bgp-looking-glass') {
      if (next.lookingGlass) next.lookingGlass.enabled = false;
    } else if (id === 'decknexus') {
      if (next.decknexus) next.decknexus.enabled = false;
    } else if (id === 'dns-authority') {
      if (next.dnsAuthority) next.dnsAuthority.enabled = false;
    } else if (id === 'quick-certs') {
      if (next.quickCerts) next.quickCerts.enabled = false;
    } else if (id === 'freeipa') {
      // Disable removes the HelmChart manifest only; PVCs and
      // secrets are retained (identity data is never auto-deleted).
      if (next.freeipa) next.freeipa.enabled = false;
    } else if (id === 'enterprise-mail') {
      if (next.enterpriseMail) next.enterpriseMail.enabled = false;
    } else if (id === 'gatus-ntfy') {
      if (next.gatusNtfy) next.gatusNtfy.enabled = false;
    } else if (id === 'alert-stack') {
      if (next.alertStack) next.alertStack.enabled = false;
    } else if (id === 'glitchtip') {
      if (next.glitchtip) next.glitchtip.enabled = false;
    } else if (id === 'beaver-log-ingest') {
      if (next.beaver) next.beaver.enabled = false;
    } else if (id === 'beaver-loki') {
      if (next.beaver) next.beaver.loki = { ...next.beaver.loki, enabled: false };
    }

    const plugins = next.plugins || [];
    const idx = plugins.findIndex((p) => p.id === id);
    if (idx >= 0) {
      plugins[idx].enabled = false;
    } else {
      plugins.push({ id, enabled: false });
    }
    next.plugins = plugins;
  };

  disableSingle(pluginId, false);
  return { state: next, autoDisabledDependents };
}

/**
 * Returns ordered, deduplicated plugin IDs for a Starter Pack including transitive dependencies
 * (dependencies appear before dependents).
 */
export function getStarterPackPluginIdsWithDeps(packId: string): string[] {
  const pack = findStarterPackById(packId);
  if (!pack) {
    throw new Error(`Unknown starter pack '${packId}'`);
  }
  const seen = new Set<string>();
  const visiting = new Set<string>();
  const ordered: string[] = [];

  const visit = (id: string) => {
    if (seen.has(id) || visiting.has(id)) return;
    visiting.add(id);
    for (const dep of getPluginDependencies(id)) {
      visit(dep);
    }
    visiting.delete(id);
    seen.add(id);
    ordered.push(id);
  };

  for (const pid of pack.pluginIds) {
    visit(pid);
  }
  return ordered;
}

/**
 * Enables all plugins in a curated Starter Pack (and any transitive dependencies) in DesiredState.
 */
export function enableStarterPack(
  packId: string,
  inputState: DesiredState,
): { state: DesiredState; enabledPlugins: string[]; autoEnabledDependencies: string[]; haDeferredReason?: string } {
  const pack = findStarterPackById(packId);
  if (!pack) {
    throw new Error(`Unknown starter pack '${packId}'`);
  }
  let current = structuredClone(inputState);
  const autoDeps = new Set<string>();
  for (const id of pack.pluginIds) {
    const res = enablePluginWithDependencies(id, current);
    current = res.state;
    for (const dep of res.autoEnabledDependencies) {
      autoDeps.add(dep);
    }
  }
  const haDeferredReason =
    pack.pluginIds.includes('high-availability') && !isHaConfigured(current.ha)
      ? 'High Availability (keepalived) was left off because no VRRP instance, sync interface, or peer IP is configured yet — configure it under High Availability when ready.'
      : undefined;
  return {
    state: current,
    enabledPlugins: [...pack.pluginIds],
    autoEnabledDependencies: Array.from(autoDeps),
    ...(haDeferredReason ? { haDeferredReason } : {}),
  };
}

