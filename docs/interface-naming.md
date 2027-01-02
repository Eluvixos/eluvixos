# Interface naming: identity is the MAC, not the name

Kernel device names flip with naming policy: `net.ifnames=0` gives
`eth0/eth1/...`, systemd-udevd predictable naming gives `enp2s0f1`,
`ens18`, etc. A config written under one policy points at a device that
does not exist under the other — gandalf's LAN was `enp2s0f1` under
Debian and `eth1` under the stripped kernel, so the LAN never came up
even though the kernel booted fine.

Rules now enforced:

1. **No boot path sets `net.ifnames=0`.** GRUB A/B entries, ZFSBootMenu,
   Alpine and installer cmdlines all use predictable naming.
2. **Kernel Studio builds keep naming prerequisites** (`CONFIG_PCI`,
   `CONFIG_ACPI`, `CONFIG_DMI`, `CONFIG_SYSFS`, `CONFIG_PROC_FS`,
   `CONFIG_DEVTMPFS{,_MOUNT}`) in universal and stripped modes.
3. **The daemon resolves by MAC.** While names are healthy it learns a
   device→MAC map (`/var/lib/eluvixos/interface-mac-map.json`). On a
   boot where a configured device is absent, it renames the spec to the
   present device carrying the same MAC and logs
   `[Interfaces] device renamed by MAC identity: enp2s0f1->eth1 (...)`.
   An explicit `hardwareMac:` on an interface in `interfaces.yaml`
   (distinct from `macAddress:`, which is a spoof MAC) takes precedence
   over the learned map. Ambiguous duplicate MACs never resolve.

## Gandalf console recovery (no reboot)

At the console, check names and MACs, then reassign LAN to the present
name (or set `hardwareMac`) and apply — do not reboot old DL380s
without someone on-site (F1-to-boot prompts):

```sh
ip -br link                      # note eth*/enp* names + MACs
grep -A3 'name: lan' /etc/eluvixos/interfaces.yaml
# set device: to the present LAN name, add hardwareMac: <its MAC>
axonwallctl validate && axonwallctl apply
ip -br addr; ip route            # LAN address + default route present
```

Once reachable, upgrade in place; the learned MAC map then covers any
future naming flip in either direction.

## Static transitions (`dhcp` → `static`) on the same IP

When switching a live interface from `type: dhcp` to `type: static` while
keeping the same IPv4 address:

- **Pre-`v0.41.0` caveat:** `stopDhcpClient()` exits `dhcpcd` without
  releasing the lease (`dhcpcd -x`), leaving a `scope global dynamic`
  address with a finite `valid_lft`. Earlier `eluvixd` versions only
  compared the CIDR string in `bootAddrMatches()`, skipped
  `ip addr replace`, and lost the IP when the lease expired.
- **`v0.41.0` fix:** `bootAddrMatches()` ignores any `inet` line tagged
  `dynamic`, so `applyBootInterfaces()` always runs `ip addr replace`
  and promotes the address to `valid_lft forever preferred_lft forever`.

Always verify after switching a live host:

```sh
ip -4 addr show dev <iface>   # expect: valid_lft forever preferred_lft forever
ip route | grep ^default
```

If an older node rejects `eluvixctl apply` with
`Error: existing set lacks interval flag` on `set_crowdsec_blacklists`,
recreate `set_crowdsec_blacklists` (and `set_crowdsec_blacklists_v6`) in
`table inet axonwall` with `flags interval, timeout;`.
