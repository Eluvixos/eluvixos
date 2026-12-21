package engine

import (
	"testing"
)

func TestEdgeNgfwCompiledRulesetParsesToNetlinkBatch(t *testing.T) {
	// Exact output emitted by compileSatelliteNftables({ role: 'edge-ngfw', ... })
	// covering flush ruleset, sets, port forwards (WireGuard UDP 51280 & HTTPS TCP 443),
	// RFC 4890 ICMPv6, NDP hoplimit 255, rate-limited WAN log, and masquerade.
	script := `#!/usr/sbin/nft -f
# Axonwall Auto-Generated Super-Slim Edge NGFW (PID 1 UKI) nftables configuration
# Node: unknown | Role: edge-ngfw | SKU: generic | Generated: 2026-12-20T18:14:25.333Z

flush ruleset
table inet axonwall {
  set blocked_ips {
    type ipv4_addr;
    flags interval;
  }
  set blocked_ips6 {
    type ipv6_addr;
    flags interval;
  }
  set blocked_macs {
    type ether_addr;
  }

  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "eth0" udp dport 51280 dnat ip to 10.46.49.2:51280 comment "wireguard-site2site"
    iifname "eth0" tcp dport 443 dnat ip to 10.46.49.2:443 comment "https"
  }

  chain input {
    type filter hook input priority filter; policy drop;
    ip saddr @blocked_ips drop comment "ai-micro-segmentation"
    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"
    ether saddr @blocked_macs drop comment "ai-micro-segmentation"
    iifname "eth1" oifname "eth1" accept comment "allow-lan-subordinate-transit"
    ct state established,related accept
    ct state invalid drop
    iif "lo" accept
    # Zero-Shell Edge NGFW UKI: no SSH daemon; permit RFC 4890 ICMPv6, DHCPv6 client & LAN control-plane
    meta l4proto icmp accept comment "allow-icmpv4-diag"
    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6"
    ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "rfc4890-ndp-hoplimit-255"
    iifname "eth0" meta l4proto udp udp sport 67 udp dport 68 accept comment "allow-dhcpv4-client"
    iifname "eth0" meta l4proto udp udp sport 547 udp dport 546 accept comment "allow-dhcpv6-client"
    iifname "eth1" accept comment "allow-lan-control-plane"
    iifname "eth0" limit rate 10/second log prefix "axonwall-rule:wan-drop: "
    iifname "eth0" drop comment "log-and-drop-wan-input"
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
    ip saddr @blocked_ips drop comment "ai-micro-segmentation"
    ip daddr @blocked_ips drop comment "ai-micro-segmentation"
    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"
    ip6 daddr @blocked_ips6 drop comment "ai-micro-segmentation"
    ether saddr @blocked_macs drop comment "ai-micro-segmentation"
    iifname "eth1" oifname "eth1" accept comment "allow-lan-subordinate-transit"
    ct state established,related accept
    ct state invalid drop
    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6-forward"
    iifname "eth1" oifname "eth0" accept comment "allow-lan-to-wan"
    iifname "eth0" ip daddr 10.46.49.2 udp dport 51280 accept comment "wireguard-site2site"
    iifname "eth0" ip daddr 10.46.49.2 tcp dport 443 accept comment "https"
  }

  chain output {
    type filter hook output priority filter; policy accept;
  }

  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    meta nfproto ipv4 oifname "eth0" masquerade comment "edge-ngfw-wan-masquerade"
  }
}
`
	batch, err := CompileNftScriptToNetlinkBatch(script)
	if err != nil {
		t.Fatalf("CompileNftScriptToNetlinkBatch failed on edge-ngfw ruleset: %v", err)
	}
	if batch == nil {
		t.Fatalf("expected non-nil batch")
	}
	if len(batch.RawMsgs) == 0 {
		t.Fatalf("expected non-empty netlink batch messages")
	}
}
