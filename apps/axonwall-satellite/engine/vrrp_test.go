package engine

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestBuildAndParseVrrpV2Packet(t *testing.T) {
	vips := []net.IP{net.ParseIP("148.135.193.200")}
	pkt, err := BuildVrrpV2Packet(51, 200, 1, "AxonHaSync_KlaxonSaxon2026", vips)
	if err != nil {
		t.Fatalf("BuildVrrpV2Packet failed: %v", err)
	}
	if len(pkt) != 20 {
		t.Fatalf("expected 20-byte VRRPv2 packet for 1 VIP, got %d", len(pkt))
	}
	parsed, err := ParseVrrpV2Packet(pkt)
	if err != nil {
		t.Fatalf("ParseVrrpV2Packet failed: %v", err)
	}
	if parsed.Version != 2 || parsed.Type != 1 || parsed.VRID != 51 || parsed.Priority != 200 || parsed.AuthType != 1 {
		t.Fatalf("unexpected parsed VRRP header: %+v", parsed)
	}
	if len(parsed.VIPs) != 1 || !parsed.VIPs[0].Equal(vips[0]) {
		t.Fatalf("unexpected VIPs: %+v", parsed.VIPs)
	}
	if !vrrpAuthMatches(parsed, "AxonHaSync_KlaxonSaxon2026") {
		t.Fatal("expected auth to match full password (truncated to 8 bytes like keepalived)")
	}
	if !vrrpAuthMatches(parsed, "AxonHaSy") {
		t.Fatal("expected auth to match 8-byte keepalived prefix")
	}
	if vrrpAuthMatches(parsed, "WrongPwd") {
		t.Fatal("expected wrong password to fail")
	}

	// Tamper with checksum / payload
	bad := append([]byte(nil), pkt...)
	bad[2] = 100
	if _, err := ParseVrrpV2Packet(bad); err == nil {
		t.Fatal("expected checksum failure on tampered packet")
	}
}

func TestComparePeerGreater(t *testing.T) {
	if !comparePeerGreater(200, net.ParseIP("148.135.193.204"), 150, net.ParseIP("148.135.193.202")) {
		t.Fatal("higher priority should win")
	}
	if comparePeerGreater(150, net.ParseIP("148.135.193.205"), 175, net.ParseIP("148.135.193.204")) {
		t.Fatal("lower priority should lose")
	}
	if !comparePeerGreater(200, net.ParseIP("148.135.193.205"), 200, net.ParseIP("148.135.193.204")) {
		t.Fatal("higher primary IP should break priority tie")
	}
}

func TestCompileEdgeHaUkiNftScript(t *testing.T) {
	script := `#!/usr/sbin/nft -f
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
  flowtable fastpath {
    hook ingress priority 0;
    devices = { "eth1", "eth0" };
  }
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "eth1" ip daddr 148.135.193.200 tcp dport 443 dnat ip to 10.80.0.200:443 comment "https-ingress"
    iifname "eth1" ip daddr 148.135.193.200 tcp dport 80 dnat ip to 10.80.0.200:80 comment "http-acme"
    iifname "eth1" ip daddr 148.135.193.200 udp dport 51821 dnat ip to 10.80.0.200:51821 comment "wireguard-wg1"
    iifname "eth1" ip daddr 148.135.193.200 udp dport 41641 dnat ip to 10.80.0.200:41641 comment "headscale-mesh"
  }
  chain input {
    type filter hook input priority filter; policy drop;
    ip saddr @blocked_ips drop comment "ai-micro-segmentation"
    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"
    ether saddr @blocked_macs drop comment "ai-micro-segmentation"
    iifname "eth0" oifname "eth0" accept comment "allow-lan-subordinate-transit"
    ct state established,related accept
    ct state invalid drop
    iif "lo" accept
    icmp type { echo-reply, destination-unreachable, echo-request, time-exceeded } accept comment "allow-icmpv4-diag"
    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept comment "rfc4890-icmpv6"
    ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "rfc4890-ndp-hoplimit-255"
    iifname "eth1" meta l4proto udp udp sport 67 udp dport 68 accept comment "allow-dhcpv4-client"
    iifname "eth1" meta l4proto udp udp sport 547 udp dport 546 accept comment "allow-dhcpv6-client"
    iifname "eth0" accept comment "allow-lan-control-plane"
    iifname "eth2" accept comment "allow-ha-heartbeat-plane"
    iifname "eth1" ip protocol 112 accept comment "allow-edge-vrrp"
    udp dport 41641 accept comment "headscale-mesh"
    iifname "tailscale0" accept comment "allow-tailscale-mesh-traffic"
    iifname "eth1" limit rate 10/second log prefix "axonwall-rule:wan-drop: "
    iifname "eth1" drop comment "log-and-drop-wan-input"
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ip saddr @blocked_ips drop comment "ai-micro-segmentation"
    ip daddr @blocked_ips drop comment "ai-micro-segmentation"
    ip6 saddr @blocked_ips6 drop comment "ai-micro-segmentation"
    ip6 daddr @blocked_ips6 drop comment "ai-micro-segmentation"
    ether saddr @blocked_macs drop comment "ai-micro-segmentation"
    iifname "eth0" oifname "eth0" accept comment "allow-lan-subordinate-transit"
    ct state established,related accept
    ct state invalid drop
    iifname "eth0" oifname "eth1" accept comment "allow-lan-to-wan"
    iifname "eth1" ip daddr 10.80.0.200 tcp dport 443 accept comment "https-ingress"
    iifname "eth1" ip daddr 10.80.0.200 tcp dport 80 accept comment "http-acme"
    iifname "eth1" ip daddr 10.80.0.200 udp dport 51821 accept comment "wireguard-wg1"
    iifname "eth1" ip daddr 10.80.0.200 udp dport 41641 accept comment "headscale-mesh"
    iifname "wg-axon0" accept
    iifname "tailscale0" accept
  }
  chain output {
    type filter hook output priority filter; policy accept;
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    meta nfproto ipv4 oifname "eth0" ip daddr 10.80.0.200 tcp dport 443 ct status dnat masquerade comment "edge-dnat-return-snat-443"
    meta nfproto ipv4 oifname "eth0" ip daddr 10.80.0.200 tcp dport 80 ct status dnat masquerade comment "edge-dnat-return-snat-80"
    meta nfproto ipv4 oifname "eth0" ip daddr 10.80.0.200 udp dport 51821 ct status dnat masquerade comment "edge-dnat-return-snat-51821"
    meta nfproto ipv4 oifname "eth0" ip daddr 10.80.0.200 udp dport 41641 ct status dnat masquerade comment "edge-dnat-return-snat-41641"
    meta nfproto ipv4 oifname "eth1" masquerade comment "edge-ngfw-wan-masquerade"
  }
}`

	batch, err := CompileNftScriptToNetlinkBatch(script)
	if err != nil {
		t.Fatalf("CompileNftScriptToNetlinkBatch(edge HA script) failed: %v", err)
	}
	if len(batch.Chains) != 5 {
		t.Fatalf("expected 5 chains (prerouting, input, forward, output, postrouting), got %d", len(batch.Chains))
	}
	// Verify ct status dnat compiled with IPS_DST_NAT mask (1 << 5 = 32)
	var dnatRule *NftRuleSpec
	for idx := range batch.Rules {
		if strings.Contains(batch.Rules[idx].RawLine, "ct status dnat") {
			dnatRule = &batch.Rules[idx]
			break
		}
	}
	if dnatRule == nil {
		t.Fatal("expected at least one compiled rule containing ct status dnat")
	}
	if got := decodeCtStateMask(t, *dnatRule); got != 0x20 {
		t.Fatalf("ct status dnat mask = 0x%x, want 0x20", got)
	}

	// Optional kernel netlink verification inside an isolated netns (e.g. `unshare -Urn`)
	if os.Getenv("AXONWALL_TEST_APPLY_NETLINK") == "1" && os.Geteuid() == 0 {
		if err := ApplyNftBatchNetlink(batch); err != nil {
			t.Fatalf("ApplyNftBatchNetlink failed in kernel netns: %v", err)
		}
		if out, err := exec.Command("nft", "list", "ruleset").CombinedOutput(); err == nil {
			s := string(out)
			for _, want := range []string{"dnat ip to 10.80.0.200:443", "ct status dnat masquerade", "ip protocol vrrp accept"} {
				if !strings.Contains(s, want) {
					t.Errorf("kernel nft list ruleset missing %q:\n%s", want, s)
				}
			}
		}
	}
}
