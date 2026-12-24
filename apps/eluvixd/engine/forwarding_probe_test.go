package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestForwardingProbeHelpers(t *testing.T) {
	ipOut := "1675: br-lan: <BROADCAST,MULTICAST,UP>\n    inet 10.11.5.2/24 scope global br-lan\n"
	pfx, err := parseBridgeIPv4CIDR(ipOut)
	if err != nil {
		t.Fatalf("parseBridgeIPv4CIDR failed: %v", err)
	}
	if pfx.String() != "10.11.5.2/24" {
		t.Fatalf("expected 10.11.5.2/24, got %s", pfx.String())
	}

	gw := parseDefaultGatewayFromRoutes("default via 10.11.5.1 dev br-lan proto static\n", "br-lan")
	if gw != "10.11.5.1" {
		t.Fatalf("expected gateway 10.11.5.1, got %q", gw)
	}

	used := map[string]bool{"10.11.5.254": true, "10.11.5.253": true}
	cand, err := pickUnusedBridgeProbeIP(netip.MustParsePrefix("10.11.5.2/24"), "10.11.5.1", used, func(ip string) bool {
		return ip == "10.11.5.252"
	})
	if err != nil {
		t.Fatalf("pickUnusedBridgeProbeIP failed: %v", err)
	}
	if cand.String() != "10.11.5.251" {
		t.Fatalf("expected 10.11.5.251, got %s", cand.String())
	}

	tmpDir := t.TempDir()
	keaPath := filepath.Join(tmpDir, "kea-dhcp4.conf")
	_ = os.WriteFile(keaPath, []byte(`{"Dhcp4":{"subnet4":[{"subnet":"10.11.5.0/24","option-data":[{"name":"domain-name-servers","data":"10.11.5.12, 1.1.1.1"}]}]}}`), 0644)
	if got := parseKeaDNSServer(keaPath, "1.1.1.1"); got != "10.11.5.12" {
		t.Fatalf("expected 10.11.5.12 from kea conf, got %q", got)
	}

	cleaned := stripProxyEnv([]string{"PATH=/bin", "https_proxy=http://127.0.0.1:44589", "HTTP_PROXY=http://x", "HOME=/root"})
	if len(cleaned) != 2 || cleaned[0] != "PATH=/bin" || cleaned[1] != "HOME=/root" {
		t.Fatalf("unexpected cleaned env: %v", cleaned)
	}
}

func TestMakeProbeInterfaceNamesAvoidsEth0Collision(t *testing.T) {
	ns, host, peer := makeProbeInterfaceNames(123456789)
	if peer == "eth0" || host == "eth0" {
		t.Fatalf("probe veth names must never collide with host eth0: host=%q peer=%q", host, peer)
	}
	if host == peer {
		t.Fatalf("probe veth host and peer must be distinct: %q", host)
	}
	if ns == "" || !strings.HasPrefix(ns, "axprobe-") {
		t.Fatalf("unexpected probe netns name: %q", ns)
	}
}
