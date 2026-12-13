package engine

import (
	"reflect"
	"strings"
	"testing"
)

func TestBuildLookingGlassCommand_AllValidQueries(t *testing.T) {
	cases := []struct {
		name     string
		req      LookingGlassRequest
		wantBin  string
		wantArgs []string
	}{
		{
			name:     "bgp_summary ipv4 json",
			req:      LookingGlassRequest{Query: "bgp_summary", Family: "ipv4", JsonOutput: true},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv4 unicast summary json"},
		},
		{
			name:     "bgp_summary default family",
			req:      LookingGlassRequest{Query: "bgp_summary"},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv4 unicast summary"},
		},
		{
			name:     "bgp_prefix ipv4 cidr",
			req:      LookingGlassRequest{Query: "bgp_prefix", Family: "ipv4", Target: "1.1.1.0/24"},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv4 unicast 1.1.1.0/24"},
		},
		{
			name:     "bgp_prefix ipv6 json",
			req:      LookingGlassRequest{Query: "bgp_prefix", Family: "ipv6", Target: "2606:4700:4700::1111", JsonOutput: true},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv6 unicast 2606:4700:4700::1111 json"},
		},
		{
			name:     "bgp_as_path",
			req:      LookingGlassRequest{Query: "bgp_as_path", Family: "ipv4", Target: "_64512_13335$"},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv4 unicast regexp _64512_13335$"},
		},
		{
			name:     "bgp_community numeric",
			req:      LookingGlassRequest{Query: "bgp_community", Family: "ipv4", Target: "64512:100"},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv4 unicast community 64512:100"},
		},
		{
			name:     "bgp_community well-known",
			req:      LookingGlassRequest{Query: "bgp_community", Family: "ipv6", Target: "no-export"},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv6 unicast community no-export"},
		},
		{
			name:     "bgp_neighbor advertised-routes",
			req:      LookingGlassRequest{Query: "bgp_neighbor", Family: "ipv4", Target: "198.51.100.1", NeighborView: "advertised-routes"},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show bgp ipv4 unicast neighbors 198.51.100.1 advertised-routes"},
		},
		{
			name:     "rpki_status",
			req:      LookingGlassRequest{Query: "rpki_status"},
			wantBin:  "vtysh",
			wantArgs: []string{"-c", "show rpki cache-connection", "-c", "show rpki prefix-table"},
		},
		{
			name:     "ping ipv4 hostname",
			req:      LookingGlassRequest{Query: "ping", Family: "ipv4", Target: "one.one.one.one"},
			wantBin:  "ping",
			wantArgs: []string{"-n", "-c", "4", "-W", "2", "-4", "--", "one.one.one.one"},
		},
		{
			name:     "traceroute ipv6",
			req:      LookingGlassRequest{Query: "traceroute", Family: "ipv6", Target: "2001:4860:4860::8888"},
			wantBin:  "traceroute",
			wantArgs: []string{"-n", "-m", "20", "-w", "2", "-6", "--", "2001:4860:4860::8888"},
		},
		{
			name:     "mtr ipv4",
			req:      LookingGlassRequest{Query: "mtr", Family: "ipv4", Target: "8.8.8.8"},
			wantBin:  "mtr",
			wantArgs: []string{"-n", "-r", "-c", "5", "-4", "--", "8.8.8.8"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin, args, err := BuildLookingGlassCommand(tc.req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if bin != tc.wantBin || !reflect.DeepEqual(args, tc.wantArgs) {
				t.Fatalf("got (%q, %v), want (%q, %v)", bin, args, tc.wantBin, tc.wantArgs)
			}
		})
	}
}

func TestBuildLookingGlassCommand_RejectsInjectionAndInvalidInputs(t *testing.T) {
	bad := []struct {
		name string
		req  LookingGlassRequest
	}{
		{"unsupported query", LookingGlassRequest{Query: "clear_bgp"}},
		{"bad family", LookingGlassRequest{Query: "bgp_summary", Family: "mpls"}},
		{"shell metachar in prefix", LookingGlassRequest{Query: "bgp_prefix", Target: "1.1.1.0/24; rm -rf /"}},
		{"vtysh quote injection", LookingGlassRequest{Query: "bgp_prefix", Target: "1.1.1.1\" -c \"conf t"}},
		{"ipv6 prefix in ipv4 query", LookingGlassRequest{Query: "bgp_prefix", Family: "ipv4", Target: "2001:db8::/32"}},
		{"flag injection in ping", LookingGlassRequest{Query: "ping", Target: "-c 9999 8.8.8.8"}},
		{"flag injection in traceroute", LookingGlassRequest{Query: "traceroute", Target: "--help"}},
		{"shell subshell in mtr", LookingGlassRequest{Query: "mtr", Target: "$(id)"}},
		{"invalid community", LookingGlassRequest{Query: "bgp_community", Target: "64512:999999"}},
		{"community shell injection", LookingGlassRequest{Query: "bgp_community", Target: "64512:100 | cat /etc/shadow"}},
		{"overlong as path", LookingGlassRequest{Query: "bgp_as_path", Target: strings.Repeat("1", 65)}},
		{"as path with semicolon", LookingGlassRequest{Query: "bgp_as_path", Target: "^64512_;write mem"}},
		{"bad neighbor view", LookingGlassRequest{Query: "bgp_neighbor", Target: "192.0.2.1", NeighborView: "clear"}},
		{"invalid neighbor ip", LookingGlassRequest{Query: "bgp_neighbor", Target: "not-an-ip"}},
		{"ipv6 zone id", LookingGlassRequest{Query: "ping", Target: "fe80::1%eth0"}},
		{"ipv6 4in6", LookingGlassRequest{Query: "ping", Target: "::ffff:127.0.0.1"}},
		{"redos as path", LookingGlassRequest{Query: "bgp_as_path", Target: "^(64512+)+$"}},
		{"as path spaces", LookingGlassRequest{Query: "bgp_as_path", Target: "^64512 64513$"}},
		{"public origin private target", LookingGlassRequest{Query: "ping", Target: "10.0.0.1", PublicOrigin: true}},
		{"public origin loopback target", LookingGlassRequest{Query: "traceroute", Target: "127.0.0.1", PublicOrigin: true}},
		{"public origin cgnat target", LookingGlassRequest{Query: "mtr", Target: "100.64.0.1", PublicOrigin: true}},
		{"public origin localhost", LookingGlassRequest{Query: "ping", Target: "localhost", PublicOrigin: true}},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if bin, args, err := BuildLookingGlassCommand(tc.req); err == nil {
				t.Fatalf("expected error for %s, got (%q, %v)", tc.name, bin, args)
			}
		})
	}
}
