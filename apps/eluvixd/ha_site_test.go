package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilterVRRPInstancesForSite(t *testing.T) {
	instances := []VRRPInstanceConfig{
		{
			Name:       "VI_KAUS_PUB",
			Vrid:       61,
			Interface:  "eth1",
			Priority:   150,
			VirtualIps: []string{"148.135.193.200/32"},
			Site:       "kaus",
		},
		{
			Name:       "VI_GLOBAL",
			Vrid:       62,
			Interface:  "eth0",
			Priority:   150,
			VirtualIps: []string{"10.80.0.1/24"},
		},
	}

	kausFiltered := filterVRRPInstancesForSite(instances, "kaus")
	if len(kausFiltered) != 2 {
		t.Fatalf("expected 2 instances on kaus site, got %d", len(kausFiltered))
	}

	oltorfFiltered := filterVRRPInstancesForSite(instances, "oltorf")
	if len(oltorfFiltered) != 1 || oltorfFiltered[0].Name != "VI_GLOBAL" {
		t.Fatalf("expected only VI_GLOBAL on oltorf site, got %+v", oltorfFiltered)
	}

	unsetSiteFiltered := filterVRRPInstancesForSite(instances, "")
	if len(unsetSiteFiltered) != 1 || unsetSiteFiltered[0].Name != "VI_GLOBAL" {
		t.Fatalf("expected site-scoped VIP excluded when host site is empty, got %+v", unsetSiteFiltered)
	}
}

func TestGenerateKeepalivedRespectsSiteBinding(t *testing.T) {
	tmp := t.TempDir()
	origConf := keepalivedConfPath
	keepalivedConfPath = filepath.Join(tmp, "keepalived.conf")
	t.Cleanup(func() { keepalivedConfPath = origConf })

	e := NewHAEngine(nil)
	cfg := HAConfig{
		Enabled: true,
		Role:    "backup",
		Site:    "checkpoint1",
		VRRPInstances: []VRRPInstanceConfig{
			{
				Name:       "VI_KAUS_WAN",
				Vrid:       71,
				Interface:  "eth1",
				Priority:   100,
				VirtualIps: []string{"148.135.193.200/32"},
				Site:       "kaus",
			},
			{
				Name:       "VI_MGMT",
				Vrid:       72,
				Interface:  "eth0",
				Priority:   100,
				VirtualIps: []string{"10.90.0.1/24"},
			},
		},
	}
	if err := e.generateKeepalived(cfg); err != nil {
		t.Fatalf("generateKeepalived failed: %v", err)
	}
	raw, err := os.ReadFile(keepalivedConfPath)
	if err != nil {
		t.Fatalf("read keepalived.conf: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "148.135.193.200") || strings.Contains(text, "VI_KAUS_WAN") {
		t.Fatalf("expected kaus-scoped VIP omitted on checkpoint1 host, got:\n%s", text)
	}
	if !strings.Contains(text, "VI_MGMT") || !strings.Contains(text, "10.90.0.1/24") {
		t.Fatalf("expected global VRRP instance present, got:\n%s", text)
	}
}
