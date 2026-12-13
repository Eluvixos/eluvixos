package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUkiStudioCompileRecipeSecurityAndPlugins(t *testing.T) {
	tmp := t.TempDir()
	uploadDir := filepath.Join(tmp, "edge-uki", "uploads")
	pluginsDir := filepath.Join(tmp, "plugins")
	buildsDir := filepath.Join(tmp, "edge-uki", "builds")
	for _, d := range []string{uploadDir, filepath.Join(pluginsDir, "rosenpass", "bin"), buildsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	rpBin := filepath.Join(pluginsDir, "rosenpass", "bin", "rosenpass")
	if err := os.WriteFile(rpBin, []byte("mock-rosenpass-elf"), 0o755); err != nil {
		t.Fatalf("write mock rosenpass: %v", err)
	}
	extraBin := filepath.Join(uploadDir, "lldp-agent")
	if err := os.WriteFile(extraBin, []byte("mock-lldp-elf"), 0o755); err != nil {
		t.Fatalf("write extraBin: %v", err)
	}
	secretFile := filepath.Join(tmp, "secret.token")
	if err := os.WriteFile(secretFile, []byte("super-secret"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	mgr := &UkiStudioManager{
		buildsDir:            buildsDir,
		uploadsDir:           uploadDir,
		pluginsBaseDir:       pluginsDir,
		allowedHostPathRoots: []string{uploadDir, pluginsDir},
	}

	// 1. Valid build recipe combining feature pack, plugin contribution, custom kconfig, and allowlisted binary
	recipe, preview, err := mgr.CompileRecipe(UkiBuildRequest{
		Name:          "edge-ha-custom",
		SkuProfile:    "sku-vm-virtio",
		Mode:          "initramfs-only",
		Features:      []string{"nic-realtek", "ebpf-btf"},
		CustomKconfig: []string{"CONFIG_R8169=y"},
		PluginIDs:     []string{"rosenpass", "frr-routing"},
		ExtraBinaries: []UkiExtraBinaryInput{
			{Name: "lldp-agent", HostPath: extraBin, DestPath: "/usr/bin/lldp-agent"},
		},
	})
	if err != nil {
		t.Fatalf("CompileRecipe valid: %v", err)
	}
	if len(recipe.Binaries) != 2 {
		t.Fatalf("expected 2 embedded binaries (rosenpass + lldp-agent), got %d", len(recipe.Binaries))
	}
	if !strings.Contains(preview.Kconfig, "CONFIG_WIREGUARD=y") || !strings.Contains(preview.Kconfig, "CONFIG_NET_VRF=y") {
		t.Fatalf("expected plugin Kconfig in preview:\n%s", preview.Kconfig)
	}

	// 2. Reject secret file outside allowlisted roots
	if _, _, err := mgr.CompileRecipe(UkiBuildRequest{
		Name:       "evil-exfil",
		SkuProfile: "sku-vm-virtio",
		ExtraFiles: []UkiExtraFileInput{{DestPath: "/etc/leak", HostPath: secretFile}},
	}); err == nil || !strings.Contains(err.Error(), "outside allowlisted") {
		t.Fatalf("expected allowlist rejection for secret file, got %v", err)
	}

	// 3. Reject shell binary destination
	if _, _, err := mgr.CompileRecipe(UkiBuildRequest{
		Name:       "evil-shell",
		SkuProfile: "sku-vm-virtio",
		ExtraBinaries: []UkiExtraBinaryInput{
			{Name: "sh", HostPath: extraBin, DestPath: "/usr/bin/sh"},
		},
	}); err == nil {
		t.Fatal("expected shell binary destPath rejection")
	}

	// 4. Reject forbidden CONFIG_MODULES=y
	if _, _, err := mgr.CompileRecipe(UkiBuildRequest{
		Name:          "evil-kcfg",
		SkuProfile:    "sku-vm-virtio",
		CustomKconfig: []string{"CONFIG_MODULES=y"},
	}); err == nil {
		t.Fatal("expected CONFIG_MODULES=y rejection")
	}
}
