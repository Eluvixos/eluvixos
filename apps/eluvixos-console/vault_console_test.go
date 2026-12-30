package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestVaultEndpointsAndRestartUnits(t *testing.T) {
	tmp := t.TempDir()

	// Default (no vault.env or VAULT_PBS_ENABLED unset)
	lines := vaultLoginEndpointLines("10.80.0.50", tmp)
	wantDefaultLines := []string{
		" S3 Object-Lock Endpoint : https://10.80.0.50:8333",
		" Permafrost Glass Console: https://10.80.0.50:8443",
	}
	if !reflect.DeepEqual(lines, wantDefaultLines) {
		t.Fatalf("unexpected default endpoint lines: got %v, want %v", lines, wantDefaultLines)
	}

	units := vaultRestartUnits(tmp, func(u string) bool {
		return u == "axonwall-vault-ui.service" || u == "proxmox-backup-proxy.service"
	})
	wantDefaultUnits := []string{"seaweedfs", "axonwall-vault-ui"}
	if !reflect.DeepEqual(units, wantDefaultUnits) {
		t.Fatalf("unexpected default restart units: got %v, want %v", units, wantDefaultUnits)
	}

	// Enable PBS in vault.env
	if err := os.WriteFile(filepath.Join(tmp, "vault.env"), []byte("VAULT_BUCKET=backups\nVAULT_PBS_ENABLED=\"1\"\n"), 0o600); err != nil {
		t.Fatalf("write vault.env: %v", err)
	}
	if !isVaultPbsEnabled(tmp) {
		t.Fatalf("expected isVaultPbsEnabled=true")
	}

	pbsLines := vaultLoginEndpointLines("10.80.0.50", tmp)
	wantPbsLines := []string{
		" S3 Object-Lock Endpoint : https://10.80.0.50:8333",
		" Permafrost Glass Console: https://10.80.0.50:8443",
		" Proxmox Backup Server   : https://10.80.0.50:8007",
	}
	if !reflect.DeepEqual(pbsLines, wantPbsLines) {
		t.Fatalf("unexpected PBS endpoint lines: got %v, want %v", pbsLines, wantPbsLines)
	}

	pbsUnits := vaultRestartUnits(tmp, func(u string) bool {
		switch u {
		case "axonwall-vault-ui.service", "proxmox-backup-proxy.service", "proxmox-backup.service":
			return true
		default:
			return false
		}
	})
	wantPbsUnits := []string{"seaweedfs", "axonwall-vault-ui", "proxmox-backup-proxy", "proxmox-backup"}
	if !reflect.DeepEqual(pbsUnits, wantPbsUnits) {
		t.Fatalf("unexpected PBS restart units: got %v, want %v", pbsUnits, wantPbsUnits)
	}

	// Missing PBS systemd units on disk should not cause restart attempts for uninstalled packages
	partialUnits := vaultRestartUnits(tmp, func(u string) bool {
		return u == "axonwall-vault-ui.service"
	})
	if !reflect.DeepEqual(partialUnits, wantDefaultUnits) {
		t.Fatalf("unexpected partial restart units: got %v, want %v", partialUnits, wantDefaultUnits)
	}
}
