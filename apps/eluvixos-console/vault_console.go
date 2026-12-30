package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func readVaultEnvMap(confDir string) map[string]string {
	out := make(map[string]string)
	if confDir == "" {
		confDir = "/etc/eluvixos"
	}
	data, err := os.ReadFile(filepath.Join(confDir, "vault.env"))
	if err != nil {
		return out
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		v = strings.Trim(v, `"'`)
		out[k] = v
	}
	return out
}

func isVaultPbsEnabled(confDir string) bool {
	env := readVaultEnvMap(confDir)
	switch strings.ToLower(env["VAULT_PBS_ENABLED"]) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func vaultLoginEndpointLines(primaryIP, confDir string) []string {
	lines := []string{
		fmt.Sprintf(" S3 Object-Lock Endpoint : https://%s:8333", primaryIP),
		fmt.Sprintf(" Permafrost Glass Console: https://%s:8443", primaryIP),
	}
	if isVaultPbsEnabled(confDir) {
		lines = append(lines, fmt.Sprintf(" Proxmox Backup Server   : https://%s:8007", primaryIP))
	}
	return lines
}

func defaultSystemdUnitExists(unit string) bool {
	for _, dir := range []string{"/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"} {
		if _, err := os.Stat(filepath.Join(dir, unit)); err == nil {
			return true
		}
	}
	return false
}

func vaultRestartUnits(confDir string, unitExists func(string) bool) []string {
	if unitExists == nil {
		unitExists = defaultSystemdUnitExists
	}
	units := []string{"seaweedfs"}
	if unitExists("axonwall-vault-ui.service") {
		units = append(units, "axonwall-vault-ui")
	}
	if isVaultPbsEnabled(confDir) {
		for _, pbsUnit := range []string{"proxmox-backup-proxy", "proxmox-backup"} {
			if unitExists(pbsUnit + ".service") {
				units = append(units, pbsUnit)
			}
		}
	}
	return units
}
