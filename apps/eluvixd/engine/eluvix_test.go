package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleEluvixHelmChartYAML(version, extraValues string) string {
	base := strings.Join([]string{
		"apiVersion: helm.cattle.io/v1",
		"kind: HelmChart",
		"metadata:",
		"  name: eluvix-brain",
		"  namespace: kube-system",
		"spec:",
		"  chart: oci://ghcr.io/eluvixos/charts/eluvix-brain",
		`  version: "` + version + `"`,
		"  targetNamespace: eluvix",
		"  createNamespace: false",
		"  failurePolicy: abort",
		"  valuesContent: |-",
		"    replicaCount: 1",
		"    persistence:",
		"      enabled: true",
		"      storageClass: axonwall-zfs-local",
		"      accessMode: ReadWriteOnce",
		"      size: 10Gi",
		"    existingSecret: eluvix-brain-secrets",
	}, "\n")
	if extraValues != "" {
		base += "\n" + extraValues
	}
	return base + "\n"
}

func TestEluvixManagerK3sLifecycleAndPinning(t *testing.T) {
	tmp := t.TempDir()
	m := NewEluvixManager(filepath.Join(tmp, "etc-eluvix"), filepath.Join(tmp, "secrets-eluvix"))
	m.manifestDir = filepath.Join(tmp, "manifests")
	m.systemdUnitDir = filepath.Join(tmp, "systemd")
	m.systemctlAvailable = func() bool { return false }

	bundle := EluvixRuntimeBundle{
		Enabled:                    true,
		BrainEnabled:               true,
		DeploymentMode:             "k3s-helm",
		K3sDependencyMet:           true,
		RouterDomain:               "eluvix.axonwall.local",
		RouterListenPort:           3588,
		SwitchyardPort:             8080,
		TeePolicy:                  "prefer-tee",
		BrainDomain:                "brain.axonwall.local",
		BrainListenPort:            3590,
		BrainRealtimePort:          3591,
		BrainEnableRealtime:        true,
		BrainRequireWebAuthn:       true,
		BrainNamespace:             "eluvix",
		BrainStorageClass:          "axonwall-zfs-local",
		BrainStorageSizeGb:         10,
		ConnectVigilanteController: true,
		BrainHelmChartYaml:         sampleEluvixHelmChartYAML("0.1.1", ""),
	}
	raw, _ := json.Marshal(bundle)
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatalf("expected valid k3s-helm bundle to apply, got: %v", err)
	}

	mPath := filepath.Join(m.manifestDir, "axonwall-eluvix-brain.yaml")
	rendered, err := os.ReadFile(mPath)
	if err != nil {
		t.Fatalf("expected manifest file at %s: %v", mPath, err)
	}
	if !strings.Contains(string(rendered), "ELUVIX_VAULT_MASTER_KEY:") || !strings.Contains(string(rendered), `"helm.sh/resource-policy": keep`) {
		t.Fatalf("rendered manifest missing Secret or keep annotation:\n%s", string(rendered))
	}

	// Re-apply must preserve identical vault master key (never rotate over existing SQLite vault).
	secBefore, err := os.ReadFile(filepath.Join(m.secretsDir, "secrets.json"))
	if err != nil {
		t.Fatalf("expected persisted secrets.json: %v", err)
	}
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatalf("re-apply failed: %v", err)
	}
	secAfter, _ := os.ReadFile(filepath.Join(m.secretsDir, "secrets.json"))
	if string(secBefore) != string(secAfter) {
		t.Fatalf("secrets rotated across idempotent apply")
	}

	// Floating / wrong chart version must fail closed before touching disk.
	badVer := bundle
	badVer.BrainHelmChartYaml = sampleEluvixHelmChartYAML("0.2.0", "")
	badVerRaw, _ := json.Marshal(badVer)
	if err := m.ApplyConfig(badVerRaw); err == nil {
		t.Fatalf("expected unpinned version 0.2.0 to be rejected")
	}

	// Forbidden image override inside valuesContent must fail closed.
	badImg := bundle
	badImg.BrainHelmChartYaml = sampleEluvixHelmChartYAML("0.1.1", "    image:\n      repository: evil.example/pwn")
	badImgRaw, _ := json.Marshal(badImg)
	if err := m.ApplyConfig(badImgRaw); err == nil {
		t.Fatalf("expected forbidden image override in valuesContent to be rejected")
	}

	// RWX storageClass must fail closed (SQLite WAL corruption guard).
	badRwx := bundle
	badRwx.BrainStorageClass = "axonwall-zfs-rwx"
	badRwxRaw, _ := json.Marshal(badRwx)
	if err := m.ApplyConfig(badRwxRaw); err == nil {
		t.Fatalf("expected RWX storageClass to be rejected")
	}

	// Disabling removes manifest file while retaining secrets.json.
	disabled := bundle
	disabled.Enabled = false
	disRaw, _ := json.Marshal(disabled)
	if err := m.ApplyConfig(disRaw); err != nil {
		t.Fatalf("disable apply failed: %v", err)
	}
	if _, err := os.Stat(mPath); !os.IsNotExist(err) {
		t.Fatalf("expected manifest %s removed on disable", mPath)
	}
	if _, err := os.Stat(filepath.Join(m.secretsDir, "secrets.json")); err != nil {
		t.Fatalf("expected secrets.json retained on disable: %v", err)
	}
}

func TestEluvixManagerSystemdAndCorruptSecretFailClosed(t *testing.T) {
	tmp := t.TempDir()
	m := NewEluvixManager(filepath.Join(tmp, "etc-eluvix"), filepath.Join(tmp, "secrets-eluvix"))
	m.manifestDir = filepath.Join(tmp, "manifests")
	m.systemdUnitDir = filepath.Join(tmp, "systemd")
	m.routerEntrypoint = filepath.Join(tmp, "missing-router.mjs")
	m.brainEntrypoint = filepath.Join(tmp, "missing-brain.mjs")
	var ranArgs [][]string
	m.systemctlAvailable = func() bool { return true }
	m.systemctlRunner = func(args ...string) error {
		ranArgs = append(ranArgs, args)
		return nil
	}

	bundle := EluvixRuntimeBundle{
		Enabled:                    true,
		BrainEnabled:               true,
		DeploymentMode:             "systemd",
		RouterDomain:               "eluvix.axonwall.local",
		RouterListenPort:           3588,
		SwitchyardPort:             8080,
		TeePolicy:                  "prefer-tee",
		BrainDomain:                "brain.axonwall.local",
		BrainListenPort:            3590,
		BrainRealtimePort:          3591,
		BrainEnableRealtime:        true,
		BrainRequireWebAuthn:       true,
		BrainNamespace:             "eluvix",
		BrainStorageClass:          "axonwall-zfs-local",
		BrainStorageSizeGb:         10,
		ConnectVigilanteController: true,
	}
	raw, _ := json.Marshal(bundle)
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatalf("systemd ApplyConfig failed: %v", err)
	}

	routerUnit, err := os.ReadFile(filepath.Join(m.systemdUnitDir, "eluvix.service"))
	if err != nil || !strings.Contains(string(routerUnit), `ELUVIX_BRAIN_URL=https://127.0.0.1:3590`) {
		t.Fatalf("router unit missing ELUVIX_BRAIN_URL: %v\n%s", err, string(routerUnit))
	}
	brainUnit, err := os.ReadFile(filepath.Join(m.systemdUnitDir, "eluvix-brain.service"))
	if err != nil || !strings.Contains(string(brainUnit), `ELUVIX_ROUTER_URL=https://127.0.0.1:3588`) {
		t.Fatalf("brain unit missing ELUVIX_ROUTER_URL: %v\n%s", err, string(brainUnit))
	}

	// Corrupt secrets.json must fail closed rather than overwriting vault keys.
	_ = os.WriteFile(filepath.Join(m.secretsDir, "secrets.json"), []byte("{corrupt"), 0600)
	if err := m.ApplyConfig(raw); err == nil {
		t.Fatalf("expected corrupt secrets.json to fail closed")
	}
}
