package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Capability program Phase 4 slice 4.5: HelmChart allowlist pin +
// daemon manager (secret generation/persistence fail-closed, atomic
// manifest write, disable retains data). SPIKE-GATED runtime (D18):
// no live FreeIPA is exercised here.

const freeIpaTestHelmChartYaml = `apiVersion: helm.cattle.io/v1
kind: HelmChart
metadata:
  name: freeipa
  namespace: kube-system
  labels:
    app.kubernetes.io/managed-by: axonwall
    axonwall.io/freeipa: "true"
spec:
  chart: oci://ghcr.io/axonwall/charts/freeipa
  version: "0.1.0"
  targetNamespace: freeipa
  createNamespace: true
  valuesContent: |-
    mode: master
    realm: "ID.EXAMPLE.COM"
    domain: "id.example.com"
    fqdn: "ipa.id.example.com"
    secrets:
      dm:
        name: freeipa-dm
        key: password
      admin:
        name: freeipa-admin
        key: password
`

func freeIpaTestBundle() FreeIpaRuntimeBundle {
	return FreeIpaRuntimeBundle{
		Enabled:          true,
		K3sDependencyMet: true,
		Namespace:        "freeipa",
		Domain:           "id.example.com",
		Realm:            "ID.EXAMPLE.COM",
		BaseDN:           "dc=id,dc=example,dc=com",
		Mode:             "single",
		Replicas:         1,
		Topology:         "single",
		DNSEnabled:       true,
		CAMode:           "integrated",
		Servers: []FreeIpaServerPlan{
			{ReleaseName: "freeipa", FQDN: "ipa.id.example.com", ChartMode: "master", SetupCA: true},
		},
		HelmChartYaml: freeIpaTestHelmChartYaml,
		SpikeGated:    true,
	}
}

func TestFreeIpaHelmChartAllowlistPin(t *testing.T) {
	if err := validateK3sManifest(freeIpaTestHelmChartYaml); err != nil {
		t.Fatalf("pinned freeipa HelmChart must validate: %v", err)
	}
	negatives := map[string]string{
		"unpinned":       strings.Replace(freeIpaTestHelmChartYaml, "  version: \"0.1.0\"\n", "", 1),
		"wrong version":  strings.Replace(freeIpaTestHelmChartYaml, "\"0.1.0\"", "\"0.2.0\"", 1),
		"floating":       strings.Replace(freeIpaTestHelmChartYaml, "\"0.1.0\"", "\"latest\"", 1),
		"wrong repo":     strings.Replace(freeIpaTestHelmChartYaml, "oci://ghcr.io/axonwall/charts", "oci://ghcr.io/evil/charts", 1),
		"wrong chart":    strings.Replace(freeIpaTestHelmChartYaml, "charts/freeipa", "charts/freeipa-evil", 1),
		"oci repo form":  strings.Replace(freeIpaTestHelmChartYaml, "chart: oci://ghcr.io/axonwall/charts/freeipa", "repo: oci://ghcr.io/axonwall/charts\n  chart: freeipa", 1),
		"oci plus repo":  strings.Replace(freeIpaTestHelmChartYaml, "chart: oci://", "repo: https://charts.example.com\n  chart: oci://", 1),
		"image override": strings.Replace(freeIpaTestHelmChartYaml, "    mode: master\n", "    mode: master\n    image:\n      repository: evil/freeipa\n", 1),
	}
	for name, doc := range negatives {
		if err := validateK3sManifest(doc); err == nil {
			t.Errorf("%s: expected validation refusal, got nil", name)
		}
	}
}

func TestFreeIpaManagerApplyDisableRetainsSecrets(t *testing.T) {
	configDir := t.TempDir()
	manifestDir := t.TempDir()
	m := &FreeIpaManager{configDir: configDir, manifestDir: manifestDir}

	raw, _ := json.Marshal(freeIpaTestBundle())
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatalf("apply: %v", err)
	}
	manifest, err := os.ReadFile(filepath.Join(manifestDir, "axonwall-freeipa.yaml"))
	if err != nil {
		t.Fatalf("manifest not written: %v", err)
	}
	for _, want := range []string{"kind: Namespace", "name: freeipa-dm", "name: freeipa-admin", "kind: HelmChart"} {
		if !strings.Contains(string(manifest), want) {
			t.Errorf("manifest missing %q", want)
		}
	}
	info, err := os.Stat(filepath.Join(manifestDir, "axonwall-freeipa.yaml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("manifest perm = %v, want 0600 (it carries Secret stringData)", info.Mode().Perm())
	}
	secRaw, err := os.ReadFile(filepath.Join(configDir, "secrets.json"))
	if err != nil {
		t.Fatalf("secrets not persisted: %v", err)
	}
	var sec freeIpaHostSecrets
	if err := json.Unmarshal(secRaw, &sec); err != nil || sec.DM == "" || sec.Admin == "" || sec.DM == sec.Admin {
		t.Fatalf("persisted secrets invalid: %+v err=%v", sec, err)
	}
	// Persisted config copy must not carry the HelmChart YAML or secrets.
	cfgRaw, _ := os.ReadFile(filepath.Join(configDir, "config.json"))
	if strings.Contains(string(cfgRaw), sec.DM) || strings.Contains(string(cfgRaw), "HelmChart") {
		t.Error("persisted config leaks secrets or manifest yaml")
	}

	// Re-apply keeps the same credentials (never regenerate).
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	secRaw2, _ := os.ReadFile(filepath.Join(configDir, "secrets.json"))
	if string(secRaw) != string(secRaw2) {
		t.Error("credentials regenerated on re-apply")
	}

	// Disable removes the manifest, retains secrets/config.
	disabled := freeIpaTestBundle()
	disabled.Enabled = false
	disabled.HelmChartYaml = ""
	rawDisabled, _ := json.Marshal(disabled)
	if err := m.ApplyConfig(rawDisabled); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(manifestDir, "axonwall-freeipa.yaml")); !os.IsNotExist(err) {
		t.Error("manifest must be removed on disable")
	}
	if _, err := os.Stat(filepath.Join(configDir, "secrets.json")); err != nil {
		t.Error("secrets must be retained on disable (identity data never auto-deleted)")
	}
}

func TestFreeIpaManagerFailClosed(t *testing.T) {
	configDir := t.TempDir()
	manifestDir := t.TempDir()
	m := &FreeIpaManager{configDir: configDir, manifestDir: manifestDir}

	// Corrupt secrets file: refuse, never regenerate.
	if err := os.WriteFile(filepath.Join(configDir, "secrets.json"), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(freeIpaTestBundle())
	if err := m.ApplyConfig(raw); err == nil || !strings.Contains(err.Error(), "refusing to regenerate") {
		t.Fatalf("corrupt secrets must fail closed, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(manifestDir, "axonwall-freeipa.yaml")); !os.IsNotExist(err) {
		t.Error("no manifest may be written when secrets fail closed")
	}

	// Incomplete secrets file: same refusal.
	if err := os.WriteFile(filepath.Join(configDir, "secrets.json"), []byte(`{"dm":"x"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyConfig(raw); err == nil {
		t.Fatal("incomplete secrets must fail closed")
	}

	// Bad bundles are rejected before any write.
	os.Remove(filepath.Join(configDir, "secrets.json"))
	for name, mutate := range map[string]func(*FreeIpaRuntimeBundle){
		"local domain":   func(b *FreeIpaRuntimeBundle) { b.Domain = "id.local"; b.Realm = "ID.LOCAL" },
		"realm mismatch": func(b *FreeIpaRuntimeBundle) { b.Realm = "OTHER.COM" },
		"fqdn outside":   func(b *FreeIpaRuntimeBundle) { b.Servers[0].FQDN = "ipa.elsewhere.example.com" },
		"system ns":      func(b *FreeIpaRuntimeBundle) { b.Namespace = "kube-system" },
		"no yaml":        func(b *FreeIpaRuntimeBundle) { b.HelmChartYaml = "" },
	} {
		bundle := freeIpaTestBundle()
		mutate(&bundle)
		rawBad, _ := json.Marshal(bundle)
		if err := m.ApplyConfig(rawBad); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
	}
	if _, err := os.Stat(filepath.Join(manifestDir, "axonwall-freeipa.yaml")); !os.IsNotExist(err) {
		t.Error("rejected bundles must not write a manifest")
	}
}

func TestFreeIpaStatusAndBreakGlass(t *testing.T) {
	configDir := t.TempDir()
	manifestDir := t.TempDir()
	m := &FreeIpaManager{configDir: configDir, manifestDir: manifestDir}

	st := m.GetStatus(t.Context())
	if st.Enabled || !st.SpikeGated || st.CaExpiryKnown || st.RolesKnown {
		t.Fatalf("empty status must be disabled + spike-gated unknown: %+v", st)
	}
	bg, err := m.GetBreakGlassCredentials(true)
	if err != nil || bg.Configured || bg.AdminPassword != "" {
		t.Fatalf("break-glass before install must be unconfigured: %+v err=%v", bg, err)
	}

	raw, _ := json.Marshal(freeIpaTestBundle())
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatal(err)
	}
	st = m.GetStatus(t.Context())
	if !st.Enabled || !st.ManifestPresent || st.Realm != "ID.EXAMPLE.COM" {
		t.Fatalf("status after apply: %+v", st)
	}
	if st.LdapBindProbe.Verified {
		t.Error("bind probe must not claim verified without a live realm")
	}
	bg, err = m.GetBreakGlassCredentials(false)
	if err != nil || !bg.Configured || bg.AdminPassword != "" {
		t.Fatalf("break-glass without reveal must hide the credential: %+v", bg)
	}
	bg, err = m.GetBreakGlassCredentials(true)
	if err != nil || bg.AdminPassword == "" || bg.AdminUsername != "admin" {
		t.Fatalf("break-glass reveal: %+v err=%v", bg, err)
	}
}
