package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Capability program Phase 4 slice 4.11: replica OTP join
// automation. OTP values live only in secrets.json (0600) and the
// rendered k8s Secret -- never in Helm values, status, or logs.

func freeIpaReplicaBundle() FreeIpaRuntimeBundle {
	bundle := freeIpaTestBundle()
	bundle.Mode = "ha"
	bundle.Replicas = 3
	bundle.Topology = "ha-3-node"
	bundle.Servers = []FreeIpaServerPlan{
		{ReleaseName: "freeipa", FQDN: "ipa.id.example.com", ChartMode: "master", SetupCA: true},
		{ReleaseName: "freeipa-2", FQDN: "ipa2.id.example.com", ChartMode: "replica", MasterFQDN: "ipa.id.example.com", SetupCA: true},
		{ReleaseName: "freeipa-3", FQDN: "ipa3.id.example.com", ChartMode: "replica", MasterFQDN: "ipa.id.example.com", SetupCA: true},
	}
	return bundle
}

func TestFreeIpaReplicaOtpProvisioning(t *testing.T) {
	configDir := t.TempDir()
	manifestDir := t.TempDir()
	m := &FreeIpaManager{configDir: configDir, manifestDir: manifestDir}
	raw, _ := json.Marshal(freeIpaReplicaBundle())
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(manifestDir, "axonwall-freeipa.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"freeipa-2-otp", "freeipa-3-otp"} {
		if !strings.Contains(string(manifest), "name: "+name) {
			t.Errorf("manifest missing OTP secret %s", name)
		}
	}
	secRaw, err := os.ReadFile(filepath.Join(configDir, "secrets.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sec freeIpaHostSecrets
	if err := json.Unmarshal(secRaw, &sec); err != nil {
		t.Fatal(err)
	}
	if len(sec.ReplicaOTPs) != 2 {
		t.Fatalf("expected 2 replica OTPs, got %v", sec.ReplicaOTPs)
	}
	for release, otp := range sec.ReplicaOTPs {
		if otp == "" || otp == sec.DM || otp == sec.Admin {
			t.Errorf("OTP for %s empty or colliding", release)
		}
		// OTP appears in the Secret doc but never in Helm values:
		// the valuesContent section references the secret by name.
		if strings.Contains(string(manifest), "otpSecretRef:\n      name: "+release+"-otp\n      key: "+otp) {
			t.Errorf("OTP value leaked into Helm values for %s", release)
		}
	}
	// Status never carries OTP values.
	statusJSON, _ := json.Marshal(m.GetStatus(context.Background()))
	for _, otp := range sec.ReplicaOTPs {
		if strings.Contains(string(statusJSON), otp) {
			t.Error("OTP value leaked into status")
		}
	}

	// Re-apply retains OTPs (mid-join replica must not rotate).
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatal(err)
	}
	sec2Raw, _ := os.ReadFile(filepath.Join(configDir, "secrets.json"))
	var sec2 freeIpaHostSecrets
	if err := json.Unmarshal(sec2Raw, &sec2); err != nil {
		t.Fatal(err)
	}
	if sec2.ReplicaOTPs["freeipa-2"] != sec.ReplicaOTPs["freeipa-2"] {
		t.Error("OTP must be retained across applies")
	}

	// Explicit rotation changes exactly one OTP.
	if err := m.RotateReplicaOTP("freeipa-2"); err != nil {
		t.Fatal(err)
	}
	sec3Raw, _ := os.ReadFile(filepath.Join(configDir, "secrets.json"))
	var sec3 freeIpaHostSecrets
	if err := json.Unmarshal(sec3Raw, &sec3); err != nil {
		t.Fatal(err)
	}
	if sec3.ReplicaOTPs["freeipa-2"] == sec.ReplicaOTPs["freeipa-2"] {
		t.Error("rotation must change the OTP")
	}
	if sec3.ReplicaOTPs["freeipa-3"] != sec.ReplicaOTPs["freeipa-3"] {
		t.Error("rotation must not touch other replicas")
	}
	if err := m.RotateReplicaOTP("freeipa-9"); err == nil {
		t.Error("rotating an unprovisioned release must fail")
	}
}
