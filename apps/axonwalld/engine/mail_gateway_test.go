package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Slices 3.3/3.5 daemon mediation: DKIM custody + selector
// rotation, relay secret by ref (fail-closed), ACME TLS split,
// queue/status.

func testMailManager(t *testing.T) *MailGatewayManager {
	t.Helper()
	dir := t.TempDir()
	m := NewMailGatewayManager()
	m.managedConfigPath = filepath.Join(dir, "mail_gateway_config.json")
	m.dkimDir = filepath.Join(dir, "dkim")
	m.secretsDir = filepath.Join(dir, "secrets")
	m.tlsDir = filepath.Join(dir, "tls")
	m.postfixDir = filepath.Join(dir, "postfix")
	m.acmeCertsDir = filepath.Join(dir, "certs")
	m.postmapRunner = func(string) error { return nil }
	m.queueRunner = func() (string, error) { return "Mail queue is empty\n", nil }
	m.unitActive = func(string) bool { return true }
	return m
}

func applyMail(t *testing.T, m *MailGatewayManager, cfg MailGatewayManagedConfig) error {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.managedConfigPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	return m.ApplyConfig(data)
}

func TestMailDKIMKeyCustodyAndRotation(t *testing.T) {
	m := testMailManager(t)
	cfg := MailGatewayManagedConfig{
		Enabled: true, Backend: "mail-gateway", MyHostname: "mail.example.org",
		MyDomain: "example.org", SMTPPort: 25, RspamdEnabled: true,
		DKIMEnabled: true, DKIMSelector: "axonwall",
	}
	if err := applyMail(t, m, cfg); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(m.dkimDir, "example.org.axonwall.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// Least-privilege but signer-readable: 0640 root:<rspamd group>
	// in a 0750 directory (a root-only 0600/0700 breaks Rspamd,
	// whose workers drop privileges; world-readable leaks the key).
	if info.Mode().Perm() != 0640 {
		t.Fatalf("dkim key mode = %o, want 640", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(m.dkimDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0750 {
		t.Fatalf("dkim dir mode = %o, want 750", dirInfo.Mode().Perm())
	}
	firstKey, _ := os.ReadFile(keyPath)
	status := m.GetStatus()
	if !status.DKIMKeyPresent || !strings.HasPrefix(status.DKIMPublicKey, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("status dkim = %+v", status)
	}
	// Re-apply never overwrites the key.
	if err := applyMail(t, m, cfg); err != nil {
		t.Fatal(err)
	}
	againKey, _ := os.ReadFile(keyPath)
	if string(firstKey) != string(againKey) {
		t.Fatal("dkim key regenerated on re-apply")
	}
	// Rotation = new selector; old key remains.
	cfg.DKIMSelector = "mail2027"
	if err := applyMail(t, m, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.dkimDir, "example.org.mail2027.key")); err != nil {
		t.Fatal("rotated selector key missing")
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatal("old selector key removed on rotation")
	}
}

// Negative control: relay auth with a missing secret ref fails the
// apply loudly and renders no sasl_passwd.
func TestMailRelaySecretFailClosed(t *testing.T) {
	m := testMailManager(t)
	cfg := MailGatewayManagedConfig{
		Enabled: true, MyHostname: "mail.example.org", MyDomain: "example.org",
		RelayHost: "smtp.provider.example", RelayPort: 587,
		RelayUsername: "relay-user", RelaySecretRef: "provider-relay",
	}
	if err := applyMail(t, m, cfg); err == nil {
		t.Fatal("apply with missing relay secret succeeded")
	}
	if _, err := os.Stat(filepath.Join(m.postfixDir, "sasl_passwd")); !os.IsNotExist(err) {
		t.Fatal("sasl_passwd rendered without secret")
	}
	// Provision the secret by ref name: renders 0600.
	if err := os.MkdirAll(m.secretsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.secretsDir, "provider-relay.pw"), []byte("s3cr3t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyMail(t, m, cfg); err != nil {
		t.Fatal(err)
	}
	saslPath := filepath.Join(m.postfixDir, "sasl_passwd")
	data, err := os.ReadFile(saslPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "[smtp.provider.example]:587 relay-user:s3cr3t\n" {
		t.Fatalf("sasl_passwd = %q", data)
	}
	info, _ := os.Stat(saslPath)
	if info.Mode().Perm() != 0600 {
		t.Fatalf("sasl_passwd mode = %o, want 600", info.Mode().Perm())
	}
	if !m.GetStatus().RelayConfigured {
		t.Fatal("status relayConfigured false after render")
	}
	// Path-traversal ref is refused.
	cfg.RelaySecretRef = "../etc/passwd"
	if err := applyMail(t, m, cfg); err == nil {
		t.Fatal("traversal secret ref accepted")
	}
}

func TestMailACMETLSSplit(t *testing.T) {
	m := testMailManager(t)
	if err := os.MkdirAll(m.acmeCertsDir, 0755); err != nil {
		t.Fatal(err)
	}
	combined := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n" +
		"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(filepath.Join(m.acmeCertsDir, "mail_example_org.pem"), []byte(combined), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := MailGatewayManagedConfig{
		Enabled: true, MyHostname: "mail.example.org", MyDomain: "example.org",
		SubmissionEnabled: true, SubmissionPort: 587,
		TLSCertPath: filepath.Join(m.tlsDir, "tls.crt"),
		TLSKeyPath:  filepath.Join(m.tlsDir, "tls.key"),
	}
	if err := applyMail(t, m, cfg); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(m.tlsDir, "tls.crt"))
	if err != nil || !strings.Contains(string(cert), "BEGIN CERTIFICATE") || strings.Contains(string(cert), "PRIVATE KEY") {
		t.Fatalf("tls.crt = %q err=%v", cert, err)
	}
	keyInfo, err := os.Stat(filepath.Join(m.tlsDir, "tls.key"))
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("tls.key mode/err = %v %v", keyInfo, err)
	}
	if !m.GetStatus().TLSPresent {
		t.Fatal("status tlsPresent false after ACME split")
	}
}

func TestParsePostqueueDepth(t *testing.T) {
	if got := parsePostqueueDepth("Mail queue is empty\n"); got != 0 {
		t.Fatalf("empty queue = %d", got)
	}
	out := "-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------\n" +
		"ABC123DEF4     1234 Mon Dec 13 00:00:00  alice@example.org\n" +
		"                 bob@example.org\n" +
		"-- 2 Kbytes in 3 Requests.\n"
	if got := parsePostqueueDepth(out); got != 3 {
		t.Fatalf("queue depth = %d, want 3", got)
	}
}

func TestMailStatusDisabledHealthy(t *testing.T) {
	m := testMailManager(t)
	status := m.GetStatus()
	if status.Enabled || !status.Healthy {
		t.Fatalf("never-enabled status = %+v", status)
	}
}

// Rspamd key permissions: group ownership follows the rspamd group,
// and a permissive pre-existing key/dir is repaired on apply rather
// than preserved (negative control).
func TestMailDKIMKeyPermissionsRepaired(t *testing.T) {
	m := testMailManager(t)
	m.rspamdGroupID = func() (int, bool) { return os.Getgid(), true }
	cfg := MailGatewayManagedConfig{
		Enabled: true, Backend: "mail-gateway", MyHostname: "mail.example.org",
		MyDomain: "example.org", SMTPPort: 25, RspamdEnabled: true,
		DKIMEnabled: true, DKIMSelector: "axonwall",
	}
	if err := applyMail(t, m, cfg); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(m.dkimDir, "example.org.axonwall.key")
	// Simulate a permissive leftover from a manual copy.
	if err := os.Chmod(keyPath, 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(m.dkimDir, 0777); err != nil {
		t.Fatal(err)
	}
	if err := applyMail(t, m, cfg); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(keyPath)
	if info.Mode().Perm() != 0640 {
		t.Fatalf("permissive dkim key not repaired: mode = %o, want 640", info.Mode().Perm())
	}
	dirInfo, _ := os.Stat(m.dkimDir)
	if dirInfo.Mode().Perm() != 0750 {
		t.Fatalf("permissive dkim dir not repaired: mode = %o, want 750", dirInfo.Mode().Perm())
	}
	// Status carries the mediated DKIM declaration.
	status := m.GetStatus()
	found := false
	for _, rec := range status.Records {
		if rec.Name == "axonwall._domainkey" && rec.Type == "TXT" && rec.Zone == "example.org" {
			found = true
		}
	}
	if !found {
		t.Fatalf("status records missing DKIM declaration: %+v", status.Records)
	}
}
