package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func generateTestEd25519Key(t *testing.T, comment string) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		line += " " + comment
	}
	return line, ssh.FingerprintSHA256(sshPub)
}

func generateTestRSAKey(t *testing.T, bits int) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate rsa-%d: %v", bits, err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestValidateAdminUsername(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"admin", "admin", false},
		{"djehauti", "djehauti", false},
		{"ops_user-1", "ops_user-1", false},
		{"", "", true},
		{"root", "", true},
		{"axonwall", "", true},
		{"openldap", "", true},
		{"Admin", "", true},
		{"bad;user", "", true},
		{"-leading", "", true},
	}
	for _, tc := range cases {
		got, err := ValidateAdminUsername(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateAdminUsername(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ValidateAdminUsername(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateGitHubUsername(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"octocat", "octocat", false},
		{"@Eluvix-OS", "Eluvix-OS", false},
		{"a", "a", false},
		{"", "", true},
		{"bad--name", "", true},
		{"-lead", "", true},
		{"trail-", "", true},
		{"../admin", "", true},
		{strings.Repeat("a", 40), "", true},
	}
	for _, tc := range cases {
		got, err := ValidateGitHubUsername(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateGitHubUsername(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ValidateGitHubUsername(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAdminProvisionParseAndValidateSSHPublicKeys(t *testing.T) {
	edKey, edFP := generateTestEd25519Key(t, "laptop")
	rsa2048 := generateTestRSAKey(t, 2048)
	rsa1024 := generateTestRSAKey(t, 1024)

	raw := strings.Join([]string{
		"# comment line",
		edKey,
		edKey + " duplicate",
		rsa2048,
		"ssh-dss AAAAB3NzaC1kc3MAAACBAIgnoredLegacyKey",
	}, "\n")
	keys, skipped, err := ParseAndValidateSSHPublicKeys(raw, "github:octocat")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d keys, want 2 (deduplicated)", len(keys))
	}
	if skipped != 1 {
		t.Fatalf("skipped = %d, want 1", skipped)
	}
	if keys[0].Fingerprint != edFP {
		t.Errorf("fingerprint = %q, want %q", keys[0].Fingerprint, edFP)
	}

	// Reject option injection
	if _, _, err := ParseAndValidateSSHPublicKeys(`command="/bin/sh" `+edKey, "octocat"); err == nil {
		t.Error("expected error for authorized_keys command= option")
	}
	// Reject HTML body
	if _, _, err := ParseAndValidateSSHPublicKeys("<!DOCTYPE html><html><body>404</body></html>", "octocat"); err == nil {
		t.Error("expected error for HTML response")
	}
	// Reject weak RSA-1024
	if _, _, err := ParseAndValidateSSHPublicKeys(rsa1024, "octocat"); err == nil {
		t.Error("expected error for weak 1024-bit RSA key")
	}
}

func TestFetchGitHubSSHKeys(t *testing.T) {
	edKey, edFP := generateTestEd25519Key(t, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/octocat.keys":
			_, _ = w.Write([]byte(edKey + "\n"))
		case "/huge.keys":
			_, _ = w.Write([]byte(strings.Repeat("A", maxGitHubKeysBodyBytes+10)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	keys, _, err := FetchGitHubSSHKeys(context.Background(), srv.Client(), srv.URL, "octocat")
	if err != nil {
		t.Fatalf("FetchGitHubSSHKeys octocat failed: %v", err)
	}
	if len(keys) != 1 || keys[0].Fingerprint != edFP {
		t.Fatalf("unexpected keys: %+v", keys)
	}

	if _, _, err := FetchGitHubSSHKeys(context.Background(), srv.Client(), srv.URL, "missing"); !errors.Is(err, ErrGitHubUserNotFound) {
		t.Fatalf("expected ErrGitHubUserNotFound, got %v", err)
	}

	if _, _, err := FetchGitHubSSHKeys(context.Background(), srv.Client(), srv.URL, "huge"); err == nil {
		t.Fatal("expected size-limit error for oversized response")
	}
}

func TestFormatInstallerConfigAdminAndLDAP(t *testing.T) {
	edKey, _ := generateTestEd25519Key(t, "ops")
	cfg := DefaultInstallerConfig()
	cfg.AdminUser = "djehauti"
	cfg.AdminPassword = "SuperSecretAdminPassword!"
	cfg.AdminGitHubUser = "djehauti"
	cfg.AdminSSHKeys = []string{edKey}
	cfg.LDAPEnabled = true
	cfg.LDAPMode = "external"
	cfg.LDAPURI = "ldaps://ipa.eluvix.internal:636"
	cfg.LDAPBaseDN = "dc=eluvix,dc=internal"
	cfg.LDAPSchema = "freeipa"
	cfg.LDAPBindDN = "uid=admin,cn=users,cn=accounts,dc=eluvix,dc=internal"
	cfg.LDAPBindPassword = "BindSecretPassword!"
	cfg.LDAPCACertPath = "/etc/ssl/certs/ipa-ca.crt"

	out := FormatInstallerConfig(cfg)
	wantB64 := base64.StdEncoding.EncodeToString([]byte(edKey + "\n"))
	for _, want := range []string{
		"ADMIN_USER='djehauti'",
		"ADMIN_GITHUB_USER='djehauti'",
		"ADMIN_SSH_KEYS_B64='" + wantB64 + "'",
		"LDAP_PROVISION_ENABLED=1",
		"LDAP_MODE='external'",
		"LDAP_SCHEMA='freeipa'",
		"LDAP_URI='ldaps://ipa.eluvix.internal:636'",
		"LDAP_BASE_DN='dc=eluvix,dc=internal'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("FormatInstallerConfig missing %q in:\n%s", want, out)
		}
	}

	redacted := redactDiagnosticsSecrets(out, cfg)
	if strings.Contains(redacted, "BindSecretPassword!") || strings.Contains(redacted, "SuperSecretAdminPassword!") {
		t.Fatalf("redactDiagnosticsSecrets leaked secret:\n%s", redacted)
	}
}
