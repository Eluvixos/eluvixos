package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Slice 2.3: daemon CRUD binds as the privileged identity; a
// missing credential fails closed with no peercred fallback.

func withDaemonPassFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "daemon.pw")
	if content != "" {
		if err := os.WriteFile(path, []byte(content+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := daemonPassFile
	daemonPassFile = path
	t.Cleanup(func() { daemonPassFile = old })
	return path
}

func TestDaemonLDAPArgsBindIdentity(t *testing.T) {
	path := withDaemonPassFile(t, "0123456789abcdef0123456789abcdef")
	args, err := daemonLDAPArgs("dc=example,dc=org", "-b", "ou=users,dc=example,dc=org")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"-x", "-H ldap://127.0.0.1:389", "-D cn=svc-axonwalld,ou=services,dc=example,dc=org", "-y " + path} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args %q missing %q", joined, want)
		}
	}
	for _, banned := range []string{"EXTERNAL", "ldapi", "cn=admin"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("args %q contain banned %q", joined, banned)
		}
	}
}

// Negative control: no credential -> loud error, no command, and
// the error names the refused peercred fallback.
func TestDaemonLDAPMissingCredentialFailsClosed(t *testing.T) {
	withDaemonPassFile(t, "")
	dm := &DirectoryManager{baseDN: "dc=example,dc=org"}
	cmd, err := dm.ldapCommand("ldapsearch", "-LLL")
	if cmd != nil || err == nil {
		t.Fatalf("cmd=%v err=%v, want nil + error", cmd, err)
	}
	if !strings.Contains(err.Error(), "refusing to fall back to ldapi peercred") {
		t.Fatalf("err = %v", err)
	}
	// Short credential is equally refused.
	withDaemonPassFile(t, "short")
	if _, err := daemonBindCredential(); err == nil {
		t.Fatal("short credential accepted")
	}
}

func TestEnsureDaemonACLInRules(t *testing.T) {
	rules := []string{
		`to attrs=userPassword by self write by dn.regex=".*uidNumber=0,cn=peercred,cn=external,cn=auth$" manage by dn.exact="cn=replicator,dc=example,dc=org" read by anonymous auth by * none`,
		`to * by users read by * none`,
		`to * by dn.exact="cn=svc-axonwalld,ou=services,dc=example,dc=org" manage by * none`,
	}
	out := ensureDaemonACLInRules(rules, "cn=svc-axonwalld,ou=services,dc=example,dc=org")
	if !strings.Contains(out[0], `cn=auth$" manage by dn.exact="cn=svc-axonwalld,ou=services,dc=example,dc=org" manage by dn.exact="cn=replicator`) {
		t.Fatalf("rule0 = %s", out[0])
	}
	if out[1] != `to * by users read by dn.exact="cn=svc-axonwalld,ou=services,dc=example,dc=org" manage by * none` {
		t.Fatalf("rule1 = %s", out[1])
	}
	if out[2] != rules[2] {
		t.Fatalf("already-present rule changed: %s", out[2])
	}
	// Idempotent.
	again := ensureDaemonACLInRules(out, "cn=svc-axonwalld,ou=services,dc=example,dc=org")
	if strings.Join(again, "\n") != strings.Join(out, "\n") {
		t.Fatal("ACL transform not idempotent")
	}
}

// Rotation: directory accepts new credential (PATH-stubbed
// ldapmodify), persisted file is replaced 0600, staged file gone.
func TestRotateDaemonBindCredential(t *testing.T) {
	path := withDaemonPassFile(t, "old-credential-0123456789abcdef")
	dir := t.TempDir()
	stub := "#!/bin/sh\ncat > /dev/null\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "ldapmodify"), []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	dm := &DirectoryManager{baseDN: "dc=example,dc=org"}
	if err := dm.RotateDaemonBindCredential(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) == "old-credential-0123456789abcdef" {
		t.Fatal("credential not rotated")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("credential mode = %o, want 600", info.Mode().Perm())
	}
	if _, err := os.Stat(path + ".pending"); !os.IsNotExist(err) {
		t.Fatal("staged credential left behind")
	}
}

// Negative control: directory rejects -> old credential stays
// persisted and active, staged file removed.
func TestRotateDaemonBindCredentialRejectedKeepsOld(t *testing.T) {
	path := withDaemonPassFile(t, "old-credential-0123456789abcdef")
	dir := t.TempDir()
	stub := "#!/bin/sh\ncat > /dev/null\necho 'Invalid credentials' >&2\nexit 49\n"
	if err := os.WriteFile(filepath.Join(dir, "ldapmodify"), []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	dm := &DirectoryManager{baseDN: "dc=example,dc=org"}
	if err := dm.RotateDaemonBindCredential(); err == nil {
		t.Fatal("rejected rotation reported success")
	}
	data, _ := os.ReadFile(path)
	if strings.TrimSpace(string(data)) != "old-credential-0123456789abcdef" {
		t.Fatalf("persisted credential changed on rejected rotation: %q", data)
	}
	if _, err := os.Stat(path + ".pending"); !os.IsNotExist(err) {
		t.Fatal("staged credential left behind")
	}
}

func TestNormalizeSecretFileNoNewline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "daemon.pw")
	if err := os.WriteFile(path, []byte("secret-value-0123456789\r\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := normalizeSecretFileNoNewline(path); err != nil {
		t.Fatalf("normalizeSecretFileNoNewline error: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret-value-0123456789" {
		t.Fatalf("normalized content = %q, want %q", got, "secret-value-0123456789")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("normalized mode = %o, want 600", info.Mode().Perm())
	}
}

func TestEnsureServiceLDAPBindMissingFileNoOp(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.secret")
	if err := EnsureServiceLDAPBind("dc=example,dc=org", "decknexus", missing); err != nil {
		t.Fatalf("expected nil for missing secret file, got %v", err)
	}
}

func TestEnsureServiceLDAPBindHealsInvalidCredentialsAndPreservesMode(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "ldap-bind.secret")
	if err := os.WriteFile(secretPath, []byte("decknexus-secret-0123456789\n"), 0640); err != nil {
		t.Fatal(err)
	}
	// Ensure exact mode despite umask.
	if err := os.Chmod(secretPath, 0640); err != nil {
		t.Fatal(err)
	}
	ldifLog := filepath.Join(dir, "ldif.out")
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	whoamiStub := "#!/bin/sh\necho 'ldap_bind: Invalid credentials (49)' >&2\nexit 49\n"
	if err := os.WriteFile(filepath.Join(binDir, "ldapwhoami"), []byte(whoamiStub), 0755); err != nil {
		t.Fatal(err)
	}
	modifyStub := "#!/bin/sh\ncat > " + ldifLog + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "ldapmodify"), []byte(modifyStub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	if err := EnsureServiceLDAPBind("dc=example,dc=org", "decknexus", secretPath); err != nil {
		t.Fatalf("EnsureServiceLDAPBind error: %v", err)
	}
	got, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "decknexus-secret-0123456789" {
		t.Fatalf("secret content = %q, want trimmed secret", got)
	}
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("secret mode = %o, want 640", info.Mode().Perm())
	}
	ldif, err := os.ReadFile(ldifLog)
	if err != nil {
		t.Fatalf("expected ldapmodify to be called: %v", err)
	}
	if !strings.Contains(string(ldif), "dn: cn=decknexus,ou=services,dc=example,dc=org") {
		t.Fatalf("ldif missing expected DN: %s", ldif)
	}
	if !strings.Contains(string(ldif), "userPassword: {SSHA}") {
		t.Fatalf("ldif missing SSHA userPassword: %s", ldif)
	}
}
