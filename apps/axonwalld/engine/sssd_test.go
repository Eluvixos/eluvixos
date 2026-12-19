package engine

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestDisableConflictingSSSDSockets(t *testing.T) {
	origRunner := sssdSystemctlRunner
	t.Cleanup(func() { sssdSystemctlRunner = origRunner })

	var calls [][]string
	sssdSystemctlRunner = func(args ...string) error {
		cp := make([]string, len(args))
		copy(cp, args)
		calls = append(calls, cp)
		return nil
	}

	disableConflictingSSSDSockets()

	want := [][]string{
		{
			"--no-ask-password", "disable", "--now",
			"sssd-nss.socket", "sssd-pam.socket", "sssd-ssh.socket",
			"sssd-sudo.socket", "sssd-autofs.socket", "sssd-pac.socket",
		},
		{
			"--no-ask-password", "reset-failed",
			"sssd-nss.socket", "sssd-pam.socket", "sssd-ssh.socket",
			"sssd-sudo.socket", "sssd-autofs.socket", "sssd-pac.socket",
		},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("systemctl calls = %#v, want %#v", calls, want)
	}
}

// Slice 2.5: provider-issued SSSD credential replaces the
// HMAC-derived password. Generated once, persisted 0600, stable
// across calls, and read (never minted) by config rendering.
func TestSSSDBindCredentialProviderIssued(t *testing.T) {
	dir := t.TempDir()
	old := sssdBindPassFile
	sssdBindPassFile = dir + "/sssd.pw"
	t.Cleanup(func() { sssdBindPassFile = old })

	if _, ok := SSSDBindCredential(); ok {
		t.Fatal("credential reported present before provisioning")
	}
	cred, err := EnsureSSSDBindCredential()
	if err != nil {
		t.Fatal(err)
	}
	if len(cred) < 16 {
		t.Fatalf("credential too short: %d chars", len(cred))
	}
	again, err := EnsureSSSDBindCredential()
	if err != nil {
		t.Fatal(err)
	}
	if again != cred {
		t.Fatal("credential regenerated on second ensure (peers would disagree)")
	}
	info, err := os.Stat(sssdBindPassFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("credential mode = %o, want 600", info.Mode().Perm())
	}
	cfg, err := BuildSSSDConfigWithFencing("dc=example,dc=org", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "ldap_default_bind_dn = cn=svc-sssd,ou=services,dc=example,dc=org") ||
		!strings.Contains(cfg, "ldap_default_authtok = "+cred) {
		t.Fatalf("sssd.conf does not carry provider-issued credential:\n%s", cfg)
	}
	if !strings.Contains(cfg, "ldap_group_member = memberUid") {
		t.Fatalf("openldap shape group member missing:\n%s", cfg)
	}
}

// Slice 2.4/2.5: FreeIPA shape renders cn=users bases, member
// group semantics, and ipaSshPubKey -- no OpenLDAP DIT remains.
func TestBuildSSSDConfigFreeIPAShape(t *testing.T) {
	// Audit 2026-12-14 (L-36): a non-loopback LDAP URI with no CA
	// certificate fails closed instead of emitting
	// `ldap_tls_reqcert = never` for a remote peer.
	shape := FreeIPAShape("dc=example,dc=org", "ldaps://ipa.example.org:636", "")
	if _, err := buildSSSDConfigForShape(shape, "", "cn=svc-sssd,cn=sysaccounts,cn=etc,dc=example,dc=org", "0123456789abcdef0123", ""); err == nil {
		t.Fatal("expected remote FreeIPA URI without a CA certificate to fail closed, got no error")
	}
	// The FreeIPA shape still renders (search bases, SSH key
	// attribute, group membership) for a loopback URI.
	shape = FreeIPAShape("dc=example,dc=org", "ldaps://127.0.0.1:636", "")
	cfg, err := buildSSSDConfigForShape(shape, "", "cn=svc-sssd,cn=sysaccounts,cn=etc,dc=example,dc=org", "0123456789abcdef0123", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ldap_uri = ldaps://127.0.0.1:636",
		"ldap_user_search_base = cn=users,cn=accounts,dc=example,dc=org",
		"ldap_group_search_base = cn=groups,cn=accounts,dc=example,dc=org",
		"ldap_group_member = member",
		"ldap_user_ssh_public_key = ipaSshPubKey",
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("freeipa sssd.conf missing %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "ou=users") || strings.Contains(cfg, "memberUid") {
		t.Fatalf("freeipa sssd.conf still carries OpenLDAP DIT:\n%s", cfg)
	}
}
