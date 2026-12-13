package engine

import (
	"errors"
	"strings"
	"testing"
)

// Slice 2.1: backend selection, provider availability, and the
// anti-silent-skip contract of ensurePluginLDAP.

func TestDirectoryProviderOpenLDAPDefault(t *testing.T) {
	dm := &DirectoryManager{baseDN: "dc=example,dc=org"}
	if dm.Backend() != DirectoryBackendOpenLDAP {
		t.Fatalf("zero-value backend = %q, want openldap", dm.Backend())
	}
	provider, err := dm.Provider()
	if err != nil {
		t.Fatalf("Provider: %v", err)
	}
	if provider.Backend() != DirectoryBackendOpenLDAP || provider.Available() != nil {
		t.Fatalf("provider = %q available=%v", provider.Backend(), provider.Available())
	}
	shape := provider.Shape()
	if shape.URI != "ldap://127.0.0.1:389" || shape.UserSearchBase != "ou=users,dc=example,dc=org" ||
		shape.GroupSearchBase != "ou=groups,dc=example,dc=org" || shape.GroupMemberAttr != "memberUid" {
		t.Fatalf("openldap shape drifted: %+v", shape)
	}
}

// Negative control: freeipa selection is a loud not-yet-available
// error, never a silent OpenLDAP fallback.
func TestDirectoryProviderFreeIPAUnavailableNoFallback(t *testing.T) {
	dm := &DirectoryManager{baseDN: "dc=example,dc=org"}
	if err := dm.SetBackend(DirectoryBackendFreeIPA); err != nil {
		t.Fatalf("SetBackend: %v", err)
	}
	provider, err := dm.Provider()
	if provider != nil {
		t.Fatalf("freeipa provider = %v, want nil (no fallback)", provider)
	}
	if !errors.Is(err, ErrDirectoryBackendNotAvailable) {
		t.Fatalf("err = %v, want ErrDirectoryBackendNotAvailable", err)
	}
	if err := dm.SetBackend(DirectoryBackend("bogus")); err == nil {
		t.Fatal("SetBackend(bogus) succeeded, want loud rejection")
	}
}

func TestFreeIPAShapeSemantics(t *testing.T) {
	shape := FreeIPAShape("dc=example,dc=org", "ldaps://ipa.example.org:636", "/etc/ca.crt")
	if shape.UserSearchBase != "cn=users,cn=accounts,dc=example,dc=org" ||
		shape.GroupSearchBase != "cn=groups,cn=accounts,dc=example,dc=org" ||
		shape.GroupMemberAttr != "member" || shape.SSHKeyAttr != "ipaSshPubKey" ||
		shape.UserDNTemplate != "uid=%u,cn=users,cn=accounts,dc=example,dc=org" ||
		shape.ServiceAccountBase != "cn=sysaccounts,cn=etc,dc=example,dc=org" {
		t.Fatalf("freeipa shape wrong: %+v", shape)
	}
	if _, err := ShapeForBackend(DirectoryBackend("bogus"), "dc=x", "", ""); err == nil {
		t.Fatal("ShapeForBackend(bogus) succeeded")
	}
}

// Negative control (the slice 2.1 point): a declared consumer with
// the backend plugin disabled is a loud unbound error, not nil.
func TestEnsurePluginLDAPDisabledBackendIsLoud(t *testing.T) {
	pm := &PluginManager{installedMap: map[string]string{}, disabledMap: map[string]bool{}}
	pm.dirMgr = &DirectoryManager{baseDN: "dc=example,dc=org"}
	// freeradius declares an LdapIntegration; directory-ldap is not
	// installed/enabled in this manager.
	err := pm.ensurePluginLDAP("freeradius")
	if err == nil {
		t.Fatal("ensurePluginLDAP with disabled backend returned nil (silent skip)")
	}
	if !strings.Contains(err.Error(), "unbound") {
		t.Fatalf("err = %v, want unbound surface", err)
	}
}

func TestEnsurePluginLDAPNoIntegrationIsNil(t *testing.T) {
	pm := &PluginManager{installedMap: map[string]string{}, disabledMap: map[string]bool{}}
	if err := pm.ensurePluginLDAP("no-such-plugin"); err != nil {
		t.Fatalf("plugin without integration: %v", err)
	}
}

// Negative control: declared consumer + no directory manager wired
// is loud, not nil.
func TestEnsurePluginLDAPNoManagerIsLoud(t *testing.T) {
	pm := &PluginManager{installedMap: map[string]string{}, disabledMap: map[string]bool{}}
	if err := pm.ensurePluginLDAP("freeradius"); err == nil {
		t.Fatal("ensurePluginLDAP without manager returned nil (silent skip)")
	}
}
