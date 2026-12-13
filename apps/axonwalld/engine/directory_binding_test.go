package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Slice 2.2 goldens: OpenLDAP binding bytes are identical to the
// pre-provider format; the FreeIPA shape renders the same format
// with enterprise values.

func TestOpenLDAPBindingGolden(t *testing.T) {
	shape := OpenLDAPShape("dc=example,dc=org", "/etc/axonwall/pki/ca.crt")
	roleGroups := map[string][]string{
		"admin":    {"axonwall-admin", "freeradius-admin"},
		"operator": {"axonwall-operator", "radius-users"},
		"readonly": {"axonwall-readonly"},
	}
	binding := buildPluginBinding(shape, "freeradius", "svc-freeradius", "s3cr3t-value", roleGroups, "2026-12-13T00:00:00Z")

	wantJSON := `{
  "pluginId": "freeradius",
  "enabled": true,
  "url": "ldap://127.0.0.1:389",
  "baseDn": "dc=example,dc=org",
  "bindDn": "cn=svc-freeradius,ou=services,dc=example,dc=org",
  "bindPassword": "s3cr3t-value",
  "userSearchBase": "ou=users,dc=example,dc=org",
  "userSearchFilter": "(uid={username})",
  "groupSearchBase": "ou=groups,dc=example,dc=org",
  "groupSearchFilter": "(|(memberUid={username})(member={userDn}))",
  "tlsCaFile": "/etc/axonwall/pki/ca.crt",
  "roleGroups": {
    "admin": [
      "axonwall-admin",
      "freeradius-admin"
    ],
    "operator": [
      "axonwall-operator",
      "radius-users"
    ],
    "readonly": [
      "axonwall-readonly"
    ]
  },
  "updatedAt": "2026-12-13T00:00:00Z"
}
`
	if got := string(renderPluginBindingJSON(binding)); got != wantJSON {
		t.Fatalf("JSON golden drift:\n%s\nwant:\n%s", got, wantJSON)
	}

	wantEnv := "# Managed by Axonwall Identity Engine for freeradius\n" +
		"FREERADIUS_LDAP_ENABLED=true\n" +
		"FREERADIUS_LDAP_URL=ldap://127.0.0.1:389\n" +
		"FREERADIUS_LDAP_BASE_DN=dc=example,dc=org\n" +
		"FREERADIUS_LDAP_BIND_DN=cn=svc-freeradius,ou=services,dc=example,dc=org\n" +
		"FREERADIUS_LDAP_BIND_" + "PASSWORD=s3cr3t-value\n" +
		"FREERADIUS_LDAP_USER_SEARCH_BASE=ou=users,dc=example,dc=org\n" +
		"FREERADIUS_LDAP_USER_SEARCH_FILTER=(uid={username})\n" +
		"FREERADIUS_LDAP_GROUP_SEARCH_BASE=ou=groups,dc=example,dc=org\n" +
		"FREERADIUS_LDAP_ADMIN_GROUPS=axonwall-admin,freeradius-admin\n" +
		"FREERADIUS_LDAP_OPERATOR_GROUPS=axonwall-operator,radius-users\n" +
		"FREERADIUS_LDAP_READONLY_GROUPS=axonwall-readonly\n" +
		"FREERADIUS_LDAP_TLS_CA_FILE=/etc/axonwall/pki/ca.crt\n"
	if got := renderPluginBindingEnv(binding, "FREERADIUS_LDAP_"); got != wantEnv {
		t.Fatalf("env golden drift:\n%s\nwant:\n%s", got, wantEnv)
	}
}

func TestFreeIPABindingShapeSameFormat(t *testing.T) {
	shape := FreeIPAShape("dc=example,dc=org", "ldaps://ipa.example.org:636", "/etc/ipa/ca.crt")
	binding := buildPluginBinding(shape, "freeradius", "svc-freeradius", "s3cr3t-value", nil, "2026-12-13T00:00:00Z")
	if binding.URL != "ldaps://ipa.example.org:636" ||
		binding.BindDN != "cn=svc-freeradius,cn=sysaccounts,cn=etc,dc=example,dc=org" ||
		binding.UserSearchBase != "cn=users,cn=accounts,dc=example,dc=org" ||
		binding.GroupSearchFilter != "(member={userDn})" {
		t.Fatalf("freeipa binding wrong: %+v", binding)
	}
	env := renderPluginBindingEnv(binding, "FREERADIUS_LDAP_")
	if !strings.Contains(env, "FREERADIUS_LDAP_URL=ldaps://ipa.example.org:636\n") {
		t.Fatalf("freeipa env wrong:\n%s", env)
	}
}

func TestRenderPluginBindingK8sSecret(t *testing.T) {
	shape := OpenLDAPShape("dc=example,dc=org", "")
	binding := buildPluginBinding(shape, "netbox", "svc-netbox", "s3cr3t-value", nil, "2026-12-13T00:00:00Z")
	secret, err := RenderPluginBindingK8sSecret(binding, "netbox")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{
		"kind: Secret", "name: netbox-ldap-binding", "namespace: netbox",
		`LDAP_URL: "ldap://127.0.0.1:389"`,
		`LDAP_BIND_DN: "cn=svc-netbox,ou=services,dc=example,dc=org"`,
		`LDAP_USER_SEARCH_BASE: "ou=users,dc=example,dc=org"`,
	} {
		if !strings.Contains(secret, want) {
			t.Fatalf("secret missing %q:\n%s", want, secret)
		}
	}
	if _, err := RenderPluginBindingK8sSecret(binding, "bad ns"); err == nil {
		t.Fatal("invalid namespace accepted")
	}
}

// Negative control: regeneration under an unavailable backend fails
// loudly instead of reporting every consumer re-bound.
func TestRegeneratePluginBindingsFreeIPAFailsLoud(t *testing.T) {
	dm := &DirectoryManager{baseDN: "dc=example,dc=org"}
	if err := dm.SetBackend(DirectoryBackendFreeIPA); err != nil {
		t.Fatal(err)
	}
	if err := dm.RegeneratePluginBindings(); err == nil {
		t.Fatal("regeneration under freeipa returned nil")
	}
}

func TestDirectoryConsumersDeclared(t *testing.T) {
	consumers := DirectoryConsumers()
	ids := map[string]bool{}
	for _, c := range consumers {
		ids[c.PluginID] = true
	}
	for _, want := range []string{"core-vigilante", "freeradius"} {
		if !ids[want] {
			t.Fatalf("consumer %s missing from %v", want, ids)
		}
	}
}

// Slice 2.6: consumer status lists every declared consumer, bound
// only with a matching binding file; stale/missing = unbound with
// reason. Negative control: freeipa selection lists all unbound.
func TestConsumerBindingStatus(t *testing.T) {
	dir := t.TempDir()
	old := ldapPluginClientsDir
	ldapPluginClientsDir = dir
	t.Cleanup(func() { ldapPluginClientsDir = old })
	dm := &DirectoryManager{baseDN: "dc=example,dc=org"}

	shape := OpenLDAPShape("dc=example,dc=org", "")
	binding := buildPluginBinding(shape, "freeradius", "svc-freeradius", "s3cr3t-value", nil, "2026-12-13T00:00:00Z")
	if err := os.WriteFile(filepath.Join(dir, "freeradius.json"), renderPluginBindingJSON(binding), 0640); err != nil {
		t.Fatal(err)
	}
	stale := buildPluginBinding(OpenLDAPShape("dc=old,dc=local", ""), "netbox", "svc-netbox", "s3cr3t-value", nil, "2026-12-13T00:00:00Z")
	if err := os.WriteFile(filepath.Join(dir, "netbox.json"), renderPluginBindingJSON(stale), 0640); err != nil {
		t.Fatal(err)
	}

	byID := map[string]DirectoryConsumerStatus{}
	for _, st := range dm.ConsumerBindingStatus() {
		byID[st.PluginID] = st
	}
	if !byID["freeradius"].Bound {
		t.Fatalf("freeradius should be bound: %+v", byID["freeradius"])
	}
	if byID["netbox"].Bound || !strings.Contains(byID["netbox"].Reason, "does not match") {
		t.Fatalf("stale netbox binding should be unbound with reason: %+v", byID["netbox"])
	}
	if byID["core-vigilante"].Bound || byID["core-vigilante"].Reason == "" {
		t.Fatalf("missing vigilante binding should be unbound with reason: %+v", byID["core-vigilante"])
	}

	if err := dm.SetBackend(DirectoryBackendFreeIPA); err != nil {
		t.Fatal(err)
	}
	for _, st := range dm.ConsumerBindingStatus() {
		if st.Bound || st.Reason == "" {
			t.Fatalf("freeipa consumer %s bound or reasonless: %+v", st.PluginID, st)
		}
	}
}
