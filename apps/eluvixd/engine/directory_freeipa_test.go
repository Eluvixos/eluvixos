package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Capability program Phase 4 slice 4.8: FreeIPA provider contract
// tests against a fake LDAP executor, plus the shared provider
// contract both implementations must satisfy. LIVE FreeIPA is
// unverified (D18 spike-gated): these pin DIT/LDIF/search shapes.

type fakeLDAPExecutor struct {
	entries map[string]map[string][]string
	adds    []string
	mods    []string
	failAll error
}

func newFakeLDAP() *fakeLDAPExecutor {
	return &fakeLDAPExecutor{entries: map[string]map[string][]string{}}
}

func parseLDIFAttrs(ldif string) (string, map[string][]string) {
	attrs := map[string][]string{}
	dn := ""
	for _, line := range strings.Split(ldif, "\n") {
		idx := strings.Index(line, ": ")
		if idx < 0 {
			continue
		}
		key := strings.ToLower(line[:idx])
		val := line[idx+2:]
		if key == "dn" {
			dn = val
			continue
		}
		attrs[key] = append(attrs[key], val)
	}
	return dn, attrs
}

func (f *fakeLDAPExecutor) Search(base, filter string, attrs []string) ([]map[string][]string, error) {
	if f.failAll != nil {
		return nil, f.failAll
	}
	var out []map[string][]string
	for dn, entry := range f.entries {
		if !strings.HasSuffix(dn, base) {
			continue
		}
		if !fakeFilterMatch(filter, entry) {
			continue
		}
		cp := map[string][]string{"dn": {dn}}
		for k, v := range entry {
			cp[k] = append([]string{}, v...)
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["dn"][0] < out[j]["dn"][0] })
	return out, nil
}

func fakeFilterMatch(filter string, entry map[string][]string) bool {
	// Supports the provider's filter shapes: (attr=value), (attr=*).
	inner := strings.Trim(filter, "()")
	kv := strings.SplitN(inner, "=", 2)
	if len(kv) != 2 {
		return true
	}
	vals := entry[strings.ToLower(kv[0])]
	if kv[1] == "*" {
		return len(vals) > 0
	}
	for _, v := range vals {
		if v == kv[1] {
			return true
		}
	}
	return false
}

func (f *fakeLDAPExecutor) Add(ldif string) error {
	if f.failAll != nil {
		return f.failAll
	}
	dn, attrs := parseLDIFAttrs(ldif)
	if _, exists := f.entries[dn]; exists {
		return fmt.Errorf("ldapadd: Already exists (68)")
	}
	f.entries[dn] = attrs
	f.adds = append(f.adds, ldif)
	return nil
}

func (f *fakeLDAPExecutor) Modify(ldif string) error {
	if f.failAll != nil {
		return f.failAll
	}
	f.mods = append(f.mods, ldif)
	lines := strings.Split(ldif, "\n")
	dn := strings.TrimPrefix(lines[0], "dn: ")
	entry, ok := f.entries[dn]
	if !ok {
		// Password-policy entry etc.: accept and record only.
		return nil
	}
	var op, attr string
	for _, line := range lines[1:] {
		if line == "-" {
			op, attr = "", ""
			continue
		}
		if strings.HasPrefix(line, "replace: ") {
			op, attr = "replace", strings.ToLower(strings.TrimPrefix(line, "replace: "))
			entry[attr] = nil
			continue
		}
		if strings.HasPrefix(line, "add: ") {
			op, attr = "add", strings.ToLower(strings.TrimPrefix(line, "add: "))
			continue
		}
		if strings.HasPrefix(line, "delete: ") {
			attr = strings.ToLower(strings.TrimPrefix(line, "delete: "))
			delete(entry, attr)
			op = ""
			continue
		}
		idx := strings.Index(line, ": ")
		if idx < 0 || op == "" {
			continue
		}
		key := strings.ToLower(line[:idx])
		val := line[idx+2:]
		if key != attr {
			continue
		}
		entry[key] = append(entry[key], val)
		if key == "member" {
			if user, ok := f.entries[val]; ok {
				if op == "add" {
					user["memberof"] = append(user["memberof"], dn)
				} else if op == "delete" {
					var kept []string
					for _, m := range user["memberof"] {
						if m != dn {
							kept = append(kept, m)
						}
					}
					user["memberof"] = kept
				}
			}
		}
	}
	// delete: member with values needs removal, handled above via op
	// tracking only when op == "delete" from "delete: member" line:
	// our parser treats that as attribute deletion; fix up by
	// re-scanning for member deletions.
	if strings.Contains(ldif, "delete: member") {
		for _, line := range lines {
			if strings.HasPrefix(line, "member: ") {
				target := strings.TrimPrefix(line, "member: ")
				var kept []string
				for _, m := range entry["member"] {
					if m != target {
						kept = append(kept, m)
					}
				}
				entry["member"] = kept
				if user, ok := f.entries[target]; ok {
					var keptOf []string
					for _, m := range user["memberof"] {
						if m != dn {
							keptOf = append(keptOf, m)
						}
					}
					user["memberof"] = keptOf
				}
			}
		}
	}
	return nil
}

func (f *fakeLDAPExecutor) Delete(dn string) error {
	if f.failAll != nil {
		return f.failAll
	}
	if _, ok := f.entries[dn]; !ok {
		return fmt.Errorf("ldapdelete: No such object (32)")
	}
	delete(f.entries, dn)
	return nil
}

func testFreeIpaProvider() (*freeIPAProvider, *fakeLDAPExecutor) {
	cfg := FreeIpaProviderConfig{
		URI:    "ldaps://ipa.id.example.com:636",
		BaseDN: "dc=id,dc=example,dc=com",
		Realm:  "ID.EXAMPLE.COM",
	}
	cfg.withDefaults()
	fake := newFakeLDAP()
	return &freeIPAProvider{cfg: cfg, exec: fake, policy: DefaultPasswordPolicyConfig()}, fake
}

func TestFreeIpaProviderContractCRUD(t *testing.T) {
	p, fake := testFreeIpaProvider()

	if p.Backend() != DirectoryBackendFreeIPA {
		t.Fatal("backend")
	}
	shape := p.Shape()
	if shape.UserSearchBase != "cn=users,cn=accounts,dc=id,dc=example,dc=com" ||
		shape.GroupMemberAttr != "member" || shape.SSHKeyAttr != "ipaSshPubKey" ||
		shape.ServiceAccountBase != "cn=sysaccounts,cn=etc,dc=id,dc=example,dc=com" {
		t.Fatalf("shape: %+v", shape)
	}
	if err := p.Available(); err != nil {
		t.Fatalf("available against fake: %v", err)
	}

	err := p.CreateUser(CreateUserRequest{
		Username:      "alice",
		Comment:       "Alice Example",
		Password:      "correct-horse-battery",
		ApplianceRole: "admin",
		SSHKeys:       []string{"ssh-ed25519 AAAAC3 alice@example"},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	userEntry := fake.entries["uid=alice,cn=users,cn=accounts,dc=id,dc=example,dc=com"]
	if userEntry == nil {
		t.Fatal("user entry not in FreeIPA DIT")
	}
	if got := userEntry["krbprincipalname"]; len(got) != 1 || got[0] != "alice@ID.EXAMPLE.COM" {
		t.Errorf("krbPrincipalName = %v", got)
	}
	if got := userEntry["ipasshpubkey"]; len(got) != 1 {
		t.Errorf("ipaSshPubKey = %v", got)
	}
	if uid := userEntry["uidnumber"]; len(uid) != 1 || uid[0] != "1000000" {
		t.Errorf("uidNumber allocation = %v, want ID-range start", uid)
	}

	users, err := p.ListUsers()
	if err != nil || len(users) != 1 {
		t.Fatalf("list users: %v %+v", err, users)
	}
	if users[0].ApplianceRole != "admin" || !users[0].HasSSHKeys {
		t.Errorf("listed user mapping: %+v", users[0])
	}
	groups, err := p.ListGroups()
	if err != nil || len(groups) == 0 {
		t.Fatalf("list groups: %v", err)
	}
	foundAdmin := false
	for _, g := range groups {
		if g.Name == "axonwall-admin" && len(g.Members) == 1 && g.Members[0] == "alice" {
			foundAdmin = true
		}
	}
	if !foundAdmin {
		t.Errorf("member/memberOf group mapping missing: %+v", groups)
	}

	lock := true
	if err := p.UpdateUser("alice", UpdateUserRequest{PasswordLocked: &lock}); err != nil {
		t.Fatalf("lock user: %v", err)
	}
	users, _ = p.ListUsers()
	if !users[0].PasswordLocked {
		t.Error("nsAccountLock must map to PasswordLocked")
	}

	if err := p.CreateUser(CreateUserRequest{Username: "alice"}); err == nil {
		t.Error("duplicate user must fail")
	}
	if err := p.CreateUser(CreateUserRequest{Username: "admin"}); err == nil {
		t.Error("reserved admin must fail")
	}
	if err := p.CreateUser(CreateUserRequest{Username: "bob", Password: "short"}); err == nil {
		t.Error("short password must fail policy")
	}

	if err := p.DeleteUser("alice", false); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := p.DeleteUser("admin", false); err == nil {
		t.Error("deleting FreeIPA admin must be refused")
	}
}

func TestFreeIpaProviderServiceBindingAndPolicy(t *testing.T) {
	p, fake := testFreeIpaProvider()
	clientsDir := t.TempDir()
	secretsDir := t.TempDir()
	oldClients, oldSecrets := ldapPluginClientsDir, ldapPluginSecretsDir
	ldapPluginClientsDir, ldapPluginSecretsDir = clientsDir, secretsDir
	defer func() { ldapPluginClientsDir, ldapPluginSecretsDir = oldClients, oldSecrets }()

	binding, err := p.EnsureServiceBinding("netbox", PluginLDAPSpec{
		ServiceAccountCN:           "svc-netbox",
		InheritApplianceRoleGroups: true,
		Groups:                     []PluginLdapGroupSpec{{CN: "netbox-admins", Role: "admin"}},
	})
	if err != nil {
		t.Fatalf("binding: %v", err)
	}
	if binding.BindDN != "cn=svc-netbox,cn=sysaccounts,cn=etc,dc=id,dc=example,dc=com" {
		t.Errorf("bind DN = %s", binding.BindDN)
	}
	if binding.URL != "ldaps://ipa.id.example.com:636" ||
		binding.UserSearchBase != "cn=users,cn=accounts,dc=id,dc=example,dc=com" {
		t.Errorf("binding shape: %+v", binding)
	}
	if fake.entries[binding.BindDN] == nil {
		t.Error("sysaccount entry not provisioned")
	}
	if _, err := os.Stat(filepath.Join(clientsDir, "netbox.json")); err != nil {
		t.Errorf("binding file: %v", err)
	}
	// Re-ensure rotates onto the existing sysaccount, same secret.
	binding2, err := p.EnsureServiceBinding("netbox", PluginLDAPSpec{ServiceAccountCN: "svc-netbox"})
	if err != nil || binding2.BindPassword != binding.BindPassword {
		t.Errorf("re-ensure: %v", err)
	}

	if err := p.UpdatePasswordPolicy(PasswordPolicyConfig{
		MinLength: 14, MaxFailures: 5, LockoutDurationSeconds: 900,
		HistoryCount: 5, MaxAgeDays: 90,
	}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	joined := strings.Join(fake.mods, "\n")
	for _, want := range []string{
		"cn=global_policy,cn=pwpolicy,cn=etc,dc=id,dc=example,dc=com",
		"krbPwdMinLength: 14", "krbPwdMaxFailure: 5",
		"krbPwdLockoutDuration: 900", "krbMaxPwdLife: 7776000",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("policy LDIF missing %q", want)
		}
	}
}

func TestFreeIpaProviderUnavailableIsLoud(t *testing.T) {
	p, fake := testFreeIpaProvider()
	fake.failAll = fmt.Errorf("connection refused")
	if err := p.Available(); err == nil || !strings.Contains(err.Error(), "spike-gated") {
		t.Fatalf("unavailable must be loud: %v", err)
	}
	st := p.Status()
	if st.ProviderAvailable || st.ProviderError == "" || st.Backend != DirectoryBackendFreeIPA {
		t.Fatalf("status must report unavailable: %+v", st)
	}

	// Unconfigured provider via DirectoryManager: loud, no fallback.
	dm := &DirectoryManager{baseDN: "dc=id,dc=example,dc=com"}
	if err := dm.SetBackend(DirectoryBackendFreeIPA); err != nil {
		t.Fatal(err)
	}
	if _, err := dm.Provider(); err == nil {
		t.Fatal("unconfigured freeipa provider must error, not fall back")
	}
	dm.SetFreeIpaProviderConfig(FreeIpaProviderConfig{
		URI: "ldaps://ipa.id.example.com:636", BaseDN: "dc=id,dc=example,dc=com",
		Realm: "ID.EXAMPLE.COM",
	})
	provider, err := dm.Provider()
	if err != nil || provider.Backend() != DirectoryBackendFreeIPA {
		t.Fatalf("configured provider: %v %+v", err, provider)
	}
}

// Shared contract: both providers expose a coherent shape and a
// loud Available() (OpenLDAP wraps the manager; shape semantics
// differ by tier and consumers consume the shape, slice 2.4).
func TestDirectoryProviderSharedContract(t *testing.T) {
	dm := &DirectoryManager{baseDN: "dc=example,dc=com"}
	openldap, err := dm.Provider()
	if err != nil {
		t.Fatal(err)
	}
	freeipa, _ := testFreeIpaProvider()
	for _, provider := range []DirectoryProvider{openldap, freeipa} {
		shape := provider.Shape()
		if shape.Backend != provider.Backend() || shape.URI == "" ||
			shape.UserSearchBase == "" || shape.GroupSearchBase == "" ||
			shape.ServiceAccountBase == "" || shape.UserDNTemplate == "" {
			t.Errorf("%s shape incomplete: %+v", provider.Backend(), shape)
		}
	}
	if openldap.Shape().GroupMemberAttr != "memberUid" {
		t.Error("openldap memberUid semantics")
	}
	if freeipa.Shape().GroupMemberAttr != "member" {
		t.Error("freeipa member semantics")
	}
}
