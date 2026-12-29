package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func redirectPluginLDAPPaths(t *testing.T) (clientsDir, secretsDir, decknexusSecret string) {
	t.Helper()
	tmp := t.TempDir()
	clientsDir = filepath.Join(tmp, "clients")
	secretsDir = filepath.Join(tmp, "secrets")
	decknexusSecret = filepath.Join(tmp, "decknexus", "ldap-bind.secret")
	oldClients, oldSecrets, oldDN := ldapPluginClientsDir, ldapPluginSecretsDir, decknexusBindSecretPath
	ldapPluginClientsDir, ldapPluginSecretsDir, decknexusBindSecretPath = clientsDir, secretsDir, decknexusSecret
	t.Cleanup(func() {
		ldapPluginClientsDir, ldapPluginSecretsDir, decknexusBindSecretPath = oldClients, oldSecrets, oldDN
	})
	return clientsDir, secretsDir, decknexusSecret
}

func TestEnsurePluginLDAPIntegrationSkipsLDAPMutationsOnHABackup(t *testing.T) {
	withDaemonPassFile(t, "0123456789abcdef0123456789abcdef")
	clientsDir, _, _ := redirectPluginLDAPPaths(t)

	logPath := filepath.Join(t.TempDir(), "ldap-calls.log")
	binDir := t.TempDir()
	for _, name := range []string{"ldapadd", "ldapmodify", "ldapwhoami"} {
		stub := "#!/bin/sh\necho " + name + " >> " + logPath + "\nexit 1\n"
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(stub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	dm := &DirectoryManager{baseDN: "dc=axonwall,dc=local", policy: DefaultPasswordPolicyConfig()}
	dm.SetHAState(true, "BACKUP", 2, "ldaps://10.0.99.202:636")

	binding, err := dm.EnsurePluginLDAPIntegration("test-plugin", PluginLDAPSpec{
		ServiceAccountCN: "svc-test-plugin",
		Groups: []PluginLdapGroupSpec{
			{CN: "test-admins", GIDNumber: 12300, Role: "admin"},
		},
	})
	if err != nil {
		t.Fatalf("EnsurePluginLDAPIntegration on BACKUP failed: %v", err)
	}
	if binding == nil || binding.BindDN != "cn=svc-test-plugin,ou=services,dc=axonwall,dc=local" {
		t.Fatalf("unexpected binding on BACKUP: %+v", binding)
	}
	if len(binding.RoleGroups["admin"]) != 1 || binding.RoleGroups["admin"][0] != "test-admins" {
		t.Fatalf("expected role group metadata preserved on BACKUP, got %+v", binding.RoleGroups)
	}
	if _, err := os.Stat(filepath.Join(clientsDir, "test-plugin.json")); err != nil {
		t.Fatalf("expected local binding json written on BACKUP: %v", err)
	}

	dm.EnsureAllDefaultPluginLDAPIntegrations()
	if err := dm.EnsureDaemonBind(); err != nil {
		t.Fatalf("EnsureDaemonBind on BACKUP returned unexpected error: %v", err)
	}
	if data, err := os.ReadFile(logPath); err == nil && len(data) > 0 {
		t.Fatalf("expected zero LDAP CLI calls on HA BACKUP, got:\n%s", string(data))
	}
}

func TestEnsurePluginLDAPIntegrationDecknexusAdoptsCanonicalBindSecret(t *testing.T) {
	withDaemonPassFile(t, "0123456789abcdef0123456789abcdef")
	clientsDir, secretsDir, dnSecretPath := redirectPluginLDAPPaths(t)

	if err := os.MkdirAll(filepath.Dir(dnSecretPath), 0750); err != nil {
		t.Fatal(err)
	}
	canonicalSecret := "decknexus-canonical-secret-123456"
	if err := os.WriteFile(dnSecretPath, []byte(canonicalSecret+"\n"), 0640); err != nil {
		t.Fatal(err)
	}

	modifyLog := filepath.Join(t.TempDir(), "ldapmodify.log")
	binDir := t.TempDir()
	stubs := map[string]string{
		"ldapadd":    "#!/bin/sh\necho 'Already exists'\nexit 1\n",
		"ldapwhoami": "#!/bin/sh\nexit 0\n",
		"ldapmodify": "#!/bin/sh\necho called >> " + modifyLog + "\nexit 0\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	dm := &DirectoryManager{baseDN: "dc=axonwall,dc=local", policy: DefaultPasswordPolicyConfig()}
	dm.SetHAState(true, "MASTER", 1, "ldaps://10.0.99.203:636")

	binding, err := dm.EnsurePluginLDAPIntegration("decknexus", PluginLDAPSpec{
		ServiceAccountCN: "decknexus",
	})
	if err != nil {
		t.Fatalf("EnsurePluginLDAPIntegration(decknexus) failed: %v", err)
	}
	if binding.BindPassword != canonicalSecret {
		t.Fatalf("expected canonical decknexus bind secret, got different length %d", len(binding.BindPassword))
	}
	pwBytes, err := os.ReadFile(filepath.Join(secretsDir, "decknexus.pw"))
	if err != nil {
		t.Fatal(err)
	}
	if string(pwBytes) != canonicalSecret {
		t.Fatalf("expected decknexus.pw to mirror canonical bind secret")
	}
	envBytes, err := os.ReadFile(filepath.Join(clientsDir, "decknexus.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envBytes), canonicalSecret) {
		t.Fatalf("expected decknexus.env to contain canonical bind secret")
	}
	if data, err := os.ReadFile(modifyLog); err == nil && len(data) > 0 {
		t.Fatalf("expected ldapmodify to be skipped when ldapwhoami already succeeds, got %s", string(data))
	}
}

func TestRotatePluginBindingSecretRefusedOnHABackup(t *testing.T) {
	withDaemonPassFile(t, "0123456789abcdef0123456789abcdef")
	_, secretsDir, _ := redirectPluginLDAPPaths(t)

	if err := os.MkdirAll(secretsDir, 0700); err != nil {
		t.Fatal(err)
	}
	pwPath := filepath.Join(secretsDir, "netbox.pw")
	origSecret := "original-netbox-secret-0123456789"
	if err := os.WriteFile(pwPath, []byte(origSecret), 0600); err != nil {
		t.Fatal(err)
	}

	dm := &DirectoryManager{baseDN: "dc=axonwall,dc=local", policy: DefaultPasswordPolicyConfig()}
	dm.SetHAState(true, "BACKUP", 2, "ldaps://10.0.99.202:636")

	if _, err := dm.RotatePluginBindingSecret("netbox", PluginLDAPSpec{ServiceAccountCN: "svc-netbox"}); err == nil {
		t.Fatalf("expected RotatePluginBindingSecret to fail closed on HA BACKUP")
	}
	got, err := os.ReadFile(pwPath)
	if err != nil {
		t.Fatalf("expected persisted netbox.pw to remain intact after refused rotation: %v", err)
	}
	if string(got) != origSecret {
		t.Fatalf("netbox.pw was modified on refused rotation")
	}
	if err := dm.RotateDaemonBindCredential(); err == nil {
		t.Fatalf("expected RotateDaemonBindCredential to fail closed on HA BACKUP")
	}
}

func TestSyncServiceSecretsRoundTripAndTraversalGuard(t *testing.T) {
	srcClients, srcSecrets, srcDN := redirectPluginLDAPPaths(t)
	tmp := t.TempDir()
	oldNB, oldLN := serviceSecretsNetboxPath, serviceSecretsLibrenmsPath
	serviceSecretsNetboxPath = filepath.Join(tmp, "netbox", "secrets.json")
	serviceSecretsLibrenmsPath = filepath.Join(tmp, "librenms", "secrets.json")
	t.Cleanup(func() {
		serviceSecretsNetboxPath, serviceSecretsLibrenmsPath = oldNB, oldLN
	})

	if err := os.MkdirAll(srcClients, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(srcSecrets, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(srcDN), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(serviceSecretsNetboxPath), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(serviceSecretsLibrenmsPath), 0750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(srcSecrets, "netbox.pw"), []byte("netbox-pw-0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcClients, "netbox.json"), []byte(`{"pluginId":"netbox","enabled":true}`+"\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcDN, []byte("decknexus-pw-0123456789"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serviceSecretsNetboxPath, []byte(`{"dbPassword":"nb"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serviceSecretsLibrenmsPath, []byte(`{"dbPassword":"ln"}`), 0600); err != nil {
		t.Fatal(err)
	}

	payload := collectLocalServiceSecrets()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)

	// Point destination paths to a fresh temp tree.
	dstRoot := t.TempDir()
	ldapPluginClientsDir = filepath.Join(dstRoot, "clients")
	ldapPluginSecretsDir = filepath.Join(dstRoot, "secrets")
	decknexusBindSecretPath = filepath.Join(dstRoot, "decknexus", "ldap-bind.secret")
	serviceSecretsNetboxPath = filepath.Join(dstRoot, "netbox", "secrets.json")
	serviceSecretsLibrenmsPath = filepath.Join(dstRoot, "librenms", "secrets.json")

	mgr := NewSqliteSyncManager()
	mgr.cfg.AuthToken = "test-sync-token"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Checksum-SHA256", hex.EncodeToString(sum[:]))
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	// Traversal rejection check.
	bad := SyncServiceSecretsResponse{LDAPPluginSecrets: map[string]string{"../evil": "0123456789abcdef0123"}}
	if err := applySyncedServiceSecrets(bad); err == nil {
		t.Fatalf("expected applySyncedServiceSecrets to reject traversal pluginID")
	}
	badBinding := SyncServiceSecretsResponse{LDAPPluginBindings: map[string]string{"../evil.json": "{}"}}
	if err := applySyncedServiceSecrets(badBinding); err == nil {
		t.Fatalf("expected applySyncedServiceSecrets to reject traversal binding filename")
	}

	// Plain HTTP refusal check.
	mgr.cfg.PeerAddress = "127.0.0.1"
	mgr.syncServiceSecretsFromPeer(80, srv.Client(), "http", nil, t.Context())
	if _, err := os.Stat(filepath.Join(ldapPluginSecretsDir, "netbox.pw")); !os.IsNotExist(err) {
		t.Fatalf("expected plain http sync to be refused")
	}

	// Valid round-trip apply.
	if err := applySyncedServiceSecrets(payload); err != nil {
		t.Fatalf("applySyncedServiceSecrets failed: %v", err)
	}
	for _, path := range []string{
		filepath.Join(ldapPluginSecretsDir, "netbox.pw"),
		filepath.Join(ldapPluginClientsDir, "netbox.json"),
		decknexusBindSecretPath,
		serviceSecretsNetboxPath,
		serviceSecretsLibrenmsPath,
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected synced file %s to exist: %v", path, err)
		}
	}
}
