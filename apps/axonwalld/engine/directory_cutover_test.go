package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Capability program Phase 4 slice 4.9: consumer cutover rehearsal
// logic -- flip, verify every consumer bound, rollback on failure.
// Live per-consumer auth smoke is spike-gated (D18).

func cutoverTestManager(t *testing.T) (*DirectoryManager, *fakeLDAPExecutor, string) {
	t.Helper()
	clientsDir := t.TempDir()
	secretsDir := t.TempDir()
	oldClients, oldSecrets := ldapPluginClientsDir, ldapPluginSecretsDir
	ldapPluginClientsDir, ldapPluginSecretsDir = clientsDir, secretsDir
	t.Cleanup(func() { ldapPluginClientsDir, ldapPluginSecretsDir = oldClients, oldSecrets })

	provider, fake := testFreeIpaProvider()
	dm := &DirectoryManager{
		baseDN:  "dc=id,dc=example,dc=com",
		backend: DirectoryBackendOpenLDAP,
		freeIpa: provider,
	}
	// Regeneration writes binding files from whichever provider is
	// active, through its real EnsureServiceBinding.
	dm.bindingRegenerator = func(p DirectoryProvider) error {
		for _, consumer := range DirectoryConsumers() {
			if _, err := p.EnsureServiceBinding(consumer.PluginID, consumer.Spec); err != nil {
				return fmt.Errorf("%s: %w", consumer.PluginID, err)
			}
		}
		return nil
	}
	return dm, fake, clientsDir
}

func TestDirectoryCutoverToFreeIPAVerified(t *testing.T) {
	dm, _, clientsDir := cutoverTestManager(t)
	report, err := dm.CutoverToBackend(DirectoryBackendFreeIPA)
	if err != nil {
		t.Fatalf("cutover: %v (%+v)", err, report)
	}
	if !report.Verified || report.RolledBack || dm.Backend() != DirectoryBackendFreeIPA {
		t.Fatalf("report: %+v backend=%s", report, dm.Backend())
	}
	if report.SlapdPortsReleased {
		t.Error("slapd ports must not release on the binding flip alone")
	}
	if len(report.Consumers) == 0 {
		t.Fatal("consumers must be verified")
	}
	for _, c := range report.Consumers {
		if !c.Bound {
			t.Errorf("consumer %s unbound: %s", c.PluginID, c.Reason)
		}
		if !strings.Contains(c.BindDN, "cn=sysaccounts,cn=etc") {
			t.Errorf("consumer %s bind DN not flipped to FreeIPA shape: %s", c.PluginID, c.BindDN)
		}
	}
	raw, err := os.ReadFile(filepath.Join(clientsDir, "netbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var binding PluginLDAPBinding
	if err := json.Unmarshal(raw, &binding); err != nil {
		t.Fatal(err)
	}
	if binding.URL != "ldaps://ipa.id.example.com:636" ||
		binding.UserSearchBase != "cn=users,cn=accounts,dc=id,dc=example,dc=com" {
		t.Errorf("binding golden after flip: %+v", binding)
	}
}

func TestDirectoryCutoverUnavailableAbortsBeforeFlip(t *testing.T) {
	dm, fake, _ := cutoverTestManager(t)
	fake.failAll = fmt.Errorf("connection refused")
	report, err := dm.CutoverToBackend(DirectoryBackendFreeIPA)
	if err == nil {
		t.Fatal("unavailable target must abort")
	}
	if dm.Backend() != DirectoryBackendOpenLDAP || !report.RolledBack || report.Verified {
		t.Fatalf("must stay on openldap: %+v backend=%s", report, dm.Backend())
	}
}

func TestDirectoryCutoverRegenerationFailureRollsBack(t *testing.T) {
	dm, _, _ := cutoverTestManager(t)
	calls := 0
	dm.bindingRegenerator = func(p DirectoryProvider) error {
		calls++
		if p.Backend() == DirectoryBackendFreeIPA {
			return fmt.Errorf("sysaccount provisioning denied")
		}
		return nil
	}
	report, err := dm.CutoverToBackend(DirectoryBackendFreeIPA)
	if err == nil {
		t.Fatal("regeneration failure must error")
	}
	if dm.Backend() != DirectoryBackendOpenLDAP || !report.RolledBack {
		t.Fatalf("must roll back: %+v backend=%s", report, dm.Backend())
	}
	if calls != 2 {
		t.Errorf("expected flip attempt + rollback regeneration, got %d calls", calls)
	}
	if !strings.Contains(report.Detail, "rolled back") {
		t.Errorf("detail: %s", report.Detail)
	}
}

func TestDirectoryCutoverRollbackFlipBack(t *testing.T) {
	dm, _, _ := cutoverTestManager(t)
	if _, err := dm.CutoverToBackend(DirectoryBackendFreeIPA); err != nil {
		t.Fatal(err)
	}
	// Rollback = flip back while OpenLDAP intact. The OpenLDAP
	// provider Available() is nil-error by contract; regeneration
	// through the fake seam rewrites bindings from OpenLDAP shape
	// via buildPluginBinding directly (real slapd is spike/live).
	dm.bindingRegenerator = func(p DirectoryProvider) error {
		shape := p.Shape()
		for _, consumer := range DirectoryConsumers() {
			svcCN := consumer.Spec.ServiceAccountCN
			if svcCN == "" {
				svcCN = "svc-" + consumer.PluginID
			}
			binding := buildPluginBinding(shape, consumer.PluginID, svcCN, "secret", nil, "2026-12-13T00:00:00Z")
			if err := os.WriteFile(filepath.Join(ldapPluginClientsDir, consumer.PluginID+".json"),
				renderPluginBindingJSON(binding), 0640); err != nil {
				return err
			}
		}
		return nil
	}
	report, err := dm.CutoverToBackend(DirectoryBackendOpenLDAP)
	if err != nil {
		t.Fatalf("rollback flip: %v (%+v)", err, report)
	}
	if !report.Verified || dm.Backend() != DirectoryBackendOpenLDAP {
		t.Fatalf("rollback report: %+v", report)
	}
	for _, c := range report.Consumers {
		if !strings.Contains(c.BindDN, "ou=services") {
			t.Errorf("consumer %s bind DN not restored to OpenLDAP shape: %s", c.PluginID, c.BindDN)
		}
	}
}
