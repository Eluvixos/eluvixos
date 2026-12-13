package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Capability program Phase 4 slice 4.10: migration state machine.
// migrate-ds execution is spike-gated (0B); the machine, freeze,
// cutover, first-login tracking, rollback window, and completion
// semantics are tested with a fake runner.

func migrationTestManager(t *testing.T) (*FreeIpaManager, *DirectoryManager) {
	t.Helper()
	configDir := t.TempDir()
	manifestDir := t.TempDir()
	m := &FreeIpaManager{configDir: configDir, manifestDir: manifestDir}
	raw, _ := json.Marshal(freeIpaTestBundle())
	if err := m.ApplyConfig(raw); err != nil {
		t.Fatal(err)
	}
	provider, _ := testFreeIpaProvider()
	dm := &DirectoryManager{
		baseDN:  "dc=id,dc=example,dc=com",
		backend: DirectoryBackendOpenLDAP,
		freeIpa: provider,
	}
	clientsDir := t.TempDir()
	secretsDir := t.TempDir()
	oldClients, oldSecrets := ldapPluginClientsDir, ldapPluginSecretsDir
	ldapPluginClientsDir, ldapPluginSecretsDir = clientsDir, secretsDir
	t.Cleanup(func() { ldapPluginClientsDir, ldapPluginSecretsDir = oldClients, oldSecrets })
	dm.bindingRegenerator = func(p DirectoryProvider) error {
		for _, consumer := range DirectoryConsumers() {
			if _, err := p.EnsureServiceBinding(consumer.PluginID, consumer.Spec); err != nil {
				return err
			}
		}
		return nil
	}
	m.SetMigrationHooks(dm, func(plan *FreeIpaMigrationPlan) ([]string, error) {
		if plan.Realm != "ID.EXAMPLE.COM" || !plan.FreezeFirst {
			return nil, fmt.Errorf("bad plan: %+v", plan)
		}
		return []string{"alice", "bob"}, nil
	})
	return m, dm
}

func TestFreeIpaMigrationHappyPath(t *testing.T) {
	m, dm := migrationTestManager(t)

	st, err := m.MigrationTransition("freeze", "")
	if err != nil || st.State != MigrationFrozen {
		t.Fatalf("freeze: %v %+v", err, st)
	}
	if !dm.DirectoryReadOnly() {
		t.Error("freeze must set directory read-only (N8)")
	}
	if err := dm.checkWritePermitted(); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Errorf("writes must be refused while frozen: %v", err)
	}

	st, err = m.MigrationTransition("migrate", "")
	if err != nil || st.State != MigrationMigrated {
		t.Fatalf("migrate: %v %+v", err, st)
	}
	if len(st.FirstLoginPending) != 2 {
		t.Errorf("first-login pending: %v", st.FirstLoginPending)
	}

	st, err = m.MigrationTransition("cutover", "")
	if err != nil || st.State != MigrationRollbackWindow {
		t.Fatalf("cutover: %v %+v", err, st)
	}
	if dm.Backend() != DirectoryBackendFreeIPA || dm.DirectoryReadOnly() {
		t.Error("cutover flips backend and lifts the freeze")
	}
	if st.SlapdPortsReleased || st.DirectoryLdapOff {
		t.Error("ports/directory-ldap release only at completion")
	}

	st, err = m.MigrationTransition("first-login", "alice")
	if err != nil || len(st.FirstLoginPending) != 1 || st.FirstLoginPending[0] != "bob" {
		t.Fatalf("first-login: %v %+v", err, st)
	}
	if _, err := m.MigrationTransition("first-login", "mallory"); err == nil {
		t.Error("unknown user first-login must fail")
	}

	// Completion waits for the rollback window.
	if _, err := m.MigrationTransition("complete", ""); err == nil {
		t.Error("complete inside rollback window must be refused")
	}
	// Expire the window in the persisted record, then complete.
	m.mu.Lock()
	rec := m.loadMigrationLocked()
	rec.RollbackDeadline = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if err := m.saveMigrationLocked(rec); err != nil {
		t.Fatal(err)
	}
	m.mu.Unlock()
	if _, err := m.MigrationTransition("rollback", ""); err == nil {
		t.Error("rollback after window expiry must be refused")
	}
	st, err = m.MigrationTransition("complete", "")
	if err != nil || st.State != MigrationComplete || !st.DirectoryLdapOff || !st.SlapdPortsReleased {
		t.Fatalf("complete: %v %+v", err, st)
	}

	// State persists across manager instances.
	m2 := &FreeIpaManager{configDir: m.configDir, manifestDir: m.manifestDir}
	if got := m2.MigrationStatus(); got.State != MigrationComplete {
		t.Errorf("persisted state: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(m.configDir, "migration.json")); err != nil {
		t.Error("migration.json must persist")
	}
}

func TestFreeIpaMigrationSpikeGatedRunner(t *testing.T) {
	m, dm := migrationTestManager(t)
	m.SetMigrationHooks(dm, nil) // default runner
	// SetMigrationHooks with nil runner keeps the fake; clear it.
	m.mu.Lock()
	m.migrateRunner = nil
	m.mu.Unlock()

	if _, err := m.MigrationTransition("freeze", ""); err != nil {
		t.Fatal(err)
	}
	st, err := m.MigrationTransition("migrate", "")
	if !errors.Is(err, ErrMigrationSpikeGated) {
		t.Fatalf("default runner must refuse spike-gated: %v", err)
	}
	if st.State != MigrationFrozen || !dm.DirectoryReadOnly() {
		t.Errorf("spike-gated refusal returns to frozen with freeze held: %+v", st)
	}
	st, err = m.MigrationTransition("rollback", "")
	if err != nil || st.State != MigrationRolledBack || dm.DirectoryReadOnly() {
		t.Fatalf("rollback unfreezes: %v %+v", err, st)
	}
}

func TestFreeIpaMigrationGuardsAndRollbackWindow(t *testing.T) {
	m, dm := migrationTestManager(t)
	if _, err := m.MigrationTransition("migrate", ""); err == nil {
		t.Error("migrate before freeze must fail")
	}
	if _, err := m.MigrationTransition("cutover", ""); err == nil {
		t.Error("cutover before migrate must fail")
	}
	if _, err := m.MigrationTransition("bogus", ""); err == nil {
		t.Error("unknown action must fail")
	}
	for _, action := range []string{"freeze", "migrate", "cutover"} {
		if _, err := m.MigrationTransition(action, ""); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
	// Rollback inside the window flips consumers back. OpenLDAP
	// regeneration goes through the seam (real slapd is live-only).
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
	st, err := m.MigrationTransition("rollback", "")
	if err != nil || st.State != MigrationRolledBack {
		t.Fatalf("rollback in window: %v %+v", err, st)
	}
	if dm.Backend() != DirectoryBackendOpenLDAP {
		t.Error("rollback restores OpenLDAP backend")
	}
	st, err = m.MigrationTransition("reset", "")
	if err != nil || st.State != MigrationIdle {
		t.Fatalf("reset: %v %+v", err, st)
	}
}
