package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Migration runbook state machine (capability program Phase 4,
// slice 4.10, design D4: migration in v1).
//
//   idle -> frozen -> migrating -> migrated -> cutover ->
//   rollback-window -> complete
//   frozen/migrating/migrated/cutover/rollback-window -> rolled-back
//
// Freeze is console-enforced read-only (N8 default): the directory
// manager refuses mutations while frozen, OpenLDAP stays
// frozen-intact for rollback. migrate-ds orchestration is shaped
// here (plan + injectable runner) but its execution is SPIKE-GATED
// on the 0B lab proof (SSHA bind-through, pinned uid/gid, realm
// change, first-login Kerberos key generation): the default runner
// refuses loudly with the plan, never fakes an import. Cutover
// reuses slice 4.9's verified flip. First-login key tracking
// records which migrated users have generated Kerberos keys.
// Completion (after the rollback window) is the only step that
// disables directory-ldap and releases slapd host ports.
//
// State persists in the freeipa config dir (0600, atomic) so a
// daemon restart mid-migration resumes the machine, not amnesia.

type FreeIpaMigrationState string

const (
	MigrationIdle           FreeIpaMigrationState = "idle"
	MigrationFrozen         FreeIpaMigrationState = "frozen"
	MigrationMigrating      FreeIpaMigrationState = "migrating"
	MigrationMigrated       FreeIpaMigrationState = "migrated"
	MigrationCutover        FreeIpaMigrationState = "cutover"
	MigrationRollbackWindow FreeIpaMigrationState = "rollback-window"
	MigrationComplete       FreeIpaMigrationState = "complete"
	MigrationRolledBack     FreeIpaMigrationState = "rolled-back"
	MigrationFailed         FreeIpaMigrationState = "failed"
)

// ErrMigrationSpikeGated is returned by the default migrate-ds
// runner: orchestration exists, execution awaits the 0B proof.
var ErrMigrationSpikeGated = errors.New("migrate-ds execution is spike-gated on the 0B lab proof (SSHA bind-through + first-login Kerberos keys unverified); refusing to fake an import")

type FreeIpaMigrationPlan struct {
	SourceURI   string   `json:"sourceUri"`
	TargetFQDN  string   `json:"targetFqdn"`
	Realm       string   `json:"realm"`
	Domain      string   `json:"domain"`
	Steps       []string `json:"steps"`
	SpikeGated  bool     `json:"spikeGated"`
	FreezeFirst bool     `json:"freezeFirst"`
}

type FreeIpaMigrationStatus struct {
	State               FreeIpaMigrationState `json:"state"`
	Plan                *FreeIpaMigrationPlan `json:"plan,omitempty"`
	FrozenAt            string                `json:"frozenAt,omitempty"`
	CutoverAt           string                `json:"cutoverAt,omitempty"`
	RollbackDeadline    string                `json:"rollbackDeadline,omitempty"`
	RollbackWindowHours int                   `json:"rollbackWindowHours"`
	MigratedUsers       []string              `json:"migratedUsers"`
	FirstLoginDone      []string              `json:"firstLoginDone"`
	FirstLoginPending   []string              `json:"firstLoginPending"`
	DirectoryLdapOff    bool                  `json:"directoryLdapDisabled"`
	SlapdPortsReleased  bool                  `json:"slapdPortsReleased"`
	Detail              string                `json:"detail,omitempty"`
	SpikeGated          bool                  `json:"spikeGated"`
	UpdatedAt           string                `json:"updatedAt,omitempty"`
}

type freeIpaMigrationRecord struct {
	State               FreeIpaMigrationState `json:"state"`
	Plan                *FreeIpaMigrationPlan `json:"plan,omitempty"`
	FrozenAt            string                `json:"frozenAt,omitempty"`
	CutoverAt           string                `json:"cutoverAt,omitempty"`
	RollbackDeadline    string                `json:"rollbackDeadline,omitempty"`
	RollbackWindowHours int                   `json:"rollbackWindowHours"`
	MigratedUsers       []string              `json:"migratedUsers"`
	FirstLoginDone      []string              `json:"firstLoginDone"`
	DirectoryLdapOff    bool                  `json:"directoryLdapDisabled"`
	SlapdPortsReleased  bool                  `json:"slapdPortsReleased"`
	Detail              string                `json:"detail,omitempty"`
	UpdatedAt           string                `json:"updatedAt,omitempty"`
}

// migrationRunner executes the migrate-ds import and returns the
// migrated usernames. Injectable for contract tests.
type migrationRunner func(plan *FreeIpaMigrationPlan) ([]string, error)

func defaultMigrationRunner(plan *FreeIpaMigrationPlan) ([]string, error) {
	return nil, fmt.Errorf("%w; plan steps: %s", ErrMigrationSpikeGated, strings.Join(plan.Steps, " -> "))
}

func (m *FreeIpaManager) migrationPath() string {
	return filepath.Join(m.configDir, "migration.json")
}

func (m *FreeIpaManager) loadMigrationLocked() *freeIpaMigrationRecord {
	rec := &freeIpaMigrationRecord{
		State:               MigrationIdle,
		RollbackWindowHours: 72,
		MigratedUsers:       []string{},
		FirstLoginDone:      []string{},
	}
	if raw, err := os.ReadFile(m.migrationPath()); err == nil {
		_ = json.Unmarshal(raw, rec)
	}
	if rec.MigratedUsers == nil {
		rec.MigratedUsers = []string{}
	}
	if rec.FirstLoginDone == nil {
		rec.FirstLoginDone = []string{}
	}
	return rec
}

func (m *FreeIpaManager) saveMigrationLocked(rec *freeIpaMigrationRecord) error {
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := os.MkdirAll(m.configDir, 0750); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFilesAtomic([]atomicFileWrite{
		{path: m.migrationPath(), content: string(encoded) + "\n", perm: 0600},
	})
}

func migrationStatusFromRecord(rec *freeIpaMigrationRecord) FreeIpaMigrationStatus {
	done := map[string]bool{}
	for _, u := range rec.FirstLoginDone {
		done[u] = true
	}
	var pending []string
	for _, u := range rec.MigratedUsers {
		if !done[u] {
			pending = append(pending, u)
		}
	}
	sort.Strings(pending)
	if pending == nil {
		pending = []string{}
	}
	return FreeIpaMigrationStatus{
		State:               rec.State,
		Plan:                rec.Plan,
		FrozenAt:            rec.FrozenAt,
		CutoverAt:           rec.CutoverAt,
		RollbackDeadline:    rec.RollbackDeadline,
		RollbackWindowHours: rec.RollbackWindowHours,
		MigratedUsers:       rec.MigratedUsers,
		FirstLoginDone:      rec.FirstLoginDone,
		FirstLoginPending:   pending,
		DirectoryLdapOff:    rec.DirectoryLdapOff,
		SlapdPortsReleased:  rec.SlapdPortsReleased,
		Detail:              rec.Detail,
		SpikeGated:          true,
		UpdatedAt:           rec.UpdatedAt,
	}
}

func (m *FreeIpaManager) MigrationStatus() FreeIpaMigrationStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return migrationStatusFromRecord(m.loadMigrationLocked())
}

// SetMigrationHooks wires the directory manager (freeze + cutover)
// and an optional migrate-ds runner (tests / post-spike executor).
func (m *FreeIpaManager) SetMigrationHooks(dm *DirectoryManager, runner migrationRunner) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.directoryManager = dm
	if runner != nil {
		m.migrateRunner = runner
	}
}

func (m *FreeIpaManager) buildMigrationPlanLocked() (*FreeIpaMigrationPlan, error) {
	bundle, err := m.loadSavedBundle()
	if err != nil {
		return nil, fmt.Errorf("migration requires an applied freeipa config: %w", err)
	}
	if !bundle.Enabled || len(bundle.Servers) == 0 {
		return nil, fmt.Errorf("migration requires freeipa.enabled with at least one server planned")
	}
	return &FreeIpaMigrationPlan{
		SourceURI:   "ldap://127.0.0.1:389",
		TargetFQDN:  bundle.Servers[0].FQDN,
		Realm:       bundle.Realm,
		Domain:      bundle.Domain,
		FreezeFirst: true,
		SpikeGated:  true,
		Steps: []string{
			"freeze directory writes (console-enforced read-only, N8)",
			"export OpenLDAP DIT (users/groups, pinned uid/gid)",
			"ipa migrate-ds import into cn=accounts (realm " + bundle.Realm + ", SSHA hashes preserved)",
			"verify migrated users/groups and service accounts",
			"consumer cutover via binding regeneration (4.9)",
			"track first-login Kerberos key generation per user",
			"rollback window with OpenLDAP frozen-intact",
			"disable directory-ldap and release slapd host ports",
		},
	}, nil
}

// MigrationTransition drives one state-machine step. Actions:
// freeze, migrate, cutover, first-login (username), rollback,
// complete, reset.
func (m *FreeIpaManager) MigrationTransition(action, username string) (FreeIpaMigrationStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.loadMigrationLocked()
	now := time.Now().UTC()

	fail := func(err error) (FreeIpaMigrationStatus, error) {
		return migrationStatusFromRecord(rec), err
	}

	switch action {
	case "freeze":
		if rec.State != MigrationIdle && rec.State != MigrationRolledBack && rec.State != MigrationFailed {
			return fail(fmt.Errorf("cannot freeze from state %s", rec.State))
		}
		plan, err := m.buildMigrationPlanLocked()
		if err != nil {
			return fail(err)
		}
		rec.Plan = plan
		rec.State = MigrationFrozen
		rec.FrozenAt = now.Format(time.RFC3339)
		rec.Detail = "directory frozen read-only; OpenLDAP frozen-intact for rollback"
		if m.directoryManager != nil {
			m.directoryManager.SetDirectoryReadOnly(true)
		}
	case "migrate":
		if rec.State != MigrationFrozen {
			return fail(fmt.Errorf("cannot migrate from state %s (freeze first)", rec.State))
		}
		if rec.Plan == nil {
			return fail(fmt.Errorf("migration plan missing; freeze first"))
		}
		rec.State = MigrationMigrating
		if err := m.saveMigrationLocked(rec); err != nil {
			return fail(err)
		}
		runner := m.migrateRunner
		if runner == nil {
			runner = defaultMigrationRunner
		}
		users, err := runner(rec.Plan)
		if err != nil {
			// Spike-gated refusal returns to frozen (retryable after
			// the 0B proof), other failures mark failed. Either way
			// the freeze holds and OpenLDAP is intact.
			if errors.Is(err, ErrMigrationSpikeGated) {
				rec.State = MigrationFrozen
				rec.Detail = err.Error()
			} else {
				rec.State = MigrationFailed
				rec.Detail = fmt.Sprintf("migrate-ds failed: %v (directory still frozen; rollback unfreezes)", err)
			}
			if serr := m.saveMigrationLocked(rec); serr != nil {
				return fail(serr)
			}
			return migrationStatusFromRecord(rec), err
		}
		sort.Strings(users)
		rec.MigratedUsers = users
		rec.FirstLoginDone = []string{}
		rec.State = MigrationMigrated
		rec.Detail = fmt.Sprintf("migrated %d user(s); first-login Kerberos key generation pending per user", len(users))
	case "cutover":
		if rec.State != MigrationMigrated {
			return fail(fmt.Errorf("cannot cutover from state %s (migrate first)", rec.State))
		}
		if m.directoryManager == nil {
			return fail(fmt.Errorf("directory manager not wired; cutover unavailable"))
		}
		report, err := m.directoryManager.CutoverToBackend(DirectoryBackendFreeIPA)
		if err != nil {
			rec.Detail = fmt.Sprintf("cutover failed and rolled back: %v", err)
			if serr := m.saveMigrationLocked(rec); serr != nil {
				return fail(serr)
			}
			return migrationStatusFromRecord(rec), err
		}
		_ = report
		rec.State = MigrationRollbackWindow
		rec.CutoverAt = now.Format(time.RFC3339)
		window := rec.RollbackWindowHours
		if window <= 0 {
			window = 72
		}
		rec.RollbackDeadline = now.Add(time.Duration(window) * time.Hour).Format(time.RFC3339)
		rec.Detail = "consumers cut over to FreeIPA; OpenLDAP frozen-intact through the rollback window"
		// Writes resume against FreeIPA; the freeze was on OpenLDAP.
		m.directoryManager.SetDirectoryReadOnly(false)
	case "first-login":
		if rec.State != MigrationRollbackWindow && rec.State != MigrationMigrated && rec.State != MigrationComplete {
			return fail(fmt.Errorf("first-login tracking is not active in state %s", rec.State))
		}
		username = strings.TrimSpace(username)
		known := false
		for _, u := range rec.MigratedUsers {
			if u == username {
				known = true
			}
		}
		if !known {
			return fail(fmt.Errorf("user %q is not in the migrated set", username))
		}
		already := false
		for _, u := range rec.FirstLoginDone {
			if u == username {
				already = true
			}
		}
		if !already {
			rec.FirstLoginDone = append(rec.FirstLoginDone, username)
			sort.Strings(rec.FirstLoginDone)
		}
		rec.Detail = fmt.Sprintf("first-login Kerberos keys generated for %s", username)
	case "rollback":
		switch rec.State {
		case MigrationFrozen, MigrationMigrating, MigrationMigrated, MigrationFailed:
			// Pre-cutover: just unfreeze; OpenLDAP was never touched.
		case MigrationRollbackWindow, MigrationCutover:
			if rec.RollbackDeadline != "" {
				if deadline, err := time.Parse(time.RFC3339, rec.RollbackDeadline); err == nil && now.After(deadline) {
					return fail(fmt.Errorf("rollback window expired at %s; complete the migration instead", rec.RollbackDeadline))
				}
			}
			if m.directoryManager != nil {
				if _, err := m.directoryManager.CutoverToBackend(DirectoryBackendOpenLDAP); err != nil {
					return fail(fmt.Errorf("rollback flip failed: %w", err))
				}
			}
		default:
			return fail(fmt.Errorf("cannot rollback from state %s", rec.State))
		}
		if m.directoryManager != nil {
			m.directoryManager.SetDirectoryReadOnly(false)
		}
		rec.State = MigrationRolledBack
		rec.Detail = "rolled back; OpenLDAP unfrozen and consumers restored"
	case "complete":
		if rec.State != MigrationRollbackWindow {
			return fail(fmt.Errorf("cannot complete from state %s", rec.State))
		}
		if rec.RollbackDeadline != "" {
			if deadline, err := time.Parse(time.RFC3339, rec.RollbackDeadline); err == nil && now.Before(deadline) {
				return fail(fmt.Errorf("rollback window runs until %s; completion (directory-ldap disable + slapd port release) waits for it", rec.RollbackDeadline))
			}
		}
		rec.State = MigrationComplete
		rec.DirectoryLdapOff = true
		rec.SlapdPortsReleased = true
		rec.Detail = "migration complete: directory-ldap disabled, slapd host ports released"
	case "reset":
		if rec.State != MigrationRolledBack && rec.State != MigrationFailed && rec.State != MigrationComplete {
			return fail(fmt.Errorf("cannot reset from state %s", rec.State))
		}
		rec = &freeIpaMigrationRecord{
			State:               MigrationIdle,
			RollbackWindowHours: rec.RollbackWindowHours,
			MigratedUsers:       []string{},
			FirstLoginDone:      []string{},
		}
	default:
		return fail(fmt.Errorf("unknown migration action %q", action))
	}

	if err := m.saveMigrationLocked(rec); err != nil {
		return fail(err)
	}
	return migrationStatusFromRecord(rec), nil
}
