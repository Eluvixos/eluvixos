package engine

import (
	"fmt"
	"sort"
	"strings"
)

// Consumer cutover via bindings (capability program Phase 4, slice
// 4.9). Flipping identity.backend regenerates every consumer binding
// from the new provider's shape (URI/base/filters/CA/bind DN); the
// binding format is preserved, so consumers do not change. The
// rehearsal is the point: cutover verifies provider availability
// BEFORE flipping, regenerates, verifies every consumer bound, and
// on any failure flips back and regenerates from the previous
// provider (OpenLDAP stays intact until cutover is verified --
// slapd host ports are released only after that, by the migration
// state machine in slice 4.10, never by this flip alone).
//
// Live per-consumer auth smoke post-flip is spike-gated (D18); the
// logic and its rollback are contract-tested with fake providers.

type DirectoryCutoverReport struct {
	FromBackend DirectoryBackend          `json:"fromBackend"`
	ToBackend   DirectoryBackend          `json:"toBackend"`
	Verified    bool                      `json:"verified"`
	RolledBack  bool                      `json:"rolledBack"`
	Consumers   []DirectoryConsumerStatus `json:"consumers"`
	Unbound     []string                  `json:"unbound,omitempty"`
	// SlapdPortsReleased is always false here: host 389/636 are
	// released only by migration completion (4.10) after the
	// rollback window, never by the binding flip.
	SlapdPortsReleased bool   `json:"slapdPortsReleased"`
	Detail             string `json:"detail,omitempty"`
}

// bindingRegenerator is the test seam for RegeneratePluginBindings.
func (d *DirectoryManager) regenerateBindings() error {
	d.mu.RLock()
	hook := d.bindingRegenerator
	d.mu.RUnlock()
	if hook != nil {
		provider, err := d.Provider()
		if err != nil {
			return err
		}
		return hook(provider)
	}
	return d.RegeneratePluginBindings()
}

// CutoverToBackend flips the active backend with verification and
// automatic rollback. The DesiredState enum flip itself is the
// caller's (console/migration state machine); this is the daemon
// half that must succeed before that flip is considered landed.
func (d *DirectoryManager) CutoverToBackend(target DirectoryBackend) (*DirectoryCutoverReport, error) {
	from := d.Backend()
	report := &DirectoryCutoverReport{FromBackend: from, ToBackend: target}
	if target != DirectoryBackendOpenLDAP && target != DirectoryBackendFreeIPA {
		return report, fmt.Errorf("unknown identity backend %q (expected openldap or freeipa)", target)
	}
	if from == target {
		report.Verified = true
		report.Consumers = d.ConsumerBindingStatus()
		report.Detail = "already on target backend; bindings verified in place"
		return report, nil
	}

	// Pre-flight: target provider must exist and be available
	// before anything flips.
	if err := d.SetBackend(target); err != nil {
		return report, err
	}
	provider, err := d.Provider()
	if err == nil {
		err = provider.Available()
	}
	if err != nil {
		_ = d.SetBackend(from)
		report.RolledBack = true
		report.Detail = fmt.Sprintf("target provider unavailable, no flip performed: %v", err)
		return report, fmt.Errorf("cutover to %s aborted before flip: %w", target, err)
	}

	if err := d.regenerateBindings(); err != nil {
		return d.rollbackCutover(report, from, fmt.Errorf("binding regeneration failed: %w", err))
	}

	consumers := d.ConsumerBindingStatus()
	report.Consumers = consumers
	for _, c := range consumers {
		if !c.Bound {
			report.Unbound = append(report.Unbound, c.PluginID)
		}
	}
	sort.Strings(report.Unbound)
	if len(report.Unbound) > 0 {
		return d.rollbackCutover(report, from,
			fmt.Errorf("consumers unbound after flip: %s", strings.Join(report.Unbound, ", ")))
	}

	report.Verified = true
	report.Detail = "bindings regenerated from target provider shape and every consumer verified bound; slapd host ports remain held until migration completion (rollback = flip identity.backend back while OpenLDAP is intact)"
	return report, nil
}

func (d *DirectoryManager) rollbackCutover(report *DirectoryCutoverReport, from DirectoryBackend, cause error) (*DirectoryCutoverReport, error) {
	report.RolledBack = true
	if err := d.SetBackend(from); err != nil {
		report.Detail = fmt.Sprintf("cutover failed (%v) and rollback backend restore failed: %v", cause, err)
		return report, fmt.Errorf("%w; rollback restore failed: %v", cause, err)
	}
	if err := d.regenerateBindings(); err != nil {
		report.Detail = fmt.Sprintf("cutover failed (%v); rolled back to %s but binding regeneration on the previous provider also failed: %v -- consumers may be unbound, regenerate manually", cause, from, err)
		return report, fmt.Errorf("%w; rollback regeneration failed: %v", cause, err)
	}
	report.Consumers = d.ConsumerBindingStatus()
	report.Detail = fmt.Sprintf("cutover failed (%v); rolled back to %s and bindings regenerated from the previous provider", cause, from)
	return report, cause
}
