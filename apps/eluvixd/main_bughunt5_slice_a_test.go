package main

// Round-5 bug-hunt (2026-11-27) slice-A regression test for R5-A-M1:
// the shared seam all four harvester/netflow bypass gates use.
// forceConfigDisabled is what daemon startup, DesiredState apply and
// rollback re-apply pass to ApplyConfig when the owning plugin is
// disabled, so a disabled plugin's on-disk config can never
// re-enable collection. The HTTP POST enable-gate and the startup
// goroutines themselves are not unit-testable without a live daemon;
// they are covered by inspection, not by this test.

import (
	"encoding/json"
	"testing"
)

func TestR5AM1_ForceConfigDisabled(t *testing.T) {
	t.Run("enabled true becomes false, other settings kept", func(t *testing.T) {
		out := forceConfigDisabled([]byte(`{"enabled":true,"spoolDir":"/var/lib/eluvixos/harvester","maxEpisodes":10}`))
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("forceConfigDisabled must return valid JSON, got %q err=%v", out, err)
		}
		if got["enabled"] != false {
			t.Fatalf("enabled must be forced false, got %v", got["enabled"])
		}
		if got["spoolDir"] != "/var/lib/eluvixos/harvester" || got["maxEpisodes"] != float64(10) {
			t.Fatalf("other settings must be preserved, got %v", got)
		}
	})

	t.Run("already disabled stays disabled", func(t *testing.T) {
		out := forceConfigDisabled([]byte(`{"enabled":false}`))
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("bad JSON out: %q err=%v", out, err)
		}
		if got["enabled"] != false {
			t.Fatalf("enabled must stay false, got %v", got["enabled"])
		}
	})

	t.Run("missing enabled field gains enabled false", func(t *testing.T) {
		out := forceConfigDisabled([]byte(`{"spoolDir":"/x"}`))
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("bad JSON out: %q err=%v", out, err)
		}
		if got["enabled"] != false {
			t.Fatalf("missing enabled must become false, got %v", got["enabled"])
		}
	})

	t.Run("empty input yields disabled-only config", func(t *testing.T) {
		out := forceConfigDisabled(nil)
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("bad JSON out: %q err=%v", out, err)
		}
		if got["enabled"] != false {
			t.Fatalf("empty input must yield enabled=false, got %v", got["enabled"])
		}
	})

	t.Run("unparseable input yields disabled-only config", func(t *testing.T) {
		out := forceConfigDisabled([]byte(`{not json`))
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("bad JSON out: %q err=%v", out, err)
		}
		if got["enabled"] != false {
			t.Fatalf("unparseable input must yield enabled=false, got %v", got["enabled"])
		}
	})
}
