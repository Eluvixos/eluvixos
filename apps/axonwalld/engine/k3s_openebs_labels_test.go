package engine

import (
	"strings"
	"testing"
)

func TestOpenEbsNodeTopologyLabelPatches(t *testing.T) {
	nodes := []K3sNodeInfo{
		// The pallando case: no topology labels at all.
		{Name: "axonwall", Labels: map[string]string{"kubernetes.io/hostname": "axonwall"}},
		// Already fully labeled: no patch.
		{Name: "radagast", Labels: map[string]string{
			"openebs.io/nodeid":   "radagast",
			"openebs.io/nodename": "radagast",
		}},
		// Stale value from a previous node name: corrected.
		{Name: "alatar", Labels: map[string]string{
			"openebs.io/nodeid":   "axonwall",
			"openebs.io/nodename": "alatar",
		}},
		// Over the 63-char label value cap: skipped, never truncated.
		{Name: strings.Repeat("a", 64)},
		{Name: ""},
	}

	patches := openEbsNodeTopologyLabelPatches(nodes)

	if got := patches["axonwall"]; got["openebs.io/nodeid"] != "axonwall" || got["openebs.io/nodename"] != "axonwall" {
		t.Errorf("unlabeled node: got %v, want both topology labels set to the node name", got)
	}
	if _, ok := patches["radagast"]; ok {
		t.Errorf("fully labeled node must not be patched, got %v", patches["radagast"])
	}
	if got := patches["alatar"]; len(got) != 1 || got["openebs.io/nodeid"] != "alatar" {
		t.Errorf("stale nodeid: got %v, want only openebs.io/nodeid corrected", got)
	}
	if len(patches) != 2 {
		t.Errorf("expected exactly 2 patched nodes, got %d: %v", len(patches), patches)
	}
}

func TestOpenEbsTopologyLabelsAreProtected(t *testing.T) {
	for _, key := range []string{"openebs.io/nodeid", "openebs.io/nodename"} {
		if !isProtectedSystemLabelKey(key) {
			t.Errorf("%s must be protected from removal via node scheduling updates", key)
		}
	}
}
