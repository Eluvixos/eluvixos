package main

import (
	"testing"

	"github.com/Eluvixos/eluvixos/apps/eluvixd/engine"
)

func TestSeedDirectoryHAStateFromJSON(t *testing.T) {
	dm := engine.NewDirectoryManager(nil, nil)
	raw := []byte(`{"enabled":true,"role":"backup","peerIp":"10.0.99.202"}`)
	SeedDirectoryHAStateFromJSON(dm, raw)

	// Confirm the seeded BACKUP state prevents startup bind mutations.
	if err := dm.RotateDaemonBindCredential(); err == nil {
		t.Fatalf("expected RotateDaemonBindCredential to fail on seeded HA BACKUP node")
	}
}
