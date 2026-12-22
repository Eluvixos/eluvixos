//go:build !threat_harvester

package engine

import "testing"

func TestHarvesterStubDisabled(t *testing.T) {
	s := NewHarvesterSensor()
	defer s.Close()

	if s.Supported() {
		t.Fatal("expected slim build harvester Supported() to be false")
	}
	if err := s.ApplyConfig(HarvesterConfig{Enabled: true}); err != nil {
		t.Fatalf("unexpected ApplyConfig error on stub: %v", err)
	}
	s.PushEvent(HarvesterEvent{EventType: "wire_flow", SrcIP: "198.51.100.1"})
	batch := s.DrainBatch("zeus", 10)
	if len(batch.Events) != 0 {
		t.Fatalf("expected stub DrainBatch to be empty, got %d events", len(batch.Events))
	}
	st := s.Status()
	if st.Supported || st.Active || st.BufferedEvents != 0 {
		t.Fatalf("unexpected stub status: %+v", st)
	}
}
