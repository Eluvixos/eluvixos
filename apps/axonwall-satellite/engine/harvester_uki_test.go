//go:build threat_harvester

package engine

import (
	"errors"
	"fmt"
	"testing"
)

func TestHarvesterUKIBoundedRingDropsOldest(t *testing.T) {
	s := newUKIHarvesterSensor(func() error { return nil })
	defer s.Close()

	if !s.Supported() {
		t.Fatal("expected threat_harvester build Supported() to be true")
	}
	if err := s.ApplyConfig(HarvesterConfig{Enabled: true}); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}

	const total = 5000
	for i := 0; i < total; i++ {
		s.PushEvent(HarvesterEvent{
			EventType: "wire_flow",
			Summary:   fmt.Sprintf("ev-%d", i),
		})
	}

	st := s.Status()
	if !st.Active || st.Error != "" {
		t.Fatalf("expected active sensor with no error, got %+v", st)
	}
	if st.BufferedEvents != defaultMaxBufferedEvents {
		t.Fatalf("expected %d buffered events, got %d", defaultMaxBufferedEvents, st.BufferedEvents)
	}
	wantDropped := uint64(total - defaultMaxBufferedEvents)
	if st.EventsDropped != wantDropped {
		t.Fatalf("expected %d dropped events, got %d", wantDropped, st.EventsDropped)
	}

	batch := s.DrainBatch("zeus", 100)
	if len(batch.Events) != 100 {
		t.Fatalf("expected 100 drained events, got %d", len(batch.Events))
	}
	if batch.Events[0].Summary != fmt.Sprintf("ev-%d", total-defaultMaxBufferedEvents) {
		t.Fatalf("expected oldest retained event ev-%d, got %s", total-defaultMaxBufferedEvents, batch.Events[0].Summary)
	}
	if batch.EventsShipped != 100 {
		t.Fatalf("expected EventsShipped=100, got %d", batch.EventsShipped)
	}
}

func TestHarvesterUKIKernelProbeFailureIsNonFatal(t *testing.T) {
	s := newUKIHarvesterSensor(func() error { return errors.New("missing CONFIG_NET_CLS_ACT=y") })
	defer s.Close()

	if err := s.ApplyConfig(HarvesterConfig{Enabled: true}); err != nil {
		t.Fatalf("kernel attach failure must be non-fatal, got err: %v", err)
	}
	st := s.Status()
	if !st.Supported {
		t.Fatal("expected Supported=true")
	}
	if st.Active {
		t.Fatal("expected Active=false when kernel probe fails")
	}
	if st.Error == "" {
		t.Fatal("expected non-empty Error when kernel probe fails")
	}
}
