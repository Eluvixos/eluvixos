package engine

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestIngestSatelliteEventsAttributionAndScrubbing(t *testing.T) {
	mgr := NewThreatHarvesterManager(nil, nil, nil, nil)
	mgr.cfg.SpoolDir = filepath.Join(t.TempDir(), "harvester")

	if _, err := mgr.IngestSatelliteEvents("", "oltorf", []SatelliteHarvesterEvent{{EventType: "wire_flow"}}); err == nil {
		t.Fatal("expected error when satelliteId is empty")
	}

	res, err := mgr.IngestSatelliteEvents("zeus", "oltorf", []SatelliteHarvesterEvent{
		{
			EventType: "wire_flow",
			SrcIP:     "198.51.100.44",
			DstIP:     "10.11.5.2",
			SrcPort:   41234,
			DstPort:   443,
			Proto:     6,
			ByteCount: 2048,
			Summary:   "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		},
	})
	if err != nil {
		t.Fatalf("IngestSatelliteEvents failed: %v", err)
	}
	if res.Accepted != 1 || res.Dropped != 0 || len(res.EpisodeIDs) != 1 {
		t.Fatalf("unexpected ingest result: %+v", res)
	}

	eps := mgr.ListEpisodes("", "", 10)
	if len(eps) != 1 {
		t.Fatalf("expected 1 persisted episode, got %d", len(eps))
	}
	ep := eps[0]
	if ep.SatelliteID != "zeus" || ep.Site != "oltorf" {
		t.Fatalf("unexpected attribution: satelliteId=%q site=%q", ep.SatelliteID, ep.Site)
	}
	if ep.Simulated {
		t.Fatal("expected satellite episode Simulated=false")
	}
	if !strings.Contains(ep.CausalDsl, "satellite=zeus") {
		t.Fatalf("expected causalDsl to tag satellite=zeus, got %q", ep.CausalDsl)
	}
	if strings.Contains(ep.ScrubbedPayload, "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c") {
		t.Fatalf("expected JWT secret to be scrubbed from payload, got %q", ep.ScrubbedPayload)
	}
}
