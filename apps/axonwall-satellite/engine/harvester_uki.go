//go:build threat_harvester

package engine

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBufferedEvents = 4096
	minMaxBufferedEvents     = 64
	maxMaxBufferedEvents     = 16384
	defaultHarvesterDrainMax = 256
)

// ukiHarvesterSensor is the opt-in Edge UKI sensor built with `-tags threat_harvester`.
// It maintains a bounded drop-oldest in-memory ring and never writes JSONL/Parquet to disk.
type ukiHarvesterSensor struct {
	mu            sync.Mutex
	enabled       bool
	active        bool
	maxBuffered   int
	ring          []HarvesterEvent
	eventsDropped uint64
	eventsShipped uint64
	lastError     string
	probeFn       func() error
}

// NewHarvesterSensor returns the bounded in-memory UKI threat harvester sensor.
func NewHarvesterSensor() HarvesterSensor {
	return newUKIHarvesterSensor(defaultHarvesterKernelProbe)
}

func newUKIHarvesterSensor(probeFn func() error) *ukiHarvesterSensor {
	if probeFn == nil {
		probeFn = defaultHarvesterKernelProbe
	}
	return &ukiHarvesterSensor{
		maxBuffered: defaultMaxBufferedEvents,
		probeFn:     probeFn,
	}
}

func (s *ukiHarvesterSensor) Supported() bool { return true }

// ApplyConfig enables/disables capture and runs a non-fatal kernel readiness check.
// Kernel attach failures record lastError and leave active=false without disrupting nftables.
func (s *ukiHarvesterSensor) ApplyConfig(cfg HarvesterConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg.MaxBufferedEvents > 0 {
		s.maxBuffered = clampBufferedLimit(cfg.MaxBufferedEvents)
	}
	s.enabled = cfg.Enabled
	if !cfg.Enabled {
		s.active = false
		s.lastError = ""
		return nil
	}

	if err := s.probeFn(); err != nil {
		s.active = false
		s.lastError = err.Error()
		return nil
	}
	s.active = true
	s.lastError = ""
	if len(s.ring) > s.maxBuffered {
		drop := len(s.ring) - s.maxBuffered
		s.ring = append([]HarvesterEvent(nil), s.ring[drop:]...)
		s.eventsDropped += uint64(drop)
	}
	return nil
}

// PushEvent appends an event to the bounded drop-oldest ring.
func (s *ukiHarvesterSensor) PushEvent(ev HarvesterEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.maxBuffered <= 0 {
		s.maxBuffered = defaultMaxBufferedEvents
	}
	if len(s.ring) >= s.maxBuffered {
		// Drop the oldest event so burst traffic or hub disconnects cannot OOM the initramfs.
		copy(s.ring, s.ring[1:])
		s.ring[len(s.ring)-1] = ev
		s.eventsDropped++
		return
	}
	s.ring = append(s.ring, ev)
}

// DrainBatch atomically removes up to max buffered events for shipping over mTLS.
func (s *ukiHarvesterSensor) DrainBatch(satelliteID string, max int) HarvesterBatch {
	s.mu.Lock()
	defer s.mu.Unlock()

	if max <= 0 {
		max = defaultHarvesterDrainMax
	}
	batch := HarvesterBatch{
		SatelliteID:     satelliteID,
		TimestampUnixMs: time.Now().UnixMilli(),
		EventsDropped:   s.eventsDropped,
		EventsShipped:   s.eventsShipped,
	}
	if len(s.ring) == 0 {
		return batch
	}
	n := len(s.ring)
	if n > max {
		n = max
	}
	events := make([]HarvesterEvent, n)
	copy(events, s.ring[:n])
	remaining := len(s.ring) - n
	if remaining == 0 {
		s.ring = nil
	} else {
		s.ring = append([]HarvesterEvent(nil), s.ring[n:]...)
	}
	s.eventsShipped += uint64(n)
	batch.Events = events
	batch.EventsShipped = s.eventsShipped
	return batch
}

func (s *ukiHarvesterSensor) Status() HarvesterStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return HarvesterStatus{
		Supported:      true,
		Active:         s.active,
		BufferedEvents: len(s.ring),
		EventsShipped:  s.eventsShipped,
		EventsDropped:  s.eventsDropped,
		Error:          s.lastError,
	}
}

func (s *ukiHarvesterSensor) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = false
	s.enabled = false
	s.ring = nil
}

func clampBufferedLimit(v int) int {
	if v < minMaxBufferedEvents {
		return minMaxBufferedEvents
	}
	if v > maxMaxBufferedEvents {
		return maxMaxBufferedEvents
	}
	return v
}

// defaultHarvesterKernelProbe checks minimal kernel requirements (bpffs / CONFIG_NET_CLS_ACT)
// without CGO or failing the satellite process.
func defaultHarvesterKernelProbe() error {
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		return errors.New("harvester kernel probe failed: /sys/fs/bpf unavailable")
	}
	f, err := os.Open("/proc/config.gz")
	if err != nil {
		return nil
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	defer zr.Close()
	data, err := io.ReadAll(io.LimitReader(zr, 2*1024*1024))
	if err != nil {
		return nil
	}
	cfg := string(data)
	if !strings.Contains(cfg, "CONFIG_NET_CLS_ACT=y") || !strings.Contains(cfg, "CONFIG_NET_SCHED=y") {
		return errors.New("harvester kernel probe failed: missing CONFIG_NET_CLS_ACT=y or CONFIG_NET_SCHED=y")
	}
	return nil
}
