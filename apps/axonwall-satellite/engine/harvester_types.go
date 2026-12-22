package engine

// HarvesterConfig controls the optional Ring-0 threat harvester sensor on an Edge UKI.
type HarvesterConfig struct {
	Enabled           bool     `json:"enabled"`
	MaxBufferedEvents int      `json:"maxBufferedEvents,omitempty"`
	FlushIntervalSec  int      `json:"flushIntervalSec,omitempty"`
	Interfaces        []string `json:"interfaces,omitempty"`
}

// HarvesterEvent is a compact, telemetry-ready security event captured by the UKI sensor
// and streamed over mTLS to the host axonwalld ThreatHarvester engine.
type HarvesterEvent struct {
	TimestampUnixMs int64   `json:"timestampUnixMs"`
	EventType       string  `json:"eventType"`
	SrcIP           string  `json:"srcIp,omitempty"`
	DstIP           string  `json:"dstIp,omitempty"`
	SrcPort         uint16  `json:"srcPort,omitempty"`
	DstPort         uint16  `json:"dstPort,omitempty"`
	Proto           uint8   `json:"proto,omitempty"`
	ProtoName       string  `json:"protoName,omitempty"`
	PktCount        uint32  `json:"pktCount,omitempty"`
	ByteCount       uint64  `json:"byteCount,omitempty"`
	DurationMs      float64 `json:"durationMs,omitempty"`
	DnsEntropy      float64 `json:"dnsEntropy,omitempty"`
	JA4T            string  `json:"ja4t,omitempty"`
	SNI             string  `json:"sni,omitempty"`
	ProcComm        string  `json:"procComm,omitempty"`
	ProcPid         uint32  `json:"procPid,omitempty"`
	MemfdExec       bool    `json:"memfdExec,omitempty"`
	AnomalyFlags    uint32  `json:"anomalyFlags,omitempty"`
	Summary         string  `json:"summary,omitempty"`
}

// HarvesterBatch is shipped over the existing mTLS WebSocket as a HARVESTER_EVENTS payload.
type HarvesterBatch struct {
	SatelliteID     string           `json:"satelliteId"`
	TimestampUnixMs int64            `json:"timestampUnixMs"`
	Events          []HarvesterEvent `json:"events"`
	EventsDropped   uint64           `json:"eventsDropped"`
	EventsShipped   uint64           `json:"eventsShipped"`
}

// HarvesterStatus reports live sensor capability and ring-buffer health.
type HarvesterStatus struct {
	Supported      bool   `json:"supported"`
	Active         bool   `json:"active"`
	BufferedEvents int    `json:"bufferedEvents"`
	EventsShipped  uint64 `json:"eventsShipped"`
	EventsDropped  uint64 `json:"eventsDropped"`
	Error          string `json:"error,omitempty"`
}

// HarvesterSensor abstracts the opt-in UKI harvester implementation.
// When built without `-tags threat_harvester`, a zero-overhead stub is compiled.
type HarvesterSensor interface {
	Supported() bool
	ApplyConfig(cfg HarvesterConfig) error
	PushEvent(ev HarvesterEvent)
	DrainBatch(satelliteID string, max int) HarvesterBatch
	Status() HarvesterStatus
	Close()
}
