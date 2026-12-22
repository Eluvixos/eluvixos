//go:build !threat_harvester

package engine

// noopHarvesterSensor is compiled into slim Edge UKIs built without
// `-tags threat_harvester`. It allocates zero event buffers and embeds no bytecode.
type noopHarvesterSensor struct{}

// NewHarvesterSensor returns a zero-overhead disabled sensor stub.
func NewHarvesterSensor() HarvesterSensor { return noopHarvesterSensor{} }

func (noopHarvesterSensor) Supported() bool                   { return false }
func (noopHarvesterSensor) ApplyConfig(HarvesterConfig) error { return nil }
func (noopHarvesterSensor) PushEvent(HarvesterEvent)          {}
func (noopHarvesterSensor) DrainBatch(satelliteID string, _ int) HarvesterBatch {
	return HarvesterBatch{SatelliteID: satelliteID}
}
func (noopHarvesterSensor) Status() HarvesterStatus {
	return HarvesterStatus{Supported: false, Active: false}
}
func (noopHarvesterSensor) Close() {}
