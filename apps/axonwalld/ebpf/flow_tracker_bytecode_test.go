package ebpf

import (
	"testing"

	"github.com/cilium/ebpf"
)

func assertFlowTrackerSpec(t *testing.T, source string, spec *ebpf.CollectionSpec) {
	t.Helper()

	progSpec, ok := spec.Programs[FlowTrackerProgXdpFlowTracker]
	if !ok {
		t.Fatalf("%s: missing expected program %q", source, FlowTrackerProgXdpFlowTracker)
	}
	if progSpec == nil || len(progSpec.Instructions) == 0 {
		t.Fatalf("%s: program %q has 0 instructions", source, FlowTrackerProgXdpFlowTracker)
	}

	wantMaps := map[string]ebpf.MapType{
		FlowTrackerMapFlowMap:         ebpf.LRUHash,
		FlowTrackerMapFlow6Map:        ebpf.LRUHash,
		FlowTrackerMapBlocklistMap:    ebpf.Hash,
		FlowTrackerMapBlocklist6Map:   ebpf.Hash,
		FlowTrackerMapCidrBlock4Map:   ebpf.LPMTrie,
		FlowTrackerMapCidrBlock6Map:   ebpf.LPMTrie,
		FlowTrackerMapSynFloodCfgMap:  ebpf.Array,
		FlowTrackerMapSynMeter4Map:    ebpf.LRUHash,
		FlowTrackerMapSynMeter6Map:    ebpf.LRUHash,
		FlowTrackerMapXdpStatsMap:     ebpf.PerCPUArray,
		FlowTrackerMapXdpRuntimeCfgMap: ebpf.Array,
		FlowTrackerMapXdpNextProgMap: ebpf.ProgramArray,
		FlowTrackerMapXdpEventsRb:     ebpf.RingBuf,
		FlowTrackerMapXdpRbRateMap:    ebpf.PerCPUArray,
	}
	for mapName, wantType := range wantMaps {
		ms, ok := spec.Maps[mapName]
		if !ok {
			t.Fatalf("%s: missing expected map %q", source, mapName)
		}
		if ms.Type != wantType {
			t.Errorf("%s: map %q has type %v, want %v", source, mapName, ms.Type, wantType)
		}
	}
}

func TestFlowTrackerBytecodeAndMaps(t *testing.T) {
	fileSpec, err := ebpf.LoadCollectionSpec("flowtracker_bpfel.o")
	if err != nil {
		t.Fatalf("ebpf.LoadCollectionSpec(flowtracker_bpfel.o) failed: %v", err)
	}
	assertFlowTrackerSpec(t, "flowtracker_bpfel.o", fileSpec)

	embeddedSpec, err := LoadFlowTracker()
	if err != nil {
		t.Fatalf("LoadFlowTracker() failed: %v", err)
	}
	assertFlowTrackerSpec(t, "embedded LoadFlowTracker()", embeddedSpec)
}
