package engine

import (
	"sync"
	"testing"
	"time"

	axebpf "github.com/Eluvixos/eluvixos/apps/eluvixd/ebpf"
)

func TestLsmGuardManager_ConcurrentLifecycleRace(t *testing.T) {
	mgr := NewLsmGuardManager()
	mgr.SetStateDir(t.TempDir())

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				mgr.SetBpfTokenPolicy(j%2 == 0, j%3 == 0)
				mgr.RecordEvent(BpfLsmDenialEvent{
					HookID: HookIDBpfProgLoad,
					Comm:   "race-test",
					PID:    uint32(1000 + id),
				})
				_ = mgr.Status()
				_, _, _, _ = mgr.Snapshot()
				if j%5 == 0 {
					_ = mgr.Start(DefaultLsmGuardPolicyConfig())
				}
			}
		}(i)
	}

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		time.Sleep(15 * time.Millisecond)
		mgr.Stop()
		mgr.Stop()
	}()

	wg.Wait()
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("LsmGuardManager.Stop() deadlocked during concurrent lifecycle stress")
	}
	// The timed Stop above races the workers' Start calls: a Start that
	// lands after it legitimately repopulates objs, so asserting nil
	// here without a final Stop flakes under scheduling stalls. All
	// Start callers have finished (wg.Wait), so this Stop is the
	// deterministic last lifecycle transition; Stop idempotence is
	// already exercised by the double Stop in the goroutine above.
	mgr.Stop()
	mgr.SetBpfTokenPolicy(false, false)
	if mgr.objs.PolicyConfig != nil {
		t.Fatal("expected LsmGuardManager.objs.PolicyConfig == nil after Stop()")
	}
}

func TestThreatHarvesterManager_ConcurrentLifecycleRace(t *testing.T) {
	t.Setenv("AXONWALL_RUNTIME_MODE", "dev")
	t.Setenv("AXONWALL_DEV_EBPF", "0")

	mgr := NewThreatHarvesterManager(nil, nil, nil, nil)
	spool := t.TempDir()

	cfgOn := DefaultThreatHarvesterConfig()
	cfgOn.Enabled = true
	cfgOn.SpoolDir = spool

	cfgOff := DefaultThreatHarvesterConfig()
	cfgOff.Enabled = false
	cfgOff.SpoolDir = spool

	// Verify cgroupID == 0 guard: recentProcCgs[0] must not misattribute unresolved ingress packets
	mgr.pendingMu.Lock()
	mgr.recentProcCgs[0] = procContextMeta{
		comm:      "unrelated-zero-cgroup",
		pid:       9999,
		memfd:     true,
		updatedAt: time.Now().UTC(),
	}
	mgr.pendingMu.Unlock()

	mgr.ingestRingEvent(&axebpf.ThreatHarvesterHarvesterRingEvent{
		SocketCookie: 0x1111,
		CgroupId:     0,
		SrcV4:        0x0100000A,
		DstV4:        0x0200000A,
		SrcPort:      12345,
		DstPort:      443,
		Proto:        6,
		PktCount:     1,
		ByteCount:    64,
		EventType:    harvesterEvtNetSketch,
	})

	mgr.pendingMu.Lock()
	for _, rec := range mgr.pendingFlows {
		if rec.procComm == "unrelated-zero-cgroup" || rec.memfdExec {
			mgr.pendingMu.Unlock()
			t.Fatalf("unresolved cgroupID=0 flow erroneously matched recentProcCgs[0]: %+v", rec)
		}
	}
	mgr.pendingMu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if j%2 == 0 {
					_ = mgr.UpdateConfig(cfgOn)
				} else {
					_ = mgr.UpdateConfig(cfgOff)
				}
				mgr.syncRuntimeCfgMap()
				mgr.ingestRingEvent(&axebpf.ThreatHarvesterHarvesterRingEvent{
					SocketCookie: uint64(id*100 + j + 1),
					CgroupId:     uint64(id + 100),
					SrcV4:        0x0100000A,
					DstV4:        0x0200000A,
					SrcPort:      uint16(20000 + id),
					DstPort:      443,
					Proto:        6,
					PktCount:     uint32(j + 1),
					ByteCount:    uint64((j + 1) * 64),
					EventType:    harvesterEvtNetSketch,
				})
				_ = mgr.SnapshotStatus()
				if j%10 == 0 {
					_, _ = mgr.FlushReadyFlows(false)
				}
			}
		}(i)
	}

	wg.Wait()
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		mgr.Stop()
		mgr.Stop()
	}()

	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ThreatHarvesterManager.Stop() deadlocked")
	}

	mgr.syncRuntimeCfgMap()
	mgr.objsMu.RLock()
	hasLoaded := mgr.bpfLoaded || mgr.objs.HarvesterCfgMap != nil
	mgr.objsMu.RUnlock()
	if hasLoaded {
		t.Fatal("expected ThreatHarvesterManager eBPF objects zeroed after Stop()")
	}
}

func TestEBPFManager_ConcurrentLifecycleRace(t *testing.T) {
	mgr := NewEBPFManager()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = mgr.SetSynFloodLimitPps(uint64(100 + id + j))
				_ = mgr.GetDataplaneSnapshot(10)
				mgr.ClearBlocklist()
				if j%7 == 0 {
					_ = mgr.Start(nil)
				}
			}
		}(i)
	}
	wg.Wait()

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		mgr.Stop()
		mgr.Stop()
	}()
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("EBPFManager.Stop() deadlocked")
	}
}
