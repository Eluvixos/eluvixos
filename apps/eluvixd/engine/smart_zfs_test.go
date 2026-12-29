package engine

import (
	"strings"
	"testing"
)

func TestParseSmartctlOutputSataAndUsbWarnings(t *testing.T) {
	sataOut := `=== START OF INFORMATION SECTION ===
Model Family:     Crucial/Micron Client SSDs
Device Model:     CT2000MX500SSD1
Serial Number:    2202E5FAC050
Firmware Version: M3CR045
User Capacity:    2,000,398,934,016 bytes [2.00 TB]
Rotation Rate:    Solid State Device
=== START OF READ SMART DATA SECTION ===
SMART overall-health self-assessment test result: PASSED
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  9 Power_On_Hours          0x0032   100   100   000    Old_age   Always       -       21404
194 Temperature_Celsius     0x0022   074   036   000    Old_age   Always       -       26 (Min/Max 0/64)
196 Reallocated_Event_Count 0x0032   100   100   000    Old_age   Always       -       0
197 Current_Pending_ECC_Cnt 0x0032   100   100   000    Old_age   Always       -       0
198 Offline_Uncorrectable   0x0030   100   100   000    Old_age   Offline      -       0
199 UDMA_CRC_Error_Count    0x0032   100   100   000    Old_age   Always       -       0
202 Percent_Lifetime_Remain 0x0030   085   085   001    Old_age   Offline      -       15
`
	ssd := ParseSmartctlOutput(sataOut, "/dev/sda", "sda", "sata", 2000398934016, false)
	if ssd.Assessment != "PASSED" || !ssd.SmartPassed || ssd.SmartUnknown {
		t.Fatalf("expected PASSED for SSD, got %+v", ssd)
	}
	if ssd.WearRemainingPct == nil || *ssd.WearRemainingPct != 85 {
		t.Fatalf("expected WearRemainingPct=85, got %v", ssd.WearRemainingPct)
	}
	if ssd.PowerOnHours == nil || *ssd.PowerOnHours != 21404 {
		t.Fatalf("expected PowerOnHours=21404, got %v", ssd.PowerOnHours)
	}
	if ssd.TemperatureC == nil || *ssd.TemperatureC != 26 {
		t.Fatalf("expected TemperatureC=26, got %v", ssd.TemperatureC)
	}
	if len(ssd.Warnings) != 0 {
		t.Fatalf("expected no warnings for healthy SSD, got %v", ssd.Warnings)
	}

	usbOut := `=== START OF INFORMATION SECTION ===
Model Family:     Western Digital Ultrastar (He10/12)
Device Model:     WDC WD140EDGZ-11B2DA2
Serial Number:    3RJG9UHC
Rotation Rate:    7200 rpm
=== START OF READ SMART DATA SECTION ===
SMART overall-health self-assessment test result: PASSED
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   100   100   001    Pre-fail  Always       -       0
  9 Power_On_Hours          0x0012   095   095   000    Old_age   Always       -       38701
194 Temperature_Celsius     0x0002   044   044   000    Old_age   Always       -       37 (Min/Max 25/72)
197 Current_Pending_Sector  0x0022   100   100   000    Old_age   Always       -       0
198 Offline_Uncorrectable   0x0008   100   100   000    Old_age   Offline      -       0
199 UDMA_CRC_Error_Count    0x000a   100   100   000    Old_age   Always       -       14
SMART Self-test log structure revision number 1
Num  Test_Description    Status                  Remaining  LifeTime(hours)  LBA_of_first_error
# 1  Short offline       Completed without error       00%     12345         -
`
	hdd := ParseSmartctlOutput(usbOut, "/dev/sdd", "sdd", "usb", 14000519643136, true)
	if hdd.CRCErrors != 14 {
		t.Fatalf("expected CRCErrors=14, got %d", hdd.CRCErrors)
	}
	if hdd.TempMaxC == nil || *hdd.TempMaxC != 72 {
		t.Fatalf("expected TempMaxC=72, got %v", hdd.TempMaxC)
	}
	if len(hdd.Warnings) < 2 {
		t.Fatalf("expected thermal and CRC warnings, got %v", hdd.Warnings)
	}
	if len(hdd.SelfTests) != 1 || hdd.SelfTests[0].Num != 1 {
		t.Fatalf("expected 1 parsed self-test entry, got %+v", hdd.SelfTests)
	}
}

func TestParseZpoolImportAndStatusOutput(t *testing.T) {
	importOut := `  pool: big14
    id: 17782599154639173931
 state: ONLINE
status: The pool was last accessed by another system.
action: The pool can be imported using its name or numeric identifier and
	the '-f' flag.
   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-EY
config:

	big14                                     ONLINE
	  mirror-0                                ONLINE
	    35d88e03-0407-4c84-a579-813bd4567316  ONLINE
	    d0cb0801-81ac-4e72-ba7f-2eb8d91fa5af  ONLINE
	    ca2e3812-cef8-4d86-ac91-1fe1cffcb556  ONLINE
`
	pools := ParseZpoolImportOutput(importOut)
	if len(pools) != 1 {
		t.Fatalf("expected 1 importable pool, got %d", len(pools))
	}
	p := pools[0]
	if p.Name != "big14" || p.ID != "17782599154639173931" || p.State != "ONLINE" {
		t.Fatalf("unexpected pool header: %+v", p)
	}
	if !p.RequiresForce {
		t.Fatalf("expected RequiresForce=true for pool last accessed by another system")
	}
	if p.Topology != "mirror" {
		t.Fatalf("expected topology=mirror, got %q", p.Topology)
	}
	if len(p.Vdevs) != 5 {
		t.Fatalf("expected 5 vdev rows (pool + mirror-0 + 3 disks), got %d: %+v", len(p.Vdevs), p.Vdevs)
	}

	statusOut := `  pool: tank
 state: ONLINE
  scan: scrub repaired 0B in 00:01:23 with 0 errors
config:

	NAME        STATE     READ WRITE CKSUM
	tank        ONLINE       0     0     0
	  sda5      ONLINE       0     0     0

errors: No known data errors
`
	var active ZfsDetailedPool
	ParseZpoolStatusOutput(statusOut, &active)
	if active.Health != "ONLINE" || active.Topology != "stripe" {
		t.Fatalf("unexpected active pool status: %+v", active)
	}
	if !strings.Contains(active.ScanLine, "scrub repaired 0B") {
		t.Fatalf("expected scan line parsed, got %q", active.ScanLine)
	}

	nm := &NasManager{}
	if _, err := nm.ImportZfsPool(ZfsImportRequest{PoolOrID: "big14;rm -rf /"}); err == nil {
		t.Fatal("expected invalid pool name to be rejected")
	}
	if _, err := nm.ExportZfsPool("zroot", false); err == nil {
		t.Fatal("expected exporting zroot to be refused")
	}
	if err := nm.DestroyZfsDatasetDirect("zroot/ROOT"); err == nil {
		t.Fatal("expected destroying zroot/ROOT to be refused")
	}
	if err := nm.DestroyZfsDatasetDirect("tank"); err == nil {
		t.Fatal("expected destroying top-level pool tank to be refused")
	}
	if err := nm.DestroyZfsDatasetDirect("tank/containerd"); err == nil {
		t.Fatal("expected destroying tank/containerd to be refused")
	}
}
