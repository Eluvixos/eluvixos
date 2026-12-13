package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestParseBlkidLabelMatchesAndDualESPDiscovery(t *testing.T) {
	sample := `
/dev/nvme0n1p1: SEC_TYPE="msdos" LABEL="AXON_ESP_A" UUID="1111-1111" TYPE="vfat" PARTLABEL="AXON_ESP_A"
/dev/nvme0n1p2: SEC_TYPE="msdos" LABEL="AXON_ESP_B" UUID="2222-2222" TYPE="vfat" PARTLABEL="AXON_ESP_B"
/dev/nvme1n1p1: SEC_TYPE="msdos" LABEL="AXON_ESP_A" UUID="3333-3333" TYPE="vfat" PARTLABEL="AXON_ESP_A"
/dev/nvme1n1p2: SEC_TYPE="msdos" LABEL="AXON_ESP_B" UUID="4444-4444" TYPE="vfat" PARTLABEL="AXON_ESP_B"
/dev/nvme0n1p3: LABEL="cidata" UUID="5555-5555" TYPE="vfat" PARTLABEL="cidata"
`
	aMatches := parseBlkidLabelMatches(sample, map[string]bool{"AXON_ESP_A": true})
	if len(aMatches) != 2 || aMatches[0] != "/dev/nvme0n1p1" || aMatches[1] != "/dev/nvme1n1p1" {
		t.Fatalf("expected both mirrored AXON_ESP_A partitions, got %v", aMatches)
	}

	bMatches := parseBlkidLabelMatches(sample, map[string]bool{"AXON_ESP_B": true})
	if len(bMatches) != 2 || bMatches[0] != "/dev/nvme0n1p2" || bMatches[1] != "/dev/nvme1n1p2" {
		t.Fatalf("expected both mirrored AXON_ESP_B partitions, got %v", bMatches)
	}

	origBlkid := blkidListFn
	defer func() { blkidListFn = origBlkid }()
	blkidListFn = func() string { return sample }

	layout, devs := DetectHardwareESPTargets("B")
	if layout != ESPLayoutDualESP || len(devs) != 2 {
		t.Fatalf("expected uki-dual-esp with 2 devs, got layout=%q devs=%v", layout, devs)
	}
}

func TestStageAndCommitMultiDiskAndDualESP(t *testing.T) {
	tmp := t.TempDir()
	imgBytes := []byte("MZ-mock-uki-kernel-payload-v2")
	sum := sha256.Sum256(imgBytes)
	expectedSha := hex.EncodeToString(sum[:])

	imgPath := filepath.Join(tmp, "axonwall-edge.efi")
	if err := os.WriteFile(imgPath, imgBytes, 0o600); err != nil {
		t.Fatalf("write mock uki: %v", err)
	}

	disk1Root := filepath.Join(tmp, "disk1-espB")
	disk2Root := filepath.Join(tmp, "disk2-espB")
	if err := os.MkdirAll(disk1Root, 0o755); err != nil {
		t.Fatalf("mkdir disk1Root: %v", err)
	}
	if err := os.MkdirAll(disk2Root, 0o755); err != nil {
		t.Fatalf("mkdir disk2Root: %v", err)
	}

	for _, root := range []string{disk1Root, disk2Root} {
		if err := stageOnMountedESPRoot(root, imgPath, expectedSha, "B", ESPLayoutDualESP, "amd64"); err != nil {
			t.Fatalf("stageOnMountedESPRoot(%s): %v", root, err)
		}
		if _, err := os.Stat(filepath.Join(root, "EFI", "BOOT", "BOOTX64.EFI")); err != nil {
			t.Fatalf("expected dual-ESP BOOTX64.EFI in %s: %v", root, err)
		}
		res, err := commitOnMountedESPRoot(root, ESPLayoutDualESP, "amd64")
		if err != nil {
			t.Fatalf("commitOnMountedESPRoot(%s): %v", root, err)
		}
		if !res.Committed || res.Slot != "B" || res.Sha256 != expectedSha {
			t.Fatalf("unexpected commit result for %s: %+v", root, res)
		}
		if _, err := os.Stat(filepath.Join(root, "EFI", "axonwall", "active-slot.json")); err != nil {
			t.Fatalf("expected active-slot.json in %s: %v", root, err)
		}
	}
}
