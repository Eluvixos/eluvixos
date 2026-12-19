package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The 0.23.7/0.23.8 wizard upgrades left slot_versions.json stale:
// in-place truncation of the existing file was denied and the error
// swallowed. The atomic rename must replace even a read-only-mode
// existing file and leave no temp files behind.
func TestWriteSlotVersionsFileReplacesReadOnlyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "slot_versions.json")
	if err := os.WriteFile(path, []byte(`{"slotA": "0.23.7"}`), 0444); err != nil {
		t.Fatal(err)
	}

	if err := writeSlotVersionsFile(path, []byte("{\"slotA\": \"0.23.8\"}\n")); err != nil {
		t.Fatalf("writeSlotVersionsFile over read-only file: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "0.23.8") {
		t.Errorf("slot_versions.json not updated: %s", data)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0664 {
		t.Errorf("mode = %v, want 0664", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("expected only slot_versions.json in dir, got %d entries", len(entries))
	}
}

func TestWriteSlotVersionsFileCreatesMissingDirs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "slot_versions.json")
	if err := writeSlotVersionsFile(path, []byte("{}\n")); err != nil {
		t.Fatalf("writeSlotVersionsFile with missing dirs: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestClearImmutableAppendFlagsMissingFile(t *testing.T) {
	if err := clearImmutableAppendFlags(filepath.Join(t.TempDir(), "nope.json")); err != nil {
		t.Errorf("missing file must not error: %v", err)
	}
}
