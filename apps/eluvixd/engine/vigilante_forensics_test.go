package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// C-D14: the forensics page lists real incident snapshots from the daemon
// and verifies them with a real hash/immutability check. These tests drive
// ListIncidentSnapshots / VerifyIncidentSnapshot against a fake `zfs` on
// PATH (the batch4/batch9 pattern) plus the pure parsers underneath.

// vigilanteFakeZfs installs a fake `zfs` that answers `list` with canned
// snapshot rows for the evidence vault dataset and `get readonly` with the
// given value. Any other dataset/spec fails, like a missing dataset.
func vigilanteFakeZfs(t *testing.T, readonly string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"list\" ]; then\n" +
		"  last=\"\"\n" +
		"  for a in \"$@\"; do last=\"$a\"; done\n" +
		"  case \"$last\" in\n" +
		"    tank/vigilante-evidence)\n" +
		"      printf 'tank/vigilante-evidence@incident-INC-1\\t12345678901234567890\\t1762900000\\t4096\\t1048576\\n'\n" +
		"      printf 'tank/vigilante-evidence@nightly-20261101\\t999\\t1762800000\\t8192\\t2097152\\n'\n" +
		"      printf 'tank/vigilante-evidence@incident-INC-2\\t22345678901234567890\\t1762910000\\t0\\t524288\\n'\n" +
		"      exit 0\n" +
		"      ;;\n" +
		"    tank/vigilante-evidence@incident-INC-1)\n" +
		"      printf 'tank/vigilante-evidence@incident-INC-1\\t12345678901234567890\\t1762900000\\t4096\\t1048576\\n'\n" +
		"      exit 0\n" +
		"      ;;\n" +
		"    tank/vigilante-evidence@incident-INC-2)\n" +
		"      printf 'tank/vigilante-evidence@incident-INC-2\\t22345678901234567890\\t1762910000\\t0\\t524288\\n'\n" +
		"      exit 0\n" +
		"      ;;\n" +
		"    *)\n" +
		"      echo \"cannot open '$last': dataset does not exist\" >&2\n" +
		"      exit 1\n" +
		"      ;;\n" +
		"  esac\n" +
		"fi\n" +
		"if [ \"$1\" = \"get\" ]; then\n" +
		"  echo \"" + readonly + "\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "zfs"), []byte(script), 0755); err != nil {
		t.Fatalf("write fake zfs: %v", err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

func TestListIncidentSnapshotsParsesRealZfsOutput(t *testing.T) {
	vigilanteFakeZfs(t, "on")
	vm := NewVigilanteManager(t.TempDir())

	snaps, err := vm.ListIncidentSnapshots("tank", "vigilante-evidence")
	if err != nil {
		t.Fatalf("ListIncidentSnapshots failed: %v", err)
	}
	// Only the two @incident-* snapshots; the @nightly-* snapshot is a
	// real snapshot but not forensic evidence, so it is not listed.
	if len(snaps) != 2 {
		t.Fatalf("expected 2 incident snapshots, got %d: %+v", len(snaps), snaps)
	}
	first := snaps[0]
	if first.Name != "tank/vigilante-evidence@incident-INC-1" || first.IncidentID != "INC-1" {
		t.Fatalf("unexpected first snapshot: %+v", first)
	}
	if first.Dataset != "tank/vigilante-evidence" || first.Guid != "12345678901234567890" {
		t.Fatalf("unexpected first snapshot fields: %+v", first)
	}
	if first.Creation != 1762900000 || first.UsedBytes != 4096 || first.ReferencedBytes != 1048576 {
		t.Fatalf("unexpected first snapshot numbers: %+v", first)
	}
	if snaps[1].IncidentID != "INC-2" || snaps[1].UsedBytes != 0 || snaps[1].ReferencedBytes != 524288 {
		t.Fatalf("unexpected second snapshot: %+v", snaps[1])
	}
}

func TestListIncidentSnapshotsZfsFailureIsAnError(t *testing.T) {
	vigilanteFakeZfs(t, "on")
	vm := NewVigilanteManager(t.TempDir())

	// Missing dataset: the fake zfs exits 1. This must be an error, never
	// a silent empty list — the page must show "list unavailable", not
	// "no snapshots".
	if _, err := vm.ListIncidentSnapshots("tank", "no-such-dataset"); err == nil {
		t.Fatalf("expected an error for a missing dataset, got a silent result")
	}
	if _, err := vm.ListIncidentSnapshots("bad pool!", "vigilante-evidence"); err == nil {
		t.Fatalf("expected an error for an invalid pool name")
	}
}

func TestListIncidentSnapshotsMissingZfsBinaryIsAnError(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	vm := NewVigilanteManager(t.TempDir())

	if _, err := vm.ListIncidentSnapshots("tank", "vigilante-evidence"); err == nil {
		t.Fatalf("expected an error when zfs is not installed, got a silent result")
	}
}

func TestParseIncidentSnapshotList(t *testing.T) {
	out := "tank/vigilante-evidence@incident-INC-1\t12345678901234567890\t1762900000\t4096\t1048576\n" +
		"tank/vigilante-evidence@nightly-20261101\t999\t1762800000\t8192\t2097152\n" +
		"tank/vigilante-evidence/child@incident-INC-9\t555\t1762900000\t1\t2\n" +
		"\n"
	snaps, err := parseIncidentSnapshotList(out, "tank/vigilante-evidence")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(snaps) != 1 || snaps[0].IncidentID != "INC-1" {
		t.Fatalf("expected only INC-1, got %+v", snaps)
	}

	for _, bad := range []string{
		"tank/vigilante-evidence@incident-INC-1\t123\t1762900000\t4096\n",            // too few fields
		"tank/vigilante-evidence@incident-INC-1\t123\tnot-an-epoch\t4096\t1048576\n", // bad creation
		"tank/vigilante-evidence@incident-INC-1\t123\t1762900000\t4096\tnope\n",      // bad referenced
		"tank/vigilante-evidence@incident-\t123\t1762900000\t4096\t1048576\n",        // empty incident id
	} {
		if _, err := parseIncidentSnapshotList(bad, "tank/vigilante-evidence"); err == nil {
			t.Fatalf("expected a parse error for %q", bad)
		}
	}
}

func TestVerifyIncidentSnapshotReadonlyVerifies(t *testing.T) {
	vigilanteFakeZfs(t, "on")
	vm := NewVigilanteManager(t.TempDir())

	ver, err := vm.VerifyIncidentSnapshot("tank/vigilante-evidence@incident-INC-1")
	if err != nil {
		t.Fatalf("VerifyIncidentSnapshot failed: %v", err)
	}
	if !ver.Verified || !ver.Readonly {
		t.Fatalf("expected verified+readonly, got %+v", ver)
	}
	if ver.Name != "tank/vigilante-evidence@incident-INC-1" || ver.Guid != "12345678901234567890" {
		t.Fatalf("unexpected verification identity: %+v", ver)
	}
	if ver.Creation != 1762900000 || ver.UsedBytes != 4096 || ver.ReferencedBytes != 1048576 {
		t.Fatalf("unexpected verification numbers: %+v", ver)
	}
	if ver.Reason != "" {
		t.Fatalf("verified snapshot must carry no reason, got %q", ver.Reason)
	}
	// The hash is SHA-256 over name|guid|creation|used|referenced.
	identity := "tank/vigilante-evidence@incident-INC-1|12345678901234567890|1762900000|4096|1048576"
	sum := sha256.Sum256([]byte(identity))
	if want := hex.EncodeToString(sum[:]); ver.Hash != want {
		t.Fatalf("hash = %q, want SHA-256 of %q = %q", ver.Hash, identity, want)
	}
	if len(ver.Hash) != 64 {
		t.Fatalf("hash must be 64 hex chars, got %q", ver.Hash)
	}
	// A second verification of the same snapshot must hash identically.
	again, err := vm.VerifyIncidentSnapshot("tank/vigilante-evidence@incident-INC-1")
	if err != nil {
		t.Fatalf("second VerifyIncidentSnapshot failed: %v", err)
	}
	if again.Hash != ver.Hash {
		t.Fatalf("hash must be stable across runs: %q vs %q", ver.Hash, again.Hash)
	}
}

func TestVerifyIncidentSnapshotHashChangesWithGuid(t *testing.T) {
	a := IncidentSnapshotInfo{Name: "tank/vigilante-evidence@incident-INC-1", Guid: "111", Creation: 1762900000, UsedBytes: 4096, ReferencedBytes: 1048576}
	b := a
	b.Guid = "222"
	if incidentSnapshotHash(a) == incidentSnapshotHash(b) {
		t.Fatalf("hash must change when the guid changes (destroyed-and-recreated snapshot)")
	}
	if got := incidentSnapshotHash(a); got != fmt.Sprintf("%x", sha256.Sum256([]byte("tank/vigilante-evidence@incident-INC-1|111|1762900000|4096|1048576"))) {
		t.Fatalf("unexpected hash %q", got)
	}
}

func TestVerifyIncidentSnapshotWritableFailsVerification(t *testing.T) {
	vigilanteFakeZfs(t, "off")
	vm := NewVigilanteManager(t.TempDir())

	ver, err := vm.VerifyIncidentSnapshot("tank/vigilante-evidence@incident-INC-1")
	if err != nil {
		t.Fatalf("a present-but-writable snapshot is a failed verification, not an error: %v", err)
	}
	if ver.Verified || ver.Readonly {
		t.Fatalf("writable snapshot must verify false, got %+v", ver)
	}
	if ver.Reason == "" || !strings.Contains(ver.Reason, "not read-only") {
		t.Fatalf("failed verification must carry a reason, got %+v", ver)
	}
	if ver.Hash == "" {
		t.Fatalf("failed verification must still carry the identity hash, got %+v", ver)
	}
}

func TestVerifyIncidentSnapshotNotFoundAndInvalid(t *testing.T) {
	vigilanteFakeZfs(t, "on")
	vm := NewVigilanteManager(t.TempDir())

	if _, err := vm.VerifyIncidentSnapshot("tank/vigilante-evidence@incident-NOPE"); err == nil {
		t.Fatalf("expected an error for a missing snapshot")
	} else if !strings.Contains(err.Error(), "snapshot not found") {
		t.Fatalf("missing snapshot error must say so, got %v", err)
	}
	for _, bad := range []string{
		"no-at-sign",
		"tank/vigilante-evidence@nightly-20261101",
		"tank/vigilante-evidence@incident-",
		"bad pool!/vigilante-evidence@incident-INC-1",
		"tank/vigilante-evidence@incident-INC-1@extra",
	} {
		if _, err := vm.VerifyIncidentSnapshot(bad); err == nil {
			t.Fatalf("expected an error for invalid snapshot name %q", bad)
		}
	}
}
