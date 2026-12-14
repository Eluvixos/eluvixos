package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// writeAtomicNSSFile replaces /etc/passwd, /etc/group, /etc/shadow
// and the mirrored-NSS state file. The tmp file must be uniquely
// named (mkstemp-style, O_EXCL): a fixed tmp name lets a planted
// symlink redirect the daemon's write and the rename, and lets
// concurrent writers tear each other's payload.

func TestWriteAtomicNSSFileBasicAndPerm(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shadow")
	if err := os.WriteFile(target, []byte("old\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicNSSFile(target, []byte("root:*:19723:0:99999:7:::\n"), 0640); err != nil {
		t.Fatalf("writeAtomicNSSFile: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "root:*:19723:0:99999:7:::\n" {
		t.Fatalf("unexpected content %q", got)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0640 {
		t.Fatalf("perm = %o, want 0640", st.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("tmp leftovers in dir: %v", names)
	}
}

// Negative control: a symlink planted at the old fixed tmp name
// (target + ".axon_tmp") must not redirect the write. With the old
// fixed-name implementation this overwrote the victim file and then
// renamed the symlink over the target.
func TestWriteAtomicNSSFileIgnoresPlantedTmpSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "passwd")
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("old\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, []byte("do not touch\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, target+".axon_tmp"); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicNSSFile(target, []byte("new\n"), 0644); err != nil {
		t.Fatalf("writeAtomicNSSFile: %v", err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "do not touch\n" {
		t.Fatalf("victim overwritten via planted tmp symlink: %q", got)
	}
	st, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		t.Fatal("target replaced by planted symlink")
	}
	if got, _ := os.ReadFile(target); string(got) != "new\n" {
		t.Fatalf("unexpected target content %q", got)
	}
}

func TestWriteAtomicNSSFileConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "group")
	const writers = 16
	payloads := make(map[string]bool, writers)
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		payload := fmt.Sprintf("group%d:x:%d:member\n", i, 10000+i) + strings.Repeat("x", 4096) + "\n"
		payloads[payload] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := writeAtomicNSSFile(target, []byte(payload), 0644); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent writeAtomicNSSFile: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !payloads[string(got)] {
		t.Fatalf("final content is a torn mix of writers: %q...", got[:64])
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected only the target file, found %d entries", len(entries))
	}
}

func TestWriteAtomicNSSFileMissingDirErrors(t *testing.T) {
	target := filepath.Join(t.TempDir(), "no-such-dir", "passwd")
	if err := writeAtomicNSSFile(target, []byte("x\n"), 0644); err == nil {
		t.Fatal("expected error for target in missing directory")
	}
}
