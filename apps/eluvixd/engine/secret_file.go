package engine

import (
	"os"
	"syscall"
)

// writeSecretFile writes a secret-bearing file and guarantees the
// resulting mode is exactly perm.
//
// os.WriteFile's perm applies only when the file is created; when the
// file already exists (compiler-emitted config the daemon mediates,
// a credential file being rotated, a config being re-applied) the
// existing mode survives untouched. That is how named.conf, written
// 0644 by the console compiler, kept 0644 after the daemon injected
// the TSIG secret into it — world-readable key material.
//
// An existing file is tightened to perm BEFORE the new content lands,
// so the secret never sits in a file with a looser mode, and chmodded
// again after the write so a create under a restrictive umask still
// ends at exactly perm. The inode, owner, and group are preserved
// (unlike temp+rename), so group-readable arrangements (bind reading
// named.conf via its group) keep working.
func writeSecretFile(path string, data []byte, perm os.FileMode) error {
	// Hunt S3-13: never follow a symlink to write a secret, and
	// never ignore a chmod failure. A pre-planted symlink at the
	// secret path previously redirected the write (and the
	// chmod-before-write error was discarded, so the secret could
	// land in a world-readable file).
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return &os.PathError{Op: "writeSecretFile", Path: path, Err: syscall.ELOOP}
		}
		if !fi.Mode().IsRegular() {
			return &os.PathError{Op: "writeSecretFile", Path: path, Err: syscall.EINVAL}
		}
		f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		// Tighten BEFORE the new content lands, and propagate
		// failure instead of writing into a loose-mode file.
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	// Create mode is umask-filtered; force exact perm before write.
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
