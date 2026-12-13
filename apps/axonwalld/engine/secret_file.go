package engine

import "os"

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
	if _, err := os.Stat(path); err == nil {
		_ = os.Chmod(path, perm)
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}
