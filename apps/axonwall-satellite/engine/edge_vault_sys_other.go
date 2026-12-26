//go:build !linux || (!amd64 && !arm64)

package engine

import "os"

func setIdleIOPriority() {}

func dropPageCache(_ *os.File, _, _ int64) {}

func detectBlockDeviceSize(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}
