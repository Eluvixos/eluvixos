//go:build linux && amd64

package engine

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	sysIoprioSet    = 251
	sysFadvise64    = 221
	ioprioWhoProc   = 1
	ioprioClassIdle = 3
	fadvDontNeed    = 4
	blkGetSize64    = 0x80081272
)

func setIdleIOPriority() {
	ioprio := uintptr(ioprioClassIdle<<13 | 7)
	_, _, _ = syscall.Syscall(sysIoprioSet, ioprioWhoProc, 0, ioprio)
}

func dropPageCache(f *os.File, offset, length int64) {
	if f == nil || length <= 0 {
		return
	}
	_, _, _ = syscall.Syscall6(sysFadvise64, f.Fd(), uintptr(offset), uintptr(length), fadvDontNeed, 0, 0)
}

func detectBlockDeviceSize(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st.Mode().IsRegular() {
		return st.Size(), nil
	}
	var sz uint64
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkGetSize64, uintptr(unsafe.Pointer(&sz)))
	if errno != 0 {
		return 0, errno
	}
	return int64(sz), nil
}
