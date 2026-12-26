package engine

import (
	"os"
	"runtime"
	"strings"
	"time"
)

type vaultWriteJob struct {
	file   *os.File
	offset int64
	data   []byte
	tier   string
	done   chan error
}

// startQoSWorker pins a single background goroutine to an OS thread at IOPRIO_CLASS_IDLE
// so packet forwarding, conntrack, and VRRP heartbeats always preempt vault disk writes.
func (e *EdgeVaultEngine) startQoSWorker() {
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		setIdleIOPriority()
		for {
			select {
			case <-e.stopCh:
				return
			case job := <-e.writeQ:
				job.done <- e.executePacedWrite(job)
			}
		}
	}()
}

func (e *EdgeVaultEngine) executePacedWrite(job vaultWriteJob) error {
	const sliceSize = 256 * 1024
	off := job.offset
	rem := job.data
	for len(rem) > 0 {
		chunk := rem
		if len(chunk) > sliceSize {
			chunk = rem[:sliceSize]
		}
		rateMBps := e.activeRateLimitMBps()
		if rateMBps > 0 && job.tier != VaultTierHAWitness {
			// Simple deterministic pacing per slice; zero allocation.
			bytesPerSec := int64(rateMBps) * 1024 * 1024
			sleepDur := time.Duration((int64(len(chunk)) * int64(time.Second)) / bytesPerSec)
			if sleepDur > 0 && sleepDur <= 2*time.Second {
				time.Sleep(sleepDur)
			}
		}
		if _, err := job.file.WriteAt(chunk, off); err != nil {
			return err
		}
		off += int64(len(chunk))
		rem = rem[len(chunk):]
	}
	dropPageCache(job.file, job.offset, int64(len(job.data)))
	return nil
}

func (e *EdgeVaultEngine) activeRateLimitMBps() int {
	e.mu.Lock()
	pol := e.index.Policy
	e.mu.Unlock()
	if e.isVrrpMaster() {
		if pol.MasterRateLimitMBps > 0 {
			return pol.MasterRateLimitMBps
		}
		return 4
	}
	if pol.BackupRateLimitMBps > 0 {
		return pol.BackupRateLimitMBps
	}
	return 32
}

func (e *EdgeVaultEngine) isVrrpMaster() bool {
	if e.vrrpRoleFn == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(e.vrrpRoleFn()), "MASTER")
}

func (e *EdgeVaultEngine) enqueueWrite(offset int64, data []byte, tier string) error {
	if e.file == nil {
		return ErrVaultUnavailable
	}
	job := vaultWriteJob{
		file:   e.file,
		offset: offset,
		data:   data,
		tier:   tier,
		done:   make(chan error, 1),
	}
	select {
	case e.writeQ <- job:
		return <-job.done
	case <-e.stopCh:
		return ErrVaultUnavailable
	}
}
