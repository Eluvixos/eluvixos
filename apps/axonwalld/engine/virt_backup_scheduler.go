package engine

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// VirtBackupSchedulesPath stores scheduled VM/CT backup jobs with GFS pruning.
// Package variable so unit tests can redirect into a temporary directory.
var VirtBackupSchedulesPath = "/var/lib/axonwall/virt-backup-schedules.json"

type VirtBackupSchedule struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	TargetType    string `json:"targetType"` // "vm", "lxc", "all"
	TargetIDs     []int  `json:"targetIds"`
	Pool          string `json:"pool"`
	DestType      string `json:"destType"` // "local", "s3", "nfs"
	IntervalHours int    `json:"intervalHours"`
	KeepLast      int    `json:"keepLast"`
	LastRunUnix   int64  `json:"lastRunUnix,omitempty"`
	LastStatus    string `json:"lastStatus,omitempty"`
	LastError     string `json:"lastError,omitempty"`
}

var (
	virtSchedRunBackup = func(m *VirtManager, targetType string, targetID int, pool, destType, user string) (string, error) {
		return m.RunBackup(targetType, targetID, pool, destType, user)
	}
	virtSchedPruneBackups = func(m *VirtManager, pool string, keepLast int) ([]string, error) {
		return m.PruneBackupsGFS(pool, keepLast)
	}
)

func (m *VirtManager) loadBackupSchedules() {
	if VirtBackupSchedulesPath == "" {
		return
	}
	raw, err := os.ReadFile(VirtBackupSchedulesPath)
	if err != nil {
		return
	}
	var list []VirtBackupSchedule
	if err := json.Unmarshal(raw, &list); err != nil {
		slog.Warn("Failed to parse virt backup schedules file", "path", VirtBackupSchedulesPath, "error", err)
		return
	}
	m.backupSchedMu.Lock()
	defer m.backupSchedMu.Unlock()
	if m.backupSchedules == nil {
		m.backupSchedules = make(map[string]VirtBackupSchedule)
	}
	for _, s := range list {
		if s.ID != "" {
			m.backupSchedules[s.ID] = s
		}
	}
}

func (m *VirtManager) saveBackupSchedulesLocked() error {
	if VirtBackupSchedulesPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(VirtBackupSchedulesPath), 0755); err != nil {
		return err
	}
	list := make([]VirtBackupSchedule, 0, len(m.backupSchedules))
	for _, s := range m.backupSchedules {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomicWithMode(VirtBackupSchedulesPath, data, 0600)
}

func writeFileAtomicWithMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-sched-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Chmod(mode)
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (m *VirtManager) ListBackupSchedules() []VirtBackupSchedule {
	m.backupSchedMu.Lock()
	defer m.backupSchedMu.Unlock()
	out := make([]VirtBackupSchedule, 0, len(m.backupSchedules))
	for _, s := range m.backupSchedules {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *VirtManager) UpsertBackupSchedule(s VirtBackupSchedule) (VirtBackupSchedule, error) {
	s.ID = strings.TrimSpace(s.ID)
	if s.ID == "" {
		s.ID = fmt.Sprintf("sched-%d", time.Now().UnixNano())
	}
	if strings.ContainsAny(s.ID, "/\\\r\n\x00") || strings.Contains(s.ID, "..") {
		return VirtBackupSchedule{}, fmt.Errorf("invalid schedule id %q", s.ID)
	}
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		s.Name = s.ID
	}
	s.TargetType = strings.ToLower(strings.TrimSpace(s.TargetType))
	if s.TargetType == "" {
		s.TargetType = "all"
	}
	if s.TargetType != "vm" && s.TargetType != "lxc" && s.TargetType != "all" {
		return VirtBackupSchedule{}, fmt.Errorf("invalid targetType %q: must be vm, lxc, or all", s.TargetType)
	}
	if s.Pool == "" {
		s.Pool = m.getDefaultPool()
	}
	if !validZfsPoolName(s.Pool) {
		return VirtBackupSchedule{}, fmt.Errorf("invalid ZFS pool %q", s.Pool)
	}
	if s.DestType == "" {
		s.DestType = "local"
	}
	if s.DestType != "local" && s.DestType != "s3" && s.DestType != "nfs" {
		return VirtBackupSchedule{}, fmt.Errorf("invalid destType %q: must be local, s3, or nfs", s.DestType)
	}
	if s.IntervalHours <= 0 {
		s.IntervalHours = 24
	}
	if s.KeepLast <= 0 {
		s.KeepLast = 7
	}

	m.backupSchedMu.Lock()
	defer m.backupSchedMu.Unlock()
	if m.backupSchedules == nil {
		m.backupSchedules = make(map[string]VirtBackupSchedule)
	}
	if prev, ok := m.backupSchedules[s.ID]; ok {
		if s.LastRunUnix == 0 {
			s.LastRunUnix = prev.LastRunUnix
		}
		if s.LastStatus == "" {
			s.LastStatus = prev.LastStatus
		}
	}
	m.backupSchedules[s.ID] = s
	if err := m.saveBackupSchedulesLocked(); err != nil {
		return VirtBackupSchedule{}, err
	}
	return s, nil
}

func (m *VirtManager) DeleteBackupSchedule(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("schedule id required")
	}
	m.backupSchedMu.Lock()
	defer m.backupSchedMu.Unlock()
	if _, ok := m.backupSchedules[id]; !ok {
		return fmt.Errorf("schedule %q not found", id)
	}
	delete(m.backupSchedules, id)
	return m.saveBackupSchedulesLocked()
}

func (m *VirtManager) StartBackupScheduler(tickInterval time.Duration) {
	if tickInterval <= 0 {
		tickInterval = 60 * time.Second
	}
	m.backupSchedMu.Lock()
	if m.backupSchedStop != nil {
		m.backupSchedMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	m.backupSchedStop = stopCh
	m.backupSchedDone = doneCh
	m.backupSchedMu.Unlock()

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				m.runDueBackupSchedulesOnce(now)
			}
		}
	}()
	slog.Info("Started scheduled VM/CT backup scheduler", "tickInterval", tickInterval.String())
}

func (m *VirtManager) StopBackupScheduler() {
	m.backupSchedMu.Lock()
	stopCh := m.backupSchedStop
	doneCh := m.backupSchedDone
	m.backupSchedStop = nil
	m.backupSchedDone = nil
	m.backupSchedMu.Unlock()

	if stopCh != nil {
		close(stopCh)
		if doneCh != nil {
			<-doneCh
		}
	}
}

func (m *VirtManager) resolveScheduleTargets(sched VirtBackupSchedule) []struct {
	kind string
	id   int
} {
	type item struct {
		kind string
		id   int
	}
	var out []item
	m.mu.RLock()
	defer m.mu.RUnlock()

	idFilter := make(map[int]bool, len(sched.TargetIDs))
	for _, id := range sched.TargetIDs {
		idFilter[id] = true
	}

	if sched.TargetType == "vm" || sched.TargetType == "all" {
		for vmid, spec := range m.vmSpecs {
			if spec.IsTemplate {
				continue
			}
			if len(idFilter) == 0 || idFilter[vmid] {
				out = append(out, item{kind: "vm", id: vmid})
			}
		}
	}
	if sched.TargetType == "lxc" || sched.TargetType == "all" {
		for ctid := range m.ctSpecs {
			if len(idFilter) == 0 || idFilter[ctid] {
				out = append(out, item{kind: "lxc", id: ctid})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].kind != out[j].kind {
			return out[i].kind < out[j].kind
		}
		return out[i].id < out[j].id
	})
	res := make([]struct {
		kind string
		id   int
	}, len(out))
	for i, it := range out {
		res[i].kind = it.kind
		res[i].id = it.id
	}
	return res
}

func (m *VirtManager) runDueBackupSchedulesOnce(now time.Time) []string {
	m.backupSchedMu.Lock()
	var due []VirtBackupSchedule
	for _, s := range m.backupSchedules {
		if !s.Enabled {
			continue
		}
		intervalSec := int64(s.IntervalHours) * 3600
		if intervalSec <= 0 {
			intervalSec = 24 * 3600
		}
		if s.LastRunUnix == 0 || (now.Unix()-s.LastRunUnix) >= intervalSec {
			due = append(due, s)
		}
	}
	m.backupSchedMu.Unlock()

	var executed []string
	for _, s := range due {
		targets := m.resolveScheduleTargets(s)
		var errs []string
		for _, tgt := range targets {
			if _, err := virtSchedRunBackup(m, tgt.kind, tgt.id, s.Pool, s.DestType, "backup-scheduler@axonwall"); err != nil {
				errs = append(errs, fmt.Sprintf("%s-%d: %v", tgt.kind, tgt.id, err))
				slog.Error("Scheduled backup failed", "schedule", s.ID, "targetType", tgt.kind, "targetId", tgt.id, "error", err)
			}
		}
		lastErr := strings.Join(errs, "; ")
		if s.KeepLast > 0 {
			if _, err := virtSchedPruneBackups(m, s.Pool, s.KeepLast); err != nil {
				slog.Warn("Scheduled backup GFS prune warning", "schedule", s.ID, "pool", s.Pool, "error", err)
			}
		}
		m.backupSchedMu.Lock()
		if cur, ok := m.backupSchedules[s.ID]; ok {
			cur.LastRunUnix = now.Unix()
			cur.LastError = lastErr
			if lastErr != "" {
				cur.LastStatus = "error"
			} else if len(targets) == 0 {
				cur.LastStatus = "idle"
			} else {
				cur.LastStatus = "ok"
			}
			m.backupSchedules[s.ID] = cur
			_ = m.saveBackupSchedulesLocked()
		}
		m.backupSchedMu.Unlock()
		executed = append(executed, s.ID)
	}
	return executed
}
