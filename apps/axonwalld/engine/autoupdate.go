//go:build linux

package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Automatic updates (Josh, 2026-12-21): every Axonwall detects and
// picks up a new release within 24 hours, by default. The daemon
// checks the configured release channel on a jittered schedule
// (default every 4h + up to 1h deterministic per-host jitter, first
// check 5-65min after start), stages the update into the standby
// slot / new Boot Environment via the existing signed updater, and
// then warmboots via kexec — but only where reboot policy allows.
//
// Reboot policy applies to warmboots exactly as to cold reboots:
// old DL380 "wizard" hosts can stick at an F1-to-boot screen, so
// they are stage-only unless an operator explicitly overrides
// rebootRequiresOnSite=false. kexec avoids BIOS POST but is still
// a reboot of a production firewall, so it is never exempt.
//
// Rollback is the existing watchdog contract: staging arms
// bootcount/bootlimit=3 with the previous slot/BE as fallback, the
// kexec path bumps bootcount before loading, and the health quorum
// must pass on the new version before it is confirmed. A version
// that fails to stage 3 times is not retried until a newer release
// (or an operator toggles the setting, which resets failure state).

const (
	AutoUpdatePolicyStageOnly         = "stage-only"
	AutoUpdatePolicyAutoReboot        = "auto-reboot"
	AutoUpdatePolicyMaintenanceWindow = "maintenance-window"

	autoUpdateDefaultIntervalHours = 4
	autoUpdateMaxIntervalHours     = 12 // +1h jitter stays well under 24h
	autoUpdateMaxFailuresPerVer    = 3
	autoUpdateReleasesURL          = "https://api.github.com/repos/axonwall/axonwall/releases?per_page=20"
)

// AutoUpdateConfig is persisted at /etc/axonwall/auto-update.json.
// A missing file means defaults: enabled, auto-reboot policy (with
// the on-site hardware gate below), 4h checks.
type AutoUpdateConfig struct {
	Enabled              *bool  `json:"enabled,omitempty"`
	RebootPolicy         string `json:"rebootPolicy,omitempty"`
	CheckIntervalHours   int    `json:"checkIntervalHours,omitempty"`
	MaintenanceStart     string `json:"maintenanceWindowStart,omitempty"` // "HH:MM" local
	MaintenanceEnd       string `json:"maintenanceWindowEnd,omitempty"`   // "HH:MM" local
	RebootRequiresOnSite *bool  `json:"rebootRequiresOnSite,omitempty"`
	// AllowUnsignedKexec permits warmboot when the running kernel
	// does not enforce signed kexec images. Default false: auto
	// warmboot requires CONFIG_KEXEC_SIG_FORCE or lockdown.
	AllowUnsignedKexec bool `json:"allowUnsignedKexec,omitempty"`
	// ColdRebootFallback permits a cold reboot when kexec staging
	// fails on a policy-allowed host. Default true; the staged
	// slot/BE fallback is armed either way.
	ColdRebootFallback *bool `json:"coldRebootFallback,omitempty"`
}

func (c AutoUpdateConfig) resolvedEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

func (c AutoUpdateConfig) resolvedPolicy() string {
	switch c.RebootPolicy {
	case AutoUpdatePolicyStageOnly, AutoUpdatePolicyMaintenanceWindow:
		return c.RebootPolicy
	default:
		return AutoUpdatePolicyAutoReboot
	}
}

func (c AutoUpdateConfig) resolvedInterval() time.Duration {
	h := c.CheckIntervalHours
	if h <= 0 {
		h = autoUpdateDefaultIntervalHours
	}
	if h > autoUpdateMaxIntervalHours {
		h = autoUpdateMaxIntervalHours
	}
	return time.Duration(h) * time.Hour
}

func (c AutoUpdateConfig) resolvedColdFallback() bool {
	return c.ColdRebootFallback == nil || *c.ColdRebootFallback
}

func validateAutoUpdateConfig(c AutoUpdateConfig) error {
	switch c.RebootPolicy {
	case "", AutoUpdatePolicyStageOnly, AutoUpdatePolicyAutoReboot, AutoUpdatePolicyMaintenanceWindow:
	default:
		return fmt.Errorf("invalid rebootPolicy %q (must be stage-only, auto-reboot, or maintenance-window)", c.RebootPolicy)
	}
	if c.CheckIntervalHours < 0 || c.CheckIntervalHours > autoUpdateMaxIntervalHours {
		return fmt.Errorf("checkIntervalHours must be 1-%d so releases are picked up within 24h", autoUpdateMaxIntervalHours)
	}
	if c.resolvedPolicy() == AutoUpdatePolicyMaintenanceWindow {
		if _, err := parseHHMM(c.MaintenanceStart); err != nil {
			return fmt.Errorf("maintenanceWindowStart: %w", err)
		}
		if _, err := parseHHMM(c.MaintenanceEnd); err != nil {
			return fmt.Errorf("maintenanceWindowEnd: %w", err)
		}
	}
	return nil
}

func parseHHMM(s string) (int, error) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("must be HH:MM, got %q", s)
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("must be HH:MM, got %q", s)
	}
	return h*60 + m, nil
}

// inMaintenanceWindow reports whether now (local) is inside
// [start,end), handling windows that wrap past midnight.
func inMaintenanceWindow(now time.Time, start, end string) bool {
	s, err1 := parseHHMM(start)
	e, err2 := parseHHMM(end)
	if err1 != nil || err2 != nil || s == e {
		return false
	}
	cur := now.Hour()*60 + now.Minute()
	if s < e {
		return cur >= s && cur < e
	}
	return cur >= s || cur < e
}

// rebootRequiresOnSiteHardware identifies hosts that must never be
// auto-rebooted (warm or cold) without an operator on site: HP
// ProLiant DL380 G6/G7-era wizards that can stick at F1-to-boot.
func rebootRequiresOnSiteHardware(productName string) bool {
	p := strings.ToLower(productName)
	return strings.Contains(p, "dl380") || strings.Contains(p, "proliant dl")
}

type AutoUpdateState struct {
	LastCheckAt      string `json:"lastCheckAt,omitempty"`
	LastResult       string `json:"lastResult,omitempty"`
	LatestSeen       string `json:"latestSeen,omitempty"`
	StagedVersion    string `json:"stagedVersion,omitempty"`
	PendingReboot    bool   `json:"pendingReboot,omitempty"`
	FailedVersion    string `json:"failedVersion,omitempty"`
	FailureCount     int    `json:"failureCount,omitempty"`
	ConfirmedVersion string `json:"confirmedVersion,omitempty"`
}

type AutoUpdateStatus struct {
	Config            AutoUpdateConfig `json:"config"`
	Enabled           bool             `json:"enabled"`
	RebootPolicy      string           `json:"rebootPolicy"`
	RequiresOnSite    bool             `json:"rebootRequiresOnSite"`
	Channel           string           `json:"channel,omitempty"`
	CurrentVersion    string           `json:"currentVersion"`
	State             AutoUpdateState  `json:"state"`
	NextCheckInSecond int64            `json:"nextCheckInSeconds,omitempty"`
}

type autoUpdateAuditEntry struct {
	At      string `json:"at"`
	Event   string `json:"event"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// AutoUpdater is the scheduler/policy layer over WatchdogEngine
// staging + KexecManager warmboot. All side effects are injectable
// for tests.
type AutoUpdater struct {
	watchdog *WatchdogEngine
	kexec    *KexecManager

	configPath string
	statePath  string
	auditPath  string

	fetchLatest  func(channel string) (string, error)
	applyUpdate  func(slot, version string) (string, error)
	stageKexec   func(slot string) (*KexecStageResult, error)
	kexecStatus  func() KexecStatus
	runPower     func(args ...string) error
	healthOK     func() bool
	now          func() time.Time
	hostname     func() string
	productName  func() string
	standbySlot  func() string
	installedVer func() string

	mu       sync.Mutex
	stopChan chan struct{}
	nextIn   time.Duration
}

func NewAutoUpdater(watchdog *WatchdogEngine, kexec *KexecManager) *AutoUpdater {
	au := &AutoUpdater{
		watchdog:   watchdog,
		kexec:      kexec,
		configPath: "/etc/axonwall/auto-update.json",
		statePath:  "/var/lib/axonwall/auto-update-state.json",
		auditPath:  "/var/lib/axonwall/auto-update-audit.jsonl",
		stopChan:   make(chan struct{}),
		now:        time.Now,
		hostname: func() string {
			h, _ := os.Hostname()
			return h
		},
		productName: func() string {
			raw, _ := os.ReadFile("/sys/class/dmi/id/product_name")
			return strings.TrimSpace(string(raw))
		},
	}
	au.fetchLatest = au.fetchLatestFromGitHub
	au.applyUpdate = watchdog.ApplyFirmwareUpdate
	if kexec != nil {
		au.stageKexec = kexec.StageForReboot
		au.kexecStatus = kexec.InspectStatus
	}
	au.runPower = func(args ...string) error {
		return exec.Command("systemctl", args...).Run()
	}
	au.healthOK = func() bool {
		return watchdog.RunVerification().HealthVerified
	}
	au.standbySlot = func() string {
		st := watchdog.GetStatus()
		if st.InactiveSlot == "A" || st.InactiveSlot == "B" {
			return st.InactiveSlot
		}
		if st.ActiveSlot == "A" {
			return "B"
		}
		return "A"
	}
	au.installedVer = watchdog.getInstalledVersion
	return au
}

func (au *AutoUpdater) loadConfig() (AutoUpdateConfig, error) {
	raw, err := os.ReadFile(au.configPath)
	if os.IsNotExist(err) {
		return AutoUpdateConfig{}, nil // defaults: enabled
	}
	if err != nil {
		return AutoUpdateConfig{}, err
	}
	var cfg AutoUpdateConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return AutoUpdateConfig{}, fmt.Errorf("parse %s: %w", au.configPath, err)
	}
	if err := validateAutoUpdateConfig(cfg); err != nil {
		return AutoUpdateConfig{}, err
	}
	return cfg, nil
}

// SetConfig validates and persists config atomically; changing the
// setting resets per-version failure state so an operator toggle
// re-arms a version that exhausted its retries.
func (au *AutoUpdater) SetConfig(cfg AutoUpdateConfig) (AutoUpdateStatus, error) {
	if err := validateAutoUpdateConfig(cfg); err != nil {
		return AutoUpdateStatus{}, err
	}
	au.mu.Lock()
	defer au.mu.Unlock()
	if err := writeJSONAtomic(au.configPath, cfg, 0644); err != nil {
		return AutoUpdateStatus{}, err
	}
	st := au.loadStateLocked()
	st.FailedVersion = ""
	st.FailureCount = 0
	_ = au.saveStateLocked(st)
	au.auditLocked("config", "", fmt.Sprintf("enabled=%v policy=%s", cfg.resolvedEnabled(), cfg.resolvedPolicy()))
	return au.statusLocked(cfg, st), nil
}

func (au *AutoUpdater) requiresOnSite(cfg AutoUpdateConfig) bool {
	if cfg.RebootRequiresOnSite != nil {
		return *cfg.RebootRequiresOnSite
	}
	return rebootRequiresOnSiteHardware(au.productName())
}

func (au *AutoUpdater) Status() AutoUpdateStatus {
	au.mu.Lock()
	defer au.mu.Unlock()
	cfg, err := au.loadConfig()
	st := au.loadStateLocked()
	status := au.statusLocked(cfg, st)
	if err != nil {
		status.State.LastResult = "config error: " + err.Error()
	}
	return status
}

func (au *AutoUpdater) statusLocked(cfg AutoUpdateConfig, st AutoUpdateState) AutoUpdateStatus {
	ch, _ := au.watchdog.GetReleaseChannel()
	return AutoUpdateStatus{
		Config:            cfg,
		Enabled:           cfg.resolvedEnabled(),
		RebootPolicy:      cfg.resolvedPolicy(),
		RequiresOnSite:    au.requiresOnSite(cfg),
		Channel:           ch,
		CurrentVersion:    au.installedVer(),
		State:             st,
		NextCheckInSecond: int64(au.nextIn.Seconds()),
	}
}

func (au *AutoUpdater) loadStateLocked() AutoUpdateState {
	var st AutoUpdateState
	if raw, err := os.ReadFile(au.statePath); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

func (au *AutoUpdater) saveStateLocked(st AutoUpdateState) error {
	return writeJSONAtomic(au.statePath, st, 0644)
}

func writeJSONAtomic(path string, v any, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (au *AutoUpdater) auditLocked(event, version, detail string) {
	entry := autoUpdateAuditEntry{
		At:      au.now().UTC().Format(time.RFC3339),
		Event:   event,
		Version: version,
		Detail:  detail,
	}
	log.Printf("[AutoUpdate] %s %s %s", event, version, detail)
	if err := os.MkdirAll(filepath.Dir(au.auditPath), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(au.auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	line, _ := json.Marshal(entry)
	_, _ = f.Write(append(line, '\n'))
}

// jitterForHost is deterministic per hostname so a fleet spreads
// across the jitter window instead of stampeding GitHub, while a
// given host keeps a stable offset.
func jitterForHost(hostname string, window time.Duration) time.Duration {
	if window <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(hostname))
	n := binary.BigEndian.Uint64(sum[:8])
	return time.Duration(n % uint64(window))
}

// Start runs the scheduler: first check after 5min + host jitter
// (<=65min), then every interval + up to 1h jitter. Worst case a
// release is detected interval+1h after publication (<24h by the
// interval cap).
func (au *AutoUpdater) Start() {
	go func() {
		delay := 5*time.Minute + jitterForHost(au.hostname(), time.Hour)
		for {
			au.mu.Lock()
			au.nextIn = delay
			au.mu.Unlock()
			select {
			case <-au.stopChan:
				return
			case <-time.After(delay):
			}
			_, _ = au.CheckOnce()
			cfg, _ := au.loadConfig()
			delay = cfg.resolvedInterval() + jitterForHost(au.hostname(), time.Hour)
		}
	}()
}

func (au *AutoUpdater) Stop() {
	select {
	case <-au.stopChan:
	default:
		close(au.stopChan)
	}
}

var autoUpdateVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

func compareAutoUpdateSemver(a, b string) int {
	parse := func(v string) ([3]int, string) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		core, pre, _ := strings.Cut(v, "-")
		var nums [3]int
		for i, p := range strings.Split(core, ".") {
			if i < 3 {
				nums[i], _ = strconv.Atoi(p)
			}
		}
		return nums, pre
	}
	na, pa := parse(a)
	nb, pb := parse(b)
	for i := 0; i < 3; i++ {
		if na[i] != nb[i] {
			if na[i] > nb[i] {
				return 1
			}
			return -1
		}
	}
	// A release outranks its prereleases.
	if pa == pb {
		return 0
	}
	if pa == "" {
		return 1
	}
	if pb == "" {
		return -1
	}
	return strings.Compare(pa, pb)
}

func channelMatchesRelease(channel, tag string, prerelease bool) bool {
	switch channel {
	case "stable":
		return !prerelease && !regexp.MustCompile(`(?i)-(rc|beta|nightly)`).MatchString(tag)
	case "beta":
		return prerelease || regexp.MustCompile(`(?i)-(rc|beta)`).MatchString(tag)
	case "nightly":
		return regexp.MustCompile(`(?i)nightly`).MatchString(tag)
	}
	return false
}

func (au *AutoUpdater) fetchLatestFromGitHub(channel string) (string, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, autoUpdateReleasesURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Axonwall-AutoUpdater/"+au.installedVer())
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub releases API: %s", resp.Status)
	}
	var releases []struct {
		TagName    string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return "", err
	}
	var versions []string
	for _, r := range releases {
		tag := strings.TrimSpace(r.TagName)
		if r.Draft || !channelMatchesRelease(channel, tag, r.Prerelease) {
			continue
		}
		v := strings.TrimPrefix(tag, "v")
		if autoUpdateVersionRe.MatchString(v) {
			versions = append(versions, v)
		}
	}
	if len(versions) == 0 {
		return "", fmt.Errorf("no %s releases found", channel)
	}
	sort.Slice(versions, func(i, j int) bool {
		return compareAutoUpdateSemver(versions[i], versions[j]) > 0
	})
	return versions[0], nil
}

// rebootAllowed decides whether a staged update may warmboot now.
// Policy applies identically to kexec warmboots and cold reboots.
func (au *AutoUpdater) rebootAllowed(cfg AutoUpdateConfig) (bool, string) {
	if au.requiresOnSite(cfg) {
		return false, "host requires operator on site for reboot (wizard/F1-boot risk); staged only"
	}
	switch cfg.resolvedPolicy() {
	case AutoUpdatePolicyStageOnly:
		return false, "reboot policy is stage-only"
	case AutoUpdatePolicyMaintenanceWindow:
		if !inMaintenanceWindow(au.now(), cfg.MaintenanceStart, cfg.MaintenanceEnd) {
			return false, fmt.Sprintf("outside maintenance window %s-%s", cfg.MaintenanceStart, cfg.MaintenanceEnd)
		}
	}
	return true, ""
}

// warmboot kexecs into the staged slot/BE. Signed-kexec posture is
// required unless explicitly waived; on kexec failure the armed
// fallback slot/BE cold-boots if policy allows cold fallback.
func (au *AutoUpdater) warmbootLocked(cfg AutoUpdateConfig, slot, version string) error {
	if au.stageKexec == nil || au.kexecStatus == nil {
		return fmt.Errorf("kexec manager unavailable")
	}
	ks := au.kexecStatus()
	if !ks.Supported {
		return fmt.Errorf("kexec_file_load not supported by running kernel")
	}
	signedPosture := ks.SignedOnly || ks.LockdownMode == "integrity" || ks.LockdownMode == "confidentiality"
	if !signedPosture && !cfg.AllowUnsignedKexec {
		return fmt.Errorf("refusing auto warmboot: kernel does not enforce signed kexec images (signedOnly=%v lockdown=%s); set allowUnsignedKexec to waive", ks.SignedOnly, ks.LockdownMode)
	}
	res, err := au.stageKexec(slot)
	if err != nil {
		if cfg.resolvedColdFallback() {
			au.auditLocked("kexec-failed-cold-fallback", version, err.Error())
			return au.runPower("--no-ask-password", "reboot")
		}
		return fmt.Errorf("kexec staging failed: %w", err)
	}
	au.auditLocked("kexec-staged", version, fmt.Sprintf("target=%s kernel=%s", res.Target, filepath.Base(res.KernelPath)))
	if err := au.runPower("--no-ask-password", "kexec"); err != nil {
		if cfg.resolvedColdFallback() {
			au.auditLocked("kexec-exec-failed-cold-fallback", version, err.Error())
			return au.runPower("--no-ask-password", "reboot")
		}
		return fmt.Errorf("systemctl kexec failed: %w", err)
	}
	return nil
}

// confirmPendingLocked runs after a warmboot/cold reboot into a
// staged version: health quorum must pass to confirm; failure is
// left to the watchdog bootcount rollback, and the version is
// marked failed so it is not immediately re-staged.
func (au *AutoUpdater) confirmPendingLocked(st *AutoUpdateState) {
	current := au.installedVer()
	if st.StagedVersion == "" || compareAutoUpdateSemver(current, st.StagedVersion) != 0 {
		return
	}
	if au.healthOK() {
		st.ConfirmedVersion = current
		st.StagedVersion = ""
		st.PendingReboot = false
		st.LastResult = "confirmed healthy on v" + current
		au.auditLocked("confirmed", current, "health quorum passed after update boot")
	} else {
		st.FailedVersion = current
		st.FailureCount = autoUpdateMaxFailuresPerVer
		st.PendingReboot = false
		st.LastResult = "health quorum failed on v" + current + "; watchdog rollback armed"
		au.auditLocked("health-failed", current, "watchdog bootcount rollback will return to fallback slot/BE")
	}
}

// CheckOnce is one scheduler tick; also callable from the API for
// an operator-triggered check. It never reboots a host policy
// forbids, and never stages over an unhealthy running system.
func (au *AutoUpdater) CheckOnce() (AutoUpdateStatus, error) {
	au.mu.Lock()
	defer au.mu.Unlock()

	cfg, err := au.loadConfig()
	st := au.loadStateLocked()
	st.LastCheckAt = au.now().UTC().Format(time.RFC3339)
	defer func() { _ = au.saveStateLocked(st) }()

	if err != nil {
		st.LastResult = "config error: " + err.Error()
		au.auditLocked("config-error", "", err.Error())
		return au.statusLocked(cfg, st), err
	}

	au.confirmPendingLocked(&st)

	if !cfg.resolvedEnabled() {
		st.LastResult = "automatic updates disabled"
		return au.statusLocked(cfg, st), nil
	}

	channel, err := au.watchdog.GetReleaseChannel()
	if err != nil {
		st.LastResult = "release channel error: " + err.Error()
		au.auditLocked("channel-error", "", err.Error())
		return au.statusLocked(cfg, st), err
	}

	latest, err := au.fetchLatest(channel)
	if err != nil {
		st.LastResult = "check failed: " + err.Error()
		au.auditLocked("check-failed", "", err.Error())
		return au.statusLocked(cfg, st), err
	}
	st.LatestSeen = latest
	current := au.installedVer()

	// Already staged and awaiting a policy-allowed reboot window:
	// retry the warmboot decision without re-staging.
	if st.PendingReboot && st.StagedVersion != "" &&
		compareAutoUpdateSemver(latest, st.StagedVersion) <= 0 {
		if ok, why := au.rebootAllowed(cfg); ok {
			au.auditLocked("warmboot", st.StagedVersion, "pending staged update, policy now allows")
			if err := au.warmbootLocked(cfg, au.standbySlot(), st.StagedVersion); err != nil {
				st.LastResult = "warmboot failed: " + err.Error()
				au.auditLocked("warmboot-failed", st.StagedVersion, err.Error())
				return au.statusLocked(cfg, st), err
			}
			st.LastResult = "warmbooting into v" + st.StagedVersion
		} else {
			st.LastResult = "v" + st.StagedVersion + " staged, reboot pending: " + why
		}
		return au.statusLocked(cfg, st), nil
	}

	if compareAutoUpdateSemver(latest, current) <= 0 {
		st.LastResult = "up to date on v" + current
		return au.statusLocked(cfg, st), nil
	}
	if st.FailedVersion == latest && st.FailureCount >= autoUpdateMaxFailuresPerVer {
		st.LastResult = fmt.Sprintf("v%s failed %d times; waiting for a newer release or operator toggle", latest, st.FailureCount)
		return au.statusLocked(cfg, st), nil
	}
	if st.StagedVersion == latest && st.PendingReboot {
		st.LastResult = "v" + latest + " already staged, reboot pending"
		return au.statusLocked(cfg, st), nil
	}

	// Health gate before staging: never update an unhealthy box.
	if !au.healthOK() {
		st.LastResult = "deferred v" + latest + ": running system health quorum not passing"
		au.auditLocked("deferred-unhealthy", latest, st.LastResult)
		return au.statusLocked(cfg, st), nil
	}

	slot := au.standbySlot()
	au.auditLocked("staging", latest, fmt.Sprintf("channel=%s slot=%s current=%s", channel, slot, current))
	msg, err := au.applyUpdate(slot, latest)
	if err != nil {
		if st.FailedVersion == latest {
			st.FailureCount++
		} else {
			st.FailedVersion = latest
			st.FailureCount = 1
		}
		st.LastResult = "staging v" + latest + " failed: " + err.Error()
		au.auditLocked("stage-failed", latest, err.Error())
		return au.statusLocked(cfg, st), err
	}
	st.StagedVersion = latest
	st.FailedVersion = ""
	st.FailureCount = 0
	au.auditLocked("staged", latest, msg)

	mode := au.watchdog.GetStatus().InstallMode
	if mode == "rolling" || mode == "btrfs" {
		// In-place update already applied; warmboot into the new
		// kernel on the same root if policy allows, else the new
		// userspace runs until the next operator reboot.
		st.PendingReboot = true
		if ok, why := au.rebootAllowed(cfg); ok {
			au.auditLocked("warmboot", latest, "in-place update applied, kexec into new kernel")
			if err := au.warmbootLocked(cfg, slot, latest); err != nil {
				st.LastResult = "v" + latest + " applied in-place; warmboot failed: " + err.Error()
				au.auditLocked("warmboot-failed", latest, err.Error())
				return au.statusLocked(cfg, st), err
			}
			st.LastResult = "warmbooting into v" + latest
		} else {
			st.LastResult = "v" + latest + " applied in-place, warmboot pending: " + why
		}
		return au.statusLocked(cfg, st), nil
	}

	st.PendingReboot = true
	if ok, why := au.rebootAllowed(cfg); ok {
		au.auditLocked("warmboot", latest, "staged slot/BE armed with fallback, kexec warmboot")
		if err := au.warmbootLocked(cfg, slot, latest); err != nil {
			st.LastResult = "v" + latest + " staged; warmboot failed: " + err.Error()
			au.auditLocked("warmboot-failed", latest, err.Error())
			return au.statusLocked(cfg, st), err
		}
		st.LastResult = "warmbooting into v" + latest
	} else {
		st.LastResult = "v" + latest + " staged, reboot pending: " + why
		au.auditLocked("reboot-pending", latest, why)
	}
	return au.statusLocked(cfg, st), nil
}
