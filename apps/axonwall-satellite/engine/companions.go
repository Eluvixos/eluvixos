package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const DefaultUkiManifestPath = "/etc/axonwall/uki-manifest.json"

var companionServiceIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// UkiManifestBinary records an extra static binary baked into the UKI initramfs.
type UkiManifestBinary struct {
	Name     string `json:"name"`
	DestPath string `json:"destPath"`
	SHA256   string `json:"sha256,omitempty"`
	PluginID string `json:"pluginId,omitempty"`
}

// UkiCompanionServiceSpec declares a zero-shell PID 1 companion daemon inside the UKI initramfs.
type UkiCompanionServiceSpec struct {
	ID        string            `json:"id"`
	Binary    string            `json:"binary"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Restart   string            `json:"restart,omitempty"` // "always", "on-failure", "never"
	AutoStart bool              `json:"autoStart,omitempty"`
	PluginID  string            `json:"pluginId,omitempty"`
}

// UkiEmbeddedManifest is generated at build time by build-edge-uki.sh at /etc/axonwall/uki-manifest.json.
type UkiEmbeddedManifest struct {
	SchemaVersion int                       `json:"schemaVersion"`
	SKU           string                    `json:"sku"`
	Arch          string                    `json:"arch"`
	Version       string                    `json:"version"`
	BuildName     string                    `json:"buildName,omitempty"`
	BuiltAt       string                    `json:"builtAt,omitempty"`
	Features      []string                  `json:"features,omitempty"`
	Plugins       []string                  `json:"plugins,omitempty"`
	Binaries      []UkiManifestBinary       `json:"binaries,omitempty"`
	Services      []UkiCompanionServiceSpec `json:"services,omitempty"`
}

// LoadUkiEmbeddedManifest loads /etc/axonwall/uki-manifest.json (returning nil, nil if absent).
func LoadUkiEmbeddedManifest(manifestPath string) (*UkiEmbeddedManifest, error) {
	if strings.TrimSpace(manifestPath) == "" {
		manifestPath = DefaultUkiManifestPath
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var m UkiEmbeddedManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", manifestPath, err)
	}
	return &m, nil
}

// ValidateCompanionServiceSpec enforces strict binary path containment and zero-shell rules.
func ValidateCompanionServiceSpec(spec UkiCompanionServiceSpec) error {
	if !companionServiceIDRe.MatchString(spec.ID) {
		return fmt.Errorf("invalid companion service id %q", spec.ID)
	}
	bin := strings.TrimSpace(spec.Binary)
	if !strings.HasPrefix(bin, "/") || strings.ContainsAny(bin, "\\\x00") {
		return fmt.Errorf("companion %q: binary %q must be a clean absolute path", spec.ID, spec.Binary)
	}
	cleaned := filepath.Clean(bin)
	if cleaned != bin {
		return fmt.Errorf("companion %q: binary path %q must be canonical", spec.ID, spec.Binary)
	}
	if !strings.HasPrefix(cleaned, "/usr/bin/") && !strings.HasPrefix(cleaned, "/usr/libexec/axonwall/") {
		return fmt.Errorf("companion %q: binary %q must reside under /usr/bin/ or /usr/libexec/axonwall/", spec.ID, cleaned)
	}
	base := filepath.Base(cleaned)
	switch base {
	case "sh", "bash", "ash", "dash", "zsh", "busybox":
		return fmt.Errorf("companion %q: shells (%s) are forbidden in zero-shell UKI", spec.ID, base)
	}
	switch strings.TrimSpace(spec.Restart) {
	case "", "always", "on-failure", "never":
	default:
		return fmt.Errorf("companion %q: invalid restart policy %q", spec.ID, spec.Restart)
	}
	return nil
}

type managedCompanion struct {
	spec    UkiCompanionServiceSpec
	cancel  context.CancelFunc
	done    chan struct{}
	running bool
}

// CompanionSupervisor directly execs and supervises statically-bundled binaries
// inside the zero-shell UKI initramfs without requiring /bin/sh.
type CompanionSupervisor struct {
	mu       sync.Mutex
	rootDir  string
	manifest *UkiEmbeddedManifest
	services map[string]*managedCompanion
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewCompanionSupervisor(manifest *UkiEmbeddedManifest) *CompanionSupervisor {
	ctx, cancel := context.WithCancel(context.Background())
	return &CompanionSupervisor{
		rootDir:  "/",
		manifest: manifest,
		services: make(map[string]*managedCompanion),
		ctx:      ctx,
		cancel:   cancel,
	}
}

// UkiCompanionStatus describes one manifest-declared companion daemon and its live state.
type UkiCompanionStatus struct {
	ID        string   `json:"id"`
	Binary    string   `json:"binary"`
	Args      []string `json:"args,omitempty"`
	Restart   string   `json:"restart,omitempty"`
	AutoStart bool     `json:"autoStart"`
	PluginID  string   `json:"pluginId,omitempty"`
	Running   bool     `json:"running"`
}

// Manifest returns a shallow copy of the loaded UKI embedded manifest (or nil if absent).
func (cs *CompanionSupervisor) Manifest() *UkiEmbeddedManifest {
	if cs == nil || cs.manifest == nil {
		return nil
	}
	copyMan := *cs.manifest
	return &copyMan
}

// StatusList reports every manifest-declared companion service with its live running state.
func (cs *CompanionSupervisor) StatusList() []UkiCompanionStatus {
	if cs == nil || cs.manifest == nil || len(cs.manifest.Services) == 0 {
		return []UkiCompanionStatus{}
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	out := make([]UkiCompanionStatus, 0, len(cs.manifest.Services))
	for _, svc := range cs.manifest.Services {
		running := false
		if mc, ok := cs.services[svc.ID]; ok {
			running = mc.running
		}
		restart := strings.TrimSpace(svc.Restart)
		if restart == "" {
			restart = "on-failure"
		}
		out = append(out, UkiCompanionStatus{
			ID:        svc.ID,
			Binary:    svc.Binary,
			Args:      svc.Args,
			Restart:   restart,
			AutoStart: svc.AutoStart,
			PluginID:  svc.PluginID,
			Running:   running,
		})
	}
	return out
}

// EmbeddedPlugins returns the plugin IDs declared in the loaded UKI manifest.
func (cs *CompanionSupervisor) EmbeddedPlugins() []string {
	if cs == nil || cs.manifest == nil || len(cs.manifest.Plugins) == 0 {
		return nil
	}
	out := make([]string, len(cs.manifest.Plugins))
	copy(out, cs.manifest.Plugins)
	return out
}

// RunningCount returns the number of currently alive companion subprocesses.
func (cs *CompanionSupervisor) RunningCount() int {
	if cs == nil {
		return 0
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	count := 0
	for _, mc := range cs.services {
		if mc.running {
			count++
		}
	}
	return count
}

// ApplyDesiredEnabled reconciles running companion daemons against manifest AutoStart
// flags and optional enable/disable overrides (from Cloud-Init, cmdline, or Hub sync).
func (cs *CompanionSupervisor) ApplyDesiredEnabled(enableIDs, disableIDs []string) error {
	if cs == nil || cs.manifest == nil {
		return nil
	}
	enabled := make(map[string]bool)
	disabled := make(map[string]bool)
	for _, id := range enableIDs {
		if clean := strings.TrimSpace(id); clean != "" {
			enabled[clean] = true
		}
	}
	for _, id := range disableIDs {
		if clean := strings.TrimSpace(id); clean != "" {
			disabled[clean] = true
		}
	}

	var errs []error
	want := make(map[string]UkiCompanionServiceSpec)
	for _, svc := range cs.manifest.Services {
		if disabled[svc.ID] {
			continue
		}
		if svc.AutoStart || enabled[svc.ID] {
			if err := ValidateCompanionServiceSpec(svc); err != nil {
				errs = append(errs, err)
				continue
			}
			hostBin := svc.Binary
			if cs.rootDir != "" && cs.rootDir != "/" {
				hostBin = filepath.Join(cs.rootDir, strings.TrimPrefix(svc.Binary, "/"))
			}
			info, statErr := os.Stat(hostBin)
			if statErr != nil || info.IsDir() {
				errs = append(errs, fmt.Errorf("companion %q binary %s missing: %v", svc.ID, hostBin, statErr))
				continue
			}
			svcCopy := svc
			svcCopy.Binary = hostBin
			want[svc.ID] = svcCopy
		}
	}

	cs.mu.Lock()
	// Stop services no longer desired
	var toStop []*managedCompanion
	for id, mc := range cs.services {
		if _, ok := want[id]; !ok {
			toStop = append(toStop, mc)
			delete(cs.services, id)
		}
	}
	// Start missing desired services
	for id, spec := range want {
		if _, ok := cs.services[id]; ok {
			continue
		}
		sctx, scancel := context.WithCancel(cs.ctx)
		mc := &managedCompanion{
			spec:   spec,
			cancel: scancel,
			done:   make(chan struct{}),
		}
		cs.services[id] = mc
		go cs.runLoop(sctx, mc)
	}
	cs.mu.Unlock()

	for _, mc := range toStop {
		mc.cancel()
		select {
		case <-mc.done:
		case <-time.After(3 * time.Second):
		}
	}

	return errors.Join(errs...)
}

func (cs *CompanionSupervisor) runLoop(ctx context.Context, mc *managedCompanion) {
	defer close(mc.done)
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		startedAt := time.Now()
		exitErr := cs.runOnce(ctx, mc)
		if ctx.Err() != nil {
			return
		}
		policy := strings.TrimSpace(mc.spec.Restart)
		if policy == "" {
			policy = "on-failure"
		}
		if policy == "never" || (policy == "on-failure" && exitErr == nil) {
			slog.Info("Companion service exited cleanly without restart", "companion", mc.spec.ID, "restart", policy)
			return
		}
		if time.Since(startedAt) > 30*time.Second {
			backoff = time.Second
		}
		slog.Warn("Companion service exited; scheduling restart", "companion", mc.spec.ID, "error", exitErr, "backoff", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (cs *CompanionSupervisor) runOnce(ctx context.Context, mc *managedCompanion) error {
	cmd := exec.Command(mc.spec.Binary, mc.spec.Args...)
	env := []string{
		"PATH=/usr/bin:/sbin:/bin",
		"HOME=/tmp",
	}
	for k, v := range mc.spec.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		return err
	}

	cs.mu.Lock()
	mc.running = true
	cs.mu.Unlock()
	slog.Info("Started UKI companion service", "companion", mc.spec.ID, "pid", cmd.Process.Pid, "binary", mc.spec.Binary)

	streamLogs := func(r io.ReadCloser, level string) {
		if r == nil {
			return
		}
		defer r.Close()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if level == "stderr" {
				slog.Warn("companion output", "companion", mc.spec.ID, "line", line)
			} else {
				slog.Info("companion output", "companion", mc.spec.ID, "line", line)
			}
		}
	}
	go streamLogs(stdout, "stdout")
	go streamLogs(stderr, "stderr")

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case waitErr = <-waitCh:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			waitErr = <-waitCh
		}
	}

	cs.mu.Lock()
	mc.running = false
	cs.mu.Unlock()
	return waitErr
}

// Stop terminates all managed companion processes cleanly (called before shutdown/kexec).
func (cs *CompanionSupervisor) Stop() {
	if cs == nil {
		return
	}
	cs.cancel()
	cs.mu.Lock()
	var list []*managedCompanion
	for _, mc := range cs.services {
		list = append(list, mc)
	}
	cs.services = make(map[string]*managedCompanion)
	cs.mu.Unlock()

	for _, mc := range list {
		select {
		case <-mc.done:
		case <-time.After(3 * time.Second):
		}
	}
}
