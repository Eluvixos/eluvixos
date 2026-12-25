//go:build linux

package engine

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	kexecFileUnload        uintptr = 0x00000001
	kexecFileNoInitramfs   uintptr = 0x00000004
	linuxRebootCmdKexec    int     = 0x45584543
	maxEdgeKexecImageBytes int64   = 64 << 20 // 64 MiB
	maxKexecCmdlineLen     int     = 4096
)

var sha256HexRe = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

// KexecUpdatePayload instructs a Super-Slim Edge NGFW to fetch, verify, and
// load a signed UKI/bzImage via kexec_file_load(2), optionally triggering a
// kernel-to-kernel jump without BIOS/UEFI POST.
type KexecUpdatePayload struct {
	ImageURL        string `json:"imageUrl"`
	Sha256          string `json:"sha256"`
	Cmdline         string `json:"cmdline,omitempty"`
	SignatureBase64 string `json:"signatureBase64,omitempty"`
	DryRun          bool   `json:"dryRun,omitempty"`
	PersistESP      bool   `json:"persistEsp,omitempty"`
	TargetSlot      string `json:"targetSlot,omitempty"`
}

// KexecEngine downloads, verifies, and stages signed UKI images via kexec_file_load(2).
type KexecEngine struct {
	httpClient        *http.Client
	procCmdlinePath   string
	releasePubKeyPath string
	tmpDir            string
	maxImageBytes     int64
	kexecFileLoad     func(kernelFd, initrdFd int, cmdline string, flags uintptr) error
	syncFS            func()
	rebootKexec       func() error
	petWatchdog       func() bool
}

// NewKexecEngine constructs a KexecEngine using the provided TLS configuration
// for CA roots / client certs, while always enforcing TLS certificate verification.
func NewKexecEngine(tlsConfig *tls.Config) *KexecEngine {
	var clientTLS *tls.Config
	if tlsConfig != nil {
		clientTLS = tlsConfig.Clone()
		clientTLS.InsecureSkipVerify = false
	} else {
		clientTLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	return &KexecEngine{
		httpClient: &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: clientTLS,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" || req.URL.User != nil {
					return errors.New("refusing redirect to non-https or credentialed URL")
				}
				if len(via) >= 3 {
					return errors.New("too many redirects fetching kexec image")
				}
				return nil
			},
		},
		procCmdlinePath:   "/proc/cmdline",
		releasePubKeyPath: "/etc/axonwall/certs/release-signing.pub",
		tmpDir:            "/tmp",
		maxImageBytes:     maxEdgeKexecImageBytes,
		kexecFileLoad:     defaultKexecFileLoad,
		syncFS:            syscall.Sync,
		rebootKexec: func() error {
			return syscall.Reboot(linuxRebootCmdKexec)
		},
		petWatchdog: PetHardwareWatchdog,
	}
}

func defaultKexecFileLoad(kernelFd, initrdFd int, cmdline string, flags uintptr) error {
	if sysKexecFileLoad == 0 {
		return syscall.ENOSYS
	}
	cmdlinePtr, err := syscall.BytePtrFromString(cmdline)
	if err != nil {
		return fmt.Errorf("invalid kexec cmdline: %w", err)
	}
	cmdlineLen := uintptr(0)
	if len(cmdline) > 0 {
		cmdlineLen = uintptr(len(cmdline) + 1)
	}
	_, _, errno := syscall.Syscall6(
		sysKexecFileLoad,
		uintptr(kernelFd),
		uintptr(initrdFd),
		cmdlineLen,
		uintptr(unsafe.Pointer(cmdlinePtr)),
		flags,
		0,
	)
	runtime.KeepAlive(cmdlinePtr)
	if errno != 0 {
		return errno
	}
	return nil
}

// BuildEdgeKexecCmdline validates and returns the kernel command line to pass
// to kexec_file_load(2), preserving runningCmdline when overrideCmdline is empty.
func BuildEdgeKexecCmdline(runningCmdline, overrideCmdline string) (string, error) {
	chosen := strings.TrimSpace(runningCmdline)
	overrideTrim := strings.TrimSpace(overrideCmdline)
	if overrideTrim != "" {
		chosen = overrideTrim
	}

	if strings.ContainsAny(chosen, "\x00\r\n") {
		return "", errors.New("cmdline contains invalid control characters")
	}
	// Normalize whitespace so tokens cleanly parse.
	chosen = strings.Join(strings.Fields(chosen), " ")
	if len(chosen) > maxKexecCmdlineLen {
		return "", fmt.Errorf("cmdline exceeds %d bytes", maxKexecCmdlineLen)
	}

	if overrideTrim != "" {
		runningTokens := strings.Fields(runningCmdline)
		runningLower := strings.ToLower(" " + strings.Join(runningTokens, " ") + " ")
		if !strings.Contains(runningLower, " axonwall.insecure_bootstrap=1 ") &&
			!strings.Contains(runningLower, " axonwall.insecure_bootstrap=true ") {
			for _, tok := range strings.Fields(chosen) {
				lowerTok := strings.ToLower(tok)
				if lowerTok == "axonwall.insecure_bootstrap=1" || lowerTok == "axonwall.insecure_bootstrap=true" {
					return "", errors.New("refusing to enable axonwall.insecure_bootstrap via kexec override")
				}
			}
		}

		// Determine running lockdown level (last lockdown= token wins in Linux)
		// and whether runningCmdline explicitly omitted lockdown from lsm=.
		runningLockdown := ""
		runningLSMHasValue := false
		runningLSMOmittedLockdown := false
		for _, tok := range runningTokens {
			lowerTok := strings.ToLower(tok)
			if strings.HasPrefix(lowerTok, "lockdown=") {
				runningLockdown = strings.TrimPrefix(lowerTok, "lockdown=")
			} else if strings.HasPrefix(lowerTok, "lsm=") {
				runningLSMHasValue = true
				hasLockdown := false
				for _, item := range strings.Split(strings.TrimPrefix(lowerTok, "lsm="), ",") {
					if strings.TrimSpace(item) == "lockdown" {
						hasLockdown = true
						break
					}
				}
				runningLSMOmittedLockdown = !hasLockdown
			}
		}
		runningAllowsOmitLockdownInLSM := runningLSMHasValue && runningLSMOmittedLockdown
		runningIMDSEnabled := ParseKernelCmdline(runningCmdline).IMDSEnabled

		overrideHasLockdown := false
		overrideLockdown := ""
		lockdownRank := func(lvl string) int {
			switch lvl {
			case "confidentiality":
				return 3
			case "integrity":
				return 2
			case "none":
				return 1
			default:
				return 0
			}
		}

		for _, tok := range strings.Fields(chosen) {
			lowerTok := strings.ToLower(tok)
			if strings.HasPrefix(lowerTok, "lockdown=") {
				level := strings.TrimPrefix(lowerTok, "lockdown=")
				if level == "none" && runningLockdown != "none" {
					return "", errors.New("refusing to weaken kernel lockdown via kexec override")
				}
				if level == "integrity" && runningLockdown != "none" && runningLockdown != "integrity" {
					return "", errors.New("refusing to downgrade kernel lockdown to integrity via kexec override")
				}
				overrideHasLockdown = true
				overrideLockdown = level
			}
			for _, blockedPfx := range []string{"init=", "rdinit=", "systemd.unit=", "systemd.debug_shell", "apparmor=0", "selinux=0", "module.sig_enforce=0", "nokaslr"} {
				if (lowerTok == blockedPfx || strings.HasPrefix(lowerTok, blockedPfx)) && !strings.Contains(runningLower, " "+blockedPfx) {
					return "", fmt.Errorf("refusing dangerous kernel parameter %q via kexec override", tok)
				}
			}
			for _, ctrlPfx := range []string{"axonwall.hub=", "axonwall.api=", "axonwall.token=", "axonwall.id=", "axonwall.sku=", "axonwall.companions=", "axonwall.wan=", "axonwall.lan=", "axonwall.mgmt="} {
				if strings.HasPrefix(lowerTok, ctrlPfx) && !strings.Contains(runningLower, " "+lowerTok+" ") {
					return "", fmt.Errorf("refusing unsigned override of control parameter %q via kexec override", tok)
				}
			}
			if (lowerTok == "single" || lowerTok == "emergency" || lowerTok == "rescue" || lowerTok == "s") && !strings.Contains(runningLower, " "+lowerTok+" ") {
				return "", fmt.Errorf("refusing emergency/single-user runlevel parameter %q via kexec override", tok)
			}
			if strings.HasPrefix(lowerTok, "lsm=") && !runningAllowsOmitLockdownInLSM {
				hasLockdown := false
				for _, item := range strings.Split(strings.TrimPrefix(lowerTok, "lsm="), ",") {
					if strings.TrimSpace(item) == "lockdown" {
						hasLockdown = true
						break
					}
				}
				if !hasLockdown {
					return "", errors.New("refusing to omit lockdown from lsm= via kexec override")
				}
			}
			if !runningIMDSEnabled && strings.HasPrefix(lowerTok, "axonwall.imds=") {
				val := strings.TrimPrefix(lowerTok, "axonwall.imds=")
				if val == "1" || val == "true" || val == "yes" {
					return "", errors.New("refusing to enable axonwall.imds via kexec override")
				}
			}
		}
		if lockdownRank(runningLockdown) >= 2 && !overrideHasLockdown {
			return "", errors.New("refusing to drop lockdown= kernel parameter via kexec override")
		}
		if lockdownRank(runningLockdown) >= 2 && lockdownRank(overrideLockdown) < lockdownRank(runningLockdown) {
			return "", errors.New("refusing to downgrade kernel lockdown via kexec override")
		}
	}

	return chosen, nil
}

// StageUpdate downloads, cryptographically verifies, and loads a UKI/bzImage
// into the kernel via kexec_file_load(2).
func (ke *KexecEngine) StageUpdate(ctx context.Context, p KexecUpdatePayload) (string, error) {
	u, err := url.Parse(strings.TrimSpace(p.ImageURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("imageUrl must be a valid https:// URL without embedded credentials")
	}

	expectedSha := strings.ToLower(strings.TrimSpace(p.Sha256))
	if !sha256HexRe.MatchString(expectedSha) {
		return "", errors.New("sha256 must be a 64-character hex digest")
	}

	limit := ke.maxImageBytes
	if limit <= 0 {
		limit = maxEdgeKexecImageBytes
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("build image download request: %w", err)
	}
	// Audit L-14: redirects stay on the configured kexec image host —
	// the image URL is operator-supplied, but a redirect must never hand
	// the download to a different host. https + <=3 redirects are still
	// enforced (the constructor's CheckRedirect is the same policy
	// without the host pin; this per-request clone pins the host).
	baseClient := ke.httpClient
	if baseClient == nil {
		baseClient = http.DefaultClient
	}
	client := *baseClient
	allowedHost := u.Host
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("refusing redirect to non-https or credentialed URL")
		}
		if req.URL.Host != allowedHost {
			return fmt.Errorf("refusing redirect to different host %q (kexec image host is %q)", req.URL.Host, allowedHost)
		}
		if len(via) >= 3 {
			return errors.New("too many redirects fetching kexec image")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download kexec image: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("kexec image download returned HTTP %d", resp.StatusCode)
	}

	tmpDir := ke.tmpDir
	if tmpDir == "" {
		tmpDir = "/tmp"
	}
	f, err := os.CreateTemp(tmpDir, "axonwall-kexec-*.efi")
	if err != nil {
		return "", fmt.Errorf("create temp kexec image file: %w", err)
	}
	tmpPath := f.Name()
	defer func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}()
	if err := f.Chmod(0o600); err != nil {
		return "", fmt.Errorf("chmod temp kexec image file: %w", err)
	}

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", fmt.Errorf("read kexec image stream: %w", err)
	}
	if n > limit {
		return "", fmt.Errorf("kexec image exceeds maximum allowed size (%d bytes)", limit)
	}
	if n == 0 {
		return "", errors.New("kexec image download was empty")
	}

	digest := hasher.Sum(nil)
	actualSha := hex.EncodeToString(digest)
	if actualSha != expectedSha {
		return "", fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedSha, actualSha)
	}

	if err := ke.verifyRequiredRSASignature(digest, p.SignatureBase64); err != nil {
		return "", err
	}
	_ = f.Close()

	runningBytes, err := os.ReadFile(ke.procCmdlinePath)
	if err != nil && strings.TrimSpace(p.Cmdline) == "" {
		return "", fmt.Errorf("read %s: %w", ke.procCmdlinePath, err)
	}
	cmdline, err := BuildEdgeKexecCmdline(string(runningBytes), p.Cmdline)
	if err != nil {
		return "", err
	}

	rf, err := os.OpenFile(tmpPath, os.O_RDONLY, 0)
	if err != nil {
		return "", fmt.Errorf("reopen temp kexec image read-only: %w", err)
	}
	defer rf.Close()

	if err := ke.kexecFileLoad(int(rf.Fd()), 0, cmdline, kexecFileNoInitramfs); err != nil {
		return "", fmt.Errorf("kexec_file_load failed: %w", err)
	}

	if p.DryRun {
		if err := ke.Unload(); err != nil {
			return "", fmt.Errorf("dry-run kexec unload failed: %w", err)
		}
		return cmdline, nil
	}

	// Stage verified UKI onto bare-metal EFI System Partition inactive slot (A/B)
	// before kexec jump, leaving /EFI/BOOT/BOOTX64.EFI untouched until post-boot
	// mTLS Hub confirmation (COMMIT_UKI_SLOT) so hardware watchdog resets roll back cleanly.
	if p.PersistESP || DetectHardwareESPDevice() != "" {
		if staged, slot, espErr := StageVerifiedUKIOnESP(tmpPath, actualSha, p.TargetSlot); espErr != nil {
			if p.PersistESP {
				_ = ke.Unload()
				return "", fmt.Errorf("ESP A/B slot staging failed: %w", espErr)
			}
		} else if staged {
			_ = slot
		}
	}

	return cmdline, nil
}

// verifyRequiredRSASignature is fail-closed (hunt S4-8): the release
// signature is what bounds a compromised hub, which otherwise supplies
// both the image URL and its sha256. A missing trust anchor or a
// missing signature refuses the kexec update; there is no unsigned
// path. (Anti-rollback version binding still needs the hub signer to
// sign a version field — see hunt report follow-up.)
func (ke *KexecEngine) verifyRequiredRSASignature(digest []byte, sigB64 string) error {
	pubBytes, pubErr := os.ReadFile(ke.releasePubKeyPath)
	sigTrim := strings.TrimSpace(sigB64)
	if pubErr != nil {
		return fmt.Errorf("release public key %s unavailable, refusing unsigned kexec update: %w", ke.releasePubKeyPath, pubErr)
	}
	if len(pubBytes) == 0 {
		return fmt.Errorf("release public key %s is empty, refusing unsigned kexec update", ke.releasePubKeyPath)
	}

	if sigTrim == "" {
		return fmt.Errorf("release public key %s is pinned, so signatureBase64 is required", ke.releasePubKeyPath)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sigTrim)
	if err != nil {
		return fmt.Errorf("decode signatureBase64: %w", err)
	}

	block, _ := pem.Decode(pubBytes)
	if block == nil {
		return errors.New("invalid PEM release public key")
	}

	var rsaPub *rsa.PublicKey
	if parsed, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		var ok bool
		rsaPub, ok = parsed.(*rsa.PublicKey)
		if !ok {
			return errors.New("release public key is not RSA")
		}
	} else if parsedPKCS1, err2 := x509.ParsePKCS1PublicKey(block.Bytes); err2 == nil {
		rsaPub = parsedPKCS1
	} else {
		return fmt.Errorf("parse RSA release public key: %w", err)
	}

	// Audit L-06: new signatures are RSA-PSS; PKCS#1 v1.5 is kept as a
	// verification fallback during the migration overlap so images
	// signed with the old scheme keep working. Which method verified is
	// logged so the fallback can be retired once nothing signs v1.5.
	pssOpts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}
	if err := rsa.VerifyPSS(rsaPub, crypto.SHA256, digest, sigBytes, pssOpts); err == nil {
		slog.Info("kexec release signature verified", "method", "RSA-PSS")
		return nil
	}
	if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest, sigBytes); err != nil {
		return fmt.Errorf("RSA release signature verification failed (tried RSA-PSS, then PKCS#1 v1.5): %w", err)
	}
	slog.Info("kexec release signature verified", "method", "RSA-PKCS1v15-legacy")
	return nil
}

// ExecuteKexec refreshes the hardware watchdog, syncs filesystems, and jumps
// into the kexec_file_load()-staged kernel via LINUX_REBOOT_CMD_KEXEC.
func (ke *KexecEngine) ExecuteKexec() error {
	if ke.petWatchdog != nil {
		ke.petWatchdog()
	}
	if ke.syncFS != nil {
		ke.syncFS()
	}
	if ke.rebootKexec == nil {
		return errors.New("rebootKexec handler not configured")
	}
	return ke.rebootKexec()
}

// Unload clears any currently staged kexec image.
func (ke *KexecEngine) Unload() error {
	return ke.kexecFileLoad(0, 0, "", kexecFileUnload)
}
