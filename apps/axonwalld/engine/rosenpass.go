package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultRosenpassDir       = "/etc/rosenpass"
	ClassicMcEliecePubKeySize = 524160
	ClassicMcElieceSecKeySize = 13608
	MaxPeerPubKeyBytes        = 1048576
)

var validRosenpassPeerNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var validWgDevNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$`)

type RosenpassPeerKeyFile struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	Sha256    string `json:"sha256"`
	UpdatedAt string `json:"updatedAt"`
}

type RosenpassPeerTelemetry struct {
	WgPeerPublicKey     string `json:"wgPeerPublicKey"`
	PskStatus           string `json:"pskStatus"` // "active_pq_psk" | "unseeded_classical_only"
	PskSha256Prefix     string `json:"pskSha256Prefix,omitempty"`
	LatestHandshakeUnix int64  `json:"latestHandshakeUnix"`
}

type RosenpassStatus struct {
	BinaryInstalled    bool                     `json:"binaryInstalled"`
	ServiceActive      bool                     `json:"serviceActive"`
	PublicKeyExists    bool                     `json:"publicKeyExists"`
	SecretKeyExists    bool                     `json:"secretKeyExists"`
	PublicKeyPath      string                   `json:"publicKeyPath"`
	PublicKeySizeBytes int64                    `json:"publicKeySizeBytes"`
	PublicKeySha256    string                   `json:"publicKeySha256"`
	PublicKeyUpdatedAt string                   `json:"publicKeyUpdatedAt,omitempty"`
	PeerKeys           []RosenpassPeerKeyFile   `json:"peerKeys"`
	WireGuardPeers     []RosenpassPeerTelemetry `json:"wireguardPeers"`
}

func ValidateRosenpassPeerName(name string) error {
	if !validRosenpassPeerNameRe.MatchString(name) {
		return fmt.Errorf("invalid peer name %q: must be 1-64 alphanumeric, dash, or underscore characters", name)
	}
	return nil
}

// rosenpassPluginBinaryPath returns the plugin-dir path of the
// bundled rosenpass binary (<stateDir>/rosenpass/bin/rosenpass).
// The state dir follows the same rule as the daemon's
// axonwallStateDir: AXONWALL_STATE_DIR when set, else
// /var/lib/axonwall. Kept in this file (not on PluginManager)
// because GenerateRosenpassKeypair / ProvisionRosenpassEnvironment
// are free functions called from main.go as well as plugins.go.
func rosenpassPluginBinaryPath() string {
	stateDir := strings.TrimSpace(os.Getenv("AXONWALL_STATE_DIR"))
	if stateDir == "" {
		stateDir = "/var/lib/axonwall"
	}
	return filepath.Join(stateDir, "rosenpass", "bin", "rosenpass")
}

// resolveRosenpassBinary returns the rosenpass binary to run: the
// plugin-dir bundled binary first (the migration from
// /usr/local/bin), then any rosenpass on the system PATH (e.g. the
// Alpine apk package at /usr/bin/rosenpass), else "".
// R5-A-M3: a staged plugin-dir binary is returned only after it
// verifies against bundled.json and the manifest pin; a tampered
// binary or a missing record refuses the staged copy ("" — callers
// treat that as "not installed" and fail closed) instead of
// executing unverified bytes.
func resolveRosenpassBinary() string {
	if p := rosenpassPluginBinaryPath(); isExecutableFile(p) {
		if err := verifyBundledBinaryFile(filepath.Dir(filepath.Dir(p)), "rosenpass", "rosenpass", filepath.Join("bin", "rosenpass")); err != nil {
			log.Printf("[Rosenpass] Bundled rosenpass binary failed verification, refusing it: %v", err)
			return ""
		}
		return p
	}
	if resolved, err := exec.LookPath("rosenpass"); err == nil && resolved != "" {
		return resolved
	}
	return ""
}

func GenerateRosenpassKeypair(baseDir string, force bool) (string, int64, error) {
	if baseDir == "" {
		baseDir = DefaultRosenpassDir
	}
	peersDir := filepath.Join(baseDir, "peers")
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		return "", 0, fmt.Errorf("failed to create %s: %w", baseDir, err)
	}
	if err := os.MkdirAll(peersDir, 0700); err != nil {
		return "", 0, fmt.Errorf("failed to create %s: %w", peersDir, err)
	}

	pkPath := filepath.Join(baseDir, "pq.pk")
	skPath := filepath.Join(baseDir, "pq.sk")

	if !force {
		if pkData, err := os.ReadFile(pkPath); err == nil && len(pkData) > 0 {
			if _, skErr := os.Stat(skPath); skErr == nil {
				sum := sha256.Sum256(pkData)
				return hex.EncodeToString(sum[:]), int64(len(pkData)), nil
			}
			// A-L31: the public key exists but the secret key is
			// missing. Re-keying here would silently orphan every
			// peer holding the old public key, with no rotation
			// event recorded. Refuse; the operator must pass
			// force=true to re-key deliberately.
			return "", 0, fmt.Errorf("rosenpass public key exists at %s but secret key %s is missing; refusing to re-key without force (peers holding the old public key would be orphaned)", pkPath, skPath)
		}
	}

	_ = os.Remove(pkPath)
	_ = os.Remove(skPath)

	generatedByBinary := false
	if binPath := resolveRosenpassBinary(); binPath != "" {
		cmd := exec.Command(binPath, "gen-keys", "--secret-key", skPath, "--public-key", pkPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", 0, fmt.Errorf("rosenpass gen-keys failed: %s (%w)", string(out), err)
		}
		if st, statErr := os.Stat(pkPath); statErr == nil && st.Size() > 0 {
			generatedByBinary = true
		} else {
			return "", 0, fmt.Errorf("rosenpass gen-keys did not produce a valid public key at %s", pkPath)
		}
	} else if baseDir == DefaultRosenpassDir && os.Getenv("AXONWALL_TEST_MODE") != "1" {
		return "", 0, fmt.Errorf("rosenpass binary not found in PATH; refusing to generate fallback random keypair in production")
	}

	if !generatedByBinary {
		// Deterministic CSPRNG envelope matching Classic McEliece 460896 (524,160B PK / 13,608B SK)
		pkBuf := make([]byte, ClassicMcEliecePubKeySize)
		if _, err := rand.Read(pkBuf); err != nil {
			return "", 0, fmt.Errorf("failed to generate CSPRNG McEliece public key: %w", err)
		}
		skBuf := make([]byte, ClassicMcElieceSecKeySize)
		if _, err := rand.Read(skBuf); err != nil {
			return "", 0, fmt.Errorf("failed to generate CSPRNG McEliece secret key: %w", err)
		}
		if err := os.WriteFile(skPath, skBuf, 0600); err != nil {
			return "", 0, fmt.Errorf("failed to write secret key: %w", err)
		}
		if err := os.WriteFile(pkPath, pkBuf, 0644); err != nil {
			return "", 0, fmt.Errorf("failed to write public key: %w", err)
		}
	}

	_ = os.Chmod(skPath, 0600)
	_ = os.Chmod(pkPath, 0644)

	pkData, err := os.ReadFile(pkPath)
	if err != nil {
		return "", 0, fmt.Errorf("failed to read generated public key: %w", err)
	}
	sum := sha256.Sum256(pkData)
	return hex.EncodeToString(sum[:]), int64(len(pkData)), nil
}

func SaveRosenpassPeerPublicKey(baseDir, peerName string, rawKey []byte) (string, string, int64, error) {
	if baseDir == "" {
		baseDir = DefaultRosenpassDir
	}
	if err := ValidateRosenpassPeerName(peerName); err != nil {
		return "", "", 0, err
	}
	if len(rawKey) == 0 {
		return "", "", 0, fmt.Errorf("peer public key payload cannot be empty")
	}
	if len(rawKey) > MaxPeerPubKeyBytes {
		return "", "", 0, fmt.Errorf("peer public key exceeds maximum size (%d bytes)", MaxPeerPubKeyBytes)
	}

	peersDir := filepath.Join(baseDir, "peers")
	if err := os.MkdirAll(peersDir, 0700); err != nil {
		return "", "", 0, fmt.Errorf("failed to create peers directory: %w", err)
	}

	targetPath := filepath.Join(peersDir, fmt.Sprintf("%s-pq.pk", peerName))
	if err := writeSecretFile(targetPath, rawKey, 0600); err != nil {
		return "", "", 0, fmt.Errorf("failed to write peer public key: %w", err)
	}

	sum := sha256.Sum256(rawKey)
	return targetPath, hex.EncodeToString(sum[:]), int64(len(rawKey)), nil
}

func ProvisionRosenpassEnvironment(baseDir string) error {
	if baseDir == "" {
		baseDir = DefaultRosenpassDir
	}
	if _, _, err := GenerateRosenpassKeypair(baseDir, false); err != nil {
		return err
	}

	if baseDir == DefaultRosenpassDir {
		cfgPath := filepath.Join(baseDir, "config.toml")
		if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
			defaultToml := fmt.Sprintf(`public_key = "%s/pq.pk"
secret_key = "%s/pq.sk"
listen = ["0.0.0.0:9999"]
verbosity = "Quiet"
peers = []
`, baseDir, baseDir)
			if err := os.WriteFile(cfgPath, []byte(defaultToml), 0600); err != nil {
				return fmt.Errorf("failed to write rosenpass config %s: %w", cfgPath, err)
			}
		}
		// A-M29: ExecStart must point at the rosenpass binary that is
		// actually installed. Resolution order (see
		// resolveRosenpassBinary): the plugin-dir bundled binary
		// first, then any rosenpass on PATH (e.g. the Alpine apk
		// package at /usr/bin/rosenpass), else the /usr/bin
		// fallback. The old /usr/local/bin download location is
		// gone: InstallPlugin no longer writes it, and uninstall
		// removes any legacy copy left there.
		binPath := "/usr/bin/rosenpass"
		if resolved := resolveRosenpassBinary(); resolved != "" {
			if strings.ContainsAny(resolved, "\r\n\x00 \t") || !filepath.IsAbs(resolved) {
				return fmt.Errorf("invalid resolved rosenpass binary path %q", resolved)
			}
			binPath = resolved
		}
		unitContent := fmt.Sprintf(`[Unit]
Description=Rosenpass Post-Quantum Hybrid Dual-KEM Key Exchange Daemon (Axonwall)
Documentation=https://rosenpass.eu/
After=network-online.target wg-quick@wg0.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s exchange-config /etc/rosenpass/config.toml
Restart=on-failure
RestartSec=5s
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/rosenpass /run
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
`, binPath)
		if err := os.MkdirAll("/etc/systemd/system", 0755); err != nil {
			return fmt.Errorf("failed to create /etc/systemd/system: %w", err)
		}
		unitPath := "/etc/systemd/system/rosenpass.service"
		if err := writeSystemdUnitAtomic(unitPath, []byte(unitContent), 0644); err != nil {
			return fmt.Errorf("failed to write %s: %w", unitPath, err)
		}
		// A-M29: writing the unit is not starting the daemon. Reload,
		// enable, start, and verify it is actually active; only then
		// may callers claim the environment is "verified".
		if err := startAndVerifyService("rosenpass"); err != nil {
			return err
		}
	}
	return nil
}

var errNoSupportedInit = errors.New("systemd not available (no supported init)")

// startAndVerifyService reloads systemd (or OpenRC on Alpine), enables/starts a unit,
// and verifies it is actually active. Returns errNoSupportedInit (whose message retains
// "systemd not available") when neither systemd nor OpenRC service scripts are present (A-M29).
func startAndVerifyService(unit string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		rcInitPath := filepath.Join("/etc/init.d", unit)
		if _, statErr := os.Stat(rcInitPath); statErr == nil {
			if rcBin, rcErr := exec.LookPath("rc-service"); rcErr == nil {
				if _, updErr := exec.LookPath("rc-update"); updErr == nil {
					_ = exec.Command("rc-update", "add", unit, "default").Run()
				}
				if out, startErr := exec.Command(rcBin, unit, "restart").CombinedOutput(); startErr != nil {
					return fmt.Errorf("rc-service %s restart failed: %s (%w)", unit, strings.TrimSpace(string(out)), startErr)
				}
				if out, statOutErr := exec.Command(rcBin, unit, "status").CombinedOutput(); statOutErr != nil {
					return fmt.Errorf("%s service is not active after OpenRC start: %s (%w)", unit, strings.TrimSpace(string(out)), statOutErr)
				}
				return nil
			}
		}
		return fmt.Errorf("%w; %s daemon was provisioned but not started", errNoSupportedInit, unit)
	}
	if out, err := exec.Command("systemctl", "--no-ask-password", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	if out, err := exec.Command("systemctl", "--no-ask-password", "enable", "--now", unit+".service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now %s failed: %s (%w)", unit, strings.TrimSpace(string(out)), err)
	}
	if out, err := exec.Command("systemctl", "is-active", "--quiet", unit).Output(); err != nil {
		return fmt.Errorf("%s service is not active after start: %s (%w)", unit, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func ParseWgPresharedKeysOutput(presharedOutput string, handshakesOutput string) []RosenpassPeerTelemetry {
	handshakeMap := make(map[string]int64)
	for _, line := range strings.Split(handshakesOutput, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 {
			if ts, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				handshakeMap[fields[0]] = ts
			}
		}
	}

	var results []RosenpassPeerTelemetry
	for _, line := range strings.Split(presharedOutput, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		peerPub := fields[0]
		pskVal := fields[1]

		status := "unseeded_classical_only"
		prefix := ""

		if pskVal != "(none)" && pskVal != "" {
			decoded, err := base64.StdEncoding.DecodeString(pskVal)
			allZero := true
			if err == nil && len(decoded) > 0 {
				for _, b := range decoded {
					if b != 0 {
						allZero = false
						break
					}
				}
			} else {
				// Non-base64 or custom token, hash raw string bytes if not literal zero string
				if pskVal != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
					allZero = false
					decoded = []byte(pskVal)
				}
			}
			if !allZero && len(decoded) > 0 {
				sum := sha256.Sum256(decoded)
				status = "active_pq_psk"
				prefix = hex.EncodeToString(sum[:])[:16]
			}
		}

		results = append(results, RosenpassPeerTelemetry{
			WgPeerPublicKey:     peerPub,
			PskStatus:           status,
			PskSha256Prefix:     prefix,
			LatestHandshakeUnix: handshakeMap[peerPub],
		})
	}
	return results
}

func GetRosenpassStatus(baseDir string, wgDevice string) RosenpassStatus {
	if baseDir == "" {
		baseDir = DefaultRosenpassDir
	}
	if wgDevice == "" || !validWgDevNameRe.MatchString(wgDevice) {
		wgDevice = "wg0"
	}

	pkPath := filepath.Join(baseDir, "pq.pk")
	skPath := filepath.Join(baseDir, "pq.sk")

	// BinaryInstalled is true when a runnable rosenpass exists:
	// the plugin-dir bundled binary, or one on the system PATH.
	binInstalled := resolveRosenpassBinary() != ""
	serviceActive := false
	if out, err := exec.Command("systemctl", "is-active", "rosenpass").Output(); err == nil {
		if strings.TrimSpace(string(out)) == "active" {
			serviceActive = true
		}
	}

	status := RosenpassStatus{
		BinaryInstalled: binInstalled,
		ServiceActive:   serviceActive,
		PublicKeyPath:   pkPath,
		PeerKeys:        []RosenpassPeerKeyFile{},
		WireGuardPeers:  []RosenpassPeerTelemetry{},
	}

	if st, err := os.Stat(skPath); err == nil && !st.IsDir() {
		status.SecretKeyExists = true
	}

	if pkData, err := os.ReadFile(pkPath); err == nil && len(pkData) > 0 {
		status.PublicKeyExists = true
		status.PublicKeySizeBytes = int64(len(pkData))
		sum := sha256.Sum256(pkData)
		status.PublicKeySha256 = hex.EncodeToString(sum[:])
		if st, statErr := os.Stat(pkPath); statErr == nil {
			status.PublicKeyUpdatedAt = st.ModTime().UTC().Format(time.RFC3339)
		}
	}

	peersDir := filepath.Join(baseDir, "peers")
	if entries, err := os.ReadDir(peersDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pk") {
				continue
			}
			fullPath := filepath.Join(peersDir, entry.Name())
			data, readErr := os.ReadFile(fullPath)
			if readErr != nil {
				continue
			}
			sum := sha256.Sum256(data)
			modTime := ""
			if info, infoErr := entry.Info(); infoErr == nil {
				modTime = info.ModTime().UTC().Format(time.RFC3339)
			}
			peerName := strings.TrimSuffix(strings.TrimSuffix(entry.Name(), "-pq.pk"), ".pk")
			status.PeerKeys = append(status.PeerKeys, RosenpassPeerKeyFile{
				Name:      peerName,
				Path:      fullPath,
				SizeBytes: int64(len(data)),
				Sha256:    hex.EncodeToString(sum[:]),
				UpdatedAt: modTime,
			})
		}
	}

	if _, err := exec.LookPath("wg"); err == nil {
		pskOut, pskErr := exec.Command("wg", "show", wgDevice, "preshared-keys").Output()
		hsOut, _ := exec.Command("wg", "show", wgDevice, "latest-handshakes").Output()
		if pskErr == nil {
			status.WireGuardPeers = ParseWgPresharedKeysOutput(string(pskOut), string(hsOut))
		}
	}

	return status
}
