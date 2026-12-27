package engine

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Eluvix Three-Pillar Sovereign AI daemon manager.
// Mirrors engine/freeipa.go security & lifecycle boundaries:
//
//   - Vault/session/WatchTalk/Router secrets are generated once and persisted
//     0600 under /var/lib/eluvixos/secrets/eluvix/secrets.json. A corrupt or
//     partial secrets file fails closed rather than regenerating over an
//     existing encrypted SQLite vault;
//   - Systemd units (/etc/systemd/system/eluvix.service and
//     eluvix-brain.service) are rendered from daemon-owned templates using
//     validated ports/domains/URLs — never arbitrary bundle ExecStart strings;
//   - In k3s-helm mode, Namespace + Secret (eluvix-brain-secrets) + HelmChart
//     (oci://ghcr.io/eluvixos/charts/eluvix-brain:0.1.1) are validated by
//     ValidateK3sManifestFile BEFORE touching disk;
//   - Disabling stops units / removes axonwall-eluvix-brain.yaml while
//     retaining PVCs, Secrets, and persisted vault encryption keys.

const (
	eluvixBrainChartRef     = "oci://ghcr.io/eluvixos/charts/eluvix-brain"
	eluvixBrainChartVersion = "0.1.1"
	eluvixBrainSecretName   = "eluvix-brain-secrets"
)

var (
	eluvixHostnameRe     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
	eluvixStorageClassRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	eluvixRwxClassRe     = regexp.MustCompile(`(?i)(rwx|nfs|cephfs|gluster)`)
	eluvixTeePolicies    = map[string]bool{
		"disabled":                 true,
		"prefer-tee":               true,
		"require-tee":              true,
		"require-dual-attestation": true,
	}
)

// EluvixRuntimeBundle matches EluvixManagedRuntimeBundle emitted by compile/eluvix.
type EluvixRuntimeBundle struct {
	Enabled                    bool     `json:"enabled"`
	BrainEnabled               bool     `json:"brainEnabled"`
	DeploymentMode             string   `json:"deploymentMode"`
	K3sDependencyMet           bool     `json:"k3sDependencyMet"`
	RouterDomain               string   `json:"routerDomain"`
	RouterListenPort           int      `json:"routerListenPort"`
	SwitchyardPort             int      `json:"switchyardPort"`
	TeePolicy                  string   `json:"teePolicy"`
	BrainDomain                string   `json:"brainDomain"`
	BrainListenPort            int      `json:"brainListenPort"`
	BrainRealtimePort          int      `json:"brainRealtimePort"`
	BrainEnableRealtime        bool     `json:"brainEnableRealtime"`
	BrainRequireWebAuthn       bool     `json:"brainRequireWebAuthn"`
	BrainNamespace             string   `json:"brainNamespace"`
	BrainStorageClass          string   `json:"brainStorageClass"`
	BrainStorageSizeGb         int      `json:"brainStorageSizeGb"`
	ConnectVigilanteController bool     `json:"connectVigilanteController"`
	WatchtalkTailnetUrl        string   `json:"watchtalkTailnetUrl"`
	WatchtalkTunnelUrl         string   `json:"watchtalkTunnelUrl"`
	BrainHelmChartYaml         string   `json:"brainHelmChartYaml"`
	Warnings                   []string `json:"warnings"`
}

type eluvixHostSecrets struct {
	VaultMasterKey         string `json:"vaultMasterKey"`
	SessionSecret          string `json:"sessionSecret"`
	WatchtalkGatewaySecret string `json:"watchtalkGatewaySecret"`
	RouterApiKey           string `json:"routerApiKey"`
}

type EluvixManager struct {
	mu                sync.Mutex
	configDir         string
	secretsDir        string
	manifestDir       string
	systemdUnitDir    string
	routerEntrypoint  string
	brainEntrypoint   string
	systemctlAvailable func() bool
	systemctlRunner   func(args ...string) error
}

func NewEluvixManager(configDir, secretsDir string) *EluvixManager {
	return &EluvixManager{
		configDir:          configDir,
		secretsDir:         secretsDir,
		manifestDir:        k3sServerManifestDir,
		systemdUnitDir:     "/etc/systemd/system",
		routerEntrypoint:   "/opt/eluvix/apps/nextjs/server.mjs",
		brainEntrypoint:    "/opt/eluvix-brain/apps/web/server.mjs",
		systemctlAvailable: systemctlAvailable,
		systemctlRunner: func(args ...string) error {
			fullArgs := append([]string{"--no-ask-password"}, args...)
			return exec.Command("systemctl", fullArgs...).Run()
		},
	}
}

func (m *EluvixManager) manifestPath() string {
	dir := m.manifestDir
	if dir == "" {
		dir = k3sServerManifestDir
	}
	return filepath.Join(dir, "axonwall-eluvix-brain.yaml")
}

func (m *EluvixManager) ensureSecretsLocked() (*eluvixHostSecrets, error) {
	if err := os.MkdirAll(m.secretsDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create eluvix secrets dir %q: %w", m.secretsDir, err)
	}
	secPath := filepath.Join(m.secretsDir, "secrets.json")
	raw, err := os.ReadFile(secPath)
	if err == nil {
		var sec eluvixHostSecrets
		if jerr := json.Unmarshal(raw, &sec); jerr != nil {
			return nil, fmt.Errorf("eluvix secrets file %q is corrupt (%v); refusing to regenerate vault master key over an existing identity", secPath, jerr)
		}
		if sec.VaultMasterKey == "" || sec.SessionSecret == "" || sec.WatchtalkGatewaySecret == "" || sec.RouterApiKey == "" {
			return nil, fmt.Errorf("eluvix secrets file %q is incomplete; refusing to regenerate vault master key over an existing identity", secPath)
		}
		return &sec, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to read eluvix secrets: %w", err)
	}
	vaultKey, err := randomHexToken(32)
	if err != nil {
		return nil, err
	}
	sessionKey, err := randomHexToken(32)
	if err != nil {
		return nil, err
	}
	watchtalkKey, err := randomHexToken(32)
	if err != nil {
		return nil, err
	}
	routerTok, err := randomHexToken(24)
	if err != nil {
		return nil, err
	}
	sec := &eluvixHostSecrets{
		VaultMasterKey:         vaultKey,
		SessionSecret:          sessionKey,
		WatchtalkGatewaySecret: watchtalkKey,
		RouterApiKey:           "elv_" + routerTok,
	}
	encoded, err := json.MarshalIndent(sec, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFilesAtomic([]atomicFileWrite{
		{path: secPath, content: string(encoded) + "\n", perm: 0600},
	}); err != nil {
		return nil, fmt.Errorf("failed to persist eluvix secrets: %w", err)
	}
	return sec, nil
}

func validateOptionalHttpURL(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if trimmed != raw || strings.ContainsAny(trimmed, " \t\r\n\x00\"`\\") || hasControlChars(trimmed) {
		return fmt.Errorf("eluvix bundle rejected: %s contains invalid characters", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("eluvix bundle rejected: %s %q must be a valid http/https URL", field, raw)
	}
	return nil
}

func validateEluvixBundle(bundle *EluvixRuntimeBundle) error {
	switch bundle.DeploymentMode {
	case "systemd", "docker", "k3s-helm":
	default:
		return fmt.Errorf("eluvix bundle rejected: unsupported deploymentMode %q", bundle.DeploymentMode)
	}
	if bundle.RouterListenPort < 1 || bundle.RouterListenPort > 65535 {
		return fmt.Errorf("eluvix bundle rejected: invalid routerListenPort %d", bundle.RouterListenPort)
	}
	if bundle.SwitchyardPort < 1 || bundle.SwitchyardPort > 65535 {
		return fmt.Errorf("eluvix bundle rejected: invalid switchyardPort %d", bundle.SwitchyardPort)
	}
	if !eluvixHostnameRe.MatchString(bundle.RouterDomain) {
		return fmt.Errorf("eluvix bundle rejected: invalid routerDomain %q", bundle.RouterDomain)
	}
	if !eluvixTeePolicies[bundle.TeePolicy] {
		return fmt.Errorf("eluvix bundle rejected: invalid teePolicy %q", bundle.TeePolicy)
	}
	if bundle.BrainEnabled {
		if bundle.BrainListenPort < 1 || bundle.BrainListenPort > 65535 {
			return fmt.Errorf("eluvix bundle rejected: invalid brainListenPort %d", bundle.BrainListenPort)
		}
		if bundle.BrainRealtimePort < 1 || bundle.BrainRealtimePort > 65535 {
			return fmt.Errorf("eluvix bundle rejected: invalid brainRealtimePort %d", bundle.BrainRealtimePort)
		}
		if bundle.BrainListenPort == bundle.BrainRealtimePort {
			return fmt.Errorf("eluvix bundle rejected: brainListenPort and brainRealtimePort must differ (%d)", bundle.BrainListenPort)
		}
		if bundle.DeploymentMode != "k3s-helm" && bundle.BrainListenPort == bundle.RouterListenPort {
			return fmt.Errorf("eluvix bundle rejected: routerListenPort and brainListenPort collide on host port %d", bundle.BrainListenPort)
		}
		if !eluvixHostnameRe.MatchString(bundle.BrainDomain) {
			return fmt.Errorf("eluvix bundle rejected: invalid brainDomain %q", bundle.BrainDomain)
		}
		if !validK8sNamespaceRe.MatchString(bundle.BrainNamespace) || isSystemK8sNamespace(bundle.BrainNamespace) {
			return fmt.Errorf("eluvix bundle rejected: invalid brainNamespace %q", bundle.BrainNamespace)
		}
		if !eluvixStorageClassRe.MatchString(bundle.BrainStorageClass) || eluvixRwxClassRe.MatchString(bundle.BrainStorageClass) {
			return fmt.Errorf("eluvix bundle rejected: brainStorageClass %q must be a ReadWriteOnce block/local class (never RWX/NFS)", bundle.BrainStorageClass)
		}
		if bundle.BrainStorageSizeGb < 1 || bundle.BrainStorageSizeGb > 2000 {
			return fmt.Errorf("eluvix bundle rejected: brainStorageSizeGb %d out of range", bundle.BrainStorageSizeGb)
		}
		if err := validateOptionalHttpURL("watchtalkTailnetUrl", bundle.WatchtalkTailnetUrl); err != nil {
			return err
		}
		if err := validateOptionalHttpURL("watchtalkTunnelUrl", bundle.WatchtalkTunnelUrl); err != nil {
			return err
		}
		if bundle.DeploymentMode == "k3s-helm" && bundle.K3sDependencyMet && strings.TrimSpace(bundle.BrainHelmChartYaml) == "" {
			return fmt.Errorf("eluvix bundle rejected: k3s-helm mode requires brainHelmChartYaml when core-k3s is enabled")
		}
	}
	return nil
}

func renderEluvixSecretsEnv(sec *eluvixHostSecrets) string {
	return strings.Join([]string{
		"# Managed by eluvixd (0600) — do not edit by hand.",
		"ELUVIX_VAULT_MASTER_KEY=" + sec.VaultMasterKey,
		"ELUVIX_SESSION_SECRET=" + sec.SessionSecret,
		"ELUVIX_WATCHTALK_GATEWAY_SECRET=" + sec.WatchtalkGatewaySecret,
		"ELUVIX_ROUTER_API_KEY=" + sec.RouterApiKey,
		"",
	}, "\n")
}

func renderEluvixRouterSystemdUnit(bundle *EluvixRuntimeBundle, secretsEnvPath string) string {
	lines := []string{
		"[Unit]",
		"Description=Eluvix Switchyard AI Router, Enterprise Tokenomics & Prompt/PII Guard Gateway",
		"Documentation=https://github.com/Eluvixos/router",
		"After=network-online.target unbound.service slapd.service",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
		"User=axonwall",
		"Group=axonwall",
		"WorkingDirectory=/opt/eluvix/apps/nextjs",
		`Environment="ELUVIX_CONFIG=/etc/eluvixos/eluvix/eluvix.json"`,
		`Environment="ELUVIX_CONFIG_PATH=/etc/eluvixos/eluvix/config.json"`,
		`Environment="ELUVIX_LDAP_BINDING_FILE=/etc/eluvixos/ldap-plugins/eluvix.json"`,
		"EnvironmentFile=-/etc/eluvixos/ldap-plugins/eluvix.env",
		"EnvironmentFile=-" + secretsEnvPath,
		`Environment="NODE_ENV=production"`,
		fmt.Sprintf(`Environment="PORT=%d"`, bundle.RouterListenPort),
		fmt.Sprintf(`Environment="ELUVIX_SWITCHYARD_PORT=%d"`, bundle.SwitchyardPort),
		fmt.Sprintf(`Environment="ELUVIX_TEE_POLICY=%s"`, bundle.TeePolicy),
	}
	if bundle.BrainEnabled {
		lines = append(lines,
			fmt.Sprintf(`Environment="ELUVIX_BRAIN_URL=https://127.0.0.1:%d"`, bundle.BrainListenPort),
			`Environment="ELUVIX_BRAIN_CA_CERT_PATH=/var/lib/eluvix-brain/config/eluvix/tls/brain-cert.pem"`,
		)
	}
	lines = append(lines,
		"ExecStart=/usr/bin/env node /opt/eluvix/apps/nextjs/server.mjs",
		"Restart=on-failure",
		"RestartSec=5s",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=/etc/eluvixos/eluvix /var/lib/eluvix /var/log/eluvix",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	)
	return strings.Join(lines, "\n")
}

func renderEluvixBrainSystemdUnit(bundle *EluvixRuntimeBundle, secretsEnvPath string) string {
	rtFlag := "0"
	if bundle.BrainEnableRealtime {
		rtFlag = "1"
	}
	waFlag := "0"
	if bundle.BrainRequireWebAuthn {
		waFlag = "1"
	}
	lines := []string{
		"[Unit]",
		"Description=Eluvix v2.0 Sovereign Personal & Executive AI Brain (:3590 HTTPS + :3591 WatchTalk WSS)",
		"Documentation=https://github.com/Eluvixos/eluvix",
		"After=network-online.target unbound.service slapd.service eluvix.service",
		"Wants=network-online.target eluvix.service",
		"",
		"[Service]",
		"Type=simple",
		"User=axonwall",
		"Group=axonwall",
		"WorkingDirectory=/opt/eluvix-brain/apps/web",
		"EnvironmentFile=-/etc/eluvixos/ldap-plugins/eluvix.env",
		"EnvironmentFile=-" + secretsEnvPath,
		`Environment="NODE_ENV=production"`,
		`Environment="ELUVIX_BIND_HOST=127.0.0.1"`,
		fmt.Sprintf(`Environment="ELUVIX_BRAIN_PORT=%d"`, bundle.BrainListenPort),
		fmt.Sprintf(`Environment="ELUVIX_REALTIME_PORT=%d"`, bundle.BrainRealtimePort),
		fmt.Sprintf(`Environment="ELUVIX_ENABLE_REALTIME=%s"`, rtFlag),
		fmt.Sprintf(`Environment="ELUVIX_REQUIRE_WEBAUTHN=%s"`, waFlag),
		fmt.Sprintf(`Environment="ELUVIX_ORIGIN=https://%s"`, bundle.BrainDomain),
		`Environment="XDG_DATA_HOME=/var/lib/eluvix-brain/data"`,
		`Environment="XDG_CONFIG_HOME=/var/lib/eluvix-brain/config"`,
		fmt.Sprintf(`Environment="ELUVIX_ROUTER_URL=https://127.0.0.1:%d"`, bundle.RouterListenPort),
	}
	if bundle.ConnectVigilanteController {
		lines = append(lines, `Environment="ELUVIXOS_API_URL=https://127.0.0.1:2966"`)
	}
	if bundle.WatchtalkTailnetUrl != "" {
		lines = append(lines, fmt.Sprintf(`Environment="ELUVIX_WATCHTALK_TAILNET_URL=%s"`, bundle.WatchtalkTailnetUrl))
	}
	if bundle.WatchtalkTunnelUrl != "" {
		lines = append(lines, fmt.Sprintf(`Environment="ELUVIX_WATCHTALK_TUNNEL_URL=%s"`, bundle.WatchtalkTunnelUrl))
	}
	lines = append(lines,
		"ExecStart=/usr/bin/env node /opt/eluvix-brain/apps/web/server.mjs",
		"Restart=on-failure",
		"RestartSec=5s",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=/etc/eluvixos/eluvix /var/lib/eluvix-brain /var/log/eluvix",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	)
	return strings.Join(lines, "\n")
}

func renderEluvixK3sNamespaceManifest(namespace string) string {
	return strings.Join([]string{
		"apiVersion: v1",
		"kind: Namespace",
		"metadata:",
		"  name: " + namespace,
		"  labels:",
		"    app.kubernetes.io/managed-by: axonwall",
		"    axonwall.io/eluvix-brain: \"true\"",
	}, "\n")
}

func renderEluvixK3sSecretManifest(namespace string, sec *eluvixHostSecrets) string {
	return strings.Join([]string{
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		"  name: " + eluvixBrainSecretName,
		"  namespace: " + namespace,
		"  labels:",
		"    app.kubernetes.io/managed-by: axonwall",
		"    axonwall.io/eluvix-brain: \"true\"",
		"  annotations:",
		"    \"helm.sh/resource-policy\": keep",
		"type: Opaque",
		"stringData:",
		"  ELUVIX_VAULT_MASTER_KEY: " + strconv.Quote(sec.VaultMasterKey),
		"  ELUVIX_SESSION_SECRET: " + strconv.Quote(sec.SessionSecret),
		"  ELUVIX_WATCHTALK_GATEWAY_SECRET: " + strconv.Quote(sec.WatchtalkGatewaySecret),
		"  ELUVIX_ROUTER_API_KEY: " + strconv.Quote(sec.RouterApiKey),
	}, "\n")
}

func (m *EluvixManager) hasSystemctl() bool {
	return m.systemctlAvailable != nil && m.systemctlAvailable()
}

func (m *EluvixManager) stopHostUnitsBestEffort(units ...string) {
	if !m.hasSystemctl() || m.systemctlRunner == nil {
		return
	}
	for _, u := range units {
		_ = m.systemctlRunner("disable", "--now", u)
	}
}

// ApplyConfig reconciles Eluvix Router + Sovereign Brain secrets, systemd units,
// and/or K3s HelmChart manifests according to deploymentMode.
func (m *EluvixManager) ApplyConfig(rawJSON []byte) error {
	var bundle EluvixRuntimeBundle
	if err := json.Unmarshal(rawJSON, &bundle); err != nil {
		return fmt.Errorf("invalid eluvix runtime bundle json: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(m.configDir, 0750); err != nil {
		return fmt.Errorf("failed to create eluvix config dir %q: %w", m.configDir, err)
	}
	sanitized := bundle
	sanitized.BrainHelmChartYaml = ""
	sanitizedBytes, err := json.MarshalIndent(sanitized, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode sanitized eluvix config: %w", err)
	}

	mPath := m.manifestPath()
	if !bundle.Enabled {
		if err := removeFileIfExists(mPath); err != nil {
			return fmt.Errorf("failed to remove stale eluvix-brain manifest %q: %w", mPath, err)
		}
		m.stopHostUnitsBestEffort("eluvix-brain.service", "eluvix.service")
		// Persisted secrets and PVCs are intentionally retained on disable.
		return writeFilesAtomic([]atomicFileWrite{
			{path: filepath.Join(m.configDir, "runtime_state.json"), content: string(sanitizedBytes) + "\n", perm: 0600},
		})
	}

	if err := validateEluvixBundle(&bundle); err != nil {
		return err
	}
	secrets, err := m.ensureSecretsLocked()
	if err != nil {
		return err
	}

	secretsEnvPath := filepath.Join(m.configDir, "brain-secrets.env")
	writes := []atomicFileWrite{
		{path: filepath.Join(m.configDir, "runtime_state.json"), content: string(sanitizedBytes) + "\n", perm: 0600},
		{path: secretsEnvPath, content: renderEluvixSecretsEnv(secrets), perm: 0600},
	}

	switch bundle.DeploymentMode {
	case "k3s-helm":
		m.stopHostUnitsBestEffort("eluvix-brain.service")
		if !bundle.BrainEnabled || !bundle.K3sDependencyMet {
			if err := removeFileIfExists(mPath); err != nil {
				return fmt.Errorf("failed to remove stale eluvix-brain manifest %q: %w", mPath, err)
			}
			return writeFilesAtomic(writes)
		}
		docs := []string{
			renderEluvixK3sNamespaceManifest(bundle.BrainNamespace),
			renderEluvixK3sSecretManifest(bundle.BrainNamespace, secrets),
			strings.TrimRight(bundle.BrainHelmChartYaml, "\n"),
		}
		rendered := strings.Join(docs, "\n---\n") + "\n"
		if err := ValidateK3sManifestFile("axonwall-eluvix-brain.yaml", rendered); err != nil {
			return fmt.Errorf("eluvix-brain k3s manifest rejected: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(mPath), 0755); err != nil {
			return fmt.Errorf("failed to create k3s manifest dir %q: %w", filepath.Dir(mPath), err)
		}
		writes = append(writes, atomicFileWrite{path: mPath, content: rendered, perm: 0600})
		if err := writeFilesAtomic(writes); err != nil {
			return err
		}
		slog.Info("Reconciled Eluvix Brain K3s HelmChart manifest",
			"namespace", bundle.BrainNamespace, "domain", bundle.BrainDomain,
			"chart", eluvixBrainChartRef, "version", eluvixBrainChartVersion)
		return nil

	case "systemd":
		if err := removeFileIfExists(mPath); err != nil {
			return fmt.Errorf("failed to remove stale eluvix-brain manifest %q: %w", mPath, err)
		}
		if err := os.MkdirAll(m.systemdUnitDir, 0755); err != nil {
			return fmt.Errorf("failed to create systemd unit dir %q: %w", m.systemdUnitDir, err)
		}
		routerUnitPath := filepath.Join(m.systemdUnitDir, "eluvix.service")
		brainUnitPath := filepath.Join(m.systemdUnitDir, "eluvix-brain.service")
		writes = append(writes, atomicFileWrite{
			path:    routerUnitPath,
			content: renderEluvixRouterSystemdUnit(&bundle, secretsEnvPath),
			perm:    0644,
		})
		if bundle.BrainEnabled {
			writes = append(writes, atomicFileWrite{
				path:    brainUnitPath,
				content: renderEluvixBrainSystemdUnit(&bundle, secretsEnvPath),
				perm:    0644,
			})
		} else {
			m.stopHostUnitsBestEffort("eluvix-brain.service")
			_ = removeFileIfExists(brainUnitPath)
		}
		if err := writeFilesAtomic(writes); err != nil {
			return err
		}
		if m.hasSystemctl() && m.systemctlRunner != nil {
			if err := m.systemctlRunner("daemon-reload"); err != nil {
				return fmt.Errorf("systemctl daemon-reload failed after writing eluvix units: %w", err)
			}
			if _, err := os.Stat(m.routerEntrypoint); err == nil {
				_ = m.systemctlRunner("enable", "eluvix.service")
				if err := m.systemctlRunner("restart", "eluvix.service"); err != nil {
					return fmt.Errorf("failed to restart eluvix.service: %w", err)
				}
			}
			if bundle.BrainEnabled {
				if _, err := os.Stat(m.brainEntrypoint); err == nil {
					_ = m.systemctlRunner("enable", "eluvix-brain.service")
					if err := m.systemctlRunner("restart", "eluvix-brain.service"); err != nil {
						return fmt.Errorf("failed to restart eluvix-brain.service: %w", err)
					}
				}
			}
		}
		return nil

	default: // "docker"
		if err := removeFileIfExists(mPath); err != nil {
			return fmt.Errorf("failed to remove stale eluvix-brain manifest %q: %w", mPath, err)
		}
		m.stopHostUnitsBestEffort("eluvix-brain.service", "eluvix.service")
		return writeFilesAtomic(writes)
	}
}
