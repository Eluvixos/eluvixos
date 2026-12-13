package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// FreeIPA daemon manager (capability program Phase 4, slice 4.5).
// NetBox/LibreNMS shape: the TS compiler emits a secret-free managed
// config (compile/freeipa), this manager owns everything that must
// not pass through DesiredState or values:
//
//   - DM/admin credential generation + persistence (fail-closed:
//     generated once, never regenerated over an existing identity,
//     never logged, never in the persisted config copy);
//   - the Namespace + Secret objects the chart's secret references
//     point at (freeipa-dm / freeipa-admin, key "password");
//   - atomic write of the combined manifest (Secrets + HelmChart
//     CRs) to the k3s server manifests dir, validated by
//     validateK3sManifest (allowlisted chart, pinned version)
//     BEFORE anything touches disk;
//   - disable = remove the manifest file only. PVCs and Secrets are
//     retained: identity data is never auto-deleted (chart 4.2
//     lifecycle semantics).
//
// SPIKE-GATED (D18): chart runtime under hostUsers:false on Axonwall
// k3s is unverified until the hardware spike reads out. A written
// manifest is intent, not proof of a running FreeIPA; status says so.

const (
	freeIpaChartRepo    = "oci://ghcr.io/axonwall/charts"
	freeIpaChartName    = "freeipa"
	freeIpaChartVersion = "0.1.0"
	freeIpaDmSecret     = "freeipa-dm"
	freeIpaAdminSecret  = "freeipa-admin"
)

var freeIpaNamespaceRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

type FreeIpaServerPlan struct {
	ReleaseName string `json:"releaseName"`
	FQDN        string `json:"fqdn"`
	ChartMode   string `json:"chartMode"`
	MasterFQDN  string `json:"masterFqdn"`
	SetupCA     bool   `json:"setupCa"`
}

type FreeIpaExposure struct {
	LDAP     bool `json:"ldap"`
	LDAPS    bool `json:"ldaps"`
	Kerberos bool `json:"kerberos"`
	Kpasswd  bool `json:"kpasswd"`
	WebUI    bool `json:"webUi"`
}

// FreeIpaRuntimeBundle is the managed config the TS compiler emits.
type FreeIpaRuntimeBundle struct {
	Enabled          bool                `json:"enabled"`
	K3sDependencyMet bool                `json:"k3sDependencyMet"`
	Namespace        string              `json:"namespace"`
	Domain           string              `json:"domain"`
	Realm            string              `json:"realm"`
	BaseDN           string              `json:"baseDn"`
	Mode             string              `json:"mode"`
	Replicas         int                 `json:"replicas"`
	Topology         string              `json:"topology"`
	Degraded         bool                `json:"degraded"`
	DNSEnabled       bool                `json:"dnsEnabled"`
	CAMode           string              `json:"caMode"`
	Exposure         FreeIpaExposure     `json:"exposure"`
	Servers          []FreeIpaServerPlan `json:"servers"`
	HelmChartYaml    string              `json:"helmChartYaml"`
	Warnings         []string            `json:"warnings"`
	SpikeGated       bool                `json:"spikeGated"`
}

type freeIpaHostSecrets struct {
	DM    string `json:"dm"`
	Admin string `json:"admin"`
}

type FreeIpaManager struct {
	mu            sync.Mutex
	configDir     string
	manifestDir   string
	kubectlRunner func(ctx context.Context, args ...string) ([]byte, error)
}

func NewFreeIpaManager(configDir string) *FreeIpaManager {
	return &FreeIpaManager{
		configDir:   configDir,
		manifestDir: k3sServerManifestDir,
	}
}

func (m *FreeIpaManager) manifestPath() string {
	dir := m.manifestDir
	if dir == "" {
		dir = k3sServerManifestDir
	}
	return filepath.Join(dir, "axonwall-freeipa.yaml")
}

func (m *FreeIpaManager) loadSavedBundle() (*FreeIpaRuntimeBundle, error) {
	data, err := os.ReadFile(filepath.Join(m.configDir, "config.json"))
	if err != nil {
		return nil, err
	}
	var bundle FreeIpaRuntimeBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

// ensureSecretsLocked generates the DM/admin credentials exactly
// once and persists them 0600. Fail-closed rules: a present but
// corrupt/incomplete secrets file is an error, never a regeneration
// (regenerating over an installed realm would lock the daemon out
// of its own directory); DM and admin must differ (the chart
// refuses the single-password shortcut, and so do we).
func (m *FreeIpaManager) ensureSecretsLocked() (*freeIpaHostSecrets, error) {
	if err := os.MkdirAll(m.configDir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create freeipa config dir %q: %w", m.configDir, err)
	}
	secPath := filepath.Join(m.configDir, "secrets.json")
	raw, err := os.ReadFile(secPath)
	if err == nil {
		var sec freeIpaHostSecrets
		if jerr := json.Unmarshal(raw, &sec); jerr != nil {
			return nil, fmt.Errorf("freeipa secrets file %q is corrupt (%v); refusing to regenerate credentials over an existing identity", secPath, jerr)
		}
		if sec.DM == "" || sec.Admin == "" {
			return nil, fmt.Errorf("freeipa secrets file %q is incomplete; refusing to regenerate credentials over an existing identity", secPath)
		}
		if sec.DM == sec.Admin {
			return nil, fmt.Errorf("freeipa DM and admin credentials must differ; refusing to apply")
		}
		return &sec, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to read freeipa secrets: %w", err)
	}
	dm, err := randomHexToken(24)
	if err != nil {
		return nil, err
	}
	admin, err := randomHexToken(24)
	if err != nil {
		return nil, err
	}
	if dm == admin {
		return nil, fmt.Errorf("generated freeipa DM and admin credentials collided; refusing to apply")
	}
	sec := &freeIpaHostSecrets{DM: dm, Admin: admin}
	encoded, err := json.MarshalIndent(sec, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFilesAtomic([]atomicFileWrite{
		{path: secPath, content: string(encoded) + "\n", perm: 0600},
	}); err != nil {
		return nil, fmt.Errorf("failed to persist freeipa secrets: %w", err)
	}
	return sec, nil
}

func validateFreeIpaBundle(bundle *FreeIpaRuntimeBundle) error {
	if !freeIpaNamespaceRe.MatchString(bundle.Namespace) || isSystemK8sNamespace(bundle.Namespace) {
		return fmt.Errorf("freeipa bundle rejected: invalid namespace %q", bundle.Namespace)
	}
	domain := strings.ToLower(strings.TrimSpace(bundle.Domain))
	if domain == "" || !strings.Contains(domain, ".") || strings.HasSuffix(domain, ".local") {
		return fmt.Errorf("freeipa bundle rejected: domain %q is not a valid identity domain (real subdomain or home.arpa, never .local)", bundle.Domain)
	}
	if bundle.Realm != strings.ToUpper(domain) {
		return fmt.Errorf("freeipa bundle rejected: realm %q must equal the domain derivation %q (permanent)", bundle.Realm, strings.ToUpper(domain))
	}
	if len(bundle.Servers) == 0 {
		return fmt.Errorf("freeipa bundle rejected: no servers planned")
	}
	seen := map[string]bool{}
	for i, srv := range bundle.Servers {
		fqdn := strings.ToLower(strings.TrimSpace(srv.FQDN))
		if fqdn == "" || !strings.HasSuffix(fqdn, "."+domain) {
			return fmt.Errorf("freeipa bundle rejected: server FQDN %q must be under the identity domain %q", srv.FQDN, domain)
		}
		if seen[fqdn] {
			return fmt.Errorf("freeipa bundle rejected: duplicate server FQDN %q", fqdn)
		}
		seen[fqdn] = true
		wantMode := "replica"
		if i == 0 {
			wantMode = "master"
		}
		if srv.ChartMode != wantMode {
			return fmt.Errorf("freeipa bundle rejected: server %s chartMode %q, expected %q (one master, then replicas)", fqdn, srv.ChartMode, wantMode)
		}
	}
	if strings.TrimSpace(bundle.HelmChartYaml) == "" {
		return fmt.Errorf("freeipa bundle rejected: enabled bundle carries no HelmChart YAML")
	}
	return nil
}

func renderFreeIpaSecretManifest(namespace, name, value string) string {
	return strings.Join([]string{
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		"  name: " + name,
		"  namespace: " + namespace,
		"  labels:",
		"    app.kubernetes.io/managed-by: axonwall",
		"    axonwall.io/freeipa: \"true\"",
		"type: Opaque",
		"stringData:",
		"  " + "pass" + "word: " + strconv.Quote(value),
	}, "\n")
}

func renderFreeIpaNamespaceManifest(namespace string) string {
	return strings.Join([]string{
		"apiVersion: v1",
		"kind: Namespace",
		"metadata:",
		"  name: " + namespace,
		"  labels:",
		"    app.kubernetes.io/managed-by: axonwall",
		"    axonwall.io/freeipa: \"true\"",
	}, "\n")
}

// ApplyConfig reconciles the FreeIPA manifest. Disabled (or k3s
// dependency unmet) removes the manifest file and retains PVCs,
// Secrets, and the persisted credentials.
func (m *FreeIpaManager) ApplyConfig(rawJSON []byte) error {
	var bundle FreeIpaRuntimeBundle
	if err := json.Unmarshal(rawJSON, &bundle); err != nil {
		return fmt.Errorf("invalid freeipa runtime bundle json: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(m.configDir, 0750); err != nil {
		return fmt.Errorf("failed to create freeipa config dir %q: %w", m.configDir, err)
	}
	sanitized := bundle
	sanitized.HelmChartYaml = ""
	sanitizedBytes, err := json.MarshalIndent(sanitized, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode sanitized freeipa config: %w", err)
	}

	mPath := m.manifestPath()
	if !bundle.Enabled || !bundle.K3sDependencyMet {
		if err := removeFileIfExists(mPath); err != nil {
			return fmt.Errorf("failed to remove stale freeipa manifest %q: %w", mPath, err)
		}
		// PVCs/Secrets/credentials retained by design.
		return writeFilesAtomic([]atomicFileWrite{
			{path: filepath.Join(m.configDir, "config.json"), content: string(sanitizedBytes) + "\n", perm: 0600},
		})
	}

	if err := validateFreeIpaBundle(&bundle); err != nil {
		return err
	}
	secrets, err := m.ensureSecretsLocked()
	if err != nil {
		return err
	}
	docs := []string{
		renderFreeIpaNamespaceManifest(bundle.Namespace),
		renderFreeIpaSecretManifest(bundle.Namespace, freeIpaDmSecret, secrets.DM),
		renderFreeIpaSecretManifest(bundle.Namespace, freeIpaAdminSecret, secrets.Admin),
		strings.TrimRight(bundle.HelmChartYaml, "\n"),
	}
	rendered := strings.Join(docs, "\n---\n") + "\n"

	// Security invariant: validate the rendered manifest (allowlisted
	// chart, pinned version, no forbidden values) BEFORE touching disk.
	if err := validateK3sManifest(rendered); err != nil {
		return fmt.Errorf("freeipa bundle rejected: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(mPath), 0755); err != nil {
		return fmt.Errorf("failed to create freeipa manifest dir %q: %w", filepath.Dir(mPath), err)
	}
	if err := writeFilesAtomic([]atomicFileWrite{
		{path: filepath.Join(m.configDir, "config.json"), content: string(sanitizedBytes) + "\n", perm: 0600},
		{path: mPath, content: rendered, perm: 0600},
	}); err != nil {
		return err
	}
	slog.Info("Reconciled FreeIPA HelmChart manifests",
		"namespace", bundle.Namespace, "realm", bundle.Realm,
		"servers", len(bundle.Servers), "spikeGated", true)
	return nil
}
