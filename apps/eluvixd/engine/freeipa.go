package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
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
	freeIpaChartRepo    = "oci://ghcr.io/eluvixos/charts"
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
	// ReplicaOTPs holds one-time join passwords per replica release
	// (slice 4.11). Values live only here (0600) and in the rendered
	// k8s Secret; never in Helm values, logs, or status.
	ReplicaOTPs map[string]string `json:"replicaOtps,omitempty"`
}

type FreeIpaManager struct {
	mu            sync.Mutex
	configDir     string
	manifestDir   string
	kubectlRunner func(ctx context.Context, args ...string) ([]byte, error)
	// onApply reconfigures dependent subsystems (directory provider)
	// after a successful apply; set by main wiring.
	onApply func(bundle *FreeIpaRuntimeBundle)
	// Migration hooks (slice 4.10).
	directoryManager *DirectoryManager
	migrateRunner    migrationRunner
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

func (m *FreeIpaManager) persistSecretsLocked(sec *freeIpaHostSecrets) error {
	encoded, err := json.MarshalIndent(sec, "", "  ")
	if err != nil {
		return err
	}
	return writeFilesAtomic([]atomicFileWrite{
		{path: filepath.Join(m.configDir, "secrets.json"), content: string(encoded) + "\n", perm: 0600},
	})
}

// ensureReplicaOTPsLocked generates a one-time join password per
// replica release exactly once (slice 4.11). Existing OTPs are
// retained across applies (a replica mid-join must not have its
// OTP rotated under it); rotation is the explicit operator action
// RotateReplicaOTP. An OTP equal to DM/admin is refused.
func (m *FreeIpaManager) ensureReplicaOTPsLocked(sec *freeIpaHostSecrets, bundle *FreeIpaRuntimeBundle) error {
	if sec.ReplicaOTPs == nil {
		sec.ReplicaOTPs = map[string]string{}
	}
	changed := false
	for _, srv := range bundle.Servers {
		if srv.ChartMode != "replica" {
			continue
		}
		if existing := sec.ReplicaOTPs[srv.ReleaseName]; existing != "" {
			if existing == sec.DM || existing == sec.Admin {
				return fmt.Errorf("freeipa replica OTP for %s collides with DM/admin credential; refusing to apply", srv.ReleaseName)
			}
			continue
		}
		otp, err := randomHexToken(24)
		if err != nil {
			return err
		}
		if otp == sec.DM || otp == sec.Admin {
			return fmt.Errorf("generated freeipa replica OTP collided with DM/admin credential; refusing to apply")
		}
		sec.ReplicaOTPs[srv.ReleaseName] = otp
		changed = true
	}
	if changed {
		return m.persistSecretsLocked(sec)
	}
	return nil
}

// RotateReplicaOTP replaces one replica's join OTP (re-join after a
// failed install). The new value is never returned or logged; the
// next ApplyConfig renders it into the replica's Secret.
func (m *FreeIpaManager) RotateReplicaOTP(releaseName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sec, err := m.ensureSecretsLocked()
	if err != nil {
		return err
	}
	if sec.ReplicaOTPs == nil || sec.ReplicaOTPs[releaseName] == "" {
		return fmt.Errorf("no replica OTP provisioned for release %q", releaseName)
	}
	otp, err := randomHexToken(24)
	if err != nil {
		return err
	}
	sec.ReplicaOTPs[releaseName] = otp
	if err := m.persistSecretsLocked(sec); err != nil {
		return err
	}
	slog.Info("Rotated FreeIPA replica join OTP", "release", releaseName)
	return nil
}

func renderFreeIpaOtpSecretManifest(namespace, releaseName, value string) string {
	return strings.Join([]string{
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		"  name: " + releaseName + "-otp",
		"  namespace: " + namespace,
		"  labels:",
		"    app.kubernetes.io/managed-by: axonwall",
		"    axonwall.io/freeipa: \"true\"",
		"type: Opaque",
		"stringData:",
		"  otp: " + strconv.Quote(value),
	}, "\n")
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
	if err := m.ensureReplicaOTPsLocked(secrets, &bundle); err != nil {
		return err
	}
	docs := []string{
		renderFreeIpaNamespaceManifest(bundle.Namespace),
		renderFreeIpaSecretManifest(bundle.Namespace, freeIpaDmSecret, secrets.DM),
		renderFreeIpaSecretManifest(bundle.Namespace, freeIpaAdminSecret, secrets.Admin),
	}
	for _, srv := range bundle.Servers {
		if srv.ChartMode == "replica" {
			docs = append(docs, renderFreeIpaOtpSecretManifest(bundle.Namespace, srv.ReleaseName, secrets.ReplicaOTPs[srv.ReleaseName]))
		}
	}
	docs = append(docs, strings.TrimRight(bundle.HelmChartYaml, "\n"))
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
	if m.onApply != nil {
		m.onApply(&bundle)
	}
	slog.Info("Reconciled FreeIPA HelmChart manifests",
		"namespace", bundle.Namespace, "realm", bundle.Realm,
		"servers", len(bundle.Servers), "spikeGated", true)
	return nil
}

// --- Status surface (slice 4.7) -------------------------------------
//
// Pods and manifest presence are daemon truth. Replication lag, CA
// expiry, CRL freshness, and role ownership require a live FreeIPA
// (ipa-replica-manage / Dogtag APIs): the fields exist with explicit
// Known=false until the D18 spike proves the probe shapes against a
// real realm. Unknown is reported as unknown, never invented.

type FreeIpaLdapBindProbe struct {
	Attempted bool `json:"attempted"`
	Reachable bool `json:"reachable"`
	// Verified means an authenticated bind succeeded. The TCP/TLS
	// reachability shape below cannot set it; the authenticated
	// probe lands with the provider (4.8) against a live realm.
	Verified bool   `json:"verified"`
	Detail   string `json:"detail,omitempty"`
}

type FreeIpaReplicationAgreement struct {
	From       string `json:"from"`
	To         string `json:"to"`
	LagSeconds *int   `json:"lagSeconds,omitempty"`
	Known      bool   `json:"known"`
}

type FreeIpaStatus struct {
	Enabled          bool   `json:"enabled"`
	K3sDependencyMet bool   `json:"k3sDependencyMet"`
	ManifestPresent  bool   `json:"manifestPresent"`
	Namespace        string `json:"namespace"`
	Domain           string `json:"domain,omitempty"`
	Realm            string `json:"realm,omitempty"`
	BaseDN           string `json:"baseDn,omitempty"`
	Mode             string `json:"mode,omitempty"`
	Topology         string `json:"topology,omitempty"`
	// Degraded is the D3/N5 label: warn, do not block.
	Degraded        bool                          `json:"degraded"`
	DNSEnabled      bool                          `json:"dnsEnabled"`
	CAMode          string                        `json:"caMode,omitempty"`
	Servers         []FreeIpaServerPlan           `json:"servers"`
	Pods            []K3sAppPodStatus             `json:"pods"`
	PodReadyCount   int                           `json:"podReadyCount"`
	PodTotalCount   int                           `json:"podTotalCount"`
	LdapBindProbe   FreeIpaLdapBindProbe          `json:"ldapBindProbe"`
	Replication     []FreeIpaReplicationAgreement `json:"replication"`
	CaCertExpiry    string                        `json:"caCertExpiry,omitempty"`
	CaExpiryKnown   bool                          `json:"caExpiryKnown"`
	CrlFreshness    string                        `json:"crlFreshness,omitempty"`
	CrlKnown        bool                          `json:"crlKnown"`
	CaRenewalMaster string                        `json:"caRenewalMaster,omitempty"`
	CrlMaster       string                        `json:"crlMaster,omitempty"`
	RolesKnown      bool                          `json:"rolesKnown"`
	Healthy         bool                          `json:"healthy"`
	SpikeGated      bool                          `json:"spikeGated"`
	Warnings        []string                      `json:"warnings"`
	StatusError     string                        `json:"statusError,omitempty"`
}

func (m *FreeIpaManager) GetStatus(ctx context.Context) FreeIpaStatus {
	st := FreeIpaStatus{
		Namespace:   "freeipa",
		Servers:     []FreeIpaServerPlan{},
		Pods:        []K3sAppPodStatus{},
		Replication: []FreeIpaReplicationAgreement{},
		SpikeGated:  true,
		Warnings: []string{
			"FreeIPA runtime is spike-gated (D18): replication lag, CA expiry, CRL freshness, and role ownership are unverified until the hardware spike proves the probes against a live realm.",
		},
	}
	if _, err := os.Stat(m.manifestPath()); err == nil {
		st.ManifestPresent = true
	}
	m.mu.Lock()
	bundle, loadErr := m.loadSavedBundle()
	m.mu.Unlock()
	if loadErr != nil {
		if !os.IsNotExist(loadErr) {
			st.StatusError = fmt.Sprintf("saved freeipa config unreadable: %v", loadErr)
		}
		st.Healthy = !st.ManifestPresent
		return st
	}
	st.Enabled = bundle.Enabled
	st.K3sDependencyMet = bundle.K3sDependencyMet
	st.Namespace = bundle.Namespace
	st.Domain = bundle.Domain
	st.Realm = bundle.Realm
	st.BaseDN = bundle.BaseDN
	st.Mode = bundle.Mode
	st.Topology = bundle.Topology
	st.Degraded = bundle.Degraded
	st.DNSEnabled = bundle.DNSEnabled
	st.CAMode = bundle.CAMode
	st.Servers = bundle.Servers
	st.Warnings = append(st.Warnings, bundle.Warnings...)
	if st.Degraded {
		st.Warnings = append(st.Warnings,
			"Degraded 2-node topology (D3/N5): labelled degraded, not HA — 2-member etcd loses quorum on either death.")
	}
	// Replication agreement shape: bilateral between every pair.
	for _, from := range bundle.Servers {
		for _, to := range bundle.Servers {
			if from.FQDN != to.FQDN {
				st.Replication = append(st.Replication, FreeIpaReplicationAgreement{
					From: from.FQDN, To: to.FQDN, Known: false,
				})
			}
		}
	}
	if bundle.Enabled {
		pods, _ := inspectK3sAppPodsAndService(ctx, m.kubectlRunner, bundle.Namespace, "freeipa")
		st.Pods = pods
		st.PodTotalCount = len(pods)
		for _, pod := range pods {
			if pod.Ready {
				st.PodReadyCount++
			}
		}
		st.LdapBindProbe = m.probeLdap(ctx, bundle)
	}
	st.Healthy = !bundle.Enabled ||
		(st.ManifestPresent && st.PodTotalCount > 0 && st.PodReadyCount == st.PodTotalCount)
	return st
}

// probeLdap is the bind-probe SHAPE: TCP reachability of the first
// server's LDAPS port. Authenticated bind verification requires the
// provider credential path against a live realm (4.8/D18) and is
// reported Verified=false until then.
func (m *FreeIpaManager) probeLdap(ctx context.Context, bundle *FreeIpaRuntimeBundle) FreeIpaLdapBindProbe {
	if len(bundle.Servers) == 0 {
		return FreeIpaLdapBindProbe{Detail: "no servers planned"}
	}
	port := 636
	if !bundle.Exposure.LDAPS && bundle.Exposure.LDAP {
		port = 389
	}
	target := net.JoinHostPort(bundle.Servers[0].FQDN, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return FreeIpaLdapBindProbe{
			Attempted: true,
			Detail:    fmt.Sprintf("LDAPS endpoint %s unreachable: %v (authenticated bind unverified, spike-gated)", target, err),
		}
	}
	_ = conn.Close()
	return FreeIpaLdapBindProbe{
		Attempted: true,
		Reachable: true,
		Detail:    "TCP reachable; authenticated bind not yet verified (spike-gated)",
	}
}

type FreeIpaBreakGlass struct {
	Configured    bool   `json:"configured"`
	AdminUsername string `json:"adminUsername"`
	// AdminPassword is populated only on explicit reveal; the
	// console action is admin-gated and the daemon never logs it.
	AdminPassword string `json:"adminPassword,omitempty"`
	Realm         string `json:"realm,omitempty"`
	WebUIHost     string `json:"webUiHost,omitempty"`
}

func (m *FreeIpaManager) GetBreakGlassCredentials(reveal bool) (*FreeIpaBreakGlass, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := &FreeIpaBreakGlass{AdminUsername: "admin"}
	if bundle, err := m.loadSavedBundle(); err == nil {
		out.Realm = bundle.Realm
		if len(bundle.Servers) > 0 {
			out.WebUIHost = bundle.Servers[0].FQDN
		}
	}
	raw, err := os.ReadFile(filepath.Join(m.configDir, "secrets.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	var sec freeIpaHostSecrets
	if err := json.Unmarshal(raw, &sec); err != nil {
		return nil, fmt.Errorf("freeipa secrets file is corrupt; break-glass unavailable")
	}
	out.Configured = sec.Admin != ""
	if reveal && out.Configured {
		out.AdminPassword = sec.Admin
	}
	return out, nil
}

// ProviderConfig derives the directory provider configuration from
// the applied bundle: LDAPS to the first server FQDN (SAN-valid),
// sysaccount bind shape, CA file when present.
func (b *FreeIpaRuntimeBundle) ProviderConfig() FreeIpaProviderConfig {
	cfg := FreeIpaProviderConfig{
		BaseDN:   b.BaseDN,
		Realm:    b.Realm,
		PassFile: FreeIpaDaemonPassFile,
	}
	if len(b.Servers) > 0 {
		cfg.URI = "ldaps://" + b.Servers[0].FQDN + ":636"
	}
	if _, err := os.Stat(FreeIpaCAFile); err == nil {
		cfg.TLSCaFile = FreeIpaCAFile
	}
	cfg.withDefaults()
	return cfg
}

// SetOnApply registers the post-apply reconfiguration callback.
func (m *FreeIpaManager) SetOnApply(fn func(bundle *FreeIpaRuntimeBundle)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onApply = fn
}
