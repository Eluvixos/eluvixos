package engine

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Mail gateway daemon mediation + status (capability program slices
// 3.3/3.5). The TS compiler emits the secret-free subset plus
// /etc/axonwall/managed/mail_gateway_config.json; this manager
// mediates everything secret or live from it:
//
//   - DKIM key custody: daemon-generated RSA key, persisted 0600 at
//     /var/lib/axonwall/mail-gateway/dkim/<domain>.<selector>.key
//     (the path the Rspamd config template resolves), never
//     overwritten -- rotation is a new selector, the old key stays
//     until the operator removes it. The public TXT value is
//     persisted alongside for the record declaration/status; it is
//     never a placeholder.
//   - Relay credential: resolved by relaySecretRef NAME from
//     /var/lib/axonwall/secrets/mail-gateway/<ref>.pw, rendered to
//     /etc/postfix/sasl_passwd (0600) + postmap. Missing secret =
//     loud apply error, never unauthenticated relay attempted
//     silently under a credentialed config.
//   - ACME TLS: splits the ACME combined PEM for myhostname into
//     the managed postfix paths the compiler references. Absent
//     cert = status warning (submission TLS not yet usable), never
//     a self-signed substitute.
//   - Status: queue depth (postqueue), DKIM selector/key state,
//     record-declaration state, TLS presence.

const (
	mailGatewayManagedConfigPath = "/etc/axonwall/managed/mail_gateway_config.json"
	mailGatewayStateDir          = "/var/lib/axonwall/mail-gateway"
	mailGatewaySecretsDir        = "/var/lib/axonwall/secrets/mail-gateway"
	mailGatewayTLSDir            = "/etc/axonwall/mail-gateway"
)

type MailRecordDeclaration struct {
	Zone     string `json:"zone,omitempty"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl,omitempty"`
	Owner    string `json:"owner,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

type MailGatewayManagedConfig struct {
	Enabled           bool                    `json:"enabled"`
	Backend           string                  `json:"backend"`
	MyHostname        string                  `json:"myhostname"`
	MyDomain          string                  `json:"mydomain"`
	SMTPPort          int                     `json:"smtpPort"`
	SubmissionEnabled bool                    `json:"submissionEnabled"`
	SubmissionPort    int                     `json:"submissionPort"`
	SMTPSEnabled      bool                    `json:"smtpsEnabled"`
	SMTPSPort         int                     `json:"smtpsPort"`
	RspamdEnabled     bool                    `json:"rspamdEnabled"`
	DKIMEnabled       bool                    `json:"dkimEnabled"`
	DKIMSelector      string                  `json:"dkimSelector"`
	RelayHost         string                  `json:"relayhost"`
	RelayPort         int                     `json:"relayPort"`
	RelayUsername     string                  `json:"relayUsername"`
	RelaySecretRef    string                  `json:"relaySecretRef"`
	TLSCertPath       string                  `json:"tlsCertPath"`
	TLSKeyPath        string                  `json:"tlsKeyPath"`
	Records           []MailRecordDeclaration `json:"recordDeclarations"`
	Warnings          []string                `json:"warnings"`
}

type MailGatewayStatus struct {
	Enabled           bool                    `json:"enabled"`
	Backend           string                  `json:"backend"`
	MyHostname        string                  `json:"myhostname,omitempty"`
	MyDomain          string                  `json:"mydomain,omitempty"`
	SMTPPort          int                     `json:"smtpPort"`
	SubmissionEnabled bool                    `json:"submissionEnabled"`
	SubmissionPort    int                     `json:"submissionPort"`
	SMTPSEnabled      bool                    `json:"smtpsEnabled"`
	SMTPSPort         int                     `json:"smtpsPort"`
	PostfixRunning    bool                    `json:"postfixRunning"`
	RspamdRunning     bool                    `json:"rspamdRunning"`
	QueueDepth        int                     `json:"queueDepth"`
	QueueKnown        bool                    `json:"queueKnown"`
	DKIMEnabled       bool                    `json:"dkimEnabled"`
	DKIMSelector      string                  `json:"dkimSelector,omitempty"`
	DKIMKeyPresent    bool                    `json:"dkimKeyPresent"`
	DKIMPublicKey     string                  `json:"dkimPublicKey,omitempty"`
	RelayHost         string                  `json:"relayhost,omitempty"`
	RelayConfigured   bool                    `json:"relayConfigured"`
	TLSPresent        bool                    `json:"tlsPresent"`
	Records           []MailRecordDeclaration `json:"records"`
	Healthy           bool                    `json:"healthy"`
	StatusError       string                  `json:"statusError,omitempty"`
	Warnings          []string                `json:"warnings,omitempty"`
}

type MailGatewayManager struct {
	mu                sync.Mutex
	managedConfigPath string
	dkimDir           string
	secretsDir        string
	tlsDir            string
	postfixDir        string
	acmeCertsDir      string
	// postmapRunner and queueRunner are seams for tests.
	postmapRunner func(path string) error
	queueRunner   func() (string, error)
	unitActive    func(unit string) bool
}

func NewMailGatewayManager() *MailGatewayManager {
	return &MailGatewayManager{
		managedConfigPath: mailGatewayManagedConfigPath,
		dkimDir:           filepath.Join(mailGatewayStateDir, "dkim"),
		secretsDir:        mailGatewaySecretsDir,
		tlsDir:            mailGatewayTLSDir,
		postfixDir:        "/etc/postfix",
		acmeCertsDir:      defaultAcmeCertsDir,
		postmapRunner: func(path string) error {
			if _, err := exec.LookPath("postmap"); err != nil {
				return nil // postfix not installed yet; file is ready for first start
			}
			out, err := exec.Command("postmap", path).CombinedOutput()
			if err != nil {
				return fmt.Errorf("postmap %s: %s (%w)", path, strings.TrimSpace(string(out)), err)
			}
			return nil
		},
		queueRunner: func() (string, error) {
			out, err := exec.Command("postqueue", "-p").CombinedOutput()
			return string(out), err
		},
		unitActive: func(unit string) bool {
			return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
		},
	}
}

var mailSecretRefRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
var mailSelectorRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ApplyConfig mediates one managed-config payload. Errors are loud:
// a DKIM/relay/TLS step that cannot complete must not read as a
// successful apply.
func (m *MailGatewayManager) ApplyConfig(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var cfg MailGatewayManagedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse mail gateway managed config: %w", err)
	}
	if !cfg.Enabled {
		return nil
	}
	if cfg.DKIMEnabled {
		if _, err := m.ensureDKIMKeyLocked(cfg.MyDomain, cfg.DKIMSelector); err != nil {
			return err
		}
	}
	if err := m.mediateRelayLocked(cfg); err != nil {
		return err
	}
	if err := m.mediateTLSLocked(cfg); err != nil {
		return err
	}
	// sender_login_maps hash must exist before postfix reads it.
	mapsPath := filepath.Join(m.postfixDir, "sender_login_maps")
	if _, err := os.Stat(mapsPath); err == nil {
		if err := m.postmapRunner(mapsPath); err != nil {
			return err
		}
	}
	return nil
}

func (m *MailGatewayManager) dkimKeyPath(domain, selector string) string {
	return filepath.Join(m.dkimDir, domain+"."+selector+".key")
}

// ensureDKIMKeyLocked generates the selector key once and returns
// the DKIM TXT value. An existing key is never overwritten:
// rotation means a new selector (old signatures keep verifying
// while DNS still publishes the old selector).
func (m *MailGatewayManager) ensureDKIMKeyLocked(domain, selector string) (string, error) {
	if !mailSelectorRe.MatchString(selector) {
		return "", fmt.Errorf("invalid DKIM selector %q", selector)
	}
	if domain == "" || strings.ContainsAny(domain, "/\\ \t\r\n") {
		return "", fmt.Errorf("invalid DKIM domain %q", domain)
	}
	keyPath := m.dkimKeyPath(domain, selector)
	txtPath := strings.TrimSuffix(keyPath, ".key") + ".txt"
	if data, err := os.ReadFile(txtPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return strings.TrimSpace(string(data)), nil
		}
	}
	if _, err := os.Stat(keyPath); err == nil {
		// Key exists but TXT sidecar lost: re-derive the public
		// value from the key instead of regenerating (which would
		// invalidate published DNS).
		pub, err := dkimPublicTXTFromKeyFile(keyPath)
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(txtPath, []byte(pub+"\n"), 0644); err != nil {
			return "", fmt.Errorf("persist DKIM public TXT: %w", err)
		}
		return pub, nil
	}
	if err := os.MkdirAll(m.dkimDir, 0700); err != nil {
		return "", err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", fmt.Errorf("generate DKIM key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", fmt.Errorf("persist DKIM key: %w", err)
	}
	_ = os.Chmod(keyPath, 0600)
	pub := dkimPublicTXT(&key.PublicKey)
	if err := os.WriteFile(txtPath, []byte(pub+"\n"), 0644); err != nil {
		return "", fmt.Errorf("persist DKIM public TXT: %w", err)
	}
	log.Printf("[MailGateway] Generated DKIM key for selector %s (domain %s); publish %s._domainkey TXT", selector, domain, selector)
	return pub, nil
}

func dkimPublicTXT(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

func dkimPublicTXTFromKeyFile(keyPath string) (string, error) {
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", fmt.Errorf("DKIM key %s is not PEM; refusing to regenerate over it", keyPath)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		parsed, perr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if perr != nil {
			return "", fmt.Errorf("parse DKIM key %s: %w", keyPath, err)
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return "", fmt.Errorf("DKIM key %s is not RSA", keyPath)
		}
		key = rsaKey
	}
	return dkimPublicTXT(&key.PublicKey), nil
}

// mediateRelayLocked renders sasl_passwd from the secret ref, or
// removes a stale one when relay auth is no longer configured.
func (m *MailGatewayManager) mediateRelayLocked(cfg MailGatewayManagedConfig) error {
	saslPath := filepath.Join(m.postfixDir, "sasl_passwd")
	if cfg.RelayHost == "" || cfg.RelayUsername == "" {
		_ = os.Remove(saslPath)
		_ = os.Remove(saslPath + ".db")
		return nil
	}
	if !mailSecretRefRe.MatchString(cfg.RelaySecretRef) {
		return fmt.Errorf("relay authentication configured but relaySecretRef %q is not a valid secret name; refusing unauthenticated relay", cfg.RelaySecretRef)
	}
	secretPath := filepath.Join(m.secretsDir, cfg.RelaySecretRef+".pw")
	data, err := os.ReadFile(secretPath)
	if err != nil {
		return fmt.Errorf("relay secret %q not provisioned (%s): %w; refusing unauthenticated relay", cfg.RelaySecretRef, secretPath, err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" || strings.ContainsAny(secret, "\r\n") {
		return fmt.Errorf("relay secret %q is empty or malformed; refusing unauthenticated relay", cfg.RelaySecretRef)
	}
	port := cfg.RelayPort
	if port < 1 || port > 65535 {
		port = 587
	}
	if err := os.MkdirAll(m.postfixDir, 0755); err != nil {
		return err
	}
	content := fmt.Sprintf("[%s]:%d %s:%s\n", cfg.RelayHost, port, cfg.RelayUsername, secret)
	if err := os.WriteFile(saslPath, []byte(content), 0600); err != nil {
		return fmt.Errorf("write sasl_passwd: %w", err)
	}
	_ = os.Chmod(saslPath, 0600)
	return m.postmapRunner(saslPath)
}

// mediateTLSLocked splits the ACME combined PEM for myhostname into
// the managed postfix TLS paths. Operator-supplied paths are left
// alone. Absent ACME cert is not an apply error (ACME may still be
// issuing) -- status carries the warning.
func (m *MailGatewayManager) mediateTLSLocked(cfg MailGatewayManagedConfig) error {
	if !(cfg.SubmissionEnabled || cfg.SMTPSEnabled) {
		return nil
	}
	managedCert := filepath.Join(m.tlsDir, "tls.crt")
	managedKey := filepath.Join(m.tlsDir, "tls.key")
	if cfg.TLSCertPath != "" && cfg.TLSCertPath != managedCert {
		return nil // operator paths; compiler already references them
	}
	stem := sanitizeCertStem(cfg.MyHostname)
	if stem == "" {
		return nil
	}
	combined, err := os.ReadFile(filepath.Join(m.acmeCertsDir, stem+".pem"))
	if err != nil {
		return nil // status warns; ACME issuance may be pending
	}
	var certPEM, keyPEM []byte
	rest := combined
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		encoded := pem.EncodeToMemory(block)
		if strings.Contains(block.Type, "PRIVATE KEY") {
			keyPEM = append(keyPEM, encoded...)
		} else if block.Type == "CERTIFICATE" {
			certPEM = append(certPEM, encoded...)
		}
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return fmt.Errorf("ACME combined PEM for %s lacks certificate or key; submission TLS not wired", cfg.MyHostname)
	}
	if err := os.MkdirAll(m.tlsDir, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(managedCert, certPEM, 0644); err != nil {
		return fmt.Errorf("write mail TLS cert: %w", err)
	}
	if err := os.WriteFile(managedKey, keyPEM, 0600); err != nil {
		return fmt.Errorf("write mail TLS key: %w", err)
	}
	_ = os.Chmod(managedKey, 0600)
	return nil
}

func (m *MailGatewayManager) loadManagedConfig() (*MailGatewayManagedConfig, error) {
	data, err := os.ReadFile(m.managedConfigPath)
	if err != nil {
		return nil, err
	}
	var cfg MailGatewayManagedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", m.managedConfigPath, err)
	}
	return &cfg, nil
}

// parsePostqueueDepth counts queued messages from `postqueue -p`
// output ("Mail queue is empty" or a "-- N Kbytes in M Requests --"
// trailer; fall back to counting queue-id lines).
func parsePostqueueDepth(out string) int {
	if strings.Contains(out, "Mail queue is empty") {
		return 0
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") && strings.Contains(line, "Requests") {
			fields := strings.Fields(line)
			for i, f := range fields {
				if f == "in" && i+1 < len(fields) {
					var n int
					if _, err := fmt.Sscanf(fields[i+1], "%d", &n); err == nil {
						return n
					}
				}
			}
		}
	}
	count := 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && len(fields[0]) >= 6 && !strings.Contains(fields[0], "@") {
			if _, err := fmt.Sscanf(fields[1], "%d", new(int)); err == nil {
				count++
			}
		}
	}
	return count
}

func (m *MailGatewayManager) GetStatus() MailGatewayStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, err := m.loadManagedConfig()
	if err != nil {
		// No managed config = feature never enabled. That is a
		// healthy disabled state, not an error.
		return MailGatewayStatus{Enabled: false, Backend: "mail-gateway", SMTPPort: 25, SubmissionPort: 587, SMTPSPort: 465, Records: []MailRecordDeclaration{}, Healthy: true}
	}
	status := MailGatewayStatus{
		Enabled:           cfg.Enabled,
		Backend:           cfg.Backend,
		MyHostname:        cfg.MyHostname,
		MyDomain:          cfg.MyDomain,
		SMTPPort:          cfg.SMTPPort,
		SubmissionEnabled: cfg.SubmissionEnabled,
		SubmissionPort:    cfg.SubmissionPort,
		SMTPSEnabled:      cfg.SMTPSEnabled,
		SMTPSPort:         cfg.SMTPSPort,
		DKIMEnabled:       cfg.DKIMEnabled,
		DKIMSelector:      cfg.DKIMSelector,
		RelayHost:         cfg.RelayHost,
		Records:           cfg.Records,
		Warnings:          append([]string{}, cfg.Warnings...),
	}
	if status.Backend == "" {
		status.Backend = "mail-gateway"
	}
	if status.Records == nil {
		status.Records = []MailRecordDeclaration{}
	}
	if !cfg.Enabled {
		status.Healthy = true
		return status
	}
	status.PostfixRunning = m.unitActive("postfix")
	status.RspamdRunning = m.unitActive("rspamd")
	if out, qerr := m.queueRunner(); qerr == nil {
		status.QueueDepth = parsePostqueueDepth(out)
		status.QueueKnown = true
	} else {
		status.Warnings = append(status.Warnings, "postqueue unavailable; queue depth unknown")
	}
	if cfg.DKIMEnabled {
		keyPath := m.dkimKeyPath(cfg.MyDomain, cfg.DKIMSelector)
		if _, err := os.Stat(keyPath); err == nil {
			status.DKIMKeyPresent = true
			if data, err := os.ReadFile(strings.TrimSuffix(keyPath, ".key") + ".txt"); err == nil {
				status.DKIMPublicKey = strings.TrimSpace(string(data))
			}
		} else {
			status.Warnings = append(status.Warnings, "DKIM enabled but no key for selector "+cfg.DKIMSelector+" yet; signing inactive until apply provisions it")
		}
	}
	if cfg.RelayHost != "" && cfg.RelayUsername != "" {
		if _, err := os.Stat(filepath.Join(m.postfixDir, "sasl_passwd")); err == nil {
			status.RelayConfigured = true
		} else {
			status.Warnings = append(status.Warnings, "relay authentication configured but sasl_passwd not rendered; check relay secret ref "+cfg.RelaySecretRef)
		}
	}
	if cfg.SubmissionEnabled || cfg.SMTPSEnabled {
		certPath := cfg.TLSCertPath
		if certPath == "" {
			certPath = filepath.Join(m.tlsDir, "tls.crt")
		}
		if _, err := os.Stat(certPath); err == nil {
			status.TLSPresent = true
		} else {
			status.Warnings = append(status.Warnings, "submission enabled but TLS certificate "+certPath+" is absent; AUTH will refuse until ACME/operator cert wiring supplies it")
		}
	}
	status.Healthy = status.PostfixRunning && (!cfg.RspamdEnabled || status.RspamdRunning)
	if !status.Healthy {
		status.StatusError = "mail gateway units not running (postfix/rspamd)"
	}
	return status
}
