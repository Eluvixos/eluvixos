package engine

// DNS authority daemon mediation + status (capability program slice
// 1.7, design D9).
//
// The console-side compiler emits the secret-free subset (named.conf
// with daemon-managed marker blocks, static zone files, and
// /etc/axonwall/managed/dns_authority_config.json). This manager is
// the daemon half that compiler cannot be:
//
//   - TSIG secret: generated once, persisted 0600 under the daemon
//     state dir, injected into named.conf's marker block and into the
//     Kea D2 config (0600). The secret value never appears in
//     DesiredState, the managed config, status, or logs.
//   - Dynamic-zone seeds: written ONLY when the target file does not
//     exist. BIND's journal owns dynamic zones from then on;
//     regeneration must never overwrite DHCP-registered names
//     (journal-preservation negative control in the test).
//   - SOA serial: persisted and monotonically increasing; bumped
//     when static zone content changes, rewritten into the zone
//     files the compiler emitted with a placeholder serial.
//   - Status: unit state, zone serials, dynamic record/journal
//     counters, and fail-closed health -- BIND down while enabled
//     means Unbound's forward target is dead, and that must be
//     visible, not silent.
//
// Live behaviour (named answering, RFC 2136 updates landing) is
// unverified in the sandbox: no BIND/Kea here. The file mediation
// and status shaping are unit-tested.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dnsAuthorityManagedConfigPath = "/etc/axonwall/managed/dns_authority_config.json"
	dnsAuthorityNamedConfPath     = "/etc/bind/named.conf"
	dnsAuthorityZoneDir           = "/var/lib/bind/axonwall/zones"
	dnsAuthorityDynamicDir        = "/var/lib/bind/axonwall/dynamic"
	dnsAuthorityKeaDdnsConfPath   = "/etc/kea/kea-dhcp-ddns.conf"
)

// DnsAuthorityManagedConfig is the secret-free config the compiler
// emits (dnsAuthorityManagedConfig in the lib). Key NAME only.
type DnsAuthorityManagedConfig struct {
	Enabled          bool     `json:"enabled"`
	Backend          string   `json:"backend"`
	ListenPort       int      `json:"listenPort"`
	StaticZones      []string `json:"staticZones"`
	DynamicZones     []string `json:"dynamicZones"`
	ReverseZones     []string `json:"reverseZones"`
	DynamicSubdomain string   `json:"dynamicSubdomain"`
	TsigKeyName      string   `json:"tsigKeyName"`
	SecondaryServers []string `json:"secondaryServers"`
}

type DnsAuthorityZoneStatus struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"` // static | dynamic | reverse
	Serial       uint32 `json:"serial,omitempty"`
	Records      int    `json:"records"`
	JournalBytes int64  `json:"journalBytes,omitempty"`
	LastUpdate   string `json:"lastUpdate,omitempty"`
}

type DnsAuthorityStatus struct {
	Enabled        bool                     `json:"enabled"`
	Backend        string                   `json:"backend"`
	ListenPort     int                      `json:"listenPort"`
	BindRunning    bool                     `json:"bindRunning"`
	KeaDdnsRunning bool                     `json:"keaDdnsRunning"`
	TsigKeyName    string                   `json:"tsigKeyName,omitempty"`
	TsigConfigured bool                     `json:"tsigConfigured"`
	Zones          []DnsAuthorityZoneStatus `json:"zones"`
	DynamicRecords int                      `json:"dynamicRecords"`
	Healthy        bool                     `json:"healthy"`
	StatusError    string                   `json:"statusError,omitempty"`
	Warnings       []string                 `json:"warnings,omitempty"`
}

type DnsAuthorityManager struct {
	mu                sync.Mutex
	stateDir          string
	managedConfigPath string
	namedConfPath     string
	zoneDir           string
	dynamicDir        string
	keaDdnsConfPath   string
	// unitActive is injectable for tests; nil uses systemctl.
	unitActive func(unit string) bool
}

func NewDnsAuthorityManager(stateDir string) *DnsAuthorityManager {
	return &DnsAuthorityManager{
		stateDir:          stateDir,
		managedConfigPath: dnsAuthorityManagedConfigPath,
		namedConfPath:     dnsAuthorityNamedConfPath,
		zoneDir:           dnsAuthorityZoneDir,
		dynamicDir:        dnsAuthorityDynamicDir,
		keaDdnsConfPath:   dnsAuthorityKeaDdnsConfPath,
	}
}

func (m *DnsAuthorityManager) isUnitActive(unit string) bool {
	if m.unitActive != nil {
		return m.unitActive(unit)
	}
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func (m *DnsAuthorityManager) loadManagedConfig() (*DnsAuthorityManagedConfig, error) {
	data, err := os.ReadFile(m.managedConfigPath)
	if err != nil {
		return nil, err
	}
	var cfg DnsAuthorityManagedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", m.managedConfigPath, err)
	}
	return &cfg, nil
}

// ApplyConfig is the bundle-apply entry point (dns_authority_config.json),
// following the netbox/librenms manager shape. The bundle has already
// written named.conf + static zones; mediation fills the daemon-only
// parts. A disabled config is a no-op (data retained: dynamic zones,
// journals, and the TSIG secret are never deleted on disable).
func (m *DnsAuthorityManager) ApplyConfig(data []byte) error {
	var cfg DnsAuthorityManagedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse dns_authority_config.json: %w", err)
	}
	if !cfg.Enabled || cfg.Backend == "freeipa" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureRuntimeLocked(&cfg)
}

func (m *DnsAuthorityManager) ensureRuntimeLocked(cfg *DnsAuthorityManagedConfig) error {
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(m.zoneDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(m.dynamicDir, 0o755); err != nil {
		return err
	}
	// BIND (user bind/named) must write journals in the dynamic tree.
	chownToBindUser(m.dynamicDir)

	secret, err := m.ensureTsigSecretLocked()
	if err != nil {
		return err
	}
	if err := m.seedDynamicZonesLocked(cfg); err != nil {
		return err
	}
	if err := m.bumpSerialLocked(cfg); err != nil {
		return err
	}
	if err := m.mediateNamedConfLocked(cfg, secret); err != nil {
		return err
	}
	return m.writeKeaDdnsConfLocked(cfg, secret)
}

func chownToBindUser(dir string) {
	for _, name := range []string{"bind", "named"} {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		uid, err1 := strconv.Atoi(u.Uid)
		gid, err2 := strconv.Atoi(u.Gid)
		if err1 == nil && err2 == nil {
			_ = os.Chown(dir, uid, gid)
			return
		}
	}
}

// ensureTsigSecretLocked returns the persisted TSIG secret,
// generating it on first use. Fail-closed: an existing but invalid
// secret file is an error, never silently regenerated (regeneration
// would break every secondary/DDNS client holding the old key
// without anyone noticing).
func (m *DnsAuthorityManager) ensureTsigSecretLocked() (string, error) {
	path := filepath.Join(m.stateDir, "tsig-secret")
	data, err := os.ReadFile(path)
	if err == nil {
		secret := strings.TrimSpace(string(data))
		if !validTsigSecret(secret) {
			return "", fmt.Errorf("persisted TSIG secret at %s is invalid; refusing to regenerate silently", path)
		}
		return secret, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := base64.StdEncoding.EncodeToString(raw)
	if err := writeSecretFile(path, []byte(secret+"\n"), 0o600); err != nil {
		return "", err
	}
	return secret, nil
}

func validTsigSecret(secret string) bool {
	if len(secret) < 24 {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(secret)
	return err == nil
}

// seedDynamicZonesLocked writes seed zone files ONLY when absent.
// Existing files (and their journals) are BIND-owned dynamic data.
func (m *DnsAuthorityManager) seedDynamicZonesLocked(cfg *DnsAuthorityManagedConfig) error {
	for _, zone := range cfg.DynamicZones {
		path := filepath.Join(m.dynamicDir, "db."+zone)
		if _, err := os.Stat(path); err == nil {
			continue // journal-preservation: never overwrite
		} else if !os.IsNotExist(err) {
			return err
		}
		seed := fmt.Sprintf(
			"; Zone %s - seeded by Axonwall dns-authority plugin; BIND journal owns this zone. Do not edit or regenerate.\n"+
				"$ORIGIN %s.\n$TTL 300\n"+
				"@ IN SOA ns1.%s. hostmaster.%s. ( 1 3600 600 604800 300 )\n"+
				"@ 300 IN NS ns1.%s.\n",
			zone, zone, zone, zone, zone,
		)
		if err := os.WriteFile(path, []byte(seed), 0o644); err != nil {
			return err
		}
		chownToBindUser(path)
	}
	return nil
}

type dnsAuthoritySerialState struct {
	Serial uint32 `json:"serial"`
	Hash   string `json:"hash"`
}

var soaSerialRe = regexp.MustCompile(`(@ IN SOA \S+ \S+ \( )(\d+)( )`)

// bumpSerialLocked persists a monotonically increasing SOA serial:
// unchanged static content keeps the serial, changed content bumps
// it, and the serial is rewritten into the compiler-emitted zone
// files (which carry a placeholder).
func (m *DnsAuthorityManager) bumpSerialLocked(cfg *DnsAuthorityManagedConfig) error {
	contents := map[string]string{}
	h := sha256.New()
	zones := append([]string{}, cfg.StaticZones...)
	sort.Strings(zones)
	for _, zone := range zones {
		data, err := os.ReadFile(filepath.Join(m.zoneDir, "db."+zone))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		normalized := soaSerialRe.ReplaceAllString(string(data), "${1}SERIAL${3}")
		contents[zone] = string(data)
		h.Write([]byte(zone))
		h.Write([]byte(normalized))
	}
	hash := hex.EncodeToString(h.Sum(nil))

	statePath := filepath.Join(m.stateDir, "serial.json")
	var state dnsAuthoritySerialState
	if data, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(data, &state)
	}
	if state.Serial == 0 {
		state.Serial = 1
	}
	if state.Hash != "" && state.Hash != hash {
		state.Serial++
	}
	state.Hash = hash
	encoded, _ := json.Marshal(state)
	if err := writeSecretFile(statePath, encoded, 0o600); err != nil {
		return err
	}
	for zone, content := range contents {
		updated := soaSerialRe.ReplaceAllString(
			content,
			"${1}"+strconv.FormatUint(uint64(state.Serial), 10)+"${3}",
		)
		if updated != content {
			if err := os.WriteFile(filepath.Join(m.zoneDir, "db."+zone), []byte(updated), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

var (
	tsigBlockRe   = regexp.MustCompile(`(?s)// BEGIN axonwall tsig \(daemon-managed\)\n.*?// END axonwall tsig`)
	policyBlockRe = regexp.MustCompile(`(?s)\t// BEGIN axonwall update-policy \(daemon-managed\)\n\t// END axonwall update-policy`)
)

// mediateNamedConfLocked fills the compiler's marker blocks with the
// TSIG key and per-dynamic-zone update-policy. Idempotent: re-running
// replaces the blocks with identical content. A named.conf without
// markers (secret supplied at compile time) is left alone.
func (m *DnsAuthorityManager) mediateNamedConfLocked(cfg *DnsAuthorityManagedConfig, secret string) error {
	data, err := os.ReadFile(m.namedConfPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	conf := string(data)
	keyName := cfg.TsigKeyName
	if keyName == "" {
		keyName = "axonwall-ddns"
	}
	keyBlock := "// BEGIN axonwall tsig (daemon-managed)\n" +
		"key \"" + keyName + "\" {\n" +
		"\talgorithm hmac-sha256;\n" +
		"\tsecret \"" + secret + "\";\n" +
		"};\n" +
		"// END axonwall tsig"
	conf = tsigBlockRe.ReplaceAllString(conf, keyBlock)
	policy := "\t// BEGIN axonwall update-policy (daemon-managed)\n" +
		"\tupdate-policy { grant \"" + keyName + "\" zonesub ANY; };\n" +
		"\t// END axonwall update-policy"
	conf = policyBlockRe.ReplaceAllString(conf, policy)
	// named.conf carries the TSIG secret once mediated (or already
	// did, when the secret was supplied at compile time and there
	// are no markers): 0640, bind-readable via group where the
	// distro arranges it; never world-readable. The mode is
	// enforced even when the content is unchanged — the compiler
	// writes this file 0644, and os.WriteFile's perm would not
	// tighten a pre-existing file.
	if conf != string(data) {
		return writeSecretFile(m.namedConfPath, []byte(conf), 0o640)
	}
	return os.Chmod(m.namedConfPath, 0o640)
}

// writeKeaDdnsConfLocked writes the Kea D2 config (0600: it carries
// the TSIG secret), matching compileKeaDdnsConf in the lib.
func (m *DnsAuthorityManager) writeKeaDdnsConfLocked(cfg *DnsAuthorityManagedConfig, secret string) error {
	if len(cfg.DynamicZones) == 0 {
		return nil
	}
	keyName := cfg.TsigKeyName
	if keyName == "" {
		keyName = "axonwall-ddns"
	}
	port := cfg.ListenPort
	if port == 0 {
		port = 5354
	}
	domain := func(name string) map[string]any {
		return map[string]any{
			"name":        name + ".",
			"key-name":    keyName,
			"dns-servers": []map[string]any{{"ip-address": "127.0.0.1", "port": port}},
		}
	}
	var forward, reverse []map[string]any
	for _, zone := range cfg.DynamicZones {
		if strings.HasSuffix(zone, ".in-addr.arpa") || strings.HasSuffix(zone, ".ip6.arpa") {
			reverse = append(reverse, domain(zone))
		} else {
			forward = append(forward, domain(zone))
		}
	}
	if forward == nil {
		forward = []map[string]any{}
	}
	if reverse == nil {
		reverse = []map[string]any{}
	}
	conf := map[string]any{
		"DhcpDdns": map[string]any{
			"ip-address":         "127.0.0.1",
			"port":               53001,
			"dns-server-timeout": 500,
			"ncr-protocol":       "UDP",
			"ncr-format":         "JSON",
			"tsig-keys": []map[string]any{
				{"name": keyName, "algorithm": "HMAC-SHA256", "secret": secret},
			},
			"forward-ddns": map[string]any{"ddns-domains": forward},
			"reverse-ddns": map[string]any{"ddns-domains": reverse},
		},
	}
	encoded, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.keaDdnsConfPath), 0o755); err != nil {
		return err
	}
	return writeSecretFile(m.keaDdnsConfPath, append(encoded, '\n'), 0o600)
}

// GetStatus reports unit state, zone serials, and dynamic counters.
// Fail-closed: enabled + BIND down = unhealthy with the reason named
// (Unbound forwards internal zones to a dead side port).
func (m *DnsAuthorityManager) GetStatus(ctx context.Context) DnsAuthorityStatus {
	status := DnsAuthorityStatus{Zones: []DnsAuthorityZoneStatus{}}
	cfg, err := m.loadManagedConfig()
	if err != nil {
		// No managed config = feature never enabled. That is a
		// healthy disabled state, not an error.
		status.Healthy = true
		return status
	}
	status.Enabled = cfg.Enabled && cfg.Backend != "freeipa"
	status.Backend = cfg.Backend
	status.ListenPort = cfg.ListenPort
	if status.ListenPort == 0 {
		status.ListenPort = 5354
	}
	status.TsigKeyName = cfg.TsigKeyName
	if _, err := os.Stat(filepath.Join(m.stateDir, "tsig-secret")); err == nil {
		status.TsigConfigured = true
	}
	status.BindRunning = m.isUnitActive("bind9") || m.isUnitActive("named")
	status.KeaDdnsRunning = m.isUnitActive("kea-dhcp-ddns-server") || m.isUnitActive("kea-dhcp-ddns")

	reverse := map[string]bool{}
	for _, z := range cfg.ReverseZones {
		reverse[z] = true
	}
	for _, zone := range cfg.StaticZones {
		status.Zones = append(status.Zones, m.zoneStatus(zone, "static", m.zoneDir))
	}
	for _, zone := range cfg.DynamicZones {
		kind := "dynamic"
		if reverse[zone] {
			kind = "reverse"
		}
		zs := m.zoneStatus(zone, kind, m.dynamicDir)
		status.DynamicRecords += zs.Records
		status.Zones = append(status.Zones, zs)
	}

	switch {
	case !status.Enabled:
		status.Healthy = true
	case !status.BindRunning:
		status.Healthy = false
		status.StatusError = "BIND (bind9) is not running; Unbound forwards internal zones to a dead side port"
	case len(cfg.DynamicZones) > 0 && !status.TsigConfigured:
		status.Healthy = false
		status.StatusError = "dynamic zones configured but no TSIG secret is persisted; DDNS is fail-closed"
	case len(cfg.DynamicZones) > 0 && !status.KeaDdnsRunning:
		status.Healthy = false
		status.StatusError = "Kea DHCP-DDNS (kea-dhcp-ddns-server) is not running; lease hostnames will not register"
	default:
		status.Healthy = true
	}
	return status
}

func (m *DnsAuthorityManager) zoneStatus(zone, kind, dir string) DnsAuthorityZoneStatus {
	zs := DnsAuthorityZoneStatus{Name: zone, Kind: kind}
	path := filepath.Join(dir, "db."+zone)
	if data, err := os.ReadFile(path); err == nil {
		if match := soaSerialRe.FindStringSubmatch(string(data)); match != nil {
			if serial, err := strconv.ParseUint(match[2], 10, 32); err == nil {
				zs.Serial = uint32(serial)
			}
		}
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "$") {
				continue
			}
			if strings.Contains(trimmed, " IN ") {
				zs.Records++
			}
		}
	}
	if info, err := os.Stat(path + ".jnl"); err == nil {
		zs.JournalBytes = info.Size()
		zs.LastUpdate = info.ModTime().UTC().Format(time.RFC3339)
	}
	return zs
}
