package engine

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultFirstAdminSeedPath holds the mode-0600 seed written by axonwall-install when LDAP provisioning is enabled.
	DefaultFirstAdminSeedPath = "/var/lib/eluvixos/secrets/ldap/first-admin.seed.json"
	// DefaultExternalLDAPConfigPath holds external OpenLDAP / FreeIPA connection settings.
	DefaultExternalLDAPConfigPath = "/etc/eluvixos/ldap-external.json"
	// DefaultExternalLDAPBindPassFile holds the mode-0600 bind password (no trailing newline) for external LDAP.
	DefaultExternalLDAPBindPassFile = "/var/lib/eluvixos/secrets/ldap/external-bind.pw"
	// DefaultPendingLocalGitHubKeysPath holds a local-mode offline GitHub SSH key retrieval request.
	DefaultPendingLocalGitHubKeysPath = "/etc/eluvixos/github-keys-pending.json"
	// DefaultGitHubKeysOrigin is the HTTPS origin for fetching <username>.keys.
	DefaultGitHubKeysOrigin = "https://github.com"

	maxGitHubKeysBytes = 64 * 1024
)

// Package vars for unit-test redirection.
var (
	firstAdminSeedPath         = DefaultFirstAdminSeedPath
	externalLDAPConfigPath     = DefaultExternalLDAPConfigPath
	externalLDAPBindPassFile   = DefaultExternalLDAPBindPassFile
	pendingLocalGitHubKeysPath = DefaultPendingLocalGitHubKeysPath
	githubKeysOrigin           = DefaultGitHubKeysOrigin
	githubKeysHTTPClient       *http.Client
	localHomeBaseDir           = "/home"
)

var (
	githubHandleRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	allowedKeyTypeSet = map[string]bool{
		"ssh-ed25519":                        true,
		"ecdsa-sha2-nistp256":                true,
		"ecdsa-sha2-nistp384":                true,
		"ecdsa-sha2-nistp521":                true,
		"sk-ssh-ed25519@openssh.com":         true,
		"sk-ecdsa-sha2-nistp256@openssh.com": true,
		"ssh-rsa":                            true,
	}
)

// FirstAdminLDAPSeed describes the first admin account and SSH public keys staged by the installer.
type FirstAdminLDAPSeed struct {
	Mode               string   `json:"mode"` // "embedded" or "external"
	Domain             string   `json:"domain,omitempty"`
	BaseDN             string   `json:"baseDn,omitempty"`
	URI                string   `json:"uri,omitempty"`
	Schema             string   `json:"schema,omitempty"` // "rfc2307" or "freeipa"
	BindDN             string   `json:"bindDn,omitempty"`
	TLSCaFile          string   `json:"tlsCaFile,omitempty"`
	Username           string   `json:"username"`
	Comment            string   `json:"comment,omitempty"`
	SSHAPasswordHash   string   `json:"sshaPasswordHash,omitempty"`
	MustChangePassword bool     `json:"mustChangePassword,omitempty"`
	GitHubUsername     string   `json:"githubUsername,omitempty"`
	SSHKeys            []string `json:"sshKeys,omitempty"`
	SSHKeysPendingOnly bool     `json:"sshKeysPendingOnly,omitempty"`
}

// ExternalLDAPConfig holds external OpenLDAP / FreeIPA directory configuration written at install time.
type ExternalLDAPConfig struct {
	Enabled      bool   `json:"enabled"`
	URI          string `json:"uri"`
	BaseDN       string `json:"baseDn"`
	Schema       string `json:"schema"` // "rfc2307" or "freeipa"
	BindDN       string `json:"bindDn,omitempty"`
	BindPassFile string `json:"bindPassFile,omitempty"`
	TLSCaFile    string `json:"tlsCaFile,omitempty"`
}

// PendingLocalGitHubKeys records an offline local-mode GitHub SSH key import to complete on boot.
type PendingLocalGitHubKeys struct {
	Username       string `json:"username"`
	GitHubUsername string `json:"githubUsername"`
}

func validateGitHubHandle(raw string) (string, error) {
	u := strings.TrimPrefix(strings.TrimSpace(raw), "@")
	if u == "" || strings.Contains(u, "--") || !githubHandleRe.MatchString(u) {
		return "", fmt.Errorf("invalid GitHub username %q", raw)
	}
	return u, nil
}

func readSSHWireString(buf []byte) ([]byte, []byte, error) {
	if len(buf) < 4 {
		return nil, nil, errors.New("truncated SSH wire field length")
	}
	n := binary.BigEndian.Uint32(buf[:4])
	buf = buf[4:]
	if uint64(len(buf)) < uint64(n) {
		return nil, nil, errors.New("truncated SSH wire field payload")
	}
	return buf[:n], buf[n:], nil
}

func rsaKeyBitsFromWire(wire []byte) (int, error) {
	_, rest, err := readSSHWireString(wire) // algo
	if err != nil {
		return 0, err
	}
	_, rest, err = readSSHWireString(rest) // exponent
	if err != nil {
		return 0, err
	}
	mod, _, err := readSSHWireString(rest) // modulus
	if err != nil {
		return 0, err
	}
	for len(mod) > 0 && mod[0] == 0 {
		mod = mod[1:]
	}
	if len(mod) == 0 {
		return 0, errors.New("empty RSA modulus")
	}
	bits := (len(mod) - 1) * 8
	top := mod[0]
	for top > 0 {
		bits++
		top >>= 1
	}
	return bits, nil
}

func sanitizeKeyComment(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
			if b.Len() >= 128 {
				break
			}
		}
	}
	return strings.TrimSpace(b.String())
}

// ParseAndValidateSSHPublicKeys validates OpenSSH public key lines in pure Go using RFC 4253 wire checks.
func ParseAndValidateSSHPublicKeys(raw, defaultComment string) ([]string, error) {
	cleanDefault := sanitizeKeyComment(defaultComment)
	var out []string
	seen := make(map[string]bool)
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	for idx, line := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") || strings.HasPrefix(lower, "<head") || strings.HasPrefix(lower, "<body") {
			return nil, fmt.Errorf("line %d: unexpected HTML body instead of SSH public keys", idx+1)
		}
		if strings.ContainsRune(trimmed, '\x00') {
			return nil, fmt.Errorf("line %d: NUL byte not allowed in SSH public key", idx+1)
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			return nil, fmt.Errorf("line %d: malformed SSH public key", idx+1)
		}
		algo := fields[0]
		if algo == "ssh-dss" {
			continue
		}
		if strings.ContainsAny(algo, "=,") {
			return nil, fmt.Errorf("line %d: authorized_keys options are not permitted (%q)", idx+1, algo)
		}
		if !allowedKeyTypeSet[algo] {
			return nil, fmt.Errorf("line %d: unsupported SSH key algorithm %q", idx+1, algo)
		}
		wire, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid base64 SSH key data: %w", idx+1, err)
		}
		wireType, _, err := readSSHWireString(wire)
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid SSH wire format: %w", idx+1, err)
		}
		if string(wireType) != algo {
			return nil, fmt.Errorf("line %d: SSH key algorithm mismatch (%q vs %q)", idx+1, algo, string(wireType))
		}
		if algo == "ssh-rsa" {
			bits, err := rsaKeyBitsFromWire(wire)
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid RSA key: %w", idx+1, err)
			}
			if bits < 2048 {
				return nil, fmt.Errorf("line %d: RSA key length %d bits is below minimum 2048 bits", idx+1, bits)
			}
		}
		canonB64 := base64.StdEncoding.EncodeToString(wire)
		dedup := algo + " " + canonB64
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		comment := cleanDefault
		if len(fields) > 2 {
			if c := sanitizeKeyComment(strings.Join(fields[2:], " ")); c != "" {
				comment = c
			}
		}
		if comment != "" {
			out = append(out, dedup+" "+comment)
		} else {
			out = append(out, dedup)
		}
	}
	return out, nil
}

// FetchGitHubSSHKeys fetches and validates SSH public keys from <githubKeysOrigin>/<ghUser>.keys.
func FetchGitHubSSHKeys(ctx context.Context, ghUser string) ([]string, error) {
	clean, err := validateGitHubHandle(ghUser)
	if err != nil {
		return nil, err
	}
	origin := strings.TrimRight(strings.TrimSpace(githubKeysOrigin), "/")
	if origin == "" {
		origin = DefaultGitHubKeysOrigin
	}
	client := githubKeysHTTPClient
	if client == nil {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("refusing non-HTTPS GitHub keys origin %q", origin)
		}
		client = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				Proxy:               http.ProxyFromEnvironment,
				TLSHandshakeTimeout: 8 * time.Second,
			},
		}
	}
	target := origin + "/" + clean + ".keys"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "EluvixOS-eluvixd/1.0")
	req.Header.Set("Accept", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s returned HTTP %d", target, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubKeysBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxGitHubKeysBytes {
		return nil, fmt.Errorf("GitHub keys response exceeded %d bytes", maxGitHubKeysBytes)
	}
	return ParseAndValidateSSHPublicKeys(string(body), "github:"+clean)
}

func loadFirstAdminSeed() (*FirstAdminLDAPSeed, error) {
	raw, err := os.ReadFile(firstAdminSeedPath)
	if err != nil {
		return nil, err
	}
	var seed FirstAdminLDAPSeed
	if err := json.Unmarshal(raw, &seed); err != nil {
		return nil, fmt.Errorf("parse %s: %w", firstAdminSeedPath, err)
	}
	seed.Username = strings.TrimSpace(seed.Username)
	if seed.Username == "" || !validUsernameRegex.MatchString(seed.Username) {
		return nil, fmt.Errorf("invalid username %q in %s", seed.Username, firstAdminSeedPath)
	}
	return &seed, nil
}

func saveFirstAdminSeed(seed *FirstAdminLDAPSeed) error {
	data, err := json.MarshalIndent(seed, "", "  ")
	if err != nil {
		return err
	}
	return writeSecretFile(firstAdminSeedPath, append(data, '\n'), 0600)
}

// LoadExternalLDAPConfig reads /etc/eluvixos/ldap-external.json when present and enabled.
func LoadExternalLDAPConfig() (*ExternalLDAPConfig, error) {
	raw, err := os.ReadFile(externalLDAPConfigPath)
	if err != nil {
		return nil, err
	}
	var cfg ExternalLDAPConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", externalLDAPConfigPath, err)
	}
	if !cfg.Enabled {
		return nil, nil
	}
	if strings.TrimSpace(cfg.URI) == "" || strings.TrimSpace(cfg.BaseDN) == "" {
		return nil, fmt.Errorf("external LDAP config %s missing uri or baseDn", externalLDAPConfigPath)
	}
	if cfg.Schema == "" {
		cfg.Schema = "rfc2307"
	}
	if cfg.BindPassFile == "" && cfg.BindDN != "" {
		cfg.BindPassFile = externalLDAPBindPassFile
	}
	return &cfg, nil
}

// HasExternalLDAPConfig reports whether external LDAP provisioning is enabled on this appliance.
func (d *DirectoryManager) HasExternalLDAPConfig() bool {
	cfg, err := LoadExternalLDAPConfig()
	return err == nil && cfg != nil && cfg.Enabled
}

// IsDirectoryActive reports whether embedded OpenLDAP or external LDAP/FreeIPA is enabled.
func (d *DirectoryManager) IsDirectoryActive(pm *PluginManager) bool {
	if pm != nil && pm.IsPluginEnabled("directory-ldap") {
		return true
	}
	return d.HasExternalLDAPConfig()
}

func (d *DirectoryManager) readConfiguredLocalAdminUser() string {
	for _, path := range []string{"/var/lib/eluvixos/etc-axonwall/admin.env", "/etc/eluvixos/admin.env", "/etc/eluvixos/axonwall.env"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "LOCAL_ADMIN_USER=") {
				u := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "LOCAL_ADMIN_USER=")), `"'`)
				if u != "" && validUsernameRegex.MatchString(u) {
					return u
				}
			}
		}
	}
	return "admin"
}

// applyEmbeddedFirstAdminSeed provisions the installer-configured first admin user and
// GitHub SSH public keys straight into embedded OpenLDAP before ensureBreakGlassAdmin runs.
func (d *DirectoryManager) applyEmbeddedFirstAdminSeed() error {
	seed, err := loadFirstAdminSeed()
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if seed.Mode != "" && seed.Mode != "embedded" {
		return nil
	}

	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()
	if baseDN == "" && seed.BaseDN != "" {
		baseDN = seed.BaseDN
	}
	if baseDN == "" {
		return fmt.Errorf("cannot apply first-admin LDAP seed: baseDN is empty")
	}

	// Validate any pre-staged SSH keys, or try fetching from GitHub if pending.
	var keys []string
	if len(seed.SSHKeys) > 0 {
		parsed, err := ParseAndValidateSSHPublicKeys(strings.Join(seed.SSHKeys, "\n"), seed.Username)
		if err != nil {
			return fmt.Errorf("invalid SSH key in first-admin seed: %w", err)
		}
		keys = parsed
	} else if seed.GitHubUsername != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		fetched, fErr := FetchGitHubSSHKeys(ctx, seed.GitHubUsername)
		cancel()
		if fErr == nil && len(fetched) > 0 {
			keys = fetched
		} else if fErr != nil {
			log.Printf("[Directory] GitHub SSH key fetch for @%s deferred: %v", seed.GitHubUsername, fErr)
		}
	}

	// Check if user already exists in OpenLDAP.
	existingUsers, _ := d.listLDAPUsersInternal()
	userExists := false
	for _, u := range existingUsers {
		if u.Username == seed.Username {
			userExists = true
			break
		}
	}

	if !seed.SSHKeysPendingOnly && !userExists {
		uid := d.AllocateNextUID()
		gid, err := d.EnsureLDAPGroupExists(seed.Username, uid)
		if err != nil {
			return err
		}
		comment := strings.TrimSpace(seed.Comment)
		if comment == "" {
			comment = "EluvixOS First Administrator"
		}
		email := deriveUserEmail(seed.Username, "", baseDN)
		shell := defaultInteractiveAdminShell()
		homeDir := "/home/" + seed.Username
		passAttr := "userPassword: !"
		if strings.HasPrefix(seed.SSHAPasswordHash, "{SSHA}") {
			passAttr = "userPassword: " + seed.SSHAPasswordHash
		}
		var sshLines strings.Builder
		for _, k := range keys {
			sshLines.WriteString("sshPublicKey: " + k + "\n")
		}
		ldif := fmt.Sprintf(`dn: uid=%s,ou=users,%s
objectClass: top
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: ldapPublicKey
uid: %s
cn: %s
sn: %s
mail: %s
gecos: %s
uidNumber: %d
gidNumber: %d
homeDirectory: %s
loginShell: %s
%s
%s`, seed.Username, baseDN, seed.Username, comment, seed.Username, email, comment, uid, gid, homeDir, shell, passAttr, sshLines.String())

		cmd, cmdErr := d.ldapCommand("ldapadd")
		if cmdErr != nil {
			return cmdErr
		}
		cmd.Stdin = strings.NewReader(ldif)
		if out, err := cmd.CombinedOutput(); err != nil && !strings.Contains(string(out), "Already exists") {
			return fmt.Errorf("failed creating seeded LDAP admin %s: %s (%w)", seed.Username, strings.TrimSpace(string(out)), err)
		}
		if seed.MustChangePassword {
			_ = d.runLDAPModify(seed.Username, baseDN, "replace: pwdReset\npwdReset: TRUE")
		}
		for _, g := range RoleToGroups("admin") {
			if _, err := d.EnsureLDAPGroupExists(g, 0); err == nil {
				_ = d.setGroupMembership(g, seed.Username, true)
			}
		}
		seedUserZshrc(homeDir, uid, gid)
	} else if len(keys) > 0 {
		// User already exists (or SSH keys arrived on retry): converge sshPublicKey straight into LDAP.
		var keyBlock strings.Builder
		keyBlock.WriteString("replace: sshPublicKey\n")
		for _, k := range keys {
			keyBlock.WriteString("sshPublicKey: " + k + "\n")
		}
		if err := d.runLDAPModify(seed.Username, baseDN, strings.TrimSuffix(keyBlock.String(), "\n")); err != nil {
			return err
		}
	}

	d.syncLocalNSSMirrorIfNoSSSD("")
	InvalidateSSSDCache(seed.Username)
	_ = d.SyncRootSshPolicy()

	if len(keys) == 0 && seed.GitHubUsername != "" {
		seed.SSHKeysPendingOnly = true
		seed.SSHAPasswordHash = ""
		_ = saveFirstAdminSeed(seed)
		return nil
	}

	_ = os.Remove(firstAdminSeedPath)
	log.Printf("[Directory] Applied embedded OpenLDAP first-admin seed for '%s' (%d SSH key(s) placed straight in LDAP)", seed.Username, len(keys))
	return nil
}

// provisionUserIntoExternalLDAP creates or converges the first admin user and SSH public keys
// straight into an external OpenLDAP (rfc2307) or FreeIPA directory via exec.
func provisionUserIntoExternalLDAP(cfg *ExternalLDAPConfig, execer ldapExecutor, seed *FirstAdminLDAPSeed) error {
	if execer == nil {
		return fmt.Errorf("external LDAP executor is nil")
	}
	username := strings.TrimSpace(seed.Username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username %q", username)
	}
	var keys []string
	if len(seed.SSHKeys) > 0 {
		parsed, err := ParseAndValidateSSHPublicKeys(strings.Join(seed.SSHKeys, "\n"), username)
		if err != nil {
			return err
		}
		keys = parsed
	} else if seed.GitHubUsername != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		fetched, fErr := FetchGitHubSSHKeys(ctx, seed.GitHubUsername)
		cancel()
		if fErr == nil {
			keys = fetched
		}
	}

	isIPA := strings.EqualFold(cfg.Schema, "freeipa")
	userBase := "ou=users," + cfg.BaseDN
	groupBase := "ou=groups," + cfg.BaseDN
	sshAttr := "sshPublicKey"
	memberAttr := "memberUid"
	if isIPA {
		userBase = "cn=users,cn=accounts," + cfg.BaseDN
		groupBase = "cn=groups,cn=accounts," + cfg.BaseDN
		sshAttr = "ipaSshPubKey"
		memberAttr = "member"
	}
	userDN := "uid=" + username + "," + userBase
	memberVal := username
	if isIPA {
		memberVal = userDN
	}

	existing, err := execer.Search(userBase, "(uid="+escapeLDAPFilterValue(username)+")", []string{"uid", sshAttr})
	if err != nil {
		return fmt.Errorf("search external LDAP for %s: %w", username, err)
	}
	if len(existing) == 0 {
		comment := strings.TrimSpace(seed.Comment)
		if comment == "" {
			comment = "EluvixOS First Administrator"
		}
		email := deriveUserEmail(username, "", cfg.BaseDN)
		var b strings.Builder
		fmt.Fprintf(&b, "dn: %s\n", userDN)
		if isIPA {
			for _, oc := range []string{"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount", "ipaobject", "ipaSshUser"} {
				fmt.Fprintf(&b, "objectClass: %s\n", oc)
			}
		} else {
			for _, oc := range []string{"top", "inetOrgPerson", "posixAccount", "shadowAccount", "ldapPublicKey"} {
				fmt.Fprintf(&b, "objectClass: %s\n", oc)
			}
		}
		fmt.Fprintf(&b, "uid: %s\ncn: %s\nsn: %s\nmail: %s\ngecos: %s\nuidNumber: 10001\ngidNumber: 10001\nhomeDirectory: /home/%s\nloginShell: /bin/bash\n",
			username, comment, username, email, comment, username)
		if strings.HasPrefix(seed.SSHAPasswordHash, "{SSHA}") {
			fmt.Fprintf(&b, "userPassword: %s\n", seed.SSHAPasswordHash)
		}
		for _, k := range keys {
			fmt.Fprintf(&b, "%s: %s\n", sshAttr, k)
		}
		if err := execer.Add(b.String()); err != nil {
			return fmt.Errorf("add external LDAP user %s: %w", username, err)
		}
	} else if len(keys) > 0 {
		var mod strings.Builder
		fmt.Fprintf(&mod, "dn: %s\nchangetype: modify\nreplace: %s\n", userDN, sshAttr)
		for _, k := range keys {
			fmt.Fprintf(&mod, "%s: %s\n", sshAttr, k)
		}
		if err := execer.Modify(mod.String()); err != nil {
			return fmt.Errorf("update external LDAP %s for %s: %w", sshAttr, username, err)
		}
	}

	adminGroup := "axonwall-admin"
	if isIPA {
		adminGroup = "admins"
	}
	groupMod := fmt.Sprintf("dn: cn=%s,%s\nchangetype: modify\nadd: %s\n%s: %s\n", adminGroup, groupBase, memberAttr, memberAttr, memberVal)
	_ = execer.Modify(groupMod)
	return nil
}

// BootstrapExternalLDAP configures SSSD/SSH against an external OpenLDAP or FreeIPA server
// and applies any staged first-admin seed straight into that directory.
func (d *DirectoryManager) BootstrapExternalLDAP() error {
	cfg, err := LoadExternalLDAPConfig()
	if err != nil {
		return err
	}
	if cfg == nil {
		return nil
	}
	d.mu.Lock()
	d.baseDN = cfg.BaseDN
	d.mu.Unlock()

	var shape DirectoryProviderShape
	if strings.EqualFold(cfg.Schema, "freeipa") {
		shape = FreeIPAShape(cfg.BaseDN, cfg.URI, cfg.TLSCaFile)
		d.SetFreeIpaProviderConfig(FreeIpaProviderConfig{
			URI:       cfg.URI,
			BaseDN:    cfg.BaseDN,
			BindDN:    cfg.BindDN,
			PassFile:  cfg.BindPassFile,
			TLSCaFile: cfg.TLSCaFile,
		})
		_ = d.SetBackend(DirectoryBackendFreeIPA)
	} else {
		shape = OpenLDAPShape(cfg.BaseDN, cfg.TLSCaFile)
		shape.URI = cfg.URI
	}

	bindPass := ""
	if cfg.BindPassFile != "" {
		if b, rErr := os.ReadFile(cfg.BindPassFile); rErr == nil {
			bindPass = strings.TrimSpace(string(b))
		}
	}
	sssdConf, err := buildSSSDConfigForShape(shape, "", cfg.BindDN, bindPass, "")
	if err != nil {
		return fmt.Errorf("build external LDAP SSSD config: %w", err)
	}
	_ = os.MkdirAll("/etc/sssd", 0711)
	if err := writeSecretFile("/etc/sssd/sssd.conf", []byte(sssdConf), 0600); err != nil {
		return fmt.Errorf("write /etc/sssd/sssd.conf: %w", err)
	}
	EnsureAuthorizedKeysHelperInstalled()
	_ = d.SyncRootSshPolicy()

	if seed, sErr := loadFirstAdminSeed(); sErr == nil && seed.Mode == "external" && cfg.BindDN != "" {
		execer := &shellLDAPExecutor{
			cfg: FreeIpaProviderConfig{
				URI:       cfg.URI,
				BaseDN:    cfg.BaseDN,
				BindDN:    cfg.BindDN,
				PassFile:  cfg.BindPassFile,
				TLSCaFile: cfg.TLSCaFile,
			},
		}
		if pErr := provisionUserIntoExternalLDAP(cfg, execer, seed); pErr != nil {
			return pErr
		}
		_ = os.Remove(firstAdminSeedPath)
		InvalidateSSSDCache(seed.Username)
		log.Printf("[Directory] Provisioned first admin '%s' straight into external LDAP (%s)", seed.Username, cfg.URI)
	}
	return nil
}

// WriteAuthorizedKeysAtomic writes deduplicated validated SSH public keys to <homeDir>/.ssh/authorized_keys
// with strict 0700/0600 permissions and optional numeric UID:GID ownership.
func WriteAuthorizedKeysAtomic(homeDir string, keys []string, uid, gid int) error {
	if len(keys) == 0 {
		return nil
	}
	sshDir := filepath.Join(homeDir, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(sshDir, 0700); err != nil {
		return err
	}
	akPath := filepath.Join(sshDir, "authorized_keys")
	var existingLines []string
	seen := make(map[string]bool)
	if data, err := os.ReadFile(akPath); err == nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(line)
			if t == "" {
				continue
			}
			existingLines = append(existingLines, t)
			seen[t] = true
		}
	}
	for _, k := range keys {
		t := strings.TrimSpace(k)
		if t == "" || seen[t] {
			continue
		}
		existingLines = append(existingLines, t)
		seen[t] = true
	}
	content := strings.Join(existingLines, "\n") + "\n"
	if err := writeAtomicNSSFile(akPath, []byte(content), 0600); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 {
		_ = os.Chown(sshDir, uid, gid)
		_ = os.Chown(akPath, uid, gid)
	}
	return nil
}

// ApplyPendingLocalGitHubKeys completes any offline local-mode GitHub SSH key import on boot.
func ApplyPendingLocalGitHubKeys() error {
	raw, err := os.ReadFile(pendingLocalGitHubKeysPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var pend PendingLocalGitHubKeys
	if err := json.Unmarshal(raw, &pend); err != nil {
		return fmt.Errorf("parse %s: %w", pendingLocalGitHubKeysPath, err)
	}
	if !validUsernameRegex.MatchString(pend.Username) {
		return fmt.Errorf("invalid username %q in %s", pend.Username, pendingLocalGitHubKeysPath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	keys, err := FetchGitHubSSHKeys(ctx, pend.GitHubUsername)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return fmt.Errorf("no valid SSH keys returned from GitHub for @%s", pend.GitHubUsername)
	}
	homeDir := filepath.Join(localHomeBaseDir, pend.Username)
	uid, gid := -1, -1
	if u, uErr := user.Lookup(pend.Username); uErr == nil {
		if u.HomeDir != "" && localHomeBaseDir == "/home" {
			homeDir = u.HomeDir
		}
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	if err := WriteAuthorizedKeysAtomic(homeDir, keys, uid, gid); err != nil {
		return err
	}
	_ = os.Remove(pendingLocalGitHubKeysPath)
	log.Printf("[Directory] Installed %d GitHub SSH public key(s) (@%s) into %s/.ssh/authorized_keys", len(keys), pend.GitHubUsername, homeDir)
	return nil
}
