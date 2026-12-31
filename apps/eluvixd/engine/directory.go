package engine

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type PasswordPolicyConfig struct {
	MinLength                     int  `json:"minLength"`
	MaxFailures                   int  `json:"maxFailures"`
	LockoutDurationSeconds        int  `json:"lockoutDurationSeconds"`
	HistoryCount                  int  `json:"historyCount"`
	MaxAgeDays                    int  `json:"maxAgeDays"`
	MinAgeHours                   int  `json:"minAgeHours"`
	RequireUppercase              bool `json:"requireUppercase"`
	RequireLowercase              bool `json:"requireLowercase"`
	RequireDigit                  bool `json:"requireDigit"`
	RequireSymbol                 bool `json:"requireSymbol"`
	ForceResetOnAdminChange       bool `json:"forceResetOnAdminChange"`
	ResetLinkTtlMinutes           int  `json:"resetLinkTtlMinutes"`
	DecknexusResetLinksEnabled    bool `json:"decknexusResetLinksEnabled"`
	SyncKeycloakPolicy            bool `json:"syncKeycloakPolicy"`
	SyncAutheliaPolicy            bool `json:"syncAutheliaPolicy"`
	SyncPamPwquality              bool `json:"syncPamPwquality"`
	DisableRootSshWhenAdminExists bool `json:"disableRootSshWhenAdminExists"`
}

func DefaultPasswordPolicyConfig() PasswordPolicyConfig {
	return PasswordPolicyConfig{
		MinLength:                     12,
		MaxFailures:                   5,
		LockoutDurationSeconds:        900,
		HistoryCount:                  5,
		MaxAgeDays:                    0,
		MinAgeHours:                   0,
		RequireUppercase:              true,
		RequireLowercase:              true,
		RequireDigit:                  true,
		RequireSymbol:                 false,
		ForceResetOnAdminChange:       true,
		ResetLinkTtlMinutes:           30,
		DecknexusResetLinksEnabled:    true,
		SyncKeycloakPolicy:            true,
		SyncAutheliaPolicy:            true,
		SyncPamPwquality:              true,
		DisableRootSshWhenAdminExists: true,
	}
}

// GetPolicy returns a copy of the active directory password policy.
func (d *DirectoryManager) GetPolicy() PasswordPolicyConfig {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.policy
}

// ValidatePassword checks a candidate password against the active appliance policy.
func ValidatePasswordWithPolicy(password string, policy PasswordPolicyConfig) error {
	minLen := policy.MinLength
	if minLen < 8 {
		minLen = 8
	}
	if len(password) < minLen {
		return fmt.Errorf("password must be at least %d characters long (per appliance password policy)", minLen)
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range password {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	if policy.RequireUppercase && !hasUpper {
		return fmt.Errorf("password must include at least one uppercase letter")
	}
	if policy.RequireLowercase && !hasLower {
		return fmt.Errorf("password must include at least one lowercase letter")
	}
	if policy.RequireDigit && !hasDigit {
		return fmt.Errorf("password must include at least one digit")
	}
	if policy.RequireSymbol && !hasSymbol {
		return fmt.Errorf("password must include at least one special character")
	}
	return nil
}

type DirectoryStatus struct {
	SlapdRunning         bool    `json:"slapdRunning"`
	SssdRunning          bool    `json:"sssdRunning"`
	BaseDN               string  `json:"baseDn"`
	ServerID             int     `json:"serverId"`
	HaSyncEnabled        bool    `json:"haSyncEnabled"`
	HaRole               string  `json:"haRole"`
	PeerURI              string  `json:"peerUri,omitempty"`
	ContextCSN           string  `json:"contextCsn,omitempty"`
	PeerContextCSN       string  `json:"peerContextCsn,omitempty"`
	InSync               bool    `json:"inSync"`
	ClockSkewMs          float64 `json:"clockSkewMs"`
	RootSshDisabled      bool    `json:"rootSshDisabled"`
	TotalDirectoryUsers  int     `json:"totalDirectoryUsers"`
	AdminUsersCount      int     `json:"adminUsersCount"`
	UnmigratedLocalCount int     `json:"unmigratedLocalCount"`
	// AdminSeedError records a break-glass admin seeding failure (A-M32):
	// when set, the box may have no admin account.
	AdminSeedError string               `json:"adminSeedError,omitempty"`
	PasswordPolicy PasswordPolicyConfig `json:"passwordPolicy"`
	// Provider status (slice 2.6): active backend, provider
	// availability, and per-consumer bound/unbound state. This is
	// the anti-silent-skip surface: an unbound consumer is listed
	// with its reason, never omitted.
	Backend           DirectoryBackend          `json:"backend"`
	ProviderAvailable bool                      `json:"providerAvailable"`
	ProviderError     string                    `json:"providerError,omitempty"`
	Consumers         []DirectoryConsumerStatus `json:"consumers"`
}

// DirectoryConsumerStatus is one declared consumer's binding state.
// No credential material: bind DN and URL only.
type DirectoryConsumerStatus struct {
	PluginID string `json:"pluginId"`
	Bound    bool   `json:"bound"`
	Reason   string `json:"reason,omitempty"`
	BindDN   string `json:"bindDn,omitempty"`
	URL      string `json:"url,omitempty"`
}

type PluginLdapGroupSpec struct {
	CN          string `json:"cn"`
	GIDNumber   int    `json:"gidNumber"`
	Description string `json:"description"`
	Role        string `json:"role"` // "admin", "operator", "readonly", "vigil"
}

type PluginLDAPSpec struct {
	EnabledByDefault           bool                  `json:"enabledByDefault"`
	ServiceAccountCN           string                `json:"serviceAccountCn"`
	Groups                     []PluginLdapGroupSpec `json:"groups"`
	InheritApplianceRoleGroups bool                  `json:"inheritApplianceRoleGroups"`
	EnvPrefix                  string                `json:"envPrefix"`
}

type PluginLDAPBinding struct {
	PluginID          string              `json:"pluginId"`
	Enabled           bool                `json:"enabled"`
	URL               string              `json:"url"`
	BaseDN            string              `json:"baseDn"`
	BindDN            string              `json:"bindDn"`
	BindPassword      string              `json:"bindPassword"`
	UserSearchBase    string              `json:"userSearchBase"`
	UserSearchFilter  string              `json:"userSearchFilter"`
	GroupSearchBase   string              `json:"groupSearchBase"`
	GroupSearchFilter string              `json:"groupSearchFilter"`
	TLSCaFile         string              `json:"tlsCaFile,omitempty"`
	RoleGroups        map[string][]string `json:"roleGroups"`
	UpdatedAt         string              `json:"updatedAt"`
}

type DirectoryManager struct {
	mu         sync.RWMutex
	baseDN     string
	serverID   int
	haRole     string
	haEnabled  bool
	peerURI    string
	policy     PasswordPolicyConfig
	localUsers *UserManager
	etckeeper  *EtckeeperManager
	vigilSync  *VigilSyncCoordinator
	policyFile string
	// adminSeedError records the last break-glass admin seeding failure
	// (A-M32); surfaced in GetStatus so a box with no admin is visible.
	adminSeedError string
	// backend is the DesiredState identity.backend selection
	// (slice 2.1); empty means openldap.
	backend DirectoryBackend
	// freeIpa is the configured FreeIPA provider (slice 4.8); nil
	// until a freeipa bundle configures it.
	freeIpa *freeIPAProvider
	// bindingRegenerator overrides binding regeneration in tests.
	bindingRegenerator func(provider DirectoryProvider) error
	// readOnly is the migration freeze (slice 4.10, N8 default:
	// console-enforced read-only directory during freeze).
	readOnly bool
	// fenceGateActive/fenceWritesAllowed/fenceReason are the quorum
	// write-fencing daemon layer (F1/F4/F6, slice 3), set by the
	// HA engine on every fencing tick. Inactive (flag off) leaves
	// checkWritePermitted byte-identical to before. Active
	// supersedes the haRole MASTER allowlist below: the fencing
	// decision already encodes authority (a promoted backup is
	// the authority while its VRRP role still reads BACKUP, and a
	// fenced MASTER must not write), and break-glass arrives here
	// as writesAllowed=true while fenced.
	fenceGateActive    bool
	fenceWritesAllowed bool
	fenceReason        string
}

// SetDirectoryReadOnly toggles the migration freeze. While frozen,
// directory mutations are refused loudly; reads and auth continue.
func (d *DirectoryManager) SetDirectoryReadOnly(readOnly bool) {
	d.mu.Lock()
	d.readOnly = readOnly
	d.mu.Unlock()
}

// SetFencingWriteGate installs the fencing decision for directory
// mutations. allowed is the machine's LocalWritesAllowed
// (authority or break-glass window).
func (d *DirectoryManager) SetFencingWriteGate(allowed bool, reason string) {
	d.mu.Lock()
	d.fenceGateActive = true
	d.fenceWritesAllowed = allowed
	d.fenceReason = reason
	d.mu.Unlock()
}

// ClearFencingWriteGate removes the fencing gate (flag turned
// off); the migration freeze and haRole allowlist remain.
func (d *DirectoryManager) ClearFencingWriteGate() {
	d.mu.Lock()
	d.fenceGateActive = false
	d.fenceWritesAllowed = false
	d.fenceReason = ""
	d.mu.Unlock()
}

func (d *DirectoryManager) DirectoryReadOnly() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.readOnly
}

// SetVigilSyncCoordinator attaches the VigilSOC SCIM 2.0 reconciler to trigger
// automatic syncs when OpenLDAP users or group memberships change.
func (d *DirectoryManager) SetVigilSyncCoordinator(v *VigilSyncCoordinator) {
	d.mu.Lock()
	d.vigilSync = v
	d.mu.Unlock()
}

func (d *DirectoryManager) triggerVigilSync(reason string) {
	d.mu.RLock()
	v := d.vigilSync
	d.mu.RUnlock()
	if v != nil {
		v.TriggerAsync(reason)
	}
}

func deriveDomainFromBaseDN(baseDN string) string {
	var labels []string
	for _, part := range strings.Split(strings.TrimSpace(baseDN), ",") {
		p := strings.TrimSpace(part)
		if len(p) > 3 && strings.EqualFold(p[:3], "dc=") {
			label := strings.TrimSpace(p[3:])
			if label != "" {
				labels = append(labels, strings.ToLower(label))
			}
		}
	}
	if len(labels) == 0 {
		return "axonwall.local"
	}
	return strings.Join(labels, ".")
}

func deriveUserEmail(username, explicitEmail, baseDN string) string {
	clean := strings.TrimSpace(explicitEmail)
	if clean != "" && strings.Contains(clean, "@") && !strings.ContainsAny(clean, "\n\r\x00") {
		return clean
	}
	return username + "@" + deriveDomainFromBaseDN(baseDN)
}

func NewDirectoryManager(localUsers *UserManager, etckeeper *EtckeeperManager) *DirectoryManager {
	dm := &DirectoryManager{
		serverID:   1,
		haRole:     "MASTER",
		policy:     DefaultPasswordPolicyConfig(),
		localUsers: localUsers,
		etckeeper:  etckeeper,
		policyFile: "/var/lib/eluvixos/ldap/policy.json",
	}
	dm.loadPersistedPolicy()
	baseDN, _, _ := ResolveOrCreateBaseDN("axonwall.local")
	dm.baseDN = baseDN
	return dm
}

func (d *DirectoryManager) loadPersistedPolicy() {
	data, err := os.ReadFile(d.policyFile)
	if err != nil {
		return
	}
	var p PasswordPolicyConfig
	if err := json.Unmarshal(data, &p); err == nil && p.MinLength >= 8 {
		d.policy = p
	}
}

func (d *DirectoryManager) savePersistedPolicy(p PasswordPolicyConfig) {
	_ = os.MkdirAll(filepath.Dir(d.policyFile), 0750)
	if data, err := json.MarshalIndent(p, "", "  "); err == nil {
		_ = os.WriteFile(d.policyFile, data, 0644)
	}
}

// DefaultShellForRole returns the appliance login shell corresponding to the user's role.
func DefaultShellForRole(role string) string {
	switch role {
	case "admin":
		return defaultInteractiveAdminShell()
	case "operator":
		return "/usr/local/bin/axonwall-opshell"
	case "readonly", "vpn_user":
		return "/usr/sbin/nologin"
	default:
		return defaultInteractiveAdminShell()
	}
}

func defaultInteractiveAdminShell() string {
	return defaultInteractiveAdminShellWithStat(func(p string) bool {
		info, err := os.Stat(p)
		return err == nil && !info.IsDir()
	})
}

func defaultInteractiveAdminShellWithStat(exists func(string) bool) string {
	for _, cand := range []string{"/usr/bin/zsh", "/bin/zsh", "/bin/bash"} {
		if exists(cand) {
			return cand
		}
	}
	return "/bin/sh"
}

func resolveLocalNSSShell(requestedShell, role string) string {
	sh := cleanNSSField(requestedShell)
	if sh == "" {
		sh = DefaultShellForRole(role)
	}
	switch sh {
	case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/sbin/false":
		for _, cand := range []string{sh, "/usr/sbin/nologin", "/sbin/nologin", "/bin/false"} {
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
		return "/sbin/nologin"
	case "/usr/local/bin/axonwall-opshell":
		if _, err := os.Stat(sh); err == nil {
			return sh
		}
		for _, cand := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"} {
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
		return "/sbin/nologin"
	default:
		if _, err := os.Stat(sh); err == nil {
			return sh
		}
		for _, fb := range []string{"/bin/bash", "/bin/ash", "/bin/sh"} {
			if _, err := os.Stat(fb); err == nil {
				return fb
			}
		}
		return "/bin/sh"
	}
}

// seedUserZshrc ensures a user's home directory has a .zshrc that loads /etc/zsh/axonwall.zsh
// so ZSH's first-run wizard (zsh-newuser-install) never blocks interactive logins.
func seedUserZshrc(homeDir string, uid, gid int) {
	if homeDir == "" || !strings.HasPrefix(homeDir, "/") {
		return
	}
	_ = os.MkdirAll(homeDir, 0750)
	_ = os.Chown(homeDir, uid, gid)
	zshrcPath := filepath.Join(homeDir, ".zshrc")
	if _, err := os.Stat(zshrcPath); os.IsNotExist(err) {
		content := "# EluvixOS ZSH User Profile\n[ -f /etc/zsh/axonwall.zsh ] && source /etc/zsh/axonwall.zsh\n"
		if skelData, err := os.ReadFile("/etc/skel/.zshrc"); err == nil && len(skelData) > 0 {
			content = string(skelData)
		}
		if err := os.WriteFile(zshrcPath, []byte(content), 0640); err == nil {
			_ = os.Chown(zshrcPath, uid, gid)
		}
	}
	omzLink := filepath.Join(homeDir, ".oh-my-zsh")
	if _, err := os.Lstat(omzLink); os.IsNotExist(err) {
		if info, statErr := os.Stat("/usr/share/oh-my-zsh"); statErr == nil && info.IsDir() {
			_ = os.Symlink("/usr/share/oh-my-zsh", omzLink)
		}
	}
}

// Bootstrap initializes OpenLDAP, SSSD, migrates any existing local human accounts,
// seeds the initial break-glass admin if no admin exists, and enforces root SSH policy.
func (d *DirectoryManager) Bootstrap(domain string, serverID int) error {
	d.mu.Lock()
	if serverID >= 1 {
		d.serverID = serverID
	}
	policy := d.policy
	d.mu.Unlock()

	baseDN, err := EnsureOpenLDAPBootstrapped(domain, serverID, policy)
	if err != nil {
		return err
	}

	d.mu.Lock()
	d.baseDN = baseDN
	d.mu.Unlock()

	if err := EnsureSSSDConfigured(baseDN); err != nil {
		log.Printf("[Directory] Warning configuring SSSD: %v", err)
	}

	// Automatically migrate any existing local human users (UID 1000..59999) into OpenLDAP
	if migrated, err := d.MigrateLocalHumanUsers(); err != nil {
		log.Printf("[Directory] Warning migrating local users: %v", err)
	} else if len(migrated) > 0 {
		log.Printf("[Directory] Migrated local human users into OpenLDAP: %v", migrated)
	}

	// Apply any installer-staged first admin user & GitHub SSH public keys straight into OpenLDAP
	// before seeding the fallback break-glass admin account.
	if err := d.applyEmbeddedFirstAdminSeed(); err != nil {
		log.Printf("[Directory] Warning applying first-admin LDAP seed: %v", err)
	}

	// Ensure at least one admin user exists in LDAP; if not, seed initial break-glass admin
	seedErr := d.ensureBreakGlassAdmin()

	if err := d.EnsureLDAPUserEmails(); err != nil {
		log.Printf("[Directory] Warning backfilling LDAP user email attributes: %v", err)
	}

	d.syncLocalNSSMirrorIfNoSSSD("")
	_ = d.SyncRootSshPolicy()
	d.EnsureAllDefaultPluginLDAPIntegrations()

	// On musl/Alpine systems without SSSD, periodically mirror OpenLDAP users/groups (including HA syncrepl changes)
	if !hasSSSD() {
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				d.syncLocalNSSMirrorIfNoSSSD("")
			}
		}()
	}
	// A-M32: a failed admin seeding used to be swallowed entirely.
	// Return it so the startup goroutine logs it (and GetStatus
	// already carries it via AdminSeedError).
	if seedErr != nil {
		return seedErr
	}
	return nil
}

// setAdminSeedError records a break-glass admin seeding failure for
// GetStatus; clearAdminSeedError clears it after a successful seed.
func (d *DirectoryManager) setAdminSeedError(msg string) {
	d.mu.Lock()
	d.adminSeedError = msg
	d.mu.Unlock()
}

func (d *DirectoryManager) clearAdminSeedError() {
	d.mu.Lock()
	d.adminSeedError = ""
	d.mu.Unlock()
}

// ensureBreakGlassAdmin verifies at least one unlocked admin exists in
// LDAP and seeds the break-glass "admin" account when none does.
//
// A-M32 (round 2): the old code skipped this whole block silently when
// the user list failed, and discarded the CreateUser error, so a box
// could boot with no admin account and nothing in the log said so.
// Listing and seeding are now retried, failures are logged loudly,
// recorded for GetStatus, and returned.
func (d *DirectoryManager) ensureBreakGlassAdmin() error {
	var users []LocalUser
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		users, err = d.listLDAPUsersInternal()
		if err == nil {
			break
		}
		log.Printf("[Directory] ERROR: cannot list LDAP users to check for an admin account (attempt %d/4): %v", attempt+1, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
		}
	}
	if err != nil {
		msg := fmt.Sprintf("break-glass admin seeding skipped: cannot list LDAP users: %v", err)
		log.Printf("[Directory] ERROR: %s — the box may have no admin account", msg)
		d.setAdminSeedError(msg)
		return fmt.Errorf("%s", msg)
	}

	hasAdmin := false
	for _, u := range users {
		if u.ApplianceRole == "admin" && !u.PasswordLocked {
			hasAdmin = true
		}
		// Upgrade existing shell users (admin / os_only) from legacy /bin/bash to /usr/bin/zsh only when zsh is installed
		adminShell := defaultInteractiveAdminShell()
		if (u.ApplianceRole == "admin" || u.ApplianceRole == "os_only") && ((u.Shell == "/bin/bash" && adminShell == "/usr/bin/zsh") || u.Shell == "") {
			_ = d.UpdateUser(u.Username, UpdateUserRequest{Shell: &adminShell})
		}
		if u.HomeDir != "" && u.UID >= 1000 {
			seedUserZshrc(u.HomeDir, u.UID, u.GID)
		}
	}
	if hasAdmin {
		d.clearAdminSeedError()
		return nil
	}

	adminUser := d.readConfiguredLocalAdminUser()
	adminPass, hasExistingScrypt := d.readInitialAdminPasswordWithState()
	log.Printf("[Directory] No active admin user found in LDAP; seeding default '%s' account...", adminUser)
	var savedEnv map[string][]byte
	if hasExistingScrypt {
		savedEnv = make(map[string][]byte)
		for _, p := range []string{"/var/lib/eluvixos/etc-axonwall/admin.env", "/etc/eluvixos/admin.env", "/etc/eluvixos/axonwall.env"} {
			if b, err := os.ReadFile(p); err == nil {
				savedEnv[p] = b
			}
		}
	}
	adminShell := defaultInteractiveAdminShell()
	for attempt := 0; attempt < 3; attempt++ {
		err = d.CreateUser(CreateUserRequest{
			Username:      adminUser,
			Comment:       "EluvixOS Break-Glass Administrator",
			Password:      adminPass,
			ApplianceRole: "admin",
			Shell:         adminShell,
		})
		if err == nil {
			break
		}
		log.Printf("[Directory] ERROR: failed to seed break-glass '%s' account (attempt %d/3): %v", adminUser, attempt+1, err)
		if attempt < 2 {
			time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
		}
	}
	if err != nil {
		msg := fmt.Sprintf("break-glass admin seeding failed: %v", err)
		log.Printf("[Directory] ERROR: %s — the box may have no admin account", msg)
		d.setAdminSeedError(msg)
		return fmt.Errorf("%s", msg)
	}
	for p, b := range savedEnv {
		_ = writeSecretFile(p, b, 0600)
	}
	d.clearAdminSeedError()
	return nil
}


func (d *DirectoryManager) readInitialAdminPasswordWithState() (string, bool) {
	sawScrypt := false
	for _, path := range []string{"/var/lib/eluvixos/etc-axonwall/admin.env", "/etc/eluvixos/admin.env", "/etc/eluvixos/axonwall.env"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "LOCAL_ADMIN_PASSWORD=") {
				pw := strings.TrimSpace(strings.TrimPrefix(line, "LOCAL_ADMIN_PASSWORD="))
				pw = strings.Trim(pw, `"'`)
				if strings.HasPrefix(pw, "scrypt$") {
					sawScrypt = true
					continue
				}
				if pw != "" {
					return pw, false
				}
			}
		}
	}
	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err == nil {
		return "Axw-" + hex.EncodeToString(randBytes), sawScrypt
	}
	return fmt.Sprintf("Axonwall-%d", time.Now().UnixNano()), sawScrypt
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

func salsaXOR(tmp *[16]uint32, in, out []uint32) {
	w0 := tmp[0] ^ in[0]
	w1 := tmp[1] ^ in[1]
	w2 := tmp[2] ^ in[2]
	w3 := tmp[3] ^ in[3]
	w4 := tmp[4] ^ in[4]
	w5 := tmp[5] ^ in[5]
	w6 := tmp[6] ^ in[6]
	w7 := tmp[7] ^ in[7]
	w8 := tmp[8] ^ in[8]
	w9 := tmp[9] ^ in[9]
	w10 := tmp[10] ^ in[10]
	w11 := tmp[11] ^ in[11]
	w12 := tmp[12] ^ in[12]
	w13 := tmp[13] ^ in[13]
	w14 := tmp[14] ^ in[14]
	w15 := tmp[15] ^ in[15]

	x0, x1, x2, x3, x4, x5, x6, x7 := w0, w1, w2, w3, w4, w5, w6, w7
	x8, x9, x10, x11, x12, x13, x14, x15 := w8, w9, w10, w11, w12, w13, w14, w15

	for i := 0; i < 8; i += 2 {
		x4 ^= bits.RotateLeft32(x0+x12, 7)
		x8 ^= bits.RotateLeft32(x4+x0, 9)
		x12 ^= bits.RotateLeft32(x8+x4, 13)
		x0 ^= bits.RotateLeft32(x12+x8, 18)

		x9 ^= bits.RotateLeft32(x5+x1, 7)
		x13 ^= bits.RotateLeft32(x9+x5, 9)
		x1 ^= bits.RotateLeft32(x13+x9, 13)
		x5 ^= bits.RotateLeft32(x1+x13, 18)

		x14 ^= bits.RotateLeft32(x10+x6, 7)
		x2 ^= bits.RotateLeft32(x14+x10, 9)
		x6 ^= bits.RotateLeft32(x2+x14, 13)
		x10 ^= bits.RotateLeft32(x6+x2, 18)

		x3 ^= bits.RotateLeft32(x15+x11, 7)
		x7 ^= bits.RotateLeft32(x3+x15, 9)
		x11 ^= bits.RotateLeft32(x7+x3, 13)
		x15 ^= bits.RotateLeft32(x11+x7, 18)

		x1 ^= bits.RotateLeft32(x0+x3, 7)
		x2 ^= bits.RotateLeft32(x1+x0, 9)
		x3 ^= bits.RotateLeft32(x2+x1, 13)
		x0 ^= bits.RotateLeft32(x3+x2, 18)

		x6 ^= bits.RotateLeft32(x5+x4, 7)
		x7 ^= bits.RotateLeft32(x6+x5, 9)
		x4 ^= bits.RotateLeft32(x7+x6, 13)
		x5 ^= bits.RotateLeft32(x4+x7, 18)

		x11 ^= bits.RotateLeft32(x10+x9, 7)
		x8 ^= bits.RotateLeft32(x11+x10, 9)
		x9 ^= bits.RotateLeft32(x8+x11, 13)
		x10 ^= bits.RotateLeft32(x9+x8, 18)

		x12 ^= bits.RotateLeft32(x15+x14, 7)
		x13 ^= bits.RotateLeft32(x12+x15, 9)
		x14 ^= bits.RotateLeft32(x13+x12, 13)
		x15 ^= bits.RotateLeft32(x14+x13, 18)
	}
	x0 += w0
	x1 += w1
	x2 += w2
	x3 += w3
	x4 += w4
	x5 += w5
	x6 += w6
	x7 += w7
	x8 += w8
	x9 += w9
	x10 += w10
	x11 += w11
	x12 += w12
	x13 += w13
	x14 += w14
	x15 += w15

	out[0], tmp[0] = x0, x0
	out[1], tmp[1] = x1, x1
	out[2], tmp[2] = x2, x2
	out[3], tmp[3] = x3, x3
	out[4], tmp[4] = x4, x4
	out[5], tmp[5] = x5, x5
	out[6], tmp[6] = x6, x6
	out[7], tmp[7] = x7, x7
	out[8], tmp[8] = x8, x8
	out[9], tmp[9] = x9, x9
	out[10], tmp[10] = x10, x10
	out[11], tmp[11] = x11, x11
	out[12], tmp[12] = x12, x12
	out[13], tmp[13] = x13, x13
	out[14], tmp[14] = x14, x14
	out[15], tmp[15] = x15, x15
}

func scryptBlockMix(tmp *[16]uint32, in, out []uint32, r int) {
	copy(tmp[:], in[(2*r-1)*16:2*r*16])
	for i := 0; i < 2*r; i += 2 {
		salsaXOR(tmp, in[i*16:], out[i*8:])
		salsaXOR(tmp, in[i*16+16:], out[i*8+r*16:])
	}
}

func hashBreakGlassScrypt(pass string) (string, error) {
	if strings.HasPrefix(pass, "scrypt$") {
		return pass, nil
	}
	saltBytes := make([]byte, 16)
	if _, err := rand.Read(saltBytes); err != nil {
		return "", err
	}
	saltHex := hex.EncodeToString(saltBytes)
	const (
		N      = 16384
		r      = 8
		p      = 1
		keyLen = 64
	)
	b := pbkdf2SHA256([]byte(pass), []byte(saltHex), 1, p*128*r)
	xy := make([]uint32, 64*r)
	v := make([]uint32, 32*N*r)
	var tmp [16]uint32
	x := xy[:32*r]
	y := xy[32*r:]
	for i := 0; i < 32*r; i++ {
		x[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	for i := 0; i < N; i += 2 {
		copy(v[i*(32*r):], x)
		scryptBlockMix(&tmp, x, y, r)
		copy(v[(i+1)*(32*r):], y)
		scryptBlockMix(&tmp, y, x, r)
	}
	for i := 0; i < N; i += 2 {
		j := int(x[(2*r-1)*16] & uint32(N-1))
		for k := range x {
			x[k] ^= v[j*(32*r)+k]
		}
		scryptBlockMix(&tmp, x, y, r)
		j = int(y[(2*r-1)*16] & uint32(N-1))
		for k := range y {
			y[k] ^= v[j*(32*r)+k]
		}
		scryptBlockMix(&tmp, y, x, r)
	}
	for i, v32 := range x {
		binary.LittleEndian.PutUint32(b[4*i:], v32)
	}
	dk := pbkdf2SHA256([]byte(pass), b, 1, keyLen)
	return fmt.Sprintf("scrypt$%s$%s", saltHex, hex.EncodeToString(dk)), nil
}

func (d *DirectoryManager) syncBreakGlassPasswordFile(password string) {
	if strings.ContainsAny(password, "\n\r\x00") || password == "" {
		return
	}
	storedValue := password
	if !strings.HasPrefix(password, "scrypt$") {
		if hashed, err := hashBreakGlassScrypt(password); err == nil {
			storedValue = hashed
		}
	}
	for _, path := range []string{"/var/lib/eluvixos/etc-axonwall/admin.env", "/etc/eluvixos/admin.env", "/etc/eluvixos/axonwall.env"} {
		info, lerr := os.Lstat(path)
		if lerr != nil || (info.Mode()&os.ModeSymlink) != 0 {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		updated := false
		for i, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "LOCAL_ADMIN_PASSWORD=") {
				lines[i] = "LOCAL_ADMIN_PASSWORD=" + storedValue
				updated = true
			}
		}
		if updated {
			_ = writeSecretFile(path, []byte(strings.Join(lines, "\n")), 0600)
		}
	}
}

func (d *DirectoryManager) SetHAState(enabled bool, role string, serverID int, peerURI string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.haEnabled = enabled
	if role != "" {
		d.haRole = strings.ToUpper(role)
	}
	if serverID >= 1 {
		d.serverID = serverID
	}
	d.peerURI = peerURI
}

func (d *DirectoryManager) checkHAWritePermitted() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.fenceGateActive {
		if !d.fenceWritesAllowed {
			return fmt.Errorf("directory writes are fenced by quorum write fencing (%s); reads continue, writes resume at quorum/authority or via local break-glass", d.fenceReason)
		}
		return nil
	}
	// A-M18: allowlist, not denylist. The old guard blocked only
	// BACKUP, so a node in FAULT — VRRP failed, NAS and SQLite
	// already demoted to backup behaviour — still accepted identity
	// writes while the real master also accepted them, producing
	// divergent directory state for syncrepl to reconcile. When HA
	// is enabled, only MASTER may write.
	// ASSUMPTION (flagged for product confirmation per the hunt
	// report): FAULT must not write. If FAULT nodes are ever meant
	// to accept writes (e.g. during a transitional window), this
	// allowlist is the place to carve out that exception — but the
	// default must stay fail-closed.
	if d.haEnabled && d.haRole != "MASTER" {
		return fmt.Errorf("appliance is currently in HA %s state; identity directory mutations must be performed on the active MASTER node", d.haRole)
	}
	return nil
}

func (d *DirectoryManager) checkWritePermitted() error {
	d.mu.RLock()
	readOnly := d.readOnly
	d.mu.RUnlock()
	if readOnly {
		return fmt.Errorf("directory is frozen read-only for FreeIPA migration (slice 4.10); mutations resume at cutover or rollback")
	}
	return d.checkHAWritePermitted()
}

// ParseLDIFEntries parses ldapsearch -LLL output (including line continuations and :: base64 values)
// into a slice of attribute maps.
func ParseLDIFEntries(raw string) []map[string][]string {
	// Unfold LDIF continuation lines (RFC 2849: newline followed by a single space)
	unfolded := strings.ReplaceAll(raw, "\r\n", "\n")
	unfolded = strings.ReplaceAll(unfolded, "\n ", "")

	var entries []map[string][]string
	blocks := strings.Split(unfolded, "\n\n")
	for _, block := range blocks {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		attrs := make(map[string][]string)
		scanner := bufio.NewScanner(strings.NewReader(block))
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.Contains(line, ":: ") {
				parts := strings.SplitN(line, ":: ", 2)
				key := strings.ToLower(strings.TrimSpace(parts[0]))
				decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
				if err == nil {
					attrs[key] = append(attrs[key], string(decoded))
				}
			} else if strings.Contains(line, ": ") {
				parts := strings.SplitN(line, ": ", 2)
				key := strings.ToLower(strings.TrimSpace(parts[0]))
				val := strings.TrimSpace(parts[1])
				attrs[key] = append(attrs[key], val)
			}
		}
		if len(attrs["dn"]) > 0 {
			entries = append(entries, attrs)
		}
	}
	return entries
}

func firstAttr(attrs map[string][]string, key string) string {
	vals := attrs[strings.ToLower(key)]
	if len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func (d *DirectoryManager) listLDAPGroupsInternal() ([]LocalGroup, map[int]string, map[string][]string, error) {
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	gidToName := make(map[int]string)
	userGroups := make(map[string][]string)

	cmd, cmdErr := d.ldapCommand("ldapsearch", "-LLL", "-b", "ou=groups,"+baseDN, "(objectClass=posixGroup)")
	if cmdErr != nil {
		return nil, gidToName, userGroups, cmdErr
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, gidToName, userGroups, err
	}

	entries := ParseLDIFEntries(string(out))
	var groups []LocalGroup
	for _, e := range entries {
		name := firstAttr(e, "cn")
		gid, _ := strconv.Atoi(firstAttr(e, "gidNumber"))
		if name == "" {
			continue
		}
		gidToName[gid] = name
		members := e["memberuid"]
		if members == nil {
			members = []string{}
		}
		for _, m := range members {
			userGroups[m] = append(userGroups[m], name)
		}
		protected := name == "axonwall-admin" || name == "axonwall-operator" || name == "axonwall-readonly" || name == "axonwall-vpn" || name == "vigil" || name == "sudo" || name == "adm" || name == "wheel"
		groups = append(groups, LocalGroup{
			Name:      name,
			GID:       gid,
			Members:   members,
			IsSystem:  false,
			Protected: protected,
		})
	}
	return groups, gidToName, userGroups, nil
}

// EnsureLDAPUserEmails backfills mail attributes (<uid>@<domain>) for any existing
// OpenLDAP user entries missing `mail`, ensuring OIDC/Dex email lookups succeed.
func (d *DirectoryManager) EnsureLDAPUserEmails() error {
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()
	if baseDN == "" {
		return nil
	}

	cmd, cmdErr := d.ldapCommand("ldapsearch", "-LLL", "-b", "ou=users,"+baseDN, "(objectClass=inetOrgPerson)", "uid", "mail")
	if cmdErr != nil {
		return cmdErr
	}
	out, err := cmd.Output()
	if err != nil {
		return err
	}

	entries := ParseLDIFEntries(string(out))
	var firstErr error
	for _, e := range entries {
		username := firstAttr(e, "uid")
		if username == "" {
			continue
		}
		if strings.Contains(firstAttr(e, "mail"), "@") {
			continue
		}
		dn := firstAttr(e, "dn")
		if dn == "" {
			dn = fmt.Sprintf("uid=%s,ou=users,%s", username, baseDN)
		}
		email := deriveUserEmail(username, "", baseDN)
		ldif := fmt.Sprintf("dn: %s\nchangetype: modify\nadd: mail\nmail: %s\n", dn, email)
		modCmd, cmdErr := d.ldapCommand("ldapmodify")
		if cmdErr != nil {
			if firstErr == nil {
				firstErr = cmdErr
			}
			continue
		}
		modCmd.Stdin = strings.NewReader(ldif)
		if modOut, modErr := modCmd.CombinedOutput(); modErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("failed adding mail to %s: %s (%w)", username, strings.TrimSpace(string(modOut)), modErr)
		}
	}
	return firstErr
}

func (d *DirectoryManager) listLDAPUsersInternal() ([]LocalUser, error) {
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	_, gidToName, userGroups, _ := d.listLDAPGroupsInternal()

	cmd, cmdErr := d.ldapCommand("ldapsearch", "-LLL", "-b", "ou=users,"+baseDN, "(objectClass=posixAccount)", "*", "+")
	if cmdErr != nil {
		return nil, cmdErr
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	entries := ParseLDIFEntries(string(out))
	var users []LocalUser
	for _, e := range entries {
		username := firstAttr(e, "uid")
		if username == "" {
			continue
		}
		uid, _ := strconv.Atoi(firstAttr(e, "uidNumber"))
		gid, _ := strconv.Atoi(firstAttr(e, "gidNumber"))
		comment := firstAttr(e, "gecos")
		if comment == "" {
			comment = firstAttr(e, "cn")
		}
		email := deriveUserEmail(username, firstAttr(e, "mail"), baseDN)
		homeDir := firstAttr(e, "homeDirectory")
		shell := firstAttr(e, "loginShell")
		sshKeys := e["sshpublickey"]
		userPass := firstAttr(e, "userPassword")
		pwdLock := firstAttr(e, "pwdAccountLockedTime")

		primaryGroup := gidToName[gid]
		if primaryGroup == "" {
			primaryGroup = username
		}

		groups := userGroups[username]
		role := ResolveApplianceRole(groups, username)

		hasPassword := userPass != "" && userPass != "!" && userPass != "*"
		locked := pwdLock != "" || strings.HasPrefix(userPass, "!") || strings.HasPrefix(userPass, "{CRYPT}!")
		pwdReset := strings.EqualFold(firstAttr(e, "pwdReset"), "TRUE")

		users = append(users, LocalUser{
			Username:           username,
			UID:                uid,
			GID:                gid,
			Comment:            comment,
			Email:              email,
			HomeDir:            homeDir,
			Shell:              shell,
			Groups:             groups,
			PrimaryGroup:       primaryGroup,
			IsSystem:           false,
			Protected:          false,
			ApplianceRole:      role,
			HasSSHKeys:         len(sshKeys) > 0,
			SSHKeysCount:       len(sshKeys),
			SSHKeys:            sshKeys,
			HasPassword:        hasPassword,
			PasswordLocked:     locked,
			MustChangePassword: pwdReset,
		})
	}
	return users, nil
}

// ListUsers returns all LDAP human users merged with local OS daemon accounts (and any unmigrated local accounts).
func (d *DirectoryManager) ListUsers() ([]LocalUser, error) {
	ldapUsers, ldapErr := d.listLDAPUsersInternal()
	osUsers, osErr := d.localUsers.ParsePasswd()
	if ldapErr != nil && osErr != nil {
		return nil, fmt.Errorf("failed to list LDAP users (%v) and OS users (%v)", ldapErr, osErr)
	}

	seen := make(map[string]bool)
	var result []LocalUser
	for _, u := range ldapUsers {
		seen[u.Username] = true
		result = append(result, u)
	}

	for _, u := range osUsers {
		if seen[u.Username] {
			continue
		}
		// Keep root and system daemons (or unmigrated local accounts)
		if u.Username == "root" {
			u.IsSystem = true
			u.Protected = true
		}
		result = append(result, u)
	}
	return result, nil
}

// ListGroups returns all LDAP POSIX groups merged with local OS groups.
func (d *DirectoryManager) ListGroups() ([]LocalGroup, error) {
	ldapGroups, _, _, _ := d.listLDAPGroupsInternal()
	osGroups, err := d.localUsers.ParseGroups()
	if err != nil && len(ldapGroups) == 0 {
		return nil, err
	}

	seen := make(map[string]bool)
	var result []LocalGroup
	for _, g := range ldapGroups {
		seen[g.Name] = true
		result = append(result, g)
	}
	for _, g := range osGroups {
		if seen[g.Name] {
			continue
		}
		result = append(result, g)
	}
	return result, nil
}

// AllocateNextUID allocates a collision-free UID striped by serverID (10000 + serverID + 10*k).
func (d *DirectoryManager) AllocateNextUID() int {
	d.mu.RLock()
	sid := d.serverID
	d.mu.RUnlock()
	if sid < 1 || sid > 9 {
		sid = 1
	}

	used := make(map[int]bool)
	if users, err := d.listLDAPUsersInternal(); err == nil {
		for _, u := range users {
			used[u.UID] = true
		}
	}
	for k := 0; k < 10000; k++ {
		candidate := 10000 + sid + (10 * k)
		if !used[candidate] {
			return candidate
		}
	}
	return 10000 + sid
}

// EnsureLDAPGroupExists creates a posixGroup in ou=groups,<baseDN> if not already present.
func (d *DirectoryManager) EnsureLDAPGroupExists(groupName string, preferredGID int) (int, error) {
	if !validGroupNameRegex.MatchString(groupName) {
		return 0, fmt.Errorf("invalid group name: %s", groupName)
	}
	groups, _, _, err := d.listLDAPGroupsInternal()
	usedGIDs := make(map[int]bool)
	if err == nil {
		for _, g := range groups {
			usedGIDs[g.GID] = true
			if g.Name == groupName {
				return g.GID, nil
			}
		}
	}

	gid := preferredGID
	if gid < 1000 || usedGIDs[gid] {
		d.mu.RLock()
		sid := d.serverID
		d.mu.RUnlock()
		if sid < 1 || sid > 9 {
			sid = 1
		}
		for k := 1; k < 10000; k++ {
			candidate := 10000 + sid + (10 * k)
			if !usedGIDs[candidate] {
				gid = candidate
				break
			}
		}
	}

	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	ldif := fmt.Sprintf(`dn: cn=%s,ou=groups,%s
objectClass: top
objectClass: posixGroup
cn: %s
gidNumber: %d
`, groupName, baseDN, groupName, gid)

	cmd, cmdErr := d.ldapCommand("ldapadd", "-c")
	if cmdErr != nil {
		return 0, cmdErr
	}
	cmd.Stdin = strings.NewReader(ldif)
	out, addErr := cmd.CombinedOutput()
	if addErr != nil && !strings.Contains(string(out), "Already exists") {
		return 0, fmt.Errorf("failed to create LDAP group %s: %s (%w)", groupName, string(out), addErr)
	}
	return gid, nil
}

func (d *DirectoryManager) setGroupMembership(groupName, username string, member bool) error {
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	op := "add"
	if !member {
		op = "delete"
	}
	ldif := fmt.Sprintf(`dn: cn=%s,ou=groups,%s
changetype: modify
%s: memberUid
memberUid: %s
`, groupName, baseDN, op, username)

	cmd, cmdErr := d.ldapCommand("ldapmodify")
	if cmdErr != nil {
		return cmdErr
	}
	cmd.Stdin = strings.NewReader(ldif)
	out, err := cmd.CombinedOutput()
	if err != nil {
		outStr := string(out)
		if strings.Contains(outStr, "Type or value exists") || strings.Contains(outStr, "No such attribute") || strings.Contains(outStr, "No such object") {
			return nil
		}
		return fmt.Errorf("ldapmodify group %s failed: %s (%w)", groupName, outStr, err)
	}
	return nil
}

// CreateUser creates a new human user in the OpenLDAP directory (ou=users,<baseDN>).
func (d *DirectoryManager) CreateUser(req CreateUserRequest) error {
	if err := d.checkWritePermitted(); err != nil {
		return err
	}

	username := strings.TrimSpace(req.Username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username '%s': must be 1-32 chars, lowercase alphanumeric, starting with a letter", username)
	}
	if username == "root" || username == "axonwall" || username == "axonwall-controller" || username == "openldap" || username == "ldap" || username == "sshd" || username == "nobody" {
		return fmt.Errorf("username '%s' is reserved for OS system daemons", username)
	}

	existing, err := d.listLDAPUsersInternal()
	if err == nil {
		for _, u := range existing {
			if u.Username == username {
				return fmt.Errorf("user '%s' already exists in LDAP directory", username)
			}
		}
	}

	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	if req.Password != "" {
		if err := ValidatePasswordWithPolicy(req.Password, d.GetPolicy()); err != nil {
			return err
		}
	}

	role := req.ApplianceRole
	if role == "" {
		role = "operator"
	}
	shell := strings.TrimSpace(req.Shell)
	if shell == "" {
		shell = DefaultShellForRole(role)
	}
	if err := validateLoginShellExists(shell); err != nil {
		return err
	}

	comment := strings.TrimSpace(req.Comment)
	if strings.ContainsAny(comment, "\n\r\x00") {
		return fmt.Errorf("invalid characters in user comment")
	}
	if comment == "" {
		comment = username
	}
	if strings.TrimSpace(req.Email) != "" {
		if strings.ContainsAny(req.Email, "\n\r\x00") || !strings.Contains(req.Email, "@") {
			return fmt.Errorf("invalid email address")
		}
	}
	email := deriveUserEmail(username, req.Email, baseDN)
	for _, k := range req.SSHKeys {
		if strings.ContainsAny(k, "\n\r\x00") {
			return fmt.Errorf("invalid newline or control character in SSH public key")
		}
	}

	uid := d.AllocateNextUID()
	gid, err := d.EnsureLDAPGroupExists(username, uid)
	if err != nil {
		return err
	}
	homeDir := "/home/" + username

	passAttr := "userPassword: !"
	if req.Password != "" {
		hash, err := HashSSHA(req.Password)
		if err != nil {
			return err
		}
		passAttr = "userPassword: " + hash
	}

	var sshLines strings.Builder
	for _, k := range req.SSHKeys {
		k = strings.TrimSpace(k)
		if k != "" {
			sshLines.WriteString("sshPublicKey: " + k + "\n")
		}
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
%s`, username, baseDN, username, comment, username, email, comment, uid, gid, homeDir, shell, passAttr, sshLines.String())

	cmd, cmdErr := d.ldapCommand("ldapadd")
	if cmdErr != nil {
		return cmdErr
	}
	cmd.Stdin = strings.NewReader(ldif)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to create LDAP user %s: %s (%w)", username, string(out), err)
	}
	if req.Password != "" && !req.SkipForceReset {
		d.mu.RLock()
		forceReset := d.policy.ForceResetOnAdminChange
		d.mu.RUnlock()
		if forceReset {
			_ = d.runLDAPModify(username, baseDN, "replace: pwdReset\npwdReset: TRUE")
		}
	}

	// Attach POSIX groups
	groupSet := make(map[string]bool)
	for _, g := range req.Groups {
		g = strings.TrimSpace(g)
		if g != "" {
			groupSet[g] = true
		}
	}
	for _, g := range RoleToGroups(role) {
		groupSet[g] = true
	}
	// Attach POSIX groups
	// A-M27: group-attach failures used to be discarded, so a user could
	// be created "successfully" without its role groups (e.g. sudo) and
	// the admin could not sudo. Attempt every group, then report the
	// failures instead of returning success.
	var groupErrs []string
	for g := range groupSet {
		if _, err := d.EnsureLDAPGroupExists(g, 0); err != nil {
			groupErrs = append(groupErrs, fmt.Sprintf("group %s: ensure failed: %v", g, err))
			continue
		}
		if err := d.setGroupMembership(g, username, true); err != nil {
			groupErrs = append(groupErrs, fmt.Sprintf("group %s: attach failed: %v", g, err))
			continue
		}
		// Mirror membership in /etc/group for local admin groups (sudo/adm on Debian, wheel on Arch) on SSSD hosts.
		// Non-SSSD/Alpine hosts mirror LDAP groups via syncLocalNSSMirrorIfNoSSSD below.
		// Use gpasswd -a because shadow-utils usermod requires the user to already exist in /etc/passwd.
		if hasSSSD() && (g == "sudo" || g == "adm" || g == "wheel") && localEtcGroupExists("/etc/group", g) {
			var cmd *exec.Cmd
			if gpasswdBin, gErr := exec.LookPath("gpasswd"); gErr == nil {
				cmd = exec.Command(gpasswdBin, "-a", username, g)
			} else {
				cmd = exec.Command("usermod", "-a", "-G", g, username)
			}
			if err := cmd.Run(); err != nil {
				log.Printf("[Directory] Warning: local group mirror (%s += %s) failed: %v", g, username, err)
			}
		}
	}
	if len(groupErrs) > 0 {
		return fmt.Errorf("created LDAP user %s, but failed to attach groups: %s", username, strings.Join(groupErrs, "; "))
	}

	// Pre-create home directory on persistent /var/lib/eluvixos/home (bind-mounted at /home) and seed .zshrc
	seedUserZshrc(homeDir, uid, gid)

	if username == d.readConfiguredLocalAdminUser() && req.Password != "" {
		d.syncBreakGlassPasswordFile(req.Password)
	}

	d.syncLocalNSSMirrorIfNoSSSD("")
	InvalidateSSSDCache(username)
	_ = d.SyncRootSshPolicy()
	d.triggerVigilSync("create-user:" + username)
	return nil
}

// UpdateUser modifies an existing user in the OpenLDAP directory.
func (d *DirectoryManager) UpdateUser(username string, req UpdateUserRequest) error {
	if err := d.checkWritePermitted(); err != nil {
		return err
	}

	username = strings.TrimSpace(username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username: %s", username)
	}

	// If root, delegate to local UserManager for SSH keys / password
	if username == "root" {
		return d.localUsers.UpdateUser(username, req)
	}

	users, err := d.listLDAPUsersInternal()
	if err != nil {
		return err
	}
	var target *LocalUser
	for i := range users {
		if users[i].Username == username {
			target = &users[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("user '%s' not found in LDAP directory", username)
	}

	// Ensure at least one unlocked administrator remains after applying lock/role edits.
	willLock := req.PasswordLocked != nil && *req.PasswordLocked
	willDemoteAdmin := req.ApplianceRole != nil && *req.ApplianceRole != "admin"
	if target.ApplianceRole == "admin" && !target.PasswordLocked && (willLock || willDemoteAdmin) {
		remainingAdmins := 0
		for _, u := range users {
			if u.Username != username && u.ApplianceRole == "admin" && !u.PasswordLocked {
				remainingAdmins++
			}
		}
		if remainingAdmins == 0 {
			return fmt.Errorf("cannot lock or demote the last active administrator account '%s'", username)
		}
	}

	d.mu.RLock()
	policy := d.policy
	baseDN := d.baseDN
	d.mu.RUnlock()

	if req.Password != nil && *req.Password != "" {
		if err := ValidatePasswordWithPolicy(*req.Password, policy); err != nil {
			return err
		}
	}

	var mods []string
	if req.Comment != nil {
		if strings.ContainsAny(*req.Comment, "\n\r\x00") {
			return fmt.Errorf("invalid characters in user comment")
		}
		c := strings.TrimSpace(*req.Comment)
		if c == "" {
			c = username
		}
		mods = append(mods, fmt.Sprintf("replace: gecos\ngecos: %s\n-\nreplace: cn\ncn: %s", c, c))
	}
	if req.Email != nil {
		rawEmail := strings.TrimSpace(*req.Email)
		if rawEmail != "" && (strings.ContainsAny(rawEmail, "\n\r\x00") || !strings.Contains(rawEmail, "@")) {
			return fmt.Errorf("invalid email address")
		}
		email := deriveUserEmail(username, rawEmail, baseDN)
		mods = append(mods, fmt.Sprintf("replace: mail\nmail: %s", email))
	}

	if req.Shell != nil && strings.TrimSpace(*req.Shell) != "" {
		sh := strings.TrimSpace(*req.Shell)
		if err := validateLoginShellExists(sh); err != nil {
			return err
		}
		mods = append(mods, fmt.Sprintf("replace: loginShell\nloginShell: %s", sh))
	} else if req.ApplianceRole != nil && req.Shell == nil {
		mods = append(mods, fmt.Sprintf("replace: loginShell\nloginShell: %s", DefaultShellForRole(*req.ApplianceRole)))
	}

	if req.Password != nil && *req.Password != "" {
		hash, err := HashSSHA(*req.Password)
		if err != nil {
			return err
		}
		mods = append(mods, fmt.Sprintf("replace: userPassword\nuserPassword: %s", hash))
		skipForce := req.SkipForceReset != nil && *req.SkipForceReset
		if policy.ForceResetOnAdminChange && !skipForce {
			mods = append(mods, "replace: pwdReset\npwdReset: TRUE")
		} else if skipForce {
			mods = append(mods, "delete: pwdReset")
		}
	}

	if req.PasswordLocked != nil {
		if *req.PasswordLocked {
			mods = append(mods, "replace: pwdAccountLockedTime\npwdAccountLockedTime: 000001010000Z")
		} else {
			mods = append(mods, "delete: pwdAccountLockedTime")
		}
	}

	if req.SSHKeys != nil {
		var keyBlock strings.Builder
		keyBlock.WriteString("replace: sshPublicKey\n")
		for _, k := range *req.SSHKeys {
			if strings.ContainsAny(k, "\n\r\x00") {
				return fmt.Errorf("invalid newline or control character in SSH public key")
			}
			k = strings.TrimSpace(k)
			if k != "" {
				keyBlock.WriteString("sshPublicKey: " + k + "\n")
			}
		}
		mods = append(mods, strings.TrimSuffix(keyBlock.String(), "\n"))
	}

	for _, mod := range mods {
		if err := d.runLDAPModify(username, baseDN, mod); err != nil {
			return err
		}
	}

	// Update group memberships if requested
	if req.Groups != nil || req.ApplianceRole != nil {
		desired := make(map[string]bool)
		if req.Groups != nil {
			for _, g := range *req.Groups {
				g = strings.TrimSpace(g)
				if g != "" {
					desired[g] = true
				}
			}
		} else {
			for _, g := range target.Groups {
				if g != "axonwall-admin" && g != "axonwall-operator" && g != "axonwall-readonly" && g != "axonwall-vpn" && g != "sudo" && g != "wheel" {
					desired[g] = true
				}
			}
		}
		if req.ApplianceRole != nil {
			delete(desired, "axonwall-admin")
			delete(desired, "axonwall-operator")
			delete(desired, "axonwall-readonly")
			delete(desired, "axonwall-vpn")
			for _, g := range RoleToGroups(*req.ApplianceRole) {
				desired[g] = true
			}
		}

		// A-M27: a list failure used to be discarded, silently skipping
		// the whole membership sync, and every group add/remove failure
		// was discarded too. Attempt every group, then report failures.
		allGroups, _, _, err := d.listLDAPGroupsInternal()
		if err != nil {
			return fmt.Errorf("failed to list LDAP groups for membership sync of %s: %w", username, err)
		}
		var groupErrs []string
		for _, g := range allGroups {
			if g.Name == username {
				continue
			}
			if err := d.setGroupMembership(g.Name, username, desired[g.Name]); err != nil {
				groupErrs = append(groupErrs, fmt.Sprintf("group %s: sync failed: %v", g.Name, err))
			}
		}
		for g := range desired {
			if _, err := d.EnsureLDAPGroupExists(g, 0); err != nil {
				groupErrs = append(groupErrs, fmt.Sprintf("group %s: ensure failed: %v", g, err))
				continue
			}
			if err := d.setGroupMembership(g, username, true); err != nil {
				groupErrs = append(groupErrs, fmt.Sprintf("group %s: attach failed: %v", g, err))
			}
		}
		if len(groupErrs) > 0 {
			return fmt.Errorf("updated LDAP user %s, but failed to sync groups: %s", username, strings.Join(groupErrs, "; "))
		}
	}

	if username == d.readConfiguredLocalAdminUser() && req.Password != nil && *req.Password != "" {
		d.syncBreakGlassPasswordFile(*req.Password)
	}

	d.syncLocalNSSMirrorIfNoSSSD("")
	InvalidateSSSDCache(username)
	_ = d.SyncRootSshPolicy()
	d.triggerVigilSync("update-user:" + username)
	return nil
}

// runLDAPModify applies one LDIF modify block for a user.
//
// A "No such attribute" failure is only benign for delete: operations
// (removing an attribute that was never set, e.g. unlocking a user that
// was never locked). For replace: it means the attribute does not exist
// — which is expected for pwdAccountLockedTime and sshPublicKey, two
// attributes CreateUser never sets — so those retry once as add:.
// Anything else is a real error (A-H6, round 2: the old code swallowed
// "No such attribute" for every modify, silently dropping a first-time
// account lock and a first SSH key).
func (d *DirectoryManager) runLDAPModify(username, baseDN, mod string) error {
	run := func(ldifMod string) (string, error) {
		ldif := fmt.Sprintf("dn: uid=%s,ou=users,%s\nchangetype: modify\n%s\n", username, baseDN, ldifMod)
		cmd, cmdErr := daemonLDAPCommand(baseDN, "ldapmodify")
		if cmdErr != nil {
			return "", cmdErr
		}
		cmd.Stdin = strings.NewReader(ldif)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(mod)
	if err == nil {
		return nil
	}
	// Legacy entries created before ldapPublicKey was added to CreateUser lack
	// the auxiliary objectClass required for sshPublicKey (error 65). Add it
	// once and retry the original modify cleanly.
	if strings.Contains(out, "sshPublicKey") && strings.Contains(out, "not allowed") &&
		(strings.HasPrefix(mod, "replace: sshPublicKey") || strings.HasPrefix(mod, "add: sshPublicKey")) {
		addOC := "add: objectClass\nobjectClass: ldapPublicKey"
		if ocOut, ocErr := run(addOC); ocErr != nil && !strings.Contains(ocOut, "Type or value exists") {
			return fmt.Errorf("failed to add ldapPublicKey objectClass for LDAP user %s: %s (%w)", username, ocOut, ocErr)
		}
		out, err = run(mod)
		if err == nil {
			return nil
		}
	}
	if !strings.Contains(out, "No such attribute") {
		return fmt.Errorf("failed to modify LDAP user %s: %s (%w)", username, out, err)
	}
	if strings.HasPrefix(mod, "delete:") {
		return nil
	}
	// replace: on an attribute that does not exist yet — retry as add:
	// when the block targets an add-if-absent attribute and carries
	// values; a bare replace of an absent attribute ("", true) is
	// already in the desired state.
	addMod, ok := replaceToAddForAbsentAttrs(mod)
	if !ok {
		return fmt.Errorf("failed to modify LDAP user %s: %s (%w)", username, out, err)
	}
	if addMod == "" {
		return nil
	}
	if out2, err2 := run(addMod); err2 != nil {
		return fmt.Errorf("failed to modify LDAP user %s: %s (%w)", username, out2, err2)
	}
	return nil
}

// replaceToAddForAbsentAttrs converts a replace: block into an add:
// block when it targets only attributes that may legitimately be absent
// (pwdAccountLockedTime, sshPublicKey — CreateUser never sets them) and
// carries values to add. It reports ok=false when the block targets
// other attributes (a missing attribute there is a real inconsistency,
// not a first-time set) or mixes in other operations. It returns
// ("", true) for a bare replace with no values: deleting an attribute
// that is already absent is the desired end state.
func replaceToAddForAbsentAttrs(mod string) (string, bool) {
	hasAbsentAttr := false
	hasValue := false
	var lines []string
	for _, ln := range strings.Split(mod, "\n") {
		if strings.HasPrefix(ln, "replace: ") {
			attr := strings.TrimSpace(strings.TrimPrefix(ln, "replace: "))
			if attr == "pwdAccountLockedTime" || attr == "sshPublicKey" || attr == "mail" || attr == "pwdReset" {
				hasAbsentAttr = true
				lines = append(lines, "add: "+attr)
				continue
			}
			return "", false
		}
		if strings.HasPrefix(ln, "sshPublicKey: ") || strings.HasPrefix(ln, "pwdAccountLockedTime: ") || strings.HasPrefix(ln, "mail: ") || strings.HasPrefix(ln, "pwdReset: ") {
			hasValue = true
		}
		lines = append(lines, ln)
	}
	if !hasAbsentAttr {
		return "", false
	}
	if !hasValue {
		return "", true
	}
	return strings.Join(lines, "\n"), true
}

// DeleteUser removes a human user from the OpenLDAP directory (after verifying at least one unlocked admin remains).
func (d *DirectoryManager) DeleteUser(username string, removeHome bool) error {
	if err := d.checkWritePermitted(); err != nil {
		return err
	}

	username = strings.TrimSpace(username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username: %s", username)
	}
	if IsProtectedUser(username, 1000) {
		return fmt.Errorf("cannot delete protected system account '%s'", username)
	}

	users, err := d.listLDAPUsersInternal()
	if err != nil {
		return err
	}

	remainingAdmins := 0
	found := false
	for _, u := range users {
		if u.Username == username {
			found = true
			continue
		}
		if u.ApplianceRole == "admin" && !u.PasswordLocked {
			remainingAdmins++
		}
	}
	if !found {
		return fmt.Errorf("user '%s' not found in LDAP directory", username)
	}
	if remainingAdmins == 0 {
		return fmt.Errorf("cannot delete the last active administrator account '%s'", username)
	}

	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	// Remove from all groups. A-H5 (round 2): group-removal failures used
	// to be discarded, so a "deleted" user could keep its roles.
	allGroups, _, _, _ := d.listLDAPGroupsInternal()
	var errs []string
	for _, g := range allGroups {
		if err := d.setGroupMembership(g.Name, username, false); err != nil {
			errs = append(errs, fmt.Sprintf("remove from group %s: %v", g.Name, err))
		}
	}

	// Delete user entry and personal group. A-H5 (round 2): both deletes
	// used to be discarded and the function unconditionally returned nil,
	// so a "deleted" user still existed and could still log in.
	userDN := fmt.Sprintf("uid=%s,ou=users,%s", username, baseDN)
	if err := d.ldapDeleteEntry(userDN); err != nil {
		errs = append(errs, err.Error())
		// The entry (and its password/SSH keys) is still there: do not
		// remove the home directory or sync the NSS mirror as if the
		// user were gone.
		return fmt.Errorf("failed to delete user '%s': %s", username, strings.Join(errs, "; "))
	}
	groupDN := fmt.Sprintf("cn=%s,ou=groups,%s", username, baseDN)
	if err := d.ldapDeleteEntry(groupDN); err != nil {
		errs = append(errs, err.Error())
	}

	if removeHome {
		_ = os.RemoveAll(filepath.Join("/home", username))
	}
	// Lock any lingering local /etc/shadow entry so a deleted LDAP/migrated account
	// cannot authenticate via stale local shadow hashes.
	_ = exec.Command("usermod", "-L", username).Run()

	d.syncLocalNSSMirrorIfNoSSSD(username)
	InvalidateSSSDCache(username)
	_ = d.SyncRootSshPolicy()
	d.triggerVigilSync("delete-user:" + username)
	if len(errs) > 0 {
		return fmt.Errorf("deleted user '%s' but with failures: %s", username, strings.Join(errs, "; "))
	}
	return nil
}

// ldapDeleteEntry deletes one DN with ldapdelete. A missing entry ("No such
// object", e.g. a personal group that was never created) is not an error;
// any other failure is, and must fail the caller's delete (A-H5).
func (d *DirectoryManager) ldapDeleteEntry(dn string) error {
	cmd, cmdErr := d.ldapCommand("ldapdelete", dn)
	if cmdErr != nil {
		return cmdErr
	}
	out, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such object") {
		return fmt.Errorf("ldapdelete %s: %s (%w)", dn, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (d *DirectoryManager) isDirectoryProvisioned() bool {
	_, err := os.Stat(LDAPBaseDNFile)
	return err == nil
}

// Authenticate verifies a user's password via OpenLDAP Simple Bind (enforcing ppolicy lockouts),
// with a break-glass fallback to local shadow only for root or before OpenLDAP is provisioned.
func (d *DirectoryManager) Authenticate(req AuthUserRequest) AuthUserResponse {
	username := strings.TrimSpace(req.Username)
	password := req.Password
	if username == "" || password == "" {
		return AuthUserResponse{Success: false, Message: "Username and password required"}
	}
	if !validUsernameRegex.MatchString(username) {
		return AuthUserResponse{Success: false, Message: "Invalid username"}
	}

	if username == "root" {
		return d.localUsers.Authenticate(req)
	}

	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	users, err := d.listLDAPUsersInternal()
	if err != nil {
		// Fail closed for directory accounts when OpenLDAP is provisioned; root break-glass is handled above.
		if d.isDirectoryProvisioned() {
			return AuthUserResponse{Success: false, Message: "Directory authentication service unavailable"}
		}
		return d.localUsers.Authenticate(req)
	}

	var target *LocalUser
	for i := range users {
		if users[i].Username == username {
			target = &users[i]
			break
		}
	}
	if target == nil {
		if d.isDirectoryProvisioned() {
			return AuthUserResponse{Success: false, Message: "Invalid username or password"}
		}
		return d.localUsers.Authenticate(req)
	}
	if target.PasswordLocked {
		return AuthUserResponse{Success: false, Message: "Account is locked by administrator or password policy"}
	}

	// Perform LDAP Simple Bind using a transient 0600 secret file in /run/eluvixos (never argv!)
	_ = os.MkdirAll("/run/eluvixos", 0750)
	tmpFile, err := os.CreateTemp("/run/eluvixos", "ldapbind-*")
	if err != nil {
		return AuthUserResponse{Success: false, Message: "Internal authentication error"}
	}
	tmpPath := tmpFile.Name()
	_ = os.Chmod(tmpPath, 0600)
	_, _ = tmpFile.WriteString(password)
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	userDN := fmt.Sprintf("uid=%s,ou=users,%s", username, baseDN)
	// Audit 2026-12-14 (L-05): the user password must never cross
	// even loopback in cleartext. Bind over LDAPS (slapd listens on
	// ldaps:/// with the local CA cert from EnsureStandaloneSlapdTLS);
	// if the LDAPS listener is unavailable, retry once with StartTLS
	// (-ZZ, required — a failed TLS upgrade aborts the bind). There
	// is no plaintext fallback.
	var out []byte
	var bindErr error
	for _, args := range [][]string{
		{"-x", "-H", "ldaps://127.0.0.1:636", "-D", userDN, "-y", tmpPath},
		{"-x", "-ZZ", "-H", "ldap://127.0.0.1:389", "-D", userDN, "-y", tmpPath},
	} {
		cmd := exec.Command("ldapwhoami", args...)
		out, bindErr = cmd.CombinedOutput()
		if bindErr == nil {
			break
		}
	}
	if bindErr != nil {
		msg := "Invalid credentials"
		if strings.Contains(string(out), "Account locked") {
			msg = "Account locked due to too many failed login attempts"
		}
		return AuthUserResponse{Success: false, Message: msg}
	}

	return AuthUserResponse{
		Success:            true,
		Username:           target.Username,
		ApplianceRole:      target.ApplianceRole,
		Groups:             target.Groups,
		MustChangePassword: target.MustChangePassword,
	}
}

// ChangeOwnPassword allows an authenticated non-root directory user to change
// only their own password after verifying their current password.
func (d *DirectoryManager) ChangeOwnPassword(username, currentPassword, newPassword string) error {
	if err := d.checkWritePermitted(); err != nil {
		return err
	}

	username = strings.TrimSpace(username)
	if username == "root" {
		return fmt.Errorf("root password cannot be changed via self-service")
	}
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username '%s'", username)
	}
	if currentPassword == "" || newPassword == "" {
		return fmt.Errorf("current and new passwords are required")
	}
	if strings.ContainsAny(currentPassword, "\n\r\x00") || strings.ContainsAny(newPassword, "\n\r\x00") {
		return fmt.Errorf("invalid control character in password")
	}
	if newPassword == currentPassword {
		return fmt.Errorf("new password must differ from current password")
	}

	d.mu.RLock()
	policy := d.policy
	baseDN := d.baseDN
	d.mu.RUnlock()
	if err := ValidatePasswordWithPolicy(newPassword, policy); err != nil {
		return err
	}

	authRes := d.Authenticate(AuthUserRequest{
		Username: username,
		Password: currentPassword,
	})
	if !authRes.Success {
		msg := strings.TrimSpace(authRes.Message)
		if msg == "" {
			msg = "current password verification failed"
		}
		return fmt.Errorf("%s", msg)
	}

	inLDAP := false
	if ldapUsers, err := d.listLDAPUsersInternal(); err == nil {
		for _, u := range ldapUsers {
			if u.Username == username {
				inLDAP = true
				break
			}
		}
	}

	if inLDAP {
		hash, err := HashSSHA(newPassword)
		if err != nil {
			return err
		}
		mod := fmt.Sprintf("replace: userPassword\nuserPassword: %s", hash)
		if err := d.runLDAPModify(username, baseDN, mod); err != nil {
			return err
		}
		_ = d.runLDAPModify(username, baseDN, "delete: pwdReset")
	} else {
		if d.localUsers == nil {
			return fmt.Errorf("local user manager is unavailable")
		}
		if err := d.localUsers.SetPassword(username, newPassword); err != nil {
			return err
		}
	}

	if username == "admin" {
		d.syncBreakGlassPasswordFile(newPassword)
	}

	d.syncLocalNSSMirrorIfNoSSSD("")
	InvalidateSSSDCache(username)
	return nil
}

// UpdatePasswordPolicy updates the OpenLDAP cn=default,ou=policies,<baseDN> entry and persists the policy.
func (d *DirectoryManager) UpdatePasswordPolicy(policy PasswordPolicyConfig) error {
	if err := d.checkWritePermitted(); err != nil {
		return err
	}
	if policy.MinLength < 8 {
		policy.MinLength = 8
	}
	if policy.LockoutDurationSeconds < 60 {
		policy.LockoutDurationSeconds = 60
	}

	d.mu.Lock()
	d.policy = policy
	baseDN := d.baseDN
	d.mu.Unlock()

	d.savePersistedPolicy(policy)

	maxAgeSeconds := policy.MaxAgeDays * 86400
	minAgeSeconds := policy.MinAgeHours * 3600
	mustChangeStr := "FALSE"
	if policy.ForceResetOnAdminChange {
		mustChangeStr = "TRUE"
	}
	ldif := fmt.Sprintf(`dn: cn=default,ou=policies,%s
changetype: modify
replace: pwdMinLength
pwdMinLength: %d
-
replace: pwdInHistory
pwdInHistory: %d
-
replace: pwdMaxFailure
pwdMaxFailure: %d
-
replace: pwdLockoutDuration
pwdLockoutDuration: %d
-
replace: pwdMaxAge
pwdMaxAge: %d
-
replace: pwdMinAge
pwdMinAge: %d
-
replace: pwdMustChange
pwdMustChange: %s
-
replace: pwdSafeModify
pwdSafeModify: TRUE
-
replace: pwdCheckQuality
pwdCheckQuality: 2
`, baseDN, policy.MinLength, policy.HistoryCount, policy.MaxFailures, policy.LockoutDurationSeconds, maxAgeSeconds, minAgeSeconds, mustChangeStr)

	cmd, cmdErr := d.ldapCommand("ldapmodify")
	if cmdErr != nil {
		return cmdErr
	}
	cmd.Stdin = strings.NewReader(ldif)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to update OpenLDAP password policy: %s (%w)", string(out), err)
	}

	_ = d.SyncRootSshPolicy()
	return nil
}

func cleanNSSField(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ':' || r == '\n' || r == '\r' || r == '\x00' {
			return -1
		}
		return r
	}, s)
}

func isValidNSSIdent(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			if i == 0 && (r == '-' || r == '.') {
				return false
			}
			continue
		}
		return false
	}
	return true
}

var (
	mirroredNSSStatePath = "/var/lib/eluvixos/ldap/mirrored-nss.json"
	etcPasswdPath        = "/etc/passwd"
	etcGroupPath         = "/etc/group"
	etcShadowPath        = "/etc/shadow"
)

type mirroredNSSState struct {
	Users  []string `json:"users"`
	Groups []string `json:"groups"`
}

func loadMirroredNSSState(path string) (map[string]bool, map[string]bool) {
	users := make(map[string]bool)
	groups := make(map[string]bool)
	raw, err := os.ReadFile(path)
	if err != nil {
		return users, groups
	}
	var st mirroredNSSState
	if json.Unmarshal(raw, &st) != nil {
		return users, groups
	}
	for _, u := range st.Users {
		if u != "" {
			users[u] = true
		}
	}
	for _, g := range st.Groups {
		if g != "" {
			groups[g] = true
		}
	}
	return users, groups
}

func saveMirroredNSSState(path string, users, groups []string) {
	if path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0750)
	b, err := json.MarshalIndent(mirroredNSSState{Users: users, Groups: groups}, "", "  ")
	if err != nil {
		return
	}
	_ = writeAtomicNSSFile(path, append(b, '\n'), 0640)
}

func localEtcGroupExists(groupFilePath, groupName string) bool {
	b, err := os.ReadFile(groupFilePath)
	if err != nil {
		return false
	}
	prefix := groupName + ":"
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			return true
		}
	}
	return false
}

func appendAxonwallLDAPTag(gecos string) string {
	gecos = strings.TrimSpace(gecos)
	if strings.Contains(gecos, "[axonwall-ldap]") {
		return gecos
	}
	if gecos == "" {
		return "[axonwall-ldap]"
	}
	return gecos + " [axonwall-ldap]"
}

// writeAtomicNSSFile replaces an NSS file (/etc/passwd, /etc/group,
// /etc/shadow, mirrored state) via tmp+rename in the same directory,
// so readers always see the old file or the new file, never a torn
// one. The tmp name is unique and created O_EXCL (os.CreateTemp):
// the previous fixed "<target>.axon_tmp" name let a planted symlink
// redirect this root daemon's write (and the rename would then
// replace the target with the symlink), and concurrent writers
// collided on the shared tmp path. Same shape as
// writeJSONFileAtomic. The tmp starts 0600 and is chmodded to perm
// before the rename, so /etc/shadow content is never briefly
// world-readable.
func writeAtomicNSSFile(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(targetPath)+".axon_tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// syncLocalNSSMirrorIfNoSSSD mirrors OpenLDAP POSIX users and groups into /etc/passwd, /etc/group, and /etc/shadow
// on musl/Alpine Linux systems where libnss_sss is not available.
func (d *DirectoryManager) syncLocalNSSMirrorIfNoSSSD(deletedUser string) {
	if hasSSSD() {
		return
	}

	ldapUsers, err := d.listLDAPUsersInternal()
	if err != nil {
		return
	}
	ldapGroups, _, _, _ := d.listLDAPGroupsInternal()
	d.applyLocalNSSMirror(deletedUser, ldapUsers, ldapGroups)
}

func isPrivilegedNSSGroup(name string, gid int) bool {
	if gid < 1000 || gid == 65534 {
		return true
	}
	return privilegedSystemGroups[name]
}

func isPrivilegedNSSUser(name string, uid, gid int) bool {
	if name == "root" || name == "axonwall" || name == "axonwall-api" || name == "sshd" || name == "nobody" {
		return true
	}
	return uid < 1000 || gid < 1000 || uid == 65534 || gid == 65534
}

func (d *DirectoryManager) applyLocalNSSMirror(deletedUser string, ldapUsers []LocalUser, ldapGroups []LocalGroup) {
	mirroredUsers, mirroredGroups := loadMirroredNSSState(mirroredNSSStatePath)

	ldapUserByName := make(map[string]LocalUser, len(ldapUsers))
	var activeUsers []string
	for _, u := range ldapUsers {
		cleanU := cleanNSSField(u.Username)
		if !isValidNSSIdent(cleanU) || isPrivilegedNSSUser(cleanU, u.UID, u.GID) {
			continue
		}
		ldapUserByName[cleanU] = u
		if cleanU != deletedUser {
			activeUsers = append(activeUsers, cleanU)
		}
		if u.HomeDir != "" && u.UID >= 1000 {
			seedUserZshrc(u.HomeDir, u.UID, u.GID)
		}
	}

	// 1. Synchronize /etc/group
	ldapGroupByName := make(map[string]LocalGroup, len(ldapGroups))
	var activeGroups []string
	for _, g := range ldapGroups {
		cleanG := cleanNSSField(g.Name)
		if !isValidNSSIdent(cleanG) || isPrivilegedNSSGroup(cleanG, g.GID) {
			continue
		}
		ldapGroupByName[cleanG] = g
		if cleanG != deletedUser {
			activeGroups = append(activeGroups, cleanG)
		}
	}
	if groupBytes, err := os.ReadFile(etcGroupPath); err == nil {
		var newGroupLines []string
		seenGroups := make(map[string]bool)
		for _, line := range strings.Split(string(groupBytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				if line != "" {
					newGroupLines = append(newGroupLines, line)
				}
				continue
			}
			parts := strings.Split(trimmed, ":")
			if len(parts) < 4 {
				newGroupLines = append(newGroupLines, line)
				continue
			}
			gName := parts[0]
			gGID, gErr := strconv.Atoi(parts[2])
			if deletedUser != "" && gName == deletedUser && mirroredGroups[gName] {
				continue
			}
			if lg, ok := ldapGroupByName[gName]; ok {
				seenGroups[gName] = true
				// Never merge LDAP members into low-GID (< 1000) or privileged local system groups.
				if gErr != nil || isPrivilegedNSSGroup(gName, gGID) {
					newGroupLines = append(newGroupLines, line)
					continue
				}
				// Merge existing local system members with LDAP members
				memberMap := make(map[string]bool)
				var mergedMembers []string
				if parts[3] != "" {
					for _, m := range strings.Split(parts[3], ",") {
						m = strings.TrimSpace(m)
						if m == "" || m == deletedUser {
							continue
						}
						// Keep non-LDAP members or still-valid LDAP members
						if _, isLDAP := ldapUserByName[m]; !isLDAP {
							memberMap[m] = true
							mergedMembers = append(mergedMembers, m)
						}
					}
				}
				for _, m := range lg.Members {
					cleanM := cleanNSSField(m)
					if cleanM != "" && cleanM != deletedUser && isValidNSSIdent(cleanM) && !memberMap[cleanM] {
						memberMap[cleanM] = true
						mergedMembers = append(mergedMembers, cleanM)
					}
				}
				newGroupLines = append(newGroupLines, fmt.Sprintf("%s:%s:%s:%s", cleanNSSField(gName), parts[1], parts[2], strings.Join(mergedMembers, ",")))
			} else if gGID >= 10000 && gGID < 60000 && mirroredGroups[gName] {
				// Stale LDAP-mirrored group removed from directory (pre-existing local GIDs are preserved)
				continue
			} else {
				newGroupLines = append(newGroupLines, line)
			}
		}
		for _, lg := range ldapGroups {
			cleanG := cleanNSSField(lg.Name)
			if !isValidNSSIdent(cleanG) || isPrivilegedNSSGroup(cleanG, lg.GID) || seenGroups[cleanG] || (deletedUser != "" && cleanG == deletedUser) {
				continue
			}
			var cleanMembers []string
			for _, m := range lg.Members {
				cleanM := cleanNSSField(m)
				if cleanM != "" && cleanM != deletedUser && isValidNSSIdent(cleanM) {
					cleanMembers = append(cleanMembers, cleanM)
				}
			}
			newGroupLines = append(newGroupLines, fmt.Sprintf("%s:x:%d:%s", cleanG, lg.GID, strings.Join(cleanMembers, ",")))
		}
		newGroupContent := strings.Join(newGroupLines, "\n") + "\n"
		if newGroupContent != string(groupBytes) {
			_ = writeAtomicNSSFile(etcGroupPath, []byte(newGroupContent), 0644)
		}
	}

	// 2. Synchronize /etc/passwd
	validUsers := make(map[string]bool)
	if passwdBytes, err := os.ReadFile(etcPasswdPath); err == nil {
		var newPasswdLines []string
		seenUsers := make(map[string]bool)
		for _, line := range strings.Split(string(passwdBytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				if line != "" {
					newPasswdLines = append(newPasswdLines, line)
				}
				continue
			}
			parts := strings.Split(trimmed, ":")
			if len(parts) < 7 {
				newPasswdLines = append(newPasswdLines, line)
				continue
			}
			uName := parts[0]
			uUID, _ := strconv.Atoi(parts[2])
			isTrackedMirror := mirroredUsers[uName] || strings.Contains(parts[4], "[axonwall-ldap]")
			if deletedUser != "" && uName == deletedUser && isTrackedMirror {
				continue
			}
			if lu, ok := ldapUserByName[uName]; ok && !isPrivilegedNSSUser(uName, uUID, lu.GID) {
				seenUsers[uName] = true
				validUsers[uName] = true
				gecos := appendAxonwallLDAPTag(cleanNSSField(strings.ReplaceAll(lu.Comment, ":", " ")))
				home := cleanNSSField(lu.HomeDir)
				if home == "" {
					home = "/home/" + cleanNSSField(lu.Username)
				}
				sh := resolveLocalNSSShell(lu.Shell, lu.ApplianceRole)
				newPasswdLines = append(newPasswdLines, fmt.Sprintf("%s:x:%d:%d:%s:%s:%s", cleanNSSField(lu.Username), lu.UID, lu.GID, gecos, home, sh))
			} else if uUID >= 10000 && uUID < 60000 && isTrackedMirror {
				// Stale LDAP-mirrored user removed from directory (local UIDs in 10000-59999 are preserved)
				continue
			} else {
				validUsers[uName] = true
				newPasswdLines = append(newPasswdLines, line)
			}
		}
		for _, lu := range ldapUsers {
			cleanU := cleanNSSField(lu.Username)
			if !isValidNSSIdent(cleanU) || isPrivilegedNSSUser(cleanU, lu.UID, lu.GID) || seenUsers[cleanU] || (deletedUser != "" && cleanU == deletedUser) {
				continue
			}
			validUsers[cleanU] = true
			gecos := appendAxonwallLDAPTag(cleanNSSField(strings.ReplaceAll(lu.Comment, ":", " ")))
			home := cleanNSSField(lu.HomeDir)
			if home == "" {
				home = "/home/" + cleanU
			}
			sh := resolveLocalNSSShell(lu.Shell, lu.ApplianceRole)
			newPasswdLines = append(newPasswdLines, fmt.Sprintf("%s:x:%d:%d:%s:%s:%s", cleanU, lu.UID, lu.GID, gecos, home, sh))
		}
		newPasswdContent := strings.Join(newPasswdLines, "\n") + "\n"
		if newPasswdContent != string(passwdBytes) {
			_ = writeAtomicNSSFile(etcPasswdPath, []byte(newPasswdContent), 0644)
		}
	}

	// 3. Synchronize /etc/shadow (use '*' for unlocked LDAP accounts so OpenSSH without PAM permits publickey auth)
	if shadowBytes, err := os.ReadFile(etcShadowPath); err == nil {
		var newShadowLines []string
		seenShadow := make(map[string]bool)
		for _, line := range strings.Split(string(shadowBytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				if line != "" {
					newShadowLines = append(newShadowLines, line)
				}
				continue
			}
			parts := strings.Split(trimmed, ":")
			if len(parts) < 2 {
				newShadowLines = append(newShadowLines, line)
				continue
			}
			uName := parts[0]
			if !validUsers[uName] || (deletedUser != "" && uName == deletedUser && (mirroredUsers[uName] || len(ldapUserByName) > 0)) {
				if !validUsers[uName] {
					continue
				}
			}
			if lu, ok := ldapUserByName[uName]; ok && uName != "root" {
				seenShadow[uName] = true
				if lu.PasswordLocked {
					parts[1] = "!"
				} else if parts[1] == "" || strings.HasPrefix(parts[1], "!") {
					parts[1] = "*"
				}
				newShadowLines = append(newShadowLines, strings.Join(parts, ":"))
			} else {
				newShadowLines = append(newShadowLines, line)
			}
		}
		for _, lu := range ldapUsers {
			cleanU := cleanNSSField(lu.Username)
			if !isValidNSSIdent(cleanU) || seenShadow[cleanU] || cleanU == "root" || (deletedUser != "" && cleanU == deletedUser) {
				continue
			}
			pwField := "*"
			if lu.PasswordLocked {
				pwField = "!"
			}
			newShadowLines = append(newShadowLines, fmt.Sprintf("%s:%s:19723:0:99999:7:::", cleanU, pwField))
		}
		newShadowContent := strings.Join(newShadowLines, "\n") + "\n"
		if newShadowContent != string(shadowBytes) {
			_ = writeAtomicNSSFile(etcShadowPath, []byte(newShadowContent), 0640)
		}
	}

	saveMirroredNSSState(mirroredNSSStatePath, activeUsers, activeGroups)
}

// axonwallSshdConfPath is the sshd drop-in written by SyncRootSshPolicy.
// It is a variable so tests can point it at a fixture path.
var axonwallSshdConfPath = "/etc/ssh/sshd_config.d/axonwall.conf"

// SyncRootSshPolicy checks whether at least one active axonwall-admin user exists in OpenLDAP.
// Once an admin user exists (and DisableRootSshWhenAdminExists is true), it sets PermitRootLogin no
// in /etc/ssh/sshd_config.d/axonwall.conf and reloads sshd.
func (d *DirectoryManager) SyncRootSshPolicy() error {
	d.mu.RLock()
	disableRoot := d.policy.DisableRootSshWhenAdminExists
	d.mu.RUnlock()

	adminCount := 0
	if users, err := d.listLDAPUsersInternal(); err == nil {
		for _, u := range users {
			// Count unlocked admin users (specifically human admins with SSH keys or custom accounts, or any unlocked admin)
			if u.ApplianceRole == "admin" && !u.PasswordLocked && (u.Username != "admin" || u.HasSSHKeys) {
				adminCount++
			}
		}
	}

	permitRoot := "prohibit-password"
	if disableRoot && adminCount > 0 {
		permitRoot = "no"
	}

	usePAMLine := ""
	if _, err := os.Stat("/etc/pam.d/sshd"); err == nil {
		usePAMLine = "UsePAM yes\n"
	}

	sshdConf := fmt.Sprintf(`# ==============================================================================
# EluvixOS Hardened SSH Configuration (Keys Only + SSSD/OpenLDAP Integration)
# ==============================================================================
PermitRootLogin %s
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
%sAuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys %%u
AuthorizedKeysCommandUser nobody
X11Forwarding no
MaxAuthTries 3
`, permitRoot, usePAMLine)

	confPath := axonwallSshdConfPath
	existing, _ := os.ReadFile(confPath)
	if string(existing) != sshdConf {
		// A-L30: the old code swallowed both the config write and
		// the reload, returning nil while the running sshd kept
		// the old root-login policy. Both failures are errors now.
		if err := os.MkdirAll(filepath.Dir(confPath), 0755); err != nil {
			return fmt.Errorf("failed to create sshd config dir %s: %w", filepath.Dir(confPath), err)
		}
		if err := os.WriteFile(confPath, []byte(sshdConf), 0644); err != nil {
			return fmt.Errorf("failed to write sshd config %s: %w", confPath, err)
		}
		if exec.Command("systemctl", "--no-ask-password", "reload", "ssh").Run() != nil {
			if exec.Command("systemctl", "--no-ask-password", "reload", "sshd").Run() != nil {
				if err := exec.Command("rc-service", "sshd", "reload").Run(); err != nil {
					return fmt.Errorf("failed to reload sshd after updating %s (tried systemctl reload ssh, systemctl reload sshd, rc-service sshd reload): %w", confPath, err)
				}
			}
		}
	}
	return nil
}

// MigrateLocalHumanUsers migrates any human accounts (1000 <= UID < 60000) from /etc/passwd,
// /etc/shadow, and ~/.ssh/authorized_keys into OpenLDAP, preserving their password hashes and SSH keys.
func (d *DirectoryManager) MigrateLocalHumanUsers() ([]string, error) {
	if err := d.checkWritePermitted(); err != nil {
		return nil, err
	}

	osUsers, err := d.localUsers.ParsePasswd()
	if err != nil {
		return nil, err
	}
	shadowMap, _ := d.localUsers.parseShadowInternal()
	ldapUsers, err := d.listLDAPUsersInternal()
	if err != nil {
		return nil, err
	}

	inLDAP := make(map[string]bool)
	for _, u := range ldapUsers {
		inLDAP[u.Username] = true
	}

	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	var migrated []string
	for _, u := range osUsers {
		if u.IsSystem || u.Username == "root" || u.Username == "nobody" || inLDAP[u.Username] {
			continue
		}

		// Preserve existing shadow crypt hash if present
		passAttr := "userPassword: !"
		if sh, ok := shadowMap[u.Username]; ok && sh != "" && sh != "!" && sh != "*" && sh != "x" {
			passAttr = "userPassword: {CRYPT}" + sh
		}

		_, _ = d.EnsureLDAPGroupExists(u.Username, u.GID)

		comment := cleanNSSField(strings.TrimSpace(u.Comment))
		if comment == "" {
			comment = u.Username
		}
		shell := strings.TrimSpace(u.Shell)
		adminShell := defaultInteractiveAdminShell()
		if shell == "" || (shell == "/bin/bash" && adminShell == "/usr/bin/zsh") || !allowedLoginShells[shell] {
			shell = adminShell
		}

		var sshLines strings.Builder
		for _, k := range u.SSHKeys {
			if strings.ContainsAny(k, "\n\r\x00") {
				continue
			}
			k = strings.TrimSpace(k)
			if k != "" {
				sshLines.WriteString("sshPublicKey: " + k + "\n")
			}
		}

		email := deriveUserEmail(u.Username, "", baseDN)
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
homeDirectory: /home/%s
loginShell: %s
%s
%s`, u.Username, baseDN, u.Username, comment, u.Username, email, comment, u.UID, u.GID, u.Username, shell, passAttr, sshLines.String())

		cmd, cmdErr := d.ldapCommand("ldapadd")
		if cmdErr != nil {
			log.Printf("[Directory] Failed to migrate local user %s to LDAP: %v", u.Username, cmdErr)
			continue
		}
		cmd.Stdin = strings.NewReader(ldif)
		if out, err := cmd.CombinedOutput(); err != nil && !strings.Contains(string(out), "Already exists") {
			log.Printf("[Directory] Failed to migrate local user %s to LDAP: %s", u.Username, string(out))
			continue
		}

		// Migrate group memberships and map sudo -> axonwall-admin
		role := u.ApplianceRole
		for _, g := range u.Groups {
			if g == u.Username {
				continue
			}
			_, _ = d.EnsureLDAPGroupExists(g, 0)
			_ = d.setGroupMembership(g, u.Username, true)
		}
		for _, g := range RoleToGroups(role) {
			_, _ = d.EnsureLDAPGroupExists(g, 0)
			_ = d.setGroupMembership(g, u.Username, true)
		}

		// Lock local /etc/shadow hash so migrated users are solely governed by OpenLDAP policy.
		_ = exec.Command("usermod", "-L", u.Username).Run()

		seedUserZshrc("/home/"+u.Username, u.UID, u.GID)
		migrated = append(migrated, u.Username)
		InvalidateSSSDCache(u.Username)
	}

	if len(migrated) > 0 {
		d.syncLocalNSSMirrorIfNoSSSD("")
		_ = d.SyncRootSshPolicy()
	}
	return migrated, nil
}

// GetStatus returns live health, replication CSN, clock skew, and policy status for the Identity Directory.
func (d *DirectoryManager) GetStatus() DirectoryStatus {
	d.syncLocalNSSMirrorIfNoSSSD("")

	d.mu.RLock()
	status := DirectoryStatus{
		BaseDN:         d.baseDN,
		ServerID:       d.serverID,
		HaSyncEnabled:  d.haEnabled,
		HaRole:         d.haRole,
		PeerURI:        d.peerURI,
		AdminSeedError: d.adminSeedError,
		PasswordPolicy: d.policy,
	}
	d.mu.RUnlock()

	status.SlapdRunning = exec.Command("systemctl", "is-active", "--quiet", "slapd").Run() == nil ||
		exec.Command("pgrep", "-x", "slapd").Run() == nil
	status.SssdRunning = exec.Command("systemctl", "is-active", "--quiet", "sssd").Run() == nil ||
		exec.Command("pgrep", "-x", "sssd").Run() == nil ||
		(!hasSSSD() && status.SlapdRunning)

	// Check local contextCSN
	if status.SlapdRunning && status.BaseDN != "" {
		cmd, cmdErr := d.ldapCommand("ldapsearch", "-LLL", "-b", status.BaseDN, "-s", "base", "contextCSN")
		if cmdErr == nil {
			if out, err := cmd.Output(); err == nil {
				entries := ParseLDIFEntries(string(out))
				if len(entries) > 0 {
					status.ContextCSN = strings.Join(entries[0]["contextcsn"], " | ")
				}
			}
		}
	}

	// Check peer contextCSN if HA sync is enabled and peerURI is configured
	if status.HaSyncEnabled && status.PeerURI != "" && status.BaseDN != "" {
		replPassBytes, _ := os.ReadFile(LDAPReplPassFile)
		replPass := strings.TrimSpace(string(replPassBytes))
		if replPass != "" {
			_ = os.MkdirAll("/run/eluvixos", 0750)
			if tmp, err := os.CreateTemp("/run/eluvixos", "replcheck-*"); err == nil {
				tmpPath := tmp.Name()
				_ = os.Chmod(tmpPath, 0600)
				_, _ = tmp.WriteString(replPass)
				_ = tmp.Close()
				ctxCmd := exec.Command("ldapsearch", "-LLL", "-x", "-H", status.PeerURI, "-D", "cn=replicator,"+status.BaseDN, "-y", tmpPath, "-b", status.BaseDN, "-s", "base", "contextCSN")
				ctxCmd.Env = append(os.Environ(), "LDAPTLS_CACERT="+HAPKICACertPath)
				if out, err := ctxCmd.Output(); err == nil {
					entries := ParseLDIFEntries(string(out))
					if len(entries) > 0 {
						status.PeerContextCSN = strings.Join(entries[0]["contextcsn"], " | ")
					}
				}
				_ = os.Remove(tmpPath)
			}
		}
		status.InSync = status.ContextCSN != "" && status.ContextCSN == status.PeerContextCSN
	} else {
		status.InSync = status.SlapdRunning
	}

	// Measure chrony clock skew
	if out, err := exec.Command("chronyc", "-c", "tracking").Output(); err == nil {
		// CSV format: field 4 is System time offset in seconds
		parts := strings.Split(strings.TrimSpace(string(out)), ",")
		if len(parts) > 4 {
			if sec, err := strconv.ParseFloat(parts[4], 64); err == nil {
				status.ClockSkewMs = sec * 1000.0
			}
		}
	}

	// Check sshd root login status
	if sshdBytes, err := os.ReadFile("/etc/ssh/sshd_config.d/axonwall.conf"); err == nil {
		status.RootSshDisabled = strings.Contains(string(sshdBytes), "PermitRootLogin no")
	}

	// Count LDAP users and unmigrated local users
	ldapUsers, _ := d.listLDAPUsersInternal()
	status.TotalDirectoryUsers = len(ldapUsers)
	inLDAP := make(map[string]bool)
	for _, u := range ldapUsers {
		inLDAP[u.Username] = true
		if u.ApplianceRole == "admin" && !u.PasswordLocked {
			status.AdminUsersCount++
		}
	}
	if osUsers, err := d.localUsers.ParsePasswd(); err == nil {
		for _, u := range osUsers {
			if !u.IsSystem && u.Username != "root" && !inLDAP[u.Username] {
				status.UnmigratedLocalCount++
			}
		}
	}

	status.Backend = d.Backend()
	if provider, err := d.Provider(); err != nil {
		status.ProviderAvailable = false
		status.ProviderError = err.Error()
	} else {
		status.ProviderAvailable = provider.Available() == nil
		if !status.ProviderAvailable {
			status.ProviderError = provider.Available().Error()
		}
	}
	status.Consumers = d.ConsumerBindingStatus()

	_ = time.Now()
	return status
}

const defaultDecknexusBindSecretPath = "/etc/eluvixos/decknexus/ldap-bind.secret"

// ldapPluginClientsDir, ldapPluginSecretsDir, and decknexusBindSecretPath
// mirror the canonical paths but are variables so tests can redirect them.
var (
	ldapPluginClientsDir    = LDAPPluginClientsDir
	ldapPluginSecretsDir    = LDAPPluginSecretsDir
	decknexusBindSecretPath = defaultDecknexusBindSecretPath
)

// resolvePluginLDAPSecret resolves the persisted bind secret for pluginID.
// For decknexus, an existing /etc/eluvixos/decknexus/ldap-bind.secret is the
// single source of truth so EnsurePluginLDAPIntegration never mints a
// conflicting random password against K8s Secret/decknexus-secrets.
func resolvePluginLDAPSecret(pluginID string) (string, error) {
	secretFile := filepath.Join(ldapPluginSecretsDir, pluginID+".pw")
	if pluginID == "decknexus" && (ldapPluginSecretsDir == LDAPPluginSecretsDir || decknexusBindSecretPath != defaultDecknexusBindSecretPath) {
		if raw, err := os.ReadFile(decknexusBindSecretPath); err == nil {
			trimmed := strings.TrimSpace(string(raw))
			if len(trimmed) >= 16 {
				if err := normalizeSecretFileNoNewlineKeepMode(decknexusBindSecretPath); err != nil {
					return "", fmt.Errorf("normalize decknexus bind secret: %w", err)
				}
				cur, rerr := os.ReadFile(secretFile)
				if rerr != nil || string(cur) != trimmed {
					if err := writeSecretFile(secretFile, []byte(trimmed), 0600); err != nil {
						return "", fmt.Errorf("mirror decknexus bind secret: %w", err)
					}
				}
				return trimmed, nil
			}
		}
	}
	return ensureRandomSecretFile(secretFile)
}

func pluginLDAPBindAlreadyValid(svcDN, secretFile string) bool {
	cmd := exec.Command("ldapwhoami", "-x", "-H", "ldap://127.0.0.1:389", "-D", svcDN, "-y", secretFile)
	return cmd.Run() == nil
}

func isValidPluginLDAPID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && !isDigit {
			return false
		}
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func isValidPluginServiceCN(cn string) bool {
	if len(cn) == 0 || len(cn) > 64 || strings.Contains(cn, "..") {
		return false
	}
	for i := 0; i < len(cn); i++ {
		c := cn[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// EnsurePluginLDAPIntegration idempotently provisions a dedicated least-privilege LDAP
// service bind account in ou=services,<baseDN>, creates plugin POSIX groups in ou=groups,<baseDN>,
// and writes standard credentials to /etc/eluvixos/ldap-plugins/<pluginId>.json and .env.
func (d *DirectoryManager) EnsurePluginLDAPIntegration(pluginID string, spec PluginLDAPSpec) (*PluginLDAPBinding, error) {
	if !isValidPluginLDAPID(pluginID) {
		return nil, fmt.Errorf("invalid plugin LDAP identifier %q: must match ^[a-z0-9][a-z0-9-]{0,63}$", pluginID)
	}
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()

	if baseDN == "" {
		var err error
		baseDN, _, err = ResolveOrCreateBaseDN("axonwall.local")
		if err != nil {
			return nil, fmt.Errorf("failed to resolve LDAP base DN: %w", err)
		}
		d.mu.Lock()
		d.baseDN = baseDN
		d.mu.Unlock()
	}

	_ = os.MkdirAll(ldapPluginClientsDir, 0755)
	_ = os.MkdirAll(ldapPluginSecretsDir, 0700)

	svcCN := spec.ServiceAccountCN
	if svcCN == "" {
		svcCN = "svc-" + pluginID
	}
	if !isValidPluginServiceCN(svcCN) {
		return nil, fmt.Errorf("invalid plugin LDAP service account CN %q", svcCN)
	}
	shape := OpenLDAPShape(baseDN, "")
	svcDN := fmt.Sprintf("cn=%s,%s", svcCN, shape.ServiceAccountBase)

	secretFile := filepath.Join(ldapPluginSecretsDir, pluginID+".pw")
	secret, err := resolvePluginLDAPSecret(pluginID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate plugin LDAP secret: %w", err)
	}

	canMutateDir := d.checkHAWritePermitted() == nil
	if canMutateDir {
		// Ensure ou=services,<baseDN> exists
		ouLdif := fmt.Sprintf("dn: ou=services,%s\nobjectClass: top\nobjectClass: organizationalUnit\nou: services\n", baseDN)
		ouCmd, cmdErr := d.ldapCommand("ldapadd", "-c")
		if cmdErr != nil {
			return nil, cmdErr
		}
		ouCmd.Stdin = strings.NewReader(ouLdif)
		if ouOut, ouErr := ouCmd.CombinedOutput(); ouErr != nil && !strings.Contains(string(ouOut), "Already exists") {
			return nil, fmt.Errorf("failed to ensure ou=services,%s: %s (%w)", baseDN, strings.TrimSpace(string(ouOut)), ouErr)
		}

		sshaHash, err := HashSSHA(secret)
		if err != nil {
			return nil, fmt.Errorf("failed to hash plugin LDAP secret: %w", err)
		}

		// Ensure service account exists
		addLdif := fmt.Sprintf(`dn: %s
objectClass: top
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: %s
description: EluvixOS Dedicated LDAP Service Account for %s
userPassword: %s
`, svcDN, svcCN, pluginID, sshaHash)
		cmd, cmdErr := d.ldapCommand("ldapadd", "-c")
		if cmdErr != nil {
			return nil, cmdErr
		}
		cmd.Stdin = strings.NewReader(addLdif)
		out, addErr := cmd.CombinedOutput()
		if addErr != nil && strings.Contains(string(out), "Already exists") {
			if !pluginLDAPBindAlreadyValid(svcDN, secretFile) {
				modLdif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n", svcDN, sshaHash)
				mCmd, cmdErr := d.ldapCommand("ldapmodify")
				if cmdErr != nil {
					return nil, cmdErr
				}
				mCmd.Stdin = strings.NewReader(modLdif)
				// A-L32: the password rotation was discarded. If the
				// service-account entry exists without a userPassword, a
				// failed rotation leaves the binding's password wrong
				// while the function reports success.
				if modOut, modErr := mCmd.CombinedOutput(); modErr != nil {
					return nil, fmt.Errorf("failed to rotate plugin LDAP service account password for %s: %s (%w)", pluginID, string(modOut), modErr)
				}
			}
		} else if addErr != nil {
			return nil, fmt.Errorf("failed to create plugin LDAP service account %s: %s (%w)", svcCN, strings.TrimSpace(string(out)), addErr)
		}
	}

	roleGroups := make(map[string][]string)
	if spec.InheritApplianceRoleGroups {
		roleGroups["admin"] = append(roleGroups["admin"], "axonwall-admin")
		roleGroups["operator"] = append(roleGroups["operator"], "axonwall-operator")
		roleGroups["readonly"] = append(roleGroups["readonly"], "axonwall-readonly")
	}

	// Ensure groups exist on active MASTER; on BACKUP/fenced nodes only
	// materialize the local binding metadata.
	for _, g := range spec.Groups {
		if g.CN != "" {
			if canMutateDir {
				if _, gErr := d.EnsureLDAPGroupExists(g.CN, g.GIDNumber); gErr != nil {
					return nil, fmt.Errorf("failed to ensure plugin LDAP group %s for %s: %w", g.CN, pluginID, gErr)
				}
			}
			if g.Role != "" {
				roleGroups[g.Role] = append(roleGroups[g.Role], g.CN)
			}
		}
	}

	if canMutateDir && (pluginID == "core-vigilante" || pluginID == "vigilante") {
		if mailErr := d.EnsureLDAPUserEmails(); mailErr != nil {
			log.Printf("[Directory] Warning ensuring user mail attributes for %s: %v", pluginID, mailErr)
		}
	}

	tlsCaFile := ""
	for _, cand := range ldapTLSCACandidates() {
		if _, statErr := os.Stat(cand); statErr == nil {
			tlsCaFile = cand
			break
		}
	}
	shape.TLSCaFile = tlsCaFile

	updatedAt := time.Now().UTC().Format(time.RFC3339)
	jsonPath := filepath.Join(ldapPluginClientsDir, pluginID+".json")
	if existingData, err := os.ReadFile(jsonPath); err == nil {
		var existing PluginLDAPBinding
		if json.Unmarshal(existingData, &existing) == nil &&
			existing.PluginID == pluginID &&
			existing.Enabled &&
			existing.URL == shape.URI &&
			existing.BaseDN == baseDN &&
			existing.BindDN == svcDN &&
			existing.BindPassword == secret &&
			existing.UserSearchBase == shape.UserSearchBase &&
			existing.GroupSearchBase == shape.GroupSearchBase &&
			existing.TLSCaFile == tlsCaFile &&
			len(existing.RoleGroups["vigil"]) == len(roleGroups["vigil"]) &&
			existing.UpdatedAt != "" {
			updatedAt = existing.UpdatedAt
		}
	}

	binding := buildPluginBinding(shape, pluginID, svcCN, secret, roleGroups, updatedAt)

	// Write /etc/eluvixos/ldap-plugins/<pluginId>.json
	// A-L32: the binding-file writes were discarded, so a plugin
	// could be told it was integrated while its binding file did
	// not exist (disk full, read-only dir). The primary files are
	// errors; the per-plugin mirrors below are best-effort copies
	// of the same data and only warn on failure.
	jsonBytes := renderPluginBindingJSON(binding)
	wroteAny := false
	writeIfChanged := func(path string, data []byte, perm os.FileMode) error {
		if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
			// Content current; still enforce the mode — a binding
			// file created loose stays loose otherwise.
			return os.Chmod(path, perm)
		}
		if err := writeSecretFile(path, data, perm); err != nil {
			return err
		}
		wroteAny = true
		return nil
	}
	if err := writeIfChanged(jsonPath, jsonBytes, 0640); err != nil {
		return nil, fmt.Errorf("failed to write plugin LDAP binding %s: %w", jsonPath, err)
	}

	// Write /etc/eluvixos/ldap-plugins/<pluginId>.env
	envPrefix := spec.EnvPrefix
	if envPrefix == "" {
		envPrefix = strings.ToUpper(strings.ReplaceAll(pluginID, "-", "_")) + "_LDAP_"
	}
	envContent := renderPluginBindingEnv(binding, envPrefix)

	envPath := filepath.Join(ldapPluginClientsDir, pluginID+".env")
	if err := writeIfChanged(envPath, []byte(envContent), 0640); err != nil {
		return nil, fmt.Errorf("failed to write plugin LDAP binding %s: %w", envPath, err)
	}

	// Also ensure per-plugin destination config dir exists and has copy if standard.
	// These are redundant mirrors of the primary files above: a
	// failed mirror is logged, not fatal.
	var mirrorErrs []string
	mirrorWrite := func(path string, data []byte) {
		if err := writeIfChanged(path, data, 0640); err != nil {
			mirrorErrs = append(mirrorErrs, fmt.Sprintf("%s: %v", path, err))
		}
	}
	if pluginID == "eluvix" {
		_ = os.MkdirAll("/etc/eluvixos/eluvix", 0755)
		mirrorWrite("/etc/eluvixos/eluvix/ldap.json", jsonBytes)
	}
	if pluginID == "vigilant-octo-waffle" {
		_ = os.MkdirAll("/etc/eluvixos/vow", 0755)
		mirrorWrite("/etc/eluvixos/vow/ldap.json", jsonBytes)
	}
	if pluginID == "netbox" {
		_ = os.MkdirAll("/etc/eluvixos/netbox", 0755)
		mirrorWrite("/etc/eluvixos/netbox/ldap.json", jsonBytes)
	}
	if pluginID == "librenms" {
		_ = os.MkdirAll("/etc/eluvixos/librenms", 0755)
		mirrorWrite("/etc/eluvixos/librenms/ldap.json", jsonBytes)
	}
	if pluginID == "core-vigilante" || pluginID == "vigilante" {
		mirrorWrite(filepath.Join(ldapPluginClientsDir, "vigilante.json"), jsonBytes)
		mirrorWrite(filepath.Join(ldapPluginClientsDir, "vigilante.env"), []byte(envContent))
		mirrorWrite(filepath.Join(ldapPluginClientsDir, "core-vigilante.json"), jsonBytes)
		mirrorWrite(filepath.Join(ldapPluginClientsDir, "core-vigilante.env"), []byte(envContent))
		_ = os.MkdirAll("/etc/eluvixos/vigilante", 0755)
		mirrorWrite("/etc/eluvixos/vigilante/ldap.json", jsonBytes)
		_ = os.MkdirAll("/var/lib/eluvixos/vigilante", 0755)
		mirrorWrite("/var/lib/eluvixos/vigilante/ldap.json", jsonBytes)
	}
	if len(mirrorErrs) > 0 {
		log.Printf("[Directory] Warning: failed to write plugin LDAP binding mirrors for %s: %s", pluginID, strings.Join(mirrorErrs, "; "))
	}
	if wroteAny && d.etckeeper != nil {
		d.etckeeper.ScheduleCommit(fmt.Sprintf("Provisioned LDAP integration binding for %s", pluginID), "axonwalld")
	}

	return binding, nil
}

// EnsureAllDefaultPluginLDAPIntegrations provisions OpenLDAP service accounts, groups,
// and binding files for core-vigilante and all extension plugins with EnabledByDefault.
func (d *DirectoryManager) EnsureAllDefaultPluginLDAPIntegrations() {
	if err := d.checkHAWritePermitted(); err != nil {
		log.Printf("[Directory] Skipping default plugin LDAP provisioning on non-master node: %v", err)
		return
	}
	if _, err := d.EnsurePluginLDAPIntegration("core-vigilante", GetCoreVigilanteLDAPSpec()); err != nil {
		log.Printf("[Directory] Warning provisioning core-vigilante LDAP integration: %v", err)
	}
	for _, def := range GetExtensionPluginDefinitions() {
		if def.LdapIntegration != nil && def.LdapIntegration.EnabledByDefault {
			if _, err := d.EnsurePluginLDAPIntegration(def.ID, *def.LdapIntegration); err != nil {
				log.Printf("[Directory] Warning provisioning %s LDAP integration: %v", def.ID, err)
			}
		}
	}
}

// GetPluginLDAPBinding reads the persisted plugin LDAP binding configuration.
func (d *DirectoryManager) GetPluginLDAPBinding(pluginID string) (*PluginLDAPBinding, error) {
	jsonPath := filepath.Join(LDAPPluginClientsDir, pluginID+".json")
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil, err
	}
	var binding PluginLDAPBinding
	if err := json.Unmarshal(data, &binding); err != nil {
		return nil, err
	}
	return &binding, nil
}
