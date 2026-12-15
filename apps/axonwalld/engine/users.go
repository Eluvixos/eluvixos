package engine

import (
	"bufio"
	"bytes"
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
	"syscall"
)

var validUsernameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
var validGroupNameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

var privilegedSystemGroups = map[string]bool{
	"root":         true,
	"shadow":       true,
	"disk":         true,
	"kmem":         true,
	"axonwall-api": true,
	"axonwall":     true,
	"sudo":         true,
	"wheel":        true,
	"adm":          true,
	"nogroup":      true,
}

func (m *UserManager) validateRequestedUserGroups(groups []string, allowedExisting map[string]bool) ([]string, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	sysGroups := make(map[string]bool)
	if parsed, err := m.ParseGroups(); err == nil {
		for _, g := range parsed {
			if g.IsSystem {
				sysGroups[g.Name] = true
			}
		}
	}
	var out []string
	seen := make(map[string]bool, len(groups))
	for _, raw := range groups {
		g := strings.TrimSpace(raw)
		if g == "" {
			return nil, fmt.Errorf("invalid empty group name")
		}
		if !validGroupNameRegex.MatchString(g) {
			return nil, fmt.Errorf("invalid group name: %s", g)
		}
		if (privilegedSystemGroups[g] || sysGroups[g]) && !allowedExisting[g] {
			return nil, fmt.Errorf("cannot assign privileged or system group %q", g)
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out, nil
}

var allowedLoginShells = map[string]bool{
	"/bin/bash":                       true,
	"/usr/bin/zsh":                    true,
	"/bin/zsh":                        true,
	"/bin/sh":                         true,
	"/usr/sbin/nologin":               true,
	"/bin/false":                      true,
	"/usr/bin/fish":                   true,
	"/usr/local/bin/axonwall-opshell": true,
}

func validateLoginShellExists(shell string) error {
	clean := strings.TrimSpace(shell)
	if clean == "" || strings.ContainsAny(clean, "\n\r\x00") || !allowedLoginShells[clean] {
		return fmt.Errorf("disallowed login shell: %s", shell)
	}
	// Non-interactive lock shells do not need an executable check beyond allowlist.
	if clean == "/usr/sbin/nologin" || clean == "/bin/false" {
		return nil
	}
	info, err := os.Stat(clean)
	if err != nil || info.IsDir() {
		if clean == "/usr/bin/zsh" || clean == "/bin/zsh" {
			return fmt.Errorf("login shell %s is not installed on host (enable/install cli-workstation plugin or select /bin/bash)", clean)
		}
		return fmt.Errorf("login shell %s is not installed on host", clean)
	}
	return nil
}

type LocalUser struct {
	Username       string   `json:"username"`
	UID            int      `json:"uid"`
	GID            int      `json:"gid"`
	Comment        string   `json:"comment"`
	Email          string   `json:"email,omitempty"`
	HomeDir        string   `json:"homeDir"`
	Shell          string   `json:"shell"`
	Groups         []string `json:"groups"`
	PrimaryGroup   string   `json:"primaryGroup"`
	IsSystem       bool     `json:"isSystem"`
	Protected      bool     `json:"protected"`
	ApplianceRole  string   `json:"applianceRole"` // "admin", "operator", "readonly", "os_only"
	HasSSHKeys     bool     `json:"hasSSHKeys"`
	SSHKeysCount   int      `json:"sshKeysCount"`
	SSHKeys        []string `json:"sshKeys,omitempty"`
	HasPassword        bool     `json:"hasPassword"`
	PasswordLocked     bool     `json:"passwordLocked"`
	MustChangePassword bool     `json:"mustChangePassword,omitempty"`
}

type LocalGroup struct {
	Name      string   `json:"name"`
	GID       int      `json:"gid"`
	Members   []string `json:"members"`
	IsSystem  bool     `json:"isSystem"`
	Protected bool     `json:"protected"`
}

type CreateUserRequest struct {
	Username      string   `json:"username"`
	Comment       string   `json:"comment,omitempty"`
	Email         string   `json:"email,omitempty"`
	Password      string   `json:"password,omitempty"`
	Shell         string   `json:"shell,omitempty"`
	ApplianceRole string   `json:"applianceRole,omitempty"` // admin, operator, readonly, os_only
	Groups        []string `json:"groups,omitempty"`
	SSHKeys        []string `json:"sshKeys,omitempty"`
	SkipForceReset bool     `json:"skipForceReset,omitempty"`
}

type UpdateUserRequest struct {
	Comment        *string   `json:"comment,omitempty"`
	Email          *string   `json:"email,omitempty"`
	Password       *string   `json:"password,omitempty"`
	Shell          *string   `json:"shell,omitempty"`
	ApplianceRole  *string   `json:"applianceRole,omitempty"`
	Groups         *[]string `json:"groups,omitempty"`
	SSHKeys        *[]string `json:"sshKeys,omitempty"`
	PasswordLocked *bool     `json:"passwordLocked,omitempty"`
	SkipForceReset *bool     `json:"skipForceReset,omitempty"`
}

type AuthUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type AuthUserResponse struct {
	Success            bool     `json:"success"`
	Username           string   `json:"username"`
	ApplianceRole      string   `json:"applianceRole"`
	Groups             []string `json:"groups"`
	MustChangePassword bool     `json:"mustChangePassword,omitempty"`
	Message            string   `json:"message,omitempty"`
}

type UserManager struct {
	mu         sync.RWMutex
	passwdPath string
	groupPath  string
	shadowPath string
	etckeeper  *EtckeeperManager
}

func NewUserManager(etckeeper *EtckeeperManager) *UserManager {
	return &UserManager{
		passwdPath: "/etc/passwd",
		groupPath:  "/etc/group",
		shadowPath: "/etc/shadow",
		etckeeper:  etckeeper,
	}
}

func NewCustomUserManager(passwdPath, groupPath, shadowPath string, etckeeper *EtckeeperManager) *UserManager {
	return &UserManager{
		passwdPath: passwdPath,
		groupPath:  groupPath,
		shadowPath: shadowPath,
		etckeeper:  etckeeper,
	}
}

// IsSystemUID returns true if the UID represents a system daemon account
func IsSystemUID(uid int, username string) bool {
	if uid == 0 {
		// root is system privileged, but treated as human administrator in UI
		return false
	}
	if username == "nobody" || uid == 65534 {
		return true
	}
	if uid < 1000 || uid >= 60000 {
		return true
	}
	return false
}

// IsProtectedUser returns true if user cannot be deleted or renamed
func IsProtectedUser(username string, uid int) bool {
	if uid == 0 || username == "root" {
		return true
	}
	if username == "axonwall" || username == "sshd" || username == "nobody" {
		return true
	}
	if IsSystemUID(uid, username) {
		return true
	}
	return false
}

// ResolveApplianceRole maps POSIX groups to high-level appliance role
func ResolveApplianceRole(groups []string, username string) string {
	if username == "root" {
		return "admin"
	}
	groupSet := make(map[string]bool)
	for _, g := range groups {
		groupSet[g] = true
	}
	if groupSet["axonwall-admin"] || groupSet["sudo"] || groupSet["wheel"] {
		return "admin"
	}
	if groupSet["axonwall-operator"] {
		return "operator"
	}
	if groupSet["axonwall-readonly"] {
		return "readonly"
	}
	if groupSet["axonwall-vpn"] {
		return "vpn_user"
	}
	return "os_only"
}

// RoleToGroups returns the required POSIX groups for an appliance role
func RoleToGroups(role string) []string {
	return roleToGroupsFromFile(role, "/etc/group")
}

func roleToGroupsFromFile(role, groupPath string) []string {
	switch role {
	case "admin":
		groups := []string{"axonwall-admin"}
		hasWheel, hasSudo, hasAdm := false, false, false
		if data, err := os.ReadFile(groupPath); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				name, _, _ := strings.Cut(strings.TrimSpace(line), ":")
				switch name {
				case "wheel":
					hasWheel = true
				case "sudo":
					hasSudo = true
				case "adm":
					hasAdm = true
				}
			}
		}
		if hasWheel {
			groups = append(groups, "wheel")
		}
		if hasSudo || !hasWheel {
			groups = append(groups, "sudo")
		}
		if hasAdm || !hasWheel {
			groups = append(groups, "adm")
		}
		return groups
	case "operator":
		return []string{"axonwall-operator", "adm"}
	case "readonly":
		return []string{"axonwall-readonly"}
	case "vpn_user":
		return []string{"axonwall-vpn"}
	default:
		return nil
	}
}

// ParsePasswd reads users from the passwd file
func (m *UserManager) ParsePasswd() ([]LocalUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	file, err := os.Open(m.passwdPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open passwd file %s: %w", m.passwdPath, err)
	}
	defer file.Close()

	// Build map of GID to group name and group memberships
	gidToName, userGroups, err := m.parseGroupsInternal()
	if err != nil {
		gidToName = make(map[int]string)
		userGroups = make(map[string][]string)
	}

	// Build map of shadow status
	shadowMap, _ := m.parseShadowInternal()

	var users []LocalUser
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}

		username := parts[0]
		uid, _ := strconv.Atoi(parts[2])
		gid, _ := strconv.Atoi(parts[3])
		comment := parts[4]
		homeDir := parts[5]
		shell := parts[6]

		primaryGroup := gidToName[gid]
		if primaryGroup == "" {
			primaryGroup = strconv.Itoa(gid)
		}

		groups := userGroups[username]
		// Ensure primary group is included in groups list if not already
		hasPrimary := false
		for _, g := range groups {
			if g == primaryGroup {
				hasPrimary = true
				break
			}
		}
		if !hasPrimary && primaryGroup != "" {
			groups = append([]string{primaryGroup}, groups...)
		}

		isSystem := IsSystemUID(uid, username)
		protected := IsProtectedUser(username, uid)
		role := ResolveApplianceRole(groups, username)

		// Check SSH keys
		sshKeys := m.readUserSSHKeys(homeDir)
		hasSSHKeys := len(sshKeys) > 0

		// Shadow info
		hasPassword := false
		passwordLocked := false
		if sh, ok := shadowMap[username]; ok {
			if sh == "!" || sh == "*" || sh == "x" || sh == "" {
				hasPassword = false
				passwordLocked = true
			} else if strings.HasPrefix(sh, "!") {
				hasPassword = true
				passwordLocked = true
			} else {
				hasPassword = true
				passwordLocked = false
			}
		}

		users = append(users, LocalUser{
			Username:       username,
			UID:            uid,
			GID:            gid,
			Comment:        comment,
			HomeDir:        homeDir,
			Shell:          shell,
			Groups:         groups,
			PrimaryGroup:   primaryGroup,
			IsSystem:       isSystem,
			Protected:      protected,
			ApplianceRole:  role,
			HasSSHKeys:     hasSSHKeys,
			SSHKeysCount:   len(sshKeys),
			SSHKeys:        sshKeys,
			HasPassword:    hasPassword,
			PasswordLocked: passwordLocked,
		})
	}

	return users, scanner.Err()
}

// ParseGroups reads groups and members
func (m *UserManager) ParseGroups() ([]LocalGroup, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	file, err := os.Open(m.groupPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open group file %s: %w", m.groupPath, err)
	}
	defer file.Close()

	var groups []LocalGroup
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}

		name := parts[0]
		gid, _ := strconv.Atoi(parts[2])
		members := []string{}
		if parts[3] != "" {
			for _, m := range strings.Split(parts[3], ",") {
				m = strings.TrimSpace(m)
				if m != "" {
					members = append(members, m)
				}
			}
		}

		isSystem := gid < 1000
		protected := isSystem || name == "root" || name == "sudo" || name == "wheel" || name == "axonwall" || strings.HasPrefix(name, "axonwall-")

		groups = append(groups, LocalGroup{
			Name:      name,
			GID:       gid,
			Members:   members,
			IsSystem:  isSystem,
			Protected: protected,
		})
	}

	return groups, scanner.Err()
}

func (m *UserManager) parseGroupsInternal() (map[int]string, map[string][]string, error) {
	file, err := os.Open(m.groupPath)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	gidToName := make(map[int]string)
	userGroups := make(map[string][]string)

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		name := parts[0]
		gid, _ := strconv.Atoi(parts[2])
		gidToName[gid] = name

		if parts[3] != "" {
			for _, u := range strings.Split(parts[3], ",") {
				u = strings.TrimSpace(u)
				if u != "" {
					userGroups[u] = append(userGroups[u], name)
				}
			}
		}
	}

	return gidToName, userGroups, scanner.Err()
}

func (m *UserManager) parseShadowInternal() (map[string]string, error) {
	file, err := os.Open(m.shadowPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	shadowMap := make(map[string]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) >= 2 {
			shadowMap[parts[0]] = parts[1]
		}
	}
	return shadowMap, scanner.Err()
}

func (m *UserManager) readUserSSHKeys(homeDir string) []string {
	if homeDir == "" {
		return nil
	}
	authKeyPath := filepath.Join(homeDir, ".ssh", "authorized_keys")
	data, err := os.ReadFile(authKeyPath)
	if err != nil {
		return nil
	}
	var keys []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	return keys
}

func (m *UserManager) writeUserSSHKeys(username, homeDir string, keys []string) error {
	if homeDir == "" {
		return fmt.Errorf("user %s has no home directory", username)
	}
	for _, k := range keys {
		if strings.ContainsAny(k, "\n\r\x00") {
			return fmt.Errorf("invalid characters in SSH key")
		}
	}
	if info, err := os.Lstat(homeDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write SSH keys: home directory %s is a symlink", homeDir)
		}
	}
	sshDir := filepath.Join(homeDir, ".ssh")
	if info, err := os.Lstat(sshDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write SSH keys: %s is a symlink", sshDir)
		}
	}
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return fmt.Errorf("failed to create %s: %w", sshDir, err)
	}
	if info, err := os.Lstat(sshDir); err != nil || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write SSH keys: %s is invalid or a symlink", sshDir)
	}

	// Lookup user uid and gid
	u, err := user.Lookup(username)
	if err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Lchown(sshDir, uid, gid)
	}

	authKeyPath := filepath.Join(sshDir, "authorized_keys")
	if info, err := os.Lstat(authKeyPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write SSH keys: %s is a symlink", authKeyPath)
		}
	}
	content := strings.Join(keys, "\n")
	if len(keys) > 0 {
		content += "\n"
	}

	f, err := os.OpenFile(authKeyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("failed to open %s safely: %w", authKeyPath, err)
	}
	if _, err := f.Write([]byte(content)); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write %s: %w", authKeyPath, err)
	}
	_ = f.Chmod(0600)
	_ = f.Close()

	if u != nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Lchown(authKeyPath, uid, gid)
	}

	return nil
}

// EnsureGroupExists creates a group if it doesn't already exist
func (m *UserManager) EnsureGroupExists(groupName string) error {
	if !validGroupNameRegex.MatchString(groupName) {
		return fmt.Errorf("invalid group name: %s", groupName)
	}
	groups, err := m.ParseGroups()
	if err == nil {
		for _, g := range groups {
			if g.Name == groupName {
				return nil
			}
		}
	}

	// Use groupadd (Debian standard)
	if path, err := exec.LookPath("groupadd"); err == nil {
		out, err := exec.Command(path, groupName).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "already exists") {
			return fmt.Errorf("groupadd failed: %s (%w)", string(out), err)
		}
		return nil
	}

	return fmt.Errorf("groupadd not found on system")
}

// CreateUser provisions a new local Linux user
func (m *UserManager) CreateUser(req CreateUserRequest) error {
	username := strings.TrimSpace(req.Username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username '%s': must be 1-32 chars, lowercase alphanumeric, starting with a letter", username)
	}

	// Check if already exists
	users, err := m.ParsePasswd()
	if err == nil {
		for _, u := range users {
			if u.Username == username {
				return fmt.Errorf("user '%s' already exists", username)
			}
		}
	}

	if strings.ContainsAny(req.Comment, ":\n\r\x00") {
		return fmt.Errorf("invalid characters in user comment")
	}

	shell := strings.TrimSpace(req.Shell)
	if shell == "" {
		if _, err := os.Stat("/usr/bin/zsh"); err == nil {
			shell = "/usr/bin/zsh"
		} else if _, err := os.Stat("/bin/zsh"); err == nil {
			shell = "/bin/zsh"
		} else if _, err := os.Stat("/bin/bash"); err == nil {
			shell = "/bin/bash"
		} else {
			shell = "/bin/sh"
		}
	}
	if err := validateLoginShellExists(shell); err != nil {
		return err
	}

	// Determine groups to attach
	validatedReqGroups, err := m.validateRequestedUserGroups(req.Groups, nil)
	if err != nil {
		return err
	}
	groupsToAttach := make(map[string]bool)
	for _, g := range validatedReqGroups {
		groupsToAttach[g] = true
	}

	// Add role groups
	if req.ApplianceRole != "" {
		for _, g := range RoleToGroups(req.ApplianceRole) {
			groupsToAttach[g] = true
		}
	}

	// Ensure all required groups exist on system
	var groupList []string
	for g := range groupsToAttach {
		groupList = append(groupList, g)
	}
	sort.Strings(groupList)
	for _, g := range groupList {
		if err := m.EnsureGroupExists(g); err != nil {
			return fmt.Errorf("failed to ensure group %q exists: %w", g, err)
		}
	}

	// Execute useradd (Debian standard)
	useraddPath, err := exec.LookPath("useradd")
	if err != nil {
		return fmt.Errorf("useradd not found on system: %w", err)
	}
	args := []string{"-m", "-s", shell}
	if req.Comment != "" {
		args = append(args, "-c", req.Comment)
	}
	if len(groupList) > 0 {
		args = append(args, "-G", strings.Join(groupList, ","))
	}
	args = append(args, username)

	out, err := exec.Command(useraddPath, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("useradd failed: %s (%w)", string(out), err)
	}

	// Set password if provided
	if req.Password != "" {
		if err := m.SetPassword(username, req.Password); err != nil {
			return fmt.Errorf("created user %s, but failed to set password: %w", username, err)
		}
	}

	// Set SSH keys if provided
	// A-M27: a writeUserSSHKeys failure used to be discarded, so a user
	// could be created "successfully" with no SSH key installed.
	if len(req.SSHKeys) > 0 {
		u, err := user.Lookup(username)
		if err != nil {
			return fmt.Errorf("created user %s, but failed to look up home directory for SSH keys: %w", username, err)
		}
		if err := m.writeUserSSHKeys(username, u.HomeDir, req.SSHKeys); err != nil {
			return fmt.Errorf("created user %s, but failed to install SSH keys: %w", username, err)
		}
	}

	if m.etckeeper != nil {
		m.etckeeper.ScheduleCommit(fmt.Sprintf("Created local user %s via web console", username), "axonwall-ui")
	}

	return nil
}

// UpdateUser modifies an existing user
func (m *UserManager) UpdateUser(username string, req UpdateUserRequest) error {
	username = strings.TrimSpace(username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username: %s", username)
	}

	u, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("user '%s' not found: %w", username, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	if IsSystemUID(uid, username) && username != "root" {
		return fmt.Errorf("cannot modify system daemon user '%s'", username)
	}

	// Update comment / shell / groups via usermod if available
	if req.Comment != nil && strings.ContainsAny(*req.Comment, ":\n\r\x00") {
		return fmt.Errorf("invalid characters in user comment")
	}
	if req.Shell != nil {
		if err := validateLoginShellExists(*req.Shell); err != nil {
			return err
		}
	}
	var validatedReqGroups []string
	if req.Groups != nil {
		existingSet := make(map[string]bool)
		if gids, gErr := u.GroupIds(); gErr == nil {
			for _, gid := range gids {
				if grp, lErr := user.LookupGroupId(gid); lErr == nil && grp != nil {
					existingSet[grp.Name] = true
				}
			}
		}
		var err error
		validatedReqGroups, err = m.validateRequestedUserGroups(*req.Groups, existingSet)
		if err != nil {
			return err
		}
	}
	if req.Comment != nil || req.Shell != nil || req.Groups != nil || req.ApplianceRole != nil {
		var resolvedGroups []string
		if req.Groups != nil || req.ApplianceRole != nil {
			groupMap := make(map[string]bool)
			if req.Groups != nil {
				for _, g := range validatedReqGroups {
					groupMap[g] = true
				}
			} else {
				// Keep existing groups
				groups, _ := m.ParseGroups()
				for _, g := range groups {
					for _, mem := range g.Members {
						if mem == username && g.Name != "axonwall-admin" && g.Name != "axonwall-operator" && g.Name != "axonwall-readonly" && g.Name != "axonwall-vpn" {
							groupMap[g.Name] = true
						}
					}
				}
			}

			if req.ApplianceRole != nil {
				// Remove other appliance roles
				delete(groupMap, "axonwall-admin")
				delete(groupMap, "axonwall-operator")
				delete(groupMap, "axonwall-readonly")
				delete(groupMap, "axonwall-vpn")
				for _, g := range RoleToGroups(*req.ApplianceRole) {
					groupMap[g] = true
				}
			}

			for g := range groupMap {
				resolvedGroups = append(resolvedGroups, g)
			}
			sort.Strings(resolvedGroups)
			for _, g := range resolvedGroups {
				if err := m.EnsureGroupExists(g); err != nil {
					return fmt.Errorf("failed to ensure group %q exists: %w", g, err)
				}
			}
		}
		if usermodPath, err := exec.LookPath("usermod"); err == nil {
			var args []string
			if req.Comment != nil {
				args = append(args, "-c", *req.Comment)
			}
			if req.Shell != nil {
				args = append(args, "-s", strings.TrimSpace(*req.Shell))
			}
			if req.Groups != nil || req.ApplianceRole != nil {
				args = append(args, "-G", strings.Join(resolvedGroups, ","))
			}

			if len(args) > 0 {
				args = append(args, username)
				out, err := exec.Command(usermodPath, args...).CombinedOutput()
				if err != nil {
					return fmt.Errorf("usermod failed: %s (%w)", string(out), err)
				}
			}
		}
	}

	// Update password if provided
	if req.Password != nil && *req.Password != "" {
		if err := m.SetPassword(username, *req.Password); err != nil {
			return fmt.Errorf("failed to set password: %w", err)
		}
	}

	// Update lock status
	// A-M27: usermod/passwd lock failures used to be discarded, so a
	// "locked" local user stayed unlocked.
	if req.PasswordLocked != nil {
		action := "unlock"
		usermodFlag, passwdFlag := "-U", "-u"
		if *req.PasswordLocked {
			action = "lock"
			usermodFlag, passwdFlag = "-L", "-l"
		}
		var lockErr error
		if usermodPath, err := exec.LookPath("usermod"); err == nil {
			lockErr = exec.Command(usermodPath, usermodFlag, username).Run()
		} else if passwdPath, err := exec.LookPath("passwd"); err == nil {
			lockErr = exec.Command(passwdPath, passwdFlag, username).Run()
		} else {
			return fmt.Errorf("failed to %s user %s: neither usermod nor passwd is available", action, username)
		}
		if lockErr != nil {
			return fmt.Errorf("failed to %s user %s: %w", action, username, lockErr)
		}
	}

	// Update SSH keys if provided
	if req.SSHKeys != nil {
		if err := m.writeUserSSHKeys(username, u.HomeDir, *req.SSHKeys); err != nil {
			return fmt.Errorf("failed to update SSH keys: %w", err)
		}
	}

	if m.etckeeper != nil {
		m.etckeeper.ScheduleCommit(fmt.Sprintf("Updated local user %s via web console", username), "axonwall-ui")
	}

	return nil
}

// DeleteUser deletes an existing local user
func (m *UserManager) DeleteUser(username string, removeHome bool) error {
	username = strings.TrimSpace(username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username: %s", username)
	}

	u, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("user '%s' not found: %w", username, err)
	}
	uid, _ := strconv.Atoi(u.Uid)

	if IsProtectedUser(username, uid) {
		return fmt.Errorf("cannot delete protected user '%s' (UID %d)", username, uid)
	}

	userdelPath, err := exec.LookPath("userdel")
	if err != nil {
		return fmt.Errorf("userdel not found on system: %w", err)
	}
	args := []string{}
	if removeHome {
		args = append(args, "-r")
	}
	args = append(args, username)
	out, err := exec.Command(userdelPath, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("userdel failed: %s (%w)", string(out), err)
	}

	if m.etckeeper != nil {
		m.etckeeper.ScheduleCommit(fmt.Sprintf("Deleted local user %s via web console", username), "axonwall-ui")
	}

	return nil
}

// SetPassword sets a user's password using chpasswd
func (m *UserManager) SetPassword(username, password string) error {
	if strings.ContainsAny(username, ":\n\r\x00") || strings.ContainsAny(password, "\n\r\x00") {
		return fmt.Errorf("invalid characters in username or password")
	}
	chpasswdPath, err := exec.LookPath("chpasswd")
	if err != nil {
		return fmt.Errorf("chpasswd not found: %w", err)
	}

	cmd := exec.Command(chpasswdPath)
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%s:%s\n", username, password))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("chpasswd failed: %s (%w)", string(out), err)
	}
	return nil
}

// Authenticate verifies username and password against Linux shadow/PAM.
// Note: Secrets are passed strictly via stdin to prevent exposure in /proc/<pid>/cmdline.
func (m *UserManager) Authenticate(req AuthUserRequest) AuthUserResponse {
	username := strings.TrimSpace(req.Username)
	password := req.Password

	if username == "" || password == "" {
		return AuthUserResponse{Success: false, Message: "Username and password required"}
	}
	if strings.ContainsRune(username, '\x00') || strings.ContainsRune(password, '\x00') || strings.ContainsAny(username, ":\n\r") {
		return AuthUserResponse{Success: false, Message: "Invalid credentials"}
	}

	// 1. Get user shadow entry
	shadowMap, err := m.parseShadowInternal()
	if err != nil {
		return AuthUserResponse{Success: false, Message: fmt.Sprintf("Failed to read shadow database: %v", err)}
	}

	hash, exists := shadowMap[username]
	if !exists {
		return AuthUserResponse{Success: false, Message: "Invalid credentials"}
	}

	if hash == "!" || hash == "*" || hash == "x" || hash == "" || strings.HasPrefix(hash, "!") {
		return AuthUserResponse{Success: false, Message: "Account or password locked"}
	}

	// Verify password using stdin for password and env for shadow hash (never pass via argv or concatenated NUL stream)
	verified := false

	// Strategy A: perl crypt() reading password from stdin and hash from AXONWALL_SHADOW_HASH
	if perlPath, err := exec.LookPath("perl"); err == nil {
		cmd := exec.Command(perlPath, "-e", `local $/ = undef; my $pw = <STDIN>; my $h = $ENV{AXONWALL_SHADOW_HASH}; exit(defined($h) && $h ne "" && crypt($pw, $h) eq $h ? 0 : 1);`)
		cmd.Env = append(os.Environ(), "AXONWALL_SHADOW_HASH="+hash)
		cmd.Stdin = strings.NewReader(password)
		if err := cmd.Run(); err == nil {
			verified = true
		}
	}

	// Strategy B: python3 crypt / ctypes libcrypt reading password from stdin and hash from AXONWALL_SHADOW_HASH
	if !verified {
		if pyPath, err := exec.LookPath("python3"); err == nil {
			script := `import os, sys
pw = sys.stdin.buffer.read()
h = os.environ.get('AXONWALL_SHADOW_HASH', '').encode('utf-8')
if not h: sys.exit(1)
try:
    import crypt
    res = (crypt.crypt(pw.decode('utf-8'), h.decode('utf-8')) or '').encode('utf-8')
except ImportError:
    import ctypes
    lib = None
    for soname in ('libcrypt.so.1', 'libcrypt.so.2', 'libc.so.6', 'libc.musl-x86_64.so.1'):
        try:
            lib = ctypes.CDLL(soname)
            break
        except OSError:
            continue
    if lib is None: sys.exit(1)
    lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.crypt.restype = ctypes.c_char_p
    res = lib.crypt(pw, h) or b''
sys.exit(0 if res == h else 1)`
			cmd := exec.Command(pyPath, "-c", script)
			cmd.Env = append(os.Environ(), "AXONWALL_SHADOW_HASH="+hash)
			cmd.Stdin = strings.NewReader(password)
			if err := cmd.Run(); err == nil {
				verified = true
			}
		}
	}

	// Strategy C: unix_chkpwd
	if !verified {
		for _, path := range []string{"/usr/sbin/unix_chkpwd", "/usr/bin/unix_chkpwd", "/sbin/unix_chkpwd"} {
			if _, err := os.Stat(path); err == nil {
				cmd := exec.Command(path, username, "nullok")
				cmd.Stdin = bytes.NewReader([]byte(password + "\x00"))
				if err := cmd.Run(); err == nil {
					verified = true
					break
				}
			}
		}
	}

	if !verified {
		return AuthUserResponse{Success: false, Message: "Invalid credentials"}
	}

	// Resolve user groups and role (including primary GID from passwd)
	gidToName, userGroups, _ := m.parseGroupsInternal()
	groups := append([]string(nil), userGroups[username]...)
	if primaryGroup := m.lookupPrimaryGroup(username, gidToName); primaryGroup != "" {
		found := false
		for _, g := range groups {
			if g == primaryGroup {
				found = true
				break
			}
		}
		if !found {
			groups = append([]string{primaryGroup}, groups...)
		}
	}
	role := ResolveApplianceRole(groups, username)

	return AuthUserResponse{
		Success:       true,
		Username:      username,
		ApplianceRole: role,
		Groups:        groups,
	}
}

func (m *UserManager) lookupPrimaryGroup(username string, gidToName map[int]string) string {
	data, err := os.ReadFile(m.passwdPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) >= 4 && parts[0] == username {
			if gid, err := strconv.Atoi(parts[3]); err == nil {
				return gidToName[gid]
			}
			return ""
		}
	}
	return ""
}
