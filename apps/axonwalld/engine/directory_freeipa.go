package engine

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FreeIPA directory provider (capability program Phase 4, slice 4.8).
//
// Implements the Track B DirectoryProvider interface against the
// FreeIPA DIT: users cn=users,cn=accounts, groups
// cn=groups,cn=accounts (POSIX groups, member/memberOf), system
// accounts cn=sysaccounts,cn=etc, ipaSshPubKey, nsAccountLock.
// Privileged bind identity cn=svc-axonwalld,cn=sysaccounts,cn=etc
// with a daemon-persisted credential file (provisioned at install
// time with the admin bind; rotation is a re-provision, never a
// silent regeneration). Transport is LDAPS to the SAN-valid server
// FQDN; the credential rides a -y file, never argv.
//
// SPIKE-GATED / LIVE-UNVERIFIED (D18): no live FreeIPA has exercised
// this provider. Direct-LDAP provisioning shape is deliberate (the
// daemon already speaks LDAP to OpenLDAP), but FreeIPA's framework
// plugins (ipaUniqueID generation, Kerberos key derivation on
// userPassword set, ID-range allocation, sysaccount ACI grants) may
// require the IPA API for some operations; contract tests pin the
// LDIF/search shapes against a fake executor, and every place that
// assumption could break is flagged inline. Available() probes the
// real endpoint and reports failure loudly -- selecting freeipa
// without a reachable realm is an error, never a fallback.

const FreeIpaDaemonPassFile = "/var/lib/axonwall/secrets/ldap/freeipa-daemon.pw"
const FreeIpaCAFile = "/etc/axonwall/freeipa/ca.crt"

type FreeIpaProviderConfig struct {
	// URI is the LDAPS URI of a server FQDN (SAN-valid).
	URI    string
	BaseDN string
	Realm  string
	// BindDN defaults to the sysaccount shape when empty.
	BindDN    string
	PassFile  string
	TLSCaFile string
	// ID range for uid/gid allocation (FreeIPA ID ranges; the
	// appliance range must not collide with migrated POSIX ids).
	IDRangeStart int
	IDRangeEnd   int
}

func (c *FreeIpaProviderConfig) withDefaults() {
	if c.BindDN == "" && c.BaseDN != "" {
		c.BindDN = "cn=svc-axonwalld,cn=sysaccounts,cn=etc," + c.BaseDN
	}
	if c.PassFile == "" {
		c.PassFile = FreeIpaDaemonPassFile
	}
	if c.IDRangeStart <= 0 {
		c.IDRangeStart = 1000000
	}
	if c.IDRangeEnd <= c.IDRangeStart {
		c.IDRangeEnd = c.IDRangeStart + 999999
	}
}

// ldapExecutor is the transport seam contract tests fake. Entries
// are attribute maps with lower-cased keys plus "dn".
type ldapExecutor interface {
	Search(base, filter string, attrs []string) ([]map[string][]string, error)
	Add(ldif string) error
	Modify(ldif string) error
	Delete(dn string) error
}

type shellLDAPExecutor struct {
	cfg FreeIpaProviderConfig
}

func (e *shellLDAPExecutor) args() ([]string, error) {
	if e.cfg.URI == "" || e.cfg.BindDN == "" {
		return nil, fmt.Errorf("freeipa provider is not configured (URI/bind DN missing); consumers are unbound")
	}
	cred, err := os.ReadFile(e.cfg.PassFile)
	if err != nil {
		return nil, fmt.Errorf("freeipa daemon bind credential unavailable (%s): %w; provision the svc-axonwalld sysaccount at install -- refusing unauthenticated access", e.cfg.PassFile, err)
	}
	if len(strings.TrimSpace(string(cred))) < 16 {
		return nil, fmt.Errorf("freeipa daemon bind credential in %s is too short; refusing unauthenticated access", e.cfg.PassFile)
	}
	return []string{"-x", "-H", e.cfg.URI, "-D", e.cfg.BindDN, "-y", e.cfg.PassFile}, nil
}

func (e *shellLDAPExecutor) run(name string, stdin string, extra ...string) ([]byte, error) {
	args, err := e.args()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(name, append(args, extra...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if e.cfg.TLSCaFile != "" {
		cmd.Env = append(os.Environ(), "LDAPTLS_CACERT="+e.cfg.TLSCaFile)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s against %s failed: %s (%w)", name, e.cfg.URI, strings.TrimSpace(string(out)), err)
	}
	return out, nil
}

func (e *shellLDAPExecutor) Search(base, filter string, attrs []string) ([]map[string][]string, error) {
	extra := []string{"-LLL", "-b", base, filter}
	extra = append(extra, attrs...)
	out, err := e.run("ldapsearch", "", extra...)
	if err != nil {
		return nil, err
	}
	return ParseLDIFEntries(string(out)), nil
}

func (e *shellLDAPExecutor) Add(ldif string) error {
	_, err := e.run("ldapadd", ldif)
	return err
}

func (e *shellLDAPExecutor) Modify(ldif string) error {
	_, err := e.run("ldapmodify", ldif)
	return err
}

func (e *shellLDAPExecutor) Delete(dn string) error {
	_, err := e.run("ldapdelete", "", dn)
	return err
}

type freeIPAProvider struct {
	cfg    FreeIpaProviderConfig
	exec   ldapExecutor
	policy PasswordPolicyConfig
}

func NewFreeIpaProvider(cfg FreeIpaProviderConfig) *freeIPAProvider {
	cfg.withDefaults()
	return &freeIPAProvider{
		cfg:    cfg,
		exec:   &shellLDAPExecutor{cfg: cfg},
		policy: DefaultPasswordPolicyConfig(),
	}
}

func (p *freeIPAProvider) Backend() DirectoryBackend { return DirectoryBackendFreeIPA }

func (p *freeIPAProvider) Shape() DirectoryProviderShape {
	return FreeIPAShape(p.cfg.BaseDN, p.cfg.URI, p.cfg.TLSCaFile)
}

func (p *freeIPAProvider) Available() error {
	if p.cfg.URI == "" || p.cfg.BaseDN == "" {
		return fmt.Errorf("%w: identity.backend is freeipa but the FreeIPA provider is not configured (no server FQDN/base DN); consumers are unbound", ErrDirectoryBackendNotAvailable)
	}
	if _, err := p.exec.Search(p.cfg.BaseDN, "(objectClass=*)", []string{"dn"}); err != nil {
		return fmt.Errorf("%w: FreeIPA provider cannot reach/bind %s: %v (live realm unverified, spike-gated D18)", ErrDirectoryBackendNotAvailable, p.cfg.URI, err)
	}
	return nil
}

func (p *freeIPAProvider) userDN(username string) string {
	return "uid=" + username + ",cn=users,cn=accounts," + p.cfg.BaseDN
}

func (p *freeIPAProvider) groupDN(cn string) string {
	return "cn=" + cn + ",cn=groups,cn=accounts," + p.cfg.BaseDN
}

func escapeLDAPFilterValue(v string) string {
	r := strings.NewReplacer(`\`, `\5c`, `*`, `\2a`, `(`, `\28`, `)`, `\29`, "\x00", `\00`)
	return r.Replace(v)
}

func cnFromDN(dn string) string {
	parts := strings.SplitN(dn, ",", 2)
	kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	if len(kv) == 2 {
		return kv[1]
	}
	return ""
}

func uidFromDN(dn string) string { return cnFromDN(dn) }

func applianceRoleFromGroups(groups []string) string {
	set := map[string]bool{}
	for _, g := range groups {
		set[g] = true
	}
	switch {
	case set["axonwall-admin"] || set["admins"]:
		return "admin"
	case set["axonwall-operator"]:
		return "operator"
	case set["axonwall-readonly"]:
		return "readonly"
	default:
		return "os_only"
	}
}

func (p *freeIPAProvider) ListUsers() ([]LocalUser, error) {
	entries, err := p.exec.Search(
		"cn=users,cn=accounts,"+p.cfg.BaseDN,
		"(objectClass=posixAccount)",
		[]string{"uid", "uidNumber", "gidNumber", "cn", "mail", "homeDirectory", "loginShell", "ipaSshPubKey", "nsAccountLock", "memberOf"},
	)
	if err != nil {
		return nil, err
	}
	users := make([]LocalUser, 0, len(entries))
	for _, e := range entries {
		username := firstAttr(e, "uid")
		if username == "" {
			continue
		}
		uid, _ := strconv.Atoi(firstAttr(e, "uidnumber"))
		gid, _ := strconv.Atoi(firstAttr(e, "gidnumber"))
		var groups []string
		for _, dn := range e["memberof"] {
			if cn := cnFromDN(dn); cn != "" {
				groups = append(groups, cn)
			}
		}
		sort.Strings(groups)
		keys := e["ipasshpubkey"]
		users = append(users, LocalUser{
			Username:       username,
			UID:            uid,
			GID:            gid,
			Comment:        firstAttr(e, "cn"),
			Email:          firstAttr(e, "mail"),
			HomeDir:        firstAttr(e, "homedirectory"),
			Shell:          firstAttr(e, "loginshell"),
			Groups:         groups,
			PrimaryGroup:   username,
			ApplianceRole:  applianceRoleFromGroups(groups),
			HasSSHKeys:     len(keys) > 0,
			SSHKeysCount:   len(keys),
			SSHKeys:        keys,
			PasswordLocked: strings.EqualFold(firstAttr(e, "nsaccountlock"), "TRUE"),
		})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	return users, nil
}

func (p *freeIPAProvider) ListGroups() ([]LocalGroup, error) {
	entries, err := p.exec.Search(
		"cn=groups,cn=accounts,"+p.cfg.BaseDN,
		"(objectClass=posixGroup)",
		[]string{"cn", "gidNumber", "member"},
	)
	if err != nil {
		return nil, err
	}
	groups := make([]LocalGroup, 0, len(entries))
	for _, e := range entries {
		cn := firstAttr(e, "cn")
		if cn == "" {
			continue
		}
		gid, _ := strconv.Atoi(firstAttr(e, "gidnumber"))
		var members []string
		for _, dn := range e["member"] {
			if uid := uidFromDN(dn); uid != "" {
				members = append(members, uid)
			}
		}
		sort.Strings(members)
		groups = append(groups, LocalGroup{
			Name:      cn,
			GID:       gid,
			Members:   members,
			Protected: cn == "admins" || strings.HasPrefix(cn, "axonwall-"),
		})
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	return groups, nil
}

// allocateID scans the ID range for the next free uid/gid. FreeIPA
// normally allocates from its ID ranges via the framework; direct
// allocation is the spike-gated assumption flagged in the header.
func (p *freeIPAProvider) allocateID(attr string, bases ...string) (int, error) {
	used := map[int]bool{}
	for _, base := range bases {
		entries, err := p.exec.Search(base, "("+attr+"=*)", []string{attr})
		if err != nil {
			return 0, err
		}
		for _, e := range entries {
			if n, err := strconv.Atoi(firstAttr(e, strings.ToLower(attr))); err == nil {
				used[n] = true
			}
		}
	}
	for id := p.cfg.IDRangeStart; id <= p.cfg.IDRangeEnd; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, fmt.Errorf("freeipa ID range %d-%d exhausted for %s", p.cfg.IDRangeStart, p.cfg.IDRangeEnd, attr)
}

func (p *freeIPAProvider) EnsureGroupExists(groupName string, preferredGID int) (int, error) {
	groupName = strings.TrimSpace(groupName)
	if groupName == "" || strings.ContainsAny(groupName, "\n\r\x00,=") {
		return 0, fmt.Errorf("invalid group name %q", groupName)
	}
	entries, err := p.exec.Search(
		"cn=groups,cn=accounts,"+p.cfg.BaseDN,
		"(cn="+escapeLDAPFilterValue(groupName)+")",
		[]string{"gidNumber"},
	)
	if err != nil {
		return 0, err
	}
	if len(entries) > 0 {
		gid, _ := strconv.Atoi(firstAttr(entries[0], "gidnumber"))
		return gid, nil
	}
	gid := preferredGID
	if gid <= 0 {
		gid, err = p.allocateID("gidNumber",
			"cn=groups,cn=accounts,"+p.cfg.BaseDN,
			"cn=users,cn=accounts,"+p.cfg.BaseDN)
		if err != nil {
			return 0, err
		}
	}
	ldif := fmt.Sprintf("dn: %s\nobjectClass: top\nobjectClass: posixGroup\nobjectClass: ipaobject\ncn: %s\ngidNumber: %d\n",
		p.groupDN(groupName), groupName, gid)
	if err := p.exec.Add(ldif); err != nil {
		return 0, fmt.Errorf("create FreeIPA group %s: %w", groupName, err)
	}
	return gid, nil
}

func (p *freeIPAProvider) setMembership(groupName, username string, member bool) error {
	change := "add"
	if !member {
		change = "delete"
	}
	ldif := fmt.Sprintf("dn: %s\nchangetype: modify\n%s: member\nmember: %s\n",
		p.groupDN(groupName), change, p.userDN(username))
	return p.exec.Modify(ldif)
}

var reservedFreeIpaUsernames = map[string]bool{
	"root": true, "axonwall": true, "axonwall-controller": true,
	"openldap": true, "ldap": true, "sshd": true, "nobody": true,
	"admin": true, // FreeIPA's own admin; break-glass surface owns it
}

func ldifValue(v string) string {
	// Values with leading space/# or non-ASCII ride base64 (RFC 2849).
	if v == "" || v[0] == ' ' || v[0] == '#' || v[0] == ':' {
		return ":: " + base64.StdEncoding.EncodeToString([]byte(v))
	}
	for _, r := range v {
		if r > 126 || r < 32 {
			return ":: " + base64.StdEncoding.EncodeToString([]byte(v))
		}
	}
	return ": " + v
}

func (p *freeIPAProvider) CreateUser(req CreateUserRequest) error {
	username := strings.TrimSpace(req.Username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username '%s': must be 1-32 chars, lowercase alphanumeric, starting with a letter", username)
	}
	if reservedFreeIpaUsernames[username] {
		return fmt.Errorf("username '%s' is reserved", username)
	}
	if req.Password != "" && len(req.Password) < p.policy.MinLength {
		return fmt.Errorf("password must be at least %d characters long (per appliance password policy)", p.policy.MinLength)
	}
	existing, err := p.exec.Search("cn=users,cn=accounts,"+p.cfg.BaseDN,
		"(uid="+escapeLDAPFilterValue(username)+")", []string{"uid"})
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return fmt.Errorf("user '%s' already exists in FreeIPA directory", username)
	}
	role := req.ApplianceRole
	if role == "" {
		role = "operator"
	}
	shell := strings.TrimSpace(req.Shell)
	if shell == "" {
		shell = DefaultShellForRole(role)
	}
	comment := strings.TrimSpace(req.Comment)
	if strings.ContainsAny(comment, "\n\r\x00") {
		return fmt.Errorf("invalid characters in user comment")
	}
	if comment == "" {
		comment = username
	}
	email := deriveUserEmail(username, req.Email, p.cfg.BaseDN)
	uid, err := p.allocateID("uidNumber", "cn=users,cn=accounts,"+p.cfg.BaseDN)
	if err != nil {
		return err
	}
	gid, err := p.EnsureGroupExists(username, uid)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "dn: %s\n", p.userDN(username))
	for _, oc := range []string{"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount", "krbPrincipalAux", "ipaobject", "ipaSshUser"} {
		fmt.Fprintf(&b, "objectClass: %s\n", oc)
	}
	fmt.Fprintf(&b, "uid: %s\ncn%s\nsn: %s\nmail: %s\ngecos%s\nuidNumber: %d\ngidNumber: %d\nhomeDirectory: /home/%s\nloginShell: %s\n",
		username, ldifValue(comment), username, email, ldifValue(comment), uid, gid, username, shell)
	if p.cfg.Realm != "" {
		fmt.Fprintf(&b, "krbPrincipalName: %s@%s\n", username, p.cfg.Realm)
	}
	if req.Password != "" {
		// Plain over LDAPS: FreeIPA's password plugin hashes and
		// derives Kerberos keys (spike-gated assumption).
		fmt.Fprintf(&b, "userPassword%s\n", ldifValue(req.Password))
	} else {
		b.WriteString("nsAccountLock: TRUE\n")
	}
	for _, k := range req.SSHKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if strings.ContainsAny(k, "\n\r\x00") {
			return fmt.Errorf("invalid newline or control character in SSH public key")
		}
		fmt.Fprintf(&b, "ipaSshPubKey%s\n", ldifValue(k))
	}
	if err := p.exec.Add(b.String()); err != nil {
		return fmt.Errorf("create FreeIPA user %s: %w", username, err)
	}
	groupSet := map[string]bool{}
	for _, g := range req.Groups {
		if g = strings.TrimSpace(g); g != "" {
			groupSet[g] = true
		}
	}
	for _, g := range RoleToGroups(role) {
		groupSet[g] = true
	}
	var groupErrs []string
	for g := range groupSet {
		if _, err := p.EnsureGroupExists(g, 0); err != nil {
			groupErrs = append(groupErrs, fmt.Sprintf("group %s: ensure failed: %v", g, err))
			continue
		}
		if err := p.setMembership(g, username, true); err != nil {
			groupErrs = append(groupErrs, fmt.Sprintf("group %s: attach failed: %v", g, err))
		}
	}
	if len(groupErrs) > 0 {
		sort.Strings(groupErrs)
		return fmt.Errorf("created FreeIPA user %s, but failed to attach groups: %s", username, strings.Join(groupErrs, "; "))
	}
	return nil
}

func (p *freeIPAProvider) UpdateUser(username string, req UpdateUserRequest) error {
	username = strings.TrimSpace(username)
	if !validUsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username '%s'", username)
	}
	var mods []string
	replace := func(attr, value string) {
		mods = append(mods, fmt.Sprintf("replace: %s\n%s%s\n-", attr, attr, ldifValue(value)))
	}
	if req.Comment != nil {
		replace("cn", *req.Comment)
		replace("gecos", *req.Comment)
	}
	if req.Email != nil {
		replace("mail", *req.Email)
	}
	if req.Shell != nil {
		replace("loginShell", *req.Shell)
	}
	if req.Password != nil && *req.Password != "" {
		if len(*req.Password) < p.policy.MinLength {
			return fmt.Errorf("password must be at least %d characters long (per appliance password policy)", p.policy.MinLength)
		}
		replace("userPassword", *req.Password)
	}
	if req.PasswordLocked != nil {
		if *req.PasswordLocked {
			replace("nsAccountLock", "TRUE")
		} else {
			mods = append(mods, "delete: nsAccountLock\n-")
		}
	}
	if req.SSHKeys != nil {
		var lines []string
		for _, k := range *req.SSHKeys {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			if strings.ContainsAny(k, "\n\r\x00") {
				return fmt.Errorf("invalid newline or control character in SSH public key")
			}
			lines = append(lines, "ipaSshPubKey"+ldifValue(k))
		}
		if len(lines) == 0 {
			mods = append(mods, "delete: ipaSshPubKey\n-")
		} else {
			mods = append(mods, "replace: ipaSshPubKey\n"+strings.Join(lines, "\n")+"\n-")
		}
	}
	if len(mods) > 0 {
		ldif := fmt.Sprintf("dn: %s\nchangetype: modify\n%s\n", p.userDN(username), strings.Join(mods, "\n"))
		if err := p.exec.Modify(ldif); err != nil {
			return fmt.Errorf("update FreeIPA user %s: %w", username, err)
		}
	}
	if req.Groups != nil || req.ApplianceRole != nil {
		desired := map[string]bool{}
		if req.Groups != nil {
			for _, g := range *req.Groups {
				if g = strings.TrimSpace(g); g != "" {
					desired[g] = true
				}
			}
		}
		if req.ApplianceRole != nil {
			for _, g := range RoleToGroups(*req.ApplianceRole) {
				desired[g] = true
			}
		}
		users, err := p.ListUsers()
		if err != nil {
			return err
		}
		var current []string
		for _, u := range users {
			if u.Username == username {
				current = u.Groups
			}
		}
		currentSet := map[string]bool{}
		for _, g := range current {
			currentSet[g] = true
		}
		for g := range desired {
			if !currentSet[g] {
				if _, err := p.EnsureGroupExists(g, 0); err != nil {
					return err
				}
				if err := p.setMembership(g, username, true); err != nil {
					return err
				}
			}
		}
		for _, g := range current {
			// Never strip the user's own primary group or IPA admins
			// membership implicitly; role changes are explicit.
			if !desired[g] && g != username && g != "admins" {
				if err := p.setMembership(g, username, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (p *freeIPAProvider) DeleteUser(username string, removeHome bool) error {
	username = strings.TrimSpace(username)
	if !validUsernameRegex.MatchString(username) || reservedFreeIpaUsernames[username] {
		return fmt.Errorf("refusing to delete reserved/invalid FreeIPA user '%s'", username)
	}
	// removeHome is a host concern; the provider owns only the entry.
	_ = removeHome
	if err := p.exec.Delete(p.userDN(username)); err != nil {
		return fmt.Errorf("delete FreeIPA user %s: %w", username, err)
	}
	return nil
}

func (p *freeIPAProvider) EnsureServiceBinding(pluginID string, spec PluginLDAPSpec) (*PluginLDAPBinding, error) {
	if !isValidPluginLDAPID(pluginID) {
		return nil, fmt.Errorf("invalid plugin LDAP identifier %q", pluginID)
	}
	svcCN := spec.ServiceAccountCN
	if svcCN == "" {
		svcCN = "svc-" + pluginID
	}
	if !isValidPluginServiceCN(svcCN) {
		return nil, fmt.Errorf("invalid plugin LDAP service account CN %q", svcCN)
	}
	shape := p.Shape()
	svcDN := fmt.Sprintf("cn=%s,%s", svcCN, shape.ServiceAccountBase)

	if err := os.MkdirAll(ldapPluginClientsDir, 0755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(ldapPluginSecretsDir, 0700); err != nil {
		return nil, err
	}
	secret, err := ensureRandomSecretFile(filepath.Join(ldapPluginSecretsDir, pluginID+".pw"))
	if err != nil {
		return nil, fmt.Errorf("failed to generate plugin LDAP secret: %w", err)
	}
	// Sysaccount shape: account + simpleSecurityObject under
	// cn=sysaccounts,cn=etc. The ACI granting it search access is
	// install-time provisioning (spike-gated); a failed add/modify
	// here is loud, never a silently unbound consumer.
	addLdif := fmt.Sprintf("dn: %s\nobjectClass: top\nobjectClass: account\nobjectClass: simpleSecurityObject\ncn: %s\ndescription: Axonwall Dedicated LDAP Service Account for %s\nuserPassword%s\n",
		svcDN, svcCN, pluginID, ldifValue(secret))
	if err := p.exec.Add(addLdif); err != nil {
		if !strings.Contains(err.Error(), "Already exists") && !strings.Contains(err.Error(), "already exists") {
			return nil, fmt.Errorf("provision FreeIPA sysaccount for %s: %w", pluginID, err)
		}
		modLdif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword%s\n", svcDN, ldifValue(secret))
		if err := p.exec.Modify(modLdif); err != nil {
			return nil, fmt.Errorf("rotate FreeIPA sysaccount credential for %s: %w", pluginID, err)
		}
	}

	roleGroups := map[string][]string{}
	if spec.InheritApplianceRoleGroups {
		roleGroups["admin"] = []string{"axonwall-admin"}
		roleGroups["operator"] = []string{"axonwall-operator"}
		roleGroups["readonly"] = []string{"axonwall-readonly"}
	}
	for _, g := range spec.Groups {
		if g.CN == "" {
			continue
		}
		if _, err := p.EnsureGroupExists(g.CN, g.GIDNumber); err != nil {
			return nil, fmt.Errorf("ensure FreeIPA group %s for %s: %w", g.CN, pluginID, err)
		}
		if g.Role != "" {
			roleGroups[g.Role] = append(roleGroups[g.Role], g.CN)
		}
	}

	binding := buildPluginBinding(shape, pluginID, svcCN, secret, roleGroups,
		time.Now().UTC().Format(time.RFC3339))
	envPrefix := spec.EnvPrefix
	if envPrefix == "" {
		envPrefix = strings.ToUpper(strings.ReplaceAll(pluginID, "-", "_")) + "_LDAP_"
	}
	if err := writeSecretFile(filepath.Join(ldapPluginClientsDir, pluginID+".json"),
		renderPluginBindingJSON(binding), 0640); err != nil {
		return nil, fmt.Errorf("failed to write plugin LDAP binding %s.json: %w", pluginID, err)
	}
	if err := writeSecretFile(filepath.Join(ldapPluginClientsDir, pluginID+".env"),
		[]byte(renderPluginBindingEnv(binding, envPrefix)), 0640); err != nil {
		return nil, fmt.Errorf("failed to write plugin LDAP binding %s.env: %w", pluginID, err)
	}
	return binding, nil
}

// UpdatePasswordPolicy maps appliance policy numbers onto the
// FreeIPA global password policy entry. Attribute names are the IPA
// pwpolicy schema (krbPwdMinLength etc.); live verification is
// spike-gated.
func (p *freeIPAProvider) UpdatePasswordPolicy(policy PasswordPolicyConfig) error {
	p.policy = policy
	maxLife := 0
	if policy.MaxAgeDays > 0 {
		maxLife = policy.MaxAgeDays * 86400
	}
	minLife := 0
	if policy.MinAgeHours > 0 {
		minLife = policy.MinAgeHours * 3600
	}
	minClasses := 0
	for _, b := range []bool{policy.RequireUppercase, policy.RequireLowercase, policy.RequireDigit, policy.RequireSymbol} {
		if b {
			minClasses++
		}
	}
	mods := []struct{ attr, value string }{
		{"krbPwdMinLength", strconv.Itoa(policy.MinLength)},
		{"krbPwdHistoryLength", strconv.Itoa(policy.HistoryCount)},
		{"krbPwdMaxFailure", strconv.Itoa(policy.MaxFailures)},
		{"krbPwdLockoutDuration", strconv.Itoa(policy.LockoutDurationSeconds)},
		{"krbMaxPwdLife", strconv.Itoa(maxLife)},
		{"krbMinPwdLife", strconv.Itoa(minLife)},
		{"krbPwdMinDiffChars", strconv.Itoa(minClasses)},
	}
	var b strings.Builder
	fmt.Fprintf(&b, "dn: cn=global_policy,cn=pwpolicy,cn=etc,%s\nchangetype: modify\n", p.cfg.BaseDN)
	for i, m := range mods {
		if i > 0 {
			b.WriteString("-\n")
		}
		fmt.Fprintf(&b, "replace: %s\n%s: %s\n", m.attr, m.attr, m.value)
	}
	if err := p.exec.Modify(b.String()); err != nil {
		return fmt.Errorf("apply FreeIPA password policy: %w", err)
	}
	return nil
}

func (p *freeIPAProvider) Status() DirectoryStatus {
	st := DirectoryStatus{
		BaseDN:         p.cfg.BaseDN,
		Backend:        DirectoryBackendFreeIPA,
		PasswordPolicy: p.policy,
		Consumers:      []DirectoryConsumerStatus{},
	}
	if err := p.Available(); err != nil {
		st.ProviderError = err.Error()
		return st
	}
	st.ProviderAvailable = true
	if users, err := p.ListUsers(); err == nil {
		st.TotalDirectoryUsers = len(users)
		for _, u := range users {
			if u.ApplianceRole == "admin" {
				st.AdminUsersCount++
			}
		}
	}
	return st
}

// SetFreeIpaProviderConfig configures the FreeIPA provider from the
// applied freeipa bundle (server FQDN + domain). Called at startup
// and on every freeipa config apply; until configured, selecting
// the freeipa backend is the loud not-available error.
func (d *DirectoryManager) SetFreeIpaProviderConfig(cfg FreeIpaProviderConfig) {
	cfg.withDefaults()
	d.mu.Lock()
	d.freeIpa = NewFreeIpaProvider(cfg)
	if cfg.BaseDN != "" {
		d.baseDN = cfg.BaseDN
	}
	d.mu.Unlock()
}
