package engine

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Daemon privileged bind identity (capability program slice 2.3).
//
// Directory CRUD used to ride ldapi:/// SASL/EXTERNAL peercred: the
// daemon shelling out as uid 0 was the credential. FreeIPA has no
// ldapi/peercred path, so both backends share this shape instead: a
// privileged bind identity (cn=svc-axonwalld,ou=services,<baseDN>
// on OpenLDAP) with a daemon-generated, persisted credential
// (0600, fail-closed, rotatable). The root DN (cn=admin) is not
// used by the daemon at runtime.
//
// Peercred remains ONLY in bootstrap/config provisioning
// (slapd_bootstrap.go cn=config + seed DIT, ha_pki.go syncrepl
// cn=config): creating the bind identity and its ACL is the
// chicken-and-egg step that cannot itself use the identity. Every
// runtime CRUD/search/modify path goes through ldapCommand below,
// and a missing credential is a loud failure -- there is no
// peercred fallback (negative control in directory_bind_test.go).

const LDAPDaemonPassFile = "/var/lib/eluvixos/secrets/ldap/daemon.pw"

// daemonPassFile is a variable so tests can point it at a temp dir.
var daemonPassFile = LDAPDaemonPassFile

func daemonBindDN(baseDN string) string {
	return "cn=svc-axonwalld,ou=services," + baseDN
}

// daemonBindCredential reads the persisted daemon credential.
// Missing/short/unreadable is fail-closed: CRUD must not proceed
// unauthenticated or via peercred.
func daemonBindCredential() (string, error) {
	data, err := os.ReadFile(daemonPassFile)
	if err != nil {
		return "", fmt.Errorf("daemon directory bind credential unavailable (%s): %w; re-run directory bootstrap to provision it -- refusing to fall back to ldapi peercred", daemonPassFile, err)
	}
	cred := strings.TrimSpace(string(data))
	if len(cred) < 16 {
		return "", fmt.Errorf("daemon directory bind credential in %s is too short; refusing to fall back to ldapi peercred", daemonPassFile)
	}
	return cred, nil
}

// daemonLDAPArgs builds simple-bind arguments for the daemon
// identity over loopback. The credential rides a -y file, never argv.
func daemonLDAPArgs(baseDN string, extra ...string) ([]string, error) {
	if _, err := daemonBindCredential(); err != nil {
		return nil, err
	}
	args := []string{"-x", "-H", "ldap://127.0.0.1:389", "-D", daemonBindDN(baseDN), "-y", daemonPassFile}
	return append(args, extra...), nil
}

func daemonLDAPCommand(baseDN, name string, extra ...string) (*exec.Cmd, error) {
	args, err := daemonLDAPArgs(baseDN, extra...)
	if err != nil {
		return nil, err
	}
	return exec.Command(name, args...), nil
}

// ldapCommand is the DirectoryManager entry point every CRUD path
// uses. baseDN comes from the manager, not the caller, so a stale
// caller-side base cannot bind against the wrong tree.
func (d *DirectoryManager) ldapCommand(name string, extra ...string) (*exec.Cmd, error) {
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()
	if baseDN == "" {
		return nil, fmt.Errorf("directory base DN is not resolved; refusing unauthenticated directory operation")
	}
	return daemonLDAPCommand(baseDN, name, extra...)
}

// ensureDaemonACLInRules inserts the daemon manage clause into each
// olcAccess rule that does not already carry it. The clause goes
// right after the peercred manage clause (before replicator/users/
// anonymous clauses) so first-match evaluation grants manage on
// userPassword and the users subtree alike. Pure: unit-tested.
func ensureDaemonACLInRules(rules []string, daemonDN string) []string {
	clause := fmt.Sprintf("by dn.exact=%q manage", daemonDN)
	out := make([]string, len(rules))
	for i, rule := range rules {
		if strings.Contains(rule, daemonDN) {
			out[i] = rule
			continue
		}
		peercred := `cn=auth$" manage`
		if idx := strings.Index(rule, peercred); idx >= 0 {
			at := idx + len(peercred)
			out[i] = rule[:at] + " " + clause + rule[at:]
			continue
		}
		if idx := strings.LastIndex(rule, " by *"); idx >= 0 {
			out[i] = rule[:idx] + " " + clause + rule[idx:]
			continue
		}
		out[i] = rule + " " + clause
	}
	return out
}

func daemonLimitsValue(daemonDN string) string {
	return fmt.Sprintf("dn.exact=%q size=unlimited time=unlimited", daemonDN)
}

// configLDAPCommand is the bootstrap/config provisioning path
// (cn=config + seed). It is deliberately separate from ldapCommand
// and must not be used for runtime CRUD.
func configLDAPCommand(name string, extra ...string) *exec.Cmd {
	args := append([]string{"-Y", "EXTERNAL", "-H", "ldapi:///"}, extra...)
	return exec.Command(name, args...)
}

// EnsureDaemonBindIdentity provisions the daemon bind identity:
// credential file (generated+persisted 0600 when absent), the
// service entry, the ACL manage clauses, and unlimited search
// limits (a bind identity is subject to sizelimit; peercred/root
// were not, so without this user listing would truncate at 500).
// Idempotent; called from bootstrap after the seed DIT exists.
// Provisioning itself uses the config path (see file header).
func EnsureDaemonBindIdentity(baseDN string) error {
	cred, err := ensureRandomSecretFile(daemonPassFile)
	if err != nil {
		return fmt.Errorf("provision daemon bind credential: %w", err)
	}
	if err := os.Chmod(daemonPassFile, 0600); err != nil {
		return fmt.Errorf("tighten daemon bind credential permissions: %w", err)
	}
	hash, err := HashSSHA(cred)
	if err != nil {
		return fmt.Errorf("hash daemon bind credential: %w", err)
	}
	dn := daemonBindDN(baseDN)

	ouLdif := fmt.Sprintf("dn: ou=services,%s\nobjectClass: top\nobjectClass: organizationalUnit\nou: services\n", baseDN)
	ouCmd := configLDAPCommand("ldapadd", "-c")
	ouCmd.Stdin = strings.NewReader(ouLdif)
	_ = ouCmd.Run()

	addLdif := fmt.Sprintf("dn: %s\nobjectClass: top\nobjectClass: simpleSecurityObject\nobjectClass: organizationalRole\ncn: svc-axonwalld\ndescription: Axonwall daemon privileged directory bind identity (slice 2.3)\nuserPassword: %s\n", dn, hash)
	addCmd := configLDAPCommand("ldapadd", "-c")
	addCmd.Stdin = strings.NewReader(addLdif)
	out, addErr := addCmd.CombinedOutput()
	if addErr != nil {
		if !strings.Contains(string(out), "Already exists") {
			return fmt.Errorf("create daemon bind identity %s: %s (%w)", dn, strings.TrimSpace(string(out)), addErr)
		}
		// Existing entry: converge its credential to the persisted
		// file (covers credential-file regeneration).
		modLdif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n", dn, hash)
		modCmd := configLDAPCommand("ldapmodify")
		modCmd.Stdin = strings.NewReader(modLdif)
		if modOut, modErr := modCmd.CombinedOutput(); modErr != nil {
			if strings.Contains(string(modOut), "No such attribute") {
				modLdif = strings.Replace(modLdif, "replace: userPassword", "add: userPassword", 1)
				modCmd = configLDAPCommand("ldapmodify")
				modCmd.Stdin = strings.NewReader(modLdif)
				if modOut2, modErr2 := modCmd.CombinedOutput(); modErr2 != nil {
					return fmt.Errorf("set daemon bind credential: %s (%w)", strings.TrimSpace(string(modOut2)), modErr2)
				}
			} else {
				return fmt.Errorf("set daemon bind credential: %s (%w)", strings.TrimSpace(string(modOut)), modErr)
			}
		}
	}

	return ensureDaemonACLAndLimits(baseDN, dn)
}

// ensureDaemonACLAndLimits converges olcAccess/olcLimits on the mdb
// database for installs bootstrapped before slice 2.3 (fresh
// installs already carry the clauses from the bootstrap template;
// this is then a no-op read).
func ensureDaemonACLAndLimits(baseDN, daemonDN string) error {
	search := configLDAPCommand("ldapsearch", "-LLL", "-b", "olcDatabase={1}mdb,cn=config", "-s", "base", "olcAccess", "olcLimits")
	out, err := search.CombinedOutput()
	if err != nil {
		return fmt.Errorf("read directory ACLs for daemon bind identity: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	entries := ParseLDIFEntries(string(out))
	if len(entries) == 0 {
		return fmt.Errorf("directory database config not found while ensuring daemon bind ACL")
	}
	access := entries[0]["olcaccess"]
	limits := entries[0]["olclimits"]
	// LDIF values carry their {n} ordering prefix; strip it for the
	// transform and re-add on write.
	strip := func(values []string) []string {
		cleaned := make([]string, 0, len(values))
		for _, v := range values {
			v = strings.TrimSpace(v)
			if strings.HasPrefix(v, "{") {
				if end := strings.Index(v, "}"); end >= 0 {
					v = strings.TrimSpace(v[end+1:])
				}
			}
			if v != "" {
				cleaned = append(cleaned, v)
			}
		}
		return cleaned
	}
	cleanAccess := strip(access)
	newAccess := ensureDaemonACLInRules(cleanAccess, daemonDN)
	accessChanged := strings.Join(newAccess, "\n") != strings.Join(cleanAccess, "\n")
	limitsValue := daemonLimitsValue(daemonDN)
	limitsChanged := true
	for _, l := range strip(limits) {
		if l == limitsValue {
			limitsChanged = false
		}
	}
	if !accessChanged && !limitsChanged {
		return nil
	}
	var ldif strings.Builder
	ldif.WriteString("dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n")
	if accessChanged {
		ldif.WriteString("replace: olcAccess\n")
		for i, rule := range newAccess {
			ldif.WriteString(fmt.Sprintf("olcAccess: {%d}%s\n", i, rule))
		}
	}
	if limitsChanged {
		if accessChanged {
			ldif.WriteString("-\n")
		}
		ldif.WriteString("add: olcLimits\n")
		ldif.WriteString("olcLimits: " + limitsValue + "\n")
	}
	modCmd := configLDAPCommand("ldapmodify")
	modCmd.Stdin = strings.NewReader(ldif.String())
	if modOut, modErr := modCmd.CombinedOutput(); modErr != nil {
		return fmt.Errorf("ensure daemon bind ACL/limits: %s (%w)", strings.TrimSpace(string(modOut)), modErr)
	}
	return nil
}

// RotateDaemonBindCredential rotates the daemon credential: the new
// credential is staged 0600, pushed to the directory using the OLD
// credential, then atomically renamed over the persisted file. If
// the rename fails after the directory accepted the new credential,
// it attempts to push the old credential back (using the staged
// file) and reports loudly either way -- a half-rotated state must
// never read as success.
func (d *DirectoryManager) RotateDaemonBindCredential() error {
	if err := d.checkHAWritePermitted(); err != nil {
		return err
	}
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()
	if baseDN == "" {
		return fmt.Errorf("directory base DN is not resolved; cannot rotate daemon bind credential")
	}
	oldCred, err := daemonBindCredential()
	if err != nil {
		return err
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("generate daemon bind credential: %w", err)
	}
	newCred := hex.EncodeToString(buf)
	if err := os.MkdirAll(filepath.Dir(daemonPassFile), 0700); err != nil {
		return err
	}
	staged := daemonPassFile + ".pending"
	if err := writeSecretFile(staged, []byte(newCred), 0600); err != nil {
		return fmt.Errorf("stage daemon bind credential: %w", err)
	}
	push := func(bindPassFile, cred string) error {
		hash, herr := HashSSHA(cred)
		if herr != nil {
			return herr
		}
		ldif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n", daemonBindDN(baseDN), hash)
		cmd := exec.Command("ldapmodify", "-x", "-H", "ldap://127.0.0.1:389", "-D", daemonBindDN(baseDN), "-y", bindPassFile)
		cmd.Stdin = strings.NewReader(ldif)
		out, cerr := cmd.CombinedOutput()
		if cerr != nil {
			return fmt.Errorf("%s (%w)", strings.TrimSpace(string(out)), cerr)
		}
		return nil
	}
	if err := push(daemonPassFile, newCred); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("rotate daemon bind credential: directory rejected the new credential, old credential still active: %w", err)
	}
	if err := os.Rename(staged, daemonPassFile); err != nil {
		if rbErr := push(staged, oldCred); rbErr != nil {
			return fmt.Errorf("rotate daemon bind credential: persist failed (%v) and rollback failed (%v); directory accepts the staged credential in %s, persisted file is stale", err, rbErr, staged)
		}
		_ = os.Remove(staged)
		return fmt.Errorf("rotate daemon bind credential: persist failed, rolled back to old credential: %w", err)
	}
	_ = os.Chmod(daemonPassFile, 0600)
	return nil
}

// normalizeSecretFileNoNewline strips trailing CR/LF bytes from a secret file
// while preserving 0600 permissions so OpenLDAP (-y / -T) never reads a
// trailing newline into password binds or hashes.
func normalizeSecretFileNoNewline(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	trimmed := bytes.TrimRight(data, "\r\n")
	if len(trimmed) == len(data) {
		return nil
	}
	return writeSecretFile(path, trimmed, 0600)
}

// EnsureDaemonLDAPBind normalizes the persisted daemon bind secret and, if
// ldapwhoami as cn=svc-axonwalld returns Invalid credentials (49), re-syncs
// its userPassword in slapd via ldapi:///.
func EnsureDaemonLDAPBind(baseDN string) error {
	if baseDN == "" {
		return nil
	}
	if err := normalizeSecretFileNoNewline(daemonPassFile); err != nil {
		return err
	}
	cred, err := daemonBindCredential()
	if err != nil {
		// Credential file doesn't exist yet (e.g. LDAP disabled or pre-bootstrap).
		if os.IsNotExist(err) {
			return nil
		}
		return nil
	}
	cmd, err := daemonLDAPCommand(baseDN, "ldapwhoami")
	if err != nil {
		return err
	}
	out, whoErr := cmd.CombinedOutput()
	if whoErr == nil {
		return nil
	}
	if !strings.Contains(string(out), "Invalid credentials") && !strings.Contains(whoErr.Error(), "exit status 49") {
		return nil
	}
	hash, herr := HashSSHA(cred)
	if herr != nil {
		return herr
	}
	ldif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n", daemonBindDN(baseDN), hash)
	modCmd := exec.Command("ldapmodify", "-Y", "EXTERNAL", "-H", "ldapi:///")
	modCmd.Stdin = strings.NewReader(ldif)
	modOut, modErr := modCmd.CombinedOutput()
	if modErr != nil {
		return fmt.Errorf("auto-heal daemon bind credential: %s (%w)", strings.TrimSpace(string(modOut)), modErr)
	}
	log.Printf("[Directory] Auto-healed out-of-sync userPassword for %s", daemonBindDN(baseDN))
	return nil
}

// pluginLDAPBindTarget describes an Axonwall plugin service account whose
// persisted bind secret must stay synchronized with OpenLDAP.
type pluginLDAPBindTarget struct {
	CN       string
	PassFile string
}

var pluginLDAPBindTargets = []pluginLDAPBindTarget{
	{CN: "decknexus", PassFile: "/etc/eluvixos/decknexus/ldap-bind.secret"},
}

// normalizeSecretFileNoNewlineKeepMode strips trailing CR/LF bytes while
// preserving the file's existing permission mode (e.g., 0640 root:axonwall-api).
func normalizeSecretFileNoNewlineKeepMode(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimRight(data, "\r\n")
	if len(trimmed) == len(data) {
		return nil
	}
	return writeSecretFile(path, trimmed, info.Mode().Perm())
}

// EnsureServiceLDAPBind verifies that cn=<serviceCN>,ou=services,<baseDN>
// binds cleanly using passFile and, on Invalid credentials (49), re-syncs
// its userPassword in slapd via ldapi:///.
func EnsureServiceLDAPBind(baseDN, serviceCN, passFile string) error {
	if baseDN == "" || serviceCN == "" || passFile == "" {
		return nil
	}
	if _, err := os.Stat(passFile); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := normalizeSecretFileNoNewlineKeepMode(passFile); err != nil {
		return err
	}
	raw, err := os.ReadFile(passFile)
	if err != nil {
		return err
	}
	cred := strings.TrimSpace(string(raw))
	if cred == "" {
		return nil
	}
	dn := fmt.Sprintf("cn=%s,ou=services,%s", serviceCN, baseDN)
	cmd := exec.Command("ldapwhoami", "-x", "-H", "ldap://127.0.0.1:389", "-D", dn, "-y", passFile)
	out, whoErr := cmd.CombinedOutput()
	if whoErr == nil {
		return nil
	}
	if !strings.Contains(string(out), "Invalid credentials") && !strings.Contains(whoErr.Error(), "exit status 49") {
		return nil
	}
	hash, herr := HashSSHA(cred)
	if herr != nil {
		return herr
	}
	ldif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n", dn, hash)
	modCmd := exec.Command("ldapmodify", "-Y", "EXTERNAL", "-H", "ldapi:///")
	modCmd.Stdin = strings.NewReader(ldif)
	modOut, modErr := modCmd.CombinedOutput()
	if modErr != nil {
		return fmt.Errorf("auto-heal service bind credential for %s: %s (%w)", dn, strings.TrimSpace(string(modOut)), modErr)
	}
	log.Printf("[Directory] Auto-healed out-of-sync userPassword for %s", dn)
	return nil
}

// EnsurePluginServiceLDAPBinds verifies and heals persisted LDAP bind secrets
// for known plugin service accounts (e.g., DeckNexus).
func EnsurePluginServiceLDAPBinds(baseDN string) error {
	if baseDN == "" {
		return nil
	}
	var firstErr error
	for _, target := range pluginLDAPBindTargets {
		if err := EnsureServiceLDAPBind(baseDN, target.CN, target.PassFile); err != nil {
			log.Printf("[Directory] Plugin bind heal warning (%s): %v", target.CN, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// EnsureDaemonBind verifies and heals the runtime daemon LDAP bind identity
// and any persisted plugin service account bind secrets.
func (d *DirectoryManager) EnsureDaemonBind() error {
	if err := d.checkHAWritePermitted(); err != nil {
		log.Printf("[Directory] Skipping startup LDAP bind auto-heal on non-master node: %v", err)
		return nil
	}
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()
	if err := EnsureDaemonLDAPBind(baseDN); err != nil {
		return err
	}
	return EnsurePluginServiceLDAPBinds(baseDN)
}
