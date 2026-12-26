package engine

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	LDAPBaseDir          = "/var/lib/eluvixos/ldap"
	LDAPConfigDir        = "/var/lib/eluvixos/ldap/config"
	LDAPDataDir          = "/var/lib/eluvixos/ldap/data"
	LDAPAccessLogDir     = "/var/lib/eluvixos/ldap/accesslog"
	LDAPBackupsDir       = "/var/lib/eluvixos/ldap/backups"
	LDAPLocalTLSDir      = "/var/lib/eluvixos/ldap/tls"
	LDAPLocalTLSCACert   = "/var/lib/eluvixos/ldap/tls/ca.crt"
	LDAPLocalTLSCert     = "/var/lib/eluvixos/ldap/tls/server.crt"
	LDAPLocalTLSKey      = "/var/lib/eluvixos/ldap/tls/server.key"
	LDAPLocalTLSCAKey    = "/var/lib/eluvixos/secrets/ldap/tls-ca.key"
	LDAPBaseDNFile       = "/var/lib/eluvixos/ldap/BASE_DN"
	LDAPSecretsDir       = "/var/lib/eluvixos/secrets/ldap"
	LDAPAdminPassFile    = "/var/lib/eluvixos/secrets/ldap/admin.pw"
	LDAPReplPassFile     = "/var/lib/eluvixos/secrets/ldap/repl.pw"
	LDAPPluginClientsDir = "/etc/eluvixos/ldap-plugins"
	LDAPPluginSecretsDir = "/var/lib/eluvixos/secrets/ldap/plugins"
)

var validDomainLabelRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// DeriveBaseDN converts an appliance domain (e.g. "fw.corp.local" or "local")
// into a standard RFC 2247 LDAP Base DN (e.g. "dc=fw,dc=corp,dc=local") and its top-level dc value.
func DeriveBaseDN(domain string) (string, string) {
	cleaned := strings.ToLower(strings.TrimSpace(domain))
	cleaned = strings.Trim(cleaned, ".")
	if cleaned == "" || cleaned == "local" || cleaned == "localhost" {
		cleaned = "axonwall.local"
	}

	rawParts := strings.Split(cleaned, ".")
	var labels []string
	for _, p := range rawParts {
		p = strings.TrimSpace(p)
		if validDomainLabelRegex.MatchString(p) {
			labels = append(labels, p)
		}
	}

	if len(labels) == 0 {
		labels = []string{"axonwall", "local"}
	} else if len(labels) == 1 {
		labels = append(labels, "local")
	}

	var dcs []string
	for _, l := range labels {
		dcs = append(dcs, "dc="+l)
	}
	return strings.Join(dcs, ","), labels[0]
}

// HashSSHA generates an OpenLDAP-compatible {SSHA} password digest in
// pure Go without spawning external processes or exposing secrets via
// argv.
//
// Lab 2026-12-15 (SSHA512 trap, proven live): audit H-04 switched new
// hashes to {SSHA512}, but slapd cannot verify that scheme without
// the contrib pw-sha2 module, which is in neither the Debian package
// set (slapd; pw-sha2 ships in slapd-contrib) nor the Alpine set
// installed for directory-ldap, and bootstrap never loaded it in
// cn=module{0}. Every bind against an {SSHA512} entry failed with
// Invalid credentials (49) even though pure-Go VerifySSHA accepted
// it. Until pw-sha2 is packaged + loaded + reconciled on existing
// installs (H-04 follow-up), mint only the scheme stock slapd
// verifies: {SSHA} (SHA-1, 16-byte random salt). VerifySSHA still
// accepts {SSHA512} so provisioning can recognize and re-hash those
// entries (see IsSSHA512Hash); user entries minted {SSHA512} between
// 2026-12-14 and this fix need a password reset, service accounts
// self-heal because provisioning always replaces their hash.
func HashSSHA(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}
	h := sha1.New()
	h.Write([]byte(password))
	h.Write(salt)
	digest := append(h.Sum(nil), salt...)
	return "{SSHA}" + base64.StdEncoding.EncodeToString(digest), nil
}

// VerifySSHA verifies a plaintext password against an OpenLDAP {SSHA512}
// or legacy {SSHA} hash in pure Go. The digest comparison is
// constant-time (audit 2026-12-14 L-09).
func VerifySSHA(password, sshaHash string) bool {
	var digestSize int
	var hashFn func() hash.Hash
	switch {
	case strings.HasPrefix(sshaHash, "{SSHA512}"):
		sshaHash = strings.TrimPrefix(sshaHash, "{SSHA512}")
		digestSize = sha512.Size
		hashFn = sha512.New
	case strings.HasPrefix(sshaHash, "{SSHA}"):
		sshaHash = strings.TrimPrefix(sshaHash, "{SSHA}")
		digestSize = sha1.Size
		hashFn = sha1.New
	default:
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(sshaHash)
	if err != nil || len(raw) <= digestSize {
		return false
	}
	digest := raw[:digestSize]
	salt := raw[digestSize:]
	h := hashFn()
	h.Write([]byte(password))
	h.Write(salt)
	return subtle.ConstantTimeCompare(h.Sum(nil), digest) == 1
}

// IsSSHA512Hash reports whether hash uses the {SSHA512} scheme stock
// slapd cannot verify (no pw-sha2 module loaded; lab 2026-12-15).
// Callers that hold the plaintext must re-hash such entries with
// HashSSHA even when VerifySSHA accepts them, or binds keep failing
// with Invalid credentials (49).
func IsSSHA512Hash(hash string) bool {
	return strings.HasPrefix(hash, "{SSHA512}")
}

// ldapBindSmokeCheck performs a real simple bind as dn with the
// credential in passFile (-y, never argv). Provisioning paths call
// it after writing a hash so a scheme slapd cannot verify fails
// loudly at bootstrap instead of surfacing as opaque bind failures
// in every consumer. Variable so tests can substitute a fake.
var ldapBindSmokeCheck = func(dn, passFile string) error {
	out, err := exec.Command("ldapwhoami", "-x", "-H", "ldap://127.0.0.1:389", "-D", dn, "-y", passFile).CombinedOutput()
	if err != nil {
		return fmt.Errorf("bind smoke test as %s failed: %s (%w)", dn, strings.TrimSpace(string(out)), err)
	}
	return nil
}

// ensureRandomSecretFile persists a generated LDAP credential
// WITHOUT a trailing newline (lab 2026-12-15): these files are
// consumed verbatim by OpenLDAP's `-y` password-file flag, which
// does not strip a trailing newline, so secret+"\n" presented a
// different password than the hashed secret and every daemon bind
// failed with Invalid credentials (49). Existing files written by
// older builds are normalized in place on read.
func ensureRandomSecretFile(path string) (string, error) {
	if data, err := os.ReadFile(path); err == nil {
		s := strings.TrimSpace(string(data))
		if len(s) >= 16 {
			if string(data) != s {
				if err := writeSecretFile(path, []byte(s), 0600); err != nil {
					return "", err
				}
			}
			return s, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(buf)
	if err := writeSecretFile(path, []byte(secret), 0600); err != nil {
		return "", err
	}
	return secret, nil
}

// resolveSlapdUserGroup detects the OS service account for OpenLDAP ("openldap" on Debian, "ldap" on Alpine).
// LDAPSSSDBindPassFile holds the provider-issued SSSD bind
// credential (slice 2.5). It replaces the HMAC-derived password
// trick (DeriveSSSDBindPassword(replSecret)), which had no FreeIPA
// analogue: the credential is now generated once by the provider,
// persisted 0600, and agreed between HA peers through the HA
// enrollment bundle (ha_pki.go), exactly like the daemon bind
// credential. The syncrepl replicator account stays
// OpenLDAP-provider-internal and keeps its own secret.
const LDAPSSSDBindPassFile = "/var/lib/eluvixos/secrets/ldap/sssd.pw"

// sssdBindPassFile is a variable so tests can point it at a temp dir.
var sssdBindPassFile = LDAPSSSDBindPassFile

// EnsureSSSDBindCredential returns the persisted SSSD bind
// credential, generating and persisting it (0600) on first use.
func EnsureSSSDBindCredential() (string, error) {
	cred, err := ensureRandomSecretFile(sssdBindPassFile)
	if err != nil {
		return "", fmt.Errorf("provision SSSD bind credential: %w", err)
	}
	if err := os.Chmod(sssdBindPassFile, 0600); err != nil {
		return "", fmt.Errorf("tighten SSSD bind credential permissions: %w", err)
	}
	return cred, nil
}

// SSSDBindCredential reads the persisted SSSD bind credential
// without generating one (config rendering must not mint secrets).
func SSSDBindCredential() (string, bool) {
	data, err := os.ReadFile(sssdBindPassFile)
	if err != nil {
		return "", false
	}
	cred := strings.TrimSpace(string(data))
	if len(cred) < 16 {
		return "", false
	}
	return cred, true
}

// EnsureSSSDBindAccount idempotently ensures cn=svc-sssd,ou=services,<baseDN>
// exists with the provider-issued credential (slice 2.5).
func EnsureSSSDBindAccount(baseDN string) error {
	sssdPass, err := EnsureSSSDBindCredential()
	if err != nil {
		return err
	}

	ouLdif := fmt.Sprintf("dn: ou=services,%s\nobjectClass: top\nobjectClass: organizationalUnit\nou: services\n", baseDN)
	ouCmd, cmdErr := daemonLDAPCommand(baseDN, "ldapadd", "-c")
	if cmdErr != nil {
		return cmdErr
	}
	ouCmd.Stdin = strings.NewReader(ouLdif)
	if out, err := ouCmd.CombinedOutput(); err != nil && !strings.Contains(string(out), "Already exists") {
		return fmt.Errorf("failed to ensure ou=services: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	svcDN := fmt.Sprintf("cn=svc-sssd,ou=services,%s", baseDN)
	checkCmd, cmdErr := daemonLDAPCommand(baseDN, "ldapsearch", "-LLL", "-b", svcDN, "-s", "base", "(objectClass=*)", "userPassword")
	if cmdErr != nil {
		return cmdErr
	}
	if out, err := checkCmd.CombinedOutput(); err == nil {
		entries := ParseLDIFEntries(string(out))
		if len(entries) > 0 {
			storedHash := firstAttr(entries[0], "userPassword")
			if VerifySSHA(sssdPass, storedHash) {
				if IsSSHA512Hash(storedHash) {
					// SSHA512 trap (lab 2026-12-15): Go
					// verifies this hash but slapd cannot
					// (no pw-sha2); fall through and
					// re-hash as {SSHA} below instead of
					// returning early.
					log.Printf("[Directory] Migrating svc-sssd password hash from unverifiable {SSHA512} to {SSHA}")
				} else {
					return nil
				}
			}
		}
	}

	sshaHash, err := HashSSHA(sssdPass)
	if err != nil {
		return fmt.Errorf("failed to hash SSSD bind password: %w", err)
	}

	addLdif := fmt.Sprintf(`dn: %s
objectClass: top
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: svc-sssd
description: EluvixOS SSSD Read-Only NSS/SSH Bind Account
userPassword: %s
`, svcDN, sshaHash)
	addCmd, cmdErr := daemonLDAPCommand(baseDN, "ldapadd", "-c")
	if cmdErr != nil {
		return cmdErr
	}
	addCmd.Stdin = strings.NewReader(addLdif)
	out, addErr := addCmd.CombinedOutput()
	if addErr == nil {
		return nil
	}
	if !strings.Contains(string(out), "Already exists") {
		return fmt.Errorf("failed to create %s: %s (%w)", svcDN, strings.TrimSpace(string(out)), addErr)
	}

	modifyPassword := func(action string) (string, error) {
		modLdif := fmt.Sprintf("dn: %s\nchangetype: modify\n%s: userPassword\nuserPassword: %s\n", svcDN, action, sshaHash)
		cmd, cmdErr := daemonLDAPCommand(baseDN, "ldapmodify")
		if cmdErr != nil {
			return "", cmdErr
		}
		cmd.Stdin = strings.NewReader(modLdif)
		modOut, modErr := cmd.CombinedOutput()
		return string(modOut), modErr
	}
	if modOut, modErr := modifyPassword("replace"); modErr != nil {
		if strings.Contains(modOut, "No such attribute") {
			if modOut2, modErr2 := modifyPassword("add"); modErr2 != nil {
				return fmt.Errorf("failed to set %s password (add fallback): %s (%w)", svcDN, strings.TrimSpace(modOut2), modErr2)
			}
		} else {
			return fmt.Errorf("failed to set %s password: %s (%w)", svcDN, strings.TrimSpace(modOut), modErr)
		}
	}
	return nil
}

func resolveSlapdUserGroup() (string, string) {
	if _, err := user.Lookup("openldap"); err == nil {
		return "openldap", "openldap"
	}
	if _, err := user.Lookup("ldap"); err == nil {
		return "ldap", "ldap"
	}
	return "openldap", "openldap"
}

func chownOpenLDAPRecursive(path string) {
	uName, _ := resolveSlapdUserGroup()
	u, err := user.Lookup(uName)
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	_ = filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Lchown(p, uid, gid)
		}
		return nil
	})
}

// ConfigureSlapdSystemPaths writes /etc/default/slapd (Debian), /etc/conf.d/slapd (Alpine OpenRC),
// cross-distro schema/module symlinks, and AppArmor overrides so slapd uses /var/lib/eluvixos/ldap/config.
func ConfigureSlapdSystemPaths() error {
	slapdUser, slapdGroup := resolveSlapdUserGroup()

	// Ensure cross-distro schema & module symlinks exist so cn=config works identically on Debian and Alpine
	if _, err := os.Stat("/etc/openldap/schema"); err == nil {
		if _, err := os.Stat("/etc/ldap"); os.IsNotExist(err) {
			_ = os.Symlink("/etc/openldap", "/etc/ldap")
		} else if _, err := os.Stat("/etc/ldap/schema"); os.IsNotExist(err) {
			_ = os.Symlink("/etc/openldap/schema", "/etc/ldap/schema")
		}
	}
	if DetectOSFamily() != "arch" || HasAxonwallMarker("/") {
		if _, err := os.Stat("/usr/lib/openldap"); err == nil {
			if _, err := os.Stat("/usr/lib/ldap"); os.IsNotExist(err) {
				_ = os.Symlink("/usr/lib/openldap", "/usr/lib/ldap")
			}
		}
	}

	// Ensure runtime socket directories exist for both Debian (/run/slapd) and Alpine (/var/lib/openldap/run, /run/openldap)
	for _, rdir := range []string{"/run/slapd", "/run/openldap", "/var/lib/openldap/run"} {
		_ = os.MkdirAll(rdir, 0755)
		chownOpenLDAPRecursive(rdir)
	}

	_ = os.MkdirAll("/etc/default", 0755)
	slapdDefault := fmt.Sprintf(`# Managed by EluvixOS Identity Engine
SLAPD_CONF="/var/lib/eluvixos/ldap/config"
SLAPD_USER="%s"
SLAPD_GROUP="%s"
SLAPD_PIDFILE="/run/slapd/slapd.pid"
SLAPD_SERVICES="ldap://127.0.0.1:389/ ldaps:/// ldapi:///"
SLAPD_SENTINEL_FILE=/etc/ldap/noslapd
SLAPD_OPTIONS=""
`, slapdUser, slapdGroup)
	if err := os.WriteFile("/etc/default/slapd", []byte(slapdDefault), 0644); err != nil {
		return fmt.Errorf("failed to write /etc/default/slapd: %w", err)
	}

	// Alpine OpenRC configuration (/etc/conf.d/slapd)
	if _, err := os.Stat("/etc/conf.d"); err == nil {
		slapdConfD := `# Managed by EluvixOS Identity Engine
cfgfile=""
cfgdir="/var/lib/eluvixos/ldap/config"
listen_uris="ldap://127.0.0.1:389/ ldaps:/// ldapi:///"
`
		_ = os.WriteFile("/etc/conf.d/slapd", []byte(slapdConfD), 0644)
	}

	// Ensure AppArmor permits slapd to access /var/lib/eluvixos/ldap/** and /var/lib/eluvixos/secrets/ha-pki/**
	if _, err := os.Stat("/etc/apparmor.d"); err == nil {
		_ = os.MkdirAll("/etc/apparmor.d/local", 0755)
		aaLocal := `# Managed by EluvixOS Identity Engine
/var/lib/eluvixos/ldap/ r,
/var/lib/eluvixos/ldap/** rwk,
/var/lib/eluvixos/secrets/ha-pki/ r,
/var/lib/eluvixos/secrets/ha-pki/** r,
`
		aaPath := "/etc/apparmor.d/local/usr.sbin.slapd"
		existing, _ := os.ReadFile(aaPath)
		if string(existing) != aaLocal {
			_ = os.WriteFile(aaPath, []byte(aaLocal), 0644)
			if parser, err := exec.LookPath("apparmor_parser"); err == nil {
				if _, err := os.Stat("/etc/apparmor.d/usr.sbin.slapd"); err == nil {
					_ = exec.Command(parser, "-r", "/etc/apparmor.d/usr.sbin.slapd").Run()
				}
			}
		}
	}

	return nil
}

func resolveSlapdModuleConfig() (string, string) {
	modulePath := "/usr/lib/ldap"
	if _, err := os.Stat(modulePath); err != nil {
		if _, err2 := os.Stat("/usr/lib/openldap"); err2 == nil {
			modulePath = "/usr/lib/openldap"
		}
	}
	loadBackMDB := true
	if info, err := os.Stat(modulePath); err == nil && info.IsDir() {
		_, soErr := os.Stat(filepath.Join(modulePath, "back_mdb.so"))
		_, laErr := os.Stat(filepath.Join(modulePath, "back_mdb.la"))
		loadBackMDB = soErr == nil || laErr == nil
	}
	modules := []string{"syncprov", "ppolicy", "unique", "accesslog"}
	if loadBackMDB {
		modules = append([]string{"back_mdb"}, modules...)
	}
	var lines []string
	for i, mod := range modules {
		lines = append(lines, fmt.Sprintf("olcModuleLoad: {%d}%s", i, mod))
	}
	return modulePath, strings.Join(lines, "\n")
}

// BuildSlapdBootstrapConfigLDIF generates the initial cn=config LDIF for slapadd -n 0.
func BuildSlapdBootstrapConfigLDIF(baseDN string, serverID int, adminHash string) string {
	if serverID < 1 {
		serverID = 1
	}
	modulePath, moduleLoads := resolveSlapdModuleConfig()
	return fmt.Sprintf(`dn: cn=config
objectClass: olcGlobal
cn: config
olcArgsFile: /run/slapd/slapd.args
olcPidFile: /run/slapd/slapd.pid
olcServerID: %d
olcToolThreads: 2
olcLogLevel: stats sync

dn: cn=module{0},cn=config
objectClass: olcModuleList
cn: module{0}
olcModulePath: %s
%s

dn: cn=schema,cn=config
objectClass: olcSchemaConfig
cn: schema

include: file:///etc/ldap/schema/core.ldif
include: file:///etc/ldap/schema/cosine.ldif
include: file:///etc/ldap/schema/nis.ldif
include: file:///etc/ldap/schema/inetorgperson.ldif

dn: cn=openssh-lpk,cn=schema,cn=config
objectClass: olcSchemaConfig
cn: openssh-lpk
olcAttributeTypes: ( 1.3.6.1.4.1.24552.500.1.1.1.13 NAME 'sshPublicKey' DESC 'MANDATORY: OpenSSH Public key' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )
olcObjectClasses: ( 1.3.6.1.4.1.24552.500.1.1.2.0 NAME 'ldapPublicKey' DESC 'MANDATORY: OpenSSH LPK objectclass' SUP top AUXILIARY MAY ( sshPublicKey $ uid ) )

dn: olcDatabase={-1}frontend,cn=config
objectClass: olcDatabaseConfig
objectClass: olcFrontendConfig
olcDatabase: {-1}frontend
olcAccess: {0}to * by dn.regex=".*uidNumber=0,cn=peercred,cn=external,cn=auth$" manage by * break
olcAccess: {1}to dn.exact="" by * read
olcAccess: {2}to dn.base="cn=Subschema" by * read

dn: olcDatabase={0}config,cn=config
objectClass: olcDatabaseConfig
olcDatabase: {0}config
olcAccess: {0}to * by dn.regex=".*uidNumber=0,cn=peercred,cn=external,cn=auth$" manage by * none

dn: olcDatabase={1}mdb,cn=config
objectClass: olcDatabaseConfig
objectClass: olcMdbConfig
olcDatabase: {1}mdb
olcDbDirectory: %s
olcSuffix: %s
olcRootDN: cn=admin,%s
olcRootPW: %s
olcDbMaxSize: 536870912
olcDbIndex: objectClass eq
olcDbIndex: uid,cn eq,sub
olcDbIndex: uidNumber,gidNumber eq
olcDbIndex: member,memberUid eq
olcDbIndex: entryCSN,entryUUID eq
olcAccess: {0}to attrs=userPassword,shadowLastChange by self write by dn.regex=".*uidNumber=0,cn=peercred,cn=external,cn=auth$" manage by dn.exact="cn=svc-axonwalld,ou=services,%s" manage by dn.exact="cn=replicator,%s" read by anonymous auth by * none
olcAccess: {1}to dn.subtree="ou=users,%s" attrs=entry,objectClass,ou,uid,sshPublicKey by dn.regex=".*uidNumber=0,cn=peercred,cn=external,cn=auth$" manage by dn.exact="cn=svc-axonwalld,ou=services,%s" manage by dn.exact="cn=replicator,%s" read by users read by peername.ip="127.0.0.1" read by sockurl.regex="^ldapi://" read by * none
olcAccess: {2}to * by dn.regex=".*uidNumber=0,cn=peercred,cn=external,cn=auth$" manage by dn.exact="cn=svc-axonwalld,ou=services,%s" manage by dn.exact="cn=replicator,%s" read by users read by * none
olcLimits: dn.exact="cn=svc-axonwalld,ou=services,%s" size=unlimited time=unlimited

dn: olcOverlay={0}syncprov,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcSyncProvConfig
olcOverlay: {0}syncprov
olcSpCheckpoint: 100 10
olcSpSessionlog: 1000

dn: olcOverlay={1}unique,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcUniqueConfig
olcOverlay: {1}unique
olcUniqueURI: ldap:///?uid?sub
olcUniqueURI: ldap:///?uidNumber?sub

dn: olcOverlay={2}ppolicy,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcPPolicyConfig
olcOverlay: {2}ppolicy
olcPPolicyDefault: cn=default,ou=policies,%s
olcPPolicyHashCleartext: TRUE
olcPPolicyUseLockout: TRUE
`, serverID, modulePath, moduleLoads, LDAPDataDir, baseDN, baseDN, adminHash, baseDN, baseDN, baseDN, baseDN, baseDN, baseDN, baseDN, baseDN, baseDN)
}

// BuildSlapdSeedDITLDIF generates the initial base tree LDIF (organizational units,
// replicator service account, default password policy, and default POSIX groups).
func BuildSlapdSeedDITLDIF(baseDN, firstDC, replHash string, policy PasswordPolicyConfig) string {
	maxAgeSeconds := policy.MaxAgeDays * 86400
	return fmt.Sprintf(`dn: %s
objectClass: top
objectClass: dcObject
objectClass: organization
o: EluvixOS Appliance Identity Directory
dc: %s

dn: ou=users,%s
objectClass: top
objectClass: organizationalUnit
ou: users

dn: ou=groups,%s
objectClass: top
objectClass: organizationalUnit
ou: groups

dn: ou=services,%s
objectClass: top
objectClass: organizationalUnit
ou: services

dn: ou=policies,%s
objectClass: top
objectClass: organizationalUnit
ou: policies

dn: ou=sudoers,%s
objectClass: top
objectClass: organizationalUnit
ou: sudoers

dn: cn=replicator,%s
objectClass: top
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: replicator
description: EluvixOS HA Multi-Provider Replication Account
userPassword: %s

dn: cn=default,ou=policies,%s
objectClass: top
objectClass: device
objectClass: pwdPolicy
cn: default
pwdAttribute: userPassword
pwdMinLength: %d
pwdInHistory: %d
pwdMaxFailure: %d
pwdLockout: TRUE
pwdLockoutDuration: %d
pwdFailureCountInterval: 300
pwdMaxAge: %d
pwdAllowUserChange: TRUE
pwdSafeModify: FALSE

dn: cn=axonwall-admin,ou=groups,%s
objectClass: top
objectClass: posixGroup
cn: axonwall-admin
gidNumber: 10000
description: EluvixOS Full Administrators

dn: cn=axonwall-operator,ou=groups,%s
objectClass: top
objectClass: posixGroup
cn: axonwall-operator
gidNumber: 10001
description: EluvixOS Restricted Operators

dn: cn=axonwall-readonly,ou=groups,%s
objectClass: top
objectClass: posixGroup
cn: axonwall-readonly
gidNumber: 10002
description: EluvixOS Read-Only Auditors

dn: cn=sudo,ou=groups,%s
objectClass: top
objectClass: posixGroup
cn: sudo
gidNumber: 10003
description: Linux Sudoers Group

dn: cn=adm,ou=groups,%s
objectClass: top
objectClass: posixGroup
cn: adm
gidNumber: 10004
description: System Monitoring Logs Group
`, baseDN, firstDC, baseDN, baseDN, baseDN, baseDN, baseDN, baseDN, replHash, baseDN,
		policy.MinLength, policy.HistoryCount, policy.MaxFailures, policy.LockoutDurationSeconds, maxAgeSeconds,
		baseDN, baseDN, baseDN, baseDN, baseDN)
}

// ResolveOrCreateBaseDN returns the persisted Base DN from /var/lib/eluvixos/ldap/BASE_DN,
// or derives and persists it from domain if not yet bootstrapped.
func ResolveOrCreateBaseDN(domain string) (string, string, error) {
	if data, err := os.ReadFile(LDAPBaseDNFile); err == nil {
		persisted := strings.TrimSpace(string(data))
		if persisted != "" && strings.HasPrefix(persisted, "dc=") {
			firstPart := strings.Split(persisted, ",")[0]
			firstDC := strings.TrimPrefix(firstPart, "dc=")
			return persisted, firstDC, nil
		}
	}
	baseDN, firstDC := DeriveBaseDN(domain)
	if err := os.MkdirAll(LDAPBaseDir, 0755); err != nil {
		return baseDN, firstDC, err
	}
	_ = os.WriteFile(LDAPBaseDNFile, []byte(baseDN+"\n"), 0644)
	return baseDN, firstDC, nil
}

// EnsureOpenLDAPBootstrapped ensures OpenLDAP is configured on the shared /var/lib/eluvixos/ldap
// partition, starts slapd, and seeds the base DIT if needed.
// isSystemdPID1 reports whether PID 1 is systemd, i.e. whether a
// systemd-managed daemon can be expected to be supervised. The
// manual slapd fallback is only valid when this is false (OpenRC or
// a container without systemd as PID 1).
func isSystemdPID1() bool {
	data, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "systemd"
}

// slapdReadyProbe runs the ldapsearch readiness check for slapd. It
// is a variable so tests can substitute a fake probe.
var slapdReadyProbe = func() bool {
	return exec.Command("ldapsearch", "-LLL", "-x", "-H", "ldap://127.0.0.1:389", "-b", "", "-s", "base", "namingContexts").Run() == nil
}

// waitForSlapdReady polls the slapd readiness probe until it
// succeeds or the timeout elapses.
func waitForSlapdReady(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if slapdReadyProbe() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func hasRequiredDITOUs(baseDN string) bool {
	for _, ou := range []string{"users", "groups", "services", "policies", "sudoers"} {
		out, err := configLDAPCommand("ldapsearch", "-LLL", "-b", "ou="+ou+","+baseDN, "-s", "base", "(objectClass=organizationalUnit)", "dn").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "dn:") {
			return false
		}
	}
	return true
}

var slapdAxonwallStateDir = "/var/lib/eluvixos"

func ensureAxonwallBaseDirPermissions(dir string) error {
	return os.Chmod(dir, 0775|os.ModeSetgid|os.ModeSticky)
}

func EnsureOpenLDAPBootstrapped(domain string, serverID int, policy PasswordPolicyConfig) (string, error) {
	if _, err := exec.LookPath("slapd"); err != nil {
		return "", fmt.Errorf("slapd binary not installed: %w", err)
	}

	// Ensure /var/lib/eluvixos is traversable by openldap and SSSD/SSH users while keeping group write for axonwall-api.
	// Preserve the sticky bit alongside setgid so group-writable members cannot unlink/rename sibling root-owned files.
	// LDAPBaseDir stays 0755 so unprivileged AuthorizedKeysCommandUser (nobody) can read 0644 BASE_DN, while
	// sensitive slapd config/data/log/backup subdirectories remain 0750.
	_ = ensureAxonwallBaseDirPermissions(slapdAxonwallStateDir)
	if err := os.MkdirAll(LDAPBaseDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create %s: %w", LDAPBaseDir, err)
	}
	for _, dir := range []string{LDAPConfigDir, LDAPDataDir, LDAPAccessLogDir, LDAPBackupsDir} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return "", fmt.Errorf("failed to create %s: %w", dir, err)
		}
	}
	if err := os.MkdirAll(LDAPSecretsDir, 0700); err != nil {
		return "", fmt.Errorf("failed to create %s: %w", LDAPSecretsDir, err)
	}
	_ = os.MkdirAll(LDAPPluginClientsDir, 0755)
	_ = os.MkdirAll(LDAPPluginSecretsDir, 0700)

	baseDN, firstDC, err := ResolveOrCreateBaseDN(domain)
	if err != nil {
		return "", fmt.Errorf("failed to resolve base DN: %w", err)
	}

	adminPass, err := ensureRandomSecretFile(LDAPAdminPassFile)
	if err != nil {
		return "", fmt.Errorf("failed to initialize LDAP admin password: %w", err)
	}
	replPass, err := ensureRandomSecretFile(LDAPReplPassFile)
	if err != nil {
		return "", fmt.Errorf("failed to initialize LDAP replicator password: %w", err)
	}

	if err := ConfigureSlapdSystemPaths(); err != nil {
		log.Printf("[Directory] Warning configuring slapd system paths: %v", err)
	}

	configMarker := filepath.Join(LDAPConfigDir, "cn=config.ldif")
	needConfigBootstrap := false
	if _, err := os.Stat(configMarker); os.IsNotExist(err) {
		needConfigBootstrap = true
	}

	if needConfigBootstrap {
		log.Printf("[Directory] Bootstrapping OpenLDAP cn=config in %s (baseDN=%s, serverID=%d)...", LDAPConfigDir, baseDN, serverID)
		_ = exec.Command("systemctl", "--no-ask-password", "stop", "slapd").Run()

		adminHash, err := HashSSHA(adminPass)
		if err != nil {
			return "", err
		}

		configLDIF := BuildSlapdBootstrapConfigLDIF(baseDN, serverID, adminHash)
		cmd := exec.Command("slapadd", "-n", "0", "-F", LDAPConfigDir)
		cmd.Stdin = strings.NewReader(configLDIF)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("slapadd -n 0 failed: %s (%w)", string(out), err)
		}
	}

	chownOpenLDAPRecursive(LDAPBaseDir)
	// Ownership without mode is not enough: keep LDAPBaseDir 0755 (for BASE_DN) and
	// re-assert 0750 on sensitive ldap subdirectories so slapd (running as the
	// unprivileged slapd user) can read its own config tree.
	_ = os.Chmod(LDAPBaseDir, 0755)
	for _, dir := range []string{LDAPConfigDir, LDAPDataDir, LDAPAccessLogDir, LDAPBackupsDir} {
		_ = os.Chmod(dir, 0750)
	}
	for _, rdir := range []string{"/run/slapd", "/run/openldap", "/var/lib/openldap/run"} {
		_ = os.MkdirAll(rdir, 0755)
		chownOpenLDAPRecursive(rdir)
	}

	// Ensure openldap can read HA-PKI TLS material before starting slapd
	if _, err := os.Stat(HAPKIDir); err == nil {
		fixHAPKIPermissions()
	}

	// Ensure slapd is enabled and running
	_ = exec.Command("systemctl", "--no-ask-password", "enable", "slapd").Run()
	if !waitForSlapdReady(2 * time.Second) {
		// A-L23: the old code waited only 200ms after a restart and
		// then assumed systemd was unavailable, killed the
		// just-started supervised daemon, and launched an
		// unsupervised manual slapd that systemd could no longer
		// stop. Give a slow start a full polling window, and only
		// fall back to a manual slapd when systemd is not PID 1:
		// under systemd a failed restart or an unanswering daemon
		// is a real error, not a cue to pkill it.
		out, err := exec.Command("systemctl", "--no-ask-password", "restart", "slapd").CombinedOutput()
		if err == nil && waitForSlapdReady(10*time.Second) {
			// Restarted and answering.
		} else if isSystemdPID1() {
			if err != nil {
				return "", fmt.Errorf("systemctl restart slapd failed: %s (%w)", string(out), err)
			}
			return "", fmt.Errorf("slapd did not answer within 10s after systemctl restart")
		} else {
			// Fallback when running on OpenRC or inside a container without systemd as PID 1
			_ = exec.Command("pkill", "-x", "slapd").Run()
			time.Sleep(100 * time.Millisecond)
			slapdUser, slapdGroup := resolveSlapdUserGroup()
			slapdCmd := exec.Command("/usr/sbin/slapd", "-h", "ldap://127.0.0.1:389/ ldaps:/// ldapi:///", "-g", slapdGroup, "-u", slapdUser, "-F", LDAPConfigDir)
			if out2, err2 := slapdCmd.CombinedOutput(); err2 != nil {
				return "", fmt.Errorf("failed to start slapd: %s / %s (%w)", string(out), string(out2), err2)
			}
			if !waitForSlapdReady(5 * time.Second) {
				return "", fmt.Errorf("manually started slapd did not answer within 5s")
			}
		}
	}

	// Check if required DIT OUs exist; if not, seed the base DIT
	if !hasRequiredDITOUs(baseDN) {
		log.Printf("[Directory] Seeding base DIT for %s...", baseDN)
		replHash, err := HashSSHA(replPass)
		if err != nil {
			return "", err
		}
		seedLDIF := BuildSlapdSeedDITLDIF(baseDN, firstDC, replHash, policy)
		addCmd := configLDAPCommand("ldapadd", "-c")
		addCmd.Stdin = strings.NewReader(seedLDIF)
		out, addErr := addCmd.CombinedOutput()
		if addErr != nil && !strings.Contains(string(out), "Already exists") {
			return "", fmt.Errorf("failed to seed LDAP DIT: %s (%w)", string(out), addErr)
		}
		for _, reqOU := range []string{"users", "groups"} {
			verifyOut, verifyErr := configLDAPCommand("ldapsearch", "-LLL", "-b", "ou="+reqOU+","+baseDN, "-s", "base", "(objectClass=organizationalUnit)", "dn").CombinedOutput()
			if verifyErr != nil || !strings.Contains(string(verifyOut), "dn:") {
				return "", fmt.Errorf("failed to verify seeded OU ou=%s,%s: %s (%v)", reqOU, baseDN, strings.TrimSpace(string(verifyOut)), verifyErr)
			}
		}
	}

	// Slice 2.3: provision the daemon bind identity (credential,
	// entry, ACL, limits) before anything that binds as it.
	if err := EnsureDaemonBindIdentity(baseDN); err != nil {
		return "", fmt.Errorf("failed to provision daemon directory bind identity: %w", err)
	}

	if err := EnsureSSSDBindAccount(baseDN); err != nil {
		return "", fmt.Errorf("failed to provision SSSD bind account: %w", err)
	}

	// SSHA512 trap self-heal (lab 2026-12-15): installs bootstrapped
	// while HashSSHA minted {SSHA512} carry an olcRootPW and a
	// replicator userPassword slapd cannot verify. Both plaintexts
	// are persisted, so converge both hashes on every bootstrap
	// (same always-replace pattern as the daemon/plugin service
	// accounts), then prove every provisioned identity can actually
	// bind before reporting the directory ready.
	if adminHash, herr := HashSSHA(adminPass); herr == nil {
		ldif := fmt.Sprintf("dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcRootPW\nolcRootPW: %s\n", adminHash)
		modCmd := configLDAPCommand("ldapmodify")
		modCmd.Stdin = strings.NewReader(ldif)
		if out, err := modCmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("failed to converge LDAP admin password hash: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	} else {
		return "", herr
	}
	if replHash, herr := HashSSHA(replPass); herr == nil {
		ldif := fmt.Sprintf("dn: cn=replicator,%s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n", baseDN, replHash)
		modCmd := configLDAPCommand("ldapmodify")
		modCmd.Stdin = strings.NewReader(ldif)
		if out, err := modCmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("failed to converge LDAP replicator password hash: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	} else {
		return "", herr
	}
	for _, smoke := range []struct{ dn, passFile string }{
		{"cn=admin," + baseDN, LDAPAdminPassFile},
		{"cn=replicator," + baseDN, LDAPReplPassFile},
		{daemonBindDN(baseDN), daemonPassFile},
		{"cn=svc-sssd,ou=services," + baseDN, sssdBindPassFile},
	} {
		if err := ldapBindSmokeCheck(smoke.dn, smoke.passFile); err != nil {
			return "", err
		}
	}

	if _, tlsErr := EnsureStandaloneSlapdTLS("", nil); tlsErr != nil {
		log.Printf("[Directory] Warning ensuring standalone OpenLDAP TLS: %v", tlsErr)
	}

	return baseDN, nil
}

// ldapTLSCandidateCACerts returns preferred CA certificate paths when LDAPS is enabled.
func ldapTLSCACandidates() []string {
	return []string{HAPKICACertPath, LDAPLocalTLSCACert}
}

// collectLocalInterfaceIPStrings gathers non-loopback local IP strings for SAN inclusion.
func collectLocalInterfaceIPStrings(extraIPs []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		clean := strings.Split(strings.TrimSpace(raw), "/")[0]
		if clean == "" || net.ParseIP(clean) == nil || seen[clean] {
			return
		}
		seen[clean] = true
		out = append(out, clean)
	}
	add("127.0.0.1")
	add("::1")
	for _, raw := range extraIPs {
		add(raw)
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() {
					add(ip.String())
				}
			}
		}
	}
	return out
}

// EnsureStandaloneSlapdTLS configures a local CA + server certificate for slapd ldaps://
// if cn=config does not already reference an existing HA/external TLS certificate.
func EnsureStandaloneSlapdTLS(hostname string, extraIPs []string) (string, error) {
	// Respect existing HA PKI or operator-provided TLS certificate if present on disk.
	alreadyConfiguredLocalTLS := false
	cmd := configLDAPCommand("ldapsearch", "-LLL", "-b", "cn=config", "-s", "base", "olcTLSCertificateFile", "olcTLSCACertificateFile", "olcTLSCertificateKeyFile")
	if out, err := cmd.CombinedOutput(); err == nil {
		entries := ParseLDIFEntries(string(out))
		if len(entries) > 0 {
			existingCert := firstAttr(entries[0], "olcTLSCertificateFile")
			existingCA := firstAttr(entries[0], "olcTLSCACertificateFile")
			existingKey := firstAttr(entries[0], "olcTLSCertificateKeyFile")
			if existingCert != "" && existingCert != LDAPLocalTLSCert {
				if _, statErr := os.Stat(existingCert); statErr == nil {
					if existingCA != "" {
						return existingCA, nil
					}
					return existingCert, nil
				}
			}
			alreadyConfiguredLocalTLS = existingCert == LDAPLocalTLSCert &&
				existingCA == LDAPLocalTLSCACert &&
				existingKey == LDAPLocalTLSKey
		}
	}

	if strings.TrimSpace(hostname) == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			hostname = h
		} else {
			hostname = "axonwall-ldap"
		}
	}

	prevCertBytes, _ := os.ReadFile(LDAPLocalTLSCert)

	_ = os.MkdirAll(LDAPSecretsDir, 0700)
	sanIPs := collectLocalInterfaceIPStrings(extraIPs)
	if err := ensurePKICertsInDir(
		LDAPLocalTLSDir,
		LDAPLocalTLSCACert,
		LDAPLocalTLSCAKey,
		LDAPLocalTLSCert,
		LDAPLocalTLSKey,
		hostname,
		"Axonwall Appliance Identity",
		"Axonwall Local OpenLDAP CA",
		sanIPs,
	); err != nil {
		return "", fmt.Errorf("failed to generate local slapd TLS certificates: %w", err)
	}

	chownOpenLDAPRecursive(LDAPLocalTLSDir)
	_ = os.Chmod(LDAPLocalTLSDir, 0755)
	_ = os.Chmod(LDAPLocalTLSCACert, 0644)
	_ = os.Chmod(LDAPLocalTLSCert, 0644)
	_ = os.Chmod(LDAPLocalTLSKey, 0600)
	_ = os.Chmod(LDAPLocalTLSCAKey, 0600)

	newCertBytes, _ := os.ReadFile(LDAPLocalTLSCert)
	certRegenerated := !bytes.Equal(prevCertBytes, newCertBytes)
	if !alreadyConfiguredLocalTLS || certRegenerated {
		globalLDIF := fmt.Sprintf(`dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: %s
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: %s
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: %s
`, LDAPLocalTLSCACert, LDAPLocalTLSCert, LDAPLocalTLSKey)

		modCmd := configLDAPCommand("ldapmodify")
		modCmd.Stdin = strings.NewReader(globalLDIF)
		if out, err := modCmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("failed to configure slapd standalone TLS: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	return LDAPLocalTLSCACert, nil
}
