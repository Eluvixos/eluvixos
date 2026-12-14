package engine

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// BuildSSSDConfig generates /etc/sssd/sssd.conf connecting to the local OpenLDAP
// daemon (and optional HA peer failover URI) with RFC 2307 schema, SSH public
// key support, and authenticated SSSD bind credentials when LDAPReplPassFile exists.
func BuildSSSDConfig(baseDN string, peerLDAPURI string) (string, error) {
	bindDN := ""
	bindPassword := ""
	// Provider-issued credential (slice 2.5): read, never derive.
	// Absent credential = bindless loopback config (bootstrap
	// provisions the credential + account before SSSD config).
	if cred, ok := SSSDBindCredential(); ok {
		bindDN = fmt.Sprintf("cn=svc-sssd,ou=services,%s", baseDN)
		bindPassword = cred
	}
	return BuildSSSDConfigWithBind(baseDN, peerLDAPURI, bindDN, bindPassword)
}

// isLoopbackLDAPURI reports whether every host in a (possibly
// comma-separated) LDAP URI list is loopback (127.0.0.0/8, ::1, or
// localhost). Audit 2026-12-14 (L-36): `ldap_tls_reqcert = never` may
// only be emitted for such URIs.
func isLoopbackLDAPURI(rawURI string) bool {
	if strings.TrimSpace(rawURI) == "" {
		return false
	}
	seen := false
	for _, part := range strings.Split(rawURI, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		seen = true
		u, err := url.Parse(part)
		if err != nil || u.Host == "" {
			return false
		}
		host := u.Hostname()
		if host == "localhost" {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return false
		}
	}
	return seen
}

// sssdAllowUnverifiedPeerTLS is the explicit operator opt-in for the
// otherwise-refused peer-without-CA case (R4-A-M2): a lab peer reached
// over unverified TLS. It is off by default and must be set deliberately;
// nothing in the normal config path enables it.
func sssdAllowUnverifiedPeerTLS() bool {
	return strings.TrimSpace(os.Getenv("AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS")) == "1"
}

// BuildSSSDConfigWithBind generates /etc/sssd/sssd.conf with explicit optional bind credentials.
//
// R4-A-M2: when a peer LDAP URI is configured and no CA certificate
// exists, the old code emitted `ldap_tls_reqcert = never` while the
// config still carried the derived bind password — the password then
// crossed the sync network to an unverified peer (MITM-able despite
// the ldaps:// scheme). That config is now refused: fail closed
// instead of silently emitting it. The loopback-only case (no peer
// URI) is unaffected — the password never leaves the box — and a
// deliberate lab opt-in (AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS=1)
// restores the old behavior with a loud log line.
func BuildSSSDConfigWithBind(baseDN, peerLDAPURI, bindDN, bindPassword string) (string, error) {
	return BuildSSSDConfigForShape(OpenLDAPShape(baseDN, ""), peerLDAPURI, bindDN, bindPassword)
}

// BuildSSSDConfigWithFencing is BuildSSSDConfig plus the F5 VIP
// consumer endpoint: when fencedURI is non-empty (ha.fencing
// enabled and a VIP resolved) ldap_uri is exactly the VIP LDAPS
// URI — consumers follow the authority, not a fixed peer — and
// the peer failover list is dropped. Empty fencedURI renders
// byte-identical to BuildSSSDConfig (F10 negative control).
func BuildSSSDConfigWithFencing(baseDN, peerLDAPURI, fencedURI string) (string, error) {
	bindDN := ""
	bindPassword := ""
	if cred, ok := SSSDBindCredential(); ok {
		bindDN = fmt.Sprintf("cn=svc-sssd,ou=services,%s", baseDN)
		bindPassword = cred
	}
	return buildSSSDConfigForShape(OpenLDAPShape(baseDN, ""), peerLDAPURI, bindDN, bindPassword, fencedURI)
}

// BuildSSSDConfigForShape renders sssd.conf from a provider shape
// (slice 2.4 consumer repointing): search bases, SSH key attribute,
// and group membership attribute come from the shape instead of
// hardcoded OpenLDAP DIT. The OpenLDAP shape renders byte-identical
// to the pre-shape config except the explicit ldap_group_member
// line, which restates the rfc2307 default (memberUid).
func BuildSSSDConfigForShape(shape DirectoryProviderShape, peerLDAPURI, bindDN, bindPassword string) (string, error) {
	return buildSSSDConfigForShape(shape, peerLDAPURI, bindDN, bindPassword, "")
}

func buildSSSDConfigForShape(shape DirectoryProviderShape, peerLDAPURI, bindDN, bindPassword, fencedURI string) (string, error) {
	baseDN := shape.BaseDN
	ldapURI := shape.URI
	if ldapURI == "" {
		ldapURI = "ldap://127.0.0.1:389"
	}
	caCertPath := ""
	if _, err := os.Stat("/etc/axonwall/pki/ca.crt"); err == nil {
		caCertPath = "/etc/axonwall/pki/ca.crt"
	} else if _, err := os.Stat(HAPKICACertPath); err == nil {
		caCertPath = HAPKICACertPath
	}

	var tlsBlock string
	if fencedURI != "" {
		// F5: VIP is the sole endpoint. Same fail-closed TLS rule
		// as the peer case (R4-A-M2): bind password must not cross
		// to an unverified endpoint.
		ldapURI = fencedURI
		if caCertPath != "" {
			tlsBlock = fmt.Sprintf(`ldap_id_use_start_tls = False
ldap_tls_reqcert = demand
ldap_tls_cacert = %s`, caCertPath)
		} else if sssdAllowUnverifiedPeerTLS() {
			log.Printf("[SSSD] WARNING: fenced VIP URI %s configured without a CA certificate; AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS=1 set, emitting unverified-TLS config (bind password exposed to MITM)", fencedURI)
			tlsBlock = `ldap_id_use_start_tls = False
ldap_tls_reqcert = never`
		} else {
			return "", fmt.Errorf("refusing to emit SSSD config: fenced VIP URI %s is configured but no CA certificate exists (/etc/axonwall/pki/ca.crt or %s); enroll HA PKI first, or set AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS=1 explicitly for a lab", fencedURI, HAPKICACertPath)
		}
	} else if peerLDAPURI != "" {
		ldapURI = fmt.Sprintf("%s, %s", ldapURI, peerLDAPURI)
		// A-M31 (round 2): the old code forced a tls_cacert path
		// that does not exist yet when a peer was configured
		// before HA PKI material existed; with
		// ldap_tls_reqcert=demand sssd then failed to start. Only
		// emit a CA path that actually exists; without one, do
		// not demand a cert we cannot verify against.
		if caCertPath != "" {
			tlsBlock = fmt.Sprintf(`ldap_id_use_start_tls = False
ldap_tls_reqcert = demand
ldap_tls_cacert = %s`, caCertPath)
		} else if sssdAllowUnverifiedPeerTLS() {
			// Explicit operator opt-in only (see above): the
			// peer connection is unverified TLS and the bind
			// password is exposed to anyone on the sync segment
			// who can MITM it. Never the default.
			log.Printf("[SSSD] WARNING: peer LDAP URI %s configured without a CA certificate; AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS=1 set, emitting unverified-TLS config (bind password exposed to MITM on the sync network)", peerLDAPURI)
			tlsBlock = `ldap_id_use_start_tls = False
ldap_tls_reqcert = never`
		} else {
			return "", fmt.Errorf("refusing to emit SSSD config: peer LDAP URI %s is configured but no CA certificate exists (/etc/axonwall/pki/ca.crt or %s); the bind password would cross the sync network over unverified TLS — enroll HA PKI first, or set AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS=1 explicitly for a lab peer", peerLDAPURI, HAPKICACertPath)
		}
	} else if caCertPath != "" {
		tlsBlock = fmt.Sprintf(`ldap_id_use_start_tls = False
ldap_tls_reqcert = demand
ldap_tls_cacert = %s`, caCertPath)
	} else {
		// Audit 2026-12-14 (L-36): `ldap_tls_reqcert = never` is
		// only safe when the URI is loopback (the bind password
		// never leaves the box). Assert that before emitting it; a
		// non-loopback URI without a CA certificate fails closed
		// instead of silently sending the bind password to an
		// unverified remote peer.
		if !isLoopbackLDAPURI(ldapURI) {
			return "", fmt.Errorf("refusing to emit SSSD config: LDAP URI %s is not loopback and no CA certificate exists; the bind password would cross the network over unverified TLS — enroll HA PKI first, or set AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS=1 explicitly for a lab peer", ldapURI)
		}
		tlsBlock = `ldap_id_use_start_tls = False
ldap_tls_reqcert = never`
	}

	bindBlock := ""
	if bindDN != "" && bindPassword != "" {
		bindBlock = fmt.Sprintf("ldap_default_bind_dn = %s\nldap_default_authtok_type = password\nldap_default_authtok = %s\n", bindDN, bindPassword)
	}

	defaultShell := "/bin/bash"
	if _, err := os.Stat("/usr/bin/zsh"); err == nil {
		defaultShell = "/usr/bin/zsh"
	}

	return fmt.Sprintf(`[sssd]
services = nss, pam, ssh
config_file_version = 2
domains = axonwall

[nss]
filter_users = root,axonwall,axonwall-controller,openldap,ldap,sshd,nobody
filter_groups = root,axonwall,axonwall-api,axonwall-controller,openldap,ldap,sshd,nobody,nogroup
default_shell = %s
allowed_shells = /usr/bin/zsh, /bin/zsh
shell_fallback = /bin/bash
entry_negative_timeout = 5

[pam]
offline_credentials_expiration = 7

[ssh]

[domain/axonwall]
id_provider = ldap
auth_provider = ldap
chpass_provider = ldap
ldap_uri = %s
ldap_search_base = %s
ldap_schema = rfc2307
ldap_user_search_base = %s
ldap_group_search_base = %s
ldap_group_member = %s
ldap_user_ssh_public_key = %s
%s%s
cache_credentials = True
enumerate = False
entry_cache_timeout = 30
`, defaultShell, ldapURI, baseDN, shape.UserSearchBase, shape.GroupSearchBase, shape.GroupMemberAttr, shape.SSHKeyAttr, bindBlock, tlsBlock), nil
}

// hasSSSD returns true if the SSSD daemon binary is installed on the host OS (Debian/glibc).
func hasSSSD() bool {
	_, err := exec.LookPath("sssd")
	return err == nil
}

// EnsureAuthorizedKeysHelperInstalled writes /usr/local/bin/axonwall-ssh-authorizedkeys
// and symlinks /usr/bin/sss_ssh_authorizedkeys to it if sss_ssh_authorizedkeys is absent (e.g. Alpine/musl),
// enabling sshd AuthorizedKeysCommand to resolve sshPublicKey directly from OpenLDAP.
func EnsureAuthorizedKeysHelperInstalled() {
	helperPath := "/usr/local/bin/axonwall-ssh-authorizedkeys"
	helperScript := `#!/bin/sh
# Managed by Axonwall Identity Engine — OpenLDAP SSH AuthorizedKeysCommand helper
USER_ARG="${1:-}"
case "$USER_ARG" in
  ""|*[!a-z0-9_-]*) exit 0 ;;
esac
BASE_DN="dc=axonwall,dc=local"
if [ -r /var/lib/axonwall/ldap/BASE_DN ]; then
  ReadDN="$(tr -d '[:space:]' < /var/lib/axonwall/ldap/BASE_DN)"
  [ -n "$ReadDN" ] && BASE_DN="$ReadDN"
fi
if command -v ldapsearch >/dev/null 2>&1; then
  ldapsearch -LLL -o ldif-wrap=no -x -H ldap://127.0.0.1:389 \
    -b "ou=users,${BASE_DN}" "(uid=${USER_ARG})" sshPublicKey 2>/dev/null \
    | while IFS= read -r line; do
        case "$line" in
          "sshPublicKey:: "*)
            printf '%s' "${line#sshPublicKey:: }" | base64 -d 2>/dev/null
            printf '\n'
            ;;
          "sshPublicKey: "*)
            printf '%s\n' "${line#sshPublicKey: }"
            ;;
        esac
      done
fi
if [ -r "/home/${USER_ARG}/.ssh/authorized_keys" ]; then
  cat "/home/${USER_ARG}/.ssh/authorized_keys" 2>/dev/null || true
fi
`
	_ = os.MkdirAll("/usr/local/bin", 0755)
	if err := os.WriteFile(helperPath, []byte(helperScript), 0755); err == nil {
		_ = os.Chmod(helperPath, 0755)
	}
	if DetectOSFamily() == "alpine" || HasAxonwallMarker("/") {
		if _, err := os.Stat("/usr/bin/sss_ssh_authorizedkeys"); os.IsNotExist(err) {
			_ = os.MkdirAll("/usr/bin", 0755)
			_ = os.Symlink(helperPath, "/usr/bin/sss_ssh_authorizedkeys")
		}
	}
}

// EnsureSSSDConfigured writes /etc/sssd/sssd.conf (mode 0600), updates /etc/nsswitch.conf
// (`files sss`), enables pam_mkhomedir, registers /usr/local/bin/axonwall-opshell in /etc/shells,
// and starts sssd (or configures the lightweight OpenLDAP NSS/SSH bridge on Alpine/musl).
func EnsureSSSDConfigured(baseDN string) error {
	return EnsureSSSDConfiguredWithPeer(baseDN, "")
}

func isMinimalEditionRoot(root string) bool {
	if _, err := os.Stat(filepath.Join(root, "etc/axonwall/.minimal-edition")); err == nil {
		return true
	}
	if raw, err := os.ReadFile(filepath.Join(root, "etc/axonwall/edition")); err == nil {
		return strings.TrimSpace(string(raw)) == "minimal"
	}
	return false
}

// SyncZshInEtcShells adds or removes /usr/bin/zsh and /bin/zsh from /etc/shells
// based on whether zsh actually exists on disk (or when removing cli-workstation).
// Returns true when /etc/shells was modified.
func SyncZshInEtcShells(present bool) bool {
	data, err := os.ReadFile("/etc/shells")
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if present {
		changed := false
		joined := strings.Join(lines, "\n") + "\n"
		for _, sh := range []string{"/usr/bin/zsh", "/bin/zsh"} {
			if _, serr := os.Stat(sh); serr == nil && !strings.Contains(joined, sh+"\n") {
				lines = append(lines, sh)
				joined += sh + "\n"
				changed = true
			}
		}
		if changed {
			_ = os.WriteFile("/etc/shells", []byte(strings.Join(lines, "\n")+"\n"), 0644)
		}
		return changed
	}
	filtered := make([]string, 0, len(lines))
	changed := false
	for _, line := range lines {
		tr := strings.TrimSpace(line)
		if tr == "/usr/bin/zsh" || tr == "/bin/zsh" {
			changed = true
			continue
		}
		filtered = append(filtered, line)
	}
	if changed {
		_ = os.WriteFile("/etc/shells", []byte(strings.Join(filtered, "\n")+"\n"), 0644)
	}
	return changed
}

// EnsureSSSDConfiguredWithPeer configures SSSD with optional HA peer LDAPS failover.
func EnsureSSSDConfiguredWithPeer(baseDN string, peerLDAPURI string) error {
	// 0. On full Alpine appliances (where /usr/bin/zsh is absent), symlink
	// /usr/bin/zsh -> /bin/ash or /bin/sh so LDAP users can log in over SSH cleanly.
	// On Minimal edition, do NOT create a fake /usr/bin/zsh symlink so cli-workstation
	// stays genuinely uninstalled (applyLocalNSSMirror resolves fallback to /bin/ash).
	if DetectOSFamily() == "alpine" && !isMinimalEditionRoot("/") {
		if _, err := os.Stat("/usr/bin/zsh"); os.IsNotExist(err) {
			if _, err := os.Stat("/bin/zsh"); err == nil {
				_ = os.Symlink("/bin/zsh", "/usr/bin/zsh")
			} else if _, err := os.Stat("/bin/ash"); err == nil {
				_ = os.Symlink("/bin/ash", "/usr/bin/zsh")
			} else {
				_ = os.Symlink("/bin/sh", "/usr/bin/zsh")
			}
		}
	}

	EnsureAuthorizedKeysHelperInstalled()

	// 1. Register /usr/local/bin/axonwall-opshell and sync zsh binaries in /etc/shells.
	// SSSD reads /etc/shells once at responder startup, so any /etc/shells change
	// triggers an SSSD restart below.
	_, zshUsrErr := os.Stat("/usr/bin/zsh")
	_, zshBinErr := os.Stat("/bin/zsh")
	shellsChanged := SyncZshInEtcShells(zshUsrErr == nil || zshBinErr == nil)
	if shellsData, err := os.ReadFile("/etc/shells"); err == nil {
		updated := strings.TrimRight(string(shellsData), "\n")
		if _, serr := os.Stat("/usr/local/bin/axonwall-opshell"); serr == nil && !strings.Contains(updated+"\n", "/usr/local/bin/axonwall-opshell\n") {
			updated += "\n/usr/local/bin/axonwall-opshell"
			_ = os.WriteFile("/etc/shells", []byte(updated+"\n"), 0644)
			shellsChanged = true
		}
	}

	// 2. Ensure /etc/sudoers.d/axonwall exists with mode 0440
	sudoersPath := "/etc/sudoers.d/axonwall"
	if _, err := os.Stat(sudoersPath); os.IsNotExist(err) {
		_ = os.MkdirAll("/etc/sudoers.d", 0755)
		sudoersContent := `# Managed by Axonwall Identity Engine
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
%axonwall-admin ALL=(ALL:ALL) NOPASSWD: ALL
Cmnd_Alias AXONWALL_OP_CMDS = /usr/local/bin/axonwall-tui --readonly, /usr/local/bin/axonwall-tui --readonly --tab nastymap, /usr/local/bin/axonwall-tui --tab nastymap --readonly, /usr/local/bin/axonwall-tui --readonly --view=nastymap, /usr/local/bin/axonwallctl status, /usr/local/bin/axonwallctl diff, /usr/local/bin/axonwallctl validate, /bin/journalctl -u axonwalld -u slapd -u sssd -n 50 --no-pager
%axonwall-operator ALL=(root) NOPASSWD: AXONWALL_OP_CMDS
`
		_ = os.WriteFile(sudoersPath, []byte(sudoersContent), 0440)
	} else {
		_ = os.Chmod(sudoersPath, 0440)
	}

	// If SSSD is not installed (e.g. Alpine Linux / musl libc), DirectoryManager mirrors
	// LDAP POSIX entries directly into /etc/passwd and /etc/group and uses axonwall-ssh-authorizedkeys.
	if !hasSSSD() {
		return nil
	}

	// 3. Ensure /etc/nsswitch.conf includes "sss" for passwd, group, shadow
	// while preserving distro modules such as systemd/mymachines/[SUCCESS=merge].
	if nssData, err := os.ReadFile("/etc/nsswitch.conf"); err == nil {
		if updated, changed := configureNSSwitchContent(string(nssData)); changed {
			_ = os.WriteFile("/etc/nsswitch.conf", []byte(updated), 0644)
		}
	}

	// 4. Enable pam_mkhomedir.so in /etc/pam.d/common-session so LDAP users get /home/<user> on first SSH login
	if pamData, err := os.ReadFile("/etc/pam.d/common-session"); err == nil {
		if !strings.Contains(string(pamData), "pam_mkhomedir.so") {
			updated := strings.TrimRight(string(pamData), "\n") + "\nsession required pam_mkhomedir.so skel=/etc/skel umask=0027\n"
			_ = os.WriteFile("/etc/pam.d/common-session", []byte(updated), 0644)
		}
	}

	// 5. Write /etc/sssd/sssd.conf with mode 0600 root:root
	if err := os.MkdirAll("/etc/sssd", 0700); err != nil {
		return err
	}
	confContent, err := BuildSSSDConfigWithFencing(baseDN, peerLDAPURI, fencingDirectoryURI())
	if err != nil {
		return err
	}
	existing, _ := os.ReadFile("/etc/sssd/sssd.conf")
	if string(existing) != confContent {
		if err := writeSecretFile("/etc/sssd/sssd.conf", []byte(confContent), 0600); err != nil {
			return err
		}
		_ = os.Chown("/etc/sssd/sssd.conf", 0, 0)
		if err := restartSSSD(); err != nil {
			return err
		}
		InvalidateSSSDCache("")
	} else if shellsChanged || !sssdRunning() {
		if err := restartSSSD(); err != nil {
			return err
		}
		InvalidateSSSDCache("")
	}

	return nil
}

// sssdRunning reports whether the SSSD daemon is currently running: via
// systemctl on systemd hosts, falling back to pgrep (a directly-started
// sssd has no unit for is-active to see).
func sssdRunning() bool {
	if _, err := exec.LookPath("systemctl"); err == nil {
		if exec.Command("systemctl", "is-active", "--quiet", "sssd").Run() == nil {
			return true
		}
	}
	return exec.Command("pgrep", "-x", "sssd").Run() == nil
}

var sssdSystemctlRunner = func(args ...string) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return err
	}
	return exec.Command("systemctl", args...).Run()
}

// disableConflictingSSSDSockets disables socket-activated SSSD responder
// units because BuildSSSDConfigWithBind explicitly configures
// `services = nss, pam, ssh` in /etc/sssd/sssd.conf. On Debian 13, leaving
// these sockets enabled causes sssd_check_socket_activated_responders to
// fail with status 17.
func disableConflictingSSSDSockets() {
	sockets := []string{
		"sssd-nss.socket",
		"sssd-pam.socket",
		"sssd-ssh.socket",
		"sssd-sudo.socket",
		"sssd-autofs.socket",
		"sssd-pac.socket",
	}
	disableArgs := append([]string{"--no-ask-password", "disable", "--now"}, sockets...)
	_ = sssdSystemctlRunner(disableArgs...)
	resetArgs := append([]string{"--no-ask-password", "reset-failed"}, sockets...)
	_ = sssdSystemctlRunner(resetArgs...)
}

// restartSSSD restarts SSSD (systemctl, falling back to pkill + a direct
// start on non-systemd hosts) and verifies the daemon is actually
// running afterwards.
//
// A-M31 (round 2): the old code discarded the fallback's error and
// returned nil, so a dead sssd was invisible to Bootstrap (which only
// warns on a returned error) while LDAP logins via SSSD failed.
func restartSSSD() error {
	disableConflictingSSSDSockets()
	_ = exec.Command("systemctl", "--no-ask-password", "enable", "sssd").Run()
	if err := exec.Command("systemctl", "--no-ask-password", "restart", "sssd").Run(); err != nil {
		_ = exec.Command("pkill", "-x", "sssd").Run()
		if err := exec.Command("/usr/sbin/sssd", "-D").Run(); err != nil {
			return fmt.Errorf("failed to start sssd: %w", err)
		}
	}
	if !sssdRunning() {
		return fmt.Errorf("sssd is not running after restart")
	}
	return nil
}

// InvalidateSSSDCache flushes SSSD's local user/group/SSH-key cache after directory mutations.
func InvalidateSSSDCache(username string) {
	if path, err := exec.LookPath("sss_cache"); err == nil {
		if username != "" {
			_ = exec.Command(path, "-u", username).Run()
		}
		_ = exec.Command(path, "-E").Run()
	}
}

func configureNSSwitchContent(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		colonIdx := strings.IndexByte(trimmed, ':')
		if colonIdx < 0 {
			continue
		}
		db := strings.TrimSpace(trimmed[:colonIdx])
		if db != "passwd" && db != "group" && db != "shadow" {
			continue
		}
		rest := trimmed[colonIdx+1:]
		if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
			rest = rest[:hashIdx]
		}
		tokens := strings.Fields(rest)
		hasSSS := false
		for _, tok := range tokens {
			if tok == "sss" {
				hasSSS = true
				break
			}
		}
		if hasSSS {
			continue
		}
		origColon := strings.IndexByte(line, ':')
		prefix := line[:origColon+1]
		body := strings.TrimRight(line[origColon+1:], " \t")
		if rawHash := strings.IndexByte(body, '#'); rawHash >= 0 {
			beforeHash := strings.TrimRight(body[:rawHash], " \t")
			lines[i] = prefix + beforeHash + " sss " + strings.TrimSpace(body[rawHash:])
		} else if strings.TrimSpace(body) == "" {
			lines[i] = prefix + " sss"
		} else {
			lines[i] = prefix + body + " sss"
		}
		changed = true
	}
	return strings.Join(lines, "\n"), changed
}
