package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// DefaultGitHubKeysBaseURL is the canonical GitHub origin for SSH public key retrieval.
	DefaultGitHubKeysBaseURL = "https://github.com"
	// maxGitHubKeysBodyBytes caps the downloaded .keys response body at 64 KiB.
	maxGitHubKeysBodyBytes = 64 * 1024
)

// ErrGitHubUserNotFound is returned when GitHub responds with HTTP 404 for <user>.keys.
var ErrGitHubUserNotFound = errors.New("GitHub user not found")

var (
	adminUsernameRe  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	githubUsernameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	ldapDomainLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// reservedAdminUsernames lists OS and appliance daemon accounts that must not be chosen as the first admin user.
var reservedAdminUsernames = map[string]bool{
	"root":                true,
	"daemon":              true,
	"bin":                 true,
	"sys":                 true,
	"sync":                true,
	"games":               true,
	"man":                 true,
	"lp":                  true,
	"mail":                true,
	"news":                true,
	"uucp":                true,
	"proxy":               true,
	"www-data":            true,
	"backup":              true,
	"list":                true,
	"irc":                 true,
	"gnats":               true,
	"nobody":              true,
	"systemd-network":     true,
	"systemd-resolve":     true,
	"messagebus":          true,
	"sshd":                true,
	"openldap":            true,
	"ldap":                true,
	"axonwall":            true,
	"axonwall-controller": true,
	"axonwall-api":        true,
	"axonwall-headscale":  true,
	"axonwall-vault":      true,
	"unbound":             true,
}

var allowedSSHKeyAlgorithms = map[string]bool{
	"ssh-ed25519":                        true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-rsa":                            true,
}

// ValidatedSSHKey represents a parsed, wire-verified, option-free OpenSSH public key.
type ValidatedSSHKey struct {
	Algorithm   string
	Base64      string
	Comment     string
	Canonical   string
	Fingerprint string
}

// ValidateAdminUsername validates a POSIX/LDAP-safe first admin username.
func ValidateAdminUsername(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", errors.New("admin username cannot be empty")
	}
	if !adminUsernameRe.MatchString(u) {
		return "", fmt.Errorf("invalid admin username %q: must match ^[a-z_][a-z0-9_-]{0,31}$", u)
	}
	if reservedAdminUsernames[u] {
		return "", fmt.Errorf("admin username %q is reserved for OS or appliance daemon use", u)
	}
	return u, nil
}

// ValidateGitHubUsername validates a GitHub handle before constructing https://github.com/<user>.keys.
func ValidateGitHubUsername(raw string) (string, error) {
	u := strings.TrimPrefix(strings.TrimSpace(raw), "@")
	if u == "" {
		return "", errors.New("GitHub username cannot be empty")
	}
	if strings.Contains(u, "--") || !githubUsernameRe.MatchString(u) {
		return "", fmt.Errorf("invalid GitHub username %q: use 1-39 alphanumeric characters or single hyphens", u)
	}
	return u, nil
}

func sanitizeSSHKeyComment(raw string) string {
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

// rsaModulusBitLen returns the RSA modulus bit length from RFC 4253 wire-format public key bytes.
func rsaModulusBitLen(wire []byte) (int, error) {
	readString := func(buf []byte) ([]byte, []byte, error) {
		if len(buf) < 4 {
			return nil, nil, errors.New("truncated SSH wire field length")
		}
		n := binary.BigEndian.Uint32(buf[:4])
		buf = buf[4:]
		if uint64(len(buf)) < uint64(n) {
			return nil, nil, errors.New("truncated SSH wire field data")
		}
		return buf[:n], buf[n:], nil
	}
	keyType, rest, err := readString(wire)
	if err != nil {
		return 0, err
	}
	if string(keyType) != "ssh-rsa" {
		return 0, fmt.Errorf("unexpected RSA key type %q", string(keyType))
	}
	_, rest, err = readString(rest) // exponent e
	if err != nil {
		return 0, err
	}
	modulus, _, err := readString(rest) // modulus n
	if err != nil {
		return 0, err
	}
	for len(modulus) > 0 && modulus[0] == 0 {
		modulus = modulus[1:]
	}
	if len(modulus) == 0 {
		return 0, errors.New("empty RSA modulus")
	}
	bits := (len(modulus) - 1) * 8
	top := modulus[0]
	for top > 0 {
		bits++
		top >>= 1
	}
	return bits, nil
}

func looksLikeAuthorizedKeysOption(token string) bool {
	lower := strings.ToLower(token)
	for _, pfx := range []string{
		"command=", "environment=", "from=", "permitopen=", "permitlisten=",
		"principals=", "tunnel=", "expiry-time=", "cert-authority", "no-agent-forwarding",
		"no-port-forwarding", "no-pty", "no-user-rc", "no-x11-forwarding", "restrict",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return strings.Contains(token, "=") || strings.Contains(token, ",")
}

// ParseAndValidateSSHPublicKeys parses, cryptographically validates, deduplicates, and canonicalizes
// OpenSSH public key lines. Legacy ssh-dss keys are skipped (counted in skipped). Any HTML body,
// authorized_keys option injection, malformed base64/wire format, or weak (<2048-bit) RSA key fails closed.
func ParseAndValidateSSHPublicKeys(raw, defaultComment string) ([]ValidatedSSHKey, int, error) {
	cleanDefault := sanitizeSSHKeyComment(defaultComment)
	var keys []ValidatedSSHKey
	seen := make(map[string]bool)
	skipped := 0

	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	for idx, line := range strings.Split(normalized, "\n") {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") || strings.HasPrefix(lower, "<head") || strings.HasPrefix(lower, "<body") {
			return nil, skipped, fmt.Errorf("line %d: unexpected HTML response instead of SSH public keys", lineNum)
		}
		if strings.ContainsRune(trimmed, '\x00') {
			return nil, skipped, fmt.Errorf("line %d: NUL byte not permitted in SSH public key", lineNum)
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			return nil, skipped, fmt.Errorf("line %d: malformed SSH public key (expected '<algorithm> <base64>[ <comment>]')", lineNum)
		}
		algo := fields[0]
		if algo == "ssh-dss" {
			skipped++
			continue
		}
		if looksLikeAuthorizedKeysOption(algo) {
			return nil, skipped, fmt.Errorf("line %d: authorized_keys options are not permitted (%q)", lineNum, algo)
		}
		if !allowedSSHKeyAlgorithms[algo] {
			return nil, skipped, fmt.Errorf("line %d: unsupported SSH key algorithm %q", lineNum, algo)
		}
		b64 := fields[1]
		wire, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, skipped, fmt.Errorf("line %d: invalid base64 key material: %w", lineNum, err)
		}
		pubKey, err := ssh.ParsePublicKey(wire)
		if err != nil {
			return nil, skipped, fmt.Errorf("line %d: invalid SSH public key wire format: %w", lineNum, err)
		}
		if pubKey.Type() != algo {
			return nil, skipped, fmt.Errorf("line %d: key algorithm mismatch (declared %q, wire %q)", lineNum, algo, pubKey.Type())
		}
		if algo == "ssh-rsa" {
			bits, err := rsaModulusBitLen(wire)
			if err != nil {
				return nil, skipped, fmt.Errorf("line %d: invalid RSA key: %w", lineNum, err)
			}
			if bits < 2048 {
				return nil, skipped, fmt.Errorf("line %d: RSA key length %d bits is below minimum 2048 bits", lineNum, bits)
			}
		}

		canonicalB64 := base64.StdEncoding.EncodeToString(wire)
		dedupKey := algo + " " + canonicalB64
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		comment := cleanDefault
		if len(fields) > 2 {
			if c := sanitizeSSHKeyComment(strings.Join(fields[2:], " ")); c != "" {
				comment = c
			}
		}
		canonical := dedupKey
		if comment != "" {
			canonical = dedupKey + " " + comment
		}
		keys = append(keys, ValidatedSSHKey{
			Algorithm:   algo,
			Base64:      canonicalB64,
			Comment:     comment,
			Canonical:   canonical,
			Fingerprint: ssh.FingerprintSHA256(pubKey),
		})
	}
	return keys, skipped, nil
}

// IsTransportOfflineError reports whether err indicates a network/DNS/TLS reachability failure.
func IsTransportOfflineError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"no such host", "network is unreachable", "connection refused",
		"i/o timeout", "context deadline exceeded", "temporary failure in name resolution",
		"tls: handshake failure", "no route to host",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func defaultGitHubHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			Proxy:               http.ProxyFromEnvironment,
			TLSHandshakeTimeout: 8 * time.Second,
		},
	}
}

// FetchGitHubSSHKeys retrieves and validates SSH public keys from <baseURL>/<ghUser>.keys.
// When client is nil, HTTPS with TLS >= 1.2 and a 10s timeout is enforced.
func FetchGitHubSSHKeys(ctx context.Context, client *http.Client, baseURL, ghUser string) ([]ValidatedSSHKey, int, error) {
	cleanUser, err := ValidateGitHubUsername(ghUser)
	if err != nil {
		return nil, 0, err
	}
	origin := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if origin == "" {
		origin = DefaultGitHubKeysBaseURL
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return nil, 0, fmt.Errorf("invalid GitHub keys base URL %q", baseURL)
	}
	if client == nil {
		if parsed.Scheme != "https" {
			return nil, 0, fmt.Errorf("refusing non-HTTPS GitHub keys URL %q", origin)
		}
		client = defaultGitHubHTTPClient()
	}

	targetURL := origin + "/" + cleanUser + ".keys"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "EluvixOS-Installer/1.0")
	req.Header.Set("Accept", "text/plain")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("fetch %s: %w", targetURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, 0, fmt.Errorf("%w: %s (HTTP 404)", ErrGitHubUserNotFound, cleanUser)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, 0, fmt.Errorf("fetch %s returned HTTP %d", targetURL, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubKeysBodyBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", targetURL, err)
	}
	if len(body) > maxGitHubKeysBodyBytes {
		return nil, 0, fmt.Errorf("response from %s exceeds %d byte safety limit", targetURL, maxGitHubKeysBodyBytes)
	}
	return ParseAndValidateSSHPublicKeys(string(body), "github:"+cleanUser)
}

// ValidateLDAPDomain validates a DNS domain name used to derive the embedded OpenLDAP Base DN.
func ValidateLDAPDomain(raw string) (string, error) {
	d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if d == "" {
		return "axonwall.local", nil
	}
	if strings.ContainsAny(d, " \t\r\n\x00/\\") || len(d) > 253 {
		return "", fmt.Errorf("invalid LDAP domain %q", raw)
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("invalid LDAP domain %q: must include at least two labels (e.g. corp.local or example.com)", raw)
	}
	for _, label := range parts {
		if !ldapDomainLabel.MatchString(label) {
			return "", fmt.Errorf("invalid LDAP domain label %q in %q", label, raw)
		}
	}
	return d, nil
}

// ValidateExternalLDAPConfig validates external OpenLDAP / FreeIPA connection settings.
func ValidateExternalLDAPConfig(uri, baseDN, schema, bindDN string) error {
	cleanURI := strings.TrimSpace(uri)
	if cleanURI == "" {
		return errors.New("LDAP server URI is required (e.g. ldaps://ldap.corp.example:636)")
	}
	if strings.ContainsAny(cleanURI, " \t\r\n\x00") {
		return fmt.Errorf("invalid whitespace or control character in LDAP URI %q", uri)
	}
	u, err := url.Parse(cleanURI)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid LDAP URI %q: expected ldaps://host[:port] or ldap://host[:port]", uri)
	}
	if u.Scheme != "ldaps" && u.Scheme != "ldap" {
		return fmt.Errorf("unsupported LDAP URI scheme %q: use ldaps:// or ldap://", u.Scheme)
	}
	cleanDN := strings.TrimSpace(baseDN)
	if cleanDN == "" {
		return errors.New("LDAP Base DN is required (e.g. dc=corp,dc=example)")
	}
	if strings.ContainsAny(cleanDN, "\r\n\x00") {
		return errors.New("LDAP Base DN must not contain newlines or NUL bytes")
	}
	lowerDN := strings.ToLower(cleanDN)
	if !strings.Contains(lowerDN, "dc=") && !strings.Contains(lowerDN, "o=") && !strings.Contains(lowerDN, "cn=") {
		return fmt.Errorf("invalid LDAP Base DN %q: expected dc=..., o=..., or cn=...", baseDN)
	}
	cleanSchema := strings.ToLower(strings.TrimSpace(schema))
	if cleanSchema != "" && cleanSchema != "rfc2307" && cleanSchema != "freeipa" {
		return fmt.Errorf("invalid LDAP schema %q: expected rfc2307 or freeipa", schema)
	}
	if strings.ContainsAny(bindDN, "\r\n\x00") {
		return errors.New("LDAP Bind DN must not contain newlines or NUL bytes")
	}
	return nil
}

// DeriveLDAPBaseDNFromDomain converts a domain like "corp.eluvix.com" into "dc=corp,dc=eluvix,dc=com".
func DeriveLDAPBaseDNFromDomain(domain string) string {
	clean, err := ValidateLDAPDomain(domain)
	if err != nil {
		return "dc=axonwall,dc=local"
	}
	parts := strings.Split(clean, ".")
	dcs := make([]string, 0, len(parts))
	for _, p := range parts {
		dcs = append(dcs, "dc="+p)
	}
	return strings.Join(dcs, ",")
}
