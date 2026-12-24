package engine

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"net"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	defaultDocsDownloadBase   = "https://github.com/Eluvixos/eluvixos/releases/download"
	localDocsDropinPath       = "/var/lib/eluvixos/downloads/eluvixos-docs-latest.tar.gz"
	legacyLocalDocsDropinPath = "/var/lib/eluvixos/downloads/axonwall-docs-latest.tar.gz"
)

var semverPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-.][A-Za-z0-9.]+)?$`)

func (pm *PluginManager) docsPortalSiteDir() (string, error) {
	dir, err := pm.pluginDir("docs-portal")
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "site"), nil
}

func (pm *PluginManager) isDocsBundleInstalled() bool {
	siteDir, err := pm.docsPortalSiteDir()
	if err != nil {
		return false
	}
	indexPath := filepath.Join(siteDir, "docs", "index.html")
	info, err := os.Lstat(indexPath)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

func readRunningAxonwallVersion() string {
	candidates := []string{strings.TrimSpace(os.Getenv("AXONWALL_VERSION"))}
	if raw, err := os.ReadFile("/etc/eluvixos/version"); err == nil {
		candidates = append(candidates, string(raw))
	}
	for _, cand := range candidates {
		ver := strings.TrimPrefix(strings.TrimSpace(cand), "v")
		if semverPattern.MatchString(ver) {
			return ver
		}
	}
	return ""
}

// defaultReleaseSigningPubkeyPaths returns the shipped release-signing
// public key paths (/etc/eluvixos/release-signing.pub plus
// release-signing.d/*.pub), honouring AXONWALL_ETC_DIR. Used by the
// docs-bundle verifier and by offline plugin-cache manifest signature
// verification (audit 2026-12-14 L-20).
func defaultReleaseSigningPubkeyPaths() []string {
	etcDir := strings.TrimSpace(os.Getenv("AXONWALL_ETC_DIR"))
	if etcDir == "" {
		etcDir = "/etc/eluvixos"
	}
	var paths []string
	primary := filepath.Join(etcDir, "release-signing.pub")
	if trustedReleaseKeyFile(primary) {
		paths = append(paths, primary)
	}
	if matches, err := filepath.Glob(filepath.Join(etcDir, "release-signing.d", "*.pub")); err == nil {
		for _, m := range matches {
			if trustedReleaseKeyFile(m) {
				paths = append(paths, m)
			}
		}
	}
	return paths
}

// trustedReleaseKeyFile reports whether a release-signing public
// key may be trusted as a verification anchor: regular file, owned
// by root or the daemon, not group/world-writable. The config tree
// is group-writable by design (shared control plane), so a key
// planted/replaced by a group member must not become a trust
// anchor (Hunt S3 suspected; S3-1's IMDS path is slice 4's).
func trustedReleaseKeyFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	if info.Mode().Perm()&0o022 != 0 {
		return false
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		if int(st.Uid) != 0 && int(st.Uid) != os.Geteuid() {
			return false
		}
	}
	return true
}

func (pm *PluginManager) collectReleaseSigningPubkeys() []string {
	if len(pm.releaseKeyPaths) > 0 {
		var out []string
		for _, p := range pm.releaseKeyPaths {
			if trustedReleaseKeyFile(p) {
				out = append(out, p)
			}
		}
		return out
	}

	return defaultReleaseSigningPubkeyPaths()
}

func verifyDetachedReleaseSignature(messageBytes, sigBytes []byte, pubkeyPaths []string) error {
	if len(pubkeyPaths) == 0 {
		return fmt.Errorf("no release signing public keys configured")
	}
	if len(sigBytes) == 0 {
		return fmt.Errorf("detached release signature is empty")
	}
	digest := sha256.Sum256(messageBytes)
	var lastErr error
	for _, keyPath := range pubkeyPaths {
		rawPEM, err := os.ReadFile(keyPath)
		if err != nil {
			lastErr = err
			continue
		}
		block, _ := pem.Decode(rawPEM)
		if block == nil {
			lastErr = fmt.Errorf("%s: invalid PEM public key", keyPath)
			continue
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", keyPath, err)
			continue
		}
		switch pub := parsed.(type) {
		case *rsa.PublicKey:
			if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err == nil {
				return nil
			} else {
				lastErr = err
			}
		case *ecdsa.PublicKey:
			if ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
				return nil
			}
			lastErr = fmt.Errorf("%s: ecdsa signature mismatch", keyPath)
		default:
			lastErr = fmt.Errorf("%s: unsupported public key type %T", keyPath, parsed)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("signature verification failed")
	}
	return fmt.Errorf("release signature verification failed against %d keyring key(s): %w", len(pubkeyPaths), lastErr)
}

func parseSHA256FileBytes(data []byte, expectedFilename string) (string, error) {
	var parsedHash string
	var lineCount int
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lineCount++
		if lineCount > 1 {
			return "", fmt.Errorf("sha256 manifest must contain exactly one entry")
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		hash := strings.TrimSpace(fields[0])
		if !sha256HexPattern.MatchString(hash) {
			return "", fmt.Errorf("invalid sha256 checksum token %q", hash)
		}
		if expectedFilename != "" {
			if len(fields) < 2 {
				return "", fmt.Errorf("sha256 manifest missing target filename (expected %q)", expectedFilename)
			}
			manifestName := filepath.Base(strings.TrimPrefix(strings.TrimSpace(fields[1]), "*"))
			if manifestName != expectedFilename {
				return "", fmt.Errorf("sha256 manifest filename %q does not match expected %q", manifestName, expectedFilename)
			}
		}
		parsedHash = strings.ToLower(hash)
	}
	if parsedHash == "" {
		return "", fmt.Errorf("empty sha256 file")
	}
	return parsedHash, nil
}

func fetchSmallURL(rawURL string) ([]byte, int, error) {
	// Audit 2026-12-14 (L-12): checksum/signature fetches use the
	// SSRF-hardened transport (as downloadVerified does) instead of
	// a plain client, so an operator-chosen docs base URL cannot
	// make the daemon request internal hosts. Loopback stays
	// allowed: a local docs mirror is a legitimate operator choice,
	// and the transport's link-local/IMDS prefix block still applies.
	//
	// Hunt S3-7: redirects ARE followed (bounded, https-only except
	// loopback http mirrors). The old code used newSafeHTTPClient,
	// whose CheckRedirect refuses every redirect, so the official
	// github.com/releases/download base — which 302s to
	// objects.githubusercontent.com — always failed and Path B was
	// dead. Every hop is re-validated at dial time by the transport.
	tr := newSafeHTTPTransport(SafeHTTPClientOptions{Timeout: 30 * time.Second, AllowLoopback: true})
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("fetch: too many redirects")
			}
			if req.URL.Scheme == "https" {
				return nil
			}
			if req.URL.Scheme == "http" {
				host := req.URL.Hostname()
				if host == "localhost" {
					return nil
				}
				if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
					return nil
				}
			}
			return fmt.Errorf("fetch: redirect to non-https URL %s refused", req.URL.Redacted())
		},
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, 0, fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("fetch %s: unexpected HTTP status %s", rawURL, resp.Status)
	}
	// Hunt S3-19: detect truncation instead of silently returning
	// a clipped checksum/signature.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read %s: %w", rawURL, err)
	}
	if len(body) > 16*1024 {
		return nil, resp.StatusCode, fmt.Errorf("fetch %s: response exceeds %d bytes; refusing truncated checksum/signature", rawURL, 16*1024)
	}
	return body, resp.StatusCode, nil
}

func (pm *PluginManager) buildDocsCandidateURLs(version string) []string {
	overrideBase := strings.TrimRight(strings.TrimSpace(pm.docsBundleBaseURL), "/")
	if overrideBase == "" {
		overrideBase = strings.TrimRight(strings.TrimSpace(os.Getenv("AXONWALL_DOCS_BASE_URL")), "/")
	}
	if overrideBase != "" {
		var urls []string
		if version != "" {
			urls = append(urls, fmt.Sprintf("%s/eluvixos-docs-%s.tar.gz", overrideBase, version))
		}
		urls = append(urls, fmt.Sprintf("%s/eluvixos-docs-latest.tar.gz", overrideBase))
		return urls
	}
	var urls []string
	if version != "" {
		urls = append(urls, fmt.Sprintf("%s/v%s/eluvixos-docs-%s.tar.gz", defaultDocsDownloadBase, version, version))
	}
	urls = append(urls, fmt.Sprintf("%s/rolling-latest/eluvixos-docs-latest.tar.gz", defaultDocsDownloadBase))
	return urls
}

func (pm *PluginManager) acquireVerifiedDocsArchive(tmpDir string, logOut *strings.Builder) (string, string, error) {
	pubkeys := pm.collectReleaseSigningPubkeys()

	// Path A: Explicit local bundle override, offline plugin-cache, or air-gapped drop-in file.
	explicitPath := strings.TrimSpace(os.Getenv("AXONWALL_DOCS_BUNDLE_PATH"))
	localPath := explicitPath
	// Audit D6: a checksum is now always required for a local bundle.
	// AXONWALL_DOCS_ALLOW_UNVERIFIED_LOCAL=1 used to waive the hash
	// (and, through requiredLocalSHA, the signature check) for an
	// explicit local path; it no longer waives anything — a local
	// bundle with no checksum, or with keys configured and no valid
	// signature, is refused.
	if strings.TrimSpace(os.Getenv("AXONWALL_DOCS_ALLOW_UNVERIFIED_LOCAL")) == "1" {
		fmt.Fprintf(logOut, "WARNING: AXONWALL_DOCS_ALLOW_UNVERIFIED_LOCAL=1 is set but is ignored — local docs bundles always require a checksum and, when signing keys are configured, a valid signature (Audit D6)\n")
	}
	requiredLocalSHA := true
	if localPath == "" {
		cacheDocsPath := filepath.Join(pluginCacheDir(), "docs-portal", "eluvixos-docs-latest.tar.gz")
		legacyCacheDocsPath := filepath.Join(pluginCacheDir(), "docs-portal", "axonwall-docs-latest.tar.gz")
		if info, err := os.Stat(cacheDocsPath); err == nil && info.Mode().IsRegular() {
			localPath = cacheDocsPath
			requiredLocalSHA = true
		} else if info, err := os.Stat(legacyCacheDocsPath); err == nil && info.Mode().IsRegular() {
			localPath = legacyCacheDocsPath
			requiredLocalSHA = true
		} else if info, err := os.Stat(localDocsDropinPath); err == nil && info.Mode().IsRegular() {
			localPath = localDocsDropinPath
			requiredLocalSHA = true
		} else if info, err := os.Stat(legacyLocalDocsDropinPath); err == nil && info.Mode().IsRegular() {
			localPath = legacyLocalDocsDropinPath
			requiredLocalSHA = true
		}
	}
	if localPath != "" {
		actualHash, err := sha256File(localPath)
		if err != nil {
			return "", "", fmt.Errorf("local docs bundle %s: %w", localPath, err)
		}
		wantHash := strings.ToLower(strings.TrimSpace(os.Getenv("AXONWALL_DOCS_BUNDLE_SHA256")))
		if wantHash != "" && !sha256HexPattern.MatchString(wantHash) {
			return "", "", fmt.Errorf("AXONWALL_DOCS_BUNDLE_SHA256 is not a valid 64-hex sha256 digest")
		}
		var shaBytes []byte
		shaFile := localPath + ".sha256"
		expectedName := filepath.Base(localPath)
		if wantHash == "" || len(pubkeys) > 0 {
			data, readErr := os.ReadFile(shaFile)
			if readErr == nil {
				shaBytes = data
				fileHash, parseErr := parseSHA256FileBytes(data, expectedName)
				if parseErr != nil {
					return "", "", fmt.Errorf("parse %s: %w", shaFile, parseErr)
				}
				if wantHash == "" {
					wantHash = fileHash
				} else if fileHash != wantHash {
					return "", "", fmt.Errorf("checksum file %s (%s) does not match AXONWALL_DOCS_BUNDLE_SHA256 (%s)", shaFile, fileHash, wantHash)
				}
			} else if len(pubkeys) > 0 {
				return "", "", fmt.Errorf("release signing key configured but checksum file %s is unavailable; refusing to install a hash-only local docs bundle", shaFile)
			} else if requiredLocalSHA && wantHash == "" {
				return "", "", fmt.Errorf("missing required checksum file %s alongside %s", shaFile, localPath)
			}
		}
		if wantHash != "" && actualHash != wantHash {
			return "", "", fmt.Errorf("local docs bundle sha256 mismatch: got %s, want %s", actualHash, wantHash)
		}
		// R5-A-M7: Path A must fail closed like Path B when signing
		// keys are configured. The old code checked the signature
		// only inside `if sigErr == nil && ...`, so a missing
		// .sha256 file (hash supplied via env instead) or a missing
		// .sig silently downgraded the install from signed to
		// hash-only — and the .sha256 file itself is unauthenticated
		// in that case, so anyone who can write the cache/drop-in
		// dir can write a matching bundle + .sha256 pair.
		// Audit D6: the signature check now runs whenever keys are
		// configured, unconditionally — AXONWALL_DOCS_ALLOW_UNVERIFIED_LOCAL
		// no longer bypasses it.
		if len(pubkeys) > 0 {
			if len(shaBytes) == 0 {
				return "", "", fmt.Errorf("release signing key configured but checksum file %s is unavailable; refusing to install a hash-only local docs bundle", localPath+".sha256")
			}
			sigBytes, sigErr := os.ReadFile(localPath + ".sha256.sig")
			if sigErr != nil {
				return "", "", fmt.Errorf("release signing key configured but signature %s unavailable: %v", localPath+".sha256.sig", sigErr)
			}
			if err := verifyDetachedReleaseSignature(shaBytes, sigBytes, pubkeys); err != nil {
				return "", "", err
			}
		}
		fmt.Fprintf(logOut, "Using local docs bundle %s (sha256=%s)\n", localPath, actualHash)
		return localPath, actualHash, nil
	}

	// Path B: Download from configured base URL or official GitHub Releases.
	// Audit D6 / #199: signature verification is mandatory whenever the
	// shipped RSA-4096 release-signing keyring (/etc/eluvixos/release-signing.pub)
	// is present. With no keys configured, fail closed unless the operator
	// explicitly sets AXONWALL_DOCS_ALLOW_UNSIGNED=1.
	if len(pubkeys) == 0 && strings.TrimSpace(os.Getenv("AXONWALL_DOCS_ALLOW_UNSIGNED")) != "1" {
		return "", "", fmt.Errorf("no release signing key is configured; refusing to install an unsigned docs bundle (provision /etc/eluvixos/release-signing.pub, or set AXONWALL_DOCS_ALLOW_UNSIGNED=1 to explicitly allow unsigned downloads)")
	}
	if len(pubkeys) == 0 {
		fmt.Fprintf(logOut, "WARNING: AXONWALL_DOCS_ALLOW_UNSIGNED=1 is set — installing an UNSIGNED docs bundle with hash-only verification (Audit D6)\n")
	}
	version := readRunningAxonwallVersion()
	candidates := pm.buildDocsCandidateURLs(version)
	var notFoundErrs []string

	for _, tarURL := range candidates {
		shaURL := tarURL + ".sha256"
		shaBytes, status, err := fetchSmallURL(shaURL)
		if err != nil {
			if status == http.StatusNotFound {
				notFoundErrs = append(notFoundErrs, fmt.Sprintf("%s (HTTP 404)", shaURL))
				continue
			}
			return "", "", fmt.Errorf("could not fetch docs bundle checksum: %w", err)
		}
		expectedTarName := ""
		if parsedTarURL, uErr := url.Parse(tarURL); uErr == nil {
			expectedTarName = path.Base(parsedTarURL.Path)
		}
		wantSHA, err := parseSHA256FileBytes(shaBytes, expectedTarName)
		if err != nil {
			return "", "", fmt.Errorf("invalid checksum at %s: %w", shaURL, err)
		}
		if len(pubkeys) > 0 {
			sigURL := shaURL + ".sig"
			sigBytes, _, sigErr := fetchSmallURL(sigURL)
			if sigErr != nil {
				return "", "", fmt.Errorf("release signing key configured but signature %s unavailable: %w", sigURL, sigErr)
			}
			if err := verifyDetachedReleaseSignature(shaBytes, sigBytes, pubkeys); err != nil {
				return "", "", err
			}
			fmt.Fprintf(logOut, "Verified detached release signature for %s\n", shaURL)
		}
		archivePath, err := downloadVerified(tarURL, wantSHA, tmpDir)
		if err != nil {
			return "", "", err
		}
		fmt.Fprintf(logOut, "Downloaded and SHA-256 verified %s (sha256=%s)\n", tarURL, wantSHA)
		return archivePath, wantSHA, nil
	}

	return "", "", fmt.Errorf("no downloadable docs bundle found (tried: %s)", strings.Join(notFoundErrs, ", "))
}

func (pm *PluginManager) installDocsPortal() PluginActionResponse {
	docsDir, err := pm.pluginDir("docs-portal")
	if err != nil {
		return PluginActionResponse{Success: false, Message: err.Error()}
	}
	if err := os.MkdirAll(docsDir, 0755); err != nil {
		return PluginActionResponse{
			Success: false,
			Message: fmt.Sprintf("Failed to create docs-portal directory: %v", err),
		}
	}

	tmpDir, err := os.MkdirTemp("", "eluvixos-docs-install-*")
	if err != nil {
		return PluginActionResponse{Success: false, Message: fmt.Sprintf("Failed to allocate temp dir: %v", err)}
	}
	defer os.RemoveAll(tmpDir)

	var out strings.Builder
	archivePath, wantSHA, err := pm.acquireVerifiedDocsArchive(tmpDir, &out)
	if err != nil {
		return PluginActionResponse{
			Success: false,
			Message: fmt.Sprintf("Failed to obtain verified Offline Documentation Portal bundle: %v", err),
			Output:  out.String(),
		}
	}

	stageDir, err := os.MkdirTemp(docsDir, "site.staging-*")
	if err != nil {
		return PluginActionResponse{
			Success: false,
			Message: fmt.Sprintf("Failed to create staging directory: %v", err),
			Output:  out.String(),
		}
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := extractArchiveTree(archivePath, "tar.gz", 0, stageDir); err != nil {
		return PluginActionResponse{
			Success: false,
			Message: fmt.Sprintf("Failed to extract Offline Documentation Portal archive: %v", err),
			Output:  out.String(),
		}
	}

	indexInfo, err := os.Lstat(filepath.Join(stageDir, "docs", "index.html"))
	if err != nil || !indexInfo.Mode().IsRegular() {
		return PluginActionResponse{
			Success: false,
			Message: "Extracted docs archive is missing required docs/index.html entrypoint.",
			Output:  out.String(),
		}
	}

	// Ensure unprivileged axonwall-ui user (User=axonwall) can read extracted files.
	// R5-A-L10: a failed walk/chmod fails the install — the old
	// `_ =` discarded the error and reported success, leaving a
	// docs site the UI user cannot read (a "successful" install
	// that serves 403s). The staging dir is cleaned up by the
	// deferred remove, so nothing half-promoted is left behind.
	if err := filepath.WalkDir(stageDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return os.Chmod(path, 0755)
		}
		return os.Chmod(path, 0644)
	}); err != nil {
		return PluginActionResponse{
			Success: false,
			Message: fmt.Sprintf("Failed to fix docs site permissions under %s: %v", stageDir, err),
			Output:  out.String(),
		}
	}

	siteDir := filepath.Join(docsDir, "site")
	prevDir := filepath.Join(docsDir, "site.prev")
	_ = os.RemoveAll(prevDir)
	if _, statErr := os.Lstat(siteDir); statErr == nil {
		if err := os.Rename(siteDir, prevDir); err != nil {
			return PluginActionResponse{
				Success: false,
				Message: fmt.Sprintf("Failed to rotate previous docs site dir: %v", err),
				Output:  out.String(),
			}
		}
	}
	if err := os.Rename(stageDir, siteDir); err != nil {
		_ = os.Rename(prevDir, siteDir)
		return PluginActionResponse{
			Success: false,
			Message: fmt.Sprintf("Failed to promote docs site dir: %v", err),
			Output:  out.String(),
		}
	}
	cleanupStage = false
	_ = os.RemoveAll(prevDir)

	pm.mu.Lock()
	delete(pm.disabledMap, "docs-portal")
	pm.installedMap["docs-portal"] = time.Now().UTC().Format(time.RFC3339)
	pm.saveState()
	pm.mu.Unlock()

	fmt.Fprintf(&out, "Installed offline docs bundle into %s (sha256=%s)\n", siteDir, wantSHA)
	return PluginActionResponse{
		Success: true,
		Message: "Installed Offline Documentation Portal (docs-portal) and enabled offline documentation serving.",
		Output:  out.String(),
	}
}

func (pm *PluginManager) uninstallDocsPortal() PluginActionResponse {
	dir, err := pm.pluginDir("docs-portal")
	if err != nil {
		return PluginActionResponse{Success: false, Message: err.Error()}
	}
	if info, statErr := os.Lstat(dir); statErr == nil {
		var rmErr error
		if info.Mode()&os.ModeSymlink != 0 {
			rmErr = os.Remove(dir)
		} else {
			rmErr = os.RemoveAll(dir)
		}
		if rmErr != nil {
			return PluginActionResponse{
				Success: false,
				Message: fmt.Sprintf("Failed to remove docs-portal storage %s: %v", dir, rmErr),
			}
		}
	}

	pm.mu.Lock()
	delete(pm.installedMap, "docs-portal")
	pm.disabledMap["docs-portal"] = true
	pm.saveState()
	pm.mu.Unlock()

	return PluginActionResponse{
		Success: true,
		Message: "Uninstalled Offline Documentation Portal and freed local bundle storage (online docs remain available at https://axonwall.com/docs).",
	}
}
