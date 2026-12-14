package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

type K3sAppPodStatus struct {
	Name   string `json:"name"`
	Phase  string `json:"phase"`
	Ready  bool   `json:"ready"`
	Image  string `json:"image,omitempty"`
	Node   string `json:"node,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func isDisallowedPluginAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	return addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()
}

func isDisallowedPluginIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return isDisallowedPluginAddr(addr)
}

// k3sInternalCACertPaths are the CA bundles the internal K3s plugin API
// client (NetBox / LibreNMS via the Traefik ingress) verifies against.
// The K3s server CA signs the API server certificate; an operator may
// point AXONWALL_K3S_CA_CERT at the Traefik CA instead.
var k3sInternalCACertPaths = []string{
	"/var/lib/rancher/k3s/server/tls/server-ca.crt",
}

// k3sInternalLeafFingerprint returns the operator-pinned SHA-256 leaf
// fingerprint (hex, colons optional) from AXONWALL_K3S_LEAF_FINGERPRINT.
func k3sInternalLeafFingerprint() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("AXONWALL_K3S_LEAF_FINGERPRINT"))
	if raw == "" {
		return nil, nil
	}
	raw = strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(raw), ":", ""), " ", "")
	fp, err := hex.DecodeString(raw)
	if err != nil || len(fp) != sha256.Size {
		return nil, fmt.Errorf("AXONWALL_K3S_LEAF_FINGERPRINT must be a SHA-256 hex fingerprint (64 hex chars)")
	}
	return fp, nil
}

// k3sInternalSkipVerifyOptIn reports whether the operator explicitly
// opted into unverified TLS for internal K3s plugin APIs. Off by
// default; enabling it exposes plugin API credentials to MITM on the
// cluster network.
func k3sInternalSkipVerifyOptIn() bool {
	return strings.TrimSpace(os.Getenv("AXONWALL_K3S_INSECURE_SKIP_VERIFY")) == "1"
}

// k3sHTTPSRefusedTransport passes plain-HTTP plugin API requests
// through (there is no TLS to verify) but refuses HTTPS requests:
// with no CA, no pin, and no opt-in, credentials must never be sent
// over unverified TLS (M-05). The LibreNMS/NetBox test fixtures and
// loopback plugin APIs use plain HTTP; production Traefik ingresses
// are HTTPS, so those still fail closed until a CA or pin is set.
type k3sHTTPSRefusedTransport struct {
	plain *http.Transport
}

func (t *k3sHTTPSRefusedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("refusing internal K3s plugin API request over unverified TLS: no K3s/Traefik CA certificate found (checked AXONWALL_K3S_CA_CERT and /var/lib/rancher/k3s/server/tls/server-ca.crt) and no leaf fingerprint pinned — set AXONWALL_K3S_CA_CERT or AXONWALL_K3S_LEAF_FINGERPRINT, or AXONWALL_K3S_INSECURE_SKIP_VERIFY=1 to explicitly allow unverified TLS")
	}
	return t.plain.RoundTrip(req)
}

// newInternalK3sHTTPClient builds the HTTP client for internal K3s
// plugin APIs (NetBox / LibreNMS via the Traefik ingress).
//
// Security audit 2026-12-14 (M-05): the old client unconditionally set
// InsecureSkipVerify, so any MITM on the cluster network could present
// any certificate and harvest plugin API tokens. Verification now
// resolves in this order:
//
//  1. Explicit operator opt-in (AXONWALL_K3S_INSECURE_SKIP_VERIFY=1)
//     restores skip-verify, with a loud log line.
//  2. A pinned SHA-256 leaf fingerprint
//     (AXONWALL_K3S_LEAF_FINGERPRINT) is checked in
//     VerifyPeerCertificate.
//  3. Otherwise the leaf chain is verified against the K3s/Traefik CA
//     (AXONWALL_K3S_CA_CERT, else the K3s server CA).
//  4. With no CA, no pin, and no opt-in, HTTPS requests fail closed
//     instead of silently sending credentials over unverified TLS.
//     Plain-HTTP requests still go through: there is no TLS to
//     verify on them (loopback plugin APIs and the test fixtures
//     use HTTP; production Traefik ingresses are HTTPS).
func newInternalK3sHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, h)
		if lookupErr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("failed to resolve plugin endpoint host %s: %v", h, lookupErr)
		}
		for _, ipAddr := range ips {
			if isDisallowedPluginIP(ipAddr.IP) {
				return nil, fmt.Errorf("disallowed link-local/IMDS/multicast target IP %s for %s", ipAddr.IP.String(), h)
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), p))
	}
	checkRedirect := func(req *http.Request, via []*http.Request) error {
		return errors.New("outbound HTTP redirects are disallowed for plugin API requests")
	}

	if k3sInternalSkipVerifyOptIn() {
		log.Printf("[K3sPlugins] WARNING: AXONWALL_K3S_INSECURE_SKIP_VERIFY=1 set — internal K3s plugin API TLS verification is DISABLED (plugin API credentials exposed to MITM on the cluster network)")
		return &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: dialContext,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true, // #nosec G402 -- explicit operator opt-in only (M-05)
				},
			},
			CheckRedirect: checkRedirect,
		}
	}

	if fp, err := k3sInternalLeafFingerprint(); err != nil {
		return &http.Client{
			Timeout:   timeout,
			Transport: errRoundTripper{err: fmt.Errorf("internal K3s plugin API client misconfigured: %w", err)},
		}
	} else if fp != nil {
		return &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: dialContext,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true, // #nosec G402 -- leaf is pinned by fingerprint below (M-05)
					VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
						if len(rawCerts) == 0 {
							return fmt.Errorf("K3s plugin endpoint presented no TLS certificate")
						}
						sum := sha256.Sum256(rawCerts[0])
						if subtle.ConstantTimeCompare(sum[:], fp) != 1 {
							return fmt.Errorf("K3s plugin endpoint leaf certificate fingerprint does not match AXONWALL_K3S_LEAF_FINGERPRINT pin")
						}
						return nil
					},
				},
			},
			CheckRedirect: checkRedirect,
		}
	}

	pool := x509.NewCertPool()
	caPaths := k3sInternalCACertPaths
	if envCA := strings.TrimSpace(os.Getenv("AXONWALL_K3S_CA_CERT")); envCA != "" {
		caPaths = append([]string{envCA}, caPaths...)
	}
	for _, caPath := range caPaths {
		if caBytes, err := os.ReadFile(caPath); err == nil && len(caBytes) > 0 {
			// Accept a PEM bundle or a bare PEM certificate.
			if block, _ := pem.Decode(caBytes); block != nil {
				pool.AppendCertsFromPEM(caBytes)
			}
		}
	}
	if len(pool.Subjects()) == 0 {
		// No CA, no pin, no opt-in: HTTPS requests fail closed, but
		// plain-HTTP plugin API requests still go through — there is
		// no TLS to verify on them (see k3sHTTPSRefusedTransport).
		return &http.Client{
			Timeout:       timeout,
			Transport:     &k3sHTTPSRefusedTransport{plain: &http.Transport{DialContext: dialContext}},
			CheckRedirect: checkRedirect,
		}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: dialContext,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		},
		CheckRedirect: checkRedirect,
	}
}

func runPluginKubectl(ctx context.Context, runner func(ctx context.Context, args ...string) ([]byte, error), args ...string) ([]byte, error) {
	if runner != nil {
		return runner(ctx, args...)
	}
	if k3sBin, err := resolveK3sBinary(); err == nil {
		fullArgs := append([]string{"kubectl"}, args...)
		return exec.CommandContext(ctx, k3sBin, fullArgs...).CombinedOutput()
	}
	return exec.CommandContext(ctx, "kubectl", args...).CombinedOutput()
}

func validatePluginHTTPURL(raw, pluginLabel string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s endpoint URL is empty", pluginLabel)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid %s endpoint URL: %w", pluginLabel, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported %s endpoint scheme %q: must be http or https", pluginLabel, u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("invalid %s endpoint URL: embedded credentials are disallowed", pluginLabel)
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if u.Host == "" || host == "" {
		return "", fmt.Errorf("invalid %s endpoint URL: missing host", pluginLabel)
	}
	switch host {
	case "metadata.google.internal", "metadata.goog", "metadata", "instance-data", "fd00:ec2::254":
		return "", fmt.Errorf("disallowed %s metadata endpoint host %q", pluginLabel, u.Hostname())
	}
	if addr, aerr := netip.ParseAddr(host); aerr == nil && isDisallowedPluginAddr(addr) {
		return "", fmt.Errorf("disallowed %s link-local/IMDS/multicast address %q", pluginLabel, u.Hostname())
	}
	return strings.TrimRight(trimmed, "/"), nil
}

func normalizedURLOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

func tokenIfSameOrigin(overrideURL string, configuredBases []string, token string) string {
	if token == "" || strings.TrimSpace(overrideURL) == "" {
		return token
	}
	overrideOrigin, ok := normalizedURLOrigin(overrideURL)
	if !ok {
		return ""
	}
	for _, base := range configuredBases {
		if strings.TrimSpace(base) == "" {
			continue
		}
		if baseOrigin, bok := normalizedURLOrigin(base); bok && baseOrigin == overrideOrigin {
			return token
		}
	}
	return ""
}

func sanitizeHTTPErrorBody(body []byte, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 256
	}
	raw := strings.TrimSpace(string(body))
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxLen))
	lastSpace := false
	for _, r := range raw {
		if b.Len() >= maxLen {
			b.WriteString("...")
			break
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	return strings.TrimSpace(b.String())
}

func readPluginLDAPBindPasswordFromFile(pathOverride, pluginSlug string) string {
	path := strings.TrimSpace(pathOverride)
	if path == "" {
		path = filepath.Join(LDAPPluginClientsDir, pluginSlug+".json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var binding PluginLDAPBinding
	if err := json.Unmarshal(raw, &binding); err != nil {
		return ""
	}
	return binding.BindPassword
}

func inspectK3sAppPodsAndService(
	ctx context.Context,
	runner func(ctx context.Context, args ...string) ([]byte, error),
	namespace, serviceName string,
) ([]K3sAppPodStatus, string) {
	pods := []K3sAppPodStatus{}
	var clusterIP string

	if out, err := runPluginKubectl(ctx, runner, "-n", namespace, "get", "pods", "-o", "json"); err == nil {
		var podList struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					NodeName   string `json:"nodeName"`
					Containers []struct {
						Image string `json:"image"`
					} `json:"containers"`
				} `json:"spec"`
				Status struct {
					Phase             string `json:"phase"`
					Reason            string `json:"reason"`
					ContainerStatuses []struct {
						Ready bool `json:"ready"`
					} `json:"containerStatuses"`
				} `json:"status"`
			} `json:"items"`
		}
		if json.Unmarshal(out, &podList) == nil {
			for _, p := range podList.Items {
				ready := len(p.Status.ContainerStatuses) > 0
				for _, cs := range p.Status.ContainerStatuses {
					if !cs.Ready {
						ready = false
						break
					}
				}
				img := ""
				if len(p.Spec.Containers) > 0 {
					img = p.Spec.Containers[0].Image
				}
				pods = append(pods, K3sAppPodStatus{
					Name:   p.Metadata.Name,
					Phase:  p.Status.Phase,
					Ready:  ready,
					Image:  img,
					Node:   p.Spec.NodeName,
					Reason: p.Status.Reason,
				})
			}
		}
	}

	if out, err := runPluginKubectl(ctx, runner, "-n", namespace, "get", "service", serviceName, "-o", "json"); err == nil {
		var svc struct {
			Spec struct {
				ClusterIP string `json:"clusterIP"`
			} `json:"spec"`
		}
		if json.Unmarshal(out, &svc) == nil {
			ip := strings.TrimSpace(svc.Spec.ClusterIP)
			if ip != "" && ip != "None" {
				clusterIP = ip
			}
		}
	}

	return pods, clusterIP
}

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
