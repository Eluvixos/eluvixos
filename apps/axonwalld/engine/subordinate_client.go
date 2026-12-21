package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var (
	subordinateControllerBaseURL = "https://127.0.0.1:2966"
	subordinateControllerEnvPath = "/etc/axonwall/controller.env"
	subordinateCaCertPath        = "/etc/axonwall/certs/ca.crt"
	subordinateClientCertPath    = "/var/lib/axonwall/edge/client.crt"
	subordinateClientKeyPath     = "/var/lib/axonwall/edge/client.key"
	subordinateUiClientCertPath  = "/etc/axonwall/certs/ui-client.crt"
	subordinateUiClientKeyPath   = "/etc/axonwall/certs/ui-client.key"
)

// SubordinateActionResult captures the response from axonwall-controller when diagnosing,
// syncing, or repairing the subordinate Edge NGFW UKI over its encrypted mTLS channel.
type SubordinateActionResult struct {
	Success                 bool           `json:"success"`
	Connected               bool           `json:"connected"`
	SatelliteID             string         `json:"satelliteId,omitempty"`
	MtlsVerified            bool           `json:"mtlsVerified,omitempty"`
	SyncedSatellites        int            `json:"syncedSatellites"`
	RejectedStaleSatellites int            `json:"rejectedStaleSatellites,omitempty"`
	Diagnostics             map[string]any `json:"diagnostics,omitempty"`
	Error                   string         `json:"error,omitempty"`
	StatusCode              int            `json:"statusCode"`
}

func readControllerEnvValue(path, key string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
		if !strings.HasPrefix(trimmed, key+"=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, key+"="))
		val = strings.Trim(val, `"'`)
		if val != "" {
			return val
		}
	}
	return ""
}

func resolveFleetAdminToken() string {
	if envTok := strings.TrimSpace(os.Getenv("AXONWALL_FLEET_ADMIN_TOKEN")); envTok != "" {
		return envTok
	}
	return readControllerEnvValue(subordinateControllerEnvPath, "AXONWALL_FLEET_ADMIN_TOKEN")
}

func buildSubordinateControllerHTTPClient(timeout time.Duration) *http.Client {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caBytes, err := os.ReadFile(subordinateCaCertPath); err == nil && len(caBytes) > 0 {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caBytes) {
			tlsCfg.RootCAs = pool
			// Loopback controller leaf may carry appliance hostname SAN rather than 127.0.0.1;
			// verify full X.509 chain against the local appliance CA root.
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("controller presented no TLS certificate")
				}
				certs := make([]*x509.Certificate, 0, len(rawCerts))
				for _, asn1Data := range rawCerts {
					c, pErr := x509.ParseCertificate(asn1Data)
					if pErr != nil {
						return pErr
					}
					certs = append(certs, c)
				}
				intermediates := x509.NewCertPool()
				for _, ic := range certs[1:] {
					intermediates.AddCert(ic)
				}
				// Audit 2026-12-14 (L-07): chain-of-trust alone is
				// not enough — any certificate signed by the
				// appliance CA, for any name, used to be accepted.
				// Also verify the leaf SAN/DNS name against the
				// names the loopback controller is expected to
				// serve as (appliance hostname, localhost,
				// axonwall.local, or the 127.0.0.1 IP SAN).
				expectedNames := []string{"localhost", "axonwall.local", "127.0.0.1"}
				if hostname, herr := os.Hostname(); herr == nil && strings.TrimSpace(hostname) != "" {
					expectedNames = append([]string{strings.TrimSpace(hostname)}, expectedNames...)
				}
				var vErr error
				for _, name := range expectedNames {
					_, vErr = certs[0].Verify(x509.VerifyOptions{
						DNSName:       name,
						Roots:         pool,
						Intermediates: intermediates,
						KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					})
					if vErr == nil {
						return nil
					}
				}
				return fmt.Errorf("controller certificate SAN/DNS name verification failed for %v (leaf DNSNames %v, IP SANs %v): %w", expectedNames, certs[0].DNSNames, certs[0].IPAddresses, vErr)
			}
		}
	}
	if cert, err := tls.LoadX509KeyPair(subordinateClientCertPath, subordinateClientKeyPath); err == nil {
		tlsCfg.Certificates = []tls.Certificate{cert}
	} else if cert, err := tls.LoadX509KeyPair(subordinateUiClientCertPath, subordinateUiClientKeyPath); err == nil {
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
}

func doSubordinateControllerRequest(ctx context.Context, method, path string, body any, timeout time.Duration) (SubordinateActionResult, error) {
	token := resolveFleetAdminToken()
	if token == "" {
		return SubordinateActionResult{StatusCode: 503, Error: "AXONWALL_FLEET_ADMIN_TOKEN not configured"}, fmt.Errorf("AXONWALL_FLEET_ADMIN_TOKEN not configured")
	}
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return SubordinateActionResult{}, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	urlStr := strings.TrimRight(subordinateControllerBaseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, urlStr, bodyReader)
	if err != nil {
		return SubordinateActionResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := buildSubordinateControllerHTTPClient(timeout)
	resp, err := client.Do(req)
	if err != nil {
		return SubordinateActionResult{Error: err.Error()}, err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	var parsed SubordinateActionResult
	_ = json.Unmarshal(respBytes, &parsed)
	parsed.StatusCode = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if parsed.Error == "" {
			parsed.Error = strings.TrimSpace(string(respBytes))
		}
		return parsed, fmt.Errorf("controller %s %s returned HTTP %d: %s", method, path, resp.StatusCode, parsed.Error)
	}
	return parsed, nil
}

// SyncSubordinateEdgeViaController instructs axonwall-controller to push the latest
// on-disk DesiredState (nftables, interfaces, return routes, and LKG confirmation)
// over the encrypted mTLS WebSocket to connected Edge NGFW UKI subordinates.
func SyncSubordinateEdgeViaController(ctx context.Context) error {
	_, err := SyncSubordinateEdgeWithCountViaController(ctx)
	return err
}

// SyncSubordinateEdgeWithCountViaController instructs axonwall-controller to push the
// latest on-disk DesiredState and returns the count of satellites actually synced.
func SyncSubordinateEdgeWithCountViaController(ctx context.Context) (int, error) {
	res, err := doSubordinateControllerRequest(ctx, http.MethodPost, "/api/v1/fleet/sync", nil, 8*time.Second)
	if err != nil {
		return 0, err
	}
	return res.SyncedSatellites, nil
}

// DiagnoseSubordinateEdgeViaController queries the live kernel health of the subordinate UKI
// over the encrypted mTLS WebSocket channel.
func DiagnoseSubordinateEdgeViaController(ctx context.Context) (SubordinateActionResult, error) {
	return doSubordinateControllerRequest(ctx, http.MethodGet, "/api/v1/fleet/subordinate/diagnose", nil, 10*time.Second)
}

// RepairSubordinateEdgeViaController executes an encrypted in-place subordinate UKI self-repair
// (re-applying nftables, WAN DHCPv4 lease/route, LAN gateway VIP, return routes, and IP forwarding).
func RepairSubordinateEdgeViaController(ctx context.Context, forceWanDhcp bool) (SubordinateActionResult, error) {
	return doSubordinateControllerRequest(ctx, http.MethodPost, "/api/v1/fleet/subordinate/repair", map[string]any{
		"forceWanDhcp": forceWanDhcp,
	}, 18*time.Second)
}
