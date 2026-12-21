package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	defaultCloudflareAPIBase = "https://api.cloudflare.com/client/v4"
	defaultDesecAPIBase      = "https://desec.io/api/v1"
)

// dns01TxtValue computes the RFC 8555 DNS-01 TXT value:
// base64url(sha256(keyAuthorization)) without padding.
func dns01TxtValue(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (m *AcmeManager) createDns01Record(ctx context.Context, cert AcmeManagedCertificate, fqdn, txtValue string) (func(), error) {
	provider := strings.ToLower(strings.TrimSpace(cert.DnsProvider))
	token := strings.TrimSpace(cert.DnsApiToken)
	if token == "" {
		return nil, fmt.Errorf("missing dnsApiToken for provider %q", provider)
	}
	switch provider {
	case "cf", "cloudflare", "dns_cf":
		base := m.cloudflareAPIBase
		if base == "" {
			base = defaultCloudflareAPIBase
		}
		return createCloudflareDns01Record(ctx, m.httpClient, base, token, cert.DnsZoneDomain, fqdn, txtValue)
	case "desec", "dns_desec":
		base := m.desecAPIBase
		if base == "" {
			base = defaultDesecAPIBase
		}
		return createDesecDns01Record(ctx, m.httpClient, base, token, cert.DnsZoneDomain, fqdn, txtValue)
	default:
		return nil, fmt.Errorf("unsupported dns-01 provider %q (supported: cloudflare, desec)", provider)
	}
}

func candidateZones(fqdn, hint string) []string {
	out := make([]string, 0, 4)
	seen := make(map[string]bool)
	add := func(z string) {
		z = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z)), ".")
		if z != "" && strings.Contains(z, ".") && !seen[z] {
			seen[z] = true
			out = append(out, z)
		}
	}
	add(hint)
	trimmed := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), "."), "_acme-challenge.")
	parts := strings.Split(trimmed, ".")
	for i := 0; i < len(parts)-1; i++ {
		add(strings.Join(parts[i:], "."))
	}
	return out
}

func createCloudflareDns01Record(ctx context.Context, client *http.Client, apiBase, token, zoneHint, fqdn, txtValue string) (func(), error) {
	if client == nil {
		client = http.DefaultClient
	}
	apiBase = strings.TrimRight(apiBase, "/")
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")

	var zoneID string
	for _, z := range candidateZones(fqdn, zoneHint) {
		u := fmt.Sprintf("%s/zones?name=%s", apiBase, url.QueryEscape(z))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("cloudflare zone lookup failed for %s: %w", z, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		var parsed struct {
			Success bool `json:"success"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		if err := json.Unmarshal(body, &parsed); err == nil && parsed.Success && len(parsed.Result) > 0 {
			zoneID = parsed.Result[0].ID
			break
		}
	}
	if zoneID == "" {
		return nil, fmt.Errorf("cloudflare zone not found for %s", fqdn)
	}

	payload, err := json.Marshal(map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": txtValue,
		"ttl":     120,
	})
	if err != nil {
		return nil, err
	}
	createURL := fmt.Sprintf("%s/zones/%s/dns_records", apiBase, url.PathEscape(zoneID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare TXT create failed: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudflare TXT create HTTP %d", resp.StatusCode)
	}
	var created struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &created); err != nil || !created.Success || created.Result.ID == "" {
		return nil, fmt.Errorf("cloudflare TXT create returned unexpected response")
	}
	recordID := created.Result.ID
	cleanup := func() {
		delURL := fmt.Sprintf("%s/zones/%s/dns_records/%s", apiBase, url.PathEscape(zoneID), url.PathEscape(recordID))
		delReq, err := http.NewRequest(http.MethodDelete, delURL, nil)
		if err != nil {
			return
		}
		delReq.Header.Set("Authorization", "Bearer "+token)
		if delResp, err := client.Do(delReq); err == nil {
			delResp.Body.Close()
		}
	}
	return cleanup, nil
}

func createDesecDns01Record(ctx context.Context, client *http.Client, apiBase, token, zoneHint, fqdn, txtValue string) (func(), error) {
	if client == nil {
		client = http.DefaultClient
	}
	apiBase = strings.TrimRight(apiBase, "/")
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")

	var zone string
	if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zoneHint)), "."); h != "" {
		zone = h
	} else {
		for _, z := range candidateZones(fqdn, "") {
			u := fmt.Sprintf("%s/domains/%s/", apiBase, url.PathEscape(z))
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Token "+token)
			resp, err := client.Do(req)
			if err != nil {
				return nil, fmt.Errorf("desec domain lookup failed for %s: %w", z, err)
			}
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				zone = z
				break
			}
		}
	}
	if zone == "" {
		return nil, fmt.Errorf("desec zone not found for %s", fqdn)
	}

	subname := fqdn
	if fqdn == zone {
		subname = ""
	} else if strings.HasSuffix(fqdn, "."+zone) {
		subname = strings.TrimSuffix(fqdn, "."+zone)
	}

	putRRset := func(ctx context.Context, records []string) error {
		payload, err := json.Marshal([]map[string]any{
			{
				"subname": subname,
				"type":    "TXT",
				"ttl":     3600,
				"records": records,
			},
		})
		if err != nil {
			return err
		}
		u := fmt.Sprintf("%s/domains/%s/rrsets/", apiBase, url.PathEscape(zone))
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Token "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("desec rrset HTTP %d", resp.StatusCode)
		}
		return nil
	}

	if err := putRRset(ctx, []string{fmt.Sprintf("%q", txtValue)}); err != nil {
		return nil, fmt.Errorf("desec TXT create failed: %w", err)
	}
	cleanup := func() {
		_ = putRRset(context.Background(), []string{})
	}
	return cleanup, nil
}
