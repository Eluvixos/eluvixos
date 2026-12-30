package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	ErrBillamaInsufficientFunds = errors.New("insufficient Billama balance")
	ErrBillamaUnavailable       = errors.New("Billama billing API unavailable")
)

type BaaSPlan struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	PriceMonthlyUSD  float64 `json:"priceMonthlyUsd"`
	QuotaGiB         int    `json:"quotaGiB"`
	QuotaBytes       uint64 `json:"quotaBytes"`
	MinRetentionDays int    `json:"minRetentionDays"`
	MaxRetentionDays int    `json:"maxRetentionDays"`
	PbsDualBucket    bool   `json:"pbsDualBucket"`
	FeatureKey       string `json:"featureKey"`
	Description      string `json:"description"`
}

func defaultBaaSPlans() []BaaSPlan {
	const gib = uint64(1024 * 1024 * 1024)
	return []BaaSPlan{
		{
			ID:               "starter",
			Name:             "Starter WORM Vault",
			PriceMonthlyUSD:  9,
			QuotaGiB:         250,
			QuotaBytes:       250 * gib,
			MinRetentionDays: 30,
			MaxRetentionDays: 365,
			PbsDualBucket:    false,
			FeatureKey:       "permafrost_baas_starter",
			Description:      "250 GiB immutable S3 Object Lock COMPLIANCE bucket for homelabs, servers, and Kopia/Restic.",
		},
		{
			ID:               "pro",
			Name:             "Pro Sovereign Vault",
			PriceMonthlyUSD:  39,
			QuotaGiB:         2048,
			QuotaBytes:       2048 * gib,
			MinRetentionDays: 30,
			MaxRetentionDays: 1825,
			PbsDualBucket:    true,
			FeatureKey:       "permafrost_baas_pro",
			Description:      "2 TiB WORM S3 + isolated PBS 4.2+ GC chunk bucket for Proxmox VE, TrueNAS & Veeam v12+.",
		},
		{
			ID:               "enterprise",
			Name:             "Enterprise / Agency Enclave",
			PriceMonthlyUSD:  179,
			QuotaGiB:         10240,
			QuotaBytes:       10240 * gib,
			MinRetentionDays: 90,
			MaxRetentionDays: 3650,
			PbsDualBucket:    true,
			FeatureKey:       "permafrost_baas_enterprise",
			Description:      "10 TiB compliance vault with up to 10-year monotonic retention & printable SHA-256 attestations.",
		},
	}
}

func findBaaSPlan(planID string) (BaaSPlan, bool) {
	planID = strings.ToLower(strings.TrimSpace(planID))
	for _, p := range defaultBaaSPlans() {
		if p.ID == planID {
			return p, true
		}
	}
	return BaaSPlan{}, false
}

type BillamaMeterResult struct {
	Success          bool    `json:"success"`
	Replayed         bool    `json:"replayed"`
	DebitedUSD       float64 `json:"debitedUsd"`
	BalanceRemaining float64 `json:"balanceRemaining"`
	Currency         string  `json:"currency"`
	OrganizationID   string  `json:"organizationId"`
}

func (s *VaultUIServer) billamaHTTPClient() *http.Client {
	return &http.Client{Timeout: 8 * time.Second}
}

func (s *VaultUIServer) meterBillamaPlan(ctx context.Context, uid string, plan BaaSPlan, period string) (BillamaMeterResult, error) {
	if s.cfg.BillamaAPIKey == "" {
		if !s.cfg.BillamaEnforce {
			return BillamaMeterResult{Success: true, Currency: "USD"}, nil
		}
		return BillamaMeterResult{}, fmt.Errorf("%w: BILLAMA API key not configured", ErrBillamaUnavailable)
	}

	endpoint := strings.TrimRight(s.cfg.BillamaAPIURL, "/") + "/api/v1/apps/meter"
	idemKey := fmt.Sprintf("permafrost:%s:%s:%s", uid, period, plan.ID)
	payload, _ := json.Marshal(map[string]any{
		"appId":          "permafrost-baas",
		"featureKey":     plan.FeatureKey,
		"quantity":       1,
		"idempotencyKey": idemKey,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return BillamaMeterResult{}, fmt.Errorf("%w: %v", ErrBillamaUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.cfg.BillamaAPIKey)
	req.Header.Set("Idempotency-Key", idemKey)

	resp, err := s.billamaHTTPClient().Do(req)
	if err != nil {
		return BillamaMeterResult{}, fmt.Errorf("%w: %v", ErrBillamaUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if resp.StatusCode == http.StatusPaymentRequired {
		return BillamaMeterResult{}, ErrBillamaInsufficientFunds
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return BillamaMeterResult{}, fmt.Errorf("%w: HTTP %d", ErrBillamaUnavailable, resp.StatusCode)
	}

	var out BillamaMeterResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return BillamaMeterResult{}, fmt.Errorf("%w: invalid response JSON", ErrBillamaUnavailable)
	}
	out.Success = true
	return out, nil
}
