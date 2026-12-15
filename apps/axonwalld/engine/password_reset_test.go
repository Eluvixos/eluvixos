package engine

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordResetTokenLifecycleAndSingleUse(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "reset-tokens.json")
	mgr := NewPasswordResetTokenManager(tokenFile)

	now := time.Unix(1700000000, 0)
	mgr.nowFn = func() time.Time { return now }

	created, err := mgr.CreateToken("alice", "thoth3430", 30)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	if created.Token == "" || !strings.HasPrefix(created.ID, "rst_") {
		t.Fatalf("unexpected token metadata: %+v", created)
	}

	active, err := mgr.ListActiveTokens()
	if err != nil || len(active) != 1 || active[0].Username != "alice" {
		t.Fatalf("ListActiveTokens = %+v, err=%v", active, err)
	}

	user, exp, err := mgr.ValidateToken(created.Token)
	if err != nil || user != "alice" || exp != now.Unix()+1800 {
		t.Fatalf("ValidateToken failed: user=%q exp=%d err=%v", user, exp, err)
	}

	// Reject weak password without consuming token
	policy := DefaultPasswordPolicyConfig()
	_, err = mgr.RedeemToken(
		created.Token,
		"short",
		func(p string) error { return ValidatePasswordWithPolicy(p, policy) },
		func(u, p string) error { return fmt.Errorf("should not apply weak password") },
	)
	if err == nil {
		t.Fatal("expected weak password rejection")
	}

	// Redeem with strong password
	var appliedUser, appliedPass string
	redeemedUser, err := mgr.RedeemToken(
		created.Token,
		"ValidResetPass2026",
		func(p string) error { return ValidatePasswordWithPolicy(p, policy) },
		func(u, p string) error {
			appliedUser = u
			appliedPass = p
			return nil
		},
	)
	if err != nil || redeemedUser != "alice" || appliedUser != "alice" || appliedPass != "ValidResetPass2026" {
		t.Fatalf("RedeemToken failed: user=%q err=%v", redeemedUser, err)
	}

	// Replay of the same token must fail (single-use)
	if _, _, err := mgr.ValidateToken(created.Token); err == nil {
		t.Fatal("expected single-use token to be invalid after redemption")
	}
}

func TestPasswordResetTokenExpiryAndRevocation(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "reset-tokens.json")
	mgr := NewPasswordResetTokenManager(tokenFile)

	now := time.Unix(1700000000, 0)
	mgr.nowFn = func() time.Time { return now }

	t1, err := mgr.CreateToken("bob", "admin", 10)
	if err != nil {
		t.Fatalf("CreateToken t1: %v", err)
	}
	t2, err := mgr.CreateToken("carol", "admin", 30)
	if err != nil {
		t.Fatalf("CreateToken t2: %v", err)
	}

	removed, err := mgr.RevokeToken(t2.ID)
	if err != nil || !removed {
		t.Fatalf("RevokeToken t2 failed: removed=%v err=%v", removed, err)
	}
	if _, _, err := mgr.ValidateToken(t2.Token); err == nil {
		t.Fatal("revoked token should fail validation")
	}

	// Advance past 10m expiry for t1
	now = now.Add(11 * time.Minute)
	if _, _, err := mgr.ValidateToken(t1.Token); err == nil {
		t.Fatal("expired token should fail validation")
	}
}
