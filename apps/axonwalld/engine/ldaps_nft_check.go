package engine

import (
	"context"
	"log"
	"os/exec"
	"strings"
)

// CheckLdapsK3sNftRuleset reports whether an inet axonwall ruleset snippet
// (combined input + input_lan) allows TCP port 636 for non-sync (LAN/k3s) traffic.
func CheckLdapsK3sNftRuleset(ruleset string) bool {
	for _, line := range strings.Split(ruleset, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "ha-openldap-ldaps-syncrepl") {
			continue
		}
		if !strings.Contains(trimmed, "accept") {
			continue
		}
		if strings.Contains(trimmed, "tcp dport 636") ||
			(strings.Contains(trimmed, "tcp dport {") && strings.Contains(trimmed, "636")) {
			return true
		}
	}
	return false
}

// EnsureLdapsK3sNftRule verifies that when both slapd and k3s are active,
// inet axonwall allows TCP port 636 on LAN/pod traffic, auto-inserting into
// input_lan if missing.
func EnsureLdapsK3sNftRule(ctx context.Context) error {
	if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "slapd").Run() != nil {
		return nil
	}
	if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "k3s").Run() != nil {
		return nil
	}

	inOut, _ := exec.CommandContext(ctx, "nft", "list", "chain", "inet", "axonwall", "input").CombinedOutput()
	lanOut, _ := exec.CommandContext(ctx, "nft", "list", "chain", "inet", "axonwall", "input_lan").CombinedOutput()
	combined := string(inOut) + "\n" + string(lanOut)
	if CheckLdapsK3sNftRuleset(combined) {
		return nil
	}

	if err := exec.CommandContext(
		ctx,
		"nft", "insert", "rule", "inet", "axonwall", "input_lan",
		"tcp", "dport", "636", "accept", "comment", "\"lan-k3s-openldap-ldaps-auto\"",
	).Run(); err != nil {
		return err
	}
	log.Printf("[Agent] Auto-healed missing LDAPS tcp/636 rule in inet axonwall input_lan for active k3s + slapd")
	return nil
}
