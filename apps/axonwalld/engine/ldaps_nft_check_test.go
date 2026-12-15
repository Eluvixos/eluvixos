package engine

import "testing"

func TestCheckLdapsK3sNftRuleset(t *testing.T) {
	t.Run("missing when only syncrepl eth2 rule exists", func(t *testing.T) {
		ruleset := `
table inet axonwall {
	chain input {
		iifname "eth2" tcp dport 636 accept comment "ha-openldap-ldaps-syncrepl"
		iifname "cni0" accept comment "k3s-cni0"
	}
	chain input_lan {
		tcp dport 443 accept
	}
}
`
		if CheckLdapsK3sNftRuleset(ruleset) {
			t.Fatal("expected CheckLdapsK3sNftRuleset to return false when only eth2 syncrepl rule is present")
		}
	})

	t.Run("present with lan-k3s-openldap-ldaps-and-headscale set", func(t *testing.T) {
		ruleset := `
	chain input {
		iifname "eth0" tcp dport { 636, 8444 } accept comment "lan-k3s-openldap-ldaps-and-headscale"
	}
`
		if !CheckLdapsK3sNftRuleset(ruleset) {
			t.Fatal("expected CheckLdapsK3sNftRuleset to return true for lan-k3s-openldap-ldaps-and-headscale")
		}
	})

	t.Run("present with direct input_lan 636 rule", func(t *testing.T) {
		ruleset := `
	chain input_lan {
		tcp dport 636 accept
	}
`
		if !CheckLdapsK3sNftRuleset(ruleset) {
			t.Fatal("expected CheckLdapsK3sNftRuleset to return true for input_lan tcp dport 636 accept")
		}
	})
}
