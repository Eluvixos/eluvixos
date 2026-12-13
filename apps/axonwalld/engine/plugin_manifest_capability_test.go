package engine

import (
	"strings"
	"testing"
)

// Capability program slice 1.2: the Go manifest reader must accept
// provides/conflicts (DisallowUnknownFields would otherwise reject
// every manifest carrying them) and enforce the same shape rules as
// the TS schema and the axonwall/plugins catalog contract.

func TestParsePluginManifestCapabilityFields(t *testing.T) {
	body := `{
  "id": "dns-authority",
  "name": "BIND9 Authoritative DNS",
  "version": "0.1.0",
  "category": "extension",
  "description": "Authoritative-only BIND9 DNS.",
  "author": "Axonwall Core",
  "defaultEnabled": false,
  "dependencies": [],
  "provides": ["dns-authority"],
  "conflicts": ["freeipa"],
  "systemdUnits": ["bind9"],
  "privileges": ["services.dns"],
  "packages": {"debian": ["bind9"], "alpine": ["bind"], "arch": ["bind"]},
  "cliBinaries": ["named"]
}`
	def, err := parsePluginManifest([]byte(body), "test/plugin.json", nil)
	if err != nil {
		t.Fatalf("parsePluginManifest: %v", err)
	}
	if len(def.Provides) != 1 || def.Provides[0] != "dns-authority" {
		t.Fatalf("Provides = %v, want [dns-authority]", def.Provides)
	}
	if len(def.Conflicts) != 1 || def.Conflicts[0] != "freeipa" {
		t.Fatalf("Conflicts = %v, want [freeipa]", def.Conflicts)
	}
}

func TestParsePluginManifestCapabilityNegativeControls(t *testing.T) {
	cases := []struct {
		name    string
		fields  string
		wantErr string
	}{
		{"malformed provides", `"provides": ["DNS Authority!"],`, "must match"},
		{"duplicate provides", `"provides": ["mail", "mail"],`, "unique"},
		{"self conflict", `"conflicts": ["example-plugin"],`, "own id"},
		{"duplicate conflicts", `"conflicts": ["freeipa", "freeipa"],`, "unique"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `{
  "id": "example-plugin",
  "name": "Example",
  "version": "0.1.0",
  "category": "extension",
  "description": "Example.",
  "author": "Axonwall Core",
  "defaultEnabled": false,
  ` + tc.fields + `
  "systemdUnits": [],
  "privileges": []
}`
			_, err := parsePluginManifest([]byte(body), "test/plugin.json", nil)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestCapabilityHoldersInDefinitions(t *testing.T) {
	byID := map[string]PluginDefinition{}
	for _, d := range GetCorePluginDefinitions() {
		byID[d.ID] = d
	}
	for _, d := range GetExtensionPluginDefinitions() {
		byID[d.ID] = d
	}
	if got := byID["directory-ldap"].Provides; len(got) != 1 || got[0] != "directory" {
		t.Fatalf("directory-ldap Provides = %v, want [directory]", got)
	}
	if got := byID["mail-gateway"].Provides; len(got) != 1 || got[0] != "mail" {
		t.Fatalf("mail-gateway Provides = %v, want [mail]", got)
	}
	if got := byID["core-k3s"].Provides; len(got) != 1 || got[0] != "kubernetes" {
		t.Fatalf("core-k3s Provides = %v, want [kubernetes]", got)
	}
}
