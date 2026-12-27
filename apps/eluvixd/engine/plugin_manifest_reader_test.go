package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A real 64-hex sha256 (the empty-string digest) used as the valid
// pin in reader-test manifests.
const testManifestSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

const testOfficialSource = OfficialPluginsSourceRepo
const testCustomSource = "example/custom-plugins"

// testValidManifest is a definition-only plugin.json modeled on the
// reverse-proxy-waf TS manifest: no bundled binaries, one distro
// package per OS, one required binary. menuEntry is included on
// purpose: it is TS-side only and the reader must accept (and
// ignore) it, not reject the manifest for having it.
const testValidManifest = `{
  "id": "reverse-proxy-waf",
  "name": "Nginx Reverse Proxy & WAF",
  "version": "1.0.0",
  "category": "extension",
  "description": "High-performance Nginx reverse proxy with ModSecurity/NAXSI-style WAF and TLS termination.",
  "author": "Axonwall Core",
  "defaultEnabled": false,
  "systemdUnits": ["nginx"],
  "privileges": ["services.waf", "firewall.rules"],
  "packages": {"debian": ["nginx"], "alpine": ["nginx"], "arch": ["nginx"]},
  "cliBinaries": ["nginx"],
  "menuEntry": {"title": "Reverse Proxy & WAF", "path": "/services/reverse-proxy-waf", "icon": "ShieldCheck"}
}`

const testManifestWithBinary = `{
  "id": "cli-workstation",
  "name": "Modern Operator Shell & Editor",
  "version": "1.2.0",
  "category": "extension",
  "description": "Operator shell environment.",
  "author": "Axonwall Core",
  "defaultEnabled": false,
  "packages": {"debian": ["zsh"], "alpine": ["zsh"], "arch": ["zsh"]},
  "cliBinaries": ["zsh", "nvim"],
  "binaries": [
    {
      "kind": "archive",
      "name": "nvim",
      "sha256": "` + testManifestSHA256 + `",
      "url": "https://example.invalid/nvim-linux-x86_64.tar.gz",
      "format": "tar.gz",
      "extract": "tree",
      "stripComponents": 1,
      "oses": ["debian"]
    }
  ],
  "binDirs": ["bin"],
  "env": {"EDITOR": "nvim"}
}`

func writeTestPluginManifest(t *testing.T, root, subdir, body string) string {
	t.Helper()
	dir := filepath.Join(root, subdir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	path := filepath.Join(dir, "plugin.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func testManifestWithID(id, version string) string {
	return `{
  "id": "` + id + `",
  "name": "Test Plugin ` + id + `",
  "version": "` + version + `",
  "category": "extension",
  "description": "A test plugin.",
  "author": "Axonwall Core",
  "defaultEnabled": false,
  "packages": {"debian": ["curl"], "alpine": ["curl"], "arch": ["curl"]},
  "cliBinaries": ["curl"]
}`
}

func officialRoot(t *testing.T) (string, PluginManifestRoot) {
	t.Helper()
	dir := t.TempDir()
	return dir, PluginManifestRoot{
		Dir:    dir,
		Source: PluginSource{Repo: testOfficialSource, URL: "https://github.com/Eluvixos/plugins", Ref: "0123456789abcdef0123456789abcdef01234567", Official: true},
	}
}

func customRoot(t *testing.T, repo string) (string, PluginManifestRoot) {
	t.Helper()
	dir := t.TempDir()
	return dir, PluginManifestRoot{
		Dir:    dir,
		Source: PluginSource{Repo: repo, URL: "https://example.invalid/" + repo, Ref: "89abcdef0123456789abcdef0123456789abcdef", Official: false},
	}
}

func TestReadPluginManifestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := writeTestPluginManifest(t, dir, "reverse-proxy-waf", testValidManifest)
	def, err := ReadPluginManifest(path, &PluginSource{Repo: testOfficialSource, Official: true})
	if err != nil {
		t.Fatalf("ReadPluginManifest: %v", err)
	}
	if def.ID != "reverse-proxy-waf" || def.Name != "Nginx Reverse Proxy & WAF" || def.Version != "1.0.0" {
		t.Fatalf("identity mismatch: %+v", def)
	}
	if def.Category != "extension" || def.DefaultEnabled {
		t.Fatalf("category/defaultEnabled mismatch: category=%q defaultEnabled=%v", def.Category, def.DefaultEnabled)
	}
	if len(def.SystemdUnits) != 1 || def.SystemdUnits[0] != "nginx" {
		t.Fatalf("systemdUnits mismatch: %v", def.SystemdUnits)
	}
	if len(def.Privileges) != 2 || def.Privileges[0] != "services.waf" {
		t.Fatalf("privileges mismatch: %v", def.Privileges)
	}
	for _, pkgs := range [][]string{def.DebianPackages, def.AlpinePackages, def.ArchPackages} {
		if len(pkgs) != 1 || pkgs[0] != "nginx" {
			t.Fatalf("packages mismatch: debian=%v alpine=%v arch=%v", def.DebianPackages, def.AlpinePackages, def.ArchPackages)
		}
	}
	if len(def.RequiredBinaries) != 1 || def.RequiredBinaries[0] != "nginx" {
		t.Fatalf("requiredBinaries mismatch: %v", def.RequiredBinaries)
	}
	if def.Source == nil || def.Source.Repo != testOfficialSource || !def.Source.Official {
		t.Fatalf("source provenance mismatch: %+v", def.Source)
	}
}

func TestReadPluginManifestWithBinary(t *testing.T) {
	dir := t.TempDir()
	path := writeTestPluginManifest(t, dir, "cli-workstation", testManifestWithBinary)
	def, err := ReadPluginManifest(path, &PluginSource{Repo: testOfficialSource, Official: true})
	if err != nil {
		t.Fatalf("ReadPluginManifest: %v", err)
	}
	if len(def.Binaries) != 1 {
		t.Fatalf("binaries mismatch: %+v", def.Binaries)
	}
	b := def.Binaries[0]
	if b.Kind != "archive" || b.Name != "nvim" || b.SHA256 != testManifestSHA256 {
		t.Fatalf("bundled binary mismatch: %+v", b)
	}
	if b.Extract != "tree" || b.StripComponents != 1 || len(b.OSes) != 1 || b.OSes[0] != "debian" {
		t.Fatalf("bundled binary extraction mismatch: %+v", b)
	}
	if len(def.BinDirs) != 1 || def.BinDirs[0] != "bin" {
		t.Fatalf("binDirs mismatch: %v", def.BinDirs)
	}
	if def.Env["EDITOR"] != "nvim" {
		t.Fatalf("env mismatch: %v", def.Env)
	}
}

func TestReadPluginManifestKeepsDeclaredSource(t *testing.T) {
	dir := t.TempDir()
	manifest := `{
  "id": "reverse-proxy-waf",
  "name": "Nginx Reverse Proxy & WAF",
  "version": "1.0.0",
  "category": "extension",
  "description": "High-performance Nginx reverse proxy.",
  "author": "Axonwall Core",
  "source": {
    "repo": "axonwall/plugins",
    "url": "https://github.com/Eluvixos/plugins",
    "ref": "0123456789abcdef0123456789abcdef01234567",
    "official": true,
    "verification": {"catalogSha256": "` + testManifestSHA256 + `"}
  }
}`
	path := writeTestPluginManifest(t, dir, "reverse-proxy-waf", manifest)
	// Standalone read: no root source, so the manifest's own
	// source block (including the nested verification fields) is
	// kept.
	def, err := ReadPluginManifest(path, nil)
	if err != nil {
		t.Fatalf("ReadPluginManifest: %v", err)
	}
	if def.Source == nil || def.Source.Repo != "axonwall/plugins" || !def.Source.Official {
		t.Fatalf("declared source mismatch: %+v", def.Source)
	}
	if def.Source.CatalogSHA256 != testManifestSHA256 {
		t.Fatalf("catalogSha256 mismatch: %q", def.Source.CatalogSHA256)
	}
	// Dual-allowlist: canonical Eluvixos/plugins (and case variants) also pass without full verification fields.
	eluvixosManifest := strings.Replace(manifest, `"repo": "axonwall/plugins"`, `"repo": "Eluvixos/plugins"`, 1)
	eluvixosPath := writeTestPluginManifest(t, dir, "eluvixos-waf", eluvixosManifest)
	eluvixosDef, err := ReadPluginManifest(eluvixosPath, nil)
	if err != nil {
		t.Fatalf("ReadPluginManifest(Eluvixos/plugins): %v", err)
	}
	if eluvixosDef.Source == nil || eluvixosDef.Source.Repo != "Eluvixos/plugins" || !eluvixosDef.Source.Official {
		t.Fatalf("Eluvixos/plugins declared source mismatch: %+v", eluvixosDef.Source)
	}

	// Non-allowlisted official:true without full verification fields fails closed (Hunt #2 S5-10 parity).
	spoofedManifest := strings.Replace(manifest, `"repo": "axonwall/plugins"`, `"repo": "third-party/plugins"`, 1)
	spoofedPath := writeTestPluginManifest(t, dir, "spoofed-waf", spoofedManifest)
	if _, err := ReadPluginManifest(spoofedPath, nil); err == nil {
		t.Fatal("expected official:true from non-allowlisted repo without full verification fields to fail")
	}

	// A root source is authoritative over the manifest's block.
	def, err = ReadPluginManifest(path, &PluginSource{Repo: "other/repo", Official: false})
	if err != nil {
		t.Fatalf("ReadPluginManifest with root source: %v", err)
	}
	if def.Source == nil || def.Source.Repo != "other/repo" || def.Source.Official {
		t.Fatalf("root source did not override manifest source: %+v", def.Source)
	}
}

func TestReadPluginManifestMissingSHA256(t *testing.T) {
	dir := t.TempDir()
	manifest := `{
  "id": "cli-workstation",
  "name": "Modern Operator Shell & Editor",
  "version": "1.2.0",
  "category": "extension",
  "description": "Operator shell environment.",
  "author": "Axonwall Core",
  "binaries": [
    {
      "kind": "binary",
      "name": "k3s",
      "url": "https://example.invalid/k3s"
    }
  ]
}`
	path := writeTestPluginManifest(t, dir, "cli-workstation", manifest)
	_, err := ReadPluginManifest(path, &PluginSource{Repo: testOfficialSource, Official: true})
	if err == nil {
		t.Fatal("expected an error for a binaries[] entry with no sha256 pin, got nil")
	}
	if !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("error does not name sha256: %v", err)
	}
}

func TestReadPluginManifestTODOHash(t *testing.T) {
	dir := t.TempDir()
	manifest := `{
  "id": "cli-workstation",
  "name": "Modern Operator Shell & Editor",
  "version": "1.2.0",
  "category": "extension",
  "description": "Operator shell environment.",
  "author": "Axonwall Core",
  "binaries": [
    {
      "kind": "archive",
      "name": "nvim",
      "sha256": "SHA256_TODO_nvim",
      "url": "https://example.invalid/nvim-linux-x86_64.tar.gz",
      "format": "tar.gz"
    }
  ]
}`
	path := writeTestPluginManifest(t, dir, "cli-workstation", manifest)
	_, err := ReadPluginManifest(path, &PluginSource{Repo: testOfficialSource, Official: true})
	if err == nil {
		t.Fatal("expected an error for a SHA256_TODO_* marker, got nil")
	}
	if !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("error does not name sha256: %v", err)
	}
}

func TestLoadPluginManifestsOfficialWins(t *testing.T) {
	officialDir, official := officialRoot(t)
	writeTestPluginManifest(t, officialDir, "my-plugin", testManifestWithID("my-plugin", "1.0.0"))
	customDir, custom := customRoot(t, testCustomSource)
	writeTestPluginManifest(t, customDir, "my-plugin", testManifestWithID("my-plugin", "2.0.0"))

	set, err := LoadPluginManifests([]PluginManifestRoot{official, custom})
	if err != nil {
		t.Fatalf("LoadPluginManifests: %v", err)
	}
	if len(set.Definitions) != 1 {
		t.Fatalf("definitions mismatch: got %d, want 1", len(set.Definitions))
	}
	def, ok := set.Find("my-plugin")
	if !ok {
		t.Fatal("my-plugin missing from merged set")
	}
	if def.Version != "1.0.0" {
		t.Fatalf("official did not win: version=%q", def.Version)
	}
	if def.Source == nil || !def.Source.Official || def.Source.Repo != testOfficialSource {
		t.Fatalf("winner provenance mismatch: %+v", def.Source)
	}
	if len(set.Shadowed) != 1 {
		t.Fatalf("shadowed mismatch: got %d, want 1", len(set.Shadowed))
	}
	sh := set.Shadowed[0]
	if sh.Definition.Version != "2.0.0" || sh.Definition.Source == nil || sh.Definition.Source.Repo != testCustomSource {
		t.Fatalf("shadowed definition mismatch: %+v", sh)
	}
	if sh.ShadowedBy != testOfficialSource || sh.Reason != "official wins" {
		t.Fatalf("shadowed attribution mismatch: shadowedBy=%q reason=%q", sh.ShadowedBy, sh.Reason)
	}
}

func TestLoadPluginManifestsFirstCustomWins(t *testing.T) {
	_, first := customRoot(t, "example/first-plugins")
	writeTestPluginManifest(t, first.Dir, "my-plugin", testManifestWithID("my-plugin", "1.0.0"))
	_, second := customRoot(t, "example/second-plugins")
	writeTestPluginManifest(t, second.Dir, "my-plugin", testManifestWithID("my-plugin", "2.0.0"))

	set, err := LoadPluginManifests([]PluginManifestRoot{first, second})
	if err != nil {
		t.Fatalf("LoadPluginManifests: %v", err)
	}
	def, ok := set.Find("my-plugin")
	if !ok || def.Version != "1.0.0" {
		t.Fatalf("first-registered custom did not win: %+v", def)
	}
	if len(set.Shadowed) != 1 || set.Shadowed[0].Reason != "first-registered wins" {
		t.Fatalf("shadowed mismatch: %+v", set.Shadowed)
	}
	if set.Shadowed[0].ShadowedBy != "example/first-plugins" {
		t.Fatalf("shadowedBy mismatch: %q", set.Shadowed[0].ShadowedBy)
	}
}

func TestLoadPluginManifestsExplicitOverride(t *testing.T) {
	officialDir, official := officialRoot(t)
	writeTestPluginManifest(t, officialDir, "my-plugin", testManifestWithID("my-plugin", "1.0.0"))
	customDir, custom := customRoot(t, testCustomSource)
	custom.Overrides = []string{"my-plugin"}
	writeTestPluginManifest(t, customDir, "my-plugin", testManifestWithID("my-plugin", "2.0.0"))

	set, err := LoadPluginManifests([]PluginManifestRoot{official, custom})
	if err != nil {
		t.Fatalf("LoadPluginManifests: %v", err)
	}
	def, ok := set.Find("my-plugin")
	if !ok || def.Version != "2.0.0" {
		t.Fatalf("explicit override did not win: %+v", def)
	}
	if def.Source == nil || def.Source.Official || def.Source.Repo != testCustomSource {
		t.Fatalf("override winner provenance mismatch: %+v", def.Source)
	}
	if len(set.Shadowed) != 1 {
		t.Fatalf("shadowed mismatch: got %d, want 1", len(set.Shadowed))
	}
	sh := set.Shadowed[0]
	if sh.Definition.Version != "1.0.0" || sh.ShadowedBy != testCustomSource {
		t.Fatalf("shadowed official mismatch: %+v", sh)
	}
	if sh.Reason != "overridden by "+testCustomSource {
		t.Fatalf("shadowed reason mismatch: %q", sh.Reason)
	}
}

func TestLoadPluginManifestsCoreIDRejected(t *testing.T) {
	customDir, custom := customRoot(t, testCustomSource)
	writeTestPluginManifest(t, customDir, "core-evil", testManifestWithID("core-evil", "1.0.0"))

	_, err := LoadPluginManifests([]PluginManifestRoot{custom})
	if err == nil {
		t.Fatal("expected an error for a core-* id from a custom root, got nil")
	}
	if !strings.Contains(err.Error(), "core-evil") {
		t.Fatalf("error does not name the core id: %v", err)
	}
}

func TestLoadPluginManifestsDuplicateIDInRoot(t *testing.T) {
	officialDir, official := officialRoot(t)
	writeTestPluginManifest(t, officialDir, "a", testManifestWithID("dup-plugin", "1.0.0"))
	writeTestPluginManifest(t, officialDir, "b", testManifestWithID("dup-plugin", "1.0.0"))

	_, err := LoadPluginManifests([]PluginManifestRoot{official})
	if err == nil {
		t.Fatal("expected an error for a duplicate id inside one root, got nil")
	}
	if !strings.Contains(err.Error(), "dup-plugin") {
		t.Fatalf("error does not name the duplicate id: %v", err)
	}
}

func TestReadPluginManifestWithEdgeUkiContribution(t *testing.T) {
	dir := t.TempDir()
	valid := `{
  "id": "pq-helper",
  "name": "PQ Helper",
  "version": "1.0.0",
  "category": "extension",
  "description": "Edge UKI companion",
  "author": "Axonwall",
  "edgeUki": {
    "description": "Bundles static pq-helper into UKI initramfs",
    "kconfig": ["CONFIG_BPF_SYSCALL=y"],
    "binaries": [{"name": "pq-helper", "destPath": "/usr/bin/pq-helper", "sha256": "` + testManifestSHA256 + `"}],
    "files": [{"destPath": "/etc/eluvixos/pq.conf", "content": "enabled=true\n", "mode": "0644"}],
    "services": [{"id": "pq-helper", "binary": "/usr/bin/pq-helper", "args": ["--run"], "restart": "on-failure", "autoStart": true}]
  }
}`
	path := writeTestPluginManifest(t, dir, "pq-helper", valid)
	def, err := ReadPluginManifest(path, &PluginSource{Repo: testOfficialSource, Official: true})
	if err != nil {
		t.Fatalf("ReadPluginManifest(edgeUki): %v", err)
	}
	if def.EdgeUki == nil || len(def.EdgeUki.Services) != 1 || def.EdgeUki.Services[0].ID != "pq-helper" {
		t.Fatalf("unexpected EdgeUki parsed: %+v", def.EdgeUki)
	}

	// Security invariants: forbid loadable modules and shell destinations.
	badShell := strings.Replace(valid, `"/usr/bin/pq-helper"`, `"/usr/bin/sh"`, 1)
	badPath := writeTestPluginManifest(t, dir, "bad-shell", badShell)
	if _, err := ReadPluginManifest(badPath, &PluginSource{Repo: testOfficialSource, Official: true}); err == nil {
		t.Fatal("expected shell binary destPath to fail validation")
	}

	badKconfig := strings.Replace(valid, `"CONFIG_BPF_SYSCALL=y"`, `"CONFIG_MODULES=y"`, 1)
	badKcfgPath := writeTestPluginManifest(t, dir, "bad-kcfg", badKconfig)
	if _, err := ReadPluginManifest(badKcfgPath, &PluginSource{Repo: testOfficialSource, Official: true}); err == nil {
		t.Fatal("expected CONFIG_MODULES=y in edgeUki.kconfig to fail validation")
	}
}
