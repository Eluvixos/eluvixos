//go:generate go run ../cmd/generate-plugin-manifests -manifests ../../../plugins/plugins -ref 551bb212378483014d9045fc1302bb16967a7272 -out plugin_manifests_generated.go

// Plugin manifest reader (Batch 0, wired in Batch 1).
//
// This file builds PluginDefinition values from plugin.json
// manifest files — the catalog format the TS PluginManifestSchema
// defines (packages/eluvixos_lib/src/schemas/index.ts) — instead
// of the compiled-in literals in plugins.go.
//
// Wiring (Batch 1 completion): the daemon binary ships without a
// repo checkout, so it cannot read the submodule at runtime. The
// moved plugins are therefore carried as embedded copies of
// their plugin.json in plugin_manifests_generated.go (produced by
// the go:generate step above, which loads them through
// LoadPluginManifests), and officialPluginManifestDefinitions()
// parses them here at startup with parsePluginManifest — the same
// validation ReadPluginManifest applies to files on disk.
// GetExtensionPluginDefinitions appends those to the remaining
// literals, and listExtensionPluginDefinitions stays the seam
// tests override. Regenerate after advancing the submodule pin
// (and update the -ref in the directive above to the new pin).
//
// Multi-source contract (custom plugin repos design §8.3, §4):
// LoadPluginManifests takes an ORDERED list of manifest roots —
// official first, then custom repos in registration order — and
// returns the merged, conflict-resolved set. Official wins by
// default; a later custom root wins only for ids it lists in
// Overrides (explicit override, design §4); among customs the
// first-registered wins. Core ids (core-*) from a non-official
// root are rejected outright. Losers are never silently dropped:
// they are returned in PluginManifestSet.Shadowed with the winning
// repo named. Every returned definition carries its Source
// provenance.
//
// Fail-closed sha256 validation: a binaries[] entry with a missing
// pin or a SHA256_TODO_* marker fails validation — the same rule
// install time enforces (validateBundledBinaryEntries, the
// host-independent half of PluginManager.validateBundledBinaries).
// Nothing unverified is ever returned as a usable definition.
package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	OfficialMonorepoSourceRepo       = "Eluvixos/eluvixos"
	LegacyOfficialMonorepoSourceRepo = "axonwall/axonwall"
	OfficialPluginsSourceRepo        = "Eluvixos/plugins"
	LegacyOfficialPluginsSourceRepo  = "axonwall/plugins"
)

// IsAllowlistedOfficialPluginRepo reports whether repo is one of the
// dual-allowlisted official EluvixOS or legacy Axonwall plugin source
// repositories (matched case-insensitively on the GitHub owner/repo slug).
func IsAllowlistedOfficialPluginRepo(repo string) bool {
	switch strings.ToLower(repo) {
	case "eluvixos/eluvixos", "eluvixos/plugins", "axonwall/axonwall", "axonwall/plugins":
		return true
	default:
		return false
	}
}

func validatePluginSource(pluginID string, src *PluginSource) error {
	if src == nil || !src.Official || IsAllowlistedOfficialPluginRepo(src.Repo) {
		return nil
	}
	if !sha256HexPattern.MatchString(src.CatalogSHA256) || src.SignatureAlgorithm == "" || src.SigningKeyFingerprint == "" {
		return fmt.Errorf(
			"plugin %q: official:true from a non-allowlisted repo %q requires verification.catalogSha256, verification.signatureAlgorithm and verification.signingKeyFingerprint",
			pluginID,
			src.Repo,
		)
	}
	return nil
}

// pluginManifestSource is the source block of a plugin.json, in the
// TS PluginSourceSchema shape: the catalog-verification fields nest
// under "verification", unlike the flat Go PluginSource. Converted
// to PluginSource by toPluginSource.
type pluginManifestSource struct {
	Repo         string `json:"repo"`
	URL          string `json:"url,omitempty"`
	Ref          string `json:"ref,omitempty"`
	Official     bool   `json:"official"`
	Verification *struct {
		CatalogSHA256         string `json:"catalogSha256,omitempty"`
		SignatureAlgorithm    string `json:"signatureAlgorithm,omitempty"`
		SigningKeyFingerprint string `json:"signingKeyFingerprint,omitempty"`
	} `json:"verification,omitempty"`
}

func (s *pluginManifestSource) toPluginSource() *PluginSource {
	if s == nil {
		return nil
	}
	out := &PluginSource{
		Repo:     s.Repo,
		URL:      s.URL,
		Ref:      s.Ref,
		Official: s.Official,
	}
	if s.Verification != nil {
		out.CatalogSHA256 = s.Verification.CatalogSHA256
		out.SignatureAlgorithm = s.Verification.SignatureAlgorithm
		out.SigningKeyFingerprint = s.Verification.SigningKeyFingerprint
	}
	return out
}

// pluginManifest is one plugin.json file, in the TS
// PluginManifestSchema shape. plugin.json uses "packages" (not the
// Go DebianPackages/AlpinePackages/ArchPackages fields) and
// "cliBinaries" (not RequiredBinaries); the reader maps both.
//
// nftHooks and menuEntry are TS-side only (the nft compiler and the
// console); the Go PluginDefinition carries neither, so the reader
// accepts and ignores them rather than rejecting a valid catalog
// entry for having them. Anything else unknown is rejected
// (DisallowUnknownFields in ReadPluginManifest), so a typo'd field
// fails loudly instead of being silently dropped.
type pluginManifest struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Version         string          `json:"version"`
	Category        string          `json:"category"`
	Description     string          `json:"description"`
	Author          string          `json:"author"`
	DefaultEnabled  bool            `json:"defaultEnabled"`
	Dependencies    []string        `json:"dependencies"`
	Provides        []string        `json:"provides"`
	Conflicts       []string        `json:"conflicts"`
	SystemdUnits    []string        `json:"systemdUnits"`
	Privileges      []string        `json:"privileges"`
	LdapIntegration *PluginLDAPSpec `json:"ldapIntegration"`
	Packages        *struct {
		Debian []string `json:"debian"`
		Alpine []string `json:"alpine"`
		Arch   []string `json:"arch"`
	} `json:"packages"`
	CliBinaries []string              `json:"cliBinaries"`
	Binaries    []PluginBundledBinary `json:"binaries"`
	BinDirs     []string              `json:"binDirs"`
	Env         map[string]string     `json:"env"`
	Source      *pluginManifestSource `json:"source"`
	EdgeUki     *PluginEdgeUkiSpec    `json:"edgeUki"`
	NFTHooks    json.RawMessage       `json:"nftHooks"`
	MenuEntry   json.RawMessage       `json:"menuEntry"`
}

// ReadPluginManifest reads one plugin.json file and builds the
// PluginDefinition it declares, failing closed on any validation
// problem. source, when non-nil with a non-empty Repo, is
// authoritative provenance for the file (the root it was read
// from); otherwise the manifest's own source block is kept, if it
// declares one.
//
// Validation is the same fail-closed shape validation install time
// enforces: id/name/version present and well-formed, category one
// of the schema values, every binaries[] entry carrying a real
// 64-hex sha256 pin (a missing pin or a SHA256_TODO_* marker is
// rejected, never verified), BinDirs relative with no "..", env
// keys valid, LDAP groups sane. It does NOT check the host (a
// distroPackage entry is valid catalog data on any host; only
// installing it is host-bound) and it does NOT verify signatures
// or catalog pins — trust (design §5) is decided by the caller
// that registered the root.
func ReadPluginManifest(path string, source *PluginSource) (PluginDefinition, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PluginDefinition{}, fmt.Errorf("read plugin manifest %s: %w", path, err)
	}
	return parsePluginManifest(data, path, source)
}

// parsePluginManifest is ReadPluginManifest's validation core over
// bytes already in memory: the generated manifest file
// (plugin_manifests_generated.go) embeds the canonical plugin.json
// of each moved plugin and parses it here at startup, so the
// embedded copy goes through exactly the same fail-closed
// validation as a file on disk.
func parsePluginManifest(data []byte, path string, source *PluginSource) (PluginDefinition, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m pluginManifest
	if err := dec.Decode(&m); err != nil {
		return PluginDefinition{}, fmt.Errorf("parse plugin manifest %s: %w", path, err)
	}
	if !pluginIDPattern.MatchString(m.ID) {
		return PluginDefinition{}, fmt.Errorf("plugin manifest %s: invalid plugin id %q: must match ^[a-z0-9-]+$", path, m.ID)
	}
	if m.Name == "" {
		return PluginDefinition{}, fmt.Errorf("plugin manifest %s: plugin %q: name must not be empty", path, m.ID)
	}
	if m.Version == "" {
		return PluginDefinition{}, fmt.Errorf("plugin manifest %s: plugin %q: version must not be empty", path, m.ID)
	}
	category := m.Category
	if category == "" {
		category = "extension"
	}
	if category != "extension" && category != "core_role" {
		return PluginDefinition{}, fmt.Errorf("plugin manifest %s: plugin %q: unknown category %q (want extension or core_role)", path, m.ID, category)
	}
	def := PluginDefinition{
		ID:               m.ID,
		Name:             m.Name,
		Version:          m.Version,
		Category:         category,
		Description:      m.Description,
		Author:           m.Author,
		DefaultEnabled:   m.DefaultEnabled,
		Dependencies:     m.Dependencies,
		Provides:         m.Provides,
		Conflicts:        m.Conflicts,
		SystemdUnits:     m.SystemdUnits,
		Privileges:       m.Privileges,
		Binaries:         m.Binaries,
		BinDirs:          m.BinDirs,
		Env:              m.Env,
		LdapIntegration:  m.LdapIntegration,
		RequiredBinaries: m.CliBinaries,
		EdgeUki:          m.EdgeUki,
	}
	if m.Packages != nil {
		def.DebianPackages = m.Packages.Debian
		def.AlpinePackages = m.Packages.Alpine
		def.ArchPackages = m.Packages.Arch
	}
	if err := validateManifestDefinition(def); err != nil {
		return PluginDefinition{}, fmt.Errorf("plugin manifest %s: %w", path, err)
	}
	// The root is authoritative provenance: a manifest read out of
	// a repo is from that repo, whatever its own source block
	// says. A standalone read (nil/anonymous source) keeps the
	// manifest's declared source, if any.
	if source != nil && source.Repo != "" {
		src := *source
		def.Source = &src
	} else if m.Source != nil {
		def.Source = m.Source.toPluginSource()
	}
	if err := validatePluginSource(def.ID, def.Source); err != nil {
		return PluginDefinition{}, fmt.Errorf("plugin manifest %s: %w", path, err)
	}
	return def, nil
}

// validateManifestDefinition is the reader's shape gate on a
// converted definition: the shared fail-closed binaries/binDirs/
// env validation plus the manifest-side LDAP rules (mirroring the
// TS PluginLdapIntegrationSpecSchema: a named service account and
// groups with a positive gidNumber in the 1000-65535 range).
func validateManifestDefinition(def PluginDefinition) error {
	if err := validateBundledBinaryEntries(def); err != nil {
		return err
	}
	// Capability fields (slice 1.2): same shape rules as the TS schema
	// and the plugins catalog contract -- ^[a-z0-9-]+$ entries, unique,
	// and a plugin must not conflict with itself. Conflicts entries
	// need not resolve in this catalog (the conflicting plugin may
	// live in another repo).
	for _, field := range []struct {
		name   string
		values []string
	}{{"provides", def.Provides}, {"conflicts", def.Conflicts}} {
		seen := make(map[string]bool, len(field.values))
		for _, v := range field.values {
			if !pluginIDPattern.MatchString(v) {
				return fmt.Errorf("plugin %q: %s entry %q must match ^[a-z0-9-]+$", def.ID, field.name, v)
			}
			if seen[v] {
				return fmt.Errorf("plugin %q: %s entries must be unique", def.ID, field.name)
			}
			seen[v] = true
		}
	}
	for _, c := range def.Conflicts {
		if c == def.ID {
			return fmt.Errorf("plugin %q: conflicts must not include the plugin's own id", def.ID)
		}
	}
	if err := validateEdgeUkiSpec(def.ID, def.EdgeUki); err != nil {
		return err
	}
	if def.LdapIntegration != nil {
		if def.LdapIntegration.ServiceAccountCN == "" {
			return fmt.Errorf("plugin %q: ldapIntegration.serviceAccountCn must not be empty", def.ID)
		}
		for _, g := range def.LdapIntegration.Groups {
			if g.CN == "" {
				return fmt.Errorf("plugin %q: ldapIntegration group with empty cn", def.ID)
			}
			if g.GIDNumber < 1000 || g.GIDNumber > 65535 {
				return fmt.Errorf("plugin %q: ldapIntegration group %q: gidNumber %d out of range (want 1000-65535)", def.ID, g.CN, g.GIDNumber)
			}
		}
	}
	return nil
}

// PluginManifestRoot is one manifest source: a directory tree of
// plugin.json files plus the provenance every definition read from
// it carries. Roots are ordered: the official repo first, then
// custom repos in registration order. Dir holds one subdirectory
// per plugin (each with its own plugin.json); a root that IS a
// single plugin directory (a plugin.json at its top level) also
// loads. Overrides lists the plugin ids this root may take over
// from the official repo (design §4: explicit override only, named
// at registration and confirmed by the operator — the reader
// enforces the list; the confirmation itself lives in the console
// flow that builds the root).
type PluginManifestRoot struct {
	Dir string
	// Source is the provenance stamped onto every definition read
	// from this root. Repo is required: a root without a named
	// repo cannot win a conflict and cannot override anything.
	Source PluginSource
	// Overrides is the explicit-override list for this root.
	Overrides []string
}

func (r PluginManifestRoot) overrides(id string) bool {
	for _, o := range r.Overrides {
		if o == id {
			return true
		}
	}
	return false
}

// ShadowedPluginDefinition is a definition that lost a conflict:
// the merged set uses another source's definition for the same id
// instead. It is returned, never silently dropped, so the console
// can show "provided by <repo>, shadowed by <winner>".
type ShadowedPluginDefinition struct {
	Definition PluginDefinition
	// ShadowedBy names the winning definition's repo.
	ShadowedBy string
	// Reason names the rule that shadowed it: "official wins",
	// "first-registered wins", or "overridden by <repo>".
	Reason string
}

// PluginManifestSet is the merged, conflict-resolved result of
// LoadPluginManifests: the definitions to use, plus every
// definition a conflict set aside.
type PluginManifestSet struct {
	Definitions []PluginDefinition
	Shadowed    []ShadowedPluginDefinition
}

// Find returns the winning definition for id, or false.
func (s *PluginManifestSet) Find(id string) (PluginDefinition, bool) {
	for _, d := range s.Definitions {
		if d.ID == id {
			return d, true
		}
	}
	return PluginDefinition{}, false
}

// sourceRepo names the repo a definition came from, for conflict
// reporting; "" when the definition carries no provenance.
func (d PluginDefinition) sourceRepo() string {
	if d.Source == nil {
		return ""
	}
	return d.Source.Repo
}

// LoadPluginManifests loads every plugin.json under each root, in
// root order, and returns the merged, conflict-resolved set
// (design §4):
//
//   - First source wins for an id. The official root is first, so
//     an official definition wins over a custom one with the same
//     id; among customs the first-registered wins. The loser is
//     kept in Set.Shadowed, never silently dropped.
//   - Explicit override: a non-official root that lists an id in
//     its Overrides takes over from an official winner; the
//     displaced official definition becomes shadowed with reason
//     "overridden by <repo>". Overrides never apply between two
//     custom roots, and never against a non-official winner.
//   - Core ids (core-*) from a non-official root are rejected
//     outright (the whole load fails) — a registration containing
//     one must not exist, so shadowing it would hide the problem.
//   - A duplicate id inside one root is a catalog error and fails
//     the load, as does any unreadable or invalid manifest.
//
// Definitions come back in first-seen order (root order, then
// plugin.json path order within a root), so the result is
// deterministic for a given set of roots.
func LoadPluginManifests(roots []PluginManifestRoot) (*PluginManifestSet, error) {
	set := &PluginManifestSet{}
	// winner tracks, per id, the index of the current winner in
	// set.Definitions, whether it is official, and its repo.
	type winner struct {
		index    int
		official bool
		repo     string
	}
	winners := make(map[string]winner)
	for _, root := range roots {
		if root.Dir == "" {
			return nil, fmt.Errorf("plugin manifest root: dir must not be empty")
		}
		if root.Source.Repo == "" {
			return nil, fmt.Errorf("plugin manifest root %q: source.repo must not be empty", root.Dir)
		}
		paths, err := findPluginManifestFiles(root.Dir)
		if err != nil {
			return nil, err
		}
		seenInRoot := make(map[string]string)
		for _, p := range paths {
			def, err := ReadPluginManifest(p, &root.Source)
			if err != nil {
				return nil, err
			}
			if prev, dup := seenInRoot[def.ID]; dup {
				return nil, fmt.Errorf("plugin manifest root %q: duplicate plugin id %q (in %s and %s)", root.Source.Repo, def.ID, prev, p)
			}
			seenInRoot[def.ID] = p
			// Core ids are never overridable and never
			// claimable by a custom repo (design §4).
			if strings.HasPrefix(def.ID, "core-") && !root.Source.Official {
				return nil, fmt.Errorf("plugin manifest root %q: plugin id %q is a core id and cannot be provided by a non-official repo", root.Source.Repo, def.ID)
			}
			if w, ok := winners[def.ID]; ok {
				// Explicit override: this (non-official)
				// root lists the id in Overrides and the
				// current winner is official — the custom
				// definition takes over and the official
				// one is shadowed.
				if w.official && !root.Source.Official && root.overrides(def.ID) {
					loser := set.Definitions[w.index]
					set.Shadowed = append(set.Shadowed, ShadowedPluginDefinition{
						Definition: loser,
						ShadowedBy: def.sourceRepo(),
						Reason:     "overridden by " + def.sourceRepo(),
					})
					set.Definitions[w.index] = def
					winners[def.ID] = winner{index: w.index, official: root.Source.Official, repo: def.sourceRepo()}
					continue
				}
				reason := "first-registered wins"
				if w.official {
					reason = "official wins"
				}
				set.Shadowed = append(set.Shadowed, ShadowedPluginDefinition{
					Definition: def,
					ShadowedBy: w.repo,
					Reason:     reason,
				})
				continue
			}
			winners[def.ID] = winner{index: len(set.Definitions), official: root.Source.Official, repo: def.sourceRepo()}
			set.Definitions = append(set.Definitions, def)
		}
	}
	return set, nil
}

// findPluginManifestFiles returns every plugin.json under dir (a
// root that is itself one plugin directory contributes its own
// plugin.json), sorted so loads are deterministic.
func findPluginManifestFiles(dir string) ([]string, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == "plugin.json" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan plugin manifest root %s: %w", dir, err)
	}
	sort.Strings(paths)
	return paths, nil
}
