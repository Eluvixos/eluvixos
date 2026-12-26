package engine

// BuildUkiOpenAPISpec returns the self-contained OpenAPI 3.1.0 document for Axonwall Proper (UKI).
func BuildUkiOpenAPISpec(version string) map[string]any {
	if version == "" {
		version = "0.27.0"
	}
	okResp := func(desc string) map[string]any {
		return map[string]any{"200": map[string]any{"description": desc}}
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "Axonwall UKI Standalone API",
			"version":     version,
			"description": "Dual-mode mTLS REST and Hub-tunneled API for managing the Zero-Shell Axonwall Go PID 1 dataplane, custom companion binaries, and signed kexec upgrades.",
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{"type": "http", "scheme": "bearer"},
				"mtlsAuth":   map[string]any{"type": "mutualTLS"},
			},
		},
		"security": []map[string]any{
			{"bearerAuth": []string{}},
			{"mtlsAuth": []string{}},
		},
		"paths": map[string]any{
			"/openapi.json":            map[string]any{"get": map[string]any{"summary": "Get OpenAPI 3.1.0 specification", "responses": okResp("OpenAPI JSON")}},
			"/api/v1/status":           map[string]any{"get": map[string]any{"summary": "Get node identity, dataplane, HA, harvester, and companion status", "responses": okResp("Status snapshot")}},
			"/api/v1/manifest":         map[string]any{"get": map[string]any{"summary": "Get embedded /etc/axonwall/uki-manifest.json", "responses": okResp("UKI manifest")}},
			"/api/v1/config":           map[string]any{"get": map[string]any{"summary": "Read active declarative UkiDesiredConfig", "responses": okResp("Active config")}, "put": map[string]any{"summary": "Compile and apply declarative UkiDesiredConfig with optional deadman rollback", "responses": okResp("Apply result")}},
			"/api/v1/config/compile":   map[string]any{"post": map[string]any{"summary": "Dry-run validate and compile UkiDesiredConfig to nftables", "responses": okResp("Compiled nftScript")}},
			"/api/v1/config/confirm":   map[string]any{"post": map[string]any{"summary": "Confirm pending configuration and cancel deadman rollback timer", "responses": okResp("Confirmed")}},
			"/api/v1/config/rollback":  map[string]any{"post": map[string]any{"summary": "Roll back nftables to last-known-good ruleset", "responses": okResp("Rolled back")}},
			"/api/v1/nftables":         map[string]any{"get": map[string]any{"summary": "Get active nftables script and confirmation state", "responses": okResp("Active nftables")}, "put": map[string]any{"summary": "Apply raw nftables script via native netlink", "responses": okResp("Applied")}},
			"/api/v1/firewall/block":   map[string]any{"post": map[string]any{"summary": "Insert a TTL-bounded IP/CIDR/MAC block", "responses": okResp("Blocked")}},
			"/api/v1/firewall/unblock": map[string]any{"post": map[string]any{"summary": "Remove an IP/CIDR/MAC block", "responses": okResp("Unblocked")}},
			"/api/v1/interfaces":       map[string]any{"put": map[string]any{"summary": "Reconcile network interfaces via netlink", "responses": okResp("Interfaces applied")}},
			"/api/v1/routes":           map[string]any{"put": map[string]any{"summary": "Add/remove static kernel routes via netlink", "responses": okResp("Routes applied")}},
			"/api/v1/wireguard":        map[string]any{"put": map[string]any{"summary": "Configure WireGuard mesh interfaces via Generic Netlink", "responses": okResp("WireGuard configured")}},
			"/api/v1/vrrp":             map[string]any{"put": map[string]any{"summary": "Apply VRRP VIP configuration", "responses": okResp("VRRP applied")}},
			"/api/v1/ha/promote":       map[string]any{"post": map[string]any{"summary": "Promote Edge UKI HA role to active", "responses": okResp("Promoted")}},
			"/api/v1/ha/demote":        map[string]any{"post": map[string]any{"summary": "Demote Edge UKI HA role to standby", "responses": okResp("Demoted")}},
			"/api/v1/companions":       map[string]any{"get": map[string]any{"summary": "List embedded custom companion binaries and live state", "responses": okResp("Companion list")}, "post": map[string]any{"summary": "Enable or disable embedded companion daemons", "responses": okResp("Companions reconciled")}},
			"/api/v1/harvester":        map[string]any{"get": map[string]any{"summary": "Get opt-in threat harvester status", "responses": okResp("Harvester status")}, "put": map[string]any{"summary": "Configure opt-in threat harvester sensor", "responses": okResp("Harvester configured")}},
			"/api/v1/harvester/drain":  map[string]any{"post": map[string]any{"summary": "Drain buffered threat harvester events", "responses": okResp("Event batch")}},
			"/api/v1/diagnostics":      map[string]any{"get": map[string]any{"summary": "Collect kernel interface, route, nftables, and slot diagnostics", "responses": okResp("Diagnostic report")}},
			"/api/v1/repair":           map[string]any{"post": map[string]any{"summary": "Run deterministic edge self-repair", "responses": okResp("Repair diagnostics")}},
			"/api/v1/kexec":            map[string]any{"post": map[string]any{"summary": "Stage (dryRun) or execute signed kexec_file_load UKI swap", "responses": okResp("Kexec accepted")}},
			"/api/v1/slot/commit":      map[string]any{"post": map[string]any{"summary": "Commit pending A/B UKI ESP boot slot", "responses": okResp("Slot committed")}},
			"/api/v1/flows":            map[string]any{"get": map[string]any{"summary": "Harvest active conntrack flows and firewall log buffer", "responses": okResp("Flow batch")}},
			"/api/v1/vault/status":          map[string]any{"get": map[string]any{"summary": "Get raw Edge Vault capacity, per-tier usage, QoS rate, and witness state", "responses": okResp("Vault status")}},
			"/api/v1/vault/policy":          map[string]any{"get": map[string]any{"summary": "Read Edge Vault policy", "responses": okResp("Policy")}, "put": map[string]any{"summary": "Update per-node and per-tier Edge Vault quotas and retention", "responses": okResp("Updated policy")}},
			"/api/v1/vault/objects":         map[string]any{"get": map[string]any{"summary": "List Edge Vault objects", "responses": okResp("Object list")}, "put": map[string]any{"summary": "Store a single small encrypted Edge Vault object", "responses": okResp("Stored object")}, "delete": map[string]any{"summary": "Delete an Edge Vault object and reclaim its extent", "responses": okResp("Deleted")}},
			"/api/v1/vault/objects/chunk":   map[string]any{"get": map[string]any{"summary": "Read a base64-encoded range chunk of an Edge Vault object", "responses": okResp("Chunk")}},
			"/api/v1/vault/upload/init":     map[string]any{"post": map[string]any{"summary": "Initialize a chunked streaming Edge Vault upload", "responses": okResp("Upload session")}},
			"/api/v1/vault/upload/chunk":    map[string]any{"put": map[string]any{"summary": "Write a sequential chunk via the idle-I/O QoS worker", "responses": okResp("Chunk written")}},
			"/api/v1/vault/upload/complete": map[string]any{"post": map[string]any{"summary": "Verify SHA-256/Ed25519 and atomically commit upload", "responses": okResp("Committed object")}},
			"/api/v1/vault/upload/abort":    map[string]any{"post": map[string]any{"summary": "Abort an in-flight upload and release reserved extent", "responses": okResp("Aborted")}},
			"/api/v1/vault/prune":           map[string]any{"post": map[string]any{"summary": "Run retention and quota pruning now", "responses": okResp("Prune result")}},
			"/api/v1/vault/witness":         map[string]any{"get": map[string]any{"summary": "Read Tier 5 HA witness lease", "responses": okResp("Witness record")}, "post": map[string]any{"summary": "Atomic compare-and-swap Tier 5 HA witness lease update", "responses": okResp("Updated witness")}},
		},
	}
}
