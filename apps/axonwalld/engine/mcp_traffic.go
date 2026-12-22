package engine

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// unboundMcpSinkholePath and unboundControlBinary are vars (not
	// consts) so tests can redirect the sinkhole config and reload
	// command; the production values are unchanged.
	unboundControlBinary = "unbound-control"
)

var unboundMcpSinkholePath = "/etc/unbound/unbound.conf.d/mcp-sinkhole.conf"

// mcpStateFilePath is a var (not a const) so tests can redirect persisted
// lease state into a temp dir; the production value is unchanged.
var mcpStateFilePath = "/var/lib/axonwall/mcp-tactical-state.json"

var safeIfaceRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$`)

func isSafeIfaceName(dev string) bool {
	return safeIfaceRegex.MatchString(dev) && !strings.Contains(dev, "..")
}

// McpAuditMeta holds the AI agent justification and threat provenance for an action.
type McpAuditMeta struct {
	Reason           string  `json:"reason"`
	IncidentID       string  `json:"incidentId,omitempty"`
	MitreTechniqueID string  `json:"mitreTechniqueId,omitempty"`
	Confidence       float64 `json:"confidence,omitempty"`
}

// McpTacticalLease represents a single active, TTL-bounded kernel traffic control rule created via MCP.
type McpTacticalLease struct {
	ID               string                 `json:"id"`
	Kind             string                 `json:"kind"` // "blackhole" | "shape" | "redirect" | "dns_sinkhole"
	CreatedAt        string                 `json:"createdAt"`
	ExpiresAt        string                 `json:"expiresAt"`
	TTLSeconds       int                    `json:"ttlSeconds"`
	CreatedByKeyID   string                 `json:"createdByKeyId"`
	CreatedByKeyName string                 `json:"createdByKeyName"`
	TargetSummary    string                 `json:"targetSummary"`
	Parameters       map[string]interface{} `json:"parameters"`
	Audit            McpAuditMeta           `json:"audit"`
	// Internal kernel tracking fields
	ClassID          int    `json:"classId,omitempty"`
	FwMark           int    `json:"fwMark,omitempty"`
	NormalizedTarget string `json:"normalizedTarget,omitempty"`
	IsIPv6           bool   `json:"isIpv6,omitempty"`
}

// McpBlackholeReq is the daemon payload for tactical L3/L4 blackholing.
type McpBlackholeReq struct {
	Target                string       `json:"target"`
	Mode                  string       `json:"mode"`      // "nft_drop" | "nft_reject" | "route_blackhole"
	Direction             string       `json:"direction"` // "both" | "inbound" | "outbound"
	Protocol              string       `json:"protocol"`  // "any" | "tcp" | "udp" | "icmp"
	Port                  int          `json:"port,omitempty"`
	KillActiveConnections bool         `json:"killActiveConnections"`
	TTLSeconds            int          `json:"ttlSeconds"`
	CallerIP              string       `json:"callerIp,omitempty"`
	MaxIPv4PrefixLen      int          `json:"maxIpv4PrefixLen,omitempty"`
	MaxIPv6PrefixLen      int          `json:"maxIpv6PrefixLen,omitempty"`
	KeyID                 string       `json:"keyId"`
	KeyName               string       `json:"keyName"`
	Audit                 McpAuditMeta `json:"audit"`
}

// McpShapeReq is the daemon payload for tactical traffic shaping / tarpitting.
type McpShapeReq struct {
	Target            string       `json:"target"`
	Interface         string       `json:"interface"`
	Direction         string       `json:"direction"` // "both" | "egress" | "ingress"
	RateKbps          int          `json:"rateKbps"`
	CeilKbps          int          `json:"ceilKbps,omitempty"`
	LatencyMs         int          `json:"latencyMs,omitempty"`
	JitterMs          int          `json:"jitterMs,omitempty"`
	PacketLossPercent float64      `json:"packetLossPercent,omitempty"`
	DscpMark          *int         `json:"dscpMark,omitempty"`
	TTLSeconds        int          `json:"ttlSeconds"`
	CallerIP          string       `json:"callerIp,omitempty"`
	MaxIPv4PrefixLen  int          `json:"maxIpv4PrefixLen,omitempty"`
	MaxIPv6PrefixLen  int          `json:"maxIpv6PrefixLen,omitempty"`
	KeyID             string       `json:"keyId"`
	KeyName           string       `json:"keyName"`
	Audit             McpAuditMeta `json:"audit"`
}

// McpRedirectReq is the daemon payload for attacker-scoped deception DNAT or policy routing.
type McpRedirectReq struct {
	Source            string       `json:"source"`
	OriginalDstIP     string       `json:"originalDstIp,omitempty"`
	OriginalDstPort   int          `json:"originalDstPort,omitempty"`
	Protocol          string       `json:"protocol"`     // "tcp" | "udp" | "any"
	RedirectType      string       `json:"redirectType"` // "dnat_honeypot" | "policy_route"
	TargetDestination string       `json:"targetDestination"`
	MasqueradeReturn  bool         `json:"masqueradeReturn"`
	TTLSeconds        int          `json:"ttlSeconds"`
	CallerIP          string       `json:"callerIp,omitempty"`
	MaxIPv4PrefixLen  int          `json:"maxIpv4PrefixLen,omitempty"`
	MaxIPv6PrefixLen  int          `json:"maxIpv6PrefixLen,omitempty"`
	KeyID             string       `json:"keyId"`
	KeyName           string       `json:"keyName"`
	Audit             McpAuditMeta `json:"audit"`
}

// McpDnsSinkholeReq is the daemon payload for DNS sinkholing via Unbound.
type McpDnsSinkholeReq struct {
	Domain            string       `json:"domain"`
	SinkholeIP        string       `json:"sinkholeIp"`
	IncludeSubdomains bool         `json:"includeSubdomains"`
	TTLSeconds        int          `json:"ttlSeconds"`
	KeyID             string       `json:"keyId"`
	KeyName           string       `json:"keyName"`
	Audit             McpAuditMeta `json:"audit"`
}

// ConntrackFlow represents an active tracked connection in the Linux kernel.
type ConntrackFlow struct {
	Protocol string `json:"protocol"`
	State    string `json:"state,omitempty"`
	SrcIP    string `json:"srcIp"`
	DstIP    string `json:"dstIp"`
	SrcPort  int    `json:"srcPort,omitempty"`
	DstPort  int    `json:"dstPort,omitempty"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
	Assured  bool   `json:"assured"`
	Mark     string `json:"mark,omitempty"`
	ReplyDst string `json:"replyDst,omitempty"`
}

// McpTrafficManager manages the isolated `table inet axonwall_mcp` ruleset, tactical `tc` classes,
// kernel blackhole routes, Unbound DNS sinkholes, and TTL expiration janitor.
type McpTrafficManager struct {
	mu          sync.Mutex
	reconcileMu sync.Mutex
	leases      map[string]*McpTacticalLease
	stopTicker chan struct{}
	// reservedClassIDs holds tc class / policy-routing table IDs that
	// are allocated but not yet covered by a lease in m.leases: either
	// allocated and still in kernel setup, or freed by a delete whose
	// kernel cleanup has not finished yet. See allocClassIDLocked.
	reservedClassIDs map[int]struct{}
	// reconcileDirty is set when a kernel rebuild fails (M9): the
	// lease records changed but the kernel table may not match them.
	// The janitor retries the rebuild on every tick until it lands
	// instead of forgetting the failure. Guarded by mu.
	reconcileDirty bool
	// pendingCleanup holds leases whose record is already gone but
	// whose tc/ip kernel artifacts may have survived a failed delete
	// (A-M6). The janitor retries them on every tick until the
	// cleanup lands instead of forgetting the failure. Guarded by mu.
	pendingCleanup []*McpTacticalLease
}

// mcpClassIDRange is the shared pool for tc classes (shape) and
// policy-routing tables (redirect). Both namespaces draw from it so
// one allocator covers every kernel artifact keyed by ClassID.
const (
	mcpClassIDMin = 500
	mcpClassIDMax = 9000
)

// allocClassIDLocked returns the lowest ID in the pool that is neither
// held by a live lease nor reserved, and reserves it. Callers hold
// m.mu. The reservation is what makes scan-based allocation safe
// across the alloc-then-unlock-then-insert shape of Shape/Redirect:
// without it, two concurrent creations could both scan the same free
// ID before either inserted its lease. The reservation is released
// when the lease is inserted (the leases map then covers the ID), or
// after kernel cleanup when a lease is deleted, so a freed ID is
// never recycled underneath a cleanup that deletes artifacts by ID.
// A-L5: the old counter wrapped 9000 -> 500 without any in-use check,
// so a new lease could reuse a live lease's ID and reverting either
// one then deleted both leases' enforcement.
func (m *McpTrafficManager) allocClassIDLocked() (int, error) {
	used := make(map[int]struct{}, len(m.leases)+len(m.reservedClassIDs))
	for _, l := range m.leases {
		if l.ClassID != 0 {
			used[l.ClassID] = struct{}{}
		}
	}
	for id := range m.reservedClassIDs {
		used[id] = struct{}{}
	}
	for id := mcpClassIDMin; id <= mcpClassIDMax; id++ {
		if _, ok := used[id]; !ok {
			if m.reservedClassIDs == nil {
				m.reservedClassIDs = make(map[int]struct{})
			}
			m.reservedClassIDs[id] = struct{}{}
			return id, nil
		}
	}
	return 0, fmt.Errorf("no free MCP class/table ID in range %d-%d", mcpClassIDMin, mcpClassIDMax)
}

// reserveClassIDLocked marks id as reserved (no-op for 0, which means
// "no kernel artifact"). Callers hold m.mu.
func (m *McpTrafficManager) reserveClassIDLocked(id int) {
	if id == 0 {
		return
	}
	if m.reservedClassIDs == nil {
		m.reservedClassIDs = make(map[int]struct{})
	}
	m.reservedClassIDs[id] = struct{}{}
}

// releaseClassIDLocked frees a reservation. Callers hold m.mu.
func (m *McpTrafficManager) releaseClassIDLocked(id int) {
	delete(m.reservedClassIDs, id)
}

func NewMcpTrafficManager() *McpTrafficManager {
	mgr := &McpTrafficManager{
		leases:           make(map[string]*McpTacticalLease),
		reservedClassIDs: make(map[int]struct{}),
		stopTicker:       make(chan struct{}),
	}
	mgr.loadState()
	// Security audit 2026-12-14 (H-01): the table is NOT loaded at
	// daemon start when there are no active leases — with zero leases
	// ReconcileKernelState deletes the `axonwall_mcp` table instead
	// of building it (see reconcileKernelStateLocked), so the
	// startup reconcile below never leaves hook chains loaded that
	// serve no lease. A failed startup reconcile still marks the
	// manager dirty (M9) so the janitor retries it.
	if err := mgr.ReconcileKernelState(); err != nil {
		log.Printf("[MCP Traffic] Initial kernel reconciliation warning: %v", err)
		// M9: the startup rebuild failed, so the leases reloaded from
		// disk are listed as active with a stale (or empty) kernel
		// table. Mark it dirty so the janitor retries the rebuild
		// until it lands instead of waiting for a lease event.
		mgr.reconcileDirty = true
	}
	go mgr.janitorLoop()
	return mgr
}

// removeKernelTable deletes `table inet axonwall_mcp` when it exists.
// A missing table (or a host without nftables) is not an error: the
// point is that no MCP hook chain is loaded while no lease needs one.
func (m *McpTrafficManager) removeKernelTable() error {
	cmd := exec.Command("nft", "delete", "table", "inet", "axonwall_mcp")
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "No such file or directory") ||
			strings.Contains(string(out), "does not exist") {
			return nil
		}
		return fmt.Errorf("nft delete table inet axonwall_mcp failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ReconcileDirty reports whether a kernel rebuild failed and has not
// yet been retried to success (M9). The stale-enforcement state is
// surfaced to the API alongside the lease list.
func (m *McpTrafficManager) ReconcileDirty() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconcileDirty
}

func generateLeaseID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "mcp_lease_" + hex.EncodeToString(b)
}

func (m *McpTrafficManager) loadState() {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(mcpStateFilePath)
	if err != nil || len(data) == 0 {
		return
	}

	var list []*McpTacticalLease
	if err := json.Unmarshal(data, &list); err != nil {
		log.Printf("[MCP Traffic] Failed to parse %s: %v", mcpStateFilePath, err)
		return
	}

	now := time.Now().UTC()
	for _, l := range list {
		exp, err := time.Parse(time.RFC3339, l.ExpiresAt)
		if err == nil && exp.After(now) {
			m.leases[l.ID] = l
			// A-L5: no counter to restore — allocation scans the
			// live leases, so a restart can never reissue an ID
			// that a reloaded lease still holds.
		}
	}
}

func (m *McpTrafficManager) saveStateLocked() {
	list := make([]*McpTacticalLease, 0, len(m.leases))
	for _, l := range m.leases {
		list = append(list, l)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt > list[j].CreatedAt
	})

	_ = os.MkdirAll(filepath.Dir(mcpStateFilePath), 0700)
	if data, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(mcpStateFilePath, data, 0600)
	}
}

func (m *McpTrafficManager) janitorLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopTicker:
			return
		case <-ticker.C:
			m.purgeExpiredLeases()
		}
	}
}

func (m *McpTrafficManager) purgeExpiredLeases() {
	// A-M6: retry tc/ip cleanups orphaned by earlier failed deletes.
	m.retryPendingCleanups()
	m.mu.Lock()
	now := time.Now().UTC()
	expired := []*McpTacticalLease{}
	for _, l := range m.leases {
		exp, err := time.Parse(time.RFC3339, l.ExpiresAt)
		if err != nil || !exp.After(now) {
			expired = append(expired, l)
			delete(m.leases, l.ID)
			// A-L5: hold each ID reserved until its kernel cleanup
			// finishes (see allocClassIDLocked).
			m.reserveClassIDLocked(l.ClassID)
		}
	}
	if len(expired) == 0 {
		m.mu.Unlock()
		// M9: even a tick with nothing to expire retries a
		// previously failed rebuild (see retryDirtyReconcile).
		m.retryDirtyReconcile()
		return
	}
	m.saveStateLocked()
	m.mu.Unlock()

	var releaseIDs []int
	for _, l := range expired {
		log.Printf("[MCP Janitor] Expiring tactical lease %s (%s: %s)", l.ID, l.Kind, l.TargetSummary)
		// A-M6: a failed tc/ip delete used to be discarded while the
		// record was already gone. Queue the lease so the janitor
		// retries the cleanup instead of orphaning the enforcement.
		if cerr := m.cleanupKernelArtifactsForLease(l); cerr != nil {
			log.Printf("[MCP Traffic] Janitor tc/ip cleanup for expired lease %s failed (enforcement may persist): %v", l.ID, cerr)
			m.queuePendingCleanup(l)
		} else {
			releaseIDs = append(releaseIDs, l.ClassID)
		}
	}
	m.mu.Lock()
	for _, id := range releaseIDs {
		m.releaseClassIDLocked(id)
	}
	m.mu.Unlock()
	// A-M13: a failed rebuild must not pass silently — the expired leases
	// are gone from the records, but the kernel table may still enforce them.
	if err := m.ReconcileKernelState(); err != nil {
		log.Printf("[MCP Traffic] Janitor kernel reconciliation failed (kernel table may still enforce expired leases): %v", err)
		// M9: keep the failure sticky. The next tick finds no
		// expired leases left, so without a dirty flag nothing
		// would ever retry the rebuild and the expired leases
		// could stay enforced indefinitely.
		m.mu.Lock()
		m.reconcileDirty = true
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	m.reconcileDirty = false
	m.mu.Unlock()
}

// retryDirtyReconcile retries a previously failed kernel rebuild
// (M9). It runs at the end of every janitor tick, including ticks
// with nothing to expire, so a failed rebuild is retried until it
// lands instead of being forgotten after one log line.
func (m *McpTrafficManager) retryDirtyReconcile() {
	m.mu.Lock()
	dirty := m.reconcileDirty
	m.mu.Unlock()
	if !dirty {
		return
	}
	if err := m.ReconcileKernelState(); err != nil {
		log.Printf("[MCP Traffic] Retrying failed kernel reconciliation (kernel table may still be stale): %v", err)
		return
	}
	m.mu.Lock()
	m.reconcileDirty = false
	m.mu.Unlock()
	log.Printf("[MCP Traffic] Previously failed kernel reconciliation succeeded on retry")
}

// ListLeases returns all currently active tactical leases with updated remaining TTL seconds.
func (m *McpTrafficManager) ListLeases() []*McpTacticalLease {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	out := make([]*McpTacticalLease, 0, len(m.leases))
	for _, l := range m.leases {
		exp, err := time.Parse(time.RFC3339, l.ExpiresAt)
		if err != nil || !exp.After(now) {
			continue
		}
		copyLease := *l
		copyLease.TTLSeconds = int(exp.Sub(now).Seconds())
		out = append(out, &copyLease)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

// ReconcileKernelState rebuilds `table inet axonwall_mcp`, active blackhole routes, `tc` shaping filters,
// and Unbound DNS sinkhole configs from the active lease map.
func (m *McpTrafficManager) ReconcileKernelState() error {
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()
	m.mu.Lock()
	leases := m.activeLeasesLocked()
	m.mu.Unlock()
	return m.reconcileKernelStateLocked(leases)
}

// activeLeasesLocked returns the currently unexpired leases. Callers
// hold m.mu.
func (m *McpTrafficManager) activeLeasesLocked() []*McpTacticalLease {
	leases := make([]*McpTacticalLease, 0, len(m.leases))
	now := time.Now().UTC()
	for _, l := range m.leases {
		if exp, err := time.Parse(time.RFC3339, l.ExpiresAt); err == nil && exp.After(now) {
			leases = append(leases, l)
		}
	}
	return leases
}

// reconcileKernelStateWith rebuilds the kernel table from an explicit
// lease set instead of the live map, so RevertLease/FlushAllLeases
// can rebuild the post-delete table BEFORE deleting any record (M8).
func (m *McpTrafficManager) reconcileKernelStateWith(leases []*McpTacticalLease) error {
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()
	return m.reconcileKernelStateLocked(leases)
}

// reconcileKernelStateLocked executes the kernel table and DNS rebuild.
// Callers must hold m.reconcileMu (and must NOT hold m.mu).
//
// Security audit 2026-12-14 (H-01): with zero leases there is nothing
// to enforce, so the `axonwall_mcp` table is deleted instead of built —
// the daemon never leaves hook chains loaded that serve no lease. The
// filter chains below keep `policy accept` deliberately: in nftables
// an accept verdict is NOT terminal when a later base chain exists at
// the same hook (nftables wiki, "Configuring chains") — packets the
// MCP chains accept still traverse the main table at priority
// `filter`, which can drop them, while a drop verdict IS terminal.
// Changing these chains to `policy drop` (or adding a final `drop`
// rule) would terminally drop every packet the MCP rules do not match
// before the main firewall ever sees it, breaking all non-lease
// traffic whenever any lease exists. The fail-closed posture is
// achieved by not loading the table at all when it has no leases
// (see NewMcpTrafficManager and the zero-lease branch below).
func (m *McpTrafficManager) reconcileKernelStateLocked(leases []*McpTacticalLease) error {
	if len(leases) == 0 {
		// Nothing to enforce: remove the table and drop any sinkhole
		// config, so no MCP hook chain stays loaded with zero leases.
		// A failed removal is an error, not a silent success (M9 /
		// A-M13): callers mark the manager dirty or keep the lease
		// records so the failure is retried instead of reported as
		// success while enforcement may persist. A missing table is
		// not an error (removeKernelTable treats it as success).
		rmErr := m.removeKernelTable()
		dnsErr := m.reconcileDnsSinkholes(leases)
		if rmErr != nil {
			return rmErr
		}
		return dnsErr
	}

	posture := DiscoverProtectedPosture()
	protectedV4 := []string{"127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"}
	protectedV6 := []string{"::1/128", "fe80::/10", "ff00::/8"}

	for _, ipStr := range append(posture.ApplianceIPs, posture.GatewayAndHaIPs...) {
		if parsed := net.ParseIP(ipStr); parsed != nil {
			if parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsMulticast() {
				continue
			}
			if parsed.To4() != nil {
				protectedV4 = append(protectedV4, parsed.String())
			} else {
				protectedV6 = append(protectedV6, parsed.String())
			}
		}
	}

	portStrs := []string{}
	for _, p := range posture.AntiLockoutPorts {
		portStrs = append(portStrs, strconv.Itoa(p))
	}
	antiLockoutPortSet := strings.Join(portStrs, ", ")
	if antiLockoutPortSet == "" {
		antiLockoutPortSet = "2966, 22, 9876"
	}

	// Build isolated `table inet axonwall_mcp`
	var nft strings.Builder
	nft.WriteString("table inet axonwall_mcp {}\n")
	nft.WriteString("flush table inet axonwall_mcp\n")
	nft.WriteString("table inet axonwall_mcp {\n")

	// Protected immunity sets
	nft.WriteString("  set mcp_protected_v4 {\n    type ipv4_addr;\n    flags interval;\n    auto-merge;\n")
	if len(protectedV4) > 0 {
		nft.WriteString(fmt.Sprintf("    elements = { %s };\n", strings.Join(protectedV4, ", ")))
	}
	nft.WriteString("  }\n")

	nft.WriteString("  set mcp_protected_v6 {\n    type ipv6_addr;\n    flags interval;\n    auto-merge;\n")
	if len(protectedV6) > 0 {
		nft.WriteString(fmt.Sprintf("    elements = { %s };\n", strings.Join(protectedV6, ", ")))
	}
	nft.WriteString("  }\n")

	// Prerouting DNAT chain (runs before standard dstnat so attacker-scoped deception DNAT works cleanly)
	nft.WriteString("  chain mcp_prerouting {\n")
	nft.WriteString("    type nat hook prerouting priority dstnat - 15; policy accept;\n")
	nft.WriteString("    iif \"lo\" accept\n")
	nft.WriteString(fmt.Sprintf("    tcp dport { %s } accept comment \"mcp-anti-lockout-bypass\"\n", antiLockoutPortSet))
	nft.WriteString("    ip saddr @mcp_protected_v4 accept\n")
	nft.WriteString("    ip6 saddr @mcp_protected_v6 accept\n")

	// Mangle prerouting chain (for packet marking: tc shaping / tarpit / policy routing + DSCP)
	var mangleRules []string
	var filterRulesIn []string
	var filterRulesOut []string
	var postroutingRules []string

	for _, l := range leases {
		family := "ip"
		if l.IsIPv6 {
			family = "ip6"
		}
		target := l.NormalizedTarget

		switch l.Kind {
		case "blackhole":
			mode, _ := l.Parameters["mode"].(string)
			dir, _ := l.Parameters["direction"].(string)
			proto, _ := l.Parameters["protocol"].(string)
			portFloat, _ := l.Parameters["port"].(float64)
			portInt, _ := l.Parameters["port"].(int)
			port := portInt
			if port == 0 && portFloat > 0 {
				port = int(portFloat)
			}

			verdict := "counter drop"
			if mode == "nft_reject" {
				verdict = "counter reject"
			}

			// M7 (defence in depth): a lease with an unrecognised
			// direction must fail the reconcile instead of silently
			// emitting no rule. Creation now rejects these, so this
			// can only fire for a lease persisted before the fix —
			// and a revert of that lease reconciles the set without
			// it, so it stays removable.
			switch dir {
			case "", "both", "inbound", "outbound":
			default:
				return fmt.Errorf("lease %s has unrecognised blackhole direction %q", l.ID, dir)
			}

			protoMatch := ""
			if proto == "tcp" || proto == "udp" {
				if port > 0 {
					protoMatch = fmt.Sprintf("%s dport %d ", proto, port)
				} else {
					protoMatch = fmt.Sprintf("meta l4proto %s ", proto)
				}
			} else if proto == "icmp" {
				if l.IsIPv6 {
					protoMatch = "meta l4proto ipv6-icmp "
				} else {
					protoMatch = "meta l4proto icmp "
				}
			} else if port > 0 {
				protoMatch = fmt.Sprintf("meta l4proto { tcp, udp } th dport %d ", port)
			}

			if dir == "both" || dir == "inbound" || dir == "" {
				filterRulesIn = append(filterRulesIn,
					fmt.Sprintf("    %s saddr %s %s%s comment \"%s\"", family, target, protoMatch, verdict, l.ID))
			}
			if dir == "both" || dir == "outbound" {
				filterRulesOut = append(filterRulesOut,
					fmt.Sprintf("    %s daddr %s %s%s comment \"%s\"", family, target, protoMatch, verdict, l.ID))
			}

		case "shape":
			shapeDir, _ := l.Parameters["direction"].(string)
			if shapeDir == "" {
				shapeDir = "both"
			}
			// M7 (defence in depth): see the blackhole case above.
			switch shapeDir {
			case "both", "ingress", "inbound", "egress", "outbound":
			default:
				return fmt.Errorf("lease %s has unrecognised shape direction %q", l.ID, shapeDir)
			}
			if l.FwMark > 0 {
				if shapeDir == "both" || shapeDir == "ingress" || shapeDir == "inbound" {
					mangleRules = append(mangleRules,
						fmt.Sprintf("    %s saddr %s meta mark set 0x%x counter comment \"%s\"", family, target, l.FwMark, l.ID))
				}
				if shapeDir == "both" || shapeDir == "egress" || shapeDir == "outbound" {
					mangleRules = append(mangleRules,
						fmt.Sprintf("    %s daddr %s meta mark set 0x%x counter comment \"%s\"", family, target, l.FwMark, l.ID))
				}
			}
			if dscpVal, ok := l.Parameters["dscpMark"]; ok && dscpVal != nil {
				var dscp int
				switch v := dscpVal.(type) {
				case float64:
					dscp = int(v)
				case int:
					dscp = v
				}
				if dscp >= 0 && dscp <= 63 {
					mangleRules = append(mangleRules,
						fmt.Sprintf("    %s saddr %s %s dscp set %d comment \"%s-dscp\"", family, target, family, dscp, l.ID))
				}
			}

		case "redirect":
			rType, _ := l.Parameters["redirectType"].(string)
			proto, _ := l.Parameters["protocol"].(string)
			origDstIP, _ := l.Parameters["originalDstIp"].(string)
			origPortFloat, _ := l.Parameters["originalDstPort"].(float64)
			origPortInt, _ := l.Parameters["originalDstPort"].(int)
			origPort := origPortInt
			if origPort == 0 && origPortFloat > 0 {
				origPort = int(origPortFloat)
			}
			dest, _ := l.Parameters["targetDestination"].(string)
			masq, _ := l.Parameters["masqueradeReturn"].(bool)

			if rType == "dnat_honeypot" {
				hostIP, _, destV6, normDest, err := ValidateRedirectDestination(dest)
				if err == nil && destV6 == l.IsIPv6 {
					var matchParts []string
					matchParts = append(matchParts, fmt.Sprintf("%s saddr %s", family, target))
					if origDstIP != "" {
						if _, _, dV6, _, normOrigDst, dErr := ParseTargetIPOrCIDR(origDstIP); dErr == nil && dV6 == l.IsIPv6 {
							matchParts = append(matchParts, fmt.Sprintf("%s daddr %s", family, normOrigDst))
						}
					}
					if proto == "tcp" || proto == "udp" {
						if origPort > 0 {
							matchParts = append(matchParts, fmt.Sprintf("%s dport %d", proto, origPort))
						} else {
							matchParts = append(matchParts, fmt.Sprintf("meta l4proto %s", proto))
						}
					} else if origPort > 0 {
						matchParts = append(matchParts, fmt.Sprintf("meta l4proto { tcp, udp } th dport %d", origPort))
					}

					nft.WriteString(fmt.Sprintf("    %s counter dnat %s to %s comment \"%s\"\n",
						strings.Join(matchParts, " "), family, normDest, l.ID))

					if masq && hostIP != "" {
						postroutingRules = append(postroutingRules,
							fmt.Sprintf("    %s saddr %s %s daddr %s counter masquerade comment \"%s\"", family, target, family, hostIP, l.ID))
					}
				}
			} else if rType == "policy_route" && l.FwMark > 0 {
				mangleRules = append(mangleRules,
					fmt.Sprintf("    %s saddr %s meta mark set 0x%x counter comment \"%s\"", family, target, l.FwMark, l.ID))
			}
		}
	}

	nft.WriteString("  }\n\n")

	// Mangle chain
	nft.WriteString("  chain mcp_mangle {\n")
	nft.WriteString("    type filter hook prerouting priority mangle - 5; policy accept;\n")
	nft.WriteString("    iif \"lo\" accept\n")
	nft.WriteString(fmt.Sprintf("    tcp dport { %s } accept\n", antiLockoutPortSet))
	nft.WriteString("    ip saddr @mcp_protected_v4 accept\n")
	nft.WriteString("    ip6 saddr @mcp_protected_v6 accept\n")
	for _, r := range mangleRules {
		nft.WriteString(r + "\n")
	}
	nft.WriteString("  }\n\n")

	// Input filter chain
	nft.WriteString("  chain mcp_input {\n")
	nft.WriteString("    type filter hook input priority filter - 5; policy accept;\n")
	nft.WriteString("    iif \"lo\" accept\n")
	nft.WriteString(fmt.Sprintf("    tcp dport { %s } accept comment \"mcp-anti-lockout-input\"\n", antiLockoutPortSet))
	nft.WriteString("    ip saddr @mcp_protected_v4 accept\n")
	nft.WriteString("    ip6 saddr @mcp_protected_v6 accept\n")
	for _, r := range filterRulesIn {
		nft.WriteString(r + "\n")
	}
	nft.WriteString("  }\n\n")

	// Forward filter chain
	nft.WriteString("  chain mcp_forward {\n")
	nft.WriteString("    type filter hook forward priority filter - 5; policy accept;\n")
	nft.WriteString("    ip saddr @mcp_protected_v4 accept\n")
	nft.WriteString("    ip daddr @mcp_protected_v4 accept\n")
	nft.WriteString("    ip6 saddr @mcp_protected_v6 accept\n")
	nft.WriteString("    ip6 daddr @mcp_protected_v6 accept\n")
	for _, r := range filterRulesIn {
		nft.WriteString(r + "\n")
	}
	for _, r := range filterRulesOut {
		nft.WriteString(r + "\n")
	}
	nft.WriteString("  }\n\n")

	// Output filter chain
	nft.WriteString("  chain mcp_output {\n")
	nft.WriteString("    type filter hook output priority filter - 5; policy accept;\n")
	nft.WriteString("    oif \"lo\" accept\n")
	nft.WriteString("    ip daddr @mcp_protected_v4 accept\n")
	nft.WriteString("    ip6 daddr @mcp_protected_v6 accept\n")
	for _, r := range filterRulesOut {
		nft.WriteString(r + "\n")
	}
	nft.WriteString("  }\n\n")

	// Postrouting chain for Honeypot DNAT return masquerading
	nft.WriteString("  chain mcp_postrouting {\n")
	nft.WriteString("    type nat hook postrouting priority srcnat - 5; policy accept;\n")
	for _, r := range postroutingRules {
		nft.WriteString(r + "\n")
	}
	nft.WriteString("  }\n")
	nft.WriteString("}\n")

	// Apply nftables script atomically via stdin.
	// A-M13: validate the complete replacement script before touching the
	// live table, then apply it. Either failure is returned to the caller
	// instead of being logged away while the lease is reported as active.
	checkCmd := exec.Command("nft", "-c", "-f", "-")
	checkCmd.Stdin = strings.NewReader(nft.String())
	if out, err := checkCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nftables validation failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nft.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nftables apply failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// Reconcile Unbound DNS sinkhole configuration. A-M10: a failed
	// sinkhole reconcile fails the whole rebuild — the lease create
	// paths already drop the lease on any ReconcileKernelState error
	// (A-M13), so a sinkhole lease no longer reports active while
	// DNS is not sinkholed.
	if err := m.reconcileDnsSinkholes(leases); err != nil {
		return err
	}

	return nil
}

// reconcileDnsSinkholes writes the Unbound sinkhole config for the
// active dns_sinkhole leases and reloads Unbound. It returns an error
// instead of logging failures away (A-M10): a config write failure
// (disk full, perms) or a failed `unbound-control reload` (Unbound
// down, bad generated config) used to leave the lease stored,
// persisted, and listed as active while the domain kept resolving.
// The reload runs only when sinkhole state actually changes, so an
// unrelated lease create does not fail just because Unbound is down:
// with no sinkhole leases and no sinkhole file on disk there is
// nothing to reconcile.
func (m *McpTrafficManager) reconcileDnsSinkholes(leases []*McpTacticalLease) error {
	var lines []string
	lines = append(lines, "# Auto-generated by Axonwall MCP Tactical Traffic Engine")
	lines = append(lines, "server:")

	count := 0
	for _, l := range leases {
		if l.Kind != "dns_sinkhole" {
			continue
		}
		domain, _ := l.Parameters["domain"].(string)
		sinkholeIP, _ := l.Parameters["sinkholeIp"].(string)
		includeSub, _ := l.Parameters["includeSubdomains"].(bool)
		if !validDomainRegex.MatchString(domain) {
			continue
		}
		if parsed := net.ParseIP(sinkholeIP); parsed == nil || parsed.To4() == nil {
			sinkholeIP = "0.0.0.0"
		} else {
			sinkholeIP = parsed.To4().String()
		}
		zoneType := "transparent"
		if includeSub {
			zoneType = "redirect"
		}
		lines = append(lines, fmt.Sprintf("  local-zone: \"%s.\" %s", domain, zoneType))
		lines = append(lines, fmt.Sprintf("  local-data: \"%s. 60 IN A %s\"", domain, sinkholeIP))
		count++
	}

	if count == 0 {
		if err := os.Remove(unboundMcpSinkholePath); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("failed to remove stale dns sinkhole config %s: %w", unboundMcpSinkholePath, err)
		}
		// A stale config was removed: reload so Unbound drops the
		// sinkhole instead of serving it until the next restart.
	} else {
		if err := os.MkdirAll(filepath.Dir(unboundMcpSinkholePath), 0755); err != nil {
			return fmt.Errorf("failed to create unbound config dir %s: %w", filepath.Dir(unboundMcpSinkholePath), err)
		}
		// BH1-07: write atomically (tmp+rename) and validate with
		// unbound-checkconf before reloading; on validation
		// failure the previous file is restored so a torn or bad
		// generated config can never leave Unbound unable to
		// reload. The old direct os.WriteFile left a bad file on
		// disk after a failed reload, re-read on every later
		// reconcile/restart.
		prevSinkhole, _ := os.ReadFile(unboundMcpSinkholePath)
		if err := WriteUnboundConfigAtomic(unboundMcpSinkholePath, []byte(strings.Join(lines, "\n")+"\n")); err != nil {
			return fmt.Errorf("failed to write dns sinkhole config %s: %w", unboundMcpSinkholePath, err)
		}
		if err := ValidateUnboundConfig(); err != nil {
			restore := prevSinkhole
			if restore == nil {
				_ = os.Remove(unboundMcpSinkholePath)
			} else if rerr := WriteUnboundConfigAtomic(unboundMcpSinkholePath, restore); rerr != nil {
				return fmt.Errorf("unbound-checkconf rejected the new sinkhole config (%v) and restoring the previous file also failed (%v); Unbound config may be invalid", err, rerr)
			}
			return fmt.Errorf("unbound-checkconf rejected the new sinkhole config; previous config restored: %w", err)
		}
	}
	if _, lookErr := exec.LookPath(unboundControlBinary); lookErr != nil {
		if out, err := exec.Command("systemctl", "--no-ask-password", "reload", "unbound").CombinedOutput(); err != nil {
			return fmt.Errorf("unbound reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if out, err := exec.Command(unboundControlBinary, "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("unbound-control reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// WriteUnboundConfigAtomic writes Unbound config via tmp+rename so a
// crash or disk-full mid-write can never leave a torn file behind
// (bughunt 2026-12-21 BH1-07).
func WriteUnboundConfigAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".unbound-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ValidateUnboundConfig runs unbound-checkconf against the live
// config (including drop-ins) before a reload. It returns nil when
// the binary is absent (dev hosts without Unbound) so validation
// never blocks non-appliance runs; on an appliance the binary is
// present and a bad config fails closed here instead of at reload.
func ValidateUnboundConfig() error {
	if _, err := exec.LookPath("unbound-checkconf"); err != nil {
		return nil
	}
	if out, err := exec.Command("unbound-checkconf").CombinedOutput(); err != nil {
		return fmt.Errorf("unbound-checkconf failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ErrMcpKernelCleanupFailed marks a RevertLease/FlushAllLeases error where
// the lease record was removed but a tc/ip kernel cleanup failed, so the
// enforcement may still be live (A-M6). The handler maps it to 500,
// not 404: the lease existed and was reverted; only the cleanup failed.
var ErrMcpKernelCleanupFailed = errors.New("tc/ip kernel cleanup failed; enforcement may persist")

// runKernelCleanupCmd runs one tc/ip delete and reports a real failure.
// A delete that fails because the object is already gone ("Cannot find
// device", "No such process", "No such file or directory") is not a
// failure: there is nothing left to clean up.
func runKernelCleanupCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	for _, gone := range []string{"Cannot find device", "No such process", "No such file or directory"} {
		if strings.Contains(msg, gone) {
			return nil
		}
	}
	return fmt.Errorf("%s %s failed: %v (%s)", name, strings.Join(args, " "), err, msg)
}

func (m *McpTrafficManager) cleanupKernelArtifactsForLease(l *McpTacticalLease) error {
	var failures []string
	runCleanupCmd := func(name string, args ...string) {
		if err := runKernelCleanupCmd(name, args...); err != nil {
			failures = append(failures, err.Error())
		}
	}
	if l.Kind == "blackhole" {
		if mode, _ := l.Parameters["mode"].(string); mode == "route_blackhole" && l.NormalizedTarget != "" {
			if l.IsIPv6 {
				runCleanupCmd("ip", "-6", "route", "del", "blackhole", l.NormalizedTarget)
			} else {
				runCleanupCmd("ip", "route", "del", "blackhole", l.NormalizedTarget)
			}
		}
	} else if l.Kind == "shape" && l.ClassID > 0 {
		iface, _ := l.Parameters["interface"].(string)
		dev := resolveKernelDevice(iface)
		if dev != "" {
			// A-M6: resolveKernelDevice used to return any
			// regex-valid name verbatim even when the interface
			// no longer existed, so the tc delete failed on a
			// stale name and was discarded while the shaping
			// stayed. A qdisc lives on its device: if the device
			// is gone, its tc state went with it and there is
			// nothing left to delete.
			if _, err := net.InterfaceByName(dev); err != nil {
				log.Printf("[MCP Traffic] Skipping tc cleanup for lease %s: interface %q no longer exists (its qdisc state is gone with it)", l.ID, dev)
			} else {
				classMinor := strconv.Itoa(l.ClassID)
				markStr := fmt.Sprintf("0x%x", l.FwMark)
				proto := "ip"
				if l.IsIPv6 {
					proto = "ipv6"
				}
				runCleanupCmd("tc", "filter", "del", "dev", dev, "parent", "1:", "protocol", proto, "prio", "10", "handle", markStr, "fw", "flowid", "1:"+classMinor)
				runCleanupCmd("tc", "qdisc", "del", "dev", dev, "parent", "1:"+classMinor)
				runCleanupCmd("tc", "class", "del", "dev", dev, "classid", "1:"+classMinor)
			}
		}
	} else if l.Kind == "redirect" {
		if rType, _ := l.Parameters["redirectType"].(string); rType == "policy_route" && l.FwMark > 0 {
			markHex := fmt.Sprintf("0x%x", l.FwMark)
			tableStr := strconv.Itoa(l.ClassID)
			if l.IsIPv6 {
				// A-M6 (round 3): the rule delete is error-checked
				// via runCleanupCmd, and main's route-table flush
				// (a648c351) is kept — routed through the same
				// error-checked helper so a failed flush is
				// reported and queued for janitor retry instead of
				// being discarded while enforcement persists.
				runCleanupCmd("ip", "-6", "rule", "del", "fwmark", markHex, "table", tableStr)
				if l.ClassID > 0 {
					runCleanupCmd("ip", "-6", "route", "flush", "table", tableStr)
				}
			} else {
				runCleanupCmd("ip", "rule", "del", "fwmark", markHex, "table", tableStr)
				if l.ClassID > 0 {
					runCleanupCmd("ip", "route", "flush", "table", tableStr)
				}
			}
		}
	}
	// A-M6: every delete in this function used to be `_ =`, and the
	// callers ran it *after* deleting the lease record — so a failed
	// delete left enforcement in the kernel with no record and no way
	// to address it. Failures are now returned so the caller can
	// report them and queue the lease for janitor retry.
	if len(failures) > 0 {
		return fmt.Errorf("kernel cleanup for lease %s failed: %s", l.ID, strings.Join(failures, "; "))
	}
	return nil
}

// queuePendingCleanup records a lease whose record is already gone but
// whose kernel artifacts may have survived a failed delete, so the
// janitor retries the cleanup instead of forgetting it (A-M6).
// Callers hold no lock; the lease's ClassID stays reserved by the
// caller's reserve/release dance.
func (m *McpTrafficManager) queuePendingCleanup(l *McpTacticalLease) {
	m.mu.Lock()
	m.pendingCleanup = append(m.pendingCleanup, l)
	m.reconcileDirty = true
	m.mu.Unlock()
}

// retryPendingCleanups retries tc/ip artifact cleanup for leases whose
// record is already gone (A-M6). It runs on every janitor tick; leases
// whose cleanup still fails stay queued.
func (m *McpTrafficManager) retryPendingCleanups() {
	m.mu.Lock()
	pending := m.pendingCleanup
	m.pendingCleanup = nil
	m.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	var stillPending []*McpTacticalLease
	var releasedIDs []int
	for _, l := range pending {
		if err := m.cleanupKernelArtifactsForLease(l); err != nil {
			log.Printf("[MCP Traffic] Retrying tc/ip cleanup for lease %s still failed: %v", l.ID, err)
			stillPending = append(stillPending, l)
		} else {
			log.Printf("[MCP Traffic] Previously failed tc/ip cleanup for lease %s succeeded on retry", l.ID)
			releasedIDs = append(releasedIDs, l.ClassID)
		}
	}
	m.mu.Lock()
	if len(stillPending) > 0 {
		m.pendingCleanup = append(m.pendingCleanup, stillPending...)
	}
	for _, id := range releasedIDs {
		m.releaseClassIDLocked(id)
	}
	m.mu.Unlock()
}

// runEnforcementCmd runs one tc/ip enforcement command and returns a
// descriptive error on failure. "File exists" is tolerated: the
// enforcement the command would install is already in place (idempotent
// re-apply after a restart, e.g. a root qdisc or an ip rule that survived
// a daemon crash), so it is not a failure.
func runEnforcementCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "File exists") {
			return nil
		}
		return fmt.Errorf("%s %s failed: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func resolveKernelDevice(logicalOrDev string) string {
	cleaned := strings.TrimSpace(logicalOrDev)
	if cleaned == "" {
		cleaned = "wan"
	}
	// Check live interfaces first
	if _, err := net.InterfaceByName(cleaned); err == nil && isSafeIfaceName(cleaned) {
		return cleaned
	}
	// Check state.json mapping
	for _, p := range []string{"/etc/axonwall/state.json", "/var/lib/axonwall/state.json"} {
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			var st struct {
				Interfaces []struct {
					Name   string `json:"name"`
					Device string `json:"device"`
				} `json:"interfaces"`
			}
			if json.Unmarshal(data, &st) == nil {
				for _, iface := range st.Interfaces {
					if strings.EqualFold(iface.Name, cleaned) && isSafeIfaceName(iface.Device) {
						return iface.Device
					}
				}
			}
		}
	}
	if isSafeIfaceName(cleaned) {
		return cleaned
	}
	return ""
}

// BlackholeTraffic validates and enforces an immediate L3/L4 blackhole + optional active conntrack kill.
func (m *McpTrafficManager) BlackholeTraffic(req McpBlackholeReq) (*McpTacticalLease, error) {
	normTarget, isV6, _, err := ValidateTargetSafety(
		req.Target,
		req.CallerIP,
		req.Port,
		req.MaxIPv4PrefixLen,
		req.MaxIPv6PrefixLen,
	)
	if err != nil {
		return nil, err
	}

	if req.TTLSeconds < 10 {
		req.TTLSeconds = 3600
	}
	if req.TTLSeconds > 604800 {
		req.TTLSeconds = 604800
	}
	if req.Mode == "" {
		req.Mode = "nft_drop"
	}
	if req.Direction == "" {
		req.Direction = "both"
	}
	// M7: an unrecognised direction used to be accepted and then
	// match no rule branch in ReconcileKernelState, so the lease was
	// stored and reported as active while the kernel enforced
	// nothing for it.
	switch req.Direction {
	case "both", "inbound", "outbound":
	default:
		return nil, fmt.Errorf("invalid blackhole direction %q: must be both, inbound, or outbound", req.Direction)
	}
	if req.Protocol == "" {
		req.Protocol = "any"
	}

	now := time.Now().UTC()
	lease := &McpTacticalLease{
		ID:               generateLeaseID(),
		Kind:             "blackhole",
		CreatedAt:        now.Format(time.RFC3339),
		ExpiresAt:        now.Add(time.Duration(req.TTLSeconds) * time.Second).Format(time.RFC3339),
		TTLSeconds:       req.TTLSeconds,
		CreatedByKeyID:   req.KeyID,
		CreatedByKeyName: req.KeyName,
		TargetSummary:    fmt.Sprintf("Blackhole %s (%s, %s)", normTarget, req.Mode, req.Direction),
		NormalizedTarget: normTarget,
		IsIPv6:           isV6,
		Parameters: map[string]interface{}{
			"target":                normTarget,
			"mode":                  req.Mode,
			"direction":             req.Direction,
			"protocol":              req.Protocol,
			"port":                  req.Port,
			"killActiveConnections": req.KillActiveConnections,
		},
		Audit: req.Audit,
	}

	if req.Mode == "route_blackhole" {
		var out []byte
		var cmdErr error
		if isV6 {
			out, cmdErr = exec.Command("ip", "-6", "route", "replace", "blackhole", normTarget, "metric", "50").CombinedOutput()
		} else {
			out, cmdErr = exec.Command("ip", "route", "replace", "blackhole", normTarget, "metric", "50").CombinedOutput()
		}
		if cmdErr != nil {
			log.Printf("[MCP Traffic] ip route blackhole warning for %s: %v (%s)", normTarget, cmdErr, strings.TrimSpace(string(out)))
		}
	}

	// A-M22: the conntrack kill runs AFTER the drop rule lands (see
	// below, post-reconcile). Killing first left a window where a
	// connection established between the kill and the rule survived,
	// and the kill result was `_ =`-discarded.

	m.mu.Lock()
	m.leases[lease.ID] = lease
	// A-L5: the leases map now covers this ID, so the allocation
	// reservation is released (no-op when ClassID is 0).
	m.releaseClassIDLocked(lease.ClassID)
	m.saveStateLocked()
	m.mu.Unlock()

	// A-M13: a lease whose kernel rules failed to land must not be stored,
	// persisted, or returned as active. Remove it, clean up any artifacts
	// applied before the reconcile, and fail the creation; a best-effort
	// healing reconcile rebuilds the table for the remaining leases.
	if err := m.ReconcileKernelState(); err != nil {
		m.mu.Lock()
		delete(m.leases, lease.ID)
		// A-L5: hold the ID reserved until kernel cleanup finishes,
		// so a concurrent creation cannot recycle it underneath
		// cleanupKernelArtifactsForLease (which deletes by ID).
		m.reserveClassIDLocked(lease.ClassID)
		m.saveStateLocked()
		m.mu.Unlock()
		if cerr := m.cleanupKernelArtifactsForLease(lease); cerr != nil {
			log.Printf("[MCP Traffic] Warning: cleanup of kernel artifacts for failed lease %s failed (orphaned enforcement may persist): %v", lease.ID, cerr)
		}
		m.mu.Lock()
		m.releaseClassIDLocked(lease.ClassID)
		m.mu.Unlock()
		if herr := m.ReconcileKernelState(); herr != nil {
			log.Printf("[MCP Traffic] Warning: healing kernel reconciliation also failed after lease %s creation failure: %v", lease.ID, herr)
		}
		return nil, fmt.Errorf("kernel reconcile failed for lease %s: %w", lease.ID, err)
	}

	// A-M22: terminate active conntrack sessions now that the drop rule
	// is in place, so established C2 channels are severed with no window
	// for a new connection to slip in between the kill and the rule. A
	// failed kill does not fail the lease — the drop rule is already
	// enforcing — but the outcome is recorded on the lease (and
	// re-persisted) instead of silently discarded.
	if req.KillActiveConnections {
		killErr := killConntrackEntries(normTarget)
		m.mu.Lock()
		if killErr != nil {
			log.Printf("[MCP Traffic] conntrack kill failed for blackhole %s (%s): %v", lease.ID, normTarget, killErr)
			lease.Parameters["conntrackKill"] = "failed: " + killErr.Error()
		} else {
			lease.Parameters["conntrackKill"] = "ok"
		}
		m.saveStateLocked()
		m.mu.Unlock()
	}
	return lease, nil
}

// killConntrackEntries deletes conntrack entries for a blackholed target
// in both directions. It returns an error when conntrack is unavailable
// or a deletion is rejected. A target with no matching entries is not an
// error: conntrack exits 1 with no output (or "0 flow entries have been
// deleted") when nothing matched, which means there was nothing to kill.
func killConntrackEntries(normTarget string) error {
	hostOnly := strings.Split(normTarget, "/")[0]
	parsed := net.ParseIP(hostOnly)
	if parsed == nil {
		return fmt.Errorf("invalid target %q", normTarget)
	}
	if _, err := exec.LookPath("conntrack"); err != nil {
		return fmt.Errorf("conntrack binary not found: %w", err)
	}
	var baseArgs []string
	if parsed.To4() == nil {
		baseArgs = []string{"-f", "ipv6"}
	}
	var failures []string
	for _, dir := range []string{"-s", "-d"} {
		args := append(append([]string(nil), baseArgs...), "-D", dir, normTarget)
		out, err := exec.Command("conntrack", args...).CombinedOutput()
		if err != nil {
			trimmed := strings.TrimSpace(string(out))
			if trimmed == "" || strings.Contains(trimmed, "0 flow entries") {
				continue
			}
			failures = append(failures, fmt.Sprintf("%s: %v (%s)", dir, err, trimmed))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("conntrack kill failed: %s", strings.Join(failures, "; "))
	}
	return nil
}

// ShapeTraffic validates and applies a dynamic per-IP/subnet Linux `tc` HTB bandwidth limit and/or `netem` latency tarpit.
func (m *McpTrafficManager) ShapeTraffic(req McpShapeReq) (*McpTacticalLease, error) {
	normTarget, isV6, _, err := ValidateTargetSafety(
		req.Target,
		req.CallerIP,
		0,
		req.MaxIPv4PrefixLen,
		req.MaxIPv6PrefixLen,
	)
	if err != nil {
		return nil, err
	}

	if req.RateKbps < 8 {
		return nil, fmt.Errorf("rateKbps must be at least 8 kbps")
	}
	if req.CeilKbps < req.RateKbps {
		req.CeilKbps = req.RateKbps
	}
	if req.LatencyMs < 0 || req.LatencyMs > 5000 {
		return nil, fmt.Errorf("latencyMs must be between 0 and 5000 ms")
	}
	if req.PacketLossPercent < 0 || req.PacketLossPercent > 100 {
		return nil, fmt.Errorf("packetLossPercent must be between 0 and 100")
	}
	if req.JitterMs < 0 {
		return nil, fmt.Errorf("jitterMs must not be negative")
	}
	if req.JitterMs > req.LatencyMs {
		return nil, fmt.Errorf("jitterMs (%d) must not exceed latencyMs (%d)", req.JitterMs, req.LatencyMs)
	}
	// M7: same direction validation as BlackholeTraffic (see there).
	if req.Direction == "" {
		req.Direction = "both"
	}
	switch req.Direction {
	case "both", "ingress", "inbound", "egress", "outbound":
	default:
		return nil, fmt.Errorf("invalid shape direction %q: must be both, ingress, inbound, egress, or outbound", req.Direction)
	}
	if req.TTLSeconds < 10 {
		req.TTLSeconds = 3600
	}

	// A-H3 (round 2): the tc class is the only enforcement for a shape
	// lease (the nft mangle rule just sets a mark nothing consumes), so
	// the interface must resolve to a live kernel device before a class
	// ID is allocated — a typo'd or renamed interface used to produce
	// a lease that shaped nothing.
	dev := resolveKernelDevice(req.Interface)
	if dev == "" {
		return nil, fmt.Errorf("interface %q does not resolve to a device", req.Interface)
	}
	if _, err := net.InterfaceByName(dev); err != nil {
		return nil, fmt.Errorf("interface %q does not resolve to a live device: %v", req.Interface, err)
	}

	m.mu.Lock()
	classID, allocErr := m.allocClassIDLocked()
	if allocErr != nil {
		m.mu.Unlock()
		return nil, allocErr
	}
	fwMark := 0x2000 + classID
	m.mu.Unlock()

	// A-H3 (round 2): every tc failure used to be discarded (`_ =`),
	// so the lease was stored and reported active while no shaping
	// existed. Fail the creation instead, cleaning up any partial tc
	// state first. "File exists" is tolerated by runEnforcementCmd
	// (idempotent re-apply of the shared root qdisc / class).
	classStr := fmt.Sprintf("1:%d", classID)
	rateStr := fmt.Sprintf("%dkbit", req.RateKbps)
	ceilStr := fmt.Sprintf("%dkbit", req.CeilKbps)
	tcErr := func() error {
		if err := runEnforcementCmd("tc", "qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", "99"); err != nil {
			return err
		}
		if err := runEnforcementCmd("tc", "class", "add", "dev", dev, "parent", "1:", "classid", "1:1", "htb", "rate", "10000mbit", "ceil", "10000mbit"); err != nil {
			return err
		}
		if err := runEnforcementCmd("tc", "class", "replace", "dev", dev, "parent", "1:1", "classid", classStr, "htb", "rate", rateStr, "ceil", ceilStr, "prio", "7"); err != nil {
			return err
		}
		if req.LatencyMs > 0 || req.PacketLossPercent > 0 {
			netemArgs := []string{"qdisc", "replace", "dev", dev, "parent", classStr, "handle", fmt.Sprintf("%d:", classID), "netem"}
			if req.LatencyMs > 0 {
				netemArgs = append(netemArgs, "delay", fmt.Sprintf("%dms", req.LatencyMs))
				if req.JitterMs > 0 {
					netemArgs = append(netemArgs, fmt.Sprintf("%dms", req.JitterMs))
				}
			}
			if req.PacketLossPercent > 0 {
				netemArgs = append(netemArgs, "loss", fmt.Sprintf("%.1f%%", req.PacketLossPercent))
			}
			if err := runEnforcementCmd("tc", netemArgs...); err != nil {
				return err
			}
		} else {
			if err := runEnforcementCmd("tc", "qdisc", "replace", "dev", dev, "parent", classStr, "handle", fmt.Sprintf("%d:", classID), "fq_codel"); err != nil {
				return err
			}
		}
		proto := "ip"
		if isV6 {
			proto = "ipv6"
		}
		return runEnforcementCmd("tc", "filter", "add", "dev", dev, "parent", "1:", "protocol", proto, "prio", "10", "handle", fmt.Sprintf("0x%x", fwMark), "fw", "flowid", classStr)
	}()
	if tcErr != nil {
		if cerr := m.cleanupKernelArtifactsForLease(&McpTacticalLease{
			Kind:       "shape",
			ClassID:    classID,
			FwMark:     fwMark,
			IsIPv6:     isV6,
			Parameters: map[string]interface{}{"interface": req.Interface},
		}); cerr != nil {
			log.Printf("[MCP Traffic] Warning: cleanup of tc artifacts for failed shape lease (class %d) failed: %v", classID, cerr)
		}
		m.mu.Lock()
		m.releaseClassIDLocked(classID)
		m.mu.Unlock()
		return nil, fmt.Errorf("tc enforcement failed for shape lease: %w", tcErr)
	}

	now := time.Now().UTC()
	summary := fmt.Sprintf("Throttle %s to %d kbps", normTarget, req.RateKbps)
	if req.LatencyMs > 0 {
		summary += fmt.Sprintf(" + %dms tarpit delay", req.LatencyMs)
	}

	lease := &McpTacticalLease{
		ID:               generateLeaseID(),
		Kind:             "shape",
		CreatedAt:        now.Format(time.RFC3339),
		ExpiresAt:        now.Add(time.Duration(req.TTLSeconds) * time.Second).Format(time.RFC3339),
		TTLSeconds:       req.TTLSeconds,
		CreatedByKeyID:   req.KeyID,
		CreatedByKeyName: req.KeyName,
		TargetSummary:    summary,
		ClassID:          classID,
		FwMark:           fwMark,
		NormalizedTarget: normTarget,
		IsIPv6:           isV6,
		Parameters: map[string]interface{}{
			"target":            normTarget,
			"interface":         req.Interface,
			"direction":         req.Direction,
			"rateKbps":          req.RateKbps,
			"ceilKbps":          req.CeilKbps,
			"latencyMs":         req.LatencyMs,
			"jitterMs":          req.JitterMs,
			"packetLossPercent": req.PacketLossPercent,
			"dscpMark":          req.DscpMark,
		},
		Audit: req.Audit,
	}

	m.mu.Lock()
	m.leases[lease.ID] = lease
	// A-L5: the leases map now covers this ID, so the allocation
	// reservation is released (no-op when ClassID is 0).
	m.releaseClassIDLocked(lease.ClassID)
	m.saveStateLocked()
	m.mu.Unlock()

	// A-M13: a lease whose kernel rules failed to land must not be stored,
	// persisted, or returned as active. Remove it, clean up any artifacts
	// applied before the reconcile, and fail the creation; a best-effort
	// healing reconcile rebuilds the table for the remaining leases.
	if err := m.ReconcileKernelState(); err != nil {
		m.mu.Lock()
		delete(m.leases, lease.ID)
		// A-L5: hold the ID reserved until kernel cleanup finishes,
		// so a concurrent creation cannot recycle it underneath
		// cleanupKernelArtifactsForLease (which deletes by ID).
		m.reserveClassIDLocked(lease.ClassID)
		m.saveStateLocked()
		m.mu.Unlock()
		if cerr := m.cleanupKernelArtifactsForLease(lease); cerr != nil {
			log.Printf("[MCP Traffic] Warning: cleanup of kernel artifacts for failed lease %s failed (orphaned enforcement may persist): %v", lease.ID, cerr)
			m.queuePendingCleanup(lease)
		} else {
			m.mu.Lock()
			m.releaseClassIDLocked(lease.ClassID)
			m.mu.Unlock()
		}
		if herr := m.ReconcileKernelState(); herr != nil {
			log.Printf("[MCP Traffic] Warning: healing kernel reconciliation also failed after lease %s creation failure: %v", lease.ID, herr)
		}
		return nil, fmt.Errorf("kernel reconcile failed for lease %s: %w", lease.ID, err)
	}
	return lease, nil
}

// RedirectTraffic steers traffic from an attacker source IP/CIDR to a deception honeypot (DNAT) or policy route gateway.
func (m *McpTrafficManager) RedirectTraffic(req McpRedirectReq) (*McpTacticalLease, error) {
	normSource, isV6, _, err := ValidateTargetSafety(
		req.Source,
		req.CallerIP,
		req.OriginalDstPort,
		req.MaxIPv4PrefixLen,
		req.MaxIPv6PrefixLen,
	)
	if err != nil {
		return nil, err
	}

	destHostIP, _, destV6, normDest, err := ValidateRedirectDestination(req.TargetDestination)
	if err != nil {
		return nil, err
	}
	if isV6 != destV6 {
		return nil, fmt.Errorf("address family mismatch between source (%s) and redirect destination (%s)", normSource, normDest)
	}

	normOrigDstIP := ""
	if strings.TrimSpace(req.OriginalDstIP) != "" {
		_, _, origV6, _, parsedOrigDst, origErr := ParseTargetIPOrCIDR(req.OriginalDstIP)
		if origErr != nil {
			return nil, fmt.Errorf("invalid originalDstIp %q: %w", req.OriginalDstIP, origErr)
		}
		if origV6 != isV6 {
			return nil, fmt.Errorf("address family mismatch between source (%s) and originalDstIp (%s)", normSource, parsedOrigDst)
		}
		normOrigDstIP = parsedOrigDst
	}

	if req.TTLSeconds < 10 {
		req.TTLSeconds = 3600
	}
	if req.RedirectType == "" {
		req.RedirectType = "dnat_honeypot"
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}

	m.mu.Lock()
	tableID, allocErr := m.allocClassIDLocked()
	if allocErr != nil {
		m.mu.Unlock()
		return nil, allocErr
	}
	fwMark := 0x4000 + tableID
	m.mu.Unlock()

	if req.RedirectType == "policy_route" {
		// A-H3 (round 2): the ip route/rule pair is the only
		// enforcement for a policy_route lease, and both failures used
		// to be discarded (`_ =`). Fail the creation instead, cleaning
		// up the half-installed route/rule first.
		tableStr := strconv.Itoa(tableID)
		markHex := fmt.Sprintf("0x%x", fwMark)
		var cmdErr error
		if isV6 {
			cmdErr = runEnforcementCmd("ip", "-6", "route", "replace", "default", "via", destHostIP, "table", tableStr)
			if cmdErr == nil {
				cmdErr = runEnforcementCmd("ip", "-6", "rule", "add", "fwmark", markHex, "table", tableStr)
			}
		} else {
			cmdErr = runEnforcementCmd("ip", "route", "replace", "default", "via", destHostIP, "table", tableStr)
			if cmdErr == nil {
				cmdErr = runEnforcementCmd("ip", "rule", "add", "fwmark", markHex, "table", tableStr)
			}
		}
		if cmdErr != nil {
			if cerr := m.cleanupKernelArtifactsForLease(&McpTacticalLease{
				Kind:       "redirect",
				ClassID:    tableID,
				FwMark:     fwMark,
				IsIPv6:     isV6,
				Parameters: map[string]interface{}{"redirectType": "policy_route"},
			}); cerr != nil {
				log.Printf("[MCP Traffic] Warning: cleanup of ip-rule artifacts for failed redirect lease (table %s) failed: %v", tableStr, cerr)
			}
			// cleanupKernelArtifactsForLease removes the rule but not
			// the route; drop the inert default route in the custom
			// table too. A-M6: this delete used to be discarded as
			// well; a real failure is now logged.
			if isV6 {
				if cerr := runKernelCleanupCmd("ip", "-6", "route", "del", "default", "table", tableStr); cerr != nil {
					log.Printf("[MCP Traffic] Warning: cleanup of default route in table %s after failed redirect lease failed: %v", tableStr, cerr)
				}
			} else {
				if cerr := runKernelCleanupCmd("ip", "route", "del", "default", "table", tableStr); cerr != nil {
					log.Printf("[MCP Traffic] Warning: cleanup of default route in table %s after failed redirect lease failed: %v", tableStr, cerr)
				}
			}
			m.mu.Lock()
			m.releaseClassIDLocked(tableID)
			m.mu.Unlock()
			return nil, fmt.Errorf("ip policy-route enforcement failed for redirect lease: %w", cmdErr)
		}
	}

	now := time.Now().UTC()
	lease := &McpTacticalLease{
		ID:               generateLeaseID(),
		Kind:             "redirect",
		CreatedAt:        now.Format(time.RFC3339),
		ExpiresAt:        now.Add(time.Duration(req.TTLSeconds) * time.Second).Format(time.RFC3339),
		TTLSeconds:       req.TTLSeconds,
		CreatedByKeyID:   req.KeyID,
		CreatedByKeyName: req.KeyName,
		TargetSummary:    fmt.Sprintf("Redirect %s -> %s (%s)", normSource, normDest, req.RedirectType),
		ClassID:          tableID,
		FwMark:           fwMark,
		NormalizedTarget: normSource,
		IsIPv6:           isV6,
		Parameters: map[string]interface{}{
			"source":            normSource,
			"originalDstIp":     normOrigDstIP,
			"originalDstPort":   req.OriginalDstPort,
			"protocol":          req.Protocol,
			"redirectType":      req.RedirectType,
			"targetDestination": normDest,
			"masqueradeReturn":  req.MasqueradeReturn,
		},
		Audit: req.Audit,
	}

	m.mu.Lock()
	m.leases[lease.ID] = lease
	// A-L5: the leases map now covers this ID, so the allocation
	// reservation is released (no-op when ClassID is 0).
	m.releaseClassIDLocked(lease.ClassID)
	m.saveStateLocked()
	m.mu.Unlock()

	// A-M13: a lease whose kernel rules failed to land must not be stored,
	// persisted, or returned as active. Remove it, clean up any artifacts
	// applied before the reconcile, and fail the creation; a best-effort
	// healing reconcile rebuilds the table for the remaining leases.
	if err := m.ReconcileKernelState(); err != nil {
		m.mu.Lock()
		delete(m.leases, lease.ID)
		// A-L5: hold the ID reserved until kernel cleanup finishes,
		// so a concurrent creation cannot recycle it underneath
		// cleanupKernelArtifactsForLease (which deletes by ID).
		m.reserveClassIDLocked(lease.ClassID)
		m.saveStateLocked()
		m.mu.Unlock()
		if cerr := m.cleanupKernelArtifactsForLease(lease); cerr != nil {
			log.Printf("[MCP Traffic] Warning: cleanup of kernel artifacts for failed lease %s failed (orphaned enforcement may persist): %v", lease.ID, cerr)
			m.queuePendingCleanup(lease)
		} else {
			m.mu.Lock()
			m.releaseClassIDLocked(lease.ClassID)
			m.mu.Unlock()
		}
		if herr := m.ReconcileKernelState(); herr != nil {
			log.Printf("[MCP Traffic] Warning: healing kernel reconciliation also failed after lease %s creation failure: %v", lease.ID, herr)
		}
		return nil, fmt.Errorf("kernel reconcile failed for lease %s: %w", lease.ID, err)
	}
	return lease, nil
}

// SinkholeDNS creates a TTL-bounded Unbound DNS local-zone override for a malicious domain.
func (m *McpTrafficManager) SinkholeDNS(req McpDnsSinkholeReq) (*McpTacticalLease, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), "."))
	if !validDomainRegex.MatchString(domain) {
		return nil, fmt.Errorf("invalid domain name '%s'", req.Domain)
	}
	if strings.HasSuffix(domain, ".axonwall.local") || domain == "localhost" {
		return nil, fmt.Errorf("safety guard rejected DNS sinkhole for internal appliance domain '%s'", domain)
	}
	sinkIP := strings.TrimSpace(req.SinkholeIP)
	if sinkIP == "" {
		sinkIP = "0.0.0.0"
	}
	parsedSinkIP := net.ParseIP(sinkIP)
	if parsedSinkIP == nil || parsedSinkIP.To4() == nil {
		return nil, fmt.Errorf("invalid sinkhole IP '%s': must be a valid IPv4 address", sinkIP)
	}
	parsedSinkIP = parsedSinkIP.To4()
	sinkIP = parsedSinkIP.String()
	if sinkIP != "0.0.0.0" && sinkIP != "127.0.0.1" && !parsedSinkIP.IsPrivate() && !parsedSinkIP.IsLoopback() {
		return nil, fmt.Errorf("disallowed sinkhole IP '%s': must be 0.0.0.0, loopback, or RFC1918 private IPv4", sinkIP)
	}
	if req.TTLSeconds < 10 {
		req.TTLSeconds = 3600
	}

	now := time.Now().UTC()
	lease := &McpTacticalLease{
		ID:               generateLeaseID(),
		Kind:             "dns_sinkhole",
		CreatedAt:        now.Format(time.RFC3339),
		ExpiresAt:        now.Add(time.Duration(req.TTLSeconds) * time.Second).Format(time.RFC3339),
		TTLSeconds:       req.TTLSeconds,
		CreatedByKeyID:   req.KeyID,
		CreatedByKeyName: req.KeyName,
		TargetSummary:    fmt.Sprintf("DNS Sinkhole %s -> %s", domain, sinkIP),
		NormalizedTarget: domain,
		Parameters: map[string]interface{}{
			"domain":            domain,
			"sinkholeIp":        sinkIP,
			"includeSubdomains": req.IncludeSubdomains,
		},
		Audit: req.Audit,
	}

	m.mu.Lock()
	m.leases[lease.ID] = lease
	// A-L5: the leases map now covers this ID, so the allocation
	// reservation is released (no-op when ClassID is 0).
	m.releaseClassIDLocked(lease.ClassID)
	m.saveStateLocked()
	m.mu.Unlock()

	// A-M13: a lease whose kernel rules failed to land must not be stored,
	// persisted, or returned as active. Remove it, clean up any artifacts
	// applied before the reconcile, and fail the creation; a best-effort
	// healing reconcile rebuilds the table for the remaining leases.
	if err := m.ReconcileKernelState(); err != nil {
		m.mu.Lock()
		delete(m.leases, lease.ID)
		// A-L5: hold the ID reserved until kernel cleanup finishes,
		// so a concurrent creation cannot recycle it underneath
		// cleanupKernelArtifactsForLease (which deletes by ID).
		m.reserveClassIDLocked(lease.ClassID)
		m.saveStateLocked()
		m.mu.Unlock()
		if cerr := m.cleanupKernelArtifactsForLease(lease); cerr != nil {
			log.Printf("[MCP Traffic] Warning: cleanup of kernel artifacts for failed lease %s failed (orphaned enforcement may persist): %v", lease.ID, cerr)
		}
		m.mu.Lock()
		m.releaseClassIDLocked(lease.ClassID)
		m.mu.Unlock()
		if herr := m.ReconcileKernelState(); herr != nil {
			log.Printf("[MCP Traffic] Warning: healing kernel reconciliation also failed after lease %s creation failure: %v", lease.ID, herr)
		}
		return nil, fmt.Errorf("kernel reconcile failed for lease %s: %w", lease.ID, err)
	}
	return lease, nil
}

// RevertLease removes a specific tactical lease by ID and cleans up its kernel state immediately.
func (m *McpTrafficManager) RevertLease(leaseID string) (*McpTacticalLease, error) {
	m.reconcileMu.Lock()
	m.mu.Lock()
	lease, exists := m.leases[leaseID]
	if !exists {
		m.mu.Unlock()
		m.reconcileMu.Unlock()
		return nil, fmt.Errorf("tactical lease '%s' not found or already expired", leaseID)
	}
	// M8: rebuild the kernel table WITHOUT the lease first, and only
	// delete the record once the rebuild lands. The old code deleted
	// the record (and saved state) before the rebuild, so a failed
	// rebuild left the lease enforced in the kernel with no record
	// and no way to address it except a daemon restart.
	remaining := make([]*McpTacticalLease, 0, len(m.leases))
	for _, l := range m.activeLeasesLocked() {
		if l.ID != leaseID {
			remaining = append(remaining, l)
		}
	}
	m.mu.Unlock()

	if err := m.reconcileKernelStateLocked(remaining); err != nil {
		// A-M13: a failed rebuild means the kernel table may still
		// enforce the lease. A healing rebuild is attempted for the
		// remaining leases; if it also fails, the record is kept so
		// the lease stays listed and revertable.
		if herr := m.reconcileKernelStateLocked(remaining); herr != nil {
			m.reconcileMu.Unlock()
			log.Printf("[MCP Traffic] Warning: healing kernel reconciliation also failed while reverting lease %s: %v", lease.ID, herr)
			return nil, fmt.Errorf("kernel reconcile failed while reverting lease %s: %w", lease.ID, err)
		}
		log.Printf("[MCP Traffic] Healing kernel reconciliation succeeded while reverting lease %s after an initial failure", lease.ID)
	}

	m.mu.Lock()
	delete(m.leases, leaseID)
	// A-L5: hold the ID reserved until kernel cleanup finishes (see
	// allocClassIDLocked).
	m.reserveClassIDLocked(lease.ClassID)
	m.saveStateLocked()
	m.mu.Unlock()
	m.reconcileMu.Unlock()

	// A-M6: the tc/ip cleanup used to be discarded here, after the
	// record was already deleted — a failed delete left enforcement
	// in the kernel with no record. The failure is now returned (so
	// the API caller is told enforcement may persist) and the lease
	// is queued for janitor retry. The record stays deleted: the nft
	// rebuild above already removed the lease from the kernel table,
	// so restoring it would re-enforce it.
	if cerr := m.cleanupKernelArtifactsForLease(lease); cerr != nil {
		log.Printf("[MCP Traffic] tc/ip cleanup for reverted lease %s failed (enforcement may persist): %v", lease.ID, cerr)
		m.queuePendingCleanup(lease)
		return lease, fmt.Errorf("lease %s removed from records but %w: %w", lease.ID, ErrMcpKernelCleanupFailed, cerr)
	}
	m.mu.Lock()
	m.releaseClassIDLocked(lease.ClassID)
	m.mu.Unlock()
	return lease, nil
}

// FlushAllLeases is the emergency panic switch: clears all MCP tactical leases and flushes kernel artifacts.
// It returns the number of leases cleared. On a failed kernel rebuild
// it returns 0 and an error: no record is cleared, so the leases stay
// listed and revertable instead of vanishing while the kernel may
// still enforce them (M8).
func (m *McpTrafficManager) FlushAllLeases() (int, error) {
	m.reconcileMu.Lock()
	m.mu.Lock()
	all := make([]*McpTacticalLease, 0, len(m.leases))
	for _, l := range m.leases {
		all = append(all, l)
	}
	m.mu.Unlock()

	// M8: rebuild the kernel table empty FIRST; only when it lands
	// are the records cleared (same reasoning as RevertLease).
	if err := m.reconcileKernelStateLocked(nil); err != nil {
		if herr := m.reconcileKernelStateLocked(nil); herr != nil {
			m.reconcileMu.Unlock()
			log.Printf("[MCP Traffic] Warning: healing kernel reconciliation also failed after flush: %v", herr)
			return 0, fmt.Errorf("kernel reconcile failed while flushing %d leases: %w", len(all), err)
		}
		log.Printf("[MCP Traffic] Healing kernel reconciliation succeeded while flushing after an initial failure")
	}

	m.mu.Lock()
	m.leases = make(map[string]*McpTacticalLease)
	// A-L5: hold every cleared ID reserved until its kernel cleanup
	// finishes (see allocClassIDLocked).
	for _, l := range all {
		m.reserveClassIDLocked(l.ClassID)
	}
	m.saveStateLocked()
	m.mu.Unlock()
	m.reconcileMu.Unlock()

	// A-M6: the tc/ip cleanup used to be discarded here, after all
	// records were cleared — a failed delete left enforcement in the
	// kernel with no record. Failures are now returned (so the API
	// caller is told enforcement may persist) and the affected leases
	// are queued for janitor retry.
	var cleanupErrs []string
	var releaseIDs []int
	for _, l := range all {
		if cerr := m.cleanupKernelArtifactsForLease(l); cerr != nil {
			log.Printf("[MCP Traffic] tc/ip cleanup for flushed lease %s failed (enforcement may persist): %v", l.ID, cerr)
			m.queuePendingCleanup(l)
			cleanupErrs = append(cleanupErrs, cerr.Error())
		} else {
			releaseIDs = append(releaseIDs, l.ClassID)
		}
	}
	m.mu.Lock()
	for _, id := range releaseIDs {
		m.releaseClassIDLocked(id)
	}
	m.mu.Unlock()
	if len(cleanupErrs) > 0 {
		return len(all), fmt.Errorf("flushed %d leases from records but %w for %d: %s", len(all), ErrMcpKernelCleanupFailed, len(cleanupErrs), strings.Join(cleanupErrs, "; "))
	}
	return len(all), nil
}

// QueryActiveFlows parses `/proc/net/nf_conntrack` (or `conntrack -L`) to return live connection flows.
func (m *McpTrafficManager) QueryActiveFlows(srcFilter, dstFilter, protoFilter, stateFilter string, portFilter int, minBytes uint64, limit int) []ConntrackFlow {
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	var lines []string
	if data, err := os.ReadFile("/proc/net/nf_conntrack"); err == nil && len(data) > 0 {
		lines = strings.Split(string(data), "\n")
	} else if out, err := exec.Command("conntrack", "-L").Output(); err == nil && len(out) > 0 {
		lines = strings.Split(string(out), "\n")
	}

	flows := []ConntrackFlow{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}

		flow := ConntrackFlow{
			Assured: strings.Contains(line, "[ASSURED]"),
		}
		// Extract protocol (field 2 in nf_conntrack or field 0 in conntrack -L)
		if fields[0] == "ipv4" || fields[0] == "ipv6" {
			if len(fields) > 2 {
				flow.Protocol = fields[2]
			}
			if len(fields) > 5 && !strings.Contains(fields[5], "=") {
				flow.State = fields[5]
			}
		} else {
			flow.Protocol = fields[0]
			if len(fields) > 3 && !strings.Contains(fields[3], "=") {
				flow.State = fields[3]
			}
		}

		seenSrc := false
		seenDst := false
		seenPackets := false
		seenBytes := false

		for _, tok := range fields {
			if !strings.Contains(tok, "=") {
				continue
			}
			kv := strings.SplitN(tok, "=", 2)
			k, v := kv[0], kv[1]
			switch k {
			case "src":
				if !seenSrc {
					flow.SrcIP = v
					seenSrc = true
				}
			case "dst":
				if !seenDst {
					flow.DstIP = v
					seenDst = true
				} else if flow.ReplyDst == "" {
					flow.ReplyDst = v
				}
			case "sport":
				if flow.SrcPort == 0 {
					flow.SrcPort, _ = strconv.Atoi(v)
				}
			case "dport":
				if flow.DstPort == 0 {
					flow.DstPort, _ = strconv.Atoi(v)
				}
			case "packets":
				if !seenPackets {
					flow.Packets, _ = strconv.ParseUint(v, 10, 64)
					seenPackets = true
				}
			case "bytes":
				if !seenBytes {
					flow.Bytes, _ = strconv.ParseUint(v, 10, 64)
					seenBytes = true
				}
			case "mark":
				flow.Mark = v
			}
		}

		if flow.SrcIP == "" || flow.DstIP == "" {
			continue
		}
		if protoFilter != "" && protoFilter != "any" && !strings.EqualFold(flow.Protocol, protoFilter) {
			continue
		}
		if stateFilter != "" && !strings.EqualFold(flow.State, stateFilter) {
			continue
		}
		if srcFilter != "" && flow.SrcIP != srcFilter {
			continue
		}
		if dstFilter != "" && flow.DstIP != dstFilter {
			continue
		}
		if portFilter > 0 && flow.SrcPort != portFilter && flow.DstPort != portFilter {
			continue
		}
		if minBytes > 0 && flow.Bytes < minBytes {
			continue
		}

		flows = append(flows, flow)
	}

	sort.Slice(flows, func(i, j int) bool {
		return flows[i].Bytes > flows[j].Bytes
	})
	if len(flows) > limit {
		flows = flows[:limit]
	}
	return flows
}

// InspectHostContext aggregates ARP neighbor state, DHCP lease metadata, active conntrack sessions,
// recent Suricata EVE alerts, and active MCP tactical leases for a given IP address.
func (m *McpTrafficManager) InspectHostContext(ipStr string) (map[string]interface{}, error) {
	ipStr = strings.TrimSpace(ipStr)
	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		return nil, fmt.Errorf("invalid IP address '%s'", ipStr)
	}
	canonIP := parsed.String()

	result := map[string]interface{}{
		"ipAddress":      canonIP,
		"arpNeighbor":    nil,
		"dhcpLease":      nil,
		"activeFlows":    []ConntrackFlow{},
		"suricataAlerts": []map[string]interface{}{},
		"activeLeases":   []*McpTacticalLease{},
	}

	// 1. Check ARP / NDP table (`ip -j neigh show to <ip>`)
	if out, err := exec.Command("ip", "-j", "neigh", "show", "to", canonIP).Output(); err == nil && len(out) > 0 {
		var neigh []map[string]interface{}
		if json.Unmarshal(out, &neigh) == nil && len(neigh) > 0 {
			result["arpNeighbor"] = neigh[0]
		}
	}

	// 2. Check Kea DHCPv4 leases CSV (/var/lib/kea/kea-leases4.csv)
	if f, err := os.Open("/var/lib/kea/kea-leases4.csv"); err == nil {
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, canonIP+",") {
				parts := strings.Split(line, ",")
				if len(parts) >= 9 {
					result["dhcpLease"] = map[string]string{
						"ip":       parts[0],
						"mac":      parts[1],
						"hostname": parts[8],
						"expire":   parts[4],
					}
				}
			}
		}
		_ = f.Close()
	}

	// 3. Active Conntrack Flows involving this IP
	srcFlows := m.QueryActiveFlows(canonIP, "", "", "", 0, 0, 25)
	dstFlows := m.QueryActiveFlows("", canonIP, "", "", 0, 0, 25)
	result["activeFlows"] = append(srcFlows, dstFlows...)

	// 4. Recent Suricata EVE alerts involving this IP
	if f, err := os.Open("/var/log/suricata/eve.json"); err == nil {
		var alerts []map[string]interface{}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.Contains(line, canonIP) {
				continue
			}
			var ev map[string]interface{}
			if json.Unmarshal([]byte(line), &ev) == nil {
				if ev["src_ip"] == canonIP || ev["dest_ip"] == canonIP {
					alerts = append(alerts, ev)
					if len(alerts) > 50 {
						alerts = alerts[1:]
					}
				}
			}
		}
		_ = f.Close()
		result["suricataAlerts"] = alerts
	}

	// 5. Active MCP tactical leases covering this IP
	activeLeases := []*McpTacticalLease{}
	for _, l := range m.ListLeases() {
		if l.NormalizedTarget == canonIP {
			activeLeases = append(activeLeases, l)
			continue
		}
		if _, cidrNet, err := net.ParseCIDR(l.NormalizedTarget); err == nil && cidrNet.Contains(parsed) {
			activeLeases = append(activeLeases, l)
		}
	}
	result["activeLeases"] = activeLeases

	return result, nil
}

// CapturePacketSample runs a strictly bounded tcpdump packet capture (max 100 packets, max 15s) and returns parsed packets.
func (m *McpTrafficManager) CapturePacketSample(iface, srcIP, dstIP, proto string, port, maxPackets, durationSec int) ([]CapturedPacket, error) {
	if maxPackets < 1 {
		maxPackets = 20
	}
	if maxPackets > 100 {
		maxPackets = 100
	}
	if durationSec < 1 {
		durationSec = 5
	}
	if durationSec > 15 {
		durationSec = 15
	}

	dev := resolveKernelDevice(iface)
	if dev == "" {
		dev = "any"
	}

	var bpfParts []string
	if proto != "" && proto != "any" {
		p := strings.ToLower(proto)
		if p == "tcp" || p == "udp" || p == "icmp" || p == "icmp6" || p == "arp" {
			bpfParts = append(bpfParts, p)
		}
	}
	if srcIP != "" {
		if net.ParseIP(srcIP) == nil {
			return nil, fmt.Errorf("invalid srcIp filter '%s'", srcIP)
		}
		bpfParts = append(bpfParts, fmt.Sprintf("src host %s", srcIP))
	}
	if dstIP != "" {
		if net.ParseIP(dstIP) == nil {
			return nil, fmt.Errorf("invalid dstIp filter '%s'", dstIP)
		}
		bpfParts = append(bpfParts, fmt.Sprintf("dst host %s", dstIP))
	}
	if port > 0 && port <= 65535 {
		bpfParts = append(bpfParts, fmt.Sprintf("port %d", port))
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(durationSec)*time.Second)
	defer cancel()

	args := []string{"-i", dev, "-nn", "-l", "-tt", "-c", strconv.Itoa(maxPackets)}
	if len(bpfParts) > 0 {
		args = append(args, strings.Join(bpfParts, " and "))
	}

	// L11: a failed tcpdump run used to return "success, 0 packets"
	// — the same lie A-M15 fixed in RunCapture. There is deliberately
	// no mock fallback here: a box without tcpdump gets an error, not
	// a plausible-looking empty sample.
	tcpdumpPath, err := exec.LookPath("tcpdump")
	if err != nil {
		return nil, fmt.Errorf("packet capture unavailable: tcpdump is not installed on this system")
	}

	cmd := exec.CommandContext(ctx, tcpdumpPath, args...)
	// Capture stderr so a failed run can be reported, not swallowed.
	var tcpdumpStderr strings.Builder
	cmd.Stderr = &tcpdumpStderr
	out, runErr := cmd.Output()

	ipPortRegex := regexp.MustCompile(`^(\d+\.\d+)\s+IP6?\s+([0-9a-fA-F.:]+)\.([0-9]+)\s+>\s+([0-9a-fA-F.:]+)\.([0-9]+):\s+(.*)$`)
	packets := []CapturedPacket{}
	idx := 1

	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var pkt CapturedPacket
		pkt.Index = idx
		if matches := ipPortRegex.FindStringSubmatch(trimmed); len(matches) >= 7 {
			tsSec, _ := strconv.ParseFloat(matches[1], 64)
			pkt.Timestamp = time.Unix(int64(tsSec), int64((tsSec-float64(int64(tsSec)))*1e9)).Format("15:04:05.000000")
			pkt.SrcIP = matches[2]
			pkt.SrcPort = matches[3]
			pkt.DstIP = matches[4]
			pkt.DstPort = matches[5]
			pkt.Info = matches[6]
			pkt.Length = len(trimmed)
			if pkt.SrcPort == "53" || pkt.DstPort == "53" {
				pkt.Protocol = "DNS"
			} else if pkt.SrcPort == "443" || pkt.DstPort == "443" {
				pkt.Protocol = "TLS"
			} else if strings.Contains(pkt.Info, "Flags") {
				pkt.Protocol = "TCP"
			} else {
				pkt.Protocol = "UDP"
			}
		} else {
			pkt.Timestamp = time.Now().Format("15:04:05.000000")
			pkt.SrcIP = dev
			pkt.DstIP = "kernel"
			pkt.Protocol = "RAW"
			pkt.Info = trimmed
			pkt.Length = len(trimmed)
		}
		packets = append(packets, pkt)
		idx++
	}

	if len(packets) == 0 && runErr != nil {
		// A failed tcpdump run (down/nonexistent interface, bad
		// BPF) used to return "success, 0 packets". Return the
		// error instead, as RunCapture does.
		return nil, fmt.Errorf("tcpdump failed on interface %s: %w (stderr: %s)", dev, runErr, strings.TrimSpace(tcpdumpStderr.String()))
	}
	if ctx.Err() == context.DeadlineExceeded {
		// The duration cap cut the sample short: say so instead
		// of presenting the partial output as a complete sample.
		log.Printf("[McpTraffic] CapturePacketSample on %s truncated by the %ds duration cap (%d packets)", dev, durationSec, len(packets))
	}

	return packets, nil
}
