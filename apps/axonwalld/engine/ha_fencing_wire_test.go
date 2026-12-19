package engine

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Slice 3 engine wiring: olcReadOnly, SSSD VIP, directory gate,
// audit, snapshot parsing, sync guard selection helpers.

func TestHaDirectoryVipPrecedence(t *testing.T) {
	if got := HaDirectoryVip([][]string{{}, {"10.0.0.200/24 dev br-lan"}}, []string{"10.0.0.99"}); got != "10.0.0.200" {
		t.Fatalf("vrrp vip = %q", got)
	}
	if got := HaDirectoryVip(nil, []string{"", "fd00::200"}); got != "fd00::200" {
		t.Fatalf("fallback vip = %q", got)
	}
	if got := HaDirectoryVip([][]string{{"not-an-ip/24"}}, nil); got != "" {
		t.Fatalf("invalid vip = %q, want empty", got)
	}
	if got := HaFencedDirectoryURI(false, "10.0.0.200"); got != "" {
		t.Fatalf("flag-off uri = %q, want empty (F10)", got)
	}
	if got := HaFencedDirectoryURI(true, "fd00::200"); got != "ldaps://[fd00::200]:636" {
		t.Fatalf("fenced uri = %q", got)
	}
}

func TestBuildOlcReadOnlyLDIFAndApply(t *testing.T) {
	if got := BuildOlcReadOnlyLDIF(true); !strings.Contains(got, "olcReadOnly: TRUE") ||
		!strings.HasPrefix(got, "dn: olcDatabase={1}mdb,cn=config\n") {
		t.Fatalf("ldif true:\n%s", got)
	}
	if got := BuildOlcReadOnlyLDIF(false); !strings.Contains(got, "olcReadOnly: FALSE") {
		t.Fatalf("ldif false:\n%s", got)
	}
	var seen []string
	old := haOlcReadOnlyRunner
	haOlcReadOnlyRunner = func(ldif string) error { seen = append(seen, ldif); return nil }
	defer func() { haOlcReadOnlyRunner = old }()
	dm := &DirectoryManager{backend: DirectoryBackendOpenLDAP}
	applied, err := dm.SetFencingDirectoryReadOnly(true)
	if err != nil || !applied || len(seen) != 1 {
		t.Fatalf("openldap toggle applied=%v err=%v seen=%d", applied, err, len(seen))
	}
	// FreeIPA: no invented 389 toggling.
	dm.backend = DirectoryBackendFreeIPA
	applied, err = dm.SetFencingDirectoryReadOnly(true)
	if err != nil || applied || len(seen) != 1 {
		t.Fatalf("freeipa toggle applied=%v err=%v seen=%d, want spike-gated no-op", applied, err, len(seen))
	}
	if dm.FencingDirectoryNote() == "" {
		t.Fatal("freeipa status note empty")
	}
}

func TestDirectoryFencingGateComposes(t *testing.T) {
	dm := &DirectoryManager{haEnabled: true, haRole: "MASTER"}
	if err := dm.checkWritePermitted(); err != nil {
		t.Fatalf("flag-off master: %v", err)
	}
	// Fenced master refused.
	dm.SetFencingWriteGate(false, "reason=quorum-lost")
	if err := dm.checkWritePermitted(); err == nil || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("fenced master err=%v", err)
	}
	// Promoted backup (authority, role still BACKUP) allowed:
	// fencing gate supersedes haRole allowlist.
	dm.haRole = "BACKUP"
	dm.SetFencingWriteGate(true, "reason=two-node-promoted")
	if err := dm.checkWritePermitted(); err != nil {
		t.Fatalf("promoted authority: %v", err)
	}
	// Migration freeze still wins over break-glass/authority.
	dm.SetDirectoryReadOnly(true)
	if err := dm.checkWritePermitted(); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("freeze compose err=%v", err)
	}
	dm.SetDirectoryReadOnly(false)
	// Clearing gate restores haRole allowlist (BACKUP refused).
	dm.ClearFencingWriteGate()
	if err := dm.checkWritePermitted(); err == nil || !strings.Contains(err.Error(), "MASTER") {
		t.Fatalf("cleared gate err=%v", err)
	}
}

func TestSSSDVipFlagOffByteIdenticalFlagOnVIP(t *testing.T) {
	// No CA in sandbox paths may exist on the host; use the lab
	// opt-in so both renders succeed deterministically.
	t.Setenv("AXONWALL_SSSD_ALLOW_UNVERIFIED_PEER_TLS", "1")
	off, err := BuildSSSDConfigWithFencing("dc=axonwall,dc=local", "ldaps://10.0.0.2:636", "")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := BuildSSSDConfigWithFencing("dc=axonwall,dc=local", "ldaps://10.0.0.2:636", "")
	if err != nil {
		t.Fatal(err)
	}
	if off != plain {
		t.Fatalf("flag-off SSSD not byte-identical:\n%s\n---\n%s", off, plain)
	}
	if !strings.Contains(off, "ldap_uri = ldap://127.0.0.1:389, ldaps://10.0.0.2:636") {
		t.Fatalf("flag-off ldap_uri:\n%s", off)
	}
	on, err := BuildSSSDConfigWithFencing("dc=axonwall,dc=local", "ldaps://10.0.0.2:636", "ldaps://10.0.0.200:636")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(on, "ldap_uri = ldaps://10.0.0.200:636\n") || strings.Contains(on, "ldaps://10.0.0.2:636") {
		t.Fatalf("flag-on ldap_uri not VIP-only:\n%s", on)
	}
}

func TestAppendHaFencingAuditEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "audit.jsonl")
	ev := HaFencingAuditEvent{Type: "break-glass-started", At: time.Unix(100, 0).UTC(), Actor: "josh", Reason: "partition", Epoch: 3}
	if err := AppendHaFencingAuditEvent(path, ev); err != nil {
		t.Fatal(err)
	}
	if err := AppendHaFencingAuditEvent(path, ev); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "\n") != 2 || !strings.Contains(string(data), `"actor":"josh"`) {
		t.Fatalf("audit file:\n%s", data)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Fatalf("audit mode %v, want 0600", info.Mode().Perm())
	}
}

func TestParseDirectorySnapshotsAndConflicts(t *testing.T) {
	raw := "dn: uid=alice,ou=users,dc=axonwall,dc=local\nentryUUID: u1\nmodifyTimestamp: 20261214120000Z\nentryCSN: 20261214120000.000000Z#000000#001#000000\n\ndn: uid=bob,ou=users,dc=axonwall,dc=local\nentryUUID: u2\nmodifyTimestamp: 20261214110000Z\n"
	snaps := ParseDirectorySnapshots(raw)
	if len(snaps) != 2 || snaps[0].EntryUUID != "u1" || snaps[0].ModifyTimestamp.Hour() != 12 {
		t.Fatalf("snaps %+v", snaps)
	}
	window := HaPartitionWindow{
		StartedAt: time.Date(2026, 12, 14, 11, 30, 0, 0, time.UTC),
		EndedAt:   time.Date(2026, 12, 14, 12, 30, 0, 0, time.UTC),
	}
	peer := []HaDirectoryEntrySnapshot{
		{DN: "uid=alice,ou=users,dc=axonwall,dc=local", EntryUUID: "u1", ModifyTimestamp: time.Date(2026, 12, 14, 12, 5, 0, 0, time.UTC)},
		{DN: "uid=bob,ou=users,dc=axonwall,dc=local", EntryUUID: "u2", ModifyTimestamp: time.Date(2026, 12, 14, 12, 5, 0, 0, time.UTC)},
	}
	report := DetectHaConflicts(window, snaps, peer, window.EndedAt)
	if report.BothModifiedCount != 1 || report.Entries[0].Winner != "peer" {
		t.Fatalf("report %+v", report)
	}
}

func TestSyncTrustStatusFencingAdditive(t *testing.T) {
	st := SyncTrustStatus{}
	if st.Fencing != nil {
		t.Fatal("flag-off fencing status must be absent")
	}
	st.Fencing = &HaFencingStatus{FencingEnabled: true, Fenced: true, Reason: HaFenceReasonQuorumLost}
	if !st.Fencing.Fenced {
		t.Fatal("fencing status not attached")
	}
}

func TestPollerEpochGuardSelectsAuthority(t *testing.T) {
	mkPeer := func(nodeID string, epoch uint64) (string, int, func()) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/sync/status" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(SyncStatusResponse{
				NodeRole: "backup", NodeID: nodeID, FencingEnabled: true, FencingEpoch: epoch,
			})
		}))
		u, _ := url.Parse(srv.URL)
		host, portStr, _ := net.SplitHostPort(u.Host)
		port, _ := strconv.Atoi(portStr)
		return host, port, srv.Close
	}
	// Stale/non-authority master-role peer first, authority second:
	// fencing selection must skip the first despite candidate order.
	staleHost, stalePort, closeStale := mkPeer("node-a", 1)
	defer closeStale()
	authHost, authPort, closeAuth := mkPeer("node-b", 2)
	defer closeAuth()

	m := NewSqliteSyncManager()
	m.cfg = SqliteSyncConfig{
		Enabled: true, NodeRole: "backup", Transport: "token-http", AuthToken: "tok",
		PeerAddress: staleHost, PeerPort: stalePort,
		Peers: []SyncPeerEndpoint{{Address: authHost, Port: authPort, Name: "node-b"}},
	}
	m.SetFencingHooks(
		func(epoch uint64, source string) error {
			return HaAcceptSyncSource(true, 2, "node-b", epoch, source)
		},
		func() (string, uint64, bool) { return "node-c", 2, true },
	)
	stop := make(chan struct{})
	m.pollAndSync(stop, context.Background())
	m.mu.Lock()
	roundPeer := m.roundPeer
	m.mu.Unlock()
	if roundPeer != authHost {
		t.Fatalf("roundPeer %q, want authority %q (stale %q rejected)", roundPeer, authHost, staleHost)
	}
}

// Slice 4: VIP in HA PKI SANs. Flag-off derivation is the base
// set unchanged (F10 negative control); fencing appends the VIP.
func TestHaPkiSanIPs(t *testing.T) {
	base := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	if got := HaPkiSanIPs(base, false, "10.0.0.254"); strings.Join(got, ",") != "10.0.0.1,10.0.0.2,10.0.0.3" {
		t.Fatalf("flag-off SANs %v, want base unchanged", got)
	}
	if got := HaPkiSanIPs(base, true, "10.0.0.254/24"); strings.Join(got, ",") != "10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.254" {
		t.Fatalf("fencing SANs %v, want base + VIP last (CIDR stripped)", got)
	}
	if got := HaPkiSanIPs(base, true, "10.0.0.2"); len(got) != 3 {
		t.Fatalf("VIP already present duplicated: %v", got)
	}
	if got := HaPkiSanIPs(base, true, "not-an-ip"); len(got) != 3 {
		t.Fatalf("invalid VIP added: %v", got)
	}
	if got := HaPkiSanIPs(base, true, "fd00::254"); got[len(got)-1] != "fd00::254" {
		t.Fatalf("ipv6 VIP SANs %v", got)
	}
	// Base slice must not be mutated.
	if len(base) != 3 {
		t.Fatalf("base mutated: %v", base)
	}
}

// Cert-level: enabling fencing (VIP joins the required SAN set)
// reissues the shared node leaf with the VIP SAN on a CA-key
// holder; re-ensuring flag-off leaves the leaf byte-identical.
func TestHaPkiVipSanReissueAndFlagOffIdentical(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	nodeCert := filepath.Join(dir, "node.crt")
	nodeKey := filepath.Join(dir, "node.key")
	nodes := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	ensure := func(sans []string) {
		t.Helper()
		if err := ensurePKICertsInDir(dir, caCert, caKey, nodeCert, nodeKey, "axonwall-ha", "Axonwall High Availability Cluster", "Axonwall HA Internal Root CA", sans); err != nil {
			t.Fatalf("ensurePKICertsInDir %v: %v", sans, err)
		}
	}
	ensure(HaPkiSanIPs(nodes, false, "10.0.0.254"))
	before, err := os.ReadFile(nodeCert)
	if err != nil {
		t.Fatal(err)
	}
	// Flag-off re-ensure: byte-identical leaf (negative control).
	ensure(HaPkiSanIPs(nodes, false, "10.0.0.254"))
	again, _ := os.ReadFile(nodeCert)
	if string(before) != string(again) {
		t.Fatal("flag-off re-ensure changed the node certificate")
	}
	// Fencing on: VIP SAN missing -> leaf reissued carrying it.
	ensure(HaPkiSanIPs(nodes, true, "10.0.0.254"))
	after, _ := os.ReadFile(nodeCert)
	if string(before) == string(after) {
		t.Fatal("fencing-on ensure did not reissue the leaf for the VIP SAN")
	}
	block, _ := pem.Decode(after)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ip := range leaf.IPAddresses {
		if ip.String() == "10.0.0.254" {
			found = true
		}
	}
	if !found {
		t.Fatalf("reissued leaf IP SANs %v missing VIP 10.0.0.254", leaf.IPAddresses)
	}
	// Idempotent once the VIP SAN is present.
	ensure(HaPkiSanIPs(nodes, true, "10.0.0.254"))
	final, _ := os.ReadFile(nodeCert)
	if string(after) != string(final) {
		t.Fatal("fencing-on re-ensure churned the node certificate")
	}
}
