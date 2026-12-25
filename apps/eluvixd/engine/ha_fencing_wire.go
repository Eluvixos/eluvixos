package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Quorum write fencing slice 3 (daemon wiring), engine half:
// olcReadOnly toggling, the SSSD VIP endpoint, audit persistence,
// and heal conflict snapshot enumeration. The heartbeat /
// enforcement / break-glass orchestration lives in the daemon
// (ha_fencing_daemon.go); everything here is flag-off inert: no
// caller invokes it unless ha.fencing.enabled.

const DefaultHaFencingAuditPath = "/var/lib/eluvixos/ha-fencing-audit.jsonl"

// HaDirectoryVip mirrors TS haDirectoryVip precedence (slice 1):
// first vrrpInstances[].virtualIps entry (CIDR stripped, trailing
// " dev <iface>" fields dropped), else first top-level
// virtualIps[].ip. "" when none/invalid.
func HaDirectoryVip(vrrpVirtualIps [][]string, topLevelIps []string) string {
	raw := ""
	for _, vips := range vrrpVirtualIps {
		for _, v := range vips {
			if strings.TrimSpace(v) != "" {
				raw = v
				break
			}
		}
		if raw != "" {
			break
		}
	}
	if raw == "" {
		for _, ip := range topLevelIps {
			if strings.TrimSpace(ip) != "" {
				raw = ip
				break
			}
		}
	}
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return ""
	}
	vip, _, _ := strings.Cut(fields[0], "/")
	if net.ParseIP(vip) == nil {
		return ""
	}
	return vip
}

// HaFencedDirectoryURI is the VIP consumer endpoint (F5), or ""
// when fencing is off / no VIP (callers keep today's endpoint
// byte-identical, F10). Mirrors TS fencedDirectoryUri.
func HaFencedDirectoryURI(fencingEnabled bool, vip string) string {
	if !fencingEnabled || vip == "" {
		return ""
	}
	return "ldaps://" + net.JoinHostPort(vip, "636")
}

// HaPkiSanIPs is the HA PKI node-certificate IP SAN derivation
// (slice 4): the base set (sync address + every declared node,
// #298) plus the directory VIP when fencing is enabled, so LDAPS
// to the VIP (F5 consumers: SSSD, FreeRADIUS, DeckNexus) validates
// against the shared node certificate slapd serves. Flag-off the
// base set is returned unchanged (F10 negative control). The VIP
// is appended last, CIDR-stripped, only when it parses as an IP
// and is not already present. A CA-key holder reissues its leaf
// when the VIP SAN is missing (ensurePKICertsInDir); a
// CSR-enrolled node cannot reissue and must re-enroll to pick
// the VIP SAN up (see the enablement steps in
// docs/ha-n-node-topology.md).
func HaPkiSanIPs(base []string, fencingEnabled bool, vip string) []string {
	out := append([]string(nil), base...)
	if !fencingEnabled {
		return out
	}
	clean, _, _ := strings.Cut(strings.TrimSpace(vip), "/")
	if net.ParseIP(clean) == nil {
		return out
	}
	for _, ip := range out {
		existing, _, _ := strings.Cut(strings.TrimSpace(ip), "/")
		if existing == clean {
			return out
		}
	}
	return append(out, clean)
}

// fencing SSSD endpoint, set by the daemon from HA config. Zero
// value = flag off: EnsureSSSDConfiguredWithPeer renders exactly
// as before. A package-level because the syncrepl configurator
// (its caller) has no fencing context; the daemon is the only
// writer and sets it before any syncrepl/SSSD render in Apply.
var (
	fencingEndpointMu      sync.RWMutex
	fencingEndpointEnabled bool
	fencingEndpointVIP     string
)

func SetFencingDirectoryEndpoint(enabled bool, vip string) {
	fencingEndpointMu.Lock()
	defer fencingEndpointMu.Unlock()
	fencingEndpointEnabled = enabled
	fencingEndpointVIP = vip
}

// FencingDirectoryURI is the currently-set VIP endpoint, "" when
// fencing is off (used to detect on->off transitions).
func FencingDirectoryURI() string { return fencingDirectoryURI() }

func fencingDirectoryURI() string {
	fencingEndpointMu.RLock()
	defer fencingEndpointMu.RUnlock()
	return HaFencedDirectoryURI(fencingEndpointEnabled, fencingEndpointVIP)
}

// BuildOlcReadOnlyLDIF renders the cn=config modify toggling
// olcReadOnly on the mdb database (F6 directory layer).
//
// LAB-PROOF NEEDED: olcReadOnly blocks external writes while
// internal syncrepl apply must continue (replication writes carry
// the replicator identity and are applied by the syncprov /
// syncrepl machinery, not as external modifies). That split is
// the documented OpenLDAP behaviour this design relies on, but it
// has NOT been proven against a live multi-provider pair in this
// sandbox; verify on the lab pair (fence one node, write on the
// authority, confirm the entry replicates into the fenced node
// while a direct ldapmodify against it is refused) before
// enabling fencing in production.
func BuildOlcReadOnlyLDIF(readOnly bool) string {
	val := "FALSE"
	if readOnly {
		val = "TRUE"
	}
	return "dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcReadOnly\nolcReadOnly: " + val + "\n"
}

// haOlcReadOnlyRunner is the test seam for the ldapmodify call.
var haOlcReadOnlyRunner = func(ldif string) error {
	cmd := configLDAPCommand("ldapmodify")
	cmd.Stdin = strings.NewReader(ldif)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("olcReadOnly toggle: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// ApplyOlcReadOnly toggles slapd olcReadOnly via cn=config over
// ldapi EXTERNAL, the same mechanism the syncrepl stanza writer
// uses (ha_pki.go).
func ApplyOlcReadOnly(readOnly bool) error {
	return haOlcReadOnlyRunner(BuildOlcReadOnlyLDIF(readOnly))
}

// SetFencingDirectoryReadOnly applies the F6 directory layer for
// the active backend. OpenLDAP: olcReadOnly toggle. FreeIPA/389:
// no invented toggling — 389 read-only semantics are spike-gated
// (no proven equivalent of olcReadOnly that preserves replication
// apply), so this logs the gap and reports applied=false; the
// daemon-layer fence still refuses writes. Status surfaces the
// note via HaFencingStatus.DirectoryNote.
func (d *DirectoryManager) SetFencingDirectoryReadOnly(readOnly bool) (bool, error) {
	if d.Backend() == DirectoryBackendFreeIPA {
		log.Printf("[HA fencing] FreeIPA/389 backend: directory-layer read-only is spike-gated (no proven olcReadOnly equivalent); daemon-layer fencing only, readOnly=%v not applied to 389", readOnly)
		return false, nil
	}
	if err := ApplyOlcReadOnly(readOnly); err != nil {
		return false, err
	}
	return true, nil
}

// RefreshSSSDForFencing re-renders sssd.conf so ldap_uri follows
// the fencing VIP endpoint (F5) on HA apply, even when syncrepl
// configuration is skipped (LDAP sync not configured).
func (d *DirectoryManager) RefreshSSSDForFencing() error {
	d.mu.RLock()
	baseDN, peerURI := d.baseDN, d.peerURI
	d.mu.RUnlock()
	if baseDN == "" {
		return fmt.Errorf("directory base DN unresolved; SSSD VIP render skipped")
	}
	return EnsureSSSDConfiguredWithPeer(baseDN, peerURI)
}

// FencingDirectoryNote is the status note for backends without a
// directory-layer toggle; "" for OpenLDAP.
func (d *DirectoryManager) FencingDirectoryNote() string {
	if d.Backend() == DirectoryBackendFreeIPA {
		return "freeipa/389 directory-layer read-only spike-gated; daemon-layer fencing only"
	}
	return ""
}

// AppendHaFencingAuditEvent persists one audit event as a JSON
// line (0600, append). The daemon also slog-emits every event;
// this file is the durable record (F9).
func AppendHaFencingAuditEvent(path string, ev HaFencingAuditEvent) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultHaFencingAuditPath
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, serr := f.Stat()
	if serr != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("ha fencing audit path %q is not a regular file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return fmt.Errorf("ha fencing audit path %q has unexpected link count %d", path, st.Nlink)
	}
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// parseGeneralizedTime parses LDAP generalizedTime
// (20060102150405Z, fractional/offset forms tolerated).
func parseGeneralizedTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{"20060102150405Z", "20060102150405.999999Z", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// ParseDirectorySnapshots turns ldapsearch -LLL output carrying
// entryUUID/modifyTimestamp/entryCSN into conflict snapshots.
func ParseDirectorySnapshots(raw string) []HaDirectoryEntrySnapshot {
	var out []HaDirectoryEntrySnapshot
	for _, e := range ParseLDIFEntries(raw) {
		dn := firstAttr(e, "dn")
		if dn == "" {
			continue
		}
		out = append(out, HaDirectoryEntrySnapshot{
			DN:              dn,
			EntryUUID:       firstAttr(e, "entryuuid"),
			ModifyTimestamp: parseGeneralizedTime(firstAttr(e, "modifytimestamp")),
			CSN:             firstAttr(e, "entrycsn"),
		})
	}
	return out
}

// EnumerateLocalDirectorySnapshots reads per-entry snapshots from
// the local slapd with the daemon bind identity (the CRUD path).
func (d *DirectoryManager) EnumerateLocalDirectorySnapshots(ctx context.Context) ([]HaDirectoryEntrySnapshot, error) {
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()
	if baseDN == "" {
		return nil, fmt.Errorf("directory base DN unresolved")
	}
	cmd, err := d.ldapCommand("ldapsearch", "-LLL", "-o", "ldif-wrap=no", "-b", baseDN, "(objectClass=*)", "entryUUID", "modifyTimestamp", "entryCSN")
	if err != nil {
		return nil, err
	}
	cmd2 := exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)
	cmd2.Env = cmd.Env
	out, err := cmd2.Output()
	if err != nil {
		return nil, fmt.Errorf("local snapshot enumeration: %w", err)
	}
	return ParseDirectorySnapshots(string(out)), nil
}

// EnumeratePeerDirectorySnapshots reads snapshots from a peer over
// ldaps with the replicator identity, mirroring the contextCSN
// probe in GetStatus. GAP: tombstones (deleted entries) are not
// enumerated — that needs the syncprov accesslog / cn=accesslog
// read, which is live-cluster wiring; deletion conflicts against
// a missing entry therefore surface only when the peer still
// carries a tombstone entry in the main DIT (it normally does
// not). Both-modified detection is complete; deletion detection
// is best-effort until the accesslog read is lab-proven.
func (d *DirectoryManager) EnumeratePeerDirectorySnapshots(ctx context.Context, peerURI string) ([]HaDirectoryEntrySnapshot, error) {
	d.mu.RLock()
	baseDN := d.baseDN
	d.mu.RUnlock()
	if baseDN == "" || strings.TrimSpace(peerURI) == "" {
		return nil, fmt.Errorf("peer snapshot enumeration needs base DN and peer URI")
	}
	// Replicator credential via a 0600 temp file, as in GetStatus.
	pass, err := os.ReadFile(LDAPReplPassFile)
	if err != nil {
		return nil, fmt.Errorf("replicator credential: %w", err)
	}
	tmp, err := os.CreateTemp("", "axonwall-repl-*.pw")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.WriteString(strings.TrimSpace(string(pass))); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()
	cmd := exec.CommandContext(ctx, "ldapsearch", "-LLL", "-o", "ldif-wrap=no", "-x", "-H", peerURI, "-D", "cn=replicator,"+baseDN, "-y", tmpPath, "-b", baseDN, "(objectClass=*)", "entryUUID", "modifyTimestamp", "entryCSN")
	cmd.Env = append(os.Environ(), "LDAPTLS_CACERT="+HAPKICACertPath)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("peer snapshot enumeration: %w", err)
	}
	return ParseDirectorySnapshots(string(out)), nil
}
