package engine

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// K3sEtcdMember represents a voting or learner member in the embedded K3s etcd cluster.
type K3sEtcdMember struct {
	ID        string
	Name      string
	PeerURLs  []string
	IsLearner bool
}

// K3sEtcdHealHooks abstracts filesystem, service, journal, and etcd member operations
// so the split-brain guard and raft self-healer can be thoroughly unit tested.
type K3sEtcdHealHooks struct {
	Now                func() time.Time
	IsPeerAPIReachable func(peerIP string) bool
	RecentPanicTimes   func() []time.Time
	ListEtcdMembers    func(peerIP string) ([]K3sEtcdMember, error)
	RemoveEtcdMember   func(peerIP, memberID string) error
	StopK3s            func() error
	StartK3s           func() error
	EtcdDataDir        string
	ConfigYamlPath     string
	JoinTokenPath      string
	LocalNodeIP        string
}

// isK3sPeerAPIReachable probes https://<peerIP>:6443/healthz with a short timeout
// to confirm a live control-plane peer is already serving the cluster.
func isK3sPeerAPIReachable(peerIP string) bool {
	clean := strings.TrimSpace(peerIP)
	if clean == "" || net.ParseIP(clean) == nil {
		return false
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // liveness probe only; join uses CA-pinned token
		},
	}
	resp, err := client.Get(fmt.Sprintf("https://%s/healthz", net.JoinHostPort(clean, "6443")))
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	// K3s API returns 200 OK or 401 Unauthorized when healthy and serving TLS.
	return resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized
}

// rewriteClusterInitToPeerIfDbAbsent prevents an original bootstrap node (whose
// config.yaml still contains `cluster-init: true`) from creating a split-brain
// single-node cluster if its local etcd directory is absent while a healthy HA
// peer is already serving :6443.
func rewriteClusterInitToPeerIfDbAbsent(
	configYaml string,
	peerIP string,
	tokenPath string,
	etcdDir string,
	peerReachable func(string) bool,
) (string, bool) {
	if configYaml == "" || strings.TrimSpace(peerIP) == "" {
		return configYaml, false
	}
	if k3sConfigJoinsRemoteServer(configYaml) {
		return configYaml, false
	}
	if !strings.Contains(configYaml, "cluster-init: true") {
		return configYaml, false
	}
	if _, err := os.Stat(etcdDir); err == nil {
		// Local etcd DB already exists; do not alter an active cluster-init node.
		return configYaml, false
	}
	if tok, err := os.ReadFile(tokenPath); err != nil || strings.TrimSpace(string(tok)) == "" {
		return configYaml, false
	}
	if peerReachable == nil {
		peerReachable = isK3sPeerAPIReachable
	}
	if !peerReachable(peerIP) {
		return configYaml, false
	}

	serverLine := fmt.Sprintf("server: \"https://%s\"", net.JoinHostPort(strings.TrimSpace(peerIP), "6443"))
	tokenLine := fmt.Sprintf("token-file: %q", tokenPath)
	updated := strings.Replace(configYaml, "cluster-init: true", serverLine+"\n"+tokenLine, 1)
	return updated, updated != configYaml
}

// MaybeHealEtcdRaftCommitPanic detects repeated etcd/raft `commitTo` panics
// (>= 3 crashes within 90 seconds), verifies quorum safety (>= 2 other voting
// members will remain), backs up the local corrupt etcd directory, removes this
// node's stale etcd member from the healthy peer, ensures config.yaml joins the
// peer (never `cluster-init: true`), and restarts k3s.service.
func MaybeHealEtcdRaftCommitPanic(peerIP string, hooks K3sEtcdHealHooks) (bool, error) {
	cleanPeer := strings.TrimSpace(peerIP)
	if cleanPeer == "" {
		return false, nil
	}
	nowFn := hooks.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	// 1. Require >= 3 etcd/raft commitTo panics within the last 90 seconds.
	if hooks.RecentPanicTimes == nil {
		return false, nil
	}
	recent := 0
	cutoff := now.Add(-90 * time.Second)
	for _, ts := range hooks.RecentPanicTimes() {
		if !ts.Before(cutoff) && !ts.After(now.Add(5*time.Second)) {
			recent++
		}
	}
	if recent < 3 {
		return false, nil
	}

	// 2. Verify peer API is reachable and cluster quorum will remain intact.
	peerCheck := hooks.IsPeerAPIReachable
	if peerCheck == nil {
		peerCheck = isK3sPeerAPIReachable
	}
	if !peerCheck(cleanPeer) {
		return false, fmt.Errorf("etcd raft self-heal aborted: peer %s:6443 is unreachable", cleanPeer)
	}
	if hooks.ListEtcdMembers == nil || hooks.RemoveEtcdMember == nil {
		return false, fmt.Errorf("etcd raft self-heal aborted: etcd member hooks not configured")
	}

	members, err := hooks.ListEtcdMembers(cleanPeer)
	if err != nil {
		return false, fmt.Errorf("etcd raft self-heal aborted: failed to list etcd members on %s: %w", cleanPeer, err)
	}

	localIP := strings.TrimSpace(hooks.LocalNodeIP)
	var selfMemberID string
	otherVoters := 0
	for _, m := range members {
		isSelf := false
		for _, u := range m.PeerURLs {
			if localIP != "" && strings.Contains(u, localIP) {
				isSelf = true
				break
			}
		}
		if isSelf {
			selfMemberID = m.ID
			continue
		}
		if !m.IsLearner {
			otherVoters++
		}
	}
	if selfMemberID == "" {
		return false, fmt.Errorf("etcd raft self-heal aborted: local node %q not found in etcd member list", localIP)
	}
	if otherVoters < 2 {
		return false, fmt.Errorf("etcd raft self-heal aborted: only %d other voting member(s) would remain (need >= 2 for quorum)", otherVoters)
	}

	// 3. Stop k3s, back up local etcd dir, remove stale member, rewrite cluster-init if present, restart k3s.
	if hooks.StopK3s != nil {
		if err := hooks.StopK3s(); err != nil {
			return false, fmt.Errorf("etcd raft self-heal failed stopping k3s: %w", err)
		}
	}
	etcdDir := hooks.EtcdDataDir
	if etcdDir == "" {
		etcdDir = "/var/lib/rancher/k3s/server/db/etcd"
	}
	if _, statErr := os.Stat(etcdDir); statErr == nil {
		backupDir := fmt.Sprintf("%s.corrupt.%d", etcdDir, now.Unix())
		if err := os.Rename(etcdDir, backupDir); err != nil {
			return false, fmt.Errorf("etcd raft self-heal failed backing up %s: %w", etcdDir, err)
		}
	}
	if err := hooks.RemoveEtcdMember(cleanPeer, selfMemberID); err != nil {
		return false, fmt.Errorf("etcd raft self-heal failed removing member %s: %w", selfMemberID, err)
	}

	cfgPath := hooks.ConfigYamlPath
	if cfgPath == "" {
		cfgPath = filepath.Join(k3sEtcDir, "config.yaml")
	}
	tokPath := hooks.JoinTokenPath
	if tokPath == "" {
		tokPath = filepath.Join(k3sStateDir, "k3s-join.token")
	}
	if rawCfg, rErr := os.ReadFile(cfgPath); rErr == nil {
		if rewritten, changed := rewriteClusterInitToPeerIfDbAbsent(string(rawCfg), cleanPeer, tokPath, etcdDir, peerCheck); changed {
			if wErr := os.WriteFile(cfgPath, []byte(rewritten), 0600); wErr != nil {
				return false, fmt.Errorf("etcd raft self-heal failed updating %s: %w", cfgPath, wErr)
			}
		}
	}

	if hooks.StartK3s != nil {
		if err := hooks.StartK3s(); err != nil {
			return false, fmt.Errorf("etcd raft self-heal failed starting k3s: %w", err)
		}
	}
	slog.Warn("K3s etcd raft commitTo self-heal completed", "memberId", selfMemberID, "peerIp", cleanPeer)
	return true, nil
}
