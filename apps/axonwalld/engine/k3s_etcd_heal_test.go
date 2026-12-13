package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRewriteClusterInitToPeerIfDbAbsent(t *testing.T) {
	tmp := t.TempDir()
	tokPath := filepath.Join(tmp, "k3s-join.token")
	if err := os.WriteFile(tokPath, []byte("K10test::server:secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	missingEtcd := filepath.Join(tmp, "etcd-missing")
	existingEtcd := filepath.Join(tmp, "etcd-present")
	if err := os.MkdirAll(existingEtcd, 0700); err != nil {
		t.Fatal(err)
	}

	baseYaml := "node-ip: \"10.80.0.202\"\ncluster-init: true\ndisable:\n  - local-storage\n"

	// 1. Rewrites when etcd DB is absent and peer is reachable.
	got, changed := rewriteClusterInitToPeerIfDbAbsent(baseYaml, "10.80.0.203", tokPath, missingEtcd, func(string) bool { return true })
	if !changed {
		t.Fatalf("expected cluster-init rewrite when etcd dir is absent and peer is reachable")
	}
	if strings.Contains(got, "cluster-init: true") {
		t.Fatalf("expected cluster-init: true to be removed, got:\n%s", got)
	}
	if !strings.Contains(got, `server: "https://10.80.0.203:6443"`) || !strings.Contains(got, `token-file:`) {
		t.Fatalf("expected server and token-file in rewritten config, got:\n%s", got)
	}

	// 2. Preserves cluster-init when local etcd DB already exists.
	if _, changed := rewriteClusterInitToPeerIfDbAbsent(baseYaml, "10.80.0.203", tokPath, existingEtcd, func(string) bool { return true }); changed {
		t.Fatalf("must not rewrite cluster-init when local etcd DB already exists")
	}

	// 3. Preserves cluster-init when peer is unreachable.
	if _, changed := rewriteClusterInitToPeerIfDbAbsent(baseYaml, "10.80.0.203", tokPath, missingEtcd, func(string) bool { return false }); changed {
		t.Fatalf("must not rewrite cluster-init when peer is unreachable")
	}
}

func TestMaybeHealEtcdRaftCommitPanic_QuorumSafeAndHeals(t *testing.T) {
	tmp := t.TempDir()
	etcdDir := filepath.Join(tmp, "etcd")
	if err := os.MkdirAll(etcdDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("node-ip: \"10.80.0.202\"\ncluster-init: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(tmp, "k3s-join.token")
	if err := os.WriteFile(tokPath, []byte("K10test::server:secret\n"), 0600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 13, 19, 51, 30, 0, time.UTC)
	var stopped, started bool
	var removedID string

	healed, err := MaybeHealEtcdRaftCommitPanic("10.80.0.203", K3sEtcdHealHooks{
		Now:                func() time.Time { return now },
		IsPeerAPIReachable: func(string) bool { return true },
		RecentPanicTimes: func() []time.Time {
			return []time.Time{now.Add(-60 * time.Second), now.Add(-30 * time.Second), now.Add(-5 * time.Second)}
		},
		ListEtcdMembers: func(string) ([]K3sEtcdMember, error) {
			return []K3sEtcdMember{
				{ID: "aaa", Name: "klaxon", PeerURLs: []string{"https://10.80.0.202:2380"}},
				{ID: "bbb", Name: "saxon", PeerURLs: []string{"https://10.80.0.203:2380"}},
				{ID: "ccc", Name: "prize-hammer", PeerURLs: []string{"https://10.80.0.214:2380"}},
			}, nil
		},
		RemoveEtcdMember: func(_ string, id string) error {
			removedID = id
			return nil
		},
		StopK3s:        func() error { stopped = true; return nil },
		StartK3s:       func() error { started = true; return nil },
		EtcdDataDir:    etcdDir,
		ConfigYamlPath: cfgPath,
		JoinTokenPath:  tokPath,
		LocalNodeIP:    "10.80.0.202",
	})
	if err != nil || !healed {
		t.Fatalf("expected heal to succeed, got healed=%v err=%v", healed, err)
	}
	if !stopped || !started || removedID != "aaa" {
		t.Fatalf("unexpected heal actions: stopped=%v started=%v removedID=%q", stopped, started, removedID)
	}
	if _, err := os.Stat(etcdDir); !os.IsNotExist(err) {
		t.Fatalf("expected original etcd dir to be moved aside")
	}
	rawCfg, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(rawCfg), `server: "https://10.80.0.203:6443"`) {
		t.Fatalf("expected config.yaml to be rewritten to peer server, got:\n%s", string(rawCfg))
	}
}

func TestMaybeHealEtcdRaftCommitPanic_RefusesWithoutQuorum(t *testing.T) {
	now := time.Now()
	healed, err := MaybeHealEtcdRaftCommitPanic("10.80.0.203", K3sEtcdHealHooks{
		Now:                func() time.Time { return now },
		IsPeerAPIReachable: func(string) bool { return true },
		RecentPanicTimes: func() []time.Time {
			return []time.Time{now.Add(-40 * time.Second), now.Add(-20 * time.Second), now.Add(-5 * time.Second)}
		},
		ListEtcdMembers: func(string) ([]K3sEtcdMember, error) {
			return []K3sEtcdMember{
				{ID: "aaa", Name: "klaxon", PeerURLs: []string{"https://10.80.0.202:2380"}},
				{ID: "bbb", Name: "saxon", PeerURLs: []string{"https://10.80.0.203:2380"}},
			}, nil
		},
		RemoveEtcdMember: func(string, string) error {
			t.Fatalf("must not remove member when quorum would drop below 2")
			return nil
		},
		LocalNodeIP: "10.80.0.202",
	})
	if healed || err == nil || !strings.Contains(err.Error(), "quorum") {
		t.Fatalf("expected quorum refusal, got healed=%v err=%v", healed, err)
	}
}

func TestMaybeHealEtcdRaftCommitPanic_IgnoresBelowThreshold(t *testing.T) {
	now := time.Now()
	healed, err := MaybeHealEtcdRaftCommitPanic("10.80.0.203", K3sEtcdHealHooks{
		Now: func() time.Time { return now },
		RecentPanicTimes: func() []time.Time {
			return []time.Time{now.Add(-20 * time.Second), now.Add(-5 * time.Second)}
		},
	})
	if healed || err != nil {
		t.Fatalf("expected no-op below 3 panics, got healed=%v err=%v", healed, err)
	}
}
