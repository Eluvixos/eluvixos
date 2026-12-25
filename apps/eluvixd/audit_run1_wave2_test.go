package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Eluvixos/eluvixos/apps/eluvixd/engine"
	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
)

func TestAuditRun1Wave2_OpenDirNoFollowRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if fd, err := openDirNoFollow(link); err == nil {
		_ = syscall.Close(fd)
		t.Fatal("expected openDirNoFollow to reject symlinked directory")
	}
	if fd, err := openDirNoFollow(filepath.Join(link, "sub")); err == nil {
		_ = syscall.Close(fd)
		t.Fatal("expected openDirNoFollow to reject symlinked parent directory")
	}
}

func TestAuditRun1Wave2_ReleaseSigningDenylist(t *testing.T) {
	for _, p := range []string{
		"/etc/eluvixos/release-signing.pub",
		"/etc/eluvixos/release-signing.d/extra.pub",
	} {
		_, err := validateBundleFiles([]*pb.BundleFile{{Path: p, Content: "x", FileMode: 0644}})
		if err == nil || !strings.Contains(err.Error(), "protected credential or PKI file") {
			t.Fatalf("expected protected-path rejection for %s, got: %v", p, err)
		}
	}
}

func TestAuditRun1Wave2_ValidateK3sManifestFile(t *testing.T) {
	evil := "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: evil-admin\nrules:\n- apiGroups: ['*']\n  resources: ['*']\n  verbs: ['*']\n"
	if err := engine.ValidateK3sManifestFile("axonwall-evil.yaml", evil); err == nil {
		t.Fatal("expected privileged ClusterRole to be rejected")
	}
	traefik := "apiVersion: helm.cattle.io/v1\nkind: HelmChartConfig\nmetadata:\n  name: traefik\n  namespace: kube-system\nspec:\n  valuesContent: |\n    service:\n      type: ClusterIP\n"
	if err := engine.ValidateK3sManifestFile("axonwall-traefik-config.yaml", traefik); err != nil {
		t.Fatalf("expected legitimate traefik exception to pass, got: %v", err)
	}
}
