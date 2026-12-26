package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	pb "github.com/Eluvixos/eluvixos/apps/eluvixd/gen/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Lab 2026-12-15: enabling gatus-ntfy/alert-stack/glitchtip
// (k3s manifests), dns-authority (/etc/bind), or fail2ban
// (/etc/fail2ban) poisoned every apply because validateBundleFiles
// had no allowlist entry for the paths their compilers emit.
func TestValidateBundleFilesLabPluginPaths(t *testing.T) {
	allowed := []string{
		"/var/lib/rancher/k3s/server/manifests/axonwall-gatus-ntfy.yaml",
		"/var/lib/rancher/k3s/server/manifests/axonwall-alert-stack.yaml",
		"/var/lib/rancher/k3s/server/manifests/axonwall-glitchtip.yaml",
		"/etc/bind/named.conf",
		"/etc/fail2ban/jail.d/axonwall.conf",
		"/etc/fail2ban/filter.d/axonwall-console.conf",
		"/var/lib/rancher/k3s/server/manifests/axonwall-beaver-loki.yaml",
		"/etc/rsyslog.d/50-axonwall-beaver.conf",
		"/etc/syslog-ng/conf.d/50-axonwall-beaver.conf",
		"/var/lib/snmp/snmpd.conf",
	}
	rancherIsSymlink := false
	if fi, lerr := os.Lstat("/var/lib/rancher"); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		rancherIsSymlink = true
	}
	const validCM = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: axonwall-test\n  namespace: monitoring\ndata:\n  k: v\n"
	for _, path := range allowed {
		content := "x"
		if strings.HasPrefix(path, "/var/lib/rancher/k3s/server/manifests/") {
			content = validCM
		}
		_, err := validateBundleFiles([]*pb.BundleFile{{Path: path, Content: content, FileMode: 0644}})
		if rancherIsSymlink && strings.HasPrefix(path, "/var/lib/rancher/") {
			if err == nil || strings.Contains(err.Error(), "disallowed destination file path") || !strings.Contains(err.Error(), `unsafe directory component "rancher"`) {
				t.Errorf("expected %s to pass allowlist and fail symlink guard on symlinked /var/lib/rancher, got: %v", path, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("expected %s to be allowed, got: %v", path, err)
		}
	}

	denied := []string{
		// Only direct-child axonwall-*.yaml manifests may land in
		// the k3s manifests dir.
		"/var/lib/rancher/k3s/server/manifests/evil.yaml",
		"/var/lib/rancher/k3s/server/manifests/axonwall-evil.yml",
		"/var/lib/rancher/k3s/server/manifests/sub/axonwall-x.yaml",
		"/var/lib/rancher/k3s/server/manifests/../config.yaml",
		"/etc/bind-evil/named.conf",
		"/etc/fail2ban-evil/jail.conf",
		"/var/lib/snmp/evil.conf",
	}
	for _, path := range denied {
		_, err := validateBundleFiles([]*pb.BundleFile{{Path: path, Content: "x", FileMode: 0644}})
		if err == nil {
			t.Errorf("expected %s to be rejected", path)
			continue
		}
		if !strings.Contains(err.Error(), "disallowed destination file path") {
			t.Errorf("rejection for %s should name the disallowed path, got: %v", path, err)
		}
	}
}

// The apply HTTP handler must surface the disallowed path to the
// operator instead of an opaque "internal server error".
func TestHTTPErrorDaemonStatusSurfacesPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/apply", nil)
	rec := httptest.NewRecorder()
	httpErrorDaemonStatus(rec, req, status.Errorf(codes.PermissionDenied, "disallowed destination file path: /etc/bind/named.conf"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "/etc/bind/named.conf") {
		t.Fatalf("expected body to name the path, got: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	httpErrorDaemonStatus(rec, req, status.Error(codes.Internal, "secret internal detail"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for internal errors, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret internal detail") {
		t.Fatalf("internal error detail must not leak, got: %s", rec.Body.String())
	}
}
