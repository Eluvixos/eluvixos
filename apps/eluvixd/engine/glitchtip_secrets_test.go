package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGlitchTipSecretsRenderAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets", "glitchtip.json")

	raw := `apiVersion: v1
kind: Secret
metadata:
  name: glitchtip-secrets
  namespace: monitoring
type: Opaque
stringData:
  POSTGRES_PASSWORD: "__AXONWALL_GLITCHTIP_POSTGRES_PASSWORD__"
  SECRET_KEY: "__AXONWALL_GLITCHTIP_SECRET_KEY__"
  DATABASE_URL: "postgres://glitchtip:__AXONWALL_GLITCHTIP_POSTGRES_PASSWORD__@glitchtip-postgres.monitoring.svc.cluster.local:5432/glitchtip"
`
	rendered1, err := RenderGlitchTipManifest(raw, secretsPath)
	if err != nil {
		t.Fatalf("first render failed: %v", err)
	}
	if strings.Contains(rendered1, "__AXONWALL_GLITCHTIP_") {
		t.Fatalf("placeholder remained in rendered manifest:\n%s", rendered1)
	}

	fi, err := os.Stat(secretsPath)
	if err != nil {
		t.Fatalf("secrets file missing: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("expected secrets mode 0600, got %04o", fi.Mode().Perm())
	}

	// Idempotent reload produces identical manifest.
	rendered2, err := RenderGlitchTipManifest(raw, secretsPath)
	if err != nil {
		t.Fatalf("second render failed: %v", err)
	}
	if rendered1 != rendered2 {
		t.Fatalf("expected idempotent secret substitution")
	}

	// Unknown placeholder fails closed.
	if _, err := RenderGlitchTipManifest(`FOO: "__AXONWALL_GLITCHTIP_UNKNOWN__"`, secretsPath); err == nil {
		t.Fatalf("expected error for unknown GlitchTip placeholder")
	}
}
