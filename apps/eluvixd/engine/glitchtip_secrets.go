package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const DefaultGlitchTipSecretsPath = "/var/lib/eluvixos/secrets/glitchtip.json"

type glitchTipSecrets struct {
	PostgresPassword string `json:"postgresPassword"`
	SecretKey        string `json:"secretKey"`
}

func randomHexBytes(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func loadOrCreateGlitchTipSecrets(secretsPath string) (glitchTipSecrets, error) {
	if secretsPath == "" {
		secretsPath = DefaultGlitchTipSecretsPath
	}
	if data, err := os.ReadFile(secretsPath); err == nil {
		var s glitchTipSecrets
		if jerr := json.Unmarshal(data, &s); jerr == nil && s.PostgresPassword != "" && s.SecretKey != "" {
			return s, nil
		}
	}
	pgPass, err := randomHexBytes(32)
	if err != nil {
		return glitchTipSecrets{}, fmt.Errorf("generate glitchtip postgres password: %w", err)
	}
	secretKey, err := randomHexBytes(48)
	if err != nil {
		return glitchTipSecrets{}, fmt.Errorf("generate glitchtip secret key: %w", err)
	}
	s := glitchTipSecrets{
		PostgresPassword: pgPass,
		SecretKey:        secretKey,
	}
	if err := os.MkdirAll(filepath.Dir(secretsPath), 0700); err != nil {
		return glitchTipSecrets{}, fmt.Errorf("create glitchtip secrets dir: %w", err)
	}
	payload, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return glitchTipSecrets{}, err
	}
	if err := writeFileAtomic(atomicFileWrite{path: secretsPath, content: string(payload) + "\n", perm: 0600}); err != nil {
		return glitchTipSecrets{}, fmt.Errorf("persist glitchtip secrets: %w", err)
	}
	return s, nil
}

// RenderGlitchTipManifest substitutes __AXONWALL_GLITCHTIP_*__ placeholders in
// a compiled GlitchTip K3s manifest with CSPRNG secrets persisted at 0600.
// It fails closed if any __AXONWALL_GLITCHTIP_ placeholder remains unrendered.
func RenderGlitchTipManifest(rawYAML string, secretsPath string) (string, error) {
	if !strings.Contains(rawYAML, "__AXONWALL_GLITCHTIP_") {
		return rawYAML, nil
	}
	secrets, err := loadOrCreateGlitchTipSecrets(secretsPath)
	if err != nil {
		return "", err
	}
	replacer := strings.NewReplacer(
		`"__AXONWALL_GLITCHTIP_POSTGRES_PASSWORD__"`, strconv.Quote(secrets.PostgresPassword),
		`"__AXONWALL_GLITCHTIP_SECRET_KEY__"`, strconv.Quote(secrets.SecretKey),
		`__AXONWALL_GLITCHTIP_POSTGRES_PASSWORD__`, secrets.PostgresPassword,
		`__AXONWALL_GLITCHTIP_SECRET_KEY__`, secrets.SecretKey,
	)
	rendered := replacer.Replace(rawYAML)
	if strings.Contains(rendered, "__AXONWALL_GLITCHTIP_") {
		return "", fmt.Errorf("glitchtip manifest contains unrendered __AXONWALL_GLITCHTIP_ placeholder")
	}
	return rendered, nil
}
