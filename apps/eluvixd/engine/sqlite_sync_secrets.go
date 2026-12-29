package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Overridable paths for hermetic unit tests.
var (
	serviceSecretsNetboxPath   = "/etc/eluvixos/netbox/secrets.json"
	serviceSecretsLibrenmsPath = "/etc/eluvixos/librenms/secrets.json"
)

// SyncServiceSecretsResponse carries the active MASTER node's shared LDAP
// plugin credentials, binding files, DeckNexus bind secret, and app
// secrets.json payloads to BACKUP nodes over verified mTLS only.
type SyncServiceSecretsResponse struct {
	Timestamp           int64             `json:"timestamp"`
	LDAPPluginSecrets   map[string]string `json:"ldapPluginSecrets,omitempty"`
	LDAPPluginBindings  map[string]string `json:"ldapPluginBindings,omitempty"`
	DecknexusBindSecret string            `json:"decknexusBindSecret,omitempty"`
	NetboxSecretsJSON   string            `json:"netboxSecretsJson,omitempty"`
	LibrenmsSecretsJSON string            `json:"librenmsSecretsJson,omitempty"`
}

func isValidPluginBindingFilename(name string) bool {
	var id string
	switch {
	case strings.HasSuffix(name, ".json"):
		id = strings.TrimSuffix(name, ".json")
	case strings.HasSuffix(name, ".env"):
		id = strings.TrimSuffix(name, ".env")
	default:
		return false
	}
	return isValidPluginLDAPID(id)
}

func collectLocalServiceSecrets() SyncServiceSecretsResponse {
	resp := SyncServiceSecretsResponse{
		Timestamp:          time.Now().Unix(),
		LDAPPluginSecrets:  collectLDAPPluginSecretFiles(),
		LDAPPluginBindings: collectLDAPPluginBindingFiles(),
	}
	if raw, err := os.ReadFile(decknexusBindSecretPath); err == nil {
		if trimmed := strings.TrimSpace(string(raw)); len(trimmed) >= 16 {
			resp.DecknexusBindSecret = trimmed
		}
	}
	if raw, err := os.ReadFile(serviceSecretsNetboxPath); err == nil && json.Valid(raw) {
		resp.NetboxSecretsJSON = string(raw)
	}
	if raw, err := os.ReadFile(serviceSecretsLibrenmsPath); err == nil && json.Valid(raw) {
		resp.LibrenmsSecretsJSON = string(raw)
	}
	return resp
}

func collectLDAPPluginSecretFiles() map[string]string {
	entries, err := os.ReadDir(ldapPluginSecretsDir)
	if err != nil {
		return nil
	}
	out := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pw") {
			continue
		}
		pluginID := strings.TrimSuffix(entry.Name(), ".pw")
		if !isValidPluginLDAPID(pluginID) {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(ldapPluginSecretsDir, entry.Name()))
		if rerr != nil {
			continue
		}
		if trimmed := strings.TrimSpace(string(raw)); len(trimmed) >= 16 {
			out[pluginID] = trimmed
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func collectLDAPPluginBindingFiles() map[string]string {
	entries, err := os.ReadDir(ldapPluginClientsDir)
	if err != nil {
		return nil
	}
	out := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() || !isValidPluginBindingFilename(entry.Name()) {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(ldapPluginClientsDir, entry.Name()))
		if rerr != nil || len(raw) == 0 {
			continue
		}
		out[entry.Name()] = string(raw)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func serviceSecretsContentHash(payload SyncServiceSecretsResponse) string {
	payload.Timestamp = 0
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func writeIfBytesChanged(path string, data []byte, defaultPerm os.FileMode, keepExistingMode bool) error {
	perm := defaultPerm
	if keepExistingMode {
		if info, err := os.Stat(path); err == nil {
			perm = info.Mode().Perm()
		}
	}
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	return writeSecretFile(path, data, perm)
}

func applySyncedServiceSecrets(payload SyncServiceSecretsResponse) error {
	for pluginID, secret := range payload.LDAPPluginSecrets {
		if !isValidPluginLDAPID(pluginID) {
			return fmt.Errorf("invalid plugin LDAP secret identifier %q", pluginID)
		}
		trimmed := strings.TrimSpace(secret)
		if len(trimmed) < 16 {
			continue
		}
		target := filepath.Join(ldapPluginSecretsDir, pluginID+".pw")
		if err := writeIfBytesChanged(target, []byte(trimmed), 0600, false); err != nil {
			return fmt.Errorf("write synced plugin secret %s: %w", pluginID, err)
		}
	}
	for name, content := range payload.LDAPPluginBindings {
		if !isValidPluginBindingFilename(name) {
			return fmt.Errorf("invalid plugin LDAP binding filename %q", name)
		}
		target := filepath.Join(ldapPluginClientsDir, name)
		if err := writeIfBytesChanged(target, []byte(content), 0640, true); err != nil {
			return fmt.Errorf("write synced plugin binding %s: %w", name, err)
		}
	}
	if trimmed := strings.TrimSpace(payload.DecknexusBindSecret); len(trimmed) >= 16 {
		if err := writeIfBytesChanged(decknexusBindSecretPath, []byte(trimmed), 0640, true); err != nil {
			return fmt.Errorf("write synced decknexus bind secret: %w", err)
		}
	}
	if payload.NetboxSecretsJSON != "" {
		if !json.Valid([]byte(payload.NetboxSecretsJSON)) {
			return fmt.Errorf("synced netbox secrets.json is not valid JSON")
		}
		if err := writeIfBytesChanged(serviceSecretsNetboxPath, []byte(payload.NetboxSecretsJSON), 0600, true); err != nil {
			return fmt.Errorf("write synced netbox secrets.json: %w", err)
		}
	}
	if payload.LibrenmsSecretsJSON != "" {
		if !json.Valid([]byte(payload.LibrenmsSecretsJSON)) {
			return fmt.Errorf("synced librenms secrets.json is not valid JSON")
		}
		if err := writeIfBytesChanged(serviceSecretsLibrenmsPath, []byte(payload.LibrenmsSecretsJSON), 0600, true); err != nil {
			return fmt.Errorf("write synced librenms secrets.json: %w", err)
		}
	}
	return nil
}

func (m *SqliteSyncManager) handleSyncServiceSecrets(w http.ResponseWriter, r *http.Request) {
	if !m.authorized(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	payload := collectLocalServiceSecrets()
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "Failed to encode service secrets payload", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(data)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-SHA256", hex.EncodeToString(sum[:]))
	if sig, err := haSignPayloadDigest(sum[:]); err == nil {
		w.Header().Set("X-Axonwall-Payload-Signature", sig)
	}
	_, _ = w.Write(data)
}

func (m *SqliteSyncManager) syncServiceSecretsFromPeer(peerPort int, client *http.Client, scheme string, stopCh <-chan struct{}, pollerCtx context.Context) {
	if scheme != "https" {
		// Refuse to transmit shared service credentials over plain HTTP.
		return
	}
	m.mu.Lock()
	peerAddr := m.activePeerLocked()
	authToken := m.cfg.AuthToken
	lastSha := m.lastServiceSecretsSha
	m.mu.Unlock()
	if peerAddr == "" {
		return
	}

	syncURL := fmt.Sprintf("https://%s/api/v1/sync/service-secrets", net.JoinHostPort(peerAddr, strconv.Itoa(peerPort)))
	req, err := http.NewRequestWithContext(pollerCtx, http.MethodGet, syncURL, nil)
	if err != nil {
		return
	}
	if authToken != "" {
		req.Header.Set("X-Axonwall-Sync-Token", authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil || len(body) == 0 {
		return
	}
	sum := sha256.Sum256(body)
	actualSha := hex.EncodeToString(sum[:])
	if peerSha := strings.TrimSpace(resp.Header.Get("X-Checksum-SHA256")); peerSha != "" && peerSha != actualSha {
		slog.Warn("Peer service secrets checksum mismatch, skipping sync", "peerSha", peerSha, "actualSha", actualSha)
		return
	}
	if err := m.verifyPeerPayload("service-secrets", sum[:], resp.Header.Get("X-Axonwall-Payload-Signature")); err != nil {
		slog.Warn("Peer service secrets signature check failed, skipping sync", "error", err)
		return
	}
	if pollerStopped(stopCh) {
		return
	}

	var parsed SyncServiceSecretsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		slog.Warn("Peer service secrets JSON parse failed", "error", err)
		return
	}
	contentSha := serviceSecretsContentHash(parsed)
	if lastSha == contentSha {
		return
	}
	if err := applySyncedServiceSecrets(parsed); err != nil {
		slog.Warn("Failed to apply synced service secrets from peer", "error", err)
		return
	}
	m.mu.Lock()
	m.lastServiceSecretsSha = contentSha
	m.mu.Unlock()
	slog.Info("HA sync: converged LDAP plugin and app service secrets from active master", "peer", peerAddr)
}
