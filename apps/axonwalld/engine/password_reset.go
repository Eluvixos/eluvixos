package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const DefaultPasswordResetTokensPath = "/etc/axonwall/managed/password_reset_tokens.json"

type PasswordResetTokenRecord struct {
	ID        string `json:"id"`
	TokenHash string `json:"tokenHash"`
	Username  string `json:"username"`
	CreatedBy string `json:"createdBy"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

type PasswordResetTokenSummary struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	CreatedBy string `json:"createdBy"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

type CreatedPasswordResetToken struct {
	ID        string `json:"id"`
	Token     string `json:"token"`
	Username  string `json:"username"`
	CreatedBy string `json:"createdBy"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

type PasswordResetTokenManager struct {
	mu       sync.Mutex
	filePath string
	nowFn    func() time.Time
}

func NewPasswordResetTokenManager(filePath string) *PasswordResetTokenManager {
	if strings.TrimSpace(filePath) == "" {
		filePath = DefaultPasswordResetTokensPath
	}
	return &PasswordResetTokenManager{
		filePath: filePath,
		nowFn:    time.Now,
	}
}

func hashResetToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (m *PasswordResetTokenManager) loadLocked() ([]PasswordResetTokenRecord, error) {
	data, err := os.ReadFile(m.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	var records []PasswordResetTokenRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("parse password reset tokens: %w", err)
	}
	return records, nil
}

func (m *PasswordResetTokenManager) saveLocked(records []PasswordResetTokenRecord) error {
	dir := filepath.Dir(m.filePath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".reset-tokens-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, m.filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func pruneExpiredLocked(records []PasswordResetTokenRecord, nowUnix int64) []PasswordResetTokenRecord {
	active := make([]PasswordResetTokenRecord, 0, len(records))
	for _, r := range records {
		if r.ExpiresAt > nowUnix {
			active = append(active, r)
		}
	}
	return active
}

func (m *PasswordResetTokenManager) CreateToken(username, createdBy string, ttlMinutes int) (*CreatedPasswordResetToken, error) {
	username = strings.TrimSpace(username)
	if !validUsernameRegex.MatchString(username) {
		return nil, fmt.Errorf("invalid username %q", username)
	}
	if ttlMinutes < 5 {
		ttlMinutes = 30
	}
	if ttlMinutes > 1440 {
		ttlMinutes = 1440
	}
	createdBy = strings.TrimSpace(createdBy)
	if createdBy == "" {
		createdBy = "admin"
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, err
	}
	rawToken := base64.RawURLEncoding.EncodeToString(rawBytes)

	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, err
	}
	id := "rst_" + hex.EncodeToString(idBytes)

	now := m.nowFn().Unix()
	expiresAt := now + int64(ttlMinutes*60)

	m.mu.Lock()
	defer m.mu.Unlock()

	records, err := m.loadLocked()
	if err != nil {
		return nil, err
	}
	records = pruneExpiredLocked(records, now)
	records = append(records, PasswordResetTokenRecord{
		ID:        id,
		TokenHash: hashResetToken(rawToken),
		Username:  username,
		CreatedBy: createdBy,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	})
	if err := m.saveLocked(records); err != nil {
		return nil, err
	}

	return &CreatedPasswordResetToken{
		ID:        id,
		Token:     rawToken,
		Username:  username,
		CreatedBy: createdBy,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}, nil
}

func (m *PasswordResetTokenManager) ListActiveTokens() ([]PasswordResetTokenSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn().Unix()
	records, err := m.loadLocked()
	if err != nil {
		return nil, err
	}
	active := pruneExpiredLocked(records, now)
	if len(active) != len(records) {
		_ = m.saveLocked(active)
	}
	out := make([]PasswordResetTokenSummary, 0, len(active))
	for _, r := range active {
		out = append(out, PasswordResetTokenSummary{
			ID:        r.ID,
			Username:  r.Username,
			CreatedBy: r.CreatedBy,
			CreatedAt: r.CreatedAt,
			ExpiresAt: r.ExpiresAt,
		})
	}
	return out, nil
}

func (m *PasswordResetTokenManager) RevokeToken(id string) (bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn().Unix()
	records, err := m.loadLocked()
	if err != nil {
		return false, err
	}
	active := pruneExpiredLocked(records, now)
	kept := make([]PasswordResetTokenRecord, 0, len(active))
	removed := false
	for _, r := range active {
		if r.ID == id {
			removed = true
			continue
		}
		kept = append(kept, r)
	}
	if removed || len(active) != len(records) {
		if err := m.saveLocked(kept); err != nil {
			return false, err
		}
	}
	return removed, nil
}

func (m *PasswordResetTokenManager) findMatchingIndexLocked(records []PasswordResetTokenRecord, rawToken string) int {
	targetHash := hashResetToken(strings.TrimSpace(rawToken))
	matchIdx := -1
	for i, r := range records {
		if subtle.ConstantTimeCompare([]byte(r.TokenHash), []byte(targetHash)) == 1 {
			matchIdx = i
		}
	}
	return matchIdx
}

func (m *PasswordResetTokenManager) ValidateToken(rawToken string) (string, int64, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return "", 0, fmt.Errorf("reset token is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn().Unix()
	records, err := m.loadLocked()
	if err != nil {
		return "", 0, err
	}
	active := pruneExpiredLocked(records, now)
	if len(active) != len(records) {
		_ = m.saveLocked(active)
	}
	idx := m.findMatchingIndexLocked(active, rawToken)
	if idx < 0 {
		return "", 0, fmt.Errorf("invalid or expired password reset token")
	}
	return active[idx].Username, active[idx].ExpiresAt, nil
}

func (m *PasswordResetTokenManager) RedeemToken(
	rawToken, newPassword string,
	validatePassword func(string) error,
	applyPassword func(username, newPassword string) error,
) (string, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return "", fmt.Errorf("reset token is required")
	}
	if validatePassword != nil {
		if err := validatePassword(newPassword); err != nil {
			return "", err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn().Unix()
	records, err := m.loadLocked()
	if err != nil {
		return "", err
	}
	active := pruneExpiredLocked(records, now)
	idx := m.findMatchingIndexLocked(active, rawToken)
	if idx < 0 {
		if len(active) != len(records) {
			_ = m.saveLocked(active)
		}
		return "", fmt.Errorf("invalid or expired password reset token")
	}
	username := active[idx].Username
	// Consume single-use token before applying the password so concurrent
	// requests cannot redeem the same link twice.
	remaining := append([]PasswordResetTokenRecord{}, active[:idx]...)
	remaining = append(remaining, active[idx+1:]...)
	if err := m.saveLocked(remaining); err != nil {
		return "", err
	}
	if err := applyPassword(username, newPassword); err != nil {
		return "", err
	}
	return username, nil
}
