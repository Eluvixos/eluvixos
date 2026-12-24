package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultDexConnectorID = "axonwall-ldap"
	DefaultVigilGroupName = "vigil"
	scimSchemaUser        = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimSchemaGroup       = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimSchemaPatchOp     = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

var vigilRoleGroupOrder = []string{
	"axonwall-admin",
	"vigilante-admin",
	"axonwall-operator",
	"vigilante-operator",
	"axonwall-readonly",
	"vigilante-readonly",
	"vigil",
}

// vigilScimConfigPath is a var so tests can redirect the config file location.
var vigilScimConfigPath = "/var/lib/eluvixos/vigilante/vigil-scim.json"

// VigilSyncConfig configures how axonwalld pushes OpenLDAP vigil-group changes
// into Vigil SOC's SCIM 2.0 endpoint.
type VigilSyncConfig struct {
	Enabled        bool   `json:"enabled"`
	ScimBaseURL    string `json:"scimBaseUrl"`
	FallbackURL    string `json:"fallbackUrl,omitempty"`
	ScimToken      string `json:"scimToken"`
	DexConnectorID string `json:"dexConnectorId,omitempty"`
	VigilGroup     string `json:"vigilGroup,omitempty"`
	Domain         string `json:"domain,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	CAFile         string `json:"caFile,omitempty"`
	HostHeader     string `json:"hostHeader,omitempty"`
	UpdatedAt      string `json:"updatedAt,omitempty"`
}

// VigilSyncResult summarizes one SCIM 2.0 reconciliation pass.
type VigilSyncResult struct {
	DesiredUsers int      `json:"desiredUsers"`
	Created      int      `json:"created"`
	Reactivated  int      `json:"reactivated"`
	Updated      int      `json:"updated"`
	Deactivated  int      `json:"deactivated"`
	GroupsSynced int      `json:"groupsSynced"`
	Skipped      int      `json:"skipped"`
	Warnings     []string `json:"warnings,omitempty"`
}

// VigilSyncStatus reports live configuration and last sync state for Vigil SOC.
type VigilSyncStatus struct {
	Configured    bool             `json:"configured"`
	Enabled       bool             `json:"enabled"`
	Namespace     string           `json:"namespace,omitempty"`
	Domain        string           `json:"domain,omitempty"`
	VigilGroup    string           `json:"vigilGroup"`
	ScimBaseURL   string           `json:"scimBaseUrl,omitempty"`
	Running       bool             `json:"running"`
	LastReason    string           `json:"lastReason,omitempty"`
	LastAttemptAt string           `json:"lastAttemptAt,omitempty"`
	LastSuccessAt string           `json:"lastSuccessAt,omitempty"`
	LastError     string           `json:"lastError,omitempty"`
	LastSummary   *VigilSyncResult `json:"lastSummary,omitempty"`
}

// EncodeDexSubject encodes Dex's IDTokenSubject protobuf message:
//
//	message IDTokenSubject { string user_id = 1; string conn_id = 2; }
//
// using unpadded URL-safe base64 (RFC 4648 §5), matching dexidp/dex/server/internal/codec.go.
func EncodeDexSubject(userID, connID string) string {
	var buf []byte
	buf = appendProtoString(buf, 1, userID)
	buf = appendProtoString(buf, 2, connID)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func appendProtoString(dst []byte, fieldNum uint64, val string) []byte {
	b := []byte(val)
	if len(b) == 0 {
		return dst
	}
	tag := (fieldNum << 3) | 2 // wire type 2 (length-delimited)
	dst = binary.AppendUvarint(dst, tag)
	dst = binary.AppendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

type scimUser struct {
	ID          string `json:"id"`
	ExternalID  string `json:"externalId"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Name        struct {
		Formatted string `json:"formatted"`
	} `json:"name"`
	Emails []struct {
		Value   string `json:"value"`
		Type    string `json:"type"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
	Active bool `json:"active"`
	Meta   struct {
		Version string `json:"version"`
	} `json:"meta"`
}

type scimGroupMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

type scimGroup struct {
	ID          string            `json:"id"`
	ExternalID  string            `json:"externalId"`
	DisplayName string            `json:"displayName"`
	Members     []scimGroupMember `json:"members"`
	Meta        struct {
		Version string `json:"version"`
	} `json:"meta"`
}

type scimListResponse[T any] struct {
	TotalResults int `json:"totalResults"`
	StartIndex   int `json:"startIndex"`
	ItemsPerPage int `json:"itemsPerPage"`
	Resources    []T `json:"Resources"`
}

type scimErrorBody struct {
	Detail   string `json:"detail"`
	ScimType string `json:"scimType"`
	Status   string `json:"status"`
}

type scimHTTPStatusError struct {
	StatusCode int
	Detail     string
	ScimType   string
	Body       string
}

func (e *scimHTTPStatusError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("SCIM HTTP %d: %s", e.StatusCode, e.Detail)
	}
	return fmt.Sprintf("SCIM HTTP %d: %s", e.StatusCode, strings.TrimSpace(e.Body))
}

func LoadVigilSyncConfig(path string) (*VigilSyncConfig, error) {
	if path == "" {
		path = vigilScimConfigPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg VigilSyncConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid vigil sync config %q: %w", path, err)
	}
	if cfg.DexConnectorID == "" {
		cfg.DexConnectorID = DefaultDexConnectorID
	}
	if cfg.VigilGroup == "" {
		cfg.VigilGroup = DefaultVigilGroupName
	}
	cfg.ScimBaseURL = strings.TrimRight(strings.TrimSpace(cfg.ScimBaseURL), "/")
	cfg.FallbackURL = strings.TrimRight(strings.TrimSpace(cfg.FallbackURL), "/")
	return &cfg, nil
}

func buildScimHTTPClient(cfg *VigilSyncConfig) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	if cfg.HostHeader != "" {
		tlsCfg.ServerName = strings.Split(cfg.HostHeader, ":")[0]
	}

	if cfg.CAFile != "" {
		pemBytes, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read Vigil SCIM CA bundle %q: %w", cfg.CAFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates found in %q", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}

	transport.TLSClientConfig = tlsCfg
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: transport,
	}, nil
}

type scimClient struct {
	baseURL    string
	token      string
	hostHeader string
	httpClient *http.Client
}

func (c *scimClient) do(ctx context.Context, method, path, etag string, body any, out any) (int, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	fullURL := c.baseURL + path
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, err
	}
	if c.hostHeader != "" {
		req.Host = c.hostHeader
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/scim+json, application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	if etag != "" {
		cleanTag := strings.Trim(strings.TrimPrefix(strings.TrimSpace(etag), "W/"), `"`)
		if cleanTag != "" {
			req.Header.Set("If-Match", `"`+cleanTag+`"`)
		}
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var eb scimErrorBody
		_ = json.Unmarshal(respBytes, &eb)
		return resp.StatusCode, &scimHTTPStatusError{
			StatusCode: resp.StatusCode,
			Detail:     eb.Detail,
			ScimType:   eb.ScimType,
			Body:       string(respBytes),
		}
	}
	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, fmt.Errorf("failed to parse SCIM response from %s: %w", path, err)
		}
	}
	return resp.StatusCode, nil
}

func listAllScim[T any](ctx context.Context, c *scimClient, endpoint string) ([]T, error) {
	var all []T
	startIndex := 1
	const pageSize = 200

	for {
		var page scimListResponse[T]
		q := url.Values{}
		q.Set("startIndex", strconv.Itoa(startIndex))
		q.Set("count", strconv.Itoa(pageSize))
		if _, err := c.do(ctx, http.MethodGet, endpoint+"?"+q.Encode(), "", nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Resources...)
		if len(page.Resources) == 0 || (page.TotalResults > 0 && len(all) >= page.TotalResults) || (page.TotalResults <= 0 && len(page.Resources) < pageSize) {
			break
		}
		startIndex += len(page.Resources)
	}
	return all, nil
}

func hasGroupMember(groups []string, target string) bool {
	for _, g := range groups {
		if strings.EqualFold(strings.TrimSpace(g), target) {
			return true
		}
	}
	return false
}

func normalizeScimEmail(u scimUser) string {
	for _, e := range u.Emails {
		if e.Primary && strings.Contains(e.Value, "@") {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range u.Emails {
		if strings.Contains(e.Value, "@") {
			return strings.TrimSpace(e.Value)
		}
	}
	return ""
}

func normalizeScimUsername(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "@"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

// ReconcileVigilSCIM reconciles active unlocked LDAP users belonging to cfg.VigilGroup
// and their role group memberships into Vigil SOC's SCIM 2.0 API.
func ReconcileVigilSCIM(
	ctx context.Context,
	cfg *VigilSyncConfig,
	baseDN string,
	ldapUsers []LocalUser,
	ldapGroups []LocalGroup,
	httpClient *http.Client,
) (*VigilSyncResult, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, fmt.Errorf("vigil SCIM sync is not enabled")
	}
	if strings.TrimSpace(cfg.ScimBaseURL) == "" {
		return nil, fmt.Errorf("vigil SCIM base URL is empty")
	}
	if strings.TrimSpace(cfg.ScimToken) == "" {
		return nil, fmt.Errorf("vigil SCIM token is empty")
	}
	if httpClient == nil {
		var err error
		httpClient, err = buildScimHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
	}

	vigilGroup := cfg.VigilGroup
	if vigilGroup == "" {
		vigilGroup = DefaultVigilGroupName
	}
	connID := cfg.DexConnectorID
	if connID == "" {
		connID = DefaultDexConnectorID
	}

	client := &scimClient{
		baseURL:    strings.TrimRight(cfg.ScimBaseURL, "/"),
		token:      cfg.ScimToken,
		hostHeader: cfg.HostHeader,
		httpClient: httpClient,
	}

	// Build desired active vigil-group members map
	type desiredUser struct {
		user       LocalUser
		externalID string
		email      string
		display    string
	}
	desiredMap := make(map[string]desiredUser)
	desiredByUsername := make(map[string]desiredUser)

	for _, u := range ldapUsers {
		if u.IsSystem || u.PasswordLocked || !hasGroupMember(u.Groups, vigilGroup) {
			continue
		}
		extID := EncodeDexSubject(u.Username, connID)
		email := deriveUserEmail(u.Username, u.Email, baseDN)
		display := strings.TrimSpace(u.Comment)
		if display == "" {
			display = u.Username
		}
		du := desiredUser{
			user:       u,
			externalID: extID,
			email:      email,
			display:    display,
		}
		desiredMap[extID] = du
		desiredByUsername[u.Username] = du
	}

	result := &VigilSyncResult{
		DesiredUsers: len(desiredMap),
	}

	// 1. Fetch existing active SCIM-managed users in Vigil
	existingUsers, err := listAllScim[scimUser](ctx, client, "/Users")
	if err != nil {
		return nil, err
	}

	existingByExternal := make(map[string]scimUser, len(existingUsers))
	for _, eu := range existingUsers {
		if eu.ExternalID != "" {
			existingByExternal[eu.ExternalID] = eu
		}
	}

	activeUserIDByUsername := make(map[string]string, len(desiredMap))

	// Sort deterministically for repeatable sync order
	extIDs := make([]string, 0, len(desiredMap))
	for extID := range desiredMap {
		extIDs = append(extIDs, extID)
	}
	sort.Slice(extIDs, func(i, j int) bool {
		return desiredMap[extIDs[i]].user.Username < desiredMap[extIDs[j]].user.Username
	})

	// 2. Create / Reactivate / Update desired users
	for _, extID := range extIDs {
		du := desiredMap[extID]
		existing, found := existingByExternal[extID]
		if !found {
			payload := map[string]any{
				"schemas":     []string{scimSchemaUser},
				"externalId":  du.externalID,
				"userName":    du.user.Username,
				"displayName": du.display,
				"name":        map[string]any{"formatted": du.display},
				"emails": []map[string]any{
					{"value": du.email, "type": "work", "primary": true},
				},
				"active": true,
			}
			var created scimUser
			status, postErr := client.do(ctx, http.MethodPost, "/Users", "", payload, &created)
			if postErr != nil {
				result.Skipped++
				result.Warnings = append(result.Warnings, fmt.Sprintf("user %s create failed: %v", du.user.Username, postErr))
				continue
			}
			if status == http.StatusCreated {
				result.Created++
			} else {
				result.Reactivated++
			}
			if created.ID != "" {
				activeUserIDByUsername[du.user.Username] = created.ID
			}
			continue
		}

		activeUserIDByUsername[du.user.Username] = existing.ID

		// Diff attributes: username local-part, email, displayName, active
		var ops []map[string]any
		if !existing.Active {
			ops = append(ops, map[string]any{"op": "replace", "path": "active", "value": true})
		}
		if normalizeScimUsername(existing.UserName) != du.user.Username {
			ops = append(ops, map[string]any{"op": "replace", "path": "userName", "value": du.user.Username})
		}
		if !strings.EqualFold(normalizeScimEmail(existing), du.email) {
			ops = append(ops, map[string]any{
				"op":   "replace",
				"path": "emails",
				"value": []map[string]any{
					{"value": du.email, "type": "work", "primary": true},
				},
			})
		}
		curDisplay := strings.TrimSpace(existing.DisplayName)
		if curDisplay == "" {
			curDisplay = strings.TrimSpace(existing.Name.Formatted)
		}
		if curDisplay != du.display {
			ops = append(ops, map[string]any{"op": "replace", "path": "displayName", "value": du.display})
		}
		if len(ops) > 0 {
			patchBody := map[string]any{
				"schemas":    []string{scimSchemaPatchOp},
				"Operations": ops,
			}
			var patched scimUser
			if _, patchErr := client.do(ctx, http.MethodPatch, "/Users/"+url.PathEscape(existing.ID), existing.Meta.Version, patchBody, &patched); patchErr != nil {
				result.Skipped++
				result.Warnings = append(result.Warnings, fmt.Sprintf("user %s update failed: %v", du.user.Username, patchErr))
			} else {
				result.Updated++
			}
		}
	}

	// 3. Deactivate managed Vigil users removed from vigil group (or locked / deleted in LDAP)
	for _, eu := range existingUsers {
		if !eu.Active || eu.ExternalID == "" {
			continue
		}
		if _, keep := desiredMap[eu.ExternalID]; keep {
			continue
		}
		if _, delErr := client.do(ctx, http.MethodDelete, "/Users/"+url.PathEscape(eu.ID), eu.Meta.Version, nil, nil); delErr != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("deactivate user %s (%s): %v", eu.UserName, eu.ID, delErr))
			continue
		}
		result.Deactivated++
	}

	// 4. Synchronize role groups for active Vigil users so Vigil role assignments stay in step
	existingGroups, err := listAllScim[scimGroup](ctx, client, "/Groups")
	if err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("failed to list SCIM groups: %v", err))
		return result, nil
	}
	scimGroupByExternal := make(map[string]scimGroup, len(existingGroups))
	for _, sg := range existingGroups {
		if sg.ExternalID != "" {
			scimGroupByExternal[sg.ExternalID] = sg
		}
	}

	ldapMembersByGroup := make(map[string][]string, len(ldapGroups))
	for _, lg := range ldapGroups {
		key := strings.ToLower(strings.TrimSpace(lg.Name))
		if key != "" {
			ldapMembersByGroup[key] = append(ldapMembersByGroup[key], lg.Members...)
		}
	}

	trackedGroups := make([]string, 0, len(vigilRoleGroupOrder)+1)
	seenGroups := make(map[string]bool, len(vigilRoleGroupOrder)+1)
	addTrackedGroup := func(name string) {
		trimmed := strings.TrimSpace(name)
		lower := strings.ToLower(trimmed)
		if lower == "" || seenGroups[lower] {
			return
		}
		seenGroups[lower] = true
		trackedGroups = append(trackedGroups, trimmed)
	}
	for _, g := range vigilRoleGroupOrder {
		addTrackedGroup(g)
	}
	addTrackedGroup(vigilGroup)

	for _, groupCN := range trackedGroups {
		desiredIDSet := make(map[string]bool)
		var desiredIDs []string
		membersPayload := make([]map[string]any, 0)

		for _, uname := range ldapMembersByGroup[strings.ToLower(groupCN)] {
			if scimUID, ok := activeUserIDByUsername[uname]; ok && scimUID != "" && !desiredIDSet[scimUID] {
				desiredIDSet[scimUID] = true
				desiredIDs = append(desiredIDs, scimUID)
				display := uname
				if du, hasDU := desiredByUsername[uname]; hasDU {
					display = du.display
				}
				membersPayload = append(membersPayload, map[string]any{
					"value":   scimUID,
					"display": display,
				})
			}
		}
		sort.Slice(membersPayload, func(i, j int) bool {
			return membersPayload[i]["value"].(string) < membersPayload[j]["value"].(string)
		})

		existingGrp, exists := scimGroupByExternal[groupCN]
		if !exists {
			if len(desiredIDs) == 0 {
				continue
			}
			createGrp := map[string]any{
				"schemas":     []string{scimSchemaGroup},
				"externalId":  groupCN,
				"displayName": groupCN,
				"members":     membersPayload,
			}
			if _, grpErr := client.do(ctx, http.MethodPost, "/Groups", "", createGrp, nil); grpErr != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("group %s create failed: %v", groupCN, grpErr))
			} else {
				result.GroupsSynced++
			}
			continue
		}

		curIDs := make([]string, 0, len(existingGrp.Members))
		for _, m := range existingGrp.Members {
			if m.Value != "" {
				curIDs = append(curIDs, m.Value)
			}
		}
		if sameStringSet(curIDs, desiredIDs) && existingGrp.DisplayName == groupCN {
			continue
		}

		var ops []map[string]any
		if existingGrp.DisplayName != groupCN {
			ops = append(ops, map[string]any{"op": "replace", "path": "displayName", "value": groupCN})
		}
		if !sameStringSet(curIDs, desiredIDs) {
			ops = append(ops, map[string]any{"op": "replace", "path": "members", "value": membersPayload})
		}
		patchGrp := map[string]any{
			"schemas":    []string{scimSchemaPatchOp},
			"Operations": ops,
		}
		if _, patchErr := client.do(ctx, http.MethodPatch, "/Groups/"+url.PathEscape(existingGrp.ID), existingGrp.Meta.Version, patchGrp, nil); patchErr != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("group %s update failed: %v", groupCN, patchErr))
		} else {
			result.GroupsSynced++
		}
	}

	return result, nil
}

// VigilSyncCoordinator debounces LDAP change notifications from DirectoryManager
// and dispatches SCIM 2.0 reconciliations to Vigil SOC when configured.
type VigilSyncCoordinator struct {
	dir        *DirectoryManager
	configPath string

	mu            sync.Mutex
	debounceTimer *time.Timer
	running       bool
	resyncNeeded  bool
	pendingReason string
	lastReason    string
	lastAttempt   time.Time
	lastSuccess   time.Time
	lastError     string
	lastSummary   *VigilSyncResult
}

func NewVigilSyncCoordinator(dir *DirectoryManager) *VigilSyncCoordinator {
	return &VigilSyncCoordinator{
		dir:        dir,
		configPath: vigilScimConfigPath,
	}
}

func (c *VigilSyncCoordinator) TriggerAsync(reason string) {
	if c == nil {
		return
	}
	if _, err := os.Stat(c.configPath); err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pendingReason = reason
	if c.running {
		c.resyncNeeded = true
		return
	}
	if c.debounceTimer != nil {
		c.debounceTimer.Stop()
	}
	c.debounceTimer = time.AfterFunc(500*time.Millisecond, func() {
		c.mu.Lock()
		syncReason := c.pendingReason
		if syncReason == "" {
			syncReason = reason
		}
		c.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := c.SyncNow(ctx, syncReason); err != nil {
			log.Printf("[VigilSync] Async LDAP -> VigilSOC sync failed (%s): %v", syncReason, err)
		}
	})
}

func (c *VigilSyncCoordinator) SyncNow(ctx context.Context, reason string) (*VigilSyncResult, error) {
	if c == nil || c.dir == nil {
		return nil, fmt.Errorf("vigil sync coordinator is not initialized")
	}
	cfg, err := LoadVigilSyncConfig(c.configPath)
	if err != nil {
		return nil, fmt.Errorf("vigil sync is not configured (%w)", err)
	}
	if !cfg.Enabled {
		return nil, fmt.Errorf("vigil sync is disabled in %s", filepath.Base(c.configPath))
	}

	c.mu.Lock()
	if c.running {
		c.resyncNeeded = true
		c.pendingReason = reason
		c.mu.Unlock()
		return nil, fmt.Errorf("vigil sync is already in progress")
	}
	c.running = true
	c.resyncNeeded = false
	c.lastReason = reason
	c.lastAttempt = time.Now().UTC()
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.running = false
		needFollowUp := c.resyncNeeded
		followReason := c.pendingReason
		c.resyncNeeded = false
		c.mu.Unlock()
		if needFollowUp {
			if followReason == "" {
				followReason = "queued-followup"
			}
			c.TriggerAsync(followReason)
		}
	}()

	users, err := c.dir.listLDAPUsersInternal()
	if err != nil {
		c.recordFailure(err)
		return nil, fmt.Errorf("failed to list LDAP users for vigil sync: %w", err)
	}
	groups, _, _, err := c.dir.listLDAPGroupsInternal()
	if err != nil {
		c.recordFailure(err)
		return nil, fmt.Errorf("failed to list LDAP groups for vigil sync: %w", err)
	}

	c.dir.mu.RLock()
	baseDN := c.dir.baseDN
	c.dir.mu.RUnlock()

	client, err := buildScimHTTPClient(cfg)
	if err != nil {
		c.recordFailure(err)
		return nil, err
	}

	res, err := ReconcileVigilSCIM(ctx, cfg, baseDN, users, groups, client)
	if err != nil && cfg.FallbackURL != "" && cfg.FallbackURL != cfg.ScimBaseURL {
		fallbackCfg := *cfg
		fallbackCfg.ScimBaseURL = cfg.FallbackURL
		res2, err2 := ReconcileVigilSCIM(ctx, &fallbackCfg, baseDN, users, groups, client)
		if err2 == nil {
			res, err = res2, nil
		}
	}
	if err != nil {
		c.recordFailure(err)
		return nil, err
	}

	c.mu.Lock()
	c.lastSuccess = time.Now().UTC()
	c.lastError = ""
	c.lastSummary = res
	c.mu.Unlock()

	log.Printf("[VigilSync] Synced LDAP '%s' -> VigilSOC (%s): desired=%d created=%d reactivated=%d updated=%d deactivated=%d groups=%d",
		cfg.VigilGroup, reason, res.DesiredUsers, res.Created, res.Reactivated, res.Updated, res.Deactivated, res.GroupsSynced)
	return res, nil
}

func (c *VigilSyncCoordinator) recordFailure(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastError = err.Error()
}

func (c *VigilSyncCoordinator) GetStatus() VigilSyncStatus {
	status := VigilSyncStatus{
		VigilGroup: DefaultVigilGroupName,
	}
	if c == nil {
		return status
	}
	if cfg, err := LoadVigilSyncConfig(c.configPath); err == nil {
		status.Configured = true
		status.Enabled = cfg.Enabled
		status.Namespace = cfg.Namespace
		status.Domain = cfg.Domain
		status.VigilGroup = cfg.VigilGroup
		status.ScimBaseURL = cfg.ScimBaseURL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	status.Running = c.running
	status.LastReason = c.lastReason
	if !c.lastAttempt.IsZero() {
		status.LastAttemptAt = c.lastAttempt.Format(time.RFC3339)
	}
	if !c.lastSuccess.IsZero() {
		status.LastSuccessAt = c.lastSuccess.Format(time.RFC3339)
	}
	status.LastError = c.lastError
	status.LastSummary = c.lastSummary
	return status
}
