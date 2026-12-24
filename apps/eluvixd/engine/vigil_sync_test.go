package engine

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestEncodeDexSubject(t *testing.T) {
	// Dex IDTokenSubject { user_id = "alice", conn_id = "axonwall-ldap" }
	// Field 1 (0x0a), len 5, "alice" | Field 2 (0x12), len 13, "axonwall-ldap"
	expectedBytes := append([]byte{0x0a, 5}, []byte("alice")...)
	expectedBytes = append(expectedBytes, 0x12, 13)
	expectedBytes = append(expectedBytes, []byte("axonwall-ldap")...)
	want := base64.RawURLEncoding.EncodeToString(expectedBytes)

	got := EncodeDexSubject("alice", "axonwall-ldap")
	if got != want {
		t.Fatalf("EncodeDexSubject(alice, axonwall-ldap) = %q, want %q", got, want)
	}
	if strings.Contains(got, "=") {
		t.Fatalf("Dex subject must be unpadded base64url, got %q", got)
	}

	// Verify >127 byte multi-byte varint encoding works cleanly
	longUser := strings.Repeat("ü", 70) // 140 UTF-8 bytes
	longSub := EncodeDexSubject(longUser, "axonwall-ldap")
	raw, err := base64.RawURLEncoding.DecodeString(longSub)
	if err != nil {
		t.Fatalf("failed decoding long subject: %v", err)
	}
	if len(raw) != 1+2+len(longUser)+1+1+len("axonwall-ldap") {
		t.Fatalf("unexpected protobuf wire length %d for 140-byte UTF-8 user_id", len(raw))
	}
}

func TestDeriveDomainAndUserEmail(t *testing.T) {
	if got := deriveDomainFromBaseDN("dc=soc,dc=corp,dc=local"); got != "soc.corp.local" {
		t.Fatalf("deriveDomainFromBaseDN = %q, want soc.corp.local", got)
	}
	if got := deriveUserEmail("alice", "", "dc=axonwall,dc=local"); got != "alice@axonwall.local" {
		t.Fatalf("deriveUserEmail fallback = %q, want alice@axonwall.local", got)
	}
	if got := deriveUserEmail("alice", "alice@example.org", "dc=axonwall,dc=local"); got != "alice@example.org" {
		t.Fatalf("deriveUserEmail explicit = %q, want alice@example.org", got)
	}
	if got := deriveUserEmail("alice", "bad\nemail@example.org", "dc=axonwall,dc=local"); got != "alice@axonwall.local" {
		t.Fatalf("deriveUserEmail control char rejection failed: got %q", got)
	}
}

type mockScimServer struct {
	mu           sync.Mutex
	users        map[string]*scimUser
	userSeq      int
	groups       map[string]*scimGroup
	groupSeq     int
	lastManager  map[string]bool
	userPatches  int
	groupPatches int
	token        string
}

func newMockScimServer(token string) *mockScimServer {
	return &mockScimServer{
		users:       make(map[string]*scimUser),
		groups:      make(map[string]*scimGroup),
		lastManager: make(map[string]bool),
		token:       token,
	}
}

func (m *mockScimServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+m.token {
			http.Error(w, `{"detail":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/Users":
			// Mirror Vigil _visible(): only active users are listed
			var list []scimUser
			for _, u := range m.users {
				if u.Active {
					list = append(list, *u)
				}
			}
			startIdx := 1
			count := 200
			if s := r.URL.Query().Get("startIndex"); s != "" {
				var parsed int
				if err := json.Unmarshal([]byte(s), &parsed); err == nil && parsed >= 1 {
					startIdx = parsed
				}
			}
			if c := r.URL.Query().Get("count"); c != "" {
				var parsed int
				if err := json.Unmarshal([]byte(c), &parsed); err == nil && parsed >= 0 {
					count = parsed
				}
			}
			startOffset := startIdx - 1
			if startOffset > len(list) {
				startOffset = len(list)
			}
			endOffset := startOffset + count
			if endOffset > len(list) {
				endOffset = len(list)
			}
			page := list[startOffset:endOffset]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"totalResults": len(list),
				"startIndex":   startIdx,
				"itemsPerPage": len(page),
				"Resources":    page,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/Users":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"detail":"bad json"}`, http.StatusBadRequest)
				return
			}
			extID, _ := body["externalId"].(string)
			userName, _ := body["userName"].(string)
			display, _ := body["displayName"].(string)
			email := ""
			if emails, ok := body["emails"].([]any); ok && len(emails) > 0 {
				if first, ok := emails[0].(map[string]any); ok {
					email, _ = first["value"].(string)
				}
			}

			// Reactivate if matching externalId already exists (like Vigil SCIM)
			for _, existing := range m.users {
				if existing.ExternalID == extID {
					existing.Active = true
					existing.DisplayName = display
					existing.Name.Formatted = display
					existing.Emails = []struct {
						Value   string `json:"value"`
						Type    string `json:"type"`
						Primary bool   `json:"primary"`
					}{{Value: email, Type: "work", Primary: true}}
					existing.Meta.Version = "2"
					// Mirror Vigil _returned_user_name returning email when local part matches
					out := *existing
					out.UserName = email
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(out)
					return
				}
			}

			m.userSeq++
			id := "user-" + string(rune('a'+m.userSeq))
			u := &scimUser{
				ID:          id,
				ExternalID:  extID,
				UserName:    email, // simulate Vigil returning email when local==username
				DisplayName: display,
				Active:      true,
			}
			u.Name.Formatted = display
			u.Emails = []struct {
				Value   string `json:"value"`
				Type    string `json:"type"`
				Primary bool   `json:"primary"`
			}{{Value: email, Type: "work", Primary: true}}
			u.Meta.Version = "1"
			if userName == "" {
				u.UserName = email
			}
			m.users[id] = u
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(u)

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/Users/"):
			id := strings.TrimPrefix(r.URL.Path, "/Users/")
			u := m.users[id]
			if u == nil {
				http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
				return
			}
			ifMatch := strings.Trim(r.Header.Get("If-Match"), `"`)
			if ifMatch != "" && ifMatch != u.Meta.Version {
				http.Error(w, `{"detail":"stale version"}`, http.StatusPreconditionFailed)
				return
			}
			var body struct {
				Operations []struct {
					Op    string `json:"op"`
					Path  string `json:"path"`
					Value any    `json:"value"`
				} `json:"Operations"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, op := range body.Operations {
				switch op.Path {
				case "displayName":
					if s, ok := op.Value.(string); ok {
						u.DisplayName = s
						u.Name.Formatted = s
					}
				case "emails":
					if arr, ok := op.Value.([]any); ok && len(arr) > 0 {
						if obj, ok := arr[0].(map[string]any); ok {
							if v, ok := obj["value"].(string); ok {
								u.Emails[0].Value = v
							}
						}
					}
				case "active":
					if b, ok := op.Value.(bool); ok {
						u.Active = b
					}
				}
			}
			m.userPatches++
			_ = json.NewEncoder(w).Encode(u)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/Users/"):
			id := strings.TrimPrefix(r.URL.Path, "/Users/")
			u := m.users[id]
			if u == nil {
				http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
				return
			}
			if m.lastManager[id] {
				http.Error(w, `{"detail":"This would leave no person holding roles.manage who can sign in"}`, http.StatusConflict)
				return
			}
			u.Active = false
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/Groups":
			var list []scimGroup
			for _, g := range m.groups {
				list = append(list, *g)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"totalResults": len(list),
				"startIndex":   1,
				"itemsPerPage": len(list),
				"Resources":    list,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/Groups":
			var body scimGroup
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.groupSeq++
			body.ID = "group-" + string(rune('a'+m.groupSeq))
			body.Meta.Version = "1"
			cp := body
			m.groups[body.ID] = &cp
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(cp)

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/Groups/"):
			id := strings.TrimPrefix(r.URL.Path, "/Groups/")
			g := m.groups[id]
			if g == nil {
				http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
				return
			}
			var body struct {
				Operations []struct {
					Path  string            `json:"path"`
					Value []scimGroupMember `json:"value"`
				} `json:"Operations"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, op := range body.Operations {
				if op.Path == "members" {
					g.Members = op.Value
				}
			}
			m.groupPatches++
			_ = json.NewEncoder(w).Encode(g)

		default:
			http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
		}
	})
}

func TestReconcileVigilSCIMLifecycle(t *testing.T) {
	mock := newMockScimServer("vgl_api_test_token")
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := &VigilSyncConfig{
		Enabled:        true,
		ScimBaseURL:    srv.URL,
		ScimToken:      "vgl_api_test_token",
		DexConnectorID: DefaultDexConnectorID,
		VigilGroup:     DefaultVigilGroupName,
	}
	baseDN := "dc=axonwall,dc=local"

	// Step 1: Initial spin-up sync — only unlocked 'vigil' users sync
	users := []LocalUser{
		{Username: "alice", Comment: "Alice Admin", Groups: []string{"axonwall-admin", "vigil"}},
		{Username: "bob", Comment: "Bob Viewer", Groups: []string{"vigilante-readonly", "vigil"}},
		{Username: "carol", Comment: "Carol NoVigil", Groups: []string{"axonwall-operator"}},
		{Username: "dave", Comment: "Dave Locked", Groups: []string{"vigil"}, PasswordLocked: true},
	}
	groups := []LocalGroup{
		{Name: "axonwall-admin", GID: 10000, Members: []string{"alice"}},
		{Name: "vigilante-readonly", GID: 10232, Members: []string{"bob"}},
		{Name: "vigil", GID: 10233, Members: []string{"alice", "bob", "dave"}},
	}

	res, err := ReconcileVigilSCIM(context.Background(), cfg, baseDN, users, groups, srv.Client())
	if err != nil {
		t.Fatalf("Step 1 ReconcileVigilSCIM failed: %v", err)
	}
	if res.DesiredUsers != 2 || res.Created != 2 || res.GroupsSynced != 3 {
		t.Fatalf("unexpected Step 1 summary: %+v", res)
	}

	// Step 2: Re-running idempotently must NOT emit spurious PATCHes even when Vigil returns email as userName
	res2, err := ReconcileVigilSCIM(context.Background(), cfg, baseDN, users, groups, srv.Client())
	if err != nil {
		t.Fatalf("Step 2 idempotent sync failed: %v", err)
	}
	if res2.Created != 0 || res2.Updated != 0 || res2.Deactivated != 0 || res2.GroupsSynced != 0 || mock.userPatches != 0 {
		t.Fatalf("expected zero changes on idempotent run, got res=%+v userPatches=%d", res2, mock.userPatches)
	}

	// Step 3: Remove bob from 'vigil', update alice's display name
	users3 := []LocalUser{
		{Username: "alice", Comment: "Alice Lead", Groups: []string{"axonwall-admin", "vigil"}},
		{Username: "bob", Comment: "Bob Viewer", Groups: []string{"vigilante-readonly"}},
	}
	groups3 := []LocalGroup{
		{Name: "axonwall-admin", GID: 10000, Members: []string{"alice"}},
		{Name: "vigilante-readonly", GID: 10232, Members: []string{"bob"}},
		{Name: "vigil", GID: 10233, Members: []string{"alice"}},
	}
	res3, err := ReconcileVigilSCIM(context.Background(), cfg, baseDN, users3, groups3, srv.Client())
	if err != nil {
		t.Fatalf("Step 3 remove+update failed: %v", err)
	}
	if res3.Updated != 1 || res3.Deactivated != 1 || res3.GroupsSynced != 2 {
		t.Fatalf("unexpected Step 3 summary: %+v", res3)
	}

	// Step 4: Re-add bob to 'vigil' -> reactivates cleanly (POST returns 200)
	res4, err := ReconcileVigilSCIM(context.Background(), cfg, baseDN, users[:2], groups, srv.Client())
	if err != nil {
		t.Fatalf("Step 4 reactivate failed: %v", err)
	}
	if res4.Reactivated != 1 || res4.GroupsSynced < 1 {
		t.Fatalf("expected bob reactivation on re-add, got %+v", res4)
	}

	// Step 5: Graceful warning on 409 last_manager without aborting other users
	for id, u := range mock.users {
		if strings.HasPrefix(u.Emails[0].Value, "alice@") {
			mock.lastManager[id] = true
		}
	}
	res5, err := ReconcileVigilSCIM(context.Background(), cfg, baseDN, nil, nil, srv.Client())
	if err != nil {
		t.Fatalf("Step 5 failed: %v", err)
	}
	if res5.Deactivated != 1 || len(res5.Warnings) != 1 {
		t.Fatalf("expected 1 deactivation + 1 last_manager warning, got %+v", res5)
	}
}

func TestStandaloneSlapdPKICertGeneration(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	srvCert := filepath.Join(dir, "server.crt")
	srvKey := filepath.Join(dir, "server.key")

	err := ensurePKICertsInDir(dir, caCert, caKey, srvCert, srvKey, "fw-standalone", "Axonwall Appliance Identity", "Axonwall Local OpenLDAP CA", []string{"127.0.0.1", "::1", "10.80.0.1"})
	if err != nil {
		t.Fatalf("ensurePKICertsInDir failed: %v", err)
	}

	raw, err := os.ReadFile(srvCert)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("server.crt is not valid PEM")
	}
	parsed, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	foundLAN := false
	for _, ip := range parsed.IPAddresses {
		if ip.String() == "10.80.0.1" {
			foundLAN = true
		}
	}
	if !foundLAN {
		t.Fatalf("expected 10.80.0.1 SAN in server cert, got %v", parsed.IPAddresses)
	}
}

func TestListAllScimPaginationAndCaseInsensitiveGroups(t *testing.T) {
	// 1. listAllScim must continue paging when server caps itemsPerPage < 200 and TotalResults > len(all),
	//    and terminate cleanly when TotalResults <= 0 and page size < 200.
	var requests []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path+"?"+r.URL.RawQuery)
		startIdx := 1
		if s := r.URL.Query().Get("startIndex"); s != "" {
			_ = json.Unmarshal([]byte(s), &startIdx)
		}
		switch r.URL.Path {
		case "/Users":
			// 5 total users, server caps page size at 2 (< pageSize 200).
			all := []scimUser{
				{ID: "u1", UserName: "u1"},
				{ID: "u2", UserName: "u2"},
				{ID: "u3", UserName: "u3"},
				{ID: "u4", UserName: "u4"},
				{ID: "u5", UserName: "u5"},
			}
			off := startIdx - 1
			if off > len(all) {
				off = len(all)
			}
			end := off + 2
			if end > len(all) {
				end = len(all)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"totalResults": len(all),
				"startIndex":   startIdx,
				"itemsPerPage": end - off,
				"Resources":    all[off:end],
			})
		case "/Groups":
			// Server omits totalResults (0) and returns < pageSize on single page.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"totalResults": 0,
				"startIndex":   startIdx,
				"itemsPerPage": 1,
				"Resources":    []scimGroup{{ID: "g1", DisplayName: "vigil"}},
			})
		}
	}))
	defer srv.Close()

	client := &scimClient{baseURL: srv.URL, token: "tok", httpClient: srv.Client()}
	users, err := listAllScim[scimUser](context.Background(), client, "/Users")
	if err != nil {
		t.Fatalf("listAllScim(/Users) failed: %v", err)
	}
	if len(users) != 5 {
		t.Fatalf("expected all 5 paged users across 3 requests, got %d (requests=%v)", len(users), requests)
	}
	groups, err := listAllScim[scimGroup](context.Background(), client, "/Groups")
	if err != nil {
		t.Fatalf("listAllScim(/Groups) failed: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("expected 1 group when totalResults==0 and len < pageSize, got %d", len(groups))
	}

	// 2. ReconcileVigilSCIM deduplicates trackedGroups case-insensitively and
	//    performs case-insensitive ldapMembersByGroup lookups.
	mock := newMockScimServer("vgl_case_tok")
	mockSrv := httptest.NewServer(mock.handler())
	defer mockSrv.Close()

	cfg := &VigilSyncConfig{
		Enabled:        true,
		ScimBaseURL:    mockSrv.URL,
		ScimToken:      "vgl_case_tok",
		DexConnectorID: DefaultDexConnectorID,
		VigilGroup:     "Vigil", // differs in case from "vigil" in vigilRoleGroupOrder
	}
	ldapUsers := []LocalUser{
		{Username: "alice", Comment: "Alice", Groups: []string{"Axonwall-Admin", "Vigil"}},
	}
	ldapGroups := []LocalGroup{
		{Name: "Axonwall-Admin", GID: 10000, Members: []string{"alice"}},
		{Name: "Vigil", GID: 10233, Members: []string{"alice"}},
	}
	res, err := ReconcileVigilSCIM(context.Background(), cfg, "dc=axonwall,dc=local", ldapUsers, ldapGroups, mockSrv.Client())
	if err != nil {
		t.Fatalf("ReconcileVigilSCIM(case-insensitive) failed: %v", err)
	}
	if res.GroupsSynced != 2 {
		t.Fatalf("expected exactly 2 groups synced (axonwall-admin and deduplicated vigil), got %d (groups=%+v warnings=%v)", res.GroupsSynced, mock.groups, res.Warnings)
	}
	if len(mock.groups) != 2 {
		t.Fatalf("expected 2 SCIM groups created without duplicate Vigil group, got %d", len(mock.groups))
	}
	for _, g := range mock.groups {
		if len(g.Members) != 1 {
			t.Fatalf("expected group %q to receive 1 member via case-insensitive lookup, got %+v", g.DisplayName, g.Members)
		}
	}
}
