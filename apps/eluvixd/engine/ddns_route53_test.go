package engine

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestAWS4SignKnownVector pins the signer against the AWS Signature
// Version 4 documentation's worked example (IAM ListUsers,
// 20150830T123600Z, AKIDEXAMPLE), including the Content-Type header
// the AWS example signs. The expected signature is the one AWS
// publishes for that example; if this test ever fails, the signing
// math is wrong, not the test.
func TestAWS4SignKnownVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	when, _ := time.Parse("20060102T150405Z", "20150830T123600Z")
	aws4SignRequest(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "iam", when, false, "content-type")
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, want)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
		t.Fatalf("X-Amz-Date = %q, want 20150830T123600Z", got)
	}
}

// verifyRoute53Signature recomputes the SigV4 signature from the
// request exactly as received by the stub server, using only the
// stdlib hmac/sha256 in this test (no engine signing code). It fails
// the test if the Authorization header is missing, malformed, or
// does not match the wire request.
func verifyRoute53Signature(t *testing.T, r *http.Request, body []byte, secretKey string) {
	t.Helper()
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		t.Fatalf("missing AWS4 Authorization header, got %q", auth)
	}
	parts := map[string]string{}
	for _, kv := range strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), ", ") {
		k, v, _ := strings.Cut(kv, "=")
		parts[k] = v
	}
	if parts["Credential"] != "AKIDROUTE53TEST/20260101/us-east-1/route53/aws4_request" {
		// Credential scope carries the request date, so accept any
		// date but require the region/service suffix.
		if !strings.HasSuffix(parts["Credential"], "/us-east-1/route53/aws4_request") {
			t.Fatalf("unexpected Credential scope %q", parts["Credential"])
		}
		if !strings.HasPrefix(parts["Credential"], "AKIDROUTE53TEST/") {
			t.Fatalf("unexpected Credential access key %q", parts["Credential"])
		}
	}
	if parts["SignedHeaders"] != "host;x-amz-content-sha256;x-amz-date" {
		t.Fatalf("unexpected SignedHeaders %q", parts["SignedHeaders"])
	}
	amzDate := r.Header.Get("X-Amz-Date")
	dateStamp := amzDate[:8]
	payloadSum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadSum[:])
	if got := r.Header.Get("X-Amz-Content-Sha256"); got != payloadHash {
		t.Fatalf("X-Amz-Content-Sha256 %q != sha256(body) %q", got, payloadHash)
	}
	// Canonical query: sorted, strictly encoded.
	q, _ := url.ParseQuery(r.URL.RawQuery)
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qp []string
	for _, k := range keys {
		vals := q[k]
		sort.Strings(vals)
		for _, v := range vals {
			qp = append(qp, aws4EncodeStrict(k)+"="+aws4EncodeStrict(v))
		}
	}
	canonicalRequest := strings.Join([]string{
		r.Method,
		r.URL.EscapedPath(),
		strings.Join(qp, "&"),
		fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", r.Host, payloadHash, amzDate),
		"host;x-amz-content-sha256;x-amz-date",
		payloadHash,
	}, "\n")
	reqSum := sha256.Sum256([]byte(canonicalRequest))
	scope := dateStamp + "/us-east-1/route53/aws4_request"
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, hex.EncodeToString(reqSum[:]))
	mac := func(key []byte, data string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(data))
		return m.Sum(nil)
	}
	kDate := mac([]byte("AWS4"+secretKey), dateStamp)
	kRegion := mac(kDate, "us-east-1")
	kService := mac(kRegion, "route53")
	kSigning := mac(kService, "aws4_request")
	wantSig := hex.EncodeToString(mac(kSigning, stringToSign))
	if parts["Signature"] != wantSig {
		t.Fatalf("signature mismatch:\n got: %s\nwant: %s\ncanonical request:\n%s", parts["Signature"], wantSig, canonicalRequest)
	}
}

const route53ListStale = `<?xml version="1.0" encoding="UTF-8"?>
<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ResourceRecordSets>
    <ResourceRecordSet>
      <Name>host.example.com.</Name>
      <Type>A</Type>
      <TTL>300</TTL>
      <ResourceRecords><ResourceRecord><Value>203.0.113.99</Value></ResourceRecord></ResourceRecords>
    </ResourceRecordSet>
  </ResourceRecordSets>
  <IsTruncated>false</IsTruncated>
  <MaxItems>1</MaxItems>
</ListResourceRecordSetsResponse>`

const route53ChangeOK = `<?xml version="1.0" encoding="UTF-8"?>
<ChangeResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ChangeInfo><Id>/change/C1234567890</Id><Status>PENDING</Status><SubmittedAt>2026-11-29T10:00:00.000Z</SubmittedAt></ChangeInfo>
</ChangeResourceRecordSetsResponse>`

var route53ValueRe = regexp.MustCompile(`<Value>([^<]+)</Value>`)

func route53TestManager(t *testing.T, srv *httptest.Server, config string) *DdnsManager {
	t.Helper()
	mgr := NewDdnsManager()
	mgr.SetAllowLoopbackForTest(true)
	mgr.route53BaseURL = srv.URL
	if err := mgr.ApplyConfigJSON([]byte(config)); err != nil {
		t.Fatalf("ApplyConfigJSON: %v", err)
	}
	return mgr
}

func route53EntryConfig(secret string) string {
	return fmt.Sprintf(`{"enabled": true, "entries": [
		{"provider": "route53", "hostname": "host.example.com", "zone": "Z1234567890ABC", "interface": "", "ipVersion": "4", "apiToken": "AKIDROUTE53TEST", "apiSecret": %q, "enabled": true}
	]}`, secret)
}

// TestRoute53SyncUpdatesOnChange: the stub record holds a stale IP,
// so the client must list, compare, and UPSERT the current IP — with
// a valid SigV4 signature on both calls.
func TestRoute53SyncUpdatesOnChange(t *testing.T) {
	var gets, posts int
	var upsertIP, upsertAction string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		verifyRoute53Signature(t, r, body, "route53-test-secret-key")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrset"):
			gets++
			if got := r.URL.Query().Get("name"); got != "host.example.com" {
				t.Errorf("list name=%q, want host.example.com", got)
			}
			if got := r.URL.Query().Get("type"); got != "A" {
				t.Errorf("list type=%q, want A", got)
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(route53ListStale))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rrset"):
			posts++
			s := string(body)
			if strings.Contains(s, "<Action>UPSERT</Action>") {
				upsertAction = "UPSERT"
			}
			if m := route53ValueRe.FindStringSubmatch(s); m != nil {
				upsertIP = m[1]
			}
			if !strings.Contains(s, "<Name>host.example.com</Name>") {
				t.Errorf("UPSERT body missing record name: %s", s)
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(route53ChangeOK))
		default:
			t.Errorf("unexpected Route53 call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	mgr := route53TestManager(t, srv, route53EntryConfig("route53-test-secret-key"))
	st := mgr.TriggerSyncNow()
	if gets != 1 || posts != 1 {
		t.Fatalf("expected 1 list + 1 UPSERT, got %d gets %d posts", gets, posts)
	}
	if upsertAction != "UPSERT" {
		t.Fatalf("expected an UPSERT change, got action %q", upsertAction)
	}
	if upsertIP == "" || upsertIP == "127.0.0.1" || upsertIP == "203.0.113.99" {
		t.Fatalf("UPSERT carried a bad IP %q (empty, loopback, or the stale value)", upsertIP)
	}
	if len(st.Entries) != 1 || !strings.Contains(st.Entries[0].LastStatusMsg, "Route53 updated host.example.com -> "+upsertIP) {
		t.Fatalf("expected Route53 updated status, got %+v", st.Entries)
	}
	if st.Entries[0].LastSyncAt == "" {
		t.Fatalf("expected LastSyncAt to be set after a successful update")
	}
}

// TestRoute53SyncNoChangeWhenCurrent: when the record already holds
// the box's IP, the client must NOT issue a change — one list call,
// zero UPSERTs, success status.
func TestRoute53SyncNoChangeWhenCurrent(t *testing.T) {
	// Phase 1: learn the box's IP from an UPSERT body.
	var currentIP string
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(route53ListStale))
			return
		}
		body, _ := io.ReadAll(r.Body)
		if m := route53ValueRe.FindStringSubmatch(string(body)); m != nil {
			currentIP = m[1]
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(route53ChangeOK))
	}))
	mgr1 := route53TestManager(t, srv1, route53EntryConfig("route53-test-secret-key"))
	st1 := mgr1.TriggerSyncNow()
	srv1.Close()
	if currentIP == "" {
		t.Fatalf("phase 1 did not capture an IP (status %+v)", st1.Entries)
	}

	// Phase 2: the record already holds that IP.
	var posts int
	listBody := strings.Replace(route53ListStale, "203.0.113.99", currentIP, 1)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(listBody))
			return
		}
		posts++
		t.Errorf("UPSERT must not fire when the record is already current")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv2.Close()
	mgr2 := route53TestManager(t, srv2, route53EntryConfig("route53-test-secret-key"))
	st2 := mgr2.TriggerSyncNow()
	if posts != 0 {
		t.Fatalf("expected 0 UPSERTs for an already-current record, got %d", posts)
	}
	if len(st2.Entries) != 1 || !strings.Contains(st2.Entries[0].LastStatusMsg, "already up to date") {
		t.Fatalf("expected already-up-to-date status, got %+v", st2.Entries)
	}
	if st2.Entries[0].LastSyncAt == "" {
		t.Fatalf("expected LastSyncAt to be set after a confirmed-current record")
	}
}

// TestRoute53BadCredentialsFailClosed (negative control): the API
// rejects the credentials with 403 AccessDenied. No UPSERT may be
// attempted, LastSyncAt must stay empty, and the status must name
// the denial.
func TestRoute53BadCredentialsFailClosed(t *testing.T) {
	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			t.Errorf("UPSERT must not be attempted after a 403 list rejection")
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User is not authorized to access this resource.</Message></Error>
  <RequestId>req-123</RequestId>
</ErrorResponse>`))
	}))
	defer srv.Close()

	mgr := route53TestManager(t, srv, route53EntryConfig("wrong-secret-key"))
	st := mgr.TriggerSyncNow()
	if posts != 0 {
		t.Fatalf("expected 0 UPSERTs with bad credentials, got %d", posts)
	}
	if len(st.Entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(st.Entries))
	}
	msg := st.Entries[0].LastStatusMsg
	if !strings.Contains(msg, "AccessDenied") || !strings.Contains(msg, "record not updated") {
		t.Fatalf("expected an AccessDenied fail-closed status, got %q", msg)
	}
	if st.Entries[0].LastSyncAt != "" {
		t.Fatalf("LastSyncAt must stay empty on failure, got %q", st.Entries[0].LastSyncAt)
	}
	// The secret must never appear in the status message.
	if strings.Contains(msg, "wrong-secret-key") {
		t.Fatalf("status message leaks the secret key: %q", msg)
	}
}

func TestRoute53MissingCredentialsFailClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("Route53 must not be called without credentials")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	for _, cfg := range []string{
		`{"enabled": true, "entries": [{"provider": "route53", "hostname": "host.example.com", "zone": "Z1234567890ABC", "enabled": true}]}`,
		`{"enabled": true, "entries": [{"provider": "route53", "hostname": "host.example.com", "zone": "Z1234567890ABC", "apiToken": "AKIDONLY", "enabled": true}]}`,
		`{"enabled": true, "entries": [{"provider": "route53", "hostname": "host.example.com", "zone": "Z1234567890ABC", "apiSecret": "secret-only", "enabled": true}]}`,
	} {
		mgr := route53TestManager(t, srv, cfg)
		st := mgr.TriggerSyncNow()
		if len(st.Entries) != 1 || !strings.Contains(st.Entries[0].LastStatusMsg, "credentials not configured") {
			t.Fatalf("expected a missing-credentials status, got %+v", st.Entries)
		}
		if st.Entries[0].LastSyncAt != "" {
			t.Fatalf("LastSyncAt must stay empty, got %q", st.Entries[0].LastSyncAt)
		}
	}
}

func TestRoute53InvalidZoneIDFailsWithoutCalling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("Route53 must not be called with an invalid zone ID")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr := route53TestManager(t, srv, `{"enabled": true, "entries": [
		{"provider": "route53", "hostname": "host.example.com", "zone": "../hostedzone/Z123", "apiToken": "AKID", "apiSecret": "secret", "enabled": true}
	]}`)
	st := mgr.TriggerSyncNow()
	if len(st.Entries) != 1 || !strings.Contains(st.Entries[0].LastStatusMsg, "zone ID") {
		t.Fatalf("expected an invalid-zone-ID status, got %+v", st.Entries)
	}
	if st.Entries[0].LastSyncAt != "" {
		t.Fatalf("LastSyncAt must stay empty, got %q", st.Entries[0].LastSyncAt)
	}
}

func TestRoute53MalformedListResponseFailsClosed(t *testing.T) {
	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<ListResourceRecordSetsResponse><Unclosed`))
	}))
	defer srv.Close()

	mgr := route53TestManager(t, srv, route53EntryConfig("route53-test-secret-key"))
	st := mgr.TriggerSyncNow()
	if posts != 0 {
		t.Fatalf("expected 0 UPSERTs after an unreadable list response, got %d", posts)
	}
	if len(st.Entries) != 1 || !strings.Contains(st.Entries[0].LastStatusMsg, "unreadable list response") {
		t.Fatalf("expected an unreadable-response status, got %+v", st.Entries)
	}
	if st.Entries[0].LastSyncAt != "" {
		t.Fatalf("LastSyncAt must stay empty, got %q", st.Entries[0].LastSyncAt)
	}
}

func TestRoute53UpdateRejectedFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(route53ListStale))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <Error><Type>Sender</Type><Code>InvalidChangeBatch</Code><Message>RRSet of type A with DNS name host.example.com. is not permitted because a conflicting RRSet of type CNAME with the same DNS name already exists.</Message></Error>
</ErrorResponse>`))
	}))
	defer srv.Close()

	mgr := route53TestManager(t, srv, route53EntryConfig("route53-test-secret-key"))
	st := mgr.TriggerSyncNow()
	if len(st.Entries) != 1 || !strings.Contains(st.Entries[0].LastStatusMsg, "InvalidChangeBatch") {
		t.Fatalf("expected an InvalidChangeBatch fail-closed status, got %+v", st.Entries)
	}
	if st.Entries[0].LastSyncAt != "" {
		t.Fatalf("LastSyncAt must stay empty when the update is rejected, got %q", st.Entries[0].LastSyncAt)
	}
}

func TestRoute53NoIPFailsWithoutCalling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("Route53 must not be called when the interface has no usable IP")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr := route53TestManager(t, srv, `{"enabled": true, "entries": [
		{"provider": "route53", "hostname": "host.example.com", "zone": "Z1234567890ABC", "interface": "lo", "ipVersion": "4", "apiToken": "AKID", "apiSecret": "secret", "enabled": true}
	]}`)
	st := mgr.TriggerSyncNow()
	if len(st.Entries) != 1 || !strings.Contains(st.Entries[0].LastStatusMsg, "no IPv4 address on interface") {
		t.Fatalf("expected a no-address failure message, got %+v", st.Entries)
	}
	if st.Entries[0].LastSyncAt != "" {
		t.Fatalf("LastSyncAt must stay empty, got %q", st.Entries[0].LastSyncAt)
	}
}
