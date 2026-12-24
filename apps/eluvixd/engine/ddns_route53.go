package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Route53 DDNS client.
//
// Scope (round 3 A-H1, round 5 §"Route53 DDNS — still not implemented"):
// `route53` was in allowedDdnsProviders but had no client, so every
// sync honestly reported "Not implemented" and never touched the
// record. This file adds the client: AWS Signature Version 4 signing
// (hand-rolled on the stdlib, following the S3 shipper's pattern in
// threat_harvester.go — no AWS SDK dependency) plus the
// list-compare-UPSERT update path over the Route53 2013-04-01 API.
//
// Credentials: the entry's ApiToken carries the AWS Access Key ID and
// the new ApiSecret field carries the AWS Secret Access Key, both from
// ddns_config.json — the same file that already holds the other
// providers' tokens. They are never logged and never echoed back in
// any status response. Route53 is a global service; signing uses
// us-east-1, the region AWS documents for Route53.
//
// Fail-closed: any error (missing credentials, no usable IP, network
// failure, non-2xx, unreadable or unexpected XML) returns ok=false
// and no record is written; LastSyncAt is only stamped on a confirmed
// update or a confirmed already-current record.

const (
	route53SigningRegion = "us-east-1"
	route53Service       = "route53"
	route53APIVersion    = "2013-04-01"
	route53DefaultTTL    = 300
)

// aws4EncodeStrict percent-encodes s per RFC 3986 (unreserved
// characters A-Z a-z 0-9 - _ . ~ pass through; everything else,
// including space, becomes %XX — never '+').
func aws4EncodeStrict(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// aws4SignRequest signs req in place with AWS Signature Version 4.
// It sets X-Amz-Date and, when includeContentSHA is true,
// X-Amz-Content-Sha256, and the Authorization header. The signature
// covers host and x-amz-date plus x-amz-content-sha256 when present
// and any extraSignedHeaders (lowercase names of headers the caller
// already set on req, e.g. "content-type"). now is the signing time
// (UTC); tests pass a fixed time.
func aws4SignRequest(req *http.Request, payload []byte, accessKey, secretKey, region, service string, now time.Time, includeContentSHA bool, extraSignedHeaders ...string) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req.Header.Set("X-Amz-Date", amzDate)
	signedHeaderNames := []string{"host", "x-amz-date"}
	if includeContentSHA {
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
		signedHeaderNames = append(signedHeaderNames, "x-amz-content-sha256")
	}
	for _, h := range extraSignedHeaders {
		signedHeaderNames = append(signedHeaderNames, strings.ToLower(strings.TrimSpace(h)))
	}
	sort.Strings(signedHeaderNames)

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	// Strip a default port from the Host header, as AWS expects.
	if req.URL.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	} else if req.URL.Scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	}

	// Canonical URI: each path segment strictly encoded.
	var canonicalURI string
	if req.URL.EscapedPath() == "" || req.URL.Path == "" {
		canonicalURI = "/"
	} else {
		parts := strings.Split(req.URL.Path, "/")
		for i, p := range parts {
			parts[i] = aws4EncodeStrict(p)
		}
		canonicalURI = strings.Join(parts, "/")
		if !strings.HasPrefix(canonicalURI, "/") {
			canonicalURI = "/" + canonicalURI
		}
	}

	// Canonical query string: parsed from the raw query (so '+' is
	// not decoded to a space), keys sorted, values sorted per key.
	var canonicalQuery string
	if req.URL.RawQuery != "" {
		kv := map[string][]string{}
		for _, pair := range strings.Split(req.URL.RawQuery, "&") {
			if pair == "" {
				continue
			}
			k, v, _ := strings.Cut(pair, "=")
			// Decode percent-escapes the URL parser already applied
			// to the query, then re-encode strictly; a literal '+'
			// in the raw query stays a space only if it was encoded
			// as %20 upstream, matching what AWS signs.
			dk, _ := url.QueryUnescape(strings.ReplaceAll(k, "+", "%20"))
			dv, _ := url.QueryUnescape(strings.ReplaceAll(v, "+", "%20"))
			kv[dk] = append(kv[dk], dv)
		}
		keys := make([]string, 0, len(kv))
		for k := range kv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var pairs []string
		for _, k := range keys {
			vals := kv[k]
			sort.Strings(vals)
			for _, v := range vals {
				pairs = append(pairs, aws4EncodeStrict(k)+"="+aws4EncodeStrict(v))
			}
		}
		canonicalQuery = strings.Join(pairs, "&")
	}

	headerVals := map[string]string{
		"host":                 host,
		"x-amz-date":           amzDate,
		"x-amz-content-sha256": payloadHash,
	}
	for _, h := range signedHeaderNames {
		if _, ok := headerVals[h]; !ok {
			headerVals[h] = req.Header.Get(textproto.CanonicalMIMEHeaderKey(h))
		}
	}
	var canonicalHeaders strings.Builder
	for _, h := range signedHeaderNames {
		canonicalHeaders.WriteString(h + ":" + strings.TrimSpace(headerVals[h]) + "\n")
	}
	signedHeaders := strings.Join(signedHeaderNames, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")
	reqSum := sha256.Sum256([]byte(canonicalRequest))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s",
		amzDate, scope, hex.EncodeToString(reqSum[:]))

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig))
}

// route53ListResponse is the subset of ListResourceRecordSetsResponse
// this client reads.
type route53ListResponse struct {
	XMLName            xml.Name `xml:"ListResourceRecordSetsResponse"`
	ResourceRecordSets []struct {
		Name    string `xml:"Name"`
		Type    string `xml:"Type"`
		TTL     int64  `xml:"TTL"`
		Records []struct {
			Value string `xml:"Value"`
		} `xml:"ResourceRecords>ResourceRecord"`
	} `xml:"ResourceRecordSets>ResourceRecordSet"`
	IsTruncated bool `xml:"IsTruncated"`
}

// route53ChangeResponse is the subset of ChangeResourceRecordSetsResponse
// this client reads.
type route53ChangeResponse struct {
	XMLName    xml.Name `xml:"ChangeResourceRecordSetsResponse"`
	ChangeInfo struct {
		ID     string `xml:"Id"`
		Status string `xml:"Status"`
	} `xml:"ChangeInfo"`
}

// route53ErrorResponse is the AWS error envelope returned with a
// non-2xx status.
type route53ErrorResponse struct {
	XMLName xml.Name `xml:"ErrorResponse"`
	Error   struct {
		Type    string `xml:"Type"`
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
	RequestID string `xml:"RequestId"`
}

// route53ErrText extracts a terse code/message from an error body, or
// falls back to the raw body (truncated) when it is not AWS XML.
func route53ErrText(body []byte) string {
	var e route53ErrorResponse
	if err := xml.Unmarshal(body, &e); err == nil && e.Error.Code != "" {
		if e.Error.Message != "" {
			return e.Error.Code + ": " + e.Error.Message
		}
		return e.Error.Code
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	if s == "" {
		return "empty error body"
	}
	return s
}

// route53Do performs one signed Route53 API call and returns the
// response body and status. Any transport or request-building error
// is returned; a non-2xx status is NOT an error here — the caller
// decides, so the AWS error code can be surfaced.
func (m *DdnsManager) route53Do(method, url string, payload []byte, accessKey, secretKey string) ([]byte, int, error) {
	req, err := http.NewRequest(method, url, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/xml")
	}
	aws4SignRequest(req, payload, accessKey, secretKey, route53SigningRegion, route53Service, time.Now(), true)
	resp, err := m.httpDo(req)
	if err != nil {
		return nil, 0, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	return body, resp.StatusCode, nil
}

// route53CurrentRecord returns the current values of the entry's
// record, and whether an exact name+type record exists.
func (m *DdnsManager) route53CurrentRecord(e DdnsEntry, zoneID, recType, accessKey, secretKey string) ([]string, bool, error) {
	base := m.route53BaseURL
	if base == "" {
		base = "https://route53.amazonaws.com"
	}
	base = strings.TrimSuffix(base, "/")
	listURL := fmt.Sprintf("%s/%s/hostedzone/%s/rrset?name=%s&type=%s&maxitems=1",
		base, route53APIVersion, url.PathEscape(zoneID),
		url.QueryEscape(e.Hostname), recType)
	body, status, err := m.route53Do(http.MethodGet, listURL, nil, accessKey, secretKey)
	if err != nil {
		return nil, false, err
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("list records HTTP %d: %s", status, route53ErrText(body))
	}
	var list route53ListResponse
	if err := xml.Unmarshal(body, &list); err != nil {
		return nil, false, fmt.Errorf("unreadable list response: %v", err)
	}
	want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Hostname), "."))
	for _, rrs := range list.ResourceRecordSets {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rrs.Name), "."))
		if name != want || !strings.EqualFold(strings.TrimSpace(rrs.Type), recType) {
			continue
		}
		vals := make([]string, 0, len(rrs.Records))
		for _, r := range rrs.Records {
			vals = append(vals, strings.TrimSpace(r.Value))
		}
		return vals, true, nil
	}
	return nil, false, nil
}

// route53Upsert writes the record with a single UPSERT change.
func (m *DdnsManager) route53Upsert(e DdnsEntry, zoneID, recType, ip, accessKey, secretKey string) error {
	base := m.route53BaseURL
	if base == "" {
		base = "https://route53.amazonaws.com"
	}
	base = strings.TrimSuffix(base, "/")
	changeURL := fmt.Sprintf("%s/%s/hostedzone/%s/rrset",
		base, route53APIVersion, url.PathEscape(zoneID))

	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` +
		`<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/` + route53APIVersion + `/">` +
		`<ChangeBatch><Changes><Change><Action>UPSERT</Action><ResourceRecordSet>`)
	writeElem := func(name, val string) {
		buf.WriteString("<" + name + ">")
		_ = xml.EscapeText(&buf, []byte(val))
		buf.WriteString("</" + name + ">")
	}
	writeElem("Name", e.Hostname)
	writeElem("Type", recType)
	writeElem("TTL", fmt.Sprintf("%d", route53DefaultTTL))
	buf.WriteString("<ResourceRecords><ResourceRecord>")
	writeElem("Value", ip)
	buf.WriteString("</ResourceRecord></ResourceRecords>")
	buf.WriteString(`</ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>`)

	body, status, err := m.route53Do(http.MethodPost, changeURL, buf.Bytes(), accessKey, secretKey)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("change records HTTP %d: %s", status, route53ErrText(body))
	}
	var ch route53ChangeResponse
	if err := xml.Unmarshal(body, &ch); err != nil {
		return fmt.Errorf("unreadable change response: %v", err)
	}
	if strings.TrimSpace(ch.ChangeInfo.ID) == "" {
		return fmt.Errorf("change response missing ChangeInfo Id; update not confirmed")
	}
	return nil
}

func isValidRoute53ZoneID(zoneID string) bool {
	if zoneID == "" || len(zoneID) > 32 {
		return false
	}
	for _, r := range zoneID {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return false
		}
	}
	return true
}

// syncRoute53 keeps one Route53 record pointed at the box's current
// public IP: list the record, compare, UPSERT only on change.
// Every failure path returns ok=false with no write attempted or
// confirmed, so LastSyncAt is never stamped on a failed sync.
func (m *DdnsManager) syncRoute53(e DdnsEntry) (string, bool) {
	accessKey := strings.TrimSpace(e.ApiToken)
	secretKey := strings.TrimSpace(e.ApiSecret)
	if accessKey == "" || secretKey == "" {
		return "Route53 AWS credentials not configured (apiToken = access key ID, apiSecret = secret access key); record not updated", false
	}
	zoneID := strings.TrimSpace(e.Zone)
	if !isValidRoute53ZoneID(zoneID) {
		return "Route53 hosted zone ID not configured or invalid (zone field must hold the hosted zone ID); record not updated", false
	}
	ip, err := ddnsInterfaceIP(e.Interface, e.IpVersion)
	if err != nil {
		return fmt.Sprintf("Route53 error: %v; record not updated", err), false
	}
	recType := "A"
	if ddnsWantsIPv6(e.IpVersion) {
		recType = "AAAA"
	}
	current, found, err := m.route53CurrentRecord(e, zoneID, recType, accessKey, secretKey)
	if err != nil {
		return fmt.Sprintf("Route53 error: %v; record not updated", err), false
	}
	if found && len(current) == 1 && current[0] == ip {
		return fmt.Sprintf("Route53 already up to date (%s -> %s)", e.Hostname, ip), true
	}
	if err := m.route53Upsert(e, zoneID, recType, ip, accessKey, secretKey); err != nil {
		return fmt.Sprintf("Route53 error: %v; record not updated", err), false
	}
	return fmt.Sprintf("Route53 updated %s -> %s", e.Hostname, ip), true
}
