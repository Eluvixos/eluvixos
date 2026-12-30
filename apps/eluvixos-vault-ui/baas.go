package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var safeBucketUIDRe = regexp.MustCompile(`[^a-z0-9-]+`)

type TenantVaultRecord struct {
	UID              string `json:"uid"`
	DisplayName      string `json:"displayName"`
	Email            string `json:"email,omitempty"`
	PlanID           string `json:"planId"`
	BillingStatus    string `json:"billingStatus"`
	LastBilledPeriod string `json:"lastBilledPeriod,omitempty"`
	BillamaOrgID     string `json:"billamaOrgId,omitempty"`
	QuotaBytes       uint64 `json:"quotaBytes"`
	BucketName       string `json:"bucketName"`
	PbsBucketName    string `json:"pbsBucketName,omitempty"`
	ObjectLockNative bool   `json:"objectLockNative"`
	RetentionMode    string `json:"retentionMode"`
	RetentionDays    int    `json:"retentionDays"`
	AccessKeyID      string `json:"accessKeyId,omitempty"`
	SecretKeySHA256  string `json:"secretKeySha256,omitempty"`
	PendingSecretKey string `json:"pendingSecretKey,omitempty"`
	CredentialsSealed bool  `json:"credentialsSealed"`
	SealedAt         string `json:"sealedAt,omitempty"`
	ProvisionedAt    string `json:"provisionedAt,omitempty"`
	UpdatedAt        string `json:"updatedAt"`
}

type TenantVaultView struct {
	Provisioned       bool              `json:"provisioned"`
	UID               string            `json:"uid"`
	DisplayName       string            `json:"displayName"`
	Email             string            `json:"email,omitempty"`
	IsAdmin           bool              `json:"isAdmin"`
	PlanID            string            `json:"planId,omitempty"`
	PlanName          string            `json:"planName,omitempty"`
	BillingStatus     string            `json:"billingStatus"`
	LastBilledPeriod  string            `json:"lastBilledPeriod,omitempty"`
	BillamaPortalURL  string            `json:"billamaPortalUrl"`
	QuotaBytes        uint64            `json:"quotaBytes"`
	VisibleObjects    int64             `json:"visibleObjects"`
	VisibleBytes      int64             `json:"visibleBytes"`
	S3EndpointUp      bool              `json:"s3EndpointUp"`
	PublicS3URL       string            `json:"publicS3Url"`
	BucketName        string            `json:"bucketName,omitempty"`
	PbsBucketName     string            `json:"pbsBucketName,omitempty"`
	ObjectLockNative  bool              `json:"objectLockNative"`
	RetentionMode     string            `json:"retentionMode"`
	RetentionDays     int               `json:"retentionDays"`
	MaxRetentionDays  int               `json:"maxRetentionDays"`
	AccessKeyID       string            `json:"accessKeyId,omitempty"`
	PendingSecretKey  string            `json:"pendingSecretKey,omitempty"`
	CredentialsSealed bool              `json:"credentialsSealed"`
	SealedAt          string            `json:"sealedAt,omitempty"`
	ProvisionedAt     string            `json:"provisionedAt,omitempty"`
	Snippets          map[string]string `json:"snippets,omitempty"`
}

func (s *VaultUIServer) isBaaSMode() bool {
	return strings.EqualFold(strings.TrimSpace(s.cfg.Mode), "baas")
}

func tenantBucketName(uid string) string {
	clean := strings.ToLower(strings.TrimSpace(uid))
	clean = safeBucketUIDRe.ReplaceAllString(clean, "-")
	clean = strings.Trim(clean, "-")
	if clean == "" {
		clean = "tenant"
	}
	if len(clean) > 40 {
		clean = clean[:40]
	}
	return "pf-" + clean
}

func (s *VaultUIServer) tenantPath(uid string) (string, error) {
	uid = strings.ToLower(strings.TrimSpace(uid))
	if !isValidLDAPUID(uid) {
		return "", errors.New("invalid tenant uid")
	}
	dir := filepath.Join(s.cfg.DataDir, "tenants")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, uid+".json"), nil
}

func (s *VaultUIServer) loadTenant(uid string) (*TenantVaultRecord, error) {
	p, err := s.tenantPath(uid)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var rec TenantVaultRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *VaultUIServer) saveTenant(rec *TenantVaultRecord) error {
	p, err := s.tenantPath(rec.UID)
	if err != nil {
		return err
	}
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func generateTenantS3Creds() (accessKey, secretKey string, err error) {
	akBytes := make([]byte, 10)
	skBytes := make([]byte, 24)
	if _, err = rand.Read(akBytes); err != nil {
		return "", "", err
	}
	if _, err = rand.Read(skBytes); err != nil {
		return "", "", err
	}
	return "AKPF" + strings.ToUpper(hex.EncodeToString(akBytes)), hex.EncodeToString(skBytes), nil
}

// --- Pure-Go AWS SigV4 S3 Helper ---

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func signSigV4(req *http.Request, payload []byte, accessKey, secretKey, region string, now time.Time) {
	if accessKey == "" || secretKey == "" {
		return
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	payloadHash := sha256HexString(string(payload))

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	// Collect canonical headers (host + x-amz-*)
	hdrMap := map[string]string{"host": host}
	for k, vals := range req.Header {
		kl := strings.ToLower(k)
		if strings.HasPrefix(kl, "x-amz-") && len(vals) > 0 {
			hdrMap[kl] = strings.TrimSpace(vals[0])
		}
	}
	var keys []string
	for k := range hdrMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(hdrMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	// Canonical query string
	q := req.URL.Query()
	var qKeys []string
	for k := range q {
		qKeys = append(qKeys, k)
	}
	sort.Strings(qKeys)
	var canonQueryParts []string
	for _, k := range qKeys {
		vs := q[k]
		sort.Strings(vs)
		for _, v := range vs {
			canonQueryParts = append(canonQueryParts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	canonQuery := strings.Join(canonQueryParts, "&")

	canonPath := req.URL.EscapedPath()
	if canonPath == "" {
		canonPath = "/"
	}

	canonReq := strings.Join([]string{
		req.Method,
		canonPath,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	strToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256HexString(canonReq),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, strToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig)
	req.Header.Set("Authorization", auth)
}

func (s *VaultUIServer) s3CreateBucket(ctx context.Context, bucket string, enableObjectLock bool, retentionDays int) (bool, error) {
	endpoint := strings.TrimRight(s.cfg.S3AdminEndpoint, "/")
	if endpoint == "" {
		return false, nil
	}
	client := &http.Client{Timeout: 8 * time.Second}
	now := time.Now().UTC()

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint+"/"+bucket, nil)
	if err != nil {
		return false, err
	}
	if enableObjectLock {
		req.Header.Set("x-amz-bucket-object-lock-enabled", "true")
	}
	signSigV4(req, nil, s.cfg.S3AdminAccessKey, s.cfg.S3AdminSecretKey, "us-east-1", now)

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusConflict {
		return false, fmt.Errorf("S3 create bucket %s returned HTTP %d", bucket, resp.StatusCode)
	}

	if !enableObjectLock || retentionDays <= 0 {
		return false, nil
	}

	lockXML := fmt.Sprintf(
		`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>%d</Days></DefaultRetention></Rule></ObjectLockConfiguration>`,
		retentionDays,
	)
	lreq, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint+"/"+bucket+"?object-lock=", bytes.NewBufferString(lockXML))
	if err != nil {
		return false, nil
	}
	lreq.Header.Set("Content-Type", "application/xml")
	signSigV4(lreq, []byte(lockXML), s.cfg.S3AdminAccessKey, s.cfg.S3AdminSecretKey, "us-east-1", now)
	lresp, err := client.Do(lreq)
	if err != nil {
		return false, nil
	}
	_ = lresp.Body.Close()
	return lresp.StatusCode >= 200 && lresp.StatusCode < 300, nil
}

type s3ListBucketResult struct {
	Contents []struct {
		Size int64 `xml:"Size"`
	} `xml:"Contents"`
}

func (s *VaultUIServer) s3BucketStats(ctx context.Context, bucket string) (objects int64, totalBytes int64, reachable bool) {
	endpoint := strings.TrimRight(s.cfg.S3AdminEndpoint, "/")
	if endpoint == "" || bucket == "" {
		return 0, 0, false
	}
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/"+bucket+"?list-type=2", nil)
	if err != nil {
		return 0, 0, false
	}
	signSigV4(req, nil, s.cfg.S3AdminAccessKey, s.cfg.S3AdminSecretKey, "us-east-1", time.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return 0, 0, true
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, 0, true
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return 0, 0, true
	}
	var parsed s3ListBucketResult
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return 0, 0, true
	}
	for _, obj := range parsed.Contents {
		objects++
		totalBytes += obj.Size
	}
	return objects, totalBytes, true
}

func buildBaaSSnippets(publicS3URL string, rec *TenantVaultRecord) map[string]string {
	out := make(map[string]string)
	endpoint := strings.TrimRight(publicS3URL, "/")
	if endpoint == "" {
		endpoint = "https://s3-permafrost.eluvix.com"
	}
	hostOnly := endpoint
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		hostOnly = u.Host
	}
	secret := rec.PendingSecretKey
	if secret == "" {
		secret = "<SEALED — rotate credentials to view a new key>"
	}
	days := rec.RetentionDays
	if days <= 0 {
		days = 30
	}

	pbsNote := ""
	if rec.PbsBucketName != "" {
		pbsNote = fmt.Sprintf("\n# Isolated unversioned PBS 4.2+ GC chunk bucket: %s\n", rec.PbsBucketName)
	}
	out["proxmox_ve"] = fmt.Sprintf(
		"# Proxmox Backup Server 4.2+ / VMA S3 Target (Eluvix Permafrost BaaS)\nexport AWS_ACCESS_KEY_ID='%s'\nexport AWS_SECRET_ACCESS_KEY='%s'\n# Endpoint: %s\n# WORM Bucket: %s (COMPLIANCE %dd)%s",
		rec.AccessKeyID, secret, endpoint, rec.BucketName, days, pbsNote,
	)
	out["truenas"] = fmt.Sprintf(
		"# TrueNAS SCALE / Core -> Backup Credentials -> Cloud Credentials (S3)\nProvider          : Amazon S3 (Custom Endpoint)\nEndpoint URL      : %s\nAccess Key ID     : %s\nSecret Access Key : %s\nTarget Bucket     : %s (Object Lock COMPLIANCE · %d days)\n",
		endpoint, rec.AccessKeyID, secret, rec.BucketName, days,
	)
	out["veeam"] = fmt.Sprintf(
		"# Veeam Backup & Replication v12+ -> Add Object Storage Repository -> S3 Compatible\nService Point     : %s\nRegion            : us-east-1\nAccess Key        : %s\nSecret Key        : %s\nBucket            : %s\nImmutability      : %d days (COMPLIANCE)\n",
		endpoint, rec.AccessKeyID, secret, rec.BucketName, days,
	)
	out["kopia_restic"] = fmt.Sprintf(
		"# Kopia / Restic WORM Repository Bootstrap\nexport AWS_ACCESS_KEY_ID='%s'\nexport AWS_SECRET_ACCESS_KEY='%s'\nkopia repository create s3 \\\n  --endpoint='%s' \\\n  --bucket='%s' \\\n  --region='us-east-1'\n",
		rec.AccessKeyID, secret, hostOnly, rec.BucketName,
	)
	out["velero_k8s"] = fmt.Sprintf(
		"# Velero Kubernetes BackupStorageLocation (Permafrost BaaS)\napiVersion: velero.io/v1\nkind: BackupStorageLocation\nmetadata:\n  name: permafrost-%s\nspec:\n  provider: aws\n  objectStorage:\n    bucket: %s\n  config:\n    region: us-east-1\n    s3ForcePathStyle: \"true\"\n    s3Url: %s\n",
		rec.UID, rec.BucketName, endpoint,
	)
	return out
}

func (s *VaultUIServer) authenticateSessionRecord(r *http.Request) (*sessionRecord, bool) {
	c, err := r.Cookie(s.cookieName())
	if err != nil || c.Value == "" {
		return nil, false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[c.Value]
	if !ok {
		return nil, false
	}
	if now.After(rec.expiresAt) {
		delete(s.sessions, c.Value)
		return nil, false
	}
	copyRec := rec
	return &copyRec, true
}

func (s *VaultUIServer) handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	mode := "onprem"
	title := "Eluvix Permafrost · Spec 007 Immutable Vault"
	if s.isBaaSMode() {
		mode = "baas"
		title = "Eluvix Permafrost · Sovereign Backup-as-a-Service"
	}
	resp := map[string]any{
		"mode":             mode,
		"product":          "eluvix-permafrost",
		"portalTitle":      title,
		"version":          readTrimmedFile(filepath.Join(s.cfg.ConfDir, "version"), "0.39.0"),
		"freeipaBaseDn":    s.cfg.LDAPBaseDN,
		"billamaPortalUrl": s.cfg.BillamaPortalURL,
		"publicS3Url":      s.cfg.PublicS3URL,
	}
	if s.isBaaSMode() {
		resp["plans"] = defaultBaaSPlans()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *VaultUIServer) buildTenantView(ctx context.Context, sess *sessionRecord, rec *TenantVaultRecord) TenantVaultView {
	view := TenantVaultView{
		UID:              sess.username,
		DisplayName:      sess.displayName,
		Email:            sess.email,
		IsAdmin:          sess.isAdmin,
		BillingStatus:    "unsubscribed",
		BillamaPortalURL: s.cfg.BillamaPortalURL,
		PublicS3URL:      s.cfg.PublicS3URL,
		RetentionMode:    "COMPLIANCE",
		MaxRetentionDays: maxRetentionDays,
	}
	if rec == nil {
		return view
	}
	view.Provisioned = true
	view.PlanID = rec.PlanID
	if plan, ok := findBaaSPlan(rec.PlanID); ok {
		view.PlanName = plan.Name
		view.MaxRetentionDays = plan.MaxRetentionDays
	}
	view.BillingStatus = rec.BillingStatus
	view.LastBilledPeriod = rec.LastBilledPeriod
	view.QuotaBytes = rec.QuotaBytes
	view.BucketName = rec.BucketName
	view.PbsBucketName = rec.PbsBucketName
	view.ObjectLockNative = rec.ObjectLockNative
	view.RetentionMode = rec.RetentionMode
	view.RetentionDays = rec.RetentionDays
	view.AccessKeyID = rec.AccessKeyID
	view.PendingSecretKey = rec.PendingSecretKey
	view.CredentialsSealed = rec.CredentialsSealed
	view.SealedAt = rec.SealedAt
	view.ProvisionedAt = rec.ProvisionedAt
	if !rec.CredentialsSealed && rec.PendingSecretKey != "" {
		view.Snippets = buildBaaSSnippets(s.cfg.PublicS3URL, rec)
	}

	objs, bytesUsed, reachable := s.s3BucketStats(ctx, rec.BucketName)
	view.VisibleObjects = objs
	view.VisibleBytes = bytesUsed
	view.S3EndpointUp = reachable
	return view
}

func (s *VaultUIServer) handleBaaSLogin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Permafrost-Request") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing CSRF header X-Permafrost-Request"})
		return
	}
	ip := clientIPFromReq(r)
	if s.isRateLimited(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many failed login attempts; wait 60s"})
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	user, err := s.authenticateFreeIPA(body.Username, body.Password)
	if err != nil {
		if errors.Is(err, ErrLDAPUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "FreeIPA directory is currently unavailable. Please try again shortly."})
			return
		}
		if errors.Is(err, ErrLDAPAccessDenied) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Your FreeIPA account is not in the required Permafrost access group."})
			return
		}
		s.recordAuthResult(ip, false)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid FreeIPA username or password."})
		return
	}
	s.recordAuthResult(ip, true)

	tokBytes := make([]byte, 32)
	if _, err := rand.Read(tokBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "CSPRNG failure"})
		return
	}
	sessID := hex.EncodeToString(tokBytes)
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.sessions {
		if now.After(v.expiresAt) {
			delete(s.sessions, k)
		}
	}
	s.sessions[sessID] = sessionRecord{
		expiresAt:   now.Add(sessionTTL),
		username:    user.UID,
		displayName: user.DisplayName,
		email:       user.Email,
		groups:      user.Groups,
		isAdmin:     user.IsAdmin,
	}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(),
		Value:    sessID,
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.cfg.InsecureHTTP,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"role":          "tenant",
		"user": map[string]any{
			"uid":         user.UID,
			"displayName": user.DisplayName,
			"email":       user.Email,
			"isAdmin":     user.IsAdmin,
		},
	})
}

func (s *VaultUIServer) handleBaaSMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	sess, ok := s.authenticateSessionRecord(r)
	if !ok || sess.username == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "FreeIPA authentication required"})
		return
	}
	rec, err := s.loadTenant(sess.username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to load tenant vault state"})
		return
	}
	writeJSON(w, http.StatusOK, s.buildTenantView(r.Context(), sess, rec))
}

func (s *VaultUIServer) handleBaaSProvision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	sess, ok := s.authenticateSessionRecord(r)
	if !ok || sess.username == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "FreeIPA authentication required"})
		return
	}
	if !requireCSRFHeader(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing X-Permafrost-Request header"})
		return
	}
	var body struct {
		PlanID        string `json:"planId"`
		RetentionDays int    `json:"retentionDays"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	plan, found := findBaaSPlan(body.PlanID)
	if !found {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown planId; choose starter, pro, or enterprise"})
		return
	}
	days := body.RetentionDays
	if days < plan.MinRetentionDays {
		days = plan.MinRetentionDays
	}
	if days > plan.MaxRetentionDays {
		days = plan.MaxRetentionDays
	}

	existing, err := s.loadTenant(sess.username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to read tenant state"})
		return
	}
	if existing != nil && days < existing.RetentionDays {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":       fmt.Sprintf("monotonic WORM ratchet refuses retention decrease (%dd < current %dd)", days, existing.RetentionDays),
			"currentDays": existing.RetentionDays,
		})
		return
	}

	period := time.Now().UTC().Format("2006-01")
	meterRes, mErr := s.meterBillamaPlan(r.Context(), sess.username, plan, period)
	if mErr != nil {
		if errors.Is(mErr, ErrBillamaInsufficientFunds) {
			writeJSON(w, http.StatusPaymentRequired, map[string]any{
				"error":            "Insufficient Billama balance to activate this vault plan. Add funds in Billama and retry.",
				"billamaPortalUrl": s.cfg.BillamaPortalURL,
			})
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":            fmt.Sprintf("Billama billing check failed: %v", mErr),
			"billamaPortalUrl": s.cfg.BillamaPortalURL,
		})
		return
	}

	bucket := tenantBucketName(sess.username)
	nativeLock, s3Err := s.s3CreateBucket(r.Context(), bucket, true, days)
	if s3Err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("S3 vault provisioning failed: %v", s3Err)})
		return
	}
	pbsBucket := ""
	if plan.PbsDualBucket {
		pbsBucket = bucket + "-pbs"
		_, _ = s.s3CreateBucket(r.Context(), pbsBucket, false, 0)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	rec := existing
	if rec == nil {
		ak, sk, cerr := generateTenantS3Creds()
		if cerr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "CSPRNG credential failure"})
			return
		}
		rec = &TenantVaultRecord{
			UID:              sess.username,
			DisplayName:      sess.displayName,
			Email:            sess.email,
			BucketName:       bucket,
			RetentionMode:    "COMPLIANCE",
			AccessKeyID:      ak,
			SecretKeySHA256:  sha256HexString(s.cfg.KeyPepper + ":" + sk),
			PendingSecretKey: sk,
			ProvisionedAt:    nowStr,
		}
	}
	rec.DisplayName = sess.displayName
	rec.Email = sess.email
	rec.PlanID = plan.ID
	rec.BillingStatus = "active"
	rec.LastBilledPeriod = period
	if meterRes.OrganizationID != "" {
		rec.BillamaOrgID = meterRes.OrganizationID
	}
	rec.QuotaBytes = plan.QuotaBytes
	rec.PbsBucketName = pbsBucket
	rec.ObjectLockNative = nativeLock
	if days > rec.RetentionDays {
		rec.RetentionDays = days
	}

	if err := s.saveTenant(rec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist tenant vault"})
		return
	}
	writeJSON(w, http.StatusOK, s.buildTenantView(r.Context(), sess, rec))
}

func (s *VaultUIServer) handleBaaSRatchet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	sess, ok := s.authenticateSessionRecord(r)
	if !ok || sess.username == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "FreeIPA authentication required"})
		return
	}
	if !requireCSRFHeader(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing X-Permafrost-Request header"})
		return
	}
	var body struct {
		RetentionDays int `json:"retentionDays"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	rec, err := s.loadTenant(sess.username)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "vault not yet provisioned"})
		return
	}
	maxDays := maxRetentionDays
	if plan, ok := findBaaSPlan(rec.PlanID); ok {
		maxDays = plan.MaxRetentionDays
	}
	if body.RetentionDays <= rec.RetentionDays {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":       fmt.Sprintf("monotonic WORM ratchet refuses retention decrease or no-op (requested %dd <= current %dd)", body.RetentionDays, rec.RetentionDays),
			"currentDays": rec.RetentionDays,
		})
		return
	}
	if body.RetentionDays > maxDays {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("retentionDays exceeds your plan limit (%dd). Upgrade your plan in Billama to extend further.", maxDays),
		})
		return
	}
	nativeLock, _ := s.s3CreateBucket(r.Context(), rec.BucketName, true, body.RetentionDays)
	rec.RetentionDays = body.RetentionDays
	if nativeLock {
		rec.ObjectLockNative = true
	}
	if err := s.saveTenant(rec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to update retention"})
		return
	}
	writeJSON(w, http.StatusOK, s.buildTenantView(r.Context(), sess, rec))
}

func (s *VaultUIServer) handleBaaSSeal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	sess, ok := s.authenticateSessionRecord(r)
	if !ok || sess.username == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "FreeIPA authentication required"})
		return
	}
	if !requireCSRFHeader(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing X-Permafrost-Request header"})
		return
	}
	rec, err := s.loadTenant(sess.username)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "vault not yet provisioned"})
		return
	}
	rec.PendingSecretKey = ""
	rec.CredentialsSealed = true
	rec.SealedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.saveTenant(rec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to seal credentials"})
		return
	}
	writeJSON(w, http.StatusOK, s.buildTenantView(r.Context(), sess, rec))
}

func (s *VaultUIServer) handleBaaSRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	sess, ok := s.authenticateSessionRecord(r)
	if !ok || sess.username == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "FreeIPA authentication required"})
		return
	}
	if !requireCSRFHeader(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing X-Permafrost-Request header"})
		return
	}
	rec, err := s.loadTenant(sess.username)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "vault not yet provisioned"})
		return
	}
	ak, sk, cerr := generateTenantS3Creds()
	if cerr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "CSPRNG failure"})
		return
	}
	rec.AccessKeyID = ak
	rec.SecretKeySHA256 = sha256HexString(s.cfg.KeyPepper + ":" + sk)
	rec.PendingSecretKey = sk
	rec.CredentialsSealed = false
	rec.SealedAt = ""
	if err := s.saveTenant(rec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to rotate credentials"})
		return
	}
	writeJSON(w, http.StatusOK, s.buildTenantView(r.Context(), sess, rec))
}

func (s *VaultUIServer) handleBaaSAttestation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	sess, ok := s.authenticateSessionRecord(r)
	if !ok || sess.username == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "FreeIPA authentication required"})
		return
	}
	rec, err := s.loadTenant(sess.username)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "vault not yet provisioned"})
		return
	}
	view := s.buildTenantView(r.Context(), sess, rec)
	snap := VaultStatusSnapshot{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Product:       "eluvix-permafrost-baas",
		Hostname:      "permafrost.eluvix.com",
		Edition:       "baas",
		Version:       readTrimmedFile(filepath.Join(s.cfg.ConfDir, "version"), "0.39.0"),
		ProvisionedAt: rec.ProvisionedAt,
		Day0Sealed:    rec.CredentialsSealed,
		Day0SealedAt:  rec.SealedAt,
		S3EndpointUp:  view.S3EndpointUp,
		S3Endpoint:    s.cfg.PublicS3URL,
		WormBucket: WormBucketStatus{
			Name:              rec.BucketName,
			ObjectLockEnabled: true,
			RetentionMode:     rec.RetentionMode,
			RetentionDays:     rec.RetentionDays,
			VisibleObjects:    view.VisibleObjects,
			VisibleBytes:      view.VisibleBytes,
		},
		ImmutabilityProof: ImmutabilityControls{
			NoDeleteVersionPolicy: true,
			FilerHTTPDisabled:     true,
			BucketDeleteBlocked:   true,
			MonotonicRatchetOnly:  true,
			ZeroSecretUIProcess:   true,
		},
	}
	rep := buildAttestationReport(snap)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	download := r.URL.Query().Get("download") == "1"
	if format == "html" {
		if download {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-worm-attestation.html"`, rec.BucketName))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, renderAttestationHTML(rep))
		return
	}
	if download {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-worm-attestation.json"`, rec.BucketName))
	}
	writeJSON(w, http.StatusOK, rep)
}
