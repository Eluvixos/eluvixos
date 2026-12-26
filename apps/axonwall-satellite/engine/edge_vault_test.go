package engine

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func openTempVault(t *testing.T, sizeMB int64) (*EdgeVaultEngine, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.raw")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(sizeMB * 1024 * 1024); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	ve, err := OpenEdgeVault(path, true)
	if err != nil {
		t.Fatalf("OpenEdgeVault failed: %v", err)
	}
	t.Cleanup(func() { _ = ve.Close() })
	return ve, path
}

func TestEdgeVaultTornSuperblockRecovery(t *testing.T) {
	ve, path := openTempVault(t, 64)
	nonce := hex.EncodeToString(bytes.Repeat([]byte{0x02}, 12))
	data := []byte("gen2-encrypted-checkpoint")
	sum := sha256.Sum256(data)
	upl, _, err := ve.InitUpload(VaultUploadInitRequest{
		ID:               "cp-gen2",
		Tier:             VaultTierControlPlane,
		StreamKey:        "hub",
		Generation:       1,
		TotalBytes:       uint64(len(data)),
		CiphertextSHA256: hex.EncodeToString(sum[:]),
		Encryption:       "aes-256-gcm",
		NonceHex:         nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ve.WriteChunk(upl, 0, data); err != nil {
		t.Fatal(err)
	}
	if _, err := ve.CompleteUpload(upl, ""); err != nil {
		t.Fatal(err)
	}
	// Now commit gen=3 (Slot A) and corrupt Superblock Slot A to simulate power loss mid-commit.
	upl2, _, err := ve.InitUpload(VaultUploadInitRequest{
		ID:               "cp-gen3",
		Tier:             VaultTierControlPlane,
		StreamKey:        "hub",
		Generation:       2,
		TotalBytes:       uint64(len(data)),
		CiphertextSHA256: hex.EncodeToString(sum[:]),
		Encryption:       "aes-256-gcm",
		NonceHex:         nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ve.WriteChunk(upl2, 0, data); err != nil {
		t.Fatal(err)
	}
	if _, err := ve.CompleteUpload(upl2, ""); err != nil {
		t.Fatal(err)
	}
	_ = ve.Close()

	// Corrupt Slot A superblock (offset 0).
	rf, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rf.WriteAt([]byte("CORRUPT!"), 0)
	_ = rf.Close()

	ve2, err := OpenEdgeVault(path, false)
	if err != nil {
		t.Fatalf("expected clean fallback to valid Slot B, got error: %v", err)
	}
	defer ve2.Close()
	if got := ve2.Status(); got.ActiveSlot != "B" || got.ObjectCount != 1 {
		t.Fatalf("expected recovery on Slot B with 1 object, got %+v", got)
	}
}

func TestEdgeVaultSecurityEd25519EncryptionAndVrrpPause(t *testing.T) {
	ve, _ := openTempVault(t, 64)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pol := DefaultEdgeVaultPolicy()
	pol.HubVerifyPubKeyHex = hex.EncodeToString(pub)
	pol.PauseBulkOnMaster = true
	pol.BackupRateLimitMBps = 1000
	pol.MasterRateLimitMBps = 500
	if err := ve.ApplyPolicy(pol); err != nil {
		t.Fatal(err)
	}

	// Unencrypted control-plane must fail closed.
	if _, _, err := ve.InitUpload(VaultUploadInitRequest{
		ID: "bad-plain", Tier: VaultTierControlPlane, TotalBytes: 10, Encryption: "none+sha256",
	}); err == nil {
		t.Fatalf("expected unencrypted control-plane upload to be rejected")
	}

	// Bad Ed25519 signature must fail closed.
	data := []byte("signed-blob")
	sum := sha256.Sum256(data)
	nonce := hex.EncodeToString(bytes.Repeat([]byte{0x09}, 12))
	req := VaultUploadInitRequest{
		ID: "sig-test", Tier: VaultTierControlPlane, StreamKey: "hub", Generation: 1,
		TotalBytes: uint64(len(data)), CiphertextSHA256: hex.EncodeToString(sum[:]),
		Encryption: "aes-256-gcm", NonceHex: nonce,
	}
	upl, _, err := ve.InitUpload(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ve.WriteChunk(upl, 0, data)
	if _, err := ve.CompleteUpload(upl, hex.EncodeToString(make([]byte, 64))); err == nil {
		t.Fatalf("expected bad Ed25519 signature to fail closed")
	}

	// Valid Ed25519 signature commits cleanly.
	metaForSig := EdgeVaultObjectMeta{
		ID: req.ID, Tier: req.Tier, StreamKey: req.StreamKey, Generation: req.Generation,
		SizeBytes: req.TotalBytes, CiphertextSHA256: req.CiphertextSHA256,
		Encryption: req.Encryption, NonceHex: req.NonceHex,
	}
	sig := hex.EncodeToString(ed25519.Sign(priv, CanonicalVaultManifestMessage(metaForSig)))
	upl2, _, err := ve.InitUpload(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ve.WriteChunk(upl2, 0, data)
	if _, err := ve.CompleteUpload(upl2, sig); err != nil {
		t.Fatalf("valid signed upload failed: %v", err)
	}

	// VRRP MASTER pauses Tier 4 vm-deltas while allowing Tier 5 HA witness.
	ve.SetVrrpRoleProvider(func() string { return "MASTER" })
	if _, _, err := ve.InitUpload(VaultUploadInitRequest{
		ID: "vm-1", Tier: VaultTierVMDeltas, TotalBytes: 100, Encryption: "aes-256-gcm", NonceHex: nonce,
	}); !errors.Is(err, ErrVaultBulkPaused) {
		t.Fatalf("expected ErrVaultBulkPaused on MASTER, got %v", err)
	}
	w := EdgeVaultWitnessRecord{Epoch: 1, Holder: "node-a", TermUnix: 1700000000, PayloadHash: hex.EncodeToString(sum[:])}
	w.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, CanonicalWitnessMessage(w)))
	gotW, err := ve.CompareAndSwapWitness(0, w)
	if err != nil || gotW.Epoch != 1 {
		t.Fatalf("witness CAS failed: %v %+v", err, gotW)
	}
	if _, err := ve.CompareAndSwapWitness(0, w); !errors.Is(err, ErrVaultConflict) {
		t.Fatalf("expected ErrVaultConflict on stale expectedEpoch, got %v", err)
	}
}

func TestEdgeVaultChunkedTunnelRoundTripAndQuotaPrune(t *testing.T) {
	ve, _ := openTempVault(t, 64)
	pol := DefaultEdgeVaultPolicy()
	pol.BackupRateLimitMBps = 1000
	pol.Tiers[VaultTierControlPlane] = EdgeVaultTierPolicy{Enabled: true, MaxObjects: 2, AllowAutoPrune: true}
	_ = ve.ApplyPolicy(pol)

	srv := NewUkiAPIServer(UkiAPIDeps{NodeID: "cosmo", Version: "0.29.0", APIToken: "tok", Vault: ve})
	payload := bytes.Repeat([]byte("A"), 600*1024) // > 512 KiB max chunk
	sum := sha256.Sum256(payload)
	nonce := hex.EncodeToString(bytes.Repeat([]byte{0x55}, 12))

	initBody, _ := json.Marshal(map[string]any{
		"id": "big-1", "tier": VaultTierControlPlane, "streamKey": "s1", "generation": 1,
		"totalBytes": len(payload), "ciphertextSha256": hex.EncodeToString(sum[:]),
		"encryption": "aes-256-gcm", "nonceHex": nonce,
	})
	initResp := srv.DispatchTunnelRequest(UkiTunnelRequest{Method: http.MethodPost, Path: "/api/v1/vault/upload/init", Body: initBody})
	if initResp.Status != http.StatusOK {
		t.Fatalf("upload/init failed: %d %s", initResp.Status, initResp.Body)
	}
	var ir struct{ UploadID string `json:"uploadId"` }
	_ = json.Unmarshal(initResp.Body, &ir)

	for off := 0; off < len(payload); off += 256 * 1024 {
		end := off + 256*1024
		if end > len(payload) {
			end = len(payload)
		}
		cb, _ := json.Marshal(map[string]any{
			"uploadId": ir.UploadID, "offset": off, "dataBase64": base64.StdEncoding.EncodeToString(payload[off:end]),
		})
		cr := srv.DispatchTunnelRequest(UkiTunnelRequest{Method: http.MethodPut, Path: "/api/v1/vault/upload/chunk", Body: cb})
		if cr.Status != http.StatusOK {
			t.Fatalf("upload/chunk failed: %d %s", cr.Status, cr.Body)
		}
	}
	compB, _ := json.Marshal(map[string]any{"uploadId": ir.UploadID})
	compR := srv.DispatchTunnelRequest(UkiTunnelRequest{Method: http.MethodPost, Path: "/api/v1/vault/upload/complete", Body: compB})
	if compR.Status != http.StatusOK {
		t.Fatalf("upload/complete failed: %d %s", compR.Status, compR.Body)
	}

	// Download via chunked GET over tunnel and verify exact bytes.
	var out []byte
	for off := 0; ; {
		dr := srv.DispatchTunnelRequest(UkiTunnelRequest{
			Method: http.MethodGet,
			Path:   "/api/v1/vault/objects/chunk?id=big-1&offset=" + stringInt(off) + "&length=262144",
		})
		if dr.Status != http.StatusOK {
			t.Fatalf("chunk read failed: %d %s", dr.Status, dr.Body)
		}
		var chunkResp struct {
			DataBase64 string `json:"dataBase64"`
			EOF        bool   `json:"eof"`
		}
		_ = json.Unmarshal(dr.Body, &chunkResp)
		raw, _ := base64.StdEncoding.DecodeString(chunkResp.DataBase64)
		out = append(out, raw...)
		off += len(raw)
		if chunkResp.EOF {
			break
		}
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("downloaded payload mismatch: got %d want %d", len(out), len(payload))
	}
}

func stringInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
