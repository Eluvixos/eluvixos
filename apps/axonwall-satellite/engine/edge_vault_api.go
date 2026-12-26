package engine

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

func (s *UkiAPIServer) registerVaultRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/vault/status", s.handleVaultStatus)
	mux.HandleFunc("/api/v1/vault/policy", s.handleVaultPolicy)
	mux.HandleFunc("/api/v1/vault/objects", s.handleVaultObjects)
	mux.HandleFunc("/api/v1/vault/objects/chunk", s.handleVaultObjectChunk)
	mux.HandleFunc("/api/v1/vault/upload/init", s.handleVaultUploadInit)
	mux.HandleFunc("/api/v1/vault/upload/chunk", s.handleVaultUploadChunk)
	mux.HandleFunc("/api/v1/vault/upload/complete", s.handleVaultUploadComplete)
	mux.HandleFunc("/api/v1/vault/upload/abort", s.handleVaultUploadAbort)
	mux.HandleFunc("/api/v1/vault/prune", s.handleVaultPrune)
	mux.HandleFunc("/api/v1/vault/witness", s.handleVaultWitness)
}

func vaultErrStatus(err error) int {
	switch {
	case errors.Is(err, ErrVaultUnavailable):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrVaultDisabled), errors.Is(err, ErrVaultTierDisabled):
		return http.StatusForbidden
	case errors.Is(err, ErrVaultBulkPaused):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrVaultQuotaExceeded):
		return http.StatusInsufficientStorage
	case errors.Is(err, ErrVaultNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrVaultConflict):
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
}

func (s *UkiAPIServer) handleVaultStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusOK, EdgeVaultStatus{Available: false, Tiers: map[string]EdgeVaultTierUsage{}})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Vault.Status())
}

func (s *UkiAPIServer) handleVaultPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.deps.Vault == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policy": s.deps.Vault.Policy()})
	case http.MethodPut:
		var pol EdgeVaultPolicy
		if err := readJSON(r, &pol); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if s.deps.Vault == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
			return
		}
		if err := s.deps.Vault.ApplyPolicy(pol); err != nil {
			writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "policy": s.deps.Vault.Policy()})
	default:
		writeMethodNotAllowed(w)
	}
}

func (s *UkiAPIServer) handleVaultObjects(w http.ResponseWriter, r *http.Request) {
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
		return
	}
	switch r.Method {
	case http.MethodGet:
		tier := strings.TrimSpace(r.URL.Query().Get("tier"))
		streamKey := strings.TrimSpace(r.URL.Query().Get("streamKey"))
		writeJSON(w, http.StatusOK, map[string]any{"objects": s.deps.Vault.ListObjects(tier, streamKey)})
	case http.MethodPut:
		var req struct {
			VaultUploadInitRequest
			DataBase64 string `json:"dataBase64"`
		}
		if err := readJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(req.DataBase64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid dataBase64"})
			return
		}
		req.TotalBytes = uint64(len(raw))
		uplID, _, err := s.deps.Vault.InitUpload(req.VaultUploadInitRequest)
		if err != nil {
			writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		if _, err := s.deps.Vault.WriteChunk(uplID, 0, raw); err != nil {
			s.deps.Vault.AbortUpload(uplID)
			writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		meta, err := s.deps.Vault.CompleteUpload(uplID, req.SignatureHex)
		if err != nil {
			writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "object": meta})
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing id query parameter"})
			return
		}
		if err := s.deps.Vault.DeleteObject(id); err != nil {
			writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "deletedId": id})
	default:
		writeMethodNotAllowed(w)
	}
}

func (s *UkiAPIServer) handleVaultObjectChunk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	length, _ := strconv.ParseInt(r.URL.Query().Get("length"), 10, 64)
	if length <= 0 || length > EdgeVaultMaxChunkBytes {
		length = EdgeVaultMaxChunkBytes
	}
	meta, data, eof, err := s.deps.Vault.ReadObjectChunk(id, offset, length)
	if err != nil {
		writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":               meta.ID,
		"tier":             meta.Tier,
		"streamKey":        meta.StreamKey,
		"generation":       meta.Generation,
		"encryption":       meta.Encryption,
		"nonceHex":         meta.NonceHex,
		"signatureHex":     meta.SignatureHex,
		"ciphertextSha256": meta.CiphertextSHA256,
		"offset":           offset,
		"length":           len(data),
		"totalBytes":       meta.SizeBytes,
		"eof":              eof,
		"dataBase64":       base64.StdEncoding.EncodeToString(data),
	})
}

func (s *UkiAPIServer) handleVaultUploadInit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
		return
	}
	var req VaultUploadInitRequest
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	uplID, off, err := s.deps.Vault.InitUpload(req)
	if err != nil {
		writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"uploadId": uplID, "extentOffset": off, "maxChunkBytes": EdgeVaultMaxChunkBytes})
}

func (s *UkiAPIServer) handleVaultUploadChunk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
		return
	}
	var req struct {
		UploadID   string `json:"uploadId"`
		Offset     uint64 `json:"offset"`
		DataBase64 string `json:"dataBase64"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.DataBase64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid dataBase64"})
		return
	}
	written, err := s.deps.Vault.WriteChunk(req.UploadID, req.Offset, raw)
	if err != nil {
		writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"uploadId": req.UploadID, "writtenBytes": written})
}

func (s *UkiAPIServer) handleVaultUploadComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
		return
	}
	var req struct {
		UploadID     string `json:"uploadId"`
		SignatureHex string `json:"signatureHex,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	meta, err := s.deps.Vault.CompleteUpload(req.UploadID, req.SignatureHex)
	if err != nil {
		writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "object": meta})
}

func (s *UkiAPIServer) handleVaultUploadAbort(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var req struct {
		UploadID string `json:"uploadId"`
	}
	_ = readJSON(r, &req)
	if s.deps.Vault != nil && req.UploadID != "" {
		s.deps.Vault.AbortUpload(req.UploadID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (s *UkiAPIServer) handleVaultPrune(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
		return
	}
	pruned, freed, err := s.deps.Vault.PruneNow()
	if err != nil {
		writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "prunedObjects": pruned, "freedBytes": freed})
}

func (s *UkiAPIServer) handleVaultWitness(w http.ResponseWriter, r *http.Request) {
	if s.deps.Vault == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": ErrVaultUnavailable.Error()})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"witness": s.deps.Vault.Status().Witness})
	case http.MethodPost:
		var req struct {
			ExpectedEpoch uint64                 `json:"expectedEpoch"`
			Witness       EdgeVaultWitnessRecord `json:"witness"`
		}
		if err := readJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		updated, err := s.deps.Vault.CompareAndSwapWitness(req.ExpectedEpoch, req.Witness)
		if err != nil {
			writeJSON(w, vaultErrStatus(err), map[string]any{"error": err.Error(), "witness": updated})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "witness": updated})
	default:
		writeMethodNotAllowed(w)
	}
}
