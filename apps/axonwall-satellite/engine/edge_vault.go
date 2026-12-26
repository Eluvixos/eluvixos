package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// VaultUploadInitRequest starts a chunked streaming upload.
type VaultUploadInitRequest struct {
	ID               string `json:"id"`
	Tier             string `json:"tier"`
	StreamKey        string `json:"streamKey,omitempty"`
	Generation       uint64 `json:"generation"`
	TotalBytes       uint64 `json:"totalBytes"`
	CiphertextSHA256 string `json:"ciphertextSha256"`
	Encryption       string `json:"encryption"`
	NonceHex         string `json:"nonceHex,omitempty"`
	SignatureHex     string `json:"signatureHex,omitempty"`
	ContentType      string `json:"contentType,omitempty"`
	Pinned           bool   `json:"pinned,omitempty"`
}

type activeVaultUpload struct {
	uploadID     string
	meta         EdgeVaultObjectMeta
	extentOff    uint64
	extentBytes  uint64
	writtenBytes uint64
	hasher       hash.Hash
	createdAt    time.Time
}

// EdgeVaultEngine implements the zero-FS pure-Go AXNVLT01 raw block store & HA witness.
type EdgeVaultEngine struct {
	mu           sync.Mutex
	devicePath   string
	deviceBytes  int64
	file         *os.File
	index        EdgeVaultIndexPayload
	superGen     uint64
	activeSlot   string
	uploads      map[string]*activeVaultUpload
	vrrpRoleFn   func() string
	writeQ       chan vaultWriteJob
	stopCh       chan struct{}
	closed       bool
}

// DiscoverEdgeVaultDevice locates the AXON_VAULT raw partition (works in Zero-Shell devtmpfs without udev).
func DiscoverEdgeVaultDevice(explicit string) string {
	for _, cand := range []string{
		strings.TrimSpace(explicit),
		strings.TrimSpace(os.Getenv("AXONWALL_VAULT_DEV")),
		"/dev/disk/by-partlabel/AXON_VAULT",
		"/dev/disk/by-label/AXON_VAULT",
	} {
		if cand == "" {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(cand); err == nil {
			if st, sErr := os.Stat(resolved); sErr == nil && !st.IsDir() {
				return resolved
			}
		}
	}
	entries, err := os.ReadDir("/sys/class/block")
	if err != nil {
		return ""
	}
	for _, ent := range entries {
		uevent, err := os.ReadFile(filepath.Join("/sys/class/block", ent.Name(), "uevent"))
		if err != nil {
			continue
		}
		if strings.Contains(string(uevent), "PARTNAME=AXON_VAULT") || strings.Contains(string(uevent), "PARTNAME=axon_vault") {
			devPath := "/dev/" + ent.Name()
			if st, sErr := os.Stat(devPath); sErr == nil && !st.IsDir() {
				return devPath
			}
		}
	}
	return ""
}

// OpenEdgeVault opens (or formats if blank) a raw AXNVLT01 device or image file.
func OpenEdgeVault(devicePath string, initIfBlank bool) (*EdgeVaultEngine, error) {
	if strings.TrimSpace(devicePath) == "" {
		return nil, ErrVaultUnavailable
	}
	f, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	devBytes, err := detectBlockDeviceSize(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if devBytes < EdgeVaultMinBytes {
		_ = f.Close()
		return nil, fmt.Errorf("edge vault device %s (%d bytes) < minimum 32 MiB", devicePath, devBytes)
	}
	idx, gen, slot, err := loadActiveVaultSlot(f)
	if err != nil {
		if !initIfBlank {
			_ = f.Close()
			return nil, err
		}
		fresh := EdgeVaultIndexPayload{
			Policy:      DefaultEdgeVaultPolicy(),
			Objects:     []EdgeVaultObjectMeta{},
			UpdatedUnix: time.Now().UTC().Unix(),
		}
		fresh.Policy.DevicePath = devicePath
		slot, err = commitVaultIndex(f, devBytes, 1, &fresh)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		idx, gen = &fresh, 1
	}
	idx.Policy.DevicePath = devicePath
	e := &EdgeVaultEngine{
		devicePath:  devicePath,
		deviceBytes: devBytes,
		file:        f,
		index:       *idx,
		superGen:    gen,
		activeSlot:  slot,
		uploads:     make(map[string]*activeVaultUpload),
		writeQ:      make(chan vaultWriteJob, 16),
		stopCh:      make(chan struct{}),
	}
	e.startQoSWorker()
	slog.Info("Edge Vault raw block store ready", "device", devicePath, "bytes", devBytes, "gen", gen, "slot", slot)
	return e, nil
}

// SetVrrpRoleProvider wires VRRP state awareness into rate limiting and bulk pause.
func (e *EdgeVaultEngine) SetVrrpRoleProvider(fn func() string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.vrrpRoleFn = fn
	e.mu.Unlock()
}

// Close shuts down the idle I/O worker and closes the raw backing descriptor.
func (e *EdgeVaultEngine) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	close(e.stopCh)
	f := e.file
	e.file = nil
	e.mu.Unlock()
	if f != nil {
		return f.Close()
	}
	return nil
}

// Status returns live capacity, per-tier usage, active QoS rate, and witness lease state.
func (e *EdgeVaultEngine) Status() EdgeVaultStatus {
	if e == nil {
		return EdgeVaultStatus{Available: false, Tiers: map[string]EdgeVaultTierUsage{}}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	capBytes := effectiveVaultCap(e.index.Policy, e.deviceBytes)
	tiers := make(map[string]EdgeVaultTierUsage, 5)
	for tier, tp := range e.index.Policy.Tiers {
		tiers[tier] = EdgeVaultTierUsage{
			Enabled:        tp.Enabled,
			MaxBytes:       tp.MaxBytes,
			MaxObjects:     tp.MaxObjects,
			RetentionHours: tp.RetentionHours,
			AllowAutoPrune: tp.AllowAutoPrune,
		}
	}
	var used uint64
	for _, o := range e.index.Objects {
		used += o.SizeBytes
		tu := tiers[o.Tier]
		tu.ObjectCount++
		tu.UsedBytes += o.SizeBytes
		tiers[o.Tier] = tu
	}
	free := uint64(0)
	if capBytes > used {
		free = capBytes - used
	}
	vState := ""
	if e.vrrpRoleFn != nil {
		vState = e.vrrpRoleFn()
	}
	isMaster := strings.EqualFold(strings.TrimSpace(vState), "MASTER")
	rate := e.index.Policy.BackupRateLimitMBps
	if isMaster {
		rate = e.index.Policy.MasterRateLimitMBps
	}
	return EdgeVaultStatus{
		Available:       true,
		Enabled:         e.index.Policy.Enabled,
		DevicePath:      e.devicePath,
		DeviceBytes:     uint64(e.deviceBytes),
		EffectiveCap:    capBytes,
		UsedBytes:       used,
		FreeBytes:       free,
		ObjectCount:     len(e.index.Objects),
		SuperGeneration: e.superGen,
		ActiveSlot:      e.activeSlot,
		VrrpState:       vState,
		ActiveRateMBps:  rate,
		BulkPaused:      isMaster && e.index.Policy.PauseBulkOnMaster,
		Witness:         e.index.Witness,
		Tiers:           tiers,
	}
}

// Policy returns a copy of the active per-node vault policy.
func (e *EdgeVaultEngine) Policy() EdgeVaultPolicy {
	if e == nil {
		return DefaultEdgeVaultPolicy()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := e.index.Policy
	cp.Tiers = make(map[string]EdgeVaultTierPolicy, len(e.index.Policy.Tiers))
	for k, v := range e.index.Policy.Tiers {
		cp.Tiers[k] = v
	}
	return cp
}

// ApplyPolicy validates, updates, and atomically commits a new per-node EdgeVaultPolicy.
func (e *EdgeVaultEngine) ApplyPolicy(pol EdgeVaultPolicy) error {
	if e == nil {
		return ErrVaultUnavailable
	}
	if err := ValidateEdgeVaultPolicy(pol); err != nil {
		return err
	}
	pol = NormalizeEdgeVaultPolicy(pol)
	e.mu.Lock()
	defer e.mu.Unlock()
	pol.DevicePath = e.devicePath
	nextIdx := e.index
	nextIdx.Policy = pol
	slot, err := commitVaultIndex(e.file, e.deviceBytes, e.superGen+1, &nextIdx)
	if err != nil {
		return err
	}
	e.index = nextIdx
	e.superGen++
	e.activeSlot = slot
	return nil
}

// ListObjects returns stored objects filtered optionally by tier and streamKey.
func (e *EdgeVaultEngine) ListObjects(tier, streamKey string) []EdgeVaultObjectMeta {
	if e == nil {
		return []EdgeVaultObjectMeta{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]EdgeVaultObjectMeta, 0)
	for _, o := range e.index.Objects {
		if tier != "" && o.Tier != tier {
			continue
		}
		if streamKey != "" && o.StreamKey != streamKey {
			continue
		}
		out = append(out, o)
	}
	return out
}

// InitUpload validates policy/encryption/quotas, reserves a 4 KiB-aligned extent, and creates an upload session.
func (e *EdgeVaultEngine) InitUpload(req VaultUploadInitRequest) (string, uint64, error) {
	if e == nil {
		return "", 0, ErrVaultUnavailable
	}
	if !edgeVaultIDRe.MatchString(req.ID) || !isValidVaultTier(req.Tier) || req.Tier == VaultTierHAWitness {
		return "", 0, fmt.Errorf("invalid upload id or tier %q", req.Tier)
	}
	if req.StreamKey != "" && !edgeVaultStreamRe.MatchString(req.StreamKey) {
		return "", 0, fmt.Errorf("invalid streamKey %q", req.StreamKey)
	}
	if req.TotalBytes == 0 {
		return "", 0, fmt.Errorf("totalBytes must be > 0")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reapStaleUploadsLocked()
	if !e.index.Policy.Enabled {
		return "", 0, ErrVaultDisabled
	}
	if !e.index.Policy.Tiers[req.Tier].Enabled {
		return "", 0, ErrVaultTierDisabled
	}
	if req.Tier == VaultTierVMDeltas && e.index.Policy.PauseBulkOnMaster && e.isVrrpMaster() {
		return "", 0, ErrVaultBulkPaused
	}
	if err := validateObjectEncryption(e.index.Policy, req.Tier, req.Encryption, req.NonceHex); err != nil {
		return "", 0, err
	}
	for _, o := range e.index.Objects {
		if o.ID == req.ID {
			return "", 0, fmt.Errorf("object id %q already exists", req.ID)
		}
	}
	if _, _, err := pruneExpiredAndExcess(&e.index, e.deviceBytes, req.Tier, req.StreamKey, req.TotalBytes, time.Now().UTC().Unix()); err != nil {
		return "", 0, err
	}
	extentBytes := uint64(EdgeVaultBlockSize + alignUpBlock(int64(req.TotalBytes)))
	reserved := make([]extentSpan, 0, len(e.uploads))
	for _, u := range e.uploads {
		reserved = append(reserved, extentSpan{start: u.extentOff, end: u.extentOff + u.extentBytes})
	}
	off, err := allocateExtent(e.deviceBytes, e.index.Objects, reserved, extentBytes)
	if err != nil {
		return "", 0, err
	}
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	uploadID := "upl_" + hex.EncodeToString(rnd[:])
	e.uploads[uploadID] = &activeVaultUpload{
		uploadID: uploadID,
		meta: EdgeVaultObjectMeta{
			ID:               req.ID,
			Tier:             req.Tier,
			StreamKey:        req.StreamKey,
			Generation:       req.Generation,
			SizeBytes:        req.TotalBytes,
			ExtentOffset:     off,
			ExtentBytes:      extentBytes,
			CiphertextSHA256: strings.ToLower(strings.TrimSpace(req.CiphertextSHA256)),
			Encryption:       strings.ToLower(strings.TrimSpace(req.Encryption)),
			NonceHex:         strings.ToLower(strings.TrimSpace(req.NonceHex)),
			SignatureHex:     strings.ToLower(strings.TrimSpace(req.SignatureHex)),
			ContentType:      req.ContentType,
			CreatedUnix:      time.Now().UTC().Unix(),
			Pinned:           req.Pinned,
		},
		extentOff:   off,
		extentBytes: extentBytes,
		hasher:      sha256.New(),
		createdAt:   time.Now(),
	}
	return uploadID, off, nil
}

// WriteChunk writes a sequential chunk inside the reserved extent via the idle-I/O QoS worker.
func (e *EdgeVaultEngine) WriteChunk(uploadID string, offset uint64, chunk []byte) (uint64, error) {
	if e == nil {
		return 0, ErrVaultUnavailable
	}
	if len(chunk) > EdgeVaultMaxChunkBytes {
		return 0, fmt.Errorf("chunk exceeds max %d bytes", EdgeVaultMaxChunkBytes)
	}
	e.mu.Lock()
	u, ok := e.uploads[uploadID]
	if !ok {
		e.mu.Unlock()
		return 0, fmt.Errorf("upload session %q not found", uploadID)
	}
	if offset != u.writtenBytes || offset+uint64(len(chunk)) > u.meta.SizeBytes {
		e.mu.Unlock()
		return 0, fmt.Errorf("chunk offset/size out of bounds (expected %d)", u.writtenBytes)
	}
	writeOff := int64(u.extentOff) + EdgeVaultBlockSize + int64(offset)
	tier := u.meta.Tier
	e.mu.Unlock()

	if err := e.enqueueWrite(writeOff, chunk, tier); err != nil {
		return 0, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if cur, exists := e.uploads[uploadID]; exists {
		_, _ = cur.hasher.Write(chunk)
		cur.writtenBytes += uint64(len(chunk))
		return cur.writtenBytes, nil
	}
	return 0, fmt.Errorf("upload session %q aborted", uploadID)
}

// CompleteUpload verifies SHA-256 + optional Ed25519 signature, writes AXNEXT01 header, and commits superblock.
func (e *EdgeVaultEngine) CompleteUpload(uploadID, sigOverride string) (*EdgeVaultObjectMeta, error) {
	if e == nil {
		return nil, ErrVaultUnavailable
	}
	e.mu.Lock()
	u, ok := e.uploads[uploadID]
	if !ok {
		e.mu.Unlock()
		return nil, fmt.Errorf("upload session %q not found", uploadID)
	}
	delete(e.uploads, uploadID)
	if u.writtenBytes != u.meta.SizeBytes {
		e.mu.Unlock()
		return nil, fmt.Errorf("incomplete upload: wrote %d of %d bytes", u.writtenBytes, u.meta.SizeBytes)
	}
	sumBytes := u.hasher.Sum(nil)
	gotSHA := hex.EncodeToString(sumBytes)
	if u.meta.CiphertextSHA256 != "" && !strings.EqualFold(gotSHA, u.meta.CiphertextSHA256) {
		e.mu.Unlock()
		return nil, fmt.Errorf("ciphertext SHA-256 mismatch: got %s want %s", gotSHA, u.meta.CiphertextSHA256)
	}
	u.meta.CiphertextSHA256 = gotSHA
	if strings.TrimSpace(sigOverride) != "" {
		u.meta.SignatureHex = strings.ToLower(strings.TrimSpace(sigOverride))
	}
	if err := verifyOptionalEd25519(e.index.Policy.HubVerifyPubKeyHex, CanonicalVaultManifestMessage(u.meta), u.meta.SignatureHex); err != nil {
		e.mu.Unlock()
		return nil, err
	}
	extHdr := make([]byte, EdgeVaultBlockSize)
	copy(extHdr[0:8], EdgeVaultExtentMagic)
	binary.BigEndian.PutUint64(extHdr[8:16], u.meta.SizeBytes)
	copy(extHdr[16:48], sumBytes)
	if _, err := e.file.WriteAt(extHdr, int64(u.extentOff)); err != nil {
		e.mu.Unlock()
		return nil, err
	}
	if err := e.file.Sync(); err != nil {
		e.mu.Unlock()
		return nil, err
	}
	nextIdx := e.index
	nextIdx.Objects = append(append([]EdgeVaultObjectMeta(nil), e.index.Objects...), u.meta)
	slot, err := commitVaultIndex(e.file, e.deviceBytes, e.superGen+1, &nextIdx)
	if err != nil {
		e.mu.Unlock()
		return nil, err
	}
	e.index = nextIdx
	e.superGen++
	e.activeSlot = slot
	cp := u.meta
	e.mu.Unlock()
	return &cp, nil
}

// AbortUpload releases an in-flight upload reservation.
func (e *EdgeVaultEngine) AbortUpload(uploadID string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	delete(e.uploads, uploadID)
	e.mu.Unlock()
}

// ReadObjectChunk reads up to length bytes from a committed object and drops page cache.
func (e *EdgeVaultEngine) ReadObjectChunk(id string, offset, length int64) (*EdgeVaultObjectMeta, []byte, bool, error) {
	if e == nil {
		return nil, nil, false, ErrVaultUnavailable
	}
	if offset < 0 || length <= 0 || length > EdgeVaultMaxChunkBytes {
		return nil, nil, false, fmt.Errorf("invalid chunk range (max %d bytes)", EdgeVaultMaxChunkBytes)
	}
	e.mu.Lock()
	var target *EdgeVaultObjectMeta
	for i := range e.index.Objects {
		if e.index.Objects[i].ID == id {
			cp := e.index.Objects[i]
			target = &cp
			break
		}
	}
	f := e.file
	e.mu.Unlock()
	if target == nil {
		return nil, nil, false, ErrVaultNotFound
	}
	if uint64(offset) >= target.SizeBytes {
		return target, []byte{}, true, nil
	}
	rem := int64(target.SizeBytes) - offset
	if length > rem {
		length = rem
	}
	buf := make([]byte, length)
	readOff := int64(target.ExtentOffset) + EdgeVaultBlockSize + offset
	if _, err := f.ReadAt(buf, readOff); err != nil {
		return nil, nil, false, err
	}
	dropPageCache(f, readOff, length)
	eof := uint64(offset+length) >= target.SizeBytes
	return target, buf, eof, nil
}

// DeleteObject removes metadata for id and commits the superblock, reclaiming its extent.
func (e *EdgeVaultEngine) DeleteObject(id string) error {
	if e == nil {
		return ErrVaultUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	pos := -1
	for i, o := range e.index.Objects {
		if o.ID == id {
			pos = i
			break
		}
	}
	if pos < 0 {
		return ErrVaultNotFound
	}
	nextIdx := e.index
	nextIdx.Objects = make([]EdgeVaultObjectMeta, 0, len(e.index.Objects)-1)
	nextIdx.Objects = append(nextIdx.Objects, e.index.Objects[:pos]...)
	nextIdx.Objects = append(nextIdx.Objects, e.index.Objects[pos+1:]...)
	slot, err := commitVaultIndex(e.file, e.deviceBytes, e.superGen+1, &nextIdx)
	if err != nil {
		return err
	}
	e.index = nextIdx
	e.superGen++
	e.activeSlot = slot
	return nil
}

// PruneNow runs retention and quota pruning immediately.
func (e *EdgeVaultEngine) PruneNow() (int, uint64, error) {
	if e == nil {
		return 0, 0, ErrVaultUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	nextIdx := e.index
	nextIdx.Objects = append([]EdgeVaultObjectMeta(nil), e.index.Objects...)
	pruned, freed, err := pruneExpiredAndExcess(&nextIdx, e.deviceBytes, "", "", 0, time.Now().UTC().Unix())
	if err != nil {
		return 0, 0, err
	}
	if pruned > 0 {
		slot, cErr := commitVaultIndex(e.file, e.deviceBytes, e.superGen+1, &nextIdx)
		if cErr != nil {
			return 0, 0, cErr
		}
		e.index = nextIdx
		e.superGen++
		e.activeSlot = slot
	}
	return pruned, freed, nil
}

// CompareAndSwapWitness performs an atomic Tier 5 HA witness lease update.
func (e *EdgeVaultEngine) CompareAndSwapWitness(expectedEpoch uint64, next EdgeVaultWitnessRecord) (EdgeVaultWitnessRecord, error) {
	if e == nil {
		return EdgeVaultWitnessRecord{}, ErrVaultUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.index.Policy.Enabled || !e.index.Policy.Tiers[VaultTierHAWitness].Enabled {
		return EdgeVaultWitnessRecord{}, ErrVaultTierDisabled
	}
	if err := verifyOptionalEd25519(e.index.Policy.HubVerifyPubKeyHex, CanonicalWitnessMessage(next), next.SignatureHex); err != nil {
		return EdgeVaultWitnessRecord{}, err
	}
	cur := e.index.Witness
	if cur.Epoch != expectedEpoch || next.Epoch <= cur.Epoch {
		return cur, ErrVaultConflict
	}
	next.UpdatedUnix = time.Now().UTC().Unix()
	nextIdx := e.index
	nextIdx.Witness = next
	slot, err := commitVaultIndex(e.file, e.deviceBytes, e.superGen+1, &nextIdx)
	if err != nil {
		return cur, err
	}
	e.index = nextIdx
	e.superGen++
	e.activeSlot = slot
	return next, nil
}

func (e *EdgeVaultEngine) reapStaleUploadsLocked() {
	cutoff := time.Now().Add(-30 * time.Minute)
	for id, u := range e.uploads {
		if u.createdAt.Before(cutoff) {
			delete(e.uploads, id)
		}
	}
}
