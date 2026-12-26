package engine

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	EdgeVaultSuperMagic      = "AXNVLT01"
	EdgeVaultExtentMagic     = "AXNEXT01"
	EdgeVaultFormatVersion   = uint32(1)
	EdgeVaultBlockSize       = int64(4096)
	EdgeVaultIndexSlotSize   = int64(4 * 1024 * 1024)
	EdgeVaultSuperSlotAOff   = int64(0)
	EdgeVaultSuperSlotBOff   = int64(4096)
	EdgeVaultIndexSlotAOff   = int64(8192)
	EdgeVaultIndexSlotBOff   = int64(8192 + EdgeVaultIndexSlotSize)
	EdgeVaultDataStartOffset = int64(8192 + 2*EdgeVaultIndexSlotSize)
	EdgeVaultMinBytes        = int64(32 * 1024 * 1024)
	EdgeVaultMaxChunkBytes   = 512 * 1024

	VaultTierControlPlane   = "control-plane"
	VaultTierAuditLedger    = "audit-ledger"
	VaultTierGoldenArtifact = "golden-artifacts"
	VaultTierVMDeltas       = "vm-deltas"
	VaultTierHAWitness      = "ha-witness"
)

var (
	edgeVaultIDRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	edgeVaultStreamRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

	ErrVaultUnavailable   = errors.New("edge vault partition is not attached")
	ErrVaultDisabled      = errors.New("edge vault is disabled by policy")
	ErrVaultTierDisabled  = errors.New("edge vault tier is disabled by policy")
	ErrVaultBulkPaused    = errors.New("bulk vm-deltas writes paused while node is VRRP MASTER")
	ErrVaultQuotaExceeded = errors.New("edge vault quota or free space exceeded")
	ErrVaultNotFound      = errors.New("edge vault object not found")
	ErrVaultConflict      = errors.New("edge vault witness CAS conflict")
)

// EdgeVaultTierPolicy defines per-tier quotas and retention rules on one node.
type EdgeVaultTierPolicy struct {
	Enabled        bool   `json:"enabled"`
	MaxBytes       uint64 `json:"maxBytes,omitempty"`
	MaxObjects     int    `json:"maxObjects,omitempty"`
	RetentionHours int    `json:"retentionHours,omitempty"`
	AllowAutoPrune bool   `json:"allowAutoPrune"`
}

// EdgeVaultPolicy governs raw block vault usage, QoS, encryption, and per-tier limits.
type EdgeVaultPolicy struct {
	Enabled             bool                           `json:"enabled"`
	DevicePath          string                         `json:"devicePath,omitempty"`
	MaxDiskUsagePercent int                            `json:"maxDiskUsagePercent,omitempty"`
	MaxTotalBytes       uint64                         `json:"maxTotalBytes,omitempty"`
	BackupRateLimitMBps int                            `json:"backupRateLimitMBps,omitempty"`
	MasterRateLimitMBps int                            `json:"masterRateLimitMBps,omitempty"`
	PauseBulkOnMaster   bool                           `json:"pauseBulkOnMaster"`
	RequireEncrypted    bool                           `json:"requireEncrypted"`
	HubVerifyPubKeyHex  string                         `json:"hubVerifyPubKeyHex,omitempty"`
	Tiers               map[string]EdgeVaultTierPolicy `json:"tiers,omitempty"`
}

// EdgeVaultObjectMeta stores metadata and physical extent coordinates for one object.
type EdgeVaultObjectMeta struct {
	ID               string `json:"id"`
	Tier             string `json:"tier"`
	StreamKey        string `json:"streamKey,omitempty"`
	Generation       uint64 `json:"generation"`
	SizeBytes        uint64 `json:"sizeBytes"`
	ExtentOffset     uint64 `json:"extentOffset"`
	ExtentBytes      uint64 `json:"extentBytes"`
	CiphertextSHA256 string `json:"ciphertextSha256"`
	Encryption       string `json:"encryption"`
	NonceHex         string `json:"nonceHex,omitempty"`
	SignatureHex     string `json:"signatureHex,omitempty"`
	ContentType      string `json:"contentType,omitempty"`
	CreatedUnix      int64  `json:"createdUnix"`
	Pinned           bool   `json:"pinned,omitempty"`
}

// EdgeVaultWitnessRecord stores the Tier 5 HA quorum/fencing witness lease.
type EdgeVaultWitnessRecord struct {
	Epoch        uint64 `json:"epoch"`
	Holder       string `json:"holder,omitempty"`
	TermUnix     int64  `json:"termUnix,omitempty"`
	PayloadHash  string `json:"payloadHash,omitempty"`
	SignatureHex string `json:"signatureHex,omitempty"`
	UpdatedUnix  int64  `json:"updatedUnix,omitempty"`
}

// EdgeVaultIndexPayload is persisted inside the active A/B index slot.
type EdgeVaultIndexPayload struct {
	Policy      EdgeVaultPolicy        `json:"policy"`
	Objects     []EdgeVaultObjectMeta  `json:"objects"`
	Witness     EdgeVaultWitnessRecord `json:"witness"`
	UpdatedUnix int64                  `json:"updatedUnix"`
}

// EdgeVaultTierUsage reports live capacity usage for one tier.
type EdgeVaultTierUsage struct {
	Enabled        bool   `json:"enabled"`
	ObjectCount    int    `json:"objectCount"`
	UsedBytes      uint64 `json:"usedBytes"`
	MaxBytes       uint64 `json:"maxBytes,omitempty"`
	MaxObjects     int    `json:"maxObjects,omitempty"`
	RetentionHours int    `json:"retentionHours,omitempty"`
	AllowAutoPrune bool   `json:"allowAutoPrune"`
}

// EdgeVaultStatus reports live vault status for /api/v1/vault/status and /api/v1/status.
type EdgeVaultStatus struct {
	Available       bool                          `json:"available"`
	Enabled         bool                          `json:"enabled"`
	DevicePath      string                        `json:"devicePath,omitempty"`
	DeviceBytes     uint64                        `json:"deviceBytes"`
	EffectiveCap    uint64                        `json:"effectiveCapBytes"`
	UsedBytes       uint64                        `json:"usedBytes"`
	FreeBytes       uint64                        `json:"freeBytes"`
	ObjectCount     int                           `json:"objectCount"`
	SuperGeneration uint64                        `json:"superGeneration"`
	ActiveSlot      string                        `json:"activeSlot,omitempty"`
	VrrpState       string                        `json:"vrrpState,omitempty"`
	ActiveRateMBps  int                           `json:"activeRateMBps"`
	BulkPaused      bool                          `json:"bulkPaused"`
	Witness         EdgeVaultWitnessRecord        `json:"witness"`
	Tiers           map[string]EdgeVaultTierUsage `json:"tiers,omitempty"`
}

// DefaultEdgeVaultPolicy returns safe defaults for an Edge UKI vault partition.
func DefaultEdgeVaultPolicy() EdgeVaultPolicy {
	return EdgeVaultPolicy{
		Enabled:             true,
		MaxDiskUsagePercent: 85,
		BackupRateLimitMBps: 32,
		MasterRateLimitMBps: 4,
		PauseBulkOnMaster:   true,
		RequireEncrypted:    true,
		Tiers: map[string]EdgeVaultTierPolicy{
			VaultTierControlPlane:   {Enabled: true, MaxObjects: 32, RetentionHours: 2160, AllowAutoPrune: true},
			VaultTierAuditLedger:    {Enabled: true, MaxObjects: 256, RetentionHours: 4320, AllowAutoPrune: true},
			VaultTierGoldenArtifact: {Enabled: true, MaxObjects: 16, RetentionHours: 0, AllowAutoPrune: true},
			VaultTierVMDeltas:       {Enabled: true, MaxObjects: 14, RetentionHours: 720, AllowAutoPrune: true},
			VaultTierHAWitness:      {Enabled: true, MaxObjects: 1, AllowAutoPrune: false},
		},
	}
}

func isValidVaultTier(tier string) bool {
	switch tier {
	case VaultTierControlPlane, VaultTierAuditLedger, VaultTierGoldenArtifact, VaultTierVMDeltas, VaultTierHAWitness:
		return true
	default:
		return false
	}
}

// ValidateEdgeVaultPolicy checks bounds, tier keys, and optional Ed25519 verify key.
func ValidateEdgeVaultPolicy(p EdgeVaultPolicy) error {
	if p.MaxDiskUsagePercent != 0 && (p.MaxDiskUsagePercent < 10 || p.MaxDiskUsagePercent > 98) {
		return fmt.Errorf("edgeVault.maxDiskUsagePercent must be 10..98, got %d", p.MaxDiskUsagePercent)
	}
	if p.BackupRateLimitMBps < 0 || p.BackupRateLimitMBps > 2000 {
		return fmt.Errorf("edgeVault.backupRateLimitMBps out of range (0..2000)")
	}
	if p.MasterRateLimitMBps < 0 || p.MasterRateLimitMBps > 2000 {
		return fmt.Errorf("edgeVault.masterRateLimitMBps out of range (0..2000)")
	}
	if pk := strings.TrimSpace(p.HubVerifyPubKeyHex); pk != "" {
		raw, err := hex.DecodeString(pk)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return fmt.Errorf("edgeVault.hubVerifyPubKeyHex must be 64 hex chars (Ed25519 public key)")
		}
	}
	for tier, tp := range p.Tiers {
		if !isValidVaultTier(tier) {
			return fmt.Errorf("edgeVault.tiers: unknown tier %q", tier)
		}
		if tp.MaxObjects < 0 || tp.RetentionHours < 0 {
			return fmt.Errorf("edgeVault.tiers.%s: maxObjects and retentionHours must be >= 0", tier)
		}
	}
	return nil
}

// NormalizeEdgeVaultPolicy fills zero defaults without clobbering explicit booleans.
func NormalizeEdgeVaultPolicy(p EdgeVaultPolicy) EdgeVaultPolicy {
	def := DefaultEdgeVaultPolicy()
	if p.MaxDiskUsagePercent == 0 {
		p.MaxDiskUsagePercent = def.MaxDiskUsagePercent
	}
	if p.BackupRateLimitMBps == 0 {
		p.BackupRateLimitMBps = def.BackupRateLimitMBps
	}
	if p.MasterRateLimitMBps == 0 {
		p.MasterRateLimitMBps = def.MasterRateLimitMBps
	}
	if p.Tiers == nil {
		p.Tiers = def.Tiers
	} else {
		for k, dv := range def.Tiers {
			if _, ok := p.Tiers[k]; !ok {
				p.Tiers[k] = dv
			}
		}
	}
	return p
}

// CanonicalVaultManifestMessage returns the exact byte string signed by the Hub Ed25519 key.
func CanonicalVaultManifestMessage(meta EdgeVaultObjectMeta) []byte {
	return []byte(strings.Join([]string{
		meta.Tier,
		meta.ID,
		meta.StreamKey,
		strconv.FormatUint(meta.Generation, 10),
		strconv.FormatUint(meta.SizeBytes, 10),
		strings.ToLower(meta.CiphertextSHA256),
		strings.ToLower(meta.Encryption),
		strings.ToLower(meta.NonceHex),
	}, "|"))
}

// CanonicalWitnessMessage returns the exact byte string signed for Tier 5 HA witness updates.
func CanonicalWitnessMessage(w EdgeVaultWitnessRecord) []byte {
	return []byte(strings.Join([]string{
		"ha-witness",
		strconv.FormatUint(w.Epoch, 10),
		w.Holder,
		strconv.FormatInt(w.TermUnix, 10),
		strings.ToLower(w.PayloadHash),
	}, "|"))
}

func verifyOptionalEd25519(pubKeyHex string, msg []byte, sigHex string) error {
	pk := strings.TrimSpace(pubKeyHex)
	if pk == "" {
		return nil
	}
	pub, err := hex.DecodeString(pk)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid configured hubVerifyPubKeyHex")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("missing or invalid Ed25519 signatureHex")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return fmt.Errorf("Ed25519 manifest signature verification failed")
	}
	return nil
}

func validateObjectEncryption(pol EdgeVaultPolicy, tier, encryption, nonceHex string) error {
	enc := strings.ToLower(strings.TrimSpace(encryption))
	if tier == VaultTierGoldenArtifact && enc == "none+sha256" {
		return nil
	}
	if pol.RequireEncrypted || enc == "aes-256-gcm" {
		if enc != "aes-256-gcm" {
			return fmt.Errorf("tier %s requires encryption=aes-256-gcm", tier)
		}
		nonce, err := hex.DecodeString(strings.TrimSpace(nonceHex))
		if err != nil || len(nonce) != 12 {
			return fmt.Errorf("encryption=aes-256-gcm requires a 12-byte hex nonceHex")
		}
		return nil
	}
	if enc != "none+sha256" && enc != "aes-256-gcm" {
		return fmt.Errorf("unsupported encryption %q", encryption)
	}
	return nil
}
