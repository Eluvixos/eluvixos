package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

type extentSpan struct {
	start uint64
	end   uint64
}

func alignUpBlock(n int64) int64 {
	if n <= 0 {
		return 0
	}
	if rem := n % EdgeVaultBlockSize; rem != 0 {
		return n + (EdgeVaultBlockSize - rem)
	}
	return n
}

func encodeVaultSuperblock(gen, devBytes, idxLen uint64, idxHash [32]byte) []byte {
	buf := make([]byte, EdgeVaultBlockSize)
	copy(buf[0:8], EdgeVaultSuperMagic)
	binary.BigEndian.PutUint32(buf[8:12], EdgeVaultFormatVersion)
	binary.BigEndian.PutUint64(buf[12:20], gen)
	binary.BigEndian.PutUint64(buf[20:28], devBytes)
	binary.BigEndian.PutUint64(buf[28:36], idxLen)
	copy(buf[36:68], idxHash[:])
	sum := sha256.Sum256(buf[0:4064])
	copy(buf[4064:4096], sum[:])
	return buf
}

func parseVaultSuperblock(buf []byte) (gen, devBytes, idxLen uint64, idxHash [32]byte, ok bool) {
	if len(buf) < int(EdgeVaultBlockSize) || string(buf[0:8]) != EdgeVaultSuperMagic {
		return 0, 0, 0, idxHash, false
	}
	if binary.BigEndian.Uint32(buf[8:12]) != EdgeVaultFormatVersion {
		return 0, 0, 0, idxHash, false
	}
	want := sha256.Sum256(buf[0:4064])
	if !equalVaultHash32(want, buf[4064:4096]) {
		return 0, 0, 0, idxHash, false
	}
	gen = binary.BigEndian.Uint64(buf[12:20])
	devBytes = binary.BigEndian.Uint64(buf[20:28])
	idxLen = binary.BigEndian.Uint64(buf[28:36])
	copy(idxHash[:], buf[36:68])
	if gen == 0 || idxLen == 0 || int64(idxLen) > EdgeVaultIndexSlotSize-4 {
		return 0, 0, 0, idxHash, false
	}
	return gen, devBytes, idxLen, idxHash, true
}

func equalVaultHash32(a [32]byte, b []byte) bool {
	if len(b) != 32 {
		return false
	}
	var diff byte
	for i := 0; i < 32; i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func loadActiveVaultSlot(r io.ReaderAt) (*EdgeVaultIndexPayload, uint64, string, error) {
	var bestIdx *EdgeVaultIndexPayload
	var bestGen uint64
	bestSlot := ""
	for _, s := range []struct {
		name   string
		sbOff  int64
		idxOff int64
	}{
		{"A", EdgeVaultSuperSlotAOff, EdgeVaultIndexSlotAOff},
		{"B", EdgeVaultSuperSlotBOff, EdgeVaultIndexSlotBOff},
	} {
		sbBuf := make([]byte, EdgeVaultBlockSize)
		if _, err := r.ReadAt(sbBuf, s.sbOff); err != nil {
			continue
		}
		gen, _, idxLen, wantHash, ok := parseVaultSuperblock(sbBuf)
		if !ok {
			continue
		}
		hdr := make([]byte, 4)
		if _, err := r.ReadAt(hdr, s.idxOff); err != nil {
			continue
		}
		if uint64(binary.BigEndian.Uint32(hdr)) != idxLen {
			continue
		}
		raw := make([]byte, idxLen)
		if _, err := r.ReadAt(raw, s.idxOff+4); err != nil {
			continue
		}
		if sha256.Sum256(raw) != wantHash {
			continue
		}
		var payload EdgeVaultIndexPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			continue
		}
		if bestIdx == nil || gen > bestGen {
			bestIdx = &payload
			bestGen = gen
			bestSlot = s.name
		}
	}
	if bestIdx == nil {
		return nil, 0, "", fmt.Errorf("no valid AXNVLT01 superblock found")
	}
	bestIdx.Policy = NormalizeEdgeVaultPolicy(bestIdx.Policy)
	return bestIdx, bestGen, bestSlot, nil
}

func commitVaultIndex(f *os.File, devBytes int64, nextGen uint64, idx *EdgeVaultIndexPayload) (string, error) {
	idx.UpdatedUnix = time.Now().UTC().Unix()
	raw, err := json.Marshal(idx)
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > EdgeVaultIndexSlotSize-4 {
		return "", fmt.Errorf("vault index exceeds %d bytes", EdgeVaultIndexSlotSize-4)
	}
	sbOff, idxOff, slotName := EdgeVaultSuperSlotBOff, EdgeVaultIndexSlotBOff, "B"
	if nextGen%2 == 1 {
		sbOff, idxOff, slotName = EdgeVaultSuperSlotAOff, EdgeVaultIndexSlotAOff, "A"
	}
	slotBuf := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(slotBuf[0:4], uint32(len(raw)))
	copy(slotBuf[4:], raw)
	if _, err := f.WriteAt(slotBuf, idxOff); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	sb := encodeVaultSuperblock(nextGen, uint64(devBytes), uint64(len(raw)), sha256.Sum256(raw))
	if _, err := f.WriteAt(sb, sbOff); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	dropPageCache(f, idxOff, int64(len(slotBuf)))
	return slotName, nil
}

func allocateExtent(devBytes int64, live []EdgeVaultObjectMeta, reserved []extentSpan, needed uint64) (uint64, error) {
	usableEnd := uint64((devBytes / EdgeVaultBlockSize) * EdgeVaultBlockSize)
	start := uint64(EdgeVaultDataStartOffset)
	if usableEnd <= start || needed == 0 {
		return 0, ErrVaultQuotaExceeded
	}
	spans := make([]extentSpan, 0, len(live)+len(reserved))
	for _, o := range live {
		if o.ExtentBytes > 0 {
			spans = append(spans, extentSpan{start: o.ExtentOffset, end: o.ExtentOffset + o.ExtentBytes})
		}
	}
	spans = append(spans, reserved...)
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })

	cursor := start
	for _, sp := range spans {
		if sp.end <= cursor {
			continue
		}
		if sp.start > cursor && sp.start-cursor >= needed {
			return cursor, nil
		}
		if sp.end > cursor {
			cursor = sp.end
		}
	}
	if usableEnd > cursor && usableEnd-cursor >= needed {
		return cursor, nil
	}
	return 0, ErrVaultQuotaExceeded
}

func effectiveVaultCap(pol EdgeVaultPolicy, devBytes int64) uint64 {
	arena := uint64(0)
	if devBytes > EdgeVaultDataStartOffset {
		arena = uint64(devBytes - EdgeVaultDataStartOffset)
	}
	pct := pol.MaxDiskUsagePercent
	if pct < 10 || pct > 98 {
		pct = 85
	}
	pctCap := (arena * uint64(pct)) / 100
	if pol.MaxTotalBytes > 0 && pol.MaxTotalBytes < pctCap {
		return pol.MaxTotalBytes
	}
	return pctCap
}

func pruneExpiredAndExcess(idx *EdgeVaultIndexPayload, devBytes int64, incomingTier, incomingStream string, incomingBytes uint64, nowUnix int64) (int, uint64, error) {
	pruned := 0
	var freed uint64
	// 1. Time-based retention expiry across all tiers.
	kept := make([]EdgeVaultObjectMeta, 0, len(idx.Objects))
	for _, o := range idx.Objects {
		tp := idx.Policy.Tiers[o.Tier]
		if !o.Pinned && tp.AllowAutoPrune && tp.RetentionHours > 0 && nowUnix-o.CreatedUnix > int64(tp.RetentionHours)*3600 {
			pruned++
			freed += o.SizeBytes
			continue
		}
		kept = append(kept, o)
	}
	idx.Objects = kept

	// 2. Enforce MaxObjects per (tier, streamKey) for the incoming tier.
	if incomingTier != "" {
		tp := idx.Policy.Tiers[incomingTier]
		if tp.MaxObjects > 0 {
			var matchIdx []int
			for i, o := range idx.Objects {
				if o.Tier == incomingTier && (incomingStream == "" || o.StreamKey == incomingStream) {
					matchIdx = append(matchIdx, i)
				}
			}
			// Sort oldest first.
			sort.Slice(matchIdx, func(a, b int) bool { return idx.Objects[matchIdx[a]].CreatedUnix < idx.Objects[matchIdx[b]].CreatedUnix })
			dropSet := map[int]bool{}
			needDrop := len(matchIdx) + 1 - tp.MaxObjects
			if incomingBytes == 0 {
				needDrop = len(matchIdx) - tp.MaxObjects
			}
			for _, mi := range matchIdx {
				if needDrop <= 0 {
					break
				}
				if idx.Objects[mi].Pinned || !tp.AllowAutoPrune {
					continue
				}
				dropSet[mi] = true
				needDrop--
				pruned++
				freed += idx.Objects[mi].SizeBytes
			}
			if len(dropSet) > 0 {
				next := make([]EdgeVaultObjectMeta, 0, len(idx.Objects)-len(dropSet))
				for i, o := range idx.Objects {
					if !dropSet[i] {
						next = append(next, o)
					}
				}
				idx.Objects = next
			}
		}
		// 3. Enforce per-tier byte quota and node total byte cap.
		p2, f2, err := evictUntilFits(idx, devBytes, incomingTier, incomingBytes)
		pruned += p2
		freed += f2
		if err != nil {
			return pruned, freed, err
		}
	}
	return pruned, freed, nil
}

func evictUntilFits(idx *EdgeVaultIndexPayload, devBytes int64, tier string, incomingBytes uint64) (int, uint64, error) {
	pruned := 0
	var freed uint64
	nodeCap := effectiveVaultCap(idx.Policy, devBytes)
	tp := idx.Policy.Tiers[tier]

	calcUsage := func() (total, tierUsed uint64) {
		for _, o := range idx.Objects {
			total += o.SizeBytes
			if o.Tier == tier {
				tierUsed += o.SizeBytes
			}
		}
		return total, tierUsed
	}
	for {
		total, tierUsed := calcUsage()
		nodeOK := total+incomingBytes <= nodeCap
		tierOK := tp.MaxBytes == 0 || tierUsed+incomingBytes <= tp.MaxBytes
		if nodeOK && tierOK {
			return pruned, freed, nil
		}
		if !tp.AllowAutoPrune {
			return pruned, freed, ErrVaultQuotaExceeded
		}
		victim := -1
		for i, o := range idx.Objects {
			if o.Pinned {
				continue
			}
			if !tierOK && o.Tier != tier {
				continue
			}
			if o.Tier != tier && !idx.Policy.Tiers[o.Tier].AllowAutoPrune {
				continue
			}
			if victim == -1 || o.CreatedUnix < idx.Objects[victim].CreatedUnix {
				victim = i
			}
		}
		if victim == -1 {
			return pruned, freed, ErrVaultQuotaExceeded
		}
		freed += idx.Objects[victim].SizeBytes
		pruned++
		idx.Objects = append(idx.Objects[:victim], idx.Objects[victim+1:]...)
	}
}
