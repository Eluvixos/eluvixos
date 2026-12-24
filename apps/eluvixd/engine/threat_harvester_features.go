package engine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// Episode feature enrichment: JA4T and TLS SNI derivation.
//
// Before this, ja4t was a fabricated "%d_2-%d_w%d" string built
// from whatever window/MSS/wscale the first packets happened to
// carry (including SYN-ACKs, i.e. the server's values on inbound
// flows), and SNI was never populated at all: the eBPF program
// zeroed the sni field, TLS ClientHello payloads were only
// captured for already-escalated flows, and nothing parsed them.
// SNI was therefore 100% missing and JA4T present on ~1-11% of
// episodes (mostly because most episodes are UDP, but also
// because the fingerprint was wrong where present).
//
// The eBPF side now (a) captures JA4T inputs from the client SYN
// only, including the TCP option-kind order, and (b) emits
// bounded "feature payloads" (HARVESTER_ANOM_FEATURE_PAYLOAD) for
// DNS and TLS ClientHello flows so userspace can derive
// dns_entropy and SNI for every episode, not just escalated ones.
// Feature payloads are parsed and discarded; they are never stored
// as episode payload unless the flow was independently escalated.

// JA4T capture-state flags, mirrored from threat_harvester.c
// (harvester_ring_event.tcp_option_flags).
const (
	harvesterJa4tSynSeen       uint8 = 1 << 0
	harvesterJa4tMssPresent    uint8 = 1 << 1
	harvesterJa4tWscalePresent uint8 = 1 << 2
)

// formatJA4T renders the FoxIO JA4T fingerprint:
// "<window>_<option kinds in order, dash-joined>_<mss>_<wscale>",
// with "00" for an absent option list / MSS / window scale. It
// returns "" when no client SYN was seen: a mid-stream flow has no
// JA4T, and inventing one from a data packet's window (the old
// behaviour) poisons the feature.
func formatJA4T(window uint16, options []byte, mss uint16, wscale uint8, flags uint8) string {
	if flags&harvesterJa4tSynSeen == 0 {
		return ""
	}
	opts := "00"
	if len(options) > 0 {
		parts := make([]string, len(options))
		for i, kind := range options {
			parts[i] = fmt.Sprintf("%d", kind)
		}
		opts = strings.Join(parts, "-")
	}
	mssStr := "00"
	if flags&harvesterJa4tMssPresent != 0 {
		mssStr = fmt.Sprintf("%d", mss)
	}
	wscaleStr := "00"
	if flags&harvesterJa4tWscalePresent != 0 {
		wscaleStr = fmt.Sprintf("%d", wscale)
	}
	return fmt.Sprintf("%d_%s_%s_%s", window, opts, mssStr, wscaleStr)
}

const (
	// A ClientHello larger than this is not buffered further; SNI
	// beyond it is reported missing rather than growing per-flow
	// memory without bound. Post-quantum key shares push hellos
	// past 1.5KB, so the cap is generous but finite.
	maxTlsHelloBufferBytes = 8192
	// Content-only retransmit dedupe (below) is only applied to
	// chunks at least this large. Below it, a repeated chunk is
	// indistinguishable from legitimate slow-drip segmentation —
	// a ClientHello dripped a few bytes at a time legitimately
	// repeats small chunks (e.g. zero runs in the random /
	// padding), and dropping them truncates the hello so the
	// SNI never parses. A retransmitted segment that small
	// remains a known limitation until the ring-event ABI
	// carries TCP sequence numbers; realistic retransmits
	// resend a whole segment, well above this floor.
	minTlsRetransmitChunkBytes = 16
	tlsRecordHandshake         = 0x16
	tlsHandshakeClientHello    = 0x01
	tlsExtServerName           = 0x0000
)

// observeTlsPayload folds one captured payload slice into the
// flow's ClientHello reassembly buffer and extracts the SNI as
// soon as a complete hello is available. Segments may arrive
// split at any byte boundary (including slow-drip adversarial
// segmentation); payloads that do not start a TLS handshake
// record are ignored until one does. Once the SNI is known, or
// the buffer proves the stream is not a ClientHello, buffering
// stops and the raw bytes are dropped.
func (rec *pendingFlowRecord) observeTlsPayload(payload []byte) {
	if rec.sni != "" || rec.tlsHelloDone || len(payload) == 0 {
		return
	}
	if len(rec.tlsHelloBuf) == 0 {
		// Only start reassembly at a handshake record boundary.
		if len(payload) < 2 || payload[0] != tlsRecordHandshake || payload[1] != 0x03 {
			return
		}
	}
	// Hunt S3 suspected: no TCP sequence numbers reach userspace,
	// so exact retransmits are deduped by content — a chunk
	// identical to the last appended one, or one that is already
	// a prefix of the buffer (retransmitted first segment), must
	// not corrupt the reassembly. Out-of-order segments remain a
	// known limitation until the ring-event ABI carries seq.
	// The size floor matters: without it this also dropped
	// legitimately repeated small chunks from slow-drip
	// segmentation (see minTlsRetransmitChunkBytes), silently
	// breaking the SNI reassembly #313 claimed.
	if len(payload) >= minTlsRetransmitChunkBytes {
		if bytes.Equal(payload, rec.tlsHelloLastChunk) {
			return
		}
		if len(rec.tlsHelloBuf) >= len(payload) && bytes.Equal(rec.tlsHelloBuf[:len(payload)], payload) {
			return
		}
	}
	if len(rec.tlsHelloBuf)+len(payload) > maxTlsHelloBufferBytes {
		rec.tlsHelloBuf = nil
		rec.tlsHelloDone = true
		return
	}
	rec.tlsHelloBuf = append(rec.tlsHelloBuf, payload...)
	rec.tlsHelloLastChunk = append(rec.tlsHelloLastChunk[:0], payload...)
	sni, complete, valid := parseTlsClientHelloSNI(rec.tlsHelloBuf)
	if sni != "" {
		rec.sni = sni
	}
	if complete || !valid {
		rec.tlsHelloBuf = nil
		rec.tlsHelloDone = true
	}
}

// parseTlsClientHelloSNI extracts the server_name from a TLS
// ClientHello carried in one or more handshake records.
// complete reports that a full ClientHello was parsed (SNI may
// legitimately be absent, e.g. IP-literal or ECH-only hellos);
// valid=false means the bytes cannot become a ClientHello no
// matter what follows, so the caller should stop buffering.
// Incomplete-but-plausible input returns complete=false,
// valid=true. With ECH, the visible SNI is the outer public
// name; it is reported as-is.
func parseTlsClientHelloSNI(buf []byte) (sni string, complete, valid bool) {
	// Reassemble the handshake message across TLS records.
	var hs []byte
	rest := buf
	for len(rest) > 0 {
		if len(rest) < 5 {
			return "", false, true // partial record header
		}
		if rest[0] != tlsRecordHandshake || rest[1] != 0x03 {
			return "", false, false
		}
		recLen := int(binary.BigEndian.Uint16(rest[3:5]))
		if recLen > 18432 { // TLSPlaintext max 2^14 + slack
			return "", false, false
		}
		if len(rest)-5 < recLen {
			hs = append(hs, rest[5:]...)
			rest = nil
			break
		}
		hs = append(hs, rest[5:5+recLen]...)
		rest = rest[5+recLen:]
		// Stop once the handshake message is whole; trailing
		// records (CCS, app data) are not part of the hello.
		if len(hs) >= 4 {
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) >= 4+hsLen {
				break
			}
		}
	}
	if len(hs) < 4 {
		return "", false, true
	}
	if hs[0] != tlsHandshakeClientHello {
		return "", false, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen > maxTlsHelloBufferBytes {
		return "", false, false
	}
	if len(hs) < 4+hsLen {
		return "", false, true // need more segments
	}
	body := hs[4 : 4+hsLen]

	// ClientHello: version(2) random(32) session_id<0..32>
	// cipher_suites<2..2^16-2> compression<1..255> extensions.
	off := 0
	skip := func(n int) bool {
		if off+n > len(body) {
			return false
		}
		off += n
		return true
	}
	if !skip(2 + 32) {
		return "", true, true
	}
	if off >= len(body) {
		return "", true, true
	}
	if !skip(1 + int(body[off])) { // session id
		return "", true, true
	}
	if off+2 > len(body) {
		return "", true, true
	}
	if !skip(2 + int(binary.BigEndian.Uint16(body[off:off+2]))) { // cipher suites
		return "", true, true
	}
	if off >= len(body) {
		return "", true, true
	}
	if !skip(1 + int(body[off])) { // compression methods
		return "", true, true
	}
	if off+2 > len(body) {
		return "", true, true // no extensions: no SNI
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	extEnd := off + extTotal
	if extEnd > len(body) {
		extEnd = len(body)
	}
	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			return "", true, true
		}
		if extType == tlsExtServerName {
			return parseServerNameExtension(body[off : off+extLen]), true, true
		}
		off += extLen
	}
	return "", true, true
}

// parseServerNameExtension parses the server_name extension body:
// ServerNameList<2> of (name_type(1), HostName<2>). Only
// host_name (0) entries count; the name must be a plausible LDH
// hostname or it is dropped (a malformed SNI is not a feature).
func parseServerNameExtension(ext []byte) string {
	if len(ext) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	off := 2
	end := off + listLen
	if end > len(ext) {
		end = len(ext)
	}
	for off+3 <= end {
		nameType := ext[off]
		nameLen := int(binary.BigEndian.Uint16(ext[off+1 : off+3]))
		off += 3
		if off+nameLen > end {
			return ""
		}
		if nameType == 0 {
			return normalizeSNI(string(ext[off : off+nameLen]))
		}
		off += nameLen
	}
	return ""
}

func normalizeSNI(name string) string {
	name = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))
	if name == "" || len(name) > 253 {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isLDH := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !isLDH {
				return ""
			}
		}
	}
	return name
}
