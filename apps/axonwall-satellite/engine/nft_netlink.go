package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Netfilter Netlink & nf_tables kernel ABI constants (from <linux/netfilter/nfnetlink.h> and <linux/netfilter/nf_tables.h>)
const (
	nfnetlinkV0        = 0
	nfnlSubsysNftables = 10
	nfnlMsgBatchBegin  = 0x10 // NLMSG_MIN_TYPE
	nfnlMsgBatchEnd    = 0x11 // NLMSG_MIN_TYPE + 1
	nlaFNested         = 0x8000
	nlaFNetByteorder   = 0x4000

	nfprotoUnspec = 0
	nfprotoInet   = 1
	nfprotoIPv4   = 2
	nfprotoIPv6   = 10

	nfInetPreRouting  = 0
	nfInetLocalIn     = 1
	nfInetForward     = 2
	nfInetLocalOut    = 3
	nfInetPostRouting = 4
	nfNetdevIngress   = 0

	nfDrop   = 0
	nfAccept = 1

	nftRegVerdict = 0
	nftReg1       = 1
	nftReg2       = 2
	nftReg32_00   = 8
	nftReg32_01   = 9

	// Immediate-verdict codes for non-terminal verdicts (negative values
	// in the kernel's nft_verdict, expressed as uint32).
	nftContinue = 0xffffffff // -1 as uint32
	nftBreak    = 0xfffffffe // -2 as uint32
	nftJump     = 0xfffffffd // -3 as uint32
	nftGoto     = 0xfffffffc // -4 as uint32
	nftReturn   = 0xfffffffb // -5 as uint32

	// nft_reject_types (NFT_REJECT_ICMP_UNREACH=0, NFT_REJECT_TCP_RST=1,
	// NFT_REJECT_ICMPX_UNREACH=2) and nft_reject_attributes.
	nftRejectICMPUnreach   = 0
	nftRejectTCPRst        = 1
	nftRejectICMPXUnreach  = 2
	nftaRejectType         = 1
	nftaRejectICMPCode     = 2
	nftRejectCodePortUnrch = 3 // ICMP_PORT_UNREACH

	// nf_tables_msg_types
	nftMsgNewTable     = 0
	nftMsgDelTable     = 2
	nftMsgNewChain     = 3
	nftMsgNewRule      = 6
	nftMsgNewSet       = 9
	nftMsgNewSetElem   = 12
	nftMsgDelSetElem   = 14
	nftMsgNewFlowtable = 22

	// nft_table_attributes
	nftaTableName  = 1
	nftaTableFlags = 2

	// nft_chain_attributes
	nftaChainTable  = 1
	nftaChainName   = 3
	nftaChainHook   = 4
	nftaChainPolicy = 5
	nftaChainType   = 7

	// nft_hook_attributes
	nftaHookHooknum  = 1
	nftaHookPriority = 2

	// nft_set_attributes
	nftaSetTable   = 1
	nftaSetName    = 2
	nftaSetFlags   = 3
	nftaSetKeyType = 4
	nftaSetKeyLen  = 5
	nftaSetID      = 10

	// nft_set_elem_list_attributes
	nftaSetElemListTable    = 1
	nftaSetElemListSet      = 2
	nftaSetElemListElements = 3

	// nft_set_elem_attributes
	nftaSetElemKey   = 1
	nftaSetElemFlags = 3

	// nft_flowtable_attributes
	nftaFlowtableTable = 1
	nftaFlowtableName  = 2
	nftaFlowtableHook  = 3
	nftaFlowtableFlags = 7

	// nft_flowtable_hook_attributes
	nftaFlowtableHookNum      = 1
	nftaFlowtableHookPriority = 2
	nftaFlowtableHookDevs     = 3

	// nft_device_attributes
	nftaDeviceName = 1

	// nft_rule_attributes
	nftaRuleTable       = 1
	nftaRuleChain       = 2
	nftaRuleExpressions = 4
	nftaRuleUserdata    = 7

	// nft_list_attributes
	nftaListElem = 1

	// nft_expr_attributes
	nftaExprName = 1
	nftaExprData = 2

	// nft_data_attributes & nft_verdict_attributes
	nftaDataValue    = 1
	nftaDataVerdict  = 2
	nftaVerdictCode  = 1
	nftaVerdictChain = 2

	// nft_immediate_attributes
	nftaImmediateDreg = 1
	nftaImmediateData = 2

	// nft_meta_attributes & keys
	nftaMetaDreg   = 1
	nftaMetaKey    = 2
	nftMetaIIfName = 6
	nftMetaOIfName = 7
	nftMetaNFProto = 15
	nftMetaL4Proto = 16

	// nft_payload_attributes & bases
	nftaPayloadDreg           = 1
	nftaPayloadBase           = 2
	nftaPayloadOffset         = 3
	nftaPayloadLen            = 4
	nftPayloadLLHeader        = 0
	nftPayloadNetworkHeader   = 1
	nftPayloadTransportHeader = 2

	// nft_cmp_attributes & ops
	nftaCmpSreg = 1
	nftaCmpOp   = 2
	nftaCmpData = 3
	nftCmpEq    = 0
	nftCmpNeq   = 1

	// nft_lookup_attributes
	nftaLookupSet   = 1
	nftaLookupSreg  = 2
	nftaLookupFlags = 4
	nftLookupFInv   = 1

	// nft_bitwise_attributes
	nftaBitwiseSreg = 1
	nftaBitwiseDreg = 2
	nftaBitwiseLen  = 3
	nftaBitwiseMask = 4
	nftaBitwiseXor  = 5

	// nft_ct_attributes & keys
	nftaCtDreg  = 1
	nftaCtKey   = 2
	nftCtState  = 0
	nftCtStatus = 2
	// nf_conntrack state bitmask values:
	// IP_CT_ESTABLISHED=0 (bit 1 -> 2), IP_CT_RELATED=1 (bit 2 -> 4), IP_CT_NEW=2 (bit 3 -> 8), INVALID=bit 0 -> 1
	nfCtStateInvalidBit     = 1 << 0
	nfCtStateEstablishedBit = (1 << 1) | (1 << 2) // ESTABLISHED | RELATED
	nfCtStateNewBit         = 1 << 3
	// nf_conntrack status bitmask values (<linux/netfilter/nf_conntrack_common.h>)
	ipConntrackStatusExpected  = 1 << 0
	ipConntrackStatusSeenReply = 1 << 1
	ipConntrackStatusAssured   = 1 << 2
	ipConntrackStatusConfirmed = 1 << 3
	ipConntrackStatusSrcNat    = 1 << 4
	ipConntrackStatusDstNat    = 1 << 5
	ipConntrackStatusDying     = 1 << 9

	// nft_limit_attributes
	nftaLimitRate  = 1
	nftaLimitUnit  = 2
	nftaLimitBurst = 3
	nftaLimitType  = 4
	nftaLimitFlags = 5
	nftLimitFInv   = 1 // NFT_LIMIT_F_INV: match when over rate

	// nft_log_attributes
	nftaLogPrefix = 2
	nftaLogLevel  = 5

	// nft_masq_attributes
	nftaMasqFlags = 1

	// nft_offload_attributes
	nftaFlowTableName = 1
)

// NftCompiledBatch holds the serialized netlink messages for an atomic nf_tables transaction.
type NftCompiledBatch struct {
	TableName  string
	Sets       []NftSetSpec
	Flowtables []NftFlowtableSpec
	Chains     []NftChainSpec
	Rules      []NftRuleSpec
	RawMsgs    [][]byte
	// DroppedFlowOffloadRules records flow_offload rules that
	// serializeNftBatch skipped because the batch defines no
	// flowtable. CompileNftScriptToNetlinkBatch treats any entry
	// here as a compile error (round-2 A-L34); the field exists so
	// the drop is observable instead of silent.
	DroppedFlowOffloadRules []string
}

type NftSetSpec struct {
	Name     string
	KeyType  string // ipv4_addr, ipv6_addr, ether_addr
	KeyLen   uint32
	Interval bool
	SetID    uint32
	// ElementSpecs holds the raw `elements = { ... }` entries as written
	// in the script; Elements holds the same entries resolved to key
	// bytes (with End set for interval elements) once the set closes.
	ElementSpecs []string
	Elements     []NftSetElement
}

// NftSetElement is one initial element of a named set: a single key, or a
// half-open interval [Key, End) for interval sets (CIDRs and ranges).
type NftSetElement struct {
	Key []byte
	End []byte // nil for a singleton element
}

type NftFlowtableSpec struct {
	Name      string
	HookNum   uint32
	Priority  int32
	Devices   []string
	HwOffload bool
}

type NftChainSpec struct {
	Name     string
	Type     string // filter, nat
	Hook     string // input, forward, output, postrouting
	HookNum  uint32
	Priority int32
	Policy   uint32 // nfAccept or nfDrop
}

type NftRuleSpec struct {
	Chain       string
	RawLine     string
	Comment     string
	Expressions [][]byte
}

// splitSetElementEntries splits a raw `elements = { ... }` body on commas,
// dropping empty entries and trailing semicolons/quotes.
func splitSetElementEntries(body string) []string {
	var out []string
	for _, e := range strings.Split(body, ",") {
		e = strings.TrimSpace(e)
		e = strings.TrimSuffix(e, ";")
		e = strings.Trim(e, `"`)
		e = strings.TrimSpace(e)
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}

// resolveSetElements converts a set's raw element strings into key bytes
// once the set's key type is known. CIDRs and ranges become half-open
// intervals [network, broadcast+1); singletons in an interval set become
// [addr, addr+1), matching AddSetElementNetlink. A prefix or range in a
// non-interval set is an error: the kernel would reject it, so failing
// compilation (and falling back to the nft binary) is the honest outcome.
func resolveSetElements(s *NftSetSpec) error {
	if len(s.ElementSpecs) == 0 {
		return nil
	}
	keyLen := int(s.KeyLen)
	if keyLen == 0 {
		// No `type` line was seen; mirror the serializer's ipv4 default.
		s.KeyType = "ipv4_addr"
		s.KeyLen = 4
		keyLen = 4
	}
	parseKey := func(text string) ([]byte, error) {
		switch s.KeyType {
		case "ipv6_addr":
			ip := net.ParseIP(text)
			if ip == nil || ip.To4() != nil {
				return nil, fmt.Errorf("invalid IPv6 address %q", text)
			}
			return []byte(ip.To16()), nil
		case "ether_addr":
			hw, err := net.ParseMAC(text)
			if err != nil {
				return nil, fmt.Errorf("invalid MAC %q: %w", text, err)
			}
			return []byte(hw), nil
		default:
			ip := net.ParseIP(text)
			if ip == nil || ip.To4() == nil {
				return nil, fmt.Errorf("invalid IPv4 address %q", text)
			}
			return []byte(ip.To4()), nil
		}
	}
	for _, entry := range s.ElementSpecs {
		if strings.Contains(entry, " - ") || (strings.Contains(entry, "-") && !strings.Contains(entry, "/") && !strings.Contains(entry, ":")) {
			// Range `10.0.0.1 - 10.0.0.10` (the "-" check excludes
			// IPv6 addresses and CIDRs, which contain ":" or "/").
			parts := strings.SplitN(entry, "-", 2)
			if len(parts) != 2 {
				return fmt.Errorf("malformed set element range %q", entry)
			}
			if !s.Interval {
				return fmt.Errorf("range element %q requires an interval set", entry)
			}
			start, err := parseKey(strings.TrimSpace(parts[0]))
			if err != nil {
				return err
			}
			endIP, err := parseKey(strings.TrimSpace(parts[1]))
			if err != nil {
				return err
			}
			end, ok := incrementIPBytes(endIP)
			if !ok {
				return fmt.Errorf("range element %q overflows the address space", entry)
			}
			s.Elements = append(s.Elements, NftSetElement{Key: start, End: end})
			continue
		}
		if strings.Contains(entry, "/") {
			_, ipNet, err := net.ParseCIDR(entry)
			if err != nil {
				return fmt.Errorf("invalid CIDR element %q: %w", entry, err)
			}
			if !s.Interval {
				return fmt.Errorf("CIDR element %q requires an interval set", entry)
			}
			start := []byte(ipNet.IP)
			if len(start) != keyLen {
				// net.ParseCIDR returns a 4-byte IP for v4 CIDRs and
				// 16-byte for v6; normalize to the set's key length.
				if ip4 := ipNet.IP.To4(); ip4 != nil && keyLen == 4 {
					start = []byte(ip4)
				} else if keyLen == 16 {
					start = []byte(ipNet.IP.To16())
				} else {
					return fmt.Errorf("CIDR element %q does not match set key length %d", entry, keyLen)
				}
			}
			mask := []byte(ipNet.Mask)
			if len(mask) != keyLen {
				return fmt.Errorf("CIDR element %q does not match set key length %d", entry, keyLen)
			}
			last := make([]byte, keyLen)
			for i := range start {
				last[i] = start[i] | ^mask[i]
			}
			end, ok := incrementIPBytes(last)
			if !ok {
				return fmt.Errorf("CIDR element %q covers the whole address space", entry)
			}
			s.Elements = append(s.Elements, NftSetElement{Key: start, End: end})
			continue
		}
		key, err := parseKey(entry)
		if err != nil {
			return err
		}
		if len(key) != keyLen {
			return fmt.Errorf("set element %q does not match set key length %d", entry, keyLen)
		}
		el := NftSetElement{Key: key}
		if s.Interval {
			end, ok := incrementIPBytes(key)
			if !ok {
				return fmt.Errorf("set element %q overflows the address space", entry)
			}
			el.End = end
		}
		s.Elements = append(s.Elements, el)
	}
	return nil
}

// stripUnquotedNftComment removes trailing `# ...` comments outside double quotes.
func stripUnquotedNftComment(s string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inQuote = false
			}
			continue
		}
		if ch == '"' {
			inQuote = true
			continue
		}
		if ch == '#' {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

// countBraceDelta counts unquoted '{' and '}' characters in a comment-stripped line.
func countBraceDelta(s string) (opens, closes int) {
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inQuote = false
			}
			continue
		}
		switch ch {
		case '"':
			inQuote = true
		case '{':
			opens++
		case '}':
			closes++
		}
	}
	return opens, closes
}

// CompileNftScriptToNetlinkBatch parses an Axonwall nftables script (emergency lockdown or
// satellite/edge-ngfw policy) into an atomic sequence of NETLINK_NETFILTER messages.
// It requires zero userland binaries (/usr/sbin/nft) or C libraries.
func CompileNftScriptToNetlinkBatch(script string) (*NftCompiledBatch, error) {
	batch := &NftCompiledBatch{
		TableName: "axonwall",
	}

	lines := strings.Split(script, "\n")
	inTable := false
	tableSeen := false
	braceDepth := 0
	inSet := ""
	var curSet NftSetSpec
	inFlowtable := ""
	var curFt NftFlowtableSpec
	inChain := ""
	var curChain NftChainSpec
	nextSetID := uint32(1)
	inElements := false
	var elemBuf strings.Builder

	for _, rawLine := range lines {
		line := stripUnquotedNftComment(strings.TrimSpace(rawLine))
		if line == "" {
			continue
		}
		if !tableSeen && line == "flush ruleset" {
			continue
		}

		opens, closes := countBraceDelta(line)

		if !inTable {
			fields := strings.Fields(line)
			if len(fields) == 4 && fields[0] == "flush" && fields[1] == "table" && fields[2] == "inet" {
				continue
			}
			if len(fields) > 0 && fields[0] == "table" {
				if tableSeen {
					return nil, fmt.Errorf("multi-table nftables scripts are not supported in native netlink compiler")
				}
				if len(fields) < 3 || fields[1] != "inet" || strings.HasPrefix(fields[2], "{") {
					return nil, fmt.Errorf("non-inet nftables table %q is not supported in native netlink compiler", line)
				}
				tableName := strings.TrimSuffix(fields[2], "{")
				if tableName == "" {
					return nil, fmt.Errorf("missing table name in %q", line)
				}
				if opens == 0 {
					return nil, fmt.Errorf("expected '{' opening table %q in %q", tableName, line)
				}
				braceDepth += opens - closes
				if braceDepth < 0 {
					return nil, fmt.Errorf("unexpected '}' in table declaration %q", line)
				}
				if braceDepth == 0 {
					openIdx := strings.Index(line, "{")
					closeIdx := strings.LastIndex(line, "}")
					if openIdx >= 0 && closeIdx > openIdx && strings.TrimSpace(line[openIdx+1:closeIdx]) != "" {
						return nil, fmt.Errorf("single-line populated table %q requires nft binary fallback", tableName)
					}
					batch.TableName = tableName
					inTable = false
					continue
				}
				if openIdx := strings.Index(line, "{"); openIdx >= 0 && strings.TrimSpace(line[openIdx+1:]) != "" {
					return nil, fmt.Errorf("unexpected inline statement after table open in %q", line)
				}
				batch.TableName = tableName
				tableSeen = true
				inTable = true
				continue
			}
			return nil, fmt.Errorf("unexpected top-level statement outside inet table in native netlink compiler: %q", line)
		}

		braceDepth += opens - closes
		if braceDepth < 0 {
			return nil, fmt.Errorf("unexpected '}' in nftables script at %q", line)
		}

		if inSet != "" {
			// A-H7 (round 2): `elements = { ... }` inside a set block
			// used to be discarded, so the set was created empty and
			// blocklists failed open. Accumulate the element list
			// (which may span lines) and resolve it when the set closes.
			if inElements {
				if idx := strings.Index(line, "}"); idx >= 0 {
					elemBuf.WriteString(line[:idx])
					curSet.ElementSpecs = append(curSet.ElementSpecs, splitSetElementEntries(elemBuf.String())...)
					elemBuf.Reset()
					inElements = false
					if braceDepth <= 1 {
						if err := resolveSetElements(&curSet); err != nil {
							return nil, fmt.Errorf("set %s: %w", curSet.Name, err)
						}
						batch.Sets = append(batch.Sets, curSet)
						inSet = ""
						if braceDepth == 0 {
							inTable = false
						}
					}
				} else {
					elemBuf.WriteString(line)
					elemBuf.WriteString(",")
				}
				continue
			}
			if braceDepth <= 1 && (line == "}" || strings.HasSuffix(line, "}")) {
				if strings.HasPrefix(line, "elements") {
					rest := strings.TrimSpace(strings.TrimPrefix(line, "elements"))
					rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
					openIdx := strings.Index(rest, "{")
					if openIdx < 0 {
						return nil, fmt.Errorf("set %s: malformed elements line %q", curSet.Name, line)
					}
					rest = rest[openIdx+1:]
					if closeIdx := strings.Index(rest, "}"); closeIdx >= 0 {
						curSet.ElementSpecs = append(curSet.ElementSpecs, splitSetElementEntries(rest[:closeIdx])...)
					}
				} else if line != "}" && strings.TrimSpace(strings.ReplaceAll(line, " ", "")) != "}}" {
					return nil, fmt.Errorf("set %s: unexpected closing line %q", curSet.Name, line)
				}
				if err := resolveSetElements(&curSet); err != nil {
					return nil, fmt.Errorf("set %s: %w", curSet.Name, err)
				}
				batch.Sets = append(batch.Sets, curSet)
				inSet = ""
				if braceDepth == 0 {
					inTable = false
				}
				continue
			}
			if strings.HasPrefix(line, "type ") {
				// A-L33: type and flags may share one line
				// ("type ipv4_addr; flags interval;"). The old
				// if/else-if took the type branch and never saw
				// the interval flag, and recorded the whole
				// remainder as the key type. Take only the first
				// token as the key type, and check the same line
				// for an interval flag independently.
				t := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "type "), ";"))
				if fields := strings.Fields(t); len(fields) > 0 {
					t = strings.TrimSuffix(fields[0], ";")
				}
				curSet.KeyType = t
				switch t {
				case "ipv4_addr":
					curSet.KeyLen = 4
				case "ipv6_addr":
					curSet.KeyLen = 16
				case "ether_addr":
					curSet.KeyLen = 6
				default:
					curSet.KeyLen = 4
				}
				if strings.Contains(line, "interval") {
					curSet.Interval = true
				}
			} else if strings.Contains(line, "interval") {
				curSet.Interval = true
			} else if strings.HasPrefix(line, "elements") {
				rest := strings.TrimSpace(strings.TrimPrefix(line, "elements"))
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
				openIdx := strings.Index(rest, "{")
				if openIdx < 0 {
					return nil, fmt.Errorf("set %s: malformed elements line %q", curSet.Name, line)
				}
				rest = rest[openIdx+1:]
				if closeIdx := strings.Index(rest, "}"); closeIdx >= 0 {
					curSet.ElementSpecs = append(curSet.ElementSpecs, splitSetElementEntries(rest[:closeIdx])...)
					// A trailing "}" on the same line closes the set itself.
					if strings.TrimSpace(rest[closeIdx+1:]) == "}" {
						if err := resolveSetElements(&curSet); err != nil {
							return nil, fmt.Errorf("set %s: %w", curSet.Name, err)
						}
						batch.Sets = append(batch.Sets, curSet)
						inSet = ""
						if braceDepth == 0 {
							inTable = false
						}
					}
				} else {
					elemBuf.WriteString(rest)
					elemBuf.WriteString(",")
					inElements = true
				}
			}
			continue
		}

		if inFlowtable != "" {
			if braceDepth <= 1 && (line == "}" || strings.TrimSpace(strings.ReplaceAll(line, " ", "")) == "}}") {
				batch.Flowtables = append(batch.Flowtables, curFt)
				inFlowtable = ""
				if braceDepth == 0 {
					inTable = false
				}
				continue
			}
			if braceDepth < 2 {
				return nil, fmt.Errorf("flowtable %s: unexpected brace nesting on %q", curFt.Name, line)
			}
			if strings.HasPrefix(line, "hook ") {
				curFt.HookNum = nfNetdevIngress
				curFt.Priority = 0
			} else if strings.HasPrefix(line, "flags ") && strings.Contains(line, "offload") {
				curFt.HwOffload = true
			} else if strings.HasPrefix(line, "devices") {
				idxOpen := strings.Index(line, "{")
				idxClose := strings.Index(line, "}")
				if idxOpen >= 0 && idxClose > idxOpen {
					devList := line[idxOpen+1 : idxClose]
					for _, d := range strings.Split(devList, ",") {
						clean := strings.Trim(strings.TrimSpace(d), `"`)
						if clean != "" {
							curFt.Devices = append(curFt.Devices, clean)
						}
					}
				}
			}
			continue
		}

		if inChain != "" {
			if braceDepth <= 1 && (line == "}" || strings.TrimSpace(strings.ReplaceAll(line, " ", "")) == "}}") {
				batch.Chains = append(batch.Chains, curChain)
				inChain = ""
				if braceDepth == 0 {
					inTable = false
				}
				continue
			}
			if braceDepth > 2 {
				return nil, fmt.Errorf("chain %s: multi-line block %q requires nft binary fallback", curChain.Name, line)
			}
			if braceDepth < 2 {
				return nil, fmt.Errorf("chain %s: unexpected brace nesting on %q", curChain.Name, line)
			}
			if strings.HasPrefix(line, "type ") && strings.Contains(line, "hook ") {
				parseChainHeader(line, &curChain)
				continue
			}
			ruleSpecs, err := compileRuleLines(curChain.Name, line)
			if err != nil {
				return nil, fmt.Errorf("chain %s rule %q: %w", curChain.Name, line, err)
			}
			batch.Rules = append(batch.Rules, ruleSpecs...)
			continue
		}

		if line == "}" {
			if braceDepth != 0 {
				return nil, fmt.Errorf("unexpected brace depth %d on table close", braceDepth)
			}
			inTable = false
			continue
		}

		if strings.HasPrefix(line, "set ") {
			fields := strings.Fields(line)
			if len(fields) < 2 || opens == 0 {
				return nil, fmt.Errorf("malformed set declaration %q", line)
			}
			setName := strings.TrimSuffix(fields[1], "{")
			if setName == "" {
				return nil, fmt.Errorf("missing set name in %q", line)
			}
			curSet = NftSetSpec{
				Name:  setName,
				SetID: nextSetID,
			}
			nextSetID++
			if braceDepth == 1 {
				openIdx := strings.Index(line, "{")
				closeIdx := strings.LastIndex(line, "}")
				if openIdx >= 0 && closeIdx > openIdx && strings.TrimSpace(line[openIdx+1:closeIdx]) != "" {
					return nil, fmt.Errorf("single-line populated set %q requires nft binary fallback", setName)
				}
				batch.Sets = append(batch.Sets, curSet)
			} else {
				inSet = setName
			}
			continue
		}

		if strings.HasPrefix(line, "flowtable ") {
			fields := strings.Fields(line)
			if len(fields) < 2 || opens == 0 {
				return nil, fmt.Errorf("malformed flowtable declaration %q", line)
			}
			ftName := strings.TrimSuffix(fields[1], "{")
			if ftName == "" {
				return nil, fmt.Errorf("missing flowtable name in %q", line)
			}
			curFt = NftFlowtableSpec{
				Name: ftName,
			}
			if braceDepth == 1 {
				openIdx := strings.Index(line, "{")
				closeIdx := strings.LastIndex(line, "}")
				if openIdx >= 0 && closeIdx > openIdx && strings.TrimSpace(line[openIdx+1:closeIdx]) != "" {
					return nil, fmt.Errorf("single-line populated flowtable %q requires nft binary fallback", ftName)
				}
				batch.Flowtables = append(batch.Flowtables, curFt)
			} else {
				inFlowtable = ftName
			}
			continue
		}

		if strings.HasPrefix(line, "chain ") {
			fields := strings.Fields(line)
			if len(fields) < 2 || opens == 0 {
				return nil, fmt.Errorf("malformed chain declaration %q", line)
			}
			chainName := strings.TrimSuffix(fields[1], "{")
			if chainName == "" {
				return nil, fmt.Errorf("missing chain name in %q", line)
			}
			curChain = NftChainSpec{
				Name:   chainName,
				Type:   "filter",
				Policy: nfAccept,
			}
			if braceDepth == 1 {
				openIdx := strings.Index(line, "{")
				closeIdx := strings.LastIndex(line, "}")
				if openIdx >= 0 && closeIdx > openIdx && strings.TrimSpace(line[openIdx+1:closeIdx]) != "" {
					return nil, fmt.Errorf("single-line populated chain %q requires nft binary fallback", chainName)
				}
				batch.Chains = append(batch.Chains, curChain)
			} else {
				inChain = chainName
			}
			continue
		}

		return nil, fmt.Errorf("unsupported table-level statement %q in native netlink compiler", line)
	}

	if braceDepth != 0 || inTable || inSet != "" || inFlowtable != "" || inChain != "" {
		return nil, fmt.Errorf("unterminated block in nftables script (brace depth %d)", braceDepth)
	}
	if !tableSeen {
		return nil, fmt.Errorf("nftables script contained no table inet block")
	}

	if len(batch.Chains) == 0 {
		return nil, fmt.Errorf("nftables script contained no valid chains")
	}

	// A-L34: fail compilation when a rule references a flowtable
	// the batch does not define. The old code silently dropped
	// such rules at serialization, so the batch applied without
	// the requested offload and the hub got a success ack.
	definedFlowtables := make(map[string]bool, len(batch.Flowtables))
	for _, ft := range batch.Flowtables {
		definedFlowtables[ft.Name] = true
	}
	for _, r := range batch.Rules {
		if name := referencedFlowtable(r.RawLine); name != "" && !definedFlowtables[name] {
			return nil, fmt.Errorf("chain %s rule %q references flowtable %q which is not defined in this ruleset", r.Chain, r.RawLine, name)
		}
	}

	batch.RawMsgs = serializeNftBatch(batch)
	if len(batch.DroppedFlowOffloadRules) > 0 {
		return nil, fmt.Errorf("nftables script references flowtable(s) not defined in the batch; dropped %d flow_offload rule(s): %q", len(batch.DroppedFlowOffloadRules), batch.DroppedFlowOffloadRules)
	}
	return batch, nil
}

// referencedFlowtable extracts the flowtable name from a rule line
// like "flow add @fastpath" or "flow offload @fastpath", or "" when
// the rule does not reference a flowtable.
func referencedFlowtable(rawLine string) string {
	for _, prefix := range []string{"flow add @", "flow offload @"} {
		if idx := strings.Index(rawLine, prefix); idx >= 0 {
			rest := rawLine[idx+len(prefix):]
			if fields := strings.Fields(rest); len(fields) > 0 {
				return strings.Trim(fields[0], `";,`)
			}
		}
	}
	return ""
}

func parseChainHeader(line string, ch *NftChainSpec) {
	// e.g. "type filter hook input priority filter; policy drop;"
	semiParts := strings.Split(line, ";")
	for _, part := range semiParts {
		part = strings.TrimSpace(part)
		fields := strings.Fields(part)
		for i := 0; i < len(fields); i++ {
			switch fields[i] {
			case "type":
				if i+1 < len(fields) {
					ch.Type = fields[i+1]
				}
			case "hook":
				if i+1 < len(fields) {
					ch.Hook = fields[i+1]
					switch ch.Hook {
					case "prerouting":
						ch.HookNum = nfInetPreRouting
					case "input":
						ch.HookNum = nfInetLocalIn
					case "forward":
						ch.HookNum = nfInetForward
					case "output":
						ch.HookNum = nfInetLocalOut
					case "postrouting":
						ch.HookNum = nfInetPostRouting
					}
				}
			case "priority":
				if i+1 < len(fields) {
					// A-M38 (round 2): only srcnat/dstnat were
					// mapped; every other priority — numeric or
					// named — flattened to 0, so a dstnat chain
					// could run after hooks that expect NAT first.
					// Numeric priorities parse as integers; named
					// ones map to their nftables values.
					if prio, err := strconv.Atoi(fields[i+1]); err == nil {
						ch.Priority = int32(prio)
					} else {
						switch fields[i+1] {
						case "raw":
							ch.Priority = -300
						case "mangle":
							ch.Priority = -150
						case "dstnat":
							ch.Priority = -100
						case "filter":
							ch.Priority = 0
						case "security":
							ch.Priority = 50
						case "srcnat":
							ch.Priority = 100
						case "out":
							ch.Priority = 100
						default:
							ch.Priority = 0
						}
					}
				}
			case "policy":
				if i+1 < len(fields) {
					if fields[i+1] == "drop" {
						ch.Policy = nfDrop
					} else {
						ch.Policy = nfAccept
					}
				}
			}
		}
	}
}

// compileRuleLines translates a single nftables rule line into kernel nf_tables expression TLVs.
// A line containing a set literal over ports or protocols (e.g. `tcp dport { 80, 443 }`
// or `meta l4proto { tcp, udp }`) expands to one rule per value: the rules are
// sequential with the same verdict, so the expansion enforces exactly the written match.
func compileRuleLines(chainName, line string) ([]NftRuleSpec, error) {
	spec := NftRuleSpec{
		Chain:   chainName,
		RawLine: line,
	}

	// Extract optional comment "..."
	work := line
	if idx := strings.Index(work, `comment "`); idx >= 0 {
		rest := work[idx+len(`comment "`):]
		if endQuote := strings.Index(rest, `"`); endQuote >= 0 {
			spec.Comment = rest[:endQuote]
			work = strings.TrimSpace(work[:idx] + " " + rest[endQuote+1:])
		}
	}

	// Keep log prefix "..." in token position so match predicates stay before log/limit!
	variants, err := expandRuleTokenSets(tokenizeNftLine(work))
	if err != nil {
		return nil, err
	}
	specs := make([]NftRuleSpec, 0, len(variants))
	for _, variant := range variants {
		s, err := compileRuleTokens(chainName, strings.Join(variant, " "), spec, variant)
		if err != nil {
			return nil, err
		}
		specs = append(specs, s)
	}
	return specs, nil
}

// expandRuleTokenSets expands set literals over ports/protocols in a rule's
// token list into one token list per value (cartesian across groups, capped
// at 16 variants). Groups the compiler handles in a single rule — `ct
// state { ... }` and `icmpv6 type { ... }` — are left untouched, as are
// groups in any other position, so their existing handling still applies.
func expandRuleTokenSets(tokens []string) ([][]string, error) {
	variants := [][]string{append([]string(nil), tokens...)}
	offset := 0 // shift of indices in variants relative to tokens
	i := 0
	for i < len(tokens) {
		if tokens[i] != "{" {
			i++
			continue
		}
		j := i + 1
		for j < len(tokens) && tokens[j] != "}" {
			j++
		}
		if j >= len(tokens) {
			return nil, fmt.Errorf("unterminated set in rule")
		}
		values, ok := expandableSetGroup(tokens, i, j)
		if !ok {
			i = j + 1
			continue
		}
		var next [][]string
		for _, v := range variants {
			for _, val := range values {
				nv := make([]string, 0, len(v)-(j-i))
				nv = append(nv, v[:i+offset]...)
				nv = append(nv, val)
				nv = append(nv, v[j+offset+1:]...)
				next = append(next, nv)
			}
		}
		if len(next) > 16 {
			return nil, fmt.Errorf("rule expands to %d variants (requires nft binary fallback)", len(next))
		}
		variants = next
		offset -= j - i
		i = j + 1
	}
	return variants, nil
}

// expandableSetGroup reports whether the `{ ... }` group opening at openIdx
// (closing at closeIdx) is a port, protocol, or icmpv6-type set the compiler
// can expand, and returns its values with trailing commas stripped.
func expandableSetGroup(tokens []string, openIdx, closeIdx int) ([]string, bool) {
	if openIdx < 1 {
		return nil, false
	}
	prev := tokens[openIdx-1]
	switch prev {
	case "dport", "sport":
		if openIdx < 2 || (tokens[openIdx-2] != "tcp" && tokens[openIdx-2] != "udp") {
			return nil, false
		}
	case "l4proto":
		if openIdx < 2 || tokens[openIdx-2] != "meta" {
			return nil, false
		}
	case "type":
		// icmp / icmpv6 type set: expand to one rule per type. Skipping
		// the set (as the token compiler does for an unexpanded
		// group) would accept ALL icmp types — fail-open — which
		// is what the pre-batch-8 compiler did.
		if openIdx < 2 || (tokens[openIdx-2] != "icmpv6" && tokens[openIdx-2] != "icmp") {
			return nil, false
		}
	default:
		return nil, false
	}
	var values []string
	for _, v := range tokens[openIdx+1 : closeIdx] {
		v = strings.TrimSuffix(v, ",")
		if v != "" {
			values = append(values, v)
		}
	}
	if len(values) == 0 {
		return nil, false
	}
	return values, true
}

func parseCmpOpToken(tokens []string, opIdx int) (op uint32, valIdx int) {
	if opIdx < len(tokens) {
		switch tokens[opIdx] {
		case "!=":
			return nftCmpNeq, opIdx + 1
		case "==":
			return nftCmpEq, opIdx + 1
		}
	}
	return nftCmpEq, opIdx
}

// compileRuleTokens translates one (already set-expanded) rule line into a
// rule spec. `line` is the expanded line; `spec` carries the chain and
// comment from the original line.
func compileRuleTokens(chainName, line string, spec NftRuleSpec, tokens []string) (NftRuleSpec, error) {
	spec.RawLine = line
	var exprs [][]byte
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		switch tok {
		case "iif", "iifname":
			op, valIdx := parseCmpOpToken(tokens, i+1)
			if valIdx >= len(tokens) {
				return spec, fmt.Errorf("missing interface name after %s", tok)
			}
			dev := strings.Trim(tokens[valIdx], `"`)
			ifBytes, err := encodeIfnameBytes(dev)
			if err != nil {
				return spec, err
			}
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaIIfName, nftReg1),
				buildExprCmpOp(nftReg1, op, ifBytes),
			)
			i = valIdx + 1

		case "oif", "oifname":
			op, valIdx := parseCmpOpToken(tokens, i+1)
			if valIdx >= len(tokens) {
				return spec, fmt.Errorf("missing interface name after %s", tok)
			}
			dev := strings.Trim(tokens[valIdx], `"`)
			ifBytes, err := encodeIfnameBytes(dev)
			if err != nil {
				return spec, err
			}
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaOIfName, nftReg1),
				buildExprCmpOp(nftReg1, op, ifBytes),
			)
			i = valIdx + 1

		case "ip":
			if i+1 >= len(tokens) {
				return spec, fmt.Errorf("incomplete ip match")
			}
			field := tokens[i+1]
			op, valIdx := parseCmpOpToken(tokens, i+2)
			if valIdx >= len(tokens) {
				return spec, fmt.Errorf("incomplete ip match")
			}
			target := tokens[valIdx]
			if field == "ttl" {
				ttlVal, err := strconv.Atoi(target)
				if err != nil || ttlVal < 0 || ttlVal > 255 {
					return spec, fmt.Errorf("invalid IPv4 ttl %q (must be 0..255)", target)
				}
				exprs = append(exprs,
					buildExprMetaLoad(nftMetaNFProto, nftReg1),
					buildExprCmpEq(nftReg1, []byte{nfprotoIPv4}),
					buildExprPayloadLoad(nftPayloadNetworkHeader, 8, 1, nftReg1),
					buildExprCmpOp(nftReg1, op, []byte{byte(ttlVal)}),
				)
				i = valIdx + 1
				continue
			}
			if field == "protocol" {
				protoByte, ok := parseL4ProtoByte(target)
				if !ok {
					return spec, fmt.Errorf("unsupported ip protocol %q", target)
				}
				exprs = append(exprs,
					buildExprMetaLoad(nftMetaNFProto, nftReg1),
					buildExprCmpEq(nftReg1, []byte{nfprotoIPv4}),
					buildExprPayloadLoad(nftPayloadNetworkHeader, 9, 1, nftReg1),
					buildExprCmpOp(nftReg1, op, []byte{protoByte}),
				)
				i = valIdx + 1
				continue
			}
			var offset uint32
			switch field {
			case "saddr":
				offset = 12 // IPv4 saddr offset
			case "daddr":
				offset = 16 // IPv4 daddr offset
			default:
				return spec, fmt.Errorf("unsupported ip field %q (want saddr, daddr, ttl, or protocol)", field)
			}
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaNFProto, nftReg1),
				buildExprCmpEq(nftReg1, []byte{nfprotoIPv4}),
				buildExprPayloadLoad(nftPayloadNetworkHeader, offset, 4, nftReg1),
			)
			if strings.HasPrefix(target, "@") {
				exprs = append(exprs, buildExprLookupOp(strings.TrimPrefix(target, "@"), nftReg1, op == nftCmpNeq))
			} else if strings.Contains(target, "/") {
				// A-M36 (round 2): a CIDR match used to fail the whole
				// ruleset ("invalid IPv4 address"). Compile it as a
				// masked compare: payload & mask == network.
				_, ipNet, err := net.ParseCIDR(target)
				if err != nil {
					return spec, fmt.Errorf("invalid IPv4 address or prefix %q", target)
				}
				network := ipNet.IP.To4()
				if network == nil {
					return spec, fmt.Errorf("invalid IPv4 prefix %q", target)
				}
				exprs = append(exprs,
					buildExprBitwiseMaskBytes(nftReg1, nftReg1, []byte(ipNet.Mask)),
					buildExprCmpOp(nftReg1, op, network),
				)
			} else {
				ip := net.ParseIP(target).To4()
				if ip == nil {
					return spec, fmt.Errorf("invalid IPv4 address %q", target)
				}
				exprs = append(exprs, buildExprCmpOp(nftReg1, op, ip))
			}
			i = valIdx + 1

		case "ip6":
			if i+1 >= len(tokens) {
				return spec, fmt.Errorf("incomplete ip6 match")
			}
			field := tokens[i+1]
			op, valIdx := parseCmpOpToken(tokens, i+2)
			if valIdx >= len(tokens) {
				return spec, fmt.Errorf("incomplete ip6 match")
			}
			target := tokens[valIdx]
			if field == "hoplimit" {
				hlVal, err := strconv.Atoi(target)
				if err != nil || hlVal < 0 || hlVal > 255 {
					return spec, fmt.Errorf("invalid IPv6 hoplimit %q (must be 0..255)", target)
				}
				exprs = append(exprs,
					buildExprMetaLoad(nftMetaNFProto, nftReg1),
					buildExprCmpEq(nftReg1, []byte{nfprotoIPv6}),
					buildExprPayloadLoad(nftPayloadNetworkHeader, 7, 1, nftReg1),
					buildExprCmpOp(nftReg1, op, []byte{byte(hlVal)}),
				)
				i = valIdx + 1
				continue
			}
			var offset uint32
			switch field {
			case "saddr":
				offset = 8 // IPv6 saddr offset
			case "daddr":
				offset = 24 // IPv6 daddr offset
			default:
				return spec, fmt.Errorf("unsupported ip6 field %q (want saddr, daddr, or hoplimit)", field)
			}
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaNFProto, nftReg1),
				buildExprCmpEq(nftReg1, []byte{nfprotoIPv6}),
				buildExprPayloadLoad(nftPayloadNetworkHeader, offset, 16, nftReg1),
			)
			if strings.HasPrefix(target, "@") {
				exprs = append(exprs, buildExprLookupOp(strings.TrimPrefix(target, "@"), nftReg1, op == nftCmpNeq))
			} else if strings.Contains(target, "/") {
				// A-M36 (round 2): see the `ip` case above.
				_, ipNet, err := net.ParseCIDR(target)
				if err != nil {
					return spec, fmt.Errorf("invalid IPv6 address or prefix %q", target)
				}
				network := ipNet.IP.To16()
				if network == nil || len(ipNet.Mask) != 16 {
					return spec, fmt.Errorf("invalid IPv6 prefix %q", target)
				}
				exprs = append(exprs,
					buildExprBitwiseMaskBytes(nftReg1, nftReg1, []byte(ipNet.Mask)),
					buildExprCmpOp(nftReg1, op, network),
				)
			} else {
				ip := net.ParseIP(target).To16()
				if ip == nil {
					return spec, fmt.Errorf("invalid IPv6 address %q", target)
				}
				exprs = append(exprs, buildExprCmpOp(nftReg1, op, ip))
			}
			i = valIdx + 1

		case "ether":
			if i+1 >= len(tokens) {
				return spec, fmt.Errorf("incomplete ether match")
			}
			// A-M37 (round 2): the field token was never read, so
			// every ether match compiled to a source-MAC match
			// (LL-header offset 6). "ether daddr ..." dropped
			// traffic *from* the MAC instead of *to* it.
			field := tokens[i+1]
			op, valIdx := parseCmpOpToken(tokens, i+2)
			if valIdx >= len(tokens) {
				return spec, fmt.Errorf("incomplete ether match")
			}
			var offset uint32
			switch field {
			case "saddr":
				offset = 6 // source MAC at LL-header offset 6
			case "daddr":
				offset = 0 // destination MAC at LL-header offset 0
			default:
				return spec, fmt.Errorf("unsupported ether field %q (want saddr or daddr)", field)
			}
			target := tokens[valIdx]
			exprs = append(exprs,
				buildExprPayloadLoad(nftPayloadLLHeader, offset, 6, nftReg1),
			)
			if strings.HasPrefix(target, "@") {
				exprs = append(exprs, buildExprLookupOp(strings.TrimPrefix(target, "@"), nftReg1, op == nftCmpNeq))
			} else {
				hw, err := net.ParseMAC(target)
				if err != nil {
					return spec, fmt.Errorf("invalid MAC %q: %w", target, err)
				}
				exprs = append(exprs, buildExprCmpOp(nftReg1, op, hw))
			}
			i = valIdx + 1

		case "meta":
			if i+1 >= len(tokens) {
				return spec, fmt.Errorf("incomplete meta expression")
			}
			metaKey := tokens[i+1]
			op, valIdx := parseCmpOpToken(tokens, i+2)
			if valIdx >= len(tokens) {
				return spec, fmt.Errorf("incomplete meta expression")
			}
			if metaKey == "nfproto" {
				nfTok := tokens[valIdx]
				var nfNum byte
				switch nfTok {
				case "ipv4", "ip":
					nfNum = nfprotoIPv4
				case "ipv6":
					nfNum = nfprotoIPv6
				default:
					return spec, fmt.Errorf("unsupported meta nfproto %q (want ipv4 or ipv6)", nfTok)
				}
				exprs = append(exprs,
					buildExprMetaLoad(nftMetaNFProto, nftReg1),
					buildExprCmpOp(nftReg1, op, []byte{nfNum}),
				)
				i = valIdx + 1
				continue
			}
			if metaKey != "l4proto" {
				return spec, fmt.Errorf("unsupported meta expression %q", metaKey)
			}
			protoTok := tokens[valIdx]
			if protoTok == "{" {
				if !strings.Contains(line, "flow add ") && !strings.Contains(line, "flow offload ") {
					return spec, fmt.Errorf("unsupported meta l4proto set in native netlink compiler (requires nft binary fallback)")
				}
				// Skip until closing "}" for flowtable offload rules
				for i < len(tokens) && tokens[i] != "}" {
					i++
				}
				if i < len(tokens) {
					i++
				}
				continue
			}
			protoNum, ok := parseL4ProtoByte(protoTok)
			if !ok {
				return spec, fmt.Errorf("unsupported meta l4proto %q", protoTok)
			}
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaL4Proto, nftReg1),
				buildExprCmpOp(nftReg1, op, []byte{protoNum}),
			)
			i = valIdx + 1

		case "icmp":
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaNFProto, nftReg1),
				buildExprCmpEq(nftReg1, []byte{nfprotoIPv4}),
				buildExprMetaLoad(nftMetaL4Proto, nftReg1),
				buildExprCmpEq(nftReg1, []byte{syscall.IPPROTO_ICMP}),
			)
			i++
			if i < len(tokens) && tokens[i] == "type" {
				i++
				if i >= len(tokens) {
					return spec, fmt.Errorf("incomplete icmp type match")
				}
				icmpTypeByte, ok := parseICMPv4TypeByte(tokens[i])
				if !ok {
					return spec, fmt.Errorf("unsupported icmp type %q (requires nft binary fallback)", tokens[i])
				}
				exprs = append(exprs,
					buildExprPayloadLoad(nftPayloadTransportHeader, 0, 1, nftReg1),
					buildExprCmpEq(nftReg1, []byte{icmpTypeByte}),
				)
				i++
			}

		case "icmpv6":
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaL4Proto, nftReg1),
				buildExprCmpEq(nftReg1, []byte{syscall.IPPROTO_ICMPV6}),
			)
			i++
			if i < len(tokens) && tokens[i] == "type" {
				i++
				if i < len(tokens) && tokens[i] == "{" {
					if strings.Contains(line, " drop") || strings.Contains(line, " reject") {
						return spec, fmt.Errorf("icmpv6 type set with drop/reject requires nft binary fallback")
					}
					for i < len(tokens) && tokens[i] != "}" {
						i++
					}
					if i < len(tokens) {
						i++
					}
				} else if i < len(tokens) {
					icmpv6TypeByte, ok := parseICMPv6TypeByte(tokens[i])
					if !ok {
						return spec, fmt.Errorf("unsupported icmpv6 type %q (requires nft binary fallback)", tokens[i])
					}
					exprs = append(exprs,
						buildExprPayloadLoad(nftPayloadTransportHeader, 0, 1, nftReg1),
						buildExprCmpEq(nftReg1, []byte{icmpv6TypeByte}),
					)
					i++
				}
			}

		case "tcp", "udp":
			if i+1 >= len(tokens) {
				return spec, fmt.Errorf("incomplete %s port match", tok)
			}
			protoNum := byte(syscall.IPPROTO_TCP)
			if tok == "udp" {
				protoNum = byte(syscall.IPPROTO_UDP)
			}
			portField := tokens[i+1]
			var offset uint32
			switch portField {
			case "sport":
				offset = 0 // sport offset in TCP/UDP header
			case "dport":
				offset = 2 // dport offset in TCP/UDP header
			default:
				return spec, fmt.Errorf("unsupported %s field %q (want sport or dport)", tok, portField)
			}
			op, valIdx := parseCmpOpToken(tokens, i+2)
			if valIdx >= len(tokens) {
				return spec, fmt.Errorf("incomplete %s port match", tok)
			}
			portVal, err := strconv.Atoi(tokens[valIdx])
			if err != nil || portVal < 1 || portVal > 65535 {
				return spec, fmt.Errorf("invalid port %q", tokens[valIdx])
			}
			var portBytes [2]byte
			binary.BigEndian.PutUint16(portBytes[:], uint16(portVal))
			exprs = append(exprs,
				buildExprMetaLoad(nftMetaL4Proto, nftReg1),
				buildExprCmpEq(nftReg1, []byte{protoNum}),
				buildExprPayloadLoad(nftPayloadTransportHeader, offset, 2, nftReg1),
				buildExprCmpOp(nftReg1, op, portBytes[:]),
			)
			i = valIdx + 1

		case "ct":
			if i+2 >= len(tokens) || (tokens[i+1] != "state" && tokens[i+1] != "status") {
				return spec, fmt.Errorf("unsupported ct expression")
			}
			ctField := tokens[i+1]
			ctKey := uint32(nftCtState)
			bitLookup := ctStateBit
			if ctField == "status" {
				ctKey = nftCtStatus
				bitLookup = ctStatusBit
			}
			// A-H8 (round 2): the mask used to be built by starting from
			// ESTABLISHED|RELATED and only switching to INVALID, so
			// `ct state new` compiled to established|related — the
			// exact inverse of the written rule. Build the mask from
			// the named states instead, and fail on an unknown name
			// rather than silently defaulting.
			var mask uint32
			consumed := 3
			if tokens[i+2] == "{" {
				// `ct state { established, new }` / `ct status { snat, dnat }`
				j := i + 3
				for j < len(tokens) && tokens[j] != "}" {
					bit, ok := bitLookup(strings.TrimSuffix(tokens[j], ","))
					if !ok {
						return spec, fmt.Errorf("unsupported ct %s %q", ctField, tokens[j])
					}
					mask |= bit
					j++
				}
				if j >= len(tokens) {
					return spec, fmt.Errorf("unterminated ct %s set", ctField)
				}
				consumed = j - i + 1
			} else {
				// `ct state new`, `ct state established,related,new`, or `ct status dnat`
				for _, name := range strings.Split(tokens[i+2], ",") {
					bit, ok := bitLookup(name)
					if !ok {
						return spec, fmt.Errorf("unsupported ct %s %q", ctField, name)
					}
					mask |= bit
				}
			}
			if mask == 0 {
				return spec, fmt.Errorf("empty ct %s match", ctField)
			}
			exprs = append(exprs,
				buildExprCtLoad(ctKey, nftReg1),
				buildExprBitwiseMask(nftReg1, nftReg1, mask),
				buildExprCmpNeqZero(nftReg1),
			)
			i += consumed

		case "limit":
			// e.g. limit rate 10/second, or the canonical
			// limit rate over 100/second [burst 20]
			if i+2 < len(tokens) && tokens[i+1] == "rate" {
				// A-L35: the old code took tokens[i+2] as the
				// rate, but in the canonical form that token is
				// "over", so ParseUint failed, the error was
				// discarded, and every "limit rate over N/..."
				// rule silently compiled to a 10/second limit.
				// Skip an optional "over", honour an explicit
				// burst, and map the rate unit instead of
				// assuming seconds.
				j := i + 2
				over := false
				if j < len(tokens) && tokens[j] == "over" {
					over = true
					j++
				}
				if j >= len(tokens) {
					return spec, fmt.Errorf("limit rate without a rate value")
				}
				rateStr := tokens[j]
				rateParts := strings.SplitN(rateStr, "/", 2)
				rateVal, err := strconv.ParseUint(rateParts[0], 10, 64)
				if err != nil || rateVal == 0 {
					return spec, fmt.Errorf("invalid limit rate %q", rateStr)
				}
				unitSec := uint64(1)
				if len(rateParts) == 2 {
					switch strings.ToLower(strings.TrimSpace(rateParts[1])) {
					case "second", "seconds", "s":
						unitSec = 1
					case "minute", "minutes", "m":
						unitSec = 60
					case "hour", "hours", "h":
						unitSec = 3600
					case "day", "days", "d":
						unitSec = 86400
					default:
						return spec, fmt.Errorf("unsupported limit rate unit %q", rateParts[1])
					}
				}
				burst := uint64(5)
				consumed := j + 1
				if consumed+1 < len(tokens) && tokens[consumed] == "burst" {
					burstVal, err := strconv.ParseUint(tokens[consumed+1], 10, 32)
					if err != nil {
						return spec, fmt.Errorf("invalid limit burst %q", tokens[consumed+1])
					}
					burst = burstVal
					consumed += 2
				}
				exprs = append(exprs, buildExprLimit(rateVal, unitSec, burst, over))
				i = consumed
				continue
			}
			i++

		case "flow":
			// e.g. flow add @fastpath
			if i+2 < len(tokens) && (tokens[i+1] == "add" || tokens[i+1] == "offload") {
				ftName := strings.TrimPrefix(tokens[i+2], "@")
				exprs = append(exprs, buildExprFlowOffload(ftName))
				i += 3
				continue
			}
			i++

		case "masquerade":
			exprs = append(exprs, buildExprMasq())
			i++

		case "dnat":
			// e.g. dnat ip to 10.0.0.2:443 or dnat to 10.0.0.2:443
			i++
			if i < len(tokens) && (tokens[i] == "ip" || tokens[i] == "ip6") {
				i++
			}
			if i < len(tokens) && tokens[i] == "to" {
				i++
			}
			if i >= len(tokens) {
				return spec, fmt.Errorf("missing target after dnat")
			}
			dnatTarget := tokens[i]
			hostStr, portStr, err := net.SplitHostPort(dnatTarget)
			if err != nil {
				hostStr = dnatTarget
			}
			ip := net.ParseIP(hostStr)
			if ip == nil || ip.To4() == nil {
				return spec, fmt.Errorf("invalid dnat IPv4 target %q", dnatTarget)
			}
			exprs = append(exprs, buildExprImmediateData(nftReg1, ip.To4()))
			hasPort := false
			if portStr != "" {
				if pVal, err := strconv.Atoi(portStr); err == nil && pVal >= 1 && pVal <= 65535 {
					var pb [2]byte
					binary.BigEndian.PutUint16(pb[:], uint16(pVal))
					exprs = append(exprs, buildExprImmediateData(nftReg2, pb[:]))
					hasPort = true
				}
			}
			exprs = append(exprs, buildExprDnatIPv4(nftReg1, nftReg2, hasPort))
			i++

		case "log":
			// A-M36 (round 2): a bare "log" (or "log level ...")
			// used to fail the whole ruleset. Logging is
			// non-load-bearing: keep the log statement when it
			// carries a prefix, otherwise skip it with a warning
			// and let the rest of the rule compile. (The quoted
			// "log prefix ..." form is extracted before tokenising.)
			if i+2 < len(tokens) && tokens[i+1] == "level" {
				i += 3
				continue
			}
			if i+2 < len(tokens) && tokens[i+1] == "prefix" {
				exprs = append(exprs, buildExprLog(strings.Trim(tokens[i+2], `"`)))
				i += 3
				continue
			}
			slog.Warn("Skipping bare log statement in native netlink compiler", "chain", chainName, "line", line)
			i++

		case "reject":
			// A-M36 (round 2): bare "reject" used to fail the
			// whole ruleset. A reject is a drop plus a
			// notification, so the enforcement (packet not
			// delivered) is preserved by the reject expression.
			rejectType := uint32(nftRejectICMPUnreach)
			icmpCode := uint32(nftRejectCodePortUnrch)
			consumed := 1
			if i+3 < len(tokens) && tokens[i+1] == "with" && tokens[i+2] == "tcp" && tokens[i+3] == "reset" {
				rejectType = nftRejectTCPRst
				consumed = 4
			} else if i+4 < len(tokens) && tokens[i+1] == "with" && tokens[i+2] == "icmp" && tokens[i+3] == "type" {
				switch strings.Trim(tokens[i+4], `"`) {
				case "port-unreachable":
					icmpCode = 3
				case "host-unreachable":
					icmpCode = 1
				case "net-unreachable":
					icmpCode = 0
				case "admin-prohibited":
					icmpCode = 13
				default:
					return spec, fmt.Errorf("unsupported reject icmp type %q", tokens[i+4])
				}
				consumed = 5
			} else if i+1 < len(tokens) && tokens[i+1] == "with" {
				return spec, fmt.Errorf("unsupported reject form %q (requires nft binary fallback)", strings.Join(tokens[i:min(i+4, len(tokens))], " "))
			}
			exprs = append(exprs, buildExprReject(rejectType, icmpCode))
			i += consumed

		case "return":
			// A-M36: return from the current chain.
			exprs = append(exprs, buildExprVerdict(nftReturn))
			i++

		case "jump", "goto":
			// A-M36: jump/goto a named chain.
			if i+1 >= len(tokens) {
				return spec, fmt.Errorf("missing chain name after %s", tok)
			}
			code := uint32(nftJump)
			if tok == "goto" {
				code = nftGoto
			}
			exprs = append(exprs, buildExprVerdictChain(code, strings.Trim(tokens[i+1], `"`)))
			i += 2

		case "accept":
			exprs = append(exprs, buildExprVerdict(nfAccept))
			i++

		case "drop":
			exprs = append(exprs, buildExprVerdict(nfDrop))
			i++

		case "counter":
			i++

		default:
			return spec, fmt.Errorf("unsupported nftables token %q in native netlink compiler", tok)
		}
	}

	if len(exprs) == 0 {
		return spec, fmt.Errorf("rule produced zero expressions")
	}
	spec.Expressions = exprs
	return spec, nil
}

func tokenizeNftLine(s string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := false
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuote = !inQuote
			cur.WriteByte(ch)
			continue
		}
		if inQuote {
			cur.WriteByte(ch)
			continue
		}
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			flush()
		case ch == '{' || ch == '}':
			flush()
			tokens = append(tokens, string(ch))
		case (ch == '!' || ch == '=') && i+1 < len(s) && s[i+1] == '=':
			flush()
			tokens = append(tokens, s[i:i+2])
			i++
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return tokens
}

// ctStateBit maps one conntrack state name to its bit in the
// NFT_CT_STATE bitmask (see the nfCtState*Bit constants above).
func ctStateBit(name string) (uint32, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "invalid":
		return nfCtStateInvalidBit, true
	case "established":
		return 1 << 1, true
	case "related":
		return 1 << 2, true
	case "new":
		return nfCtStateNewBit, true
	default:
		return 0, false
	}
}

func ctStatusBit(name string) (uint32, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "expected":
		return ipConntrackStatusExpected, true
	case "seen-reply":
		return ipConntrackStatusSeenReply, true
	case "assured":
		return ipConntrackStatusAssured, true
	case "confirmed":
		return ipConntrackStatusConfirmed, true
	case "snat":
		return ipConntrackStatusSrcNat, true
	case "dnat":
		return ipConntrackStatusDstNat, true
	case "dying":
		return ipConntrackStatusDying, true
	default:
		return 0, false
	}
}

func parseL4ProtoByte(tok string) (byte, bool) {
	tok = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(tok), ","))
	if n, err := strconv.Atoi(tok); err == nil && n >= 0 && n <= 255 {
		return byte(n), true
	}
	switch tok {
	case "tcp":
		return syscall.IPPROTO_TCP, true
	case "udp":
		return syscall.IPPROTO_UDP, true
	case "icmp":
		return syscall.IPPROTO_ICMP, true
	case "igmp":
		return syscall.IPPROTO_IGMP, true
	case "gre":
		return syscall.IPPROTO_GRE, true
	case "esp":
		return syscall.IPPROTO_ESP, true
	case "ah":
		return syscall.IPPROTO_AH, true
	case "ipv6-icmp", "icmpv6":
		return syscall.IPPROTO_ICMPV6, true
	case "vrrp":
		return 112, true
	case "sctp":
		return 132, true
	default:
		return 0, false
	}
}

func parseICMPv4TypeByte(name string) (byte, bool) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ","))
	if n, err := strconv.Atoi(name); err == nil && n >= 0 && n <= 255 {
		return byte(n), true
	}
	switch name {
	case "echo-reply":
		return 0, true
	case "destination-unreachable":
		return 3, true
	case "source-quench":
		return 4, true
	case "redirect":
		return 5, true
	case "echo-request":
		return 8, true
	case "router-advertisement":
		return 9, true
	case "router-solicitation":
		return 10, true
	case "time-exceeded":
		return 11, true
	case "parameter-problem":
		return 12, true
	case "timestamp-request":
		return 13, true
	case "timestamp-reply":
		return 14, true
	case "info-request":
		return 15, true
	case "info-reply":
		return 16, true
	case "address-mask-request":
		return 17, true
	case "address-mask-reply":
		return 18, true
	default:
		return 0, false
	}
}

func encodeIfnameBytes(dev string) ([]byte, error) {
	if dev == "" {
		return nil, fmt.Errorf("empty interface name")
	}
	if strings.HasSuffix(dev, "*") {
		prefix := strings.TrimSuffix(dev, "*")
		if prefix == "" || len(prefix) >= 16 {
			return nil, fmt.Errorf("invalid wildcard interface pattern %q", dev)
		}
		return []byte(prefix), nil
	}
	if len(dev) >= 16 {
		return nil, fmt.Errorf("interface name %q exceeds IFNAMSIZ (15 chars)", dev)
	}
	b := make([]byte, len(dev)+1)
	copy(b, dev)
	return b, nil
}

func parseICMPv6TypeByte(name string) (byte, bool) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ",")
	if n, err := strconv.Atoi(name); err == nil && n >= 0 && n <= 255 {
		return byte(n), true
	}
	switch name {
	case "destination-unreachable":
		return 1, true
	case "packet-too-big":
		return 2, true
	case "time-exceeded":
		return 3, true
	case "parameter-problem":
		return 4, true
	case "echo-request":
		return 128, true
	case "echo-reply":
		return 129, true
	case "mld-listener-query":
		return 130, true
	case "mld-listener-report":
		return 131, true
	case "mld-listener-done":
		return 132, true
	case "nd-router-solicit", "router-solicitation":
		return 133, true
	case "nd-router-advert", "router-advertisement":
		return 134, true
	case "nd-neighbor-solicit", "neighbour-solicitation":
		return 135, true
	case "nd-neighbor-advert", "neighbour-advertisement":
		return 136, true
	case "nd-redirect":
		return 137, true
	case "mld2-listener-report":
		return 143, true
	default:
		return 0, false
	}
}

// =============================================================================
// Netlink Attribute & Expression Builders
// =============================================================================

func nlAttrChecked(typ uint16, payload []byte) ([]byte, error) {
	rawLen := 4 + len(payload)
	if rawLen > 0xffff {
		return nil, fmt.Errorf("netlink attribute length %d exceeds uint16 max (65535)", rawLen)
	}
	alignedLen := (rawLen + 3) & ^3
	buf := make([]byte, alignedLen)
	binary.LittleEndian.PutUint16(buf[0:2], uint16(rawLen))
	binary.LittleEndian.PutUint16(buf[2:4], typ)
	copy(buf[4:], payload)
	return buf, nil
}

func nlAttr(typ uint16, payload []byte) []byte {
	attr, err := nlAttrChecked(typ, payload)
	if err != nil {
		return nil
	}
	return attr
}

func nlAttrStr(typ uint16, s string) []byte {
	b := append([]byte(s), 0)
	return nlAttr(typ, b)
}

func nlAttrU32BE(typ uint16, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return nlAttr(typ|nlaFNetByteorder, b[:])
}

func nlAttrU64BE(typ uint16, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return nlAttr(typ|nlaFNetByteorder, b[:])
}

func nlAttrNested(typ uint16, children ...[]byte) []byte {
	var payload bytes.Buffer
	for _, c := range children {
		payload.Write(c)
	}
	return nlAttr(typ|nlaFNested, payload.Bytes())
}

func wrapExpr(name string, dataAttrs ...[]byte) []byte {
	return nlAttrNested(nftaListElem,
		nlAttrStr(nftaExprName, name),
		nlAttrNested(nftaExprData, dataAttrs...),
	)
}

func buildExprMetaLoad(key uint32, dreg uint32) []byte {
	return wrapExpr("meta",
		nlAttrU32BE(nftaMetaKey, key),
		nlAttrU32BE(nftaMetaDreg, dreg),
	)
}

func buildExprPayloadLoad(base, offset, length, dreg uint32) []byte {
	return wrapExpr("payload",
		nlAttrU32BE(nftaPayloadDreg, dreg),
		nlAttrU32BE(nftaPayloadBase, base),
		nlAttrU32BE(nftaPayloadOffset, offset),
		nlAttrU32BE(nftaPayloadLen, length),
	)
}

func buildExprCmpOp(sreg, op uint32, val []byte) []byte {
	return wrapExpr("cmp",
		nlAttrU32BE(nftaCmpSreg, sreg),
		nlAttrU32BE(nftaCmpOp, op),
		nlAttrNested(nftaCmpData, nlAttr(nftaDataValue, val)),
	)
}

func buildExprCmpEq(sreg uint32, val []byte) []byte {
	return buildExprCmpOp(sreg, nftCmpEq, val)
}

func buildExprCmpNeqZero(sreg uint32) []byte {
	var zero [4]byte
	return buildExprCmpOp(sreg, nftCmpNeq, zero[:])
}

func buildExprLookupOp(setName string, sreg uint32, invert bool) []byte {
	attrs := [][]byte{
		nlAttrStr(nftaLookupSet, setName),
		nlAttrU32BE(nftaLookupSreg, sreg),
	}
	if invert {
		attrs = append(attrs, nlAttrU32BE(nftaLookupFlags, nftLookupFInv))
	}
	return wrapExpr("lookup", attrs...)
}

func buildExprLookup(setName string, sreg uint32) []byte {
	return buildExprLookupOp(setName, sreg, false)
}

func buildExprCtLoad(key, dreg uint32) []byte {
	return wrapExpr("ct",
		nlAttrU32BE(nftaCtDreg, dreg),
		nlAttrU32BE(nftaCtKey, key),
	)
}

func buildExprBitwiseMask(sreg, dreg, mask uint32) []byte {
	var maskBytes [4]byte
	var xorBytes [4]byte
	binary.NativeEndian.PutUint32(maskBytes[:], mask)
	return wrapExpr("bitwise",
		nlAttrU32BE(nftaBitwiseSreg, sreg),
		nlAttrU32BE(nftaBitwiseDreg, dreg),
		nlAttrU32BE(nftaBitwiseLen, 4),
		nlAttrNested(nftaBitwiseMask, nlAttr(nftaDataValue, maskBytes[:])),
		nlAttrNested(nftaBitwiseXor, nlAttr(nftaDataValue, xorBytes[:])),
	)
}

// buildExprBitwiseMaskBytes is buildExprBitwiseMask for a mask given as raw
// bytes (e.g. a CIDR netmask in network byte order): the mask bytes are
// emitted verbatim, so the expression matches payload bytes masked with
// exactly those bytes. Used for CIDR prefix matches (A-M36).
func buildExprBitwiseMaskBytes(sreg, dreg uint32, maskBytes []byte) []byte {
	xorBytes := make([]byte, len(maskBytes))
	return wrapExpr("bitwise",
		nlAttrU32BE(nftaBitwiseSreg, sreg),
		nlAttrU32BE(nftaBitwiseDreg, dreg),
		nlAttrU32BE(nftaBitwiseLen, uint32(len(maskBytes))),
		nlAttrNested(nftaBitwiseMask, nlAttr(nftaDataValue, maskBytes)),
		nlAttrNested(nftaBitwiseXor, nlAttr(nftaDataValue, xorBytes)),
	)
}

func buildExprLimit(rate, unitSec, burst uint64, over bool) []byte {
	attrs := [][]byte{
		nlAttrU64BE(nftaLimitRate, rate),
		nlAttrU64BE(nftaLimitUnit, unitSec),
		nlAttrU32BE(nftaLimitBurst, uint32(burst)),
		nlAttrU32BE(nftaLimitType, 0),
	}
	if over {
		attrs = append(attrs, nlAttrU32BE(nftaLimitFlags, nftLimitFInv))
	}
	return wrapExpr("limit", attrs...)
}

func buildExprLog(prefix string) []byte {
	return wrapExpr("log",
		nlAttrStr(nftaLogPrefix, prefix),
		nlAttrU32BE(nftaLogLevel, 4), // NFT_LOGLEVEL_WARNING
	)
}

func buildExprMasq() []byte {
	return wrapExpr("masq")
}

func buildExprImmediateData(dreg uint32, val []byte) []byte {
	return wrapExpr("immediate",
		nlAttrU32BE(nftaImmediateDreg, dreg),
		nlAttrNested(nftaImmediateData, nlAttr(nftaDataValue, val)),
	)
}

func buildExprDnatIPv4(addrReg, protoReg uint32, hasPort bool) []byte {
	var flags uint32 = 1 // NF_NAT_RANGE_MAP_IPS
	attrs := [][]byte{
		nlAttrU32BE(1, 1),           // NFTA_NAT_TYPE = NFT_NAT_DNAT (1)
		nlAttrU32BE(2, nfprotoIPv4), // NFTA_NAT_FAMILY = NFPROTO_IPV4 (2)
		nlAttrU32BE(3, addrReg),     // NFTA_NAT_REG_ADDR_MIN
		nlAttrU32BE(4, addrReg),     // NFTA_NAT_REG_ADDR_MAX
	}
	if hasPort {
		flags |= 2 // NF_NAT_RANGE_PROTO_SPECIFIED
		attrs = append(attrs,
			nlAttrU32BE(5, protoReg), // NFTA_NAT_REG_PROTO_MIN
			nlAttrU32BE(6, protoReg), // NFTA_NAT_REG_PROTO_MAX
		)
	}
	attrs = append(attrs, nlAttrU32BE(7, flags)) // NFTA_NAT_FLAGS
	return wrapExpr("nat", attrs...)
}

func buildExprFlowOffload(ftName string) []byte {
	return wrapExpr("flow_offload",
		nlAttrStr(nftaFlowTableName, ftName),
	)
}

func buildExprVerdict(code uint32) []byte {
	return wrapExpr("immediate",
		nlAttrU32BE(nftaImmediateDreg, nftRegVerdict),
		nlAttrNested(nftaImmediateData,
			nlAttrNested(nftaDataVerdict,
				nlAttrU32BE(nftaVerdictCode, code),
			),
		),
	)
}

// buildExprVerdictChain emits an immediate jump/goto verdict naming the
// target chain (A-M36).
func buildExprVerdictChain(code uint32, chain string) []byte {
	return wrapExpr("immediate",
		nlAttrU32BE(nftaImmediateDreg, nftRegVerdict),
		nlAttrNested(nftaImmediateData,
			nlAttrNested(nftaDataVerdict,
				nlAttrU32BE(nftaVerdictCode, code),
				nlAttrStr(nftaVerdictChain, chain),
			),
		),
	)
}

// buildExprReject builds an nft_reject expression (A-M36). The packet is
// still dropped; only the notification differs from a plain drop: ICMP
// port-unreachable by default, TCP RST when asked for one. The ICMP code
// is a single byte (NFTA_REJECT_ICMP_CODE is NLA_U8).
func buildExprReject(rejectType uint32, icmpCode uint32) []byte {
	attrs := [][]byte{nlAttrU32BE(nftaRejectType, rejectType)}
	if rejectType != nftRejectTCPRst {
		attrs = append(attrs, nlAttr(nftaRejectICMPCode, []byte{byte(icmpCode)}))
	}
	return wrapExpr("reject", attrs...)
}

// buildNfgenMsg builds a complete Netlink message with struct nlmsghdr + struct nfgenmsg + attributes.
func buildNfgenMsg(msgType uint16, flags uint16, seq uint32, family uint8, resID uint16, attrs ...[]byte) []byte {
	var attrBuf bytes.Buffer
	for _, a := range attrs {
		attrBuf.Write(a)
	}
	totalLen := syscall.NLMSG_HDRLEN + 4 + attrBuf.Len()
	alignedLen := (totalLen + 3) & ^3
	msg := make([]byte, alignedLen)

	binary.NativeEndian.PutUint32(msg[0:4], uint32(alignedLen))
	binary.NativeEndian.PutUint16(msg[4:6], msgType)
	binary.NativeEndian.PutUint16(msg[6:8], flags)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	binary.NativeEndian.PutUint32(msg[12:16], 0)

	// struct nfgenmsg { u8 nfgen_family; u8 version; __be16 res_id; }
	msg[16] = family
	msg[17] = nfnetlinkV0
	binary.BigEndian.PutUint16(msg[18:20], resID)

	copy(msg[20:], attrBuf.Bytes())
	return msg
}

func nftMsgType(op uint16) uint16 {
	return (uint16(nfnlSubsysNftables) << 8) | op
}

// buildSetElemMsgs splits a set's elements across one or more
// NFT_MSG_NEW_SET_ELEM messages so nftaSetElemListElements never overflows
// Netlink's uint16 nla_len limit (> ~1,638 IPv4 / > ~1,024 IPv6 elements).
func buildSetElemMsgs(tableName, setName string, elems []NftSetElement, seqStart uint32) ([][]byte, uint32) {
	const (
		maxElemsPerMsg     = 500
		maxElemBytesPerMsg = 32768
	)
	if len(elems) == 0 {
		return nil, seqStart
	}
	var msgs [][]byte
	seq := seqStart
	var elemBuf bytes.Buffer
	count := 0
	flush := func() {
		if count == 0 {
			return
		}
		msgs = append(msgs, buildNfgenMsg(
			nftMsgType(nftMsgNewSetElem),
			syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE,
			seq,
			nfprotoInet,
			0,
			nlAttrStr(nftaSetElemListTable, tableName),
			nlAttrStr(nftaSetElemListSet, setName),
			nlAttrNested(nftaSetElemListElements, elemBuf.Bytes()),
		))
		seq++
		elemBuf.Reset()
		count = 0
	}
	for _, e := range elems {
		var itemBuf bytes.Buffer
		itemBuf.Write(nlAttrNested(nftaListElem,
			nlAttrNested(nftaSetElemKey, nlAttr(nftaDataValue, e.Key)),
		))
		if e.End != nil {
			itemBuf.Write(nlAttrNested(nftaListElem,
				nlAttrU32BE(nftaSetElemFlags, 1), // NFT_SET_ELEM_INTERVAL_END
				nlAttrNested(nftaSetElemKey, nlAttr(nftaDataValue, e.End)),
			))
		}
		item := itemBuf.Bytes()
		if len(item) > maxElemBytesPerMsg {
			continue
		}
		if count > 0 && (count >= maxElemsPerMsg || elemBuf.Len()+len(item) > maxElemBytesPerMsg) {
			flush()
		}
		elemBuf.Write(item)
		count++
	}
	flush()
	return msgs, seq
}

// buildSetElemMsg builds one NFT_MSG_NEW_SET_ELEM message carrying elements
// (use buildSetElemMsgs when chunks may exceed 500 elements / 32 KiB).
func buildSetElemMsg(tableName, setName string, elems []NftSetElement, seq uint32) []byte {
	msgs, _ := buildSetElemMsgs(tableName, setName, elems, seq)
	if len(msgs) == 0 {
		return nil
	}
	return msgs[0]
}

func serializeNftBatch(b *NftCompiledBatch) [][]byte {
	var msgs [][]byte
	seq := uint32(1)

	// 1. NFNL_MSG_BATCH_BEGIN (res_id = NFNL_SUBSYS_NFTABLES)
	msgs = append(msgs, buildNfgenMsg(nfnlMsgBatchBegin, syscall.NLM_F_REQUEST, seq, nfprotoUnspec, nfnlSubsysNftables))
	seq++

	// 2. Create table inet <TableName>
	msgs = append(msgs, buildNfgenMsg(
		nftMsgType(nftMsgNewTable),
		syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE,
		seq,
		nfprotoInet,
		0,
		nlAttrStr(nftaTableName, b.TableName),
		nlAttrU32BE(nftaTableFlags, 0),
	))
	seq++

	// 3. Create sets (blocked_ips, blocked_ips6, blocked_macs)
	for _, s := range b.Sets {
		var flags uint32
		if s.Interval {
			flags |= 0x4 // NFT_SET_INTERVAL
		}
		keyType := uint32(7) // ipv4_addr
		switch s.KeyType {
		case "ipv6_addr":
			keyType = 8
		case "ether_addr":
			keyType = 9
		}
		msgs = append(msgs, buildNfgenMsg(
			nftMsgType(nftMsgNewSet),
			syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE,
			seq,
			nfprotoInet,
			0,
			nlAttrStr(nftaSetTable, b.TableName),
			nlAttrStr(nftaSetName, s.Name),
			nlAttrU32BE(nftaSetFlags, flags),
			nlAttrU32BE(nftaSetKeyType, keyType),
			nlAttrU32BE(nftaSetKeyLen, s.KeyLen),
			nlAttrU32BE(nftaSetID, s.SetID),
		))
		seq++

		// 3a. Populate initial `elements = { ... }` (A-H7, round 2) in safe Netlink chunks.
		if len(s.Elements) > 0 {
			elemMsgs, nextSeq := buildSetElemMsgs(b.TableName, s.Name, s.Elements, seq)
			msgs = append(msgs, elemMsgs...)
			seq = nextSeq
		}
	}

	// 3b. Create flowtables (e.g. fastpath)
	for _, ft := range b.Flowtables {
		var devAttrs [][]byte
		for _, d := range ft.Devices {
			devAttrs = append(devAttrs, nlAttrStr(nftaDeviceName, d))
		}
		ftAttrs := [][]byte{
			nlAttrStr(nftaFlowtableTable, b.TableName),
			nlAttrStr(nftaFlowtableName, ft.Name),
			nlAttrNested(nftaFlowtableHook,
				nlAttrU32BE(nftaFlowtableHookNum, ft.HookNum),
				nlAttrU32BE(nftaFlowtableHookPriority, uint32(ft.Priority)),
				nlAttrNested(nftaFlowtableHookDevs, devAttrs...),
			),
		}
		if ft.HwOffload {
			// NFT_FLOWTABLE_HW_OFFLOAD = 0x2
			ftAttrs = append(ftAttrs, nlAttrU32BE(nftaFlowtableFlags, 0x2))
		}
		msgs = append(msgs, buildNfgenMsg(
			nftMsgType(nftMsgNewFlowtable),
			syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE,
			seq,
			nfprotoInet,
			0,
			ftAttrs...,
		))
		seq++
	}

	// 4. Create base chains (input, forward, output, postrouting) and helper chains (Hook == "")
	for _, ch := range b.Chains {
		chainAttrs := [][]byte{
			nlAttrStr(nftaChainTable, b.TableName),
			nlAttrStr(nftaChainName, ch.Name),
		}
		if ch.Hook != "" {
			chainAttrs = append(chainAttrs,
				nlAttrStr(nftaChainType, ch.Type),
				nlAttrNested(nftaChainHook,
					nlAttrU32BE(nftaHookHooknum, ch.HookNum),
					nlAttrU32BE(nftaHookPriority, uint32(ch.Priority)),
				),
				nlAttrU32BE(nftaChainPolicy, ch.Policy),
			)
		}
		msgs = append(msgs, buildNfgenMsg(
			nftMsgType(nftMsgNewChain),
			syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE,
			seq,
			nfprotoInet,
			0,
			chainAttrs...,
		))
		seq++
	}

	// 5. Append rules to chains
	for _, r := range b.Rules {
		// A-L34: a flow_offload rule whose flowtable is not in the
		// batch used to be skipped silently, so the batch applied
		// without the requested offload. Record the drop (Compile
		// turns it into an error) and warn loudly; the kernel
		// would otherwise have rejected the whole batch, which at
		// least fails loudly.
		hasFlowOffload := strings.Contains(r.RawLine, "flow add @") || strings.Contains(r.RawLine, "flow offload @")
		if hasFlowOffload && len(b.Flowtables) == 0 {
			b.DroppedFlowOffloadRules = append(b.DroppedFlowOffloadRules, r.RawLine)
			slog.Warn("Dropping flow_offload rule: no flowtable defined in batch", "rule", r.RawLine)
			continue
		}
		msgs = append(msgs, buildNfgenMsg(
			nftMsgType(nftMsgNewRule),
			syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE|syscall.NLM_F_APPEND,
			seq,
			nfprotoInet,
			0,
			nlAttrStr(nftaRuleTable, b.TableName),
			nlAttrStr(nftaRuleChain, r.Chain),
			nlAttrNested(nftaRuleExpressions, r.Expressions...),
		))
		seq++
	}

	// 6. NFNL_MSG_BATCH_END. A-L1: request an ack on the batch end so
	// the kernel positively confirms the whole transaction. None of
	// the messages above requests one, so without this the sender
	// could never tell an accepted batch from one the kernel had not
	// finished (or had rejected) yet.
	msgs = append(msgs, buildNfgenMsg(nfnlMsgBatchEnd, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, seq, nfprotoUnspec, nfnlSubsysNftables))
	return msgs
}

// buildAtomicReplaceNetlinkWire serializes a single NFNL_MSG_BATCH transaction
// that idempotently ensures TableName exists, deletes it within the generation,
// and recreates the full replacement ruleset atomically before BATCH_END. If the
// kernel rejects any message, the previous table stays intact.
func buildAtomicReplaceNetlinkWireWithDescs(batch *NftCompiledBatch) ([]byte, map[uint32]string) {
	tableName := batch.TableName
	if tableName == "" {
		tableName = "axonwall"
	}
	var wire bytes.Buffer
	descs := make(map[uint32]string)
	seq := uint32(1)
	descs[seq] = "BATCH_BEGIN"
	wire.Write(buildNfgenMsg(nfnlMsgBatchBegin, syscall.NLM_F_REQUEST, seq, nfprotoUnspec, nfnlSubsysNftables))
	seq++
	descs[seq] = "PRE_NEWTABLE " + tableName
	wire.Write(buildNfgenMsg(
		nftMsgType(nftMsgNewTable),
		syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE,
		seq,
		nfprotoInet,
		0,
		nlAttrStr(nftaTableName, tableName),
		nlAttrU32BE(nftaTableFlags, 0),
	))
	seq++
	descs[seq] = "PRE_DELTABLE " + tableName
	wire.Write(buildNfgenMsg(
		nftMsgType(nftMsgDelTable),
		syscall.NLM_F_REQUEST,
		seq,
		nfprotoInet,
		0,
		nlAttrStr(nftaTableName, tableName),
	))
	seq++

	var rawDescs []string
	rawDescs = append(rawDescs, "NEWTABLE "+tableName)
	for _, s := range batch.Sets {
		rawDescs = append(rawDescs, "NEWSET "+s.Name)
		if len(s.Elements) > 0 {
			elemMsgs, _ := buildSetElemMsgs(batch.TableName, s.Name, s.Elements, 1)
			for range elemMsgs {
				rawDescs = append(rawDescs, "NEWSETELEM "+s.Name)
			}
		}
	}
	for _, ft := range batch.Flowtables {
		rawDescs = append(rawDescs, "NEWFLOWTABLE "+ft.Name)
	}
	for _, ch := range batch.Chains {
		rawDescs = append(rawDescs, "NEWCHAIN "+ch.Name)
	}
	for _, r := range batch.Rules {
		hasFlowOffload := strings.Contains(r.RawLine, "flow add @") || strings.Contains(r.RawLine, "flow offload @")
		if hasFlowOffload && len(batch.Flowtables) == 0 {
			continue
		}
		rawDescs = append(rawDescs, "NEWRULE "+r.Chain+": "+r.RawLine)
	}

	startIdx := 0
	endIdx := len(batch.RawMsgs)
	if endIdx >= 2 {
		// Skip outer BATCH_BEGIN (index 0) and BATCH_END (last) from RawMsgs
		startIdx = 1
		endIdx--
	}
	for idx, m := range batch.RawMsgs[startIdx:endIdx] {
		msgCopy := bytes.Clone(m)
		if len(msgCopy) >= 12 {
			binary.NativeEndian.PutUint32(msgCopy[8:12], seq)
		}
		if idx < len(rawDescs) {
			descs[seq] = rawDescs[idx]
		}
		seq++
		wire.Write(msgCopy)
	}
	descs[seq] = "BATCH_END"
	wire.Write(buildNfgenMsg(nfnlMsgBatchEnd, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, seq, nfprotoUnspec, nfnlSubsysNftables))
	return wire.Bytes(), descs
}

func buildAtomicReplaceNetlinkWire(batch *NftCompiledBatch) []byte {
	wire, _ := buildAtomicReplaceNetlinkWireWithDescs(batch)
	return wire
}

func isLogExpr(expr []byte) bool {
	// wrapExpr("log", ...) begins with header + nftaExprName ("log\x00")
	return len(expr) >= 12 && bytes.Contains(expr[:16], []byte("log\x00"))
}

func hasTerminalOrActionVerdict(line string) bool {
	for _, kw := range []string{" accept", " drop", " reject", " return", " jump ", " goto ", " masquerade", " dnat ", " flow "} {
		if strings.Contains(" "+line, kw) {
			return true
		}
	}
	return false
}

func stripLogRulesFromBatch(batch *NftCompiledBatch) (*NftCompiledBatch, bool) {
	if batch == nil {
		return nil, false
	}
	changed := false
	filtered := make([]NftRuleSpec, 0, len(batch.Rules))
	for _, r := range batch.Rules {
		var keptExprs [][]byte
		removed := false
		for _, e := range r.Expressions {
			if isLogExpr(e) {
				removed = true
				continue
			}
			keptExprs = append(keptExprs, e)
		}
		if removed {
			changed = true
			if !hasTerminalOrActionVerdict(r.RawLine) || len(keptExprs) == 0 {
				continue
			}
			rCopy := r
			rCopy.Expressions = keptExprs
			filtered = append(filtered, rCopy)
			continue
		}
		filtered = append(filtered, r)
	}
	if !changed {
		return batch, false
	}
	out := &NftCompiledBatch{
		TableName:  batch.TableName,
		Sets:       batch.Sets,
		Flowtables: batch.Flowtables,
		Chains:     batch.Chains,
		Rules:      filtered,
	}
	out.RawMsgs = serializeNftBatch(out)
	return out, true
}

// ApplyNftBatchNetlink sends the compiled nf_tables batch directly to the Linux kernel
// via AF_NETLINK (NETLINK_NETFILTER = 12) in a single atomic replacement transaction.
func ApplyNftBatchNetlink(batch *NftCompiledBatch) error {
	if batch == nil || len(batch.RawMsgs) == 0 {
		return fmt.Errorf("empty nftables netlink batch")
	}

	wire, descs := buildAtomicReplaceNetlinkWireWithDescs(batch)
	if err := sendNetfilterNetlinkBatchWithDescs(wire, descs); err != nil {
		if errors.Is(err, syscall.ENOENT) && strings.Contains(err.Error(), "log ") {
			if stripped, changed := stripLogRulesFromBatch(batch); changed {
				slog.Warn("Retrying nftables netlink batch without log expressions (kernel nf_log unavailable)", "previousError", err)
				wire2, descs2 := buildAtomicReplaceNetlinkWireWithDescs(stripped)
				if err2 := sendNetfilterNetlinkBatchWithDescs(wire2, descs2); err2 != nil {
					return err2
				}
				goto applied
			}
		}
		return err
	}
applied:
	// The new ruleset is in place; re-enable forwarding. A failure
	// here is an error, not a success: the ruleset is applied but
	// the box is not forwarding, and the caller must not report
	// the apply as fully successful.
	if err := SetForwarding("", true); err != nil {
		return fmt.Errorf("nftables ruleset applied but IP forwarding could not be re-enabled: %w", err)
	}
	return nil
}

// DeleteTableNetlink deletes `table inet <tableName>` via a NETLINK_NETFILTER batch.
func DeleteTableNetlink(tableName string) error {
	if tableName == "" {
		tableName = "axonwall"
	}
	var wire bytes.Buffer
	wire.Write(buildNfgenMsg(nfnlMsgBatchBegin, syscall.NLM_F_REQUEST, 1, nfprotoUnspec, nfnlSubsysNftables))
	wire.Write(buildNfgenMsg(
		nftMsgType(nftMsgDelTable),
		syscall.NLM_F_REQUEST|syscall.NLM_F_ACK,
		2,
		nfprotoInet,
		0,
		nlAttrStr(nftaTableName, tableName),
	))
	wire.Write(buildNfgenMsg(nfnlMsgBatchEnd, syscall.NLM_F_REQUEST, 3, nfprotoUnspec, nfnlSubsysNftables))
	return sendNetfilterNetlinkBatch(wire.Bytes())
}

func incrementIPBytes(ip []byte) ([]byte, bool) {
	out := bytes.Clone(ip)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			return out, true
		}
	}
	return nil, false
}

func sendSingletonSetElemNetlink(msgSubType uint16, nlFlags uint16, tableName, setName string, keyBytes []byte) error {
	if tableName == "" {
		tableName = "axonwall"
	}
	elem := nlAttrNested(nftaListElem,
		nlAttrNested(nftaSetElemKey, nlAttr(nftaDataValue, keyBytes)),
	)
	var wire bytes.Buffer
	wire.Write(buildNfgenMsg(nfnlMsgBatchBegin, syscall.NLM_F_REQUEST, 1, nfprotoUnspec, nfnlSubsysNftables))
	wire.Write(buildNfgenMsg(
		nftMsgType(msgSubType),
		nlFlags,
		2,
		nfprotoInet,
		0,
		nlAttrStr(nftaSetElemListTable, tableName),
		nlAttrStr(nftaSetElemListSet, setName),
		nlAttrNested(nftaSetElemListElements, elem),
	))
	wire.Write(buildNfgenMsg(nfnlMsgBatchEnd, syscall.NLM_F_REQUEST, 3, nfprotoUnspec, nfnlSubsysNftables))
	return sendNetfilterNetlinkBatch(wire.Bytes())
}

func sendIntervalSetElemNetlink(msgSubType uint16, nlFlags uint16, tableName, setName string, startBytes, endBytes []byte) error {
	if tableName == "" {
		tableName = "axonwall"
	}
	startElem := nlAttrNested(nftaListElem,
		nlAttrNested(nftaSetElemKey, nlAttr(nftaDataValue, startBytes)),
	)
	endElem := nlAttrNested(nftaListElem,
		nlAttrU32BE(nftaSetElemFlags, 1), // NFT_SET_ELEM_INTERVAL_END = 1
		nlAttrNested(nftaSetElemKey, nlAttr(nftaDataValue, endBytes)),
	)
	var elems bytes.Buffer
	elems.Write(startElem)
	elems.Write(endElem)

	var wire bytes.Buffer
	wire.Write(buildNfgenMsg(nfnlMsgBatchBegin, syscall.NLM_F_REQUEST, 1, nfprotoUnspec, nfnlSubsysNftables))
	wire.Write(buildNfgenMsg(
		nftMsgType(msgSubType),
		nlFlags,
		2,
		nfprotoInet,
		0,
		nlAttrStr(nftaSetElemListTable, tableName),
		nlAttrStr(nftaSetElemListSet, setName),
		nlAttrNested(nftaSetElemListElements, elems.Bytes()),
	))
	wire.Write(buildNfgenMsg(nfnlMsgBatchEnd, syscall.NLM_F_REQUEST, 3, nfprotoUnspec, nfnlSubsysNftables))
	return sendNetfilterNetlinkBatch(wire.Bytes())
}

// AddSetElementNetlink adds an IPv4, IPv6, or MAC address to `table inet <tableName> <setName>` via Netlink.
func AddSetElementNetlink(tableName, setName string, keyBytes []byte) error {
	if setName == "blocked_ips" || setName == "blocked_ips6" {
		endBytes, ok := incrementIPBytes(keyBytes)
		if !ok {
			return fmt.Errorf("cannot encode interval end for max address in %s", setName)
		}
		return AddIntervalSetElementNetlink(tableName, setName, keyBytes, endBytes)
	}
	return sendSingletonSetElemNetlink(nftMsgNewSetElem, syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE|syscall.NLM_F_ACK, tableName, setName, keyBytes)
}

// AddIntervalSetElementNetlink adds a half-open [startBytes, endBytes) interval to an NFT_SET_INTERVAL set via Netlink.
func AddIntervalSetElementNetlink(tableName, setName string, startBytes, endBytes []byte) error {
	return sendIntervalSetElemNetlink(nftMsgNewSetElem, syscall.NLM_F_REQUEST|syscall.NLM_F_CREATE|syscall.NLM_F_ACK, tableName, setName, startBytes, endBytes)
}

// DeleteSetElementNetlink deletes an IPv4, IPv6, or MAC address from `table inet <tableName> <setName>` via Netlink.
func DeleteSetElementNetlink(tableName, setName string, keyBytes []byte) error {
	if setName == "blocked_ips" || setName == "blocked_ips6" {
		endBytes, ok := incrementIPBytes(keyBytes)
		if !ok {
			return fmt.Errorf("cannot encode interval end for max address in %s", setName)
		}
		return DeleteIntervalSetElementNetlink(tableName, setName, keyBytes, endBytes)
	}
	return sendSingletonSetElemNetlink(nftMsgDelSetElem, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, tableName, setName, keyBytes)
}

// DeleteIntervalSetElementNetlink deletes a half-open [startBytes, endBytes) interval from an NFT_SET_INTERVAL set via Netlink.
func DeleteIntervalSetElementNetlink(tableName, setName string, startBytes, endBytes []byte) error {
	return sendIntervalSetElemNetlink(nftMsgDelSetElem, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, tableName, setName, startBytes, endBytes)
}

func sendNetfilterNetlinkBatch(payload []byte) error {
	return sendNetfilterNetlinkBatchWithDescs(payload, nil)
}

func sendNetfilterNetlinkBatchWithDescs(payload []byte, descs map[uint32]string) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("NETLINK_NETFILTER socket failed: %w", err)
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return fmt.Errorf("NETLINK_NETFILTER bind failed: %w", err)
	}

	tv := syscall.NsecToTimeval((2 * 1000 * 1000 * 1000))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	if err := syscall.Sendto(fd, payload, 0, sa); err != nil {
		return fmt.Errorf("NETLINK_NETFILTER sendto failed: %w", err)
	}

	// A-L1: wait for the kernel's verdict with a blocking read instead
	// of a single non-blocking recv racing kernel processing. The old
	// code returned success whenever the error had not landed yet, so
	// a rejected batch (bad rule, missing set/table) was recorded as
	// applied and could later be confirmed into last-known-good. The
	// socket's 2s SO_RCVTIMEO bounds this read: a kernel that never
	// answers is a failure, not a success. The kernel sends exactly
	// one NLMSG_ERROR verdict per batch — errno 0 for an acked batch,
	// negative errno for a rejected one.
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 8192)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return fmt.Errorf("timed out waiting for kernel acknowledgement of nftables batch: deadline exceeded")
		}
		tv := syscall.NsecToTimeval(rem.Nanoseconds())
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, _, recvErr := syscall.Recvfrom(fd, buf, 0)
		if recvErr != nil {
			if errors.Is(recvErr, syscall.EINTR) && time.Now().Before(deadline) {
				continue
			}
			return fmt.Errorf("timed out waiting for kernel acknowledgement of nftables batch: %w", recvErr)
		}
		if n < syscall.NLMSG_HDRLEN {
			continue
		}
		msgs, parseErr := syscall.ParseNetlinkMessage(buf[:n])
		if parseErr != nil {
			continue
		}
		for _, m := range msgs {
			if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
				errno := int32(binary.NativeEndian.Uint32(m.Data[0:4]))
				if errno < 0 {
					var origType uint16
					var origSeq uint32
					if len(m.Data) >= 4+syscall.NLMSG_HDRLEN {
						origType = binary.NativeEndian.Uint16(m.Data[8:10])
						origSeq = binary.NativeEndian.Uint32(m.Data[12:16])
					}
					if desc := descs[origSeq]; desc != "" {
						return fmt.Errorf("%w (seq=%d type=0x%x item=%q)", syscall.Errno(-errno), origSeq, origType, desc)
					}
					return fmt.Errorf("%w (seq=%d type=0x%x)", syscall.Errno(-errno), origSeq, origType)
				}
				return nil
			}
		}
	}
}
