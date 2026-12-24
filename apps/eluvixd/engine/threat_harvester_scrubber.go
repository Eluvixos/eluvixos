package engine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
)

var (
	// Hunt S3-10: any auth scheme (Digest, Negotiate, NTLM,
	// AWS4-HMAC-SHA256, ...) carries credentials in the header
	// value — Digest's response=/username= params survived the
	// old Bearer/Basic/Token-only pattern. Redact the whole
	// value, preserving only a recognised scheme word.
	// Groups: 1 = "Authorization: " prefix, 2 = scheme word.
	reAuthHeader = regexp.MustCompile(`(?im)(Authorization:[ \t]*)(?:(Bearer|Basic|Token|Digest|Negotiate|NTLM|HOBA|Mutual|VAPID|AWS4-HMAC-SHA256)[ \t]+)?[^\r\n]+`)
	reJwtToken   = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b`)
	reApiKey     = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b`)
	// R4-A-M6: `sessionid` and `session` are secret keys too — the
	// old set only had `session_id` / `sid`, so `Cookie:
	// sessionid=...` and `session=...` leaked. `sessionid` must
	// precede `session` in the alternation or `sessionid=...`
	// would match `session` and leave `id=...` behind.
	// R5-B-M1: `api-key` (hyphen) matches neither `api_key` nor
	// `apikey`, so a generic opaque key under that name leaked.
	// `api[-_]?key` covers all three spellings.
	// Hunt S3-10: JSON-quoted keys ("password": "..."), compound
	// keys (client_secret, aws_secret_access_key — the underscore
	// defeated the old \b anchor), and token/auth/private_key
	// shapes leaked. The key may be quoted; the value may be
	// quoted. Longer alternatives precede their prefixes.
	// Groups: 1 = opening quote, 2 = key, 3 = closing quote,
	// 4 = separator, 5 = value (quoted or bare).
	reSecretKV = regexp.MustCompile(`(?i)(["']?)(aws_secret_access_key|client_secret|private_key|access_token|refresh_token|id_token|auth_token|api[-_]?key|password|passwd|pwd|secret|token|auth|sessionid|session_id|session|sid)(["']?)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&"';,}{<>]+)`)
	// R4-A-M6: Cookie / Set-Cookie header values are redacted as a
	// whole — a session cookie is a credential regardless of the
	// key name inside it.
	reCookieHeader    = regexp.MustCompile(`(?im)^(Cookie:[ \t]*)[^\r\n]*`)
	reSetCookieHeader = regexp.MustCompile(`(?im)^(Set-Cookie:[ \t]*)[^\r\n]*`)
	reSecretHeader    = regexp.MustCompile(`(?im)^((?:X-Auth-Token|X-Access-Token|X-Session-Token|Api-Key|X-ApiKey):[ \t]*)[^\r\n]*`)
	// R5-B-M1: the `X-Api-Key` header name itself is a credential
	// marker regardless of the key's format — the known-prefix
	// rule (reApiKey) only redacts keys it recognises, so a
	// generic opaque vendor key passed through untouched.
	// Redact the whole header value, like the Cookie rules.
	reApiKeyHeader = regexp.MustCompile(`(?im)^(X-Api-Key:[ \t]*)[^\r\n]*`)
	rePemPrivKey   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)`)
	reEmailAddr    = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b`)
	reCardCand     = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	reEmbeddedV4   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reEmbeddedV6   = regexp.MustCompile(`(?i)(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4}`)
)

func passesLuhnCheck(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// ScrubThreatPayload applies always-on pre-disk structural secret & PII redaction
// while keeping attack syntax (SQLi, shell metacharacters, JNDI, command paths)
// intact for LLM reasoning.
func ScrubThreatPayload(raw string) (string, int) {
	if raw == "" {
		return "", 0
	}
	count := 0
	out := raw

	out = rePemPrivKey.ReplaceAllStringFunc(out, func(_ string) string {
		count++
		return "<REDACTED:PRIVATE_KEY>"
	})

	out = reAuthHeader.ReplaceAllStringFunc(out, func(m string) string {
		sub := reAuthHeader.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		count++
		if sub[2] != "" {
			return sub[1] + sub[2] + " <REDACTED:AUTH_TOKEN>"
		}
		return sub[1] + "<REDACTED:AUTH_TOKEN>"
	})

	out = reJwtToken.ReplaceAllStringFunc(out, func(_ string) string {
		count++
		return "<REDACTED:JWT>"
	})

	// R4-A-M6: Cookie / Set-Cookie header values are credentials
	// regardless of the key names inside them. Redact the whole
	// header value (before the KV pass, so a `sessionid=...` inside
	// a Cookie line is not double-counted as a secret param).
	out = reCookieHeader.ReplaceAllStringFunc(out, func(m string) string {
		sub := reCookieHeader.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		count++
		return sub[1] + "<REDACTED:COOKIE>"
	})

	out = reSetCookieHeader.ReplaceAllStringFunc(out, func(m string) string {
		sub := reSetCookieHeader.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		count++
		return sub[1] + "<REDACTED:COOKIE>"
	})

	// R5-B-M1: redact the X-Api-Key header value as a whole, before
	// the known-prefix pass, so a generic opaque key is redacted
	// even though no vendor prefix matches it. Runs before the KV
	// pass so the key is not double-counted as a secret param.
	out = reApiKeyHeader.ReplaceAllStringFunc(out, func(m string) string {
		sub := reApiKeyHeader.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		count++
		return sub[1] + "<REDACTED:API_KEY>"
	})

	out = reSecretHeader.ReplaceAllStringFunc(out, func(m string) string {
		sub := reSecretHeader.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		count++
		return sub[1] + "<REDACTED:API_KEY>"
	})

	out = reApiKey.ReplaceAllStringFunc(out, func(_ string) string {
		count++
		return "<REDACTED:API_KEY>"
	})

	out = reSecretKV.ReplaceAllStringFunc(out, func(m string) string {
		sub := reSecretKV.FindStringSubmatch(m)
		if len(sub) < 6 {
			return m
		}
		if strings.HasPrefix(sub[5], "<REDACTED:") || strings.HasPrefix(sub[5], `"<REDACTED:`) {
			return m
		}
		count++
		return sub[1] + sub[2] + sub[3] + sub[4] + "<REDACTED:SECRET_PARAM>"
	})

	out = reEmailAddr.ReplaceAllStringFunc(out, func(_ string) string {
		count++
		return "<REDACTED:EMAIL>"
	})

	out = reCardCand.ReplaceAllStringFunc(out, func(m string) string {
		var b strings.Builder
		b.Grow(len(m))
		for i := 0; i < len(m); i++ {
			if m[i] >= '0' && m[i] <= '9' {
				b.WriteByte(m[i])
			}
		}
		if passesLuhnCheck(b.String()) {
			count++
			return "<REDACTED:CREDIT_CARD>"
		}
		return m
	})

	return out, count
}

// CryptoPanAnonymizer implements prefix-preserving AES-128 IP pseudonymization
// (Crypto-PAn) and keyed HMAC hostname pseudonymization.
type CryptoPanAnonymizer struct {
	block   cipher.Block
	pad     [16]byte
	hmacKey []byte

	mu    sync.Mutex
	cache map[string]string
}

// NewCryptoPanAnonymizer derives encryption and padding keys from salt.
// If salt is empty, it falls back to a random process-lifetime key or persists
// one under fallbackSaltFile when non-empty.
func NewCryptoPanAnonymizer(salt string, fallbackSaltFile string) (*CryptoPanAnonymizer, error) {
	effectiveSalt := strings.TrimSpace(salt)
	if effectiveSalt == "" && fallbackSaltFile != "" {
		// Hunt S3 suspected: a planted/symlinked .anon_salt was
		// trusted as-is, and rand.Read/write errors were ignored
		// (predictable or silently-rotating salt). Fail closed:
		// the salt file must be a regular, owner-only file owned
		// by root or this process, and generation/persistence
		// errors are returned.
		if fi, err := os.Lstat(fallbackSaltFile); err == nil {
			if !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("anonymizer salt file %s is not a regular file", fallbackSaltFile)
			}
			if fi.Mode().Perm()&0o077 != 0 {
				return nil, fmt.Errorf("anonymizer salt file %s has mode %o, want owner-only", fallbackSaltFile, fi.Mode().Perm())
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
				if int(st.Uid) != 0 && int(st.Uid) != os.Geteuid() {
					return nil, fmt.Errorf("anonymizer salt file %s is owned by uid %d, not root or the daemon", fallbackSaltFile, st.Uid)
				}
			}
			b, err := os.ReadFile(fallbackSaltFile)
			if err != nil {
				return nil, fmt.Errorf("reading anonymizer salt file: %w", err)
			}
			effectiveSalt = strings.TrimSpace(string(b))
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("stat anonymizer salt file: %w", err)
		}
		if effectiveSalt == "" {
			rnd := make([]byte, 32)
			if _, err := rand.Read(rnd); err != nil {
				return nil, fmt.Errorf("generating anonymizer salt: %w", err)
			}
			effectiveSalt = hex.EncodeToString(rnd)
			if err := os.MkdirAll(filepath.Dir(fallbackSaltFile), 0700); err != nil {
				return nil, fmt.Errorf("creating anonymizer salt dir: %w", err)
			}
			if err := writeSecretFile(fallbackSaltFile, []byte(effectiveSalt+"\n"), 0600); err != nil {
				return nil, fmt.Errorf("persisting anonymizer salt: %w", err)
			}
		}
	}
	if effectiveSalt == "" {
		rnd := make([]byte, 32)
		if _, err := rand.Read(rnd); err != nil {
			return nil, fmt.Errorf("generating anonymizer salt: %w", err)
		}
		effectiveSalt = hex.EncodeToString(rnd)
	}

	digest := sha256.Sum256([]byte("axonwall-cryptopan-v1:" + effectiveSalt))
	block, err := aes.NewCipher(digest[:16])
	if err != nil {
		return nil, err
	}
	var pad [16]byte
	block.Encrypt(pad[:], digest[16:32])

	hmacDigest := sha256.Sum256([]byte("axonwall-hostpan-v1:" + effectiveSalt))
	return &CryptoPanAnonymizer{
		block:   block,
		pad:     pad,
		hmacKey: hmacDigest[:],
		cache:   make(map[string]string, 1024),
	}, nil
}

// AnonymizeIP pseudonymizes an IPv4 or IPv6 string while strictly preserving
// subnet prefix relationships (/8, /16, /24, /64, etc.).
func (c *CryptoPanAnonymizer) AnonymizeIP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || c == nil {
		return raw
	}
	if trimmed == "0.0.0.0" || trimmed == "::" {
		return trimmed
	}

	c.mu.Lock()
	if hit, ok := c.cache[trimmed]; ok {
		c.mu.Unlock()
		return hit
	}
	c.mu.Unlock()

	ip := net.ParseIP(trimmed)
	if ip == nil {
		return raw
	}

	var result string
	if v4 := ip.To4(); v4 != nil {
		orig := binary.BigEndian.Uint32(v4)
		pad32 := binary.BigEndian.Uint32(c.pad[:4])
		var flipMask uint32
		var inBlock [16]byte
		var outBlock [16]byte
		copy(inBlock[:], c.pad[:])

		for pos := 0; pos < 32; pos++ {
			var prefixPat uint32
			if pos > 0 {
				prefixMask := ^uint32(0) << (32 - pos)
				prefixPat = (orig & prefixMask) | (pad32 & ^prefixMask)
			} else {
				prefixPat = pad32
			}
			binary.BigEndian.PutUint32(inBlock[:4], prefixPat)
			c.block.Encrypt(outBlock[:], inBlock[:])
			if (outBlock[0] & 0x80) != 0 {
				flipMask |= uint32(1) << (31 - pos)
			}
		}
		anon := orig ^ flipMask
		var outBytes [4]byte
		binary.BigEndian.PutUint32(outBytes[:], anon)
		result = net.IP(outBytes[:]).String()
	} else {
		v6 := ip.To16()
		if v6 == nil {
			return raw
		}
		var out [16]byte
		var inBlock [16]byte
		var outBlock [16]byte
		copy(out[:], v6)
		for pos := 0; pos < 128; pos++ {
			copy(inBlock[:], c.pad[:])
			fullBytes := pos / 8
			remBits := pos % 8
			for b := 0; b < fullBytes; b++ {
				inBlock[b] = v6[b]
			}
			if remBits > 0 {
				mask := byte(0xFF) << (8 - remBits)
				inBlock[fullBytes] = (v6[fullBytes] & mask) | (c.pad[fullBytes] & ^mask)
			}
			c.block.Encrypt(outBlock[:], inBlock[:])
			bit := (outBlock[0] >> 7) & 1
			out[pos/8] ^= bit << (7 - (pos % 8))
		}
		result = net.IP(out[:]).String()
	}

	c.mu.Lock()
	if len(c.cache) > 16384 {
		c.cache = make(map[string]string, 1024)
	}
	c.cache[trimmed] = result
	c.mu.Unlock()
	return result
}

// AnonymizeHostname deterministically hashes sensitive hostnames via keyed HMAC.
func (c *CryptoPanAnonymizer) AnonymizeHostname(host string) string {
	clean := strings.TrimSpace(host)
	if clean == "" || c == nil {
		return host
	}
	mac := hmac.New(sha256.New, c.hmacKey)
	mac.Write([]byte(strings.ToLower(clean)))
	sum := mac.Sum(nil)
	return "h-" + hex.EncodeToString(sum[:6]) + ".anon.axonwall"
}

// AnonymizeText rewrites embedded IPv4 and IPv6 literals inside Causal DSL traces or payloads.
func (c *CryptoPanAnonymizer) AnonymizeText(text string) string {
	if text == "" || c == nil {
		return text
	}
	scrubbed := reEmbeddedV4.ReplaceAllStringFunc(text, func(ipStr string) string {
		return c.AnonymizeIP(ipStr)
	})
	return reEmbeddedV6.ReplaceAllStringFunc(scrubbed, func(cand string) string {
		ip := net.ParseIP(cand)
		if ip == nil || ip.To4() != nil {
			return cand
		}
		return c.AnonymizeIP(cand)
	})
}
