package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	ErrLDAPInvalidCredentials = errors.New("invalid directory credentials")
	ErrLDAPAccessDenied       = errors.New("user is not authorized for this portal")
	ErrLDAPUnavailable        = errors.New("FreeIPA directory is currently unavailable")

	validLDAPUIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
)

// LDAPUser holds identity attributes retrieved from FreeIPA after a successful Bind.
type LDAPUser struct {
	UID         string   `json:"uid"`
	DisplayName string   `json:"displayName"`
	Email       string   `json:"email"`
	DN          string   `json:"dn"`
	Groups      []string `json:"groups"`
	IsAdmin     bool     `json:"isAdmin"`
}

func isValidLDAPUID(uid string) bool {
	return validLDAPUIDRe.MatchString(strings.TrimSpace(uid))
}

func escapeLDAPDNValue(val string) string {
	var b strings.Builder
	for i := 0; i < len(val); i++ {
		c := val[i]
		switch c {
		case ',', '+', '"', '\\', '<', '>', ';':
			b.WriteByte('\\')
			b.WriteByte(c)
		case ' ':
			if i == 0 || i == len(val)-1 {
				b.WriteByte('\\')
			}
			b.WriteByte(c)
		case '#':
			if i == 0 {
				b.WriteByte('\\')
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func escapeLDAPFilterValue(val string) string {
	var b strings.Builder
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '\\':
			b.WriteString(`\5c`)
		case '*':
			b.WriteString(`\2a`)
		case '(':
			b.WriteString(`\28`)
		case ')':
			b.WriteString(`\29`)
		case 0:
			b.WriteString(`\00`)
		default:
			b.WriteByte(val[i])
		}
	}
	return b.String()
}

// --- Minimal Pure-Go BER Encoder/Decoder for LDAPv3 (RFC 4511) ---

func berEncodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp []byte
	for v := n; v > 0; v >>= 8 {
		tmp = append([]byte{byte(v & 0xff)}, tmp...)
	}
	return append([]byte{byte(0x80 | len(tmp))}, tmp...)
}

func berWrap(tag byte, content []byte) []byte {
	out := make([]byte, 0, 1+5+len(content))
	out = append(out, tag)
	out = append(out, berEncodeLength(len(content))...)
	out = append(out, content...)
	return out
}

func berIntBytes(v int) []byte {
	if v == 0 {
		return []byte{0}
	}
	var tmp []byte
	for x := v; x > 0; x >>= 8 {
		tmp = append([]byte{byte(x & 0xff)}, tmp...)
	}
	if tmp[0]&0x80 != 0 {
		tmp = append([]byte{0x00}, tmp...)
	}
	return tmp
}

func berEncodeInt(v int) []byte {
	return berWrap(0x02, berIntBytes(v))
}

func berEncodeEnum(v int) []byte {
	return berWrap(0x0a, berIntBytes(v))
}

func berEncodeBool(v bool) []byte {
	if v {
		return berWrap(0x01, []byte{0xff})
	}
	return berWrap(0x01, []byte{0x00})
}

func berEncodeOctetString(s string) []byte {
	return berWrap(0x04, []byte(s))
}

func berEncodeSeq(parts ...[]byte) []byte {
	var total []byte
	for _, p := range parts {
		total = append(total, p...)
	}
	return berWrap(0x30, total)
}

func berReadElement(r io.Reader) (tag byte, content []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	tag = hdr[0]
	lb := hdr[1]
	var length int
	if lb < 0x80 {
		length = int(lb)
	} else {
		nBytes := int(lb & 0x7f)
		if nBytes == 0 || nBytes > 4 {
			return 0, nil, errors.New("unsupported BER length encoding")
		}
		lenBuf := make([]byte, nBytes)
		if _, err = io.ReadFull(r, lenBuf); err != nil {
			return 0, nil, err
		}
		for _, b := range lenBuf {
			length = (length << 8) | int(b)
		}
	}
	if length < 0 || length > 4*1024*1024 {
		return 0, nil, errors.New("BER element exceeds max size")
	}
	content = make([]byte, length)
	if length > 0 {
		if _, err = io.ReadFull(r, content); err != nil {
			return 0, nil, err
		}
	}
	return tag, content, nil
}

func berParseTLV(buf []byte) (tag byte, content []byte, rest []byte, err error) {
	if len(buf) < 2 {
		return 0, nil, nil, io.ErrUnexpectedEOF
	}
	tag = buf[0]
	lb := buf[1]
	idx := 2
	var length int
	if lb < 0x80 {
		length = int(lb)
	} else {
		nBytes := int(lb & 0x7f)
		if nBytes == 0 || nBytes > 4 || len(buf) < idx+nBytes {
			return 0, nil, nil, errors.New("invalid BER length")
		}
		for i := 0; i < nBytes; i++ {
			length = (length << 8) | int(buf[idx+i])
		}
		idx += nBytes
	}
	if len(buf) < idx+length {
		return 0, nil, nil, io.ErrUnexpectedEOF
	}
	return tag, buf[idx : idx+length], buf[idx+length:], nil
}

func berDecodeInt(content []byte) int {
	v := 0
	for _, b := range content {
		v = (v << 8) | int(b)
	}
	return v
}

func encodeLDAPBindRequest(msgID int, dn, password string) []byte {
	bindBody := append(berEncodeInt(3), berEncodeOctetString(dn)...)
	bindBody = append(bindBody, berWrap(0x80, []byte(password))...)
	return berEncodeSeq(berEncodeInt(msgID), berWrap(0x60, bindBody))
}

func encodeLDAPSearchRequest(msgID int, baseDN string, attrs []string) []byte {
	// scope=0 (baseObject), derefAliases=0 (never), sizeLimit=1, timeLimit=5, typesOnly=false
	filter := berWrap(0x87, []byte("objectClass")) // present filter (objectClass=*)
	var attrBytes []byte
	for _, a := range attrs {
		attrBytes = append(attrBytes, berEncodeOctetString(a)...)
	}
	var body []byte
	body = append(body, berEncodeOctetString(baseDN)...)
	body = append(body, berEncodeEnum(0)...)
	body = append(body, berEncodeEnum(0)...)
	body = append(body, berEncodeInt(1)...)
	body = append(body, berEncodeInt(5)...)
	body = append(body, berEncodeBool(false)...)
	body = append(body, filter...)
	body = append(body, berWrap(0x30, attrBytes)...)
	return berEncodeSeq(berEncodeInt(msgID), berWrap(0x63, body))
}

func encodeLDAPUnbindRequest(msgID int) []byte {
	return berEncodeSeq(berEncodeInt(msgID), berWrap(0x42, nil))
}

func parseLDAPResultCode(opContent []byte) (int, error) {
	tag, rcBytes, _, err := berParseTLV(opContent)
	if err != nil {
		return -1, err
	}
	if tag != 0x0a && tag != 0x02 {
		return -1, fmt.Errorf("expected ENUMERATED resultCode, got 0x%02x", tag)
	}
	return berDecodeInt(rcBytes), nil
}

func parseLDAPSearchEntry(opContent []byte) (dn string, attrs map[string][]string, err error) {
	attrs = make(map[string][]string)
	tag, dnBytes, rest, err := berParseTLV(opContent)
	if err != nil {
		return "", nil, err
	}
	if tag == 0x04 {
		dn = string(dnBytes)
	}
	tag, attrList, _, err := berParseTLV(rest)
	if err != nil || tag != 0x30 {
		return dn, attrs, nil
	}
	for len(attrList) > 0 {
		t, paBytes, next, perr := berParseTLV(attrList)
		if perr != nil {
			break
		}
		attrList = next
		if t != 0x30 {
			continue
		}
		nameTag, nameBytes, valRest, nerr := berParseTLV(paBytes)
		if nerr != nil || nameTag != 0x04 {
			continue
		}
		name := strings.ToLower(string(nameBytes))
		setTag, setBytes, _, serr := berParseTLV(valRest)
		if serr != nil || setTag != 0x31 {
			continue
		}
		for len(setBytes) > 0 {
			vt, vb, vnext, verr := berParseTLV(setBytes)
			if verr != nil {
				break
			}
			setBytes = vnext
			if vt == 0x04 {
				attrs[name] = append(attrs[name], string(vb))
			}
		}
	}
	return dn, attrs, nil
}

func dialLDAP(ldapURL, caFile string, skipVerify bool) (net.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(ldapURL))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid LDAP URL", ErrLDAPUnavailable)
	}
	host := u.Host
	if u.Port() == "" {
		if strings.EqualFold(u.Scheme, "ldaps") {
			host = net.JoinHostPort(u.Hostname(), "636")
		} else {
			host = net.JoinHostPort(u.Hostname(), "389")
		}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if strings.EqualFold(u.Scheme, "ldaps") {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: skipVerify,
		}
		if caFile != "" {
			if pemBytes, rerr := os.ReadFile(caFile); rerr == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(pemBytes) {
					tlsCfg.RootCAs = pool
				}
			}
		}
		return tls.DialWithDialer(dialer, "tcp", host, tlsCfg)
	}
	if strings.EqualFold(u.Scheme, "ldap") {
		return dialer.Dial("tcp", host)
	}
	return nil, fmt.Errorf("%w: unsupported LDAP scheme %q", ErrLDAPUnavailable, u.Scheme)
}

func groupListContains(groups []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		return false
	}
	for _, g := range groups {
		gl := strings.ToLower(strings.TrimSpace(g))
		if gl == target || strings.HasPrefix(gl, "cn="+target+",") {
			return true
		}
	}
	return false
}

func (s *VaultUIServer) authenticateFreeIPA(username, password string) (*LDAPUser, error) {
	uid := strings.ToLower(strings.TrimSpace(username))
	if !isValidLDAPUID(uid) || strings.TrimSpace(password) == "" {
		return nil, ErrLDAPInvalidCredentials
	}
	if s.cfg.LDAPAuthenticator != nil {
		return s.cfg.LDAPAuthenticator(uid, password)
	}

	userDN := fmt.Sprintf(s.cfg.LDAPUserDNTemplate, escapeLDAPDNValue(uid))
	conn, err := dialLDAP(s.cfg.LDAPURL, s.cfg.LDAPCAFile, s.cfg.LDAPInsecureSkipVerify)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLDAPUnavailable, err)
	}
	defer func() {
		_, _ = conn.Write(encodeLDAPUnbindRequest(99))
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// 1. Simple Bind with the user's own FreeIPA DN + password
	if _, err := conn.Write(encodeLDAPBindRequest(1, userDN, password)); err != nil {
		return nil, fmt.Errorf("%w: bind write failed: %v", ErrLDAPUnavailable, err)
	}
	topTag, topContent, err := berReadElement(conn)
	if err != nil || topTag != 0x30 {
		return nil, fmt.Errorf("%w: invalid bind response", ErrLDAPUnavailable)
	}
	_, _, rest, err := berParseTLV(topContent) // messageID
	if err != nil {
		return nil, fmt.Errorf("%w: malformed bind messageID", ErrLDAPUnavailable)
	}
	opTag, opContent, _, err := berParseTLV(rest)
	if err != nil || opTag != 0x61 { // BindResponse
		return nil, fmt.Errorf("%w: unexpected LDAP op 0x%02x", ErrLDAPUnavailable, opTag)
	}
	rc, err := parseLDAPResultCode(opContent)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLDAPUnavailable, err)
	}
	if rc == 49 { // invalidCredentials
		return nil, ErrLDAPInvalidCredentials
	}
	if rc != 0 {
		return nil, fmt.Errorf("%w: LDAP resultCode=%d", ErrLDAPUnavailable, rc)
	}

	// 2. Base-object Search on userDN for uid, cn, mail, memberOf
	user := &LDAPUser{
		UID:         uid,
		DisplayName: uid,
		DN:          userDN,
	}
	if _, err := conn.Write(encodeLDAPSearchRequest(2, userDN, []string{"uid", "cn", "mail", "memberOf"})); err == nil {
		for i := 0; i < 4; i++ {
			st, sc, serr := berReadElement(conn)
			if serr != nil || st != 0x30 {
				break
			}
			_, _, srest, perr := berParseTLV(sc)
			if perr != nil {
				break
			}
			sopTag, sopContent, _, oerr := berParseTLV(srest)
			if oerr != nil {
				break
			}
			if sopTag == 0x64 { // SearchResultEntry
				dn, attrs, _ := parseLDAPSearchEntry(sopContent)
				if dn != "" {
					user.DN = dn
				}
				if len(attrs["uid"]) > 0 {
					user.UID = strings.ToLower(strings.TrimSpace(attrs["uid"][0]))
				}
				if len(attrs["cn"]) > 0 {
					user.DisplayName = strings.TrimSpace(attrs["cn"][0])
				}
				if len(attrs["mail"]) > 0 {
					user.Email = strings.TrimSpace(attrs["mail"][0])
				}
				user.Groups = append(user.Groups, attrs["memberof"]...)
			} else if sopTag == 0x65 { // SearchResultDone
				break
			}
		}
	}

	if reqGroup := strings.TrimSpace(s.cfg.LDAPRequiredGroup); reqGroup != "" {
		if !groupListContains(user.Groups, reqGroup) {
			return nil, ErrLDAPAccessDenied
		}
	}
	for _, ag := range parseSubnetsList(s.cfg.LDAPAdminGroups, []string{"admins", "permafrost-admins"}) {
		if groupListContains(user.Groups, ag) {
			user.IsAdmin = true
			break
		}
	}
	return user, nil
}
