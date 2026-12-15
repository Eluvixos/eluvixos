package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"
)

const (
	HAPKIDir          = "/var/lib/axonwall/secrets/ha-pki"
	HAPKICACertPath   = "/var/lib/axonwall/secrets/ha-pki/ca.crt"
	HAPKICAKeyPath    = "/var/lib/axonwall/secrets/ha-pki/ca.key"
	HAPKINodeCertPath = "/var/lib/axonwall/secrets/ha-pki/node.crt"
	HAPKINodeKeyPath  = "/var/lib/axonwall/secrets/ha-pki/node.key"
	HAPKIPeerCertPath = "/var/lib/axonwall/secrets/ha-pki/peer-node.crt"
)

type HAPKIBundle struct {
	CACertPEM      string `json:"caCertPem"`
	CAKeyPEM       string `json:"caKeyPem,omitempty"`
	NodeCertPEM    string `json:"nodeCertPem"`
	NodeKeyPEM     string `json:"nodeKeyPem,omitempty"`
	LDAPReplSecret string `json:"ldapReplSecret"`
	LDAPBaseDN     string `json:"ldapBaseDn"`
	// Provider-issued credential agreement (slices 2.3/2.5): the
	// daemon bind and SSSD bind credentials are generated once and
	// agreed between peers here, replacing derivation tricks. The
	// syncrepl replicator secret above stays OpenLDAP-internal.
	// Empty from an older peer = not yet agreed; the receiving node
	// generates locally at bootstrap and the pair must re-enroll to
	// converge (status surfaces the disagreement as auth failures,
	// never silent success).
	LDAPDaemonSecret   string `json:"ldapDaemonSecret,omitempty"`
	LDAPSSSDBindSecret string `json:"ldapSssdBindSecret,omitempty"`
}

type HAPKICSRRequest struct {
	CSRPEM   string   `json:"csrPem"`
	ExtraIPs []string `json:"extraIps,omitempty"`
}

type HAPKICSRResponse struct {
	CACertPEM          string `json:"caCertPem"`
	SignedCertPEM      string `json:"signedCertPem"`
	PeerSignerCertPEM  string `json:"peerSignerCertPem"`
	LDAPReplSecret     string `json:"ldapReplSecret"`
	LDAPBaseDN         string `json:"ldapBaseDn"`
	LDAPDaemonSecret   string `json:"ldapDaemonSecret,omitempty"`
	LDAPSSSDBindSecret string `json:"ldapSssdBindSecret,omitempty"`
}

// HasHAPKI reports whether valid HA PKI mTLS certificates and keys are installed on this node.
func HasHAPKI() bool {
	_, err := LoadHAPKITLSConfig()
	return err == nil
}

// EnsureHAPKICerts generates or loads the internal HA Root CA and node leaf certificate
// (with IP SANs for 127.0.0.1, localSyncIP, and peerSyncIP) in /var/lib/axonwall/secrets/ha-pki/.
func EnsureHAPKICerts(hostname, localSyncIP, peerSyncIP string) error {
	if err := EnsureHAPKICertsInDir(HAPKIDir, HAPKICACertPath, HAPKICAKeyPath, HAPKINodeCertPath, HAPKINodeKeyPath, hostname, localSyncIP, peerSyncIP); err != nil {
		return err
	}
	fixHAPKIPermissions()
	return nil
}

// EnsureHAPKICertsForNodes is EnsureHAPKICerts for a declared
// N-node topology: the shared node certificate must carry IP SANs
// for every declared node address, or mTLS to the third node
// fails verification against a pair-shaped certificate. A missing
// SAN reissues the leaf (ensurePKICertsInDir); a CSR-enrolled
// node without the CA key keeps its enrolled certificate, so
// enrollment must request the full SAN set up front
// (EnrollPKIFromPeerWithExtraIPs).
func EnsureHAPKICertsForNodes(hostname string, nodeIPs []string) error {
	if err := ensurePKICertsInDir(
		HAPKIDir, HAPKICACertPath, HAPKICAKeyPath, HAPKINodeCertPath, HAPKINodeKeyPath,
		hostname, "Axonwall High Availability Cluster", "Axonwall HA Internal Root CA",
		nodeIPs,
	); err != nil {
		return err
	}
	fixHAPKIPermissions()
	return nil
}

// EnsureHAPKICertsInDir generates or loads the HA Root CA and node leaf certificate at custom paths.
func EnsureHAPKICertsInDir(dir, caCertPath, caKeyPath, nodeCertPath, nodeKeyPath, hostname, localSyncIP, peerSyncIP string) error {
	return ensurePKICertsInDir(
		dir, caCertPath, caKeyPath, nodeCertPath, nodeKeyPath,
		hostname, "Axonwall High Availability Cluster", "Axonwall HA Internal Root CA",
		[]string{localSyncIP, peerSyncIP},
	)
}

func ensurePKICertsInDir(dir, caCertPath, caKeyPath, nodeCertPath, nodeKeyPath, hostname, orgName, caCN string, requiredIPs []string) error {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}

	// 1. Ensure Root CA exists
	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey

	caCertBytes, errCert := os.ReadFile(caCertPath)
	caKeyBytes, errKey := os.ReadFile(caKeyPath)
	// A-H4 (round 2): never silently re-root the cluster. Existing CA
	// material that fails to parse must fail loudly instead of being
	// overwritten with a brand-new CA (which would orphan every peer
	// certificate chained to the old CA).
	if errCert == nil {
		certBlock, _ := pem.Decode(caCertBytes)
		if certBlock == nil {
			return fmt.Errorf("existing HA CA certificate %s is present but not valid PEM; refusing to overwrite it", caCertPath)
		}
		cert, err := x509.ParseCertificate(certBlock.Bytes)
		if err != nil {
			return fmt.Errorf("existing HA CA certificate %s is present but unparseable (%v); refusing to overwrite it", caCertPath, err)
		}
		if time.Now().After(cert.NotAfter) {
			return fmt.Errorf("existing HA CA certificate %s expired on %s; refusing to issue from it", caCertPath, cert.NotAfter.Format(time.RFC3339))
		}
		caCert = cert
	}
	if errKey == nil {
		keyBlock, _ := pem.Decode(caKeyBytes)
		if keyBlock == nil {
			return fmt.Errorf("existing HA CA key %s is present but not valid PEM; refusing to overwrite it", caKeyPath)
		}
		key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
		if err != nil {
			return fmt.Errorf("existing HA CA key %s is present but unparseable (%v); refusing to overwrite it", caKeyPath, err)
		}
		caKey = key
	}

	// If this node was enrolled via CSR (has ca.crt, node.crt, and node.key, but no ca.key),
	// preserve the enrolled certificates rather than generating a new Root CA.
	if caCert != nil && caKey == nil {
		if nodeBytes, errNode := os.ReadFile(nodeCertPath); errNode == nil {
			if _, errNodeKey := os.Stat(nodeKeyPath); errNodeKey == nil {
				if block, _ := pem.Decode(nodeBytes); block != nil {
					if parsed, parseErr := x509.ParseCertificate(block.Bytes); parseErr == nil {
						// Slice 4: a CSR-enrolled node cannot reissue
						// its leaf, so a required SAN it enrolled
						// without (e.g. the fencing directory VIP
						// added after enrollment) stays missing until
						// re-enrollment. Warn loudly instead of
						// silently serving a cert LDAPS-to-VIP
						// clients will reject; the cert is untouched.
						var missingSANs []string
						for _, reqIP := range requiredIPs {
							clean := strings.Split(strings.TrimSpace(reqIP), "/")[0]
							if clean == "" || net.ParseIP(clean) == nil {
								continue
							}
							found := false
							for _, ip := range parsed.IPAddresses {
								if ip.String() == clean {
									found = true
									break
								}
							}
							if !found {
								missingSANs = append(missingSANs, clean)
							}
						}
						if len(missingSANs) > 0 {
							log.Printf("[HA] Warning: CSR-enrolled node certificate is missing required IP SANs %v; re-enroll via CSR to pick them up (enabling quorum fencing adds the directory VIP SAN)", missingSANs)
						}
						// R4-A-M1: an expired CSR-enrolled node
						// cert must not be kept either — this node
						// holds no CA key so it cannot reissue;
						// re-enrollment is the only recovery.
						if time.Now().After(parsed.NotAfter) {
							return fmt.Errorf("node is CSR-enrolled (CA certificate present without CA key) but its node certificate expired on %s; re-enroll via CSR instead of minting a new CA", parsed.NotAfter.Format(time.RFC3339))
						}
						return nil
					}
				}
			}
		}
		// A-H4: the enrolled node's key/certificate is missing or
		// unparseable. Minting a new CA here would silently re-root
		// the cluster; re-enroll via CSR (or rotate explicitly).
		return fmt.Errorf("node is CSR-enrolled (CA certificate present without CA key) but its node key/certificate is missing or unparseable; re-enroll via CSR instead of minting a new CA")
	}
	if caCert == nil && caKey != nil {
		// A-H4: the CA key survived but the certificate did not.
		// Overwriting the good key with a fresh CA would orphan it;
		// fail loudly instead of minting a replacement.
		return fmt.Errorf("HA CA key %s is present but the CA certificate %s is missing or unparseable; refusing to overwrite the key", caKeyPath, caCertPath)
	}

	if caCert == nil || caKey == nil {
		var err error
		caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return fmt.Errorf("failed to generate HA CA key: %w", err)
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject: pkix.Name{
				Organization: []string{orgName},
				CommonName:   caCN,
			},
			NotBefore:             time.Now().Add(-1 * time.Hour),
			NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
		if err != nil {
			return fmt.Errorf("failed to create HA CA certificate: %w", err)
		}
		caCert, _ = x509.ParseCertificate(der)

		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, _ := x509.MarshalECPrivateKey(caKey)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

		if err := os.WriteFile(caCertPath, certPEM, 0644); err != nil {
			return err
		}
		if err := writeSecretFile(caKeyPath, keyPEM, 0600); err != nil {
			return err
		}
	}

	// 2. Generate or regenerate node leaf certificate if missing or missing required IP SAN
	needNodeCert := false
	var existingIPs []string
	if nodeBytes, err := os.ReadFile(nodeCertPath); err != nil {
		needNodeCert = true
	} else if block, _ := pem.Decode(nodeBytes); block != nil {
		if parsed, err := x509.ParseCertificate(block.Bytes); err == nil {
			// R4-A-M1: a parseable node cert with all required
			// SANs but past NotAfter used to be kept forever, so
			// mTLS broke permanently at the 5-year horizon until
			// manual intervention. An expired leaf must be
			// regenerated like a missing one.
			if time.Now().After(parsed.NotAfter) {
				needNodeCert = true
			}
			for _, ip := range parsed.IPAddresses {
				existingIPs = append(existingIPs, ip.String())
			}
			for _, reqIP := range requiredIPs {
				clean := strings.Split(strings.TrimSpace(reqIP), "/")[0]
				if clean == "" || net.ParseIP(clean) == nil {
					continue
				}
				hasIP := false
				for _, ip := range parsed.IPAddresses {
					if ip.String() == clean {
						hasIP = true
						break
					}
				}
				if !hasIP {
					needNodeCert = true
				}
			}
		} else {
			needNodeCert = true
		}
	} else {
		needNodeCert = true
	}

	if needNodeCert {
		allIPs := append(append([]string{}, requiredIPs...), existingIPs...)
		if err := issueNodeCertWithIPs(caCert, caKey, hostname, allIPs, nodeCertPath, nodeKeyPath); err != nil {
			return err
		}
	}

	return nil
}

func issueNodeCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, hostname, ip1, ip2, certOut, keyOut string) error {
	return issueNodeCertWithIPs(caCert, caKey, hostname, []string{ip1, ip2}, certOut, keyOut)
}

func issueNodeCertWithIPs(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, hostname string, rawIPs []string, certOut, keyOut string) error {
	var nodeKey *ecdsa.PrivateKey
	if keyBytes, err := os.ReadFile(keyOut); err == nil {
		if block, _ := pem.Decode(keyBytes); block != nil {
			if parsedKey, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				nodeKey = parsedKey
			}
		}
	}
	if nodeKey == nil {
		var err error
		nodeKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
	}
	if hostname == "" {
		hostname = "axonwall-ha-node"
	}
	seenIPs := make(map[string]bool)
	var ips []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		s := ip.String()
		if !seenIPs[s] {
			seenIPs[s] = true
			ips = append(ips, ip)
		}
	}
	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))
	for _, rawIP := range rawIPs {
		clean := strings.Split(strings.TrimSpace(rawIP), "/")[0]
		if parsed := net.ParseIP(clean); parsed != nil {
			addIP(parsed)
		}
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Axonwall High Availability Cluster"},
			CommonName:   hostname,
		},
		NotBefore:   time.Now().Add(-1 * time.Hour),
		NotAfter:    time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{hostname, "localhost", "axonwall.local"},
		IPAddresses: ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &nodeKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(nodeKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certOut, certPEM, 0644); err != nil {
		return err
	}
	if err := writeSecretFile(keyOut, keyPEM, 0640); err != nil {
		return err
	}
	return nil
}

func fixHAPKIPermissions() {
	_ = os.Chmod("/var/lib/axonwall/secrets", 0750)
	_ = os.Chmod(HAPKIDir, 0750)
	u, err := user.Lookup("openldap")
	if err != nil {
		u, err = user.Lookup("ldap")
	}
	if err == nil {
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Chown("/var/lib/axonwall/secrets", 0, gid)
		_ = os.Chown(HAPKIDir, 0, gid)
		_ = os.Chown(HAPKICACertPath, 0, gid)
		_ = os.Chown(HAPKINodeCertPath, 0, gid)
		_ = os.Chown(HAPKINodeKeyPath, 0, gid)
		_ = os.Chmod(HAPKINodeKeyPath, 0640)
	}
}

// ExportHAPKIBundle exports the public HA CA and node certificate (never private keys) for a peer node.
func ExportHAPKIBundle(peerIP string) (*HAPKIBundle, error) {
	if err := EnsureHAPKICerts("axonwall-primary", "", peerIP); err != nil {
		return nil, err
	}
	caCertBytes, err := os.ReadFile(HAPKICACertPath)
	if err != nil {
		return nil, err
	}
	nodeCertBytes, err := os.ReadFile(HAPKINodeCertPath)
	if err != nil {
		return nil, err
	}
	replPass, _ := os.ReadFile(LDAPReplPassFile)
	baseDN, _ := os.ReadFile(LDAPBaseDNFile)
	daemonSecret, _ := os.ReadFile(daemonPassFile)
	sssdSecret, _ := os.ReadFile(sssdBindPassFile)

	return &HAPKIBundle{
		CACertPEM:          string(caCertBytes),
		CAKeyPEM:           "",
		NodeCertPEM:        string(nodeCertBytes),
		NodeKeyPEM:         "",
		LDAPReplSecret:     strings.TrimSpace(string(replPass)),
		LDAPBaseDN:         strings.TrimSpace(string(baseDN)),
		LDAPDaemonSecret:   strings.TrimSpace(string(daemonSecret)),
		LDAPSSSDBindSecret: strings.TrimSpace(string(sssdSecret)),
	}, nil
}

// GenerateHAPKICSR generates or loads the local node ECDSA P-256 private key (mode 0600)
// and creates a PEM-encoded X.509 Certificate Signing Request (CSR) for HA PKI enrollment.
func GenerateHAPKICSR(extraIPs []string) ([]byte, error) {
	if err := os.MkdirAll(HAPKIDir, 0750); err != nil {
		return nil, err
	}
	var nodeKey *ecdsa.PrivateKey
	if keyBytes, err := os.ReadFile(HAPKINodeKeyPath); err == nil {
		// A-H4 (round 2): a corrupt/unparseable existing node key used
		// to be silently replaced with a fresh key, orphaning the
		// enrolled node certificate. Refuse instead.
		block, _ := pem.Decode(keyBytes)
		if block == nil {
			return nil, fmt.Errorf("existing HA node key %s is present but not valid PEM; refusing to replace it without an explicit rotation", HAPKINodeKeyPath)
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("existing HA node key %s is present but unparseable (%v); refusing to replace it without an explicit rotation", HAPKINodeKeyPath, err)
		}
		nodeKey = key
	}
	if nodeKey == nil {
		var err error
		nodeKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate HA node key: %w", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(nodeKey)
		if err != nil {
			return nil, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := writeSecretFile(HAPKINodeKeyPath, keyPEM, 0600); err != nil {
			return nil, err
		}
		if err := os.MkdirAll("/etc/axonwall/pki", 0750); err == nil {
			_ = writeSecretFile("/etc/axonwall/pki/node.key", keyPEM, 0600)
		}
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "axonwall-ha-backup"
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, rawIP := range extraIPs {
		clean := strings.Split(strings.TrimSpace(rawIP), "/")[0]
		if parsed := net.ParseIP(clean); parsed != nil {
			ips = append(ips, parsed)
		}
	}

	csrTmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization: []string{"Axonwall High Availability Cluster"},
			CommonName:   hostname,
		},
		DNSNames:    []string{hostname, "localhost", "axonwall.local"},
		IPAddresses: ips,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, nodeKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create HA CSR: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), nil
}

// SignHAPKICSR validates a peer's CSR, signs a 3-year client/server certificate with the local HA CA,
// persists the peer's leaf certificate to peer-node.crt, and returns the public certs and LDAP repl secret.
func SignHAPKICSR(csrPEM []byte, extraIPs []string) (*HAPKICSRResponse, error) {
	// Every requested extra IP becomes a SAN on both the local
	// node certificate and the signed peer certificate, so an
	// N-node enrollment converges on the full declared SAN set.
	if err := EnsureHAPKICertsForNodes("axonwall-primary", extraIPs); err != nil {
		return nil, err
	}

	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature verification failed: %w", err)
	}

	caCertBytes, err := os.ReadFile(HAPKICACertPath)
	if err != nil {
		return nil, err
	}
	caKeyBytes, err := os.ReadFile(HAPKICAKeyPath)
	if err != nil {
		return nil, err
	}
	caCertBlock, _ := pem.Decode(caCertBytes)
	caKeyBlock, _ := pem.Decode(caKeyBytes)
	if caCertBlock == nil || caKeyBlock == nil {
		return nil, fmt.Errorf("invalid CA cert or key PEM")
	}
	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return nil, err
	}
	caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return nil, err
	}

	ipMap := make(map[string]net.IP)
	var ips []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		s := ip.String()
		if _, exists := ipMap[s]; !exists {
			ipMap[s] = ip
			ips = append(ips, ip)
		}
	}
	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))
	for _, ip := range csr.IPAddresses {
		addIP(ip)
	}
	for _, rawIP := range extraIPs {
		clean := strings.Split(strings.TrimSpace(rawIP), "/")[0]
		addIP(net.ParseIP(clean))
	}

	dnsNames := csr.DNSNames
	if len(dnsNames) == 0 {
		cn := csr.Subject.CommonName
		if cn == "" {
			cn = "axonwall-ha-peer"
		}
		dnsNames = []string{cn, "localhost", "axonwall.local"}
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(3 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}

	signedDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign peer CSR: %w", err)
	}
	signedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signedDER})

	_ = os.WriteFile(HAPKIPeerCertPath, signedPEM, 0644)
	if err := os.MkdirAll("/etc/axonwall/pki", 0750); err == nil {
		_ = os.WriteFile("/etc/axonwall/pki/peer-node.crt", signedPEM, 0644)
		_ = os.WriteFile("/etc/axonwall/pki/ca.crt", caCertBytes, 0644)
	}

	primaryNodeCertBytes, err := os.ReadFile(HAPKINodeCertPath)
	if err != nil {
		return nil, err
	}
	replPass, _ := os.ReadFile(LDAPReplPassFile)
	baseDN, _ := os.ReadFile(LDAPBaseDNFile)
	daemonSecret, _ := os.ReadFile(daemonPassFile)
	sssdSecret, _ := os.ReadFile(sssdBindPassFile)

	return &HAPKICSRResponse{
		CACertPEM:          string(caCertBytes),
		SignedCertPEM:      string(signedPEM),
		PeerSignerCertPEM:  string(primaryNodeCertBytes),
		LDAPReplSecret:     strings.TrimSpace(string(replPass)),
		LDAPBaseDN:         strings.TrimSpace(string(baseDN)),
		LDAPDaemonSecret:   strings.TrimSpace(string(daemonSecret)),
		LDAPSSSDBindSecret: strings.TrimSpace(string(sssdSecret)),
	}, nil
}

// parsePEMCertificate parses the first PEM block of data as an X.509
// certificate, rejecting empty input, non-PEM input, and unparseable
// certificates.
//
// A-M34 (round 2): HA PKI imports used to write whatever PEM they were
// handed — including empty strings — to disk and report success, and
// the failure only surfaced later as TLS/syncrepl errors far from the
// cause. Every block is validated before anything is written.
func parsePEMCertificate(what, pemData string) (*x509.Certificate, error) {
	if strings.TrimSpace(pemData) == "" {
		return nil, fmt.Errorf("%s is empty", what)
	}
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("%s is not valid PEM", what)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid X.509 certificate: %w", what, err)
	}
	return cert, nil
}

// validatePEMCertKeyPair checks that certPEM parses as a certificate and
// that a non-empty keyPEM parses as the matching private key. An empty
// key is allowed (the key may already exist on disk); a present but
// invalid or mismatched key is an error.
func validatePEMCertKeyPair(whatCert, certPEM, whatKey, keyPEM string) error {
	if _, err := parsePEMCertificate(whatCert, certPEM); err != nil {
		return err
	}
	if strings.TrimSpace(keyPEM) == "" {
		return nil
	}
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("%s does not match %s: %w", whatKey, whatCert, err)
	}
	return nil
}

// InstallHAPKICSRResponse installs the CA certificate, signed local leaf certificate,
// peer signer certificate, and LDAP replication secret received from CSR enrollment.
func InstallHAPKICSRResponse(resp *HAPKICSRResponse) error {
	if resp == nil || resp.CACertPEM == "" || resp.SignedCertPEM == "" {
		return fmt.Errorf("incomplete CSR enrollment response")
	}
	// A-M34: validate every PEM block before writing anything. An
	// empty ca.crt used to feed H4: the next EnsureHAPKICertsInDir
	// saw an unparseable CA and silently minted a new one.
	if err := validatePEMCertKeyPair("CA certificate", resp.CACertPEM, "", ""); err != nil {
		return err
	}
	if err := validatePEMCertKeyPair("signed node certificate", resp.SignedCertPEM, "", ""); err != nil {
		return err
	}
	if resp.PeerSignerCertPEM != "" {
		if _, err := parsePEMCertificate("peer signer certificate", resp.PeerSignerCertPEM); err != nil {
			return err
		}
	}
	// When the local node key already exists (the normal CSR flow —
	// the CSR was generated from it), the signed certificate must
	// match it; otherwise the installed cert can never be used.
	if keyBytes, err := os.ReadFile(HAPKINodeKeyPath); err == nil {
		if _, err := tls.X509KeyPair([]byte(resp.SignedCertPEM), keyBytes); err != nil {
			return fmt.Errorf("signed node certificate does not match the local node key: %w", err)
		}
	}
	if err := os.MkdirAll(HAPKIDir, 0750); err != nil {
		return err
	}
	if err := os.WriteFile(HAPKICACertPath, []byte(resp.CACertPEM), 0644); err != nil {
		return err
	}
	// A CSR-enrolled peer does not hold the cluster CA private key; remove any
	// stale self-minted ca.key so EnsureHAPKICertsInDir treats this node as CSR-enrolled.
	_ = os.Remove(HAPKICAKeyPath)
	if err := os.WriteFile(HAPKINodeCertPath, []byte(resp.SignedCertPEM), 0644); err != nil {
		return err
	}
	if resp.PeerSignerCertPEM != "" {
		_ = os.WriteFile(HAPKIPeerCertPath, []byte(resp.PeerSignerCertPEM), 0644)
	}
	if err := os.MkdirAll("/etc/axonwall/pki", 0750); err == nil {
		_ = os.WriteFile("/etc/axonwall/pki/ca.crt", []byte(resp.CACertPEM), 0644)
		_ = os.WriteFile("/etc/axonwall/pki/node.crt", []byte(resp.SignedCertPEM), 0644)
		if resp.PeerSignerCertPEM != "" {
			_ = os.WriteFile("/etc/axonwall/pki/peer-node.crt", []byte(resp.PeerSignerCertPEM), 0644)
		}
	}
	fixHAPKIPermissions()

	// A-M34 (secondary): the LDAP secret/base-DN writes were also
	// swallowed; a failed write left replication broken while the
	// import reported success.
	if resp.LDAPReplSecret != "" {
		if err := os.MkdirAll(LDAPSecretsDir, 0700); err != nil {
			return fmt.Errorf("failed to create LDAP secrets dir: %w", err)
		}
		if err := writeSecretFile(LDAPReplPassFile, []byte(strings.TrimSpace(resp.LDAPReplSecret)), 0600); err != nil {
			return fmt.Errorf("failed to write LDAP replication secret: %w", err)
		}
	}
	if err := installAgreedDirectorySecrets(resp.LDAPDaemonSecret, resp.LDAPSSSDBindSecret); err != nil {
		return err
	}
	if resp.LDAPBaseDN != "" {
		if err := os.MkdirAll(LDAPBaseDir, 0750); err != nil {
			return fmt.Errorf("failed to create LDAP base dir: %w", err)
		}
		if err := os.WriteFile(LDAPBaseDNFile, []byte(resp.LDAPBaseDN+"\n"), 0644); err != nil {
			return fmt.Errorf("failed to write LDAP base DN: %w", err)
		}
	}
	return nil
}

// ImportHAPKIBundle installs the HA PKI bundle and LDAP replication secret received from the primary HA node.
func ImportHAPKIBundle(bundle HAPKIBundle) error {
	// A-M34: validate every PEM block (cert parses, key matches cert)
	// before writing anything — an empty or truncated bundle used to
	// be installed and reported as success.
	if err := validatePEMCertKeyPair("CA certificate", bundle.CACertPEM, "CA key", bundle.CAKeyPEM); err != nil {
		return err
	}
	if err := validatePEMCertKeyPair("node certificate", bundle.NodeCertPEM, "node key", bundle.NodeKeyPEM); err != nil {
		return err
	}
	if err := os.MkdirAll(HAPKIDir, 0750); err != nil {
		return err
	}
	if err := os.WriteFile(HAPKICACertPath, []byte(bundle.CACertPEM), 0644); err != nil {
		return err
	}
	if bundle.CAKeyPEM != "" {
		if err := writeSecretFile(HAPKICAKeyPath, []byte(bundle.CAKeyPEM), 0600); err != nil {
			return err
		}
	}
	if err := os.WriteFile(HAPKINodeCertPath, []byte(bundle.NodeCertPEM), 0644); err != nil {
		return err
	}
	if strings.TrimSpace(bundle.NodeKeyPEM) != "" {
		if err := writeSecretFile(HAPKINodeKeyPath, []byte(bundle.NodeKeyPEM), 0640); err != nil {
			return err
		}
	}
	fixHAPKIPermissions()

	// A-M34 (secondary): see InstallHAPKICSRResponse — the LDAP
	// secret/base-DN writes were swallowed too.
	if bundle.LDAPReplSecret != "" {
		if err := os.MkdirAll(LDAPSecretsDir, 0700); err != nil {
			return fmt.Errorf("failed to create LDAP secrets dir: %w", err)
		}
		if err := writeSecretFile(LDAPReplPassFile, []byte(strings.TrimSpace(bundle.LDAPReplSecret)), 0600); err != nil {
			return fmt.Errorf("failed to write LDAP replication secret: %w", err)
		}
	}
	if err := installAgreedDirectorySecrets(bundle.LDAPDaemonSecret, bundle.LDAPSSSDBindSecret); err != nil {
		return err
	}
	if bundle.LDAPBaseDN != "" {
		if err := os.MkdirAll(LDAPBaseDir, 0750); err != nil {
			return fmt.Errorf("failed to create LDAP base dir: %w", err)
		}
		if err := os.WriteFile(LDAPBaseDNFile, []byte(bundle.LDAPBaseDN+"\n"), 0644); err != nil {
			return fmt.Errorf("failed to write LDAP base DN: %w", err)
		}
	}
	return nil
}

// installAgreedDirectorySecrets persists the provider-issued
// daemon/SSSD bind credentials agreed with the HA peer (0600).
// Empty values (older peer) leave local files untouched.
func installAgreedDirectorySecrets(daemonSecret, sssdSecret string) error {
	for _, item := range []struct{ path, value, what string }{
		{daemonPassFile, daemonSecret, "daemon bind secret"},
		{sssdBindPassFile, sssdSecret, "SSSD bind secret"},
	} {
		if strings.TrimSpace(item.value) == "" {
			continue
		}
		if err := os.MkdirAll(LDAPSecretsDir, 0700); err != nil {
			return fmt.Errorf("failed to create LDAP secrets dir: %w", err)
		}
		if err := os.WriteFile(item.path, []byte(strings.TrimSpace(item.value)), 0600); err != nil {
			return fmt.Errorf("failed to write %s: %w", item.what, err)
		}
		_ = os.Chmod(item.path, 0600)
	}
	return nil
}

// LoadHAPKITLSConfig returns a mutual-TLS *tls.Config if the HA PKI certificates are present.
func LoadHAPKITLSConfig() (*tls.Config, error) {
	return LoadHAPKITLSConfigFromPaths(HAPKICACertPath, HAPKINodeCertPath, HAPKINodeKeyPath)
}

// LoadHAPKITLSConfigFromPaths is LoadHAPKITLSConfig with explicit file
// locations, so the sync transport wiring (and its tests) can build the
// config for PKI material outside the packaged paths.
func LoadHAPKITLSConfigFromPaths(caCertPath, nodeCertPath, nodeKeyPath string) (*tls.Config, error) {
	caBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(nodeCertPath, nodeKeyPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("failed to parse HA CA certificate")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// cleanSyncreplPeerIP normalizes one syncrepl peer address to a
// bare IP string, rejecting anything that is not an IP.
func cleanSyncreplPeerIP(peerIP string) (string, error) {
	rawPeer := strings.Split(strings.TrimSpace(peerIP), "/")[0]
	cleanPeerIP := rawPeer
	if h, _, err := net.SplitHostPort(rawPeer); err == nil {
		cleanPeerIP = h
	} else if strings.Count(rawPeer, ":") == 1 {
		cleanPeerIP = strings.Split(rawPeer, ":")[0]
	}
	cleanPeerIP = strings.Trim(cleanPeerIP, "[]")
	parsedPeerIP := net.ParseIP(cleanPeerIP)
	if parsedPeerIP == nil {
		return "", fmt.Errorf("invalid peer IP address for LDAP syncrepl: %s", peerIP)
	}
	return parsedPeerIP.String(), nil
}

// buildSyncreplValues renders one olcSyncrepl value per provider.
// Multi-provider replication is natively N-way in OpenLDAP: each
// node is a consumer of every other node, with a unique rid per
// provider. A single provider renders byte-identical to the
// legacy pair stanza.
func buildSyncreplValues(peerURIs []string, baseDN, replPass string) []string {
	values := make([]string, 0, len(peerURIs))
	for i, peerURI := range peerURIs {
		values = append(values, fmt.Sprintf(
			`{%d}rid=%03d provider=%s bindmethod=simple binddn="cn=replicator,%s" credentials=%s searchbase="%s" type=refreshAndPersist retry="5 5 300 +" tls_cacert=%s tls_reqcert=demand`,
			i, i+1, peerURI, baseDN, replPass, baseDN, HAPKICACertPath,
		))
	}
	return values
}

func buildSyncreplMdbLDIF(syncreplValues []string) string {
	var b strings.Builder
	b.WriteString("dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcSyncrepl\n")
	for _, v := range syncreplValues {
		fmt.Fprintf(&b, "olcSyncrepl: %s\n", v)
	}
	b.WriteString("-\nreplace: olcMultiProvider\nolcMultiProvider: TRUE\n")
	return b.String()
}

// ConfigureMultiProviderSyncrepl configures OpenLDAP cn=config with TLS certificates,
// serverID, olcMultiProvider: TRUE, and refreshAndPersist syncrepl over ldaps://<peerIP>:636.
func ConfigureMultiProviderSyncrepl(serverID int, peerIP string, baseDN string) error {
	if strings.TrimSpace(peerIP) == "" {
		return nil
	}
	return ConfigureMultiProviderSyncreplPeers(serverID, []string{peerIP}, baseDN)
}

// ConfigureMultiProviderSyncreplPeers is ConfigureMultiProviderSyncrepl
// for a declared N-node topology: one syncrepl consumer stanza per
// peer, SSSD failover across every peer URI, and PKI SANs covering
// every peer. Duplicate peers are collapsed; an invalid peer fails
// the whole setup rather than silently replicating with a subset.
func ConfigureMultiProviderSyncreplPeers(serverID int, peerIPs []string, baseDN string) error {
	var cleanPeerIPs []string
	seen := make(map[string]bool, len(peerIPs))
	for _, peerIP := range peerIPs {
		if strings.TrimSpace(peerIP) == "" {
			continue
		}
		clean, err := cleanSyncreplPeerIP(peerIP)
		if err != nil {
			return err
		}
		if !seen[clean] {
			seen[clean] = true
			cleanPeerIPs = append(cleanPeerIPs, clean)
		}
	}
	if len(cleanPeerIPs) == 0 {
		return nil
	}
	if strings.ContainsAny(baseDN, "\r\n\"'") {
		return fmt.Errorf("invalid characters in LDAP baseDN")
	}

	if err := EnsureHAPKICertsForNodes("axonwall-ha", cleanPeerIPs); err != nil {
		return fmt.Errorf("failed to ensure HA PKI certificates: %w", err)
	}

	replBytes, err := os.ReadFile(LDAPReplPassFile)
	if err != nil {
		return fmt.Errorf("missing LDAP replication password: %w", err)
	}
	replPass := strings.TrimSpace(string(replBytes))
	if strings.ContainsAny(replPass, "\r\n\"' ") {
		return fmt.Errorf("invalid characters in LDAP replication password")
	}

	// Update cn=replicator password in local DIT to match repl.pw.
	// A-M28: this step used to be the one whose error was discarded, so
	// syncrepl was configured with credentials that were never set and
	// replication silently never worked. A failed modify now fails the
	// whole setup. `replace:` fails with "No such attribute" when the
	// entry has no userPassword yet (same trap as H6), so fall back to
	// `add:` in that case.
	replHash, err := HashSSHA(replPass)
	if err != nil {
		return fmt.Errorf("failed to hash LDAP replication password: %w", err)
	}
	modifyReplPassword := func(action string) (string, error) {
		replLDIF := fmt.Sprintf("dn: cn=replicator,%s\nchangetype: modify\n%s: userPassword\nuserPassword: %s\n", baseDN, action, replHash)
		cmd, cmdErr := daemonLDAPCommand(baseDN, "ldapmodify")
		if cmdErr != nil {
			return "", cmdErr
		}
		cmd.Stdin = strings.NewReader(replLDIF)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := modifyReplPassword("replace"); err != nil {
		if strings.Contains(out, "No such attribute") {
			if out2, err2 := modifyReplPassword("add"); err2 != nil {
				return fmt.Errorf("failed to set cn=replicator password (add fallback): %s (%w)", strings.TrimSpace(out2), err2)
			}
		} else {
			return fmt.Errorf("failed to set cn=replicator password: %s (%w)", strings.TrimSpace(out), err)
		}
	}

	// Configure cn=config with TLS certificates and ServerID
	globalLDIF := fmt.Sprintf(`dn: cn=config
changetype: modify
replace: olcServerID
olcServerID: %d
-
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: %s
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: %s
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: %s
`, serverID, HAPKICACertPath, HAPKINodeCertPath, HAPKINodeKeyPath)

	cmdGlobal := configLDAPCommand("ldapmodify")
	cmdGlobal.Stdin = strings.NewReader(globalLDIF)
	if out, err := cmdGlobal.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to configure slapd TLS/ServerID: %s (%w)", string(out), err)
	}

	// Configure olcDatabase={1}mdb with olcSyncrepl and olcMultiProvider: TRUE
	peerURIs := make([]string, 0, len(cleanPeerIPs))
	for _, cleanPeerIP := range cleanPeerIPs {
		peerURIs = append(peerURIs, fmt.Sprintf("ldaps://%s", net.JoinHostPort(cleanPeerIP, "636")))
	}
	mdbLDIF := buildSyncreplMdbLDIF(buildSyncreplValues(peerURIs, baseDN, replPass))

	cmdMdb := configLDAPCommand("ldapmodify")
	cmdMdb.Stdin = strings.NewReader(mdbLDIF)
	if out, err := cmdMdb.CombinedOutput(); err != nil {
		// Fallback for older OpenLDAP schemas using olcMirrorMode instead of olcMultiProvider
		mdbFallback := strings.ReplaceAll(mdbLDIF, "olcMultiProvider", "olcMirrorMode")
		cmdFallback := configLDAPCommand("ldapmodify")
		cmdFallback.Stdin = strings.NewReader(mdbFallback)
		if out2, err2 := cmdFallback.CombinedOutput(); err2 != nil {
			return fmt.Errorf("failed to configure slapd syncrepl: %s / %s (%w)", string(out), string(out2), err)
		}
	}

	// Also update SSSD failover URI. R4-A-M2: the error is no longer
	// discarded — a refused insecure config must be loud, not silent.
	if err := EnsureSSSDConfiguredWithPeer(baseDN, strings.Join(peerURIs, ", ")); err != nil {
		log.Printf("[HA] Warning: SSSD peer failover config not updated: %v", err)
	}
	return nil
}

// --- HA payload signing (audit D-04 Phase 2) ---
//
// The sync master signs the SHA-256 digest of the /db and /state payloads
// with the HA node key and sends the signature in the
// X-Axonwall-Payload-Signature header; the poller verifies it against the
// HA node certificate before applying anything. Both pair members hold the
// same node keypair (it is part of the enrollment bundle), so a valid
// signature proves "produced by a holder of the pair's node key" -- a
// network attacker who has only the shared sync token cannot forge state
// the peer will accept. Signatures are ECDSA P-256 over the raw 32-byte
// digest, ASN.1-encoded and base64'd for the header.

// signPayloadDigest signs a 32-byte SHA-256 digest with key.
func signPayloadDigest(key *ecdsa.PrivateKey, digest []byte) (string, error) {
	if key == nil {
		return "", fmt.Errorf("no HA node key")
	}
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// verifyPayloadSignatureWithCert verifies a signature produced by
// signPayloadDigest against the public key in cert.
func verifyPayloadSignatureWithCert(cert *x509.Certificate, digest []byte, sigB64 string) bool {
	if cert == nil {
		return false
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return ecdsa.VerifyASN1(pub, digest, sig)
}

func loadHANodeKey() (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(HAPKINodeKeyPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("HA node key is not PEM")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func loadHANodeCert() (*x509.Certificate, error) {
	data, err := os.ReadFile(HAPKINodeCertPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("HA node certificate is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// signPayloadDigestFromPKI signs with the packaged HA node key. It fails
// when the pair has not enrolled (no PKI material), in which case callers
// serve the payload unsigned and the receiver's policy decides.
// The signature is the v1 freshness-bound format (see
// signPayloadDigestVersioned): digest||timestamp||version, so a captured
// signed payload cannot be replayed after the freshness window.
func signPayloadDigestFromPKI(digest []byte) (string, error) {
	return signPayloadDigestVersionedFromPKI(digest, "")
}

// --- HA payload signing, freshness + version binding (audit 2026-12-14 M-01) ---
//
// Pre-M-01 signatures covered only the payload SHA-256 digest, so a
// captured signed state/DB/plugin payload could be replayed to a backup
// node indefinitely and would still verify. Signatures now bind the
// digest to the signing time and a payload version (the appliance
// stateVersion for /state, "" for /db and /plugins) and are rejected
// outside a freshness window. Wire format:
//
//	v1.<unix-timestamp>.<base64(ECDSA-ASN.1 over SHA-256(digest || 0x00 || timestamp || 0x00 || version))>
//
// Bare base64 signatures from pre-M-01 peers are still accepted
// (transitional, loudly logged) so a mixed-version pair keeps syncing
// until both sides are upgraded.

// haPayloadSignatureMaxAge is the freshness window for v1 payload
// signatures. Package variable so tests can shorten it; operators may
// override it with AXONWALL_HA_PAYLOAD_SIGNATURE_MAX_AGE_SECONDS.
var haPayloadSignatureMaxAge = 15 * time.Minute

func payloadSignatureMaxAge() time.Duration {
	if v := strings.TrimSpace(os.Getenv("AXONWALL_HA_PAYLOAD_SIGNATURE_MAX_AGE_SECONDS")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return haPayloadSignatureMaxAge
}

// signedPayloadMaterial binds a payload digest to its signing time and
// payload version: SHA-256(digest || 0x00 || decimal-timestamp || 0x00 || version).
func signedPayloadMaterial(digest []byte, timestamp int64, version string) []byte {
	material := make([]byte, 0, len(digest)+len(version)+24)
	material = append(material, digest...)
	material = append(material, 0)
	material = append(material, []byte(strconv.FormatInt(timestamp, 10))...)
	material = append(material, 0)
	material = append(material, []byte(version)...)
	sum := sha256.Sum256(material)
	return sum[:]
}

// signPayloadDigestVersioned signs digest||timestamp||version with key
// and returns the v1 wire format.
func signPayloadDigestVersioned(key *ecdsa.PrivateKey, digest []byte, version string) (string, error) {
	if key == nil {
		return "", fmt.Errorf("no HA node key")
	}
	ts := time.Now().Unix()
	sig, err := ecdsa.SignASN1(rand.Reader, key, signedPayloadMaterial(digest, ts, version))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("v1.%d.%s", ts, base64.StdEncoding.EncodeToString(sig)), nil
}

// signPayloadDigestVersionedFromPKI signs with the packaged HA node key.
func signPayloadDigestVersionedFromPKI(digest []byte, version string) (string, error) {
	key, err := loadHANodeKey()
	if err != nil {
		return "", err
	}
	return signPayloadDigestVersioned(key, digest, version)
}

// verifySignedMaterialAgainstPeerCerts verifies an ECDSA signature over
// material against the peer's enrolled HA node certificate (or the local
// HA node certificate if peer-node.crt is absent).
func verifySignedMaterialAgainstPeerCerts(material, sig []byte) bool {
	for _, p := range []string{HAPKIPeerCertPath, "/etc/axonwall/pki/peer-node.crt"} {
		if data, err := os.ReadFile(p); err == nil {
			if block, _ := pem.Decode(data); block != nil {
				if peerCert, err := x509.ParseCertificate(block.Bytes); err == nil {
					if verifyPayloadSignatureMaterialWithCert(peerCert, material, sig) {
						return true
					}
				}
			}
		}
	}
	cert, err := loadHANodeCert()
	if err != nil {
		return false
	}
	return verifyPayloadSignatureMaterialWithCert(cert, material, sig)
}

// verifyPayloadSignatureMaterialWithCert verifies an ECDSA signature
// produced over material against the public key in cert.
func verifyPayloadSignatureMaterialWithCert(cert *x509.Certificate, material, sig []byte) bool {
	if cert == nil {
		return false
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	return ecdsa.VerifyASN1(pub, material, sig)
}

// verifyPayloadSignatureVersionedFromPKI verifies a v1 (freshness-bound)
// or legacy bare-base64 signature. version must be the version the
// receiver independently expects for this payload (e.g. the peer
// stateVersion from X-Axonwall-State-Version); it is never taken from
// the signature itself.
func verifyPayloadSignatureVersionedFromPKI(digest []byte, sigB64 string, version string) bool {
	if strings.HasPrefix(sigB64, "v1.") {
		parts := strings.SplitN(sigB64, ".", 3)
		if len(parts) != 3 {
			return false
		}
		ts, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return false
		}
		now := time.Now().Unix()
		maxAge := int64(payloadSignatureMaxAge().Seconds())
		if ts < now-maxAge || ts > now+300 {
			log.Printf("[HA] SECURITY: rejecting HA sync payload signature: timestamp %d outside freshness window (max age %ds, now %d) — possible replay", ts, maxAge, now)
			return false
		}
		sig, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil {
			return false
		}
		return verifySignedMaterialAgainstPeerCerts(signedPayloadMaterial(digest, ts, version), sig)
	}
	// Legacy bare-base64 signature from a pre-M-01 peer: no timestamp,
	// no version binding — replayable. Accepted only during the
	// rollout, and loudly, so the peer upgrade is visible. Verified
	// through the haVerifyPayloadSignature seam (the legacy verifier
	// above) so the existing test seams keep working.
	log.Printf("[HA] SECURITY: peer sent a legacy pre-M-01 HA sync payload signature with no timestamp/version binding; accepting for backward compatibility — upgrade the peer so signatures are freshness-checked")
	return haVerifyPayloadSignature(digest, sigB64)
}

// verifyPayloadSignatureFromPKI verifies a legacy bare-base64 signature
// against the peer's enrolled HA node certificate (or the local HA node
// certificate if peer-node.crt is absent). Any error (no PKI, unparsable
// signature) is a failed verification. This is the legacy verifier kept
// as the haVerifyPayloadSignature test seam; v1 signatures are handled
// by verifyPayloadSignatureVersionedFromPKI.
func verifyPayloadSignatureFromPKI(digest []byte, sigB64 string) bool {
	for _, p := range []string{HAPKIPeerCertPath, "/etc/axonwall/pki/peer-node.crt"} {
		if data, err := os.ReadFile(p); err == nil {
			if block, _ := pem.Decode(data); block != nil {
				if peerCert, err := x509.ParseCertificate(block.Bytes); err == nil {
					if verifyPayloadSignatureWithCert(peerCert, digest, sigB64) {
						return true
					}
				}
			}
		}
	}
	cert, err := loadHANodeCert()
	if err != nil {
		return false
	}
	return verifyPayloadSignatureWithCert(cert, digest, sigB64)
}

// payloadSigningAvailable reports whether this node can sign sync
// payloads, i.e. the HA node private key is present and parseable
// (audit D-04 Phase 4b). It mirrors exactly the condition under which
// signPayloadDigestFromPKI succeeds, so the capability a master
// advertises in its sync status is the behavior peers will observe.
func payloadSigningAvailable() bool {
	_, err := loadHANodeKey()
	return err == nil
}

// Test seams: the sync handlers and poller call these variables so tests
// can substitute PKI material from a temporary directory.
var (
	haSignPayloadDigest               = signPayloadDigestFromPKI
	haVerifyPayloadSignature          = verifyPayloadSignatureFromPKI
	haSignPayloadDigestVersioned      = signPayloadDigestVersionedFromPKI
	haVerifyPayloadSignatureVersioned = verifyPayloadSignatureVersionedFromPKI
	haPayloadSigningAvailable         = payloadSigningAvailable
)

// certFingerprintSHA256 renders a certificate's SHA-256 fingerprint in
// the colon-separated uppercase hex form operators are used to comparing
// out-of-band (audit D-04 Phase 3).
func certFingerprintSHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func loadHACACert() (*x509.Certificate, error) {
	data, err := os.ReadFile(HAPKICACertPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("HA CA certificate is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}
