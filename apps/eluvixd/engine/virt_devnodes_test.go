package engine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEnsureHostedEdgeDevNodesInitrd(t *testing.T) {
	dir := t.TempDir()
	cpioPath := filepath.Join(dir, "devnodes.cpio")

	args := []string{
		"-kernel", "/usr/lib/eluvixos/edge/slot-A/axonwall-edge-sku-vm-virtio.efi",
		"-fw_cfg", "name=opt/org.axonwall/user-data,file=/run/eluvixos/edge/user-data",
	}
	updated := ensureHostedEdgeDevNodesInitrd(args, cpioPath, nil)
	if len(updated) != len(args)+2 || updated[len(updated)-2] != "-initrd" || updated[len(updated)-1] != cpioPath {
		t.Fatalf("expected -initrd %s appended, got %v", cpioPath, updated)
	}

	blob, err := os.ReadFile(cpioPath)
	if err != nil {
		t.Fatalf("failed reading devnodes.cpio: %v", err)
	}
	for _, needle := range []string{"070701", "dev/console", "dev/null", "TRAILER!!!"} {
		if !bytes.Contains(blob, []byte(needle)) {
			t.Errorf("expected %q in devnodes.cpio", needle)
		}
	}

	// Non-edge kernel should not be modified
	otherArgs := []string{"-kernel", "/boot/vmlinuz"}
	if got := ensureHostedEdgeDevNodesInitrd(otherArgs, cpioPath, nil); !slices.Equal(got, otherArgs) {
		t.Fatalf("expected non-edge kernel args unchanged, got %v", got)
	}
}

func TestDelegatedBridgeMemberMacHelpers(t *testing.T) {
	args := []string{
		"-netdev", "tap,id=net0,ifname=tap-edge-wan,script=no,downscript=no,vhost=on",
		"-device", "virtio-net-pci,netdev=net0,mac=60:BE:B4:08:9C:34,id=nic0,addr=0x3",
	}
	if got := extractMacForTapFromArgs(args, "tap-edge-wan"); got != "60:be:b4:08:9c:34" {
		t.Fatalf("expected 60:be:b4:08:9c:34, got %q", got)
	}
	alt, ok := alternateLocallyAdministeredMac("60:be:b4:08:9c:34")
	if !ok || alt != "62:be:b4:08:9c:34" {
		t.Fatalf("expected 62:be:b4:08:9c:34, got %q (ok=%v)", alt, ok)
	}
	alt2, ok2 := alternateLocallyAdministeredMac("52:54:00:2d:05:2a")
	if !ok2 || alt2 == "52:54:00:2d:05:2a" || alt2 != "50:54:00:2d:05:2a" {
		t.Fatalf("expected 50:54:00:2d:05:2a, got %q (ok=%v)", alt2, ok2)
	}
}

func TestInjectHostedEdgeClientMtlsCert(t *testing.T) {
	dir := t.TempDir()
	origCaCert := hostedEdgeCaCertPath
	origCaKey := hostedEdgeCaKeyPath
	origClientDir := hostedEdgeClientCertDir
	defer func() {
		hostedEdgeCaCertPath = origCaCert
		hostedEdgeCaKeyPath = origCaKey
		hostedEdgeClientCertDir = origClientDir
	}()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caDerKey, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		t.Fatal(err)
	}

	caCertFile := filepath.Join(dir, "ca.crt")
	caKeyFile := filepath.Join(dir, "ca.key")
	clientDir := filepath.Join(dir, "edge")
	_ = os.WriteFile(caCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}), 0644)
	_ = os.WriteFile(caKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caDerKey}), 0600)

	hostedEdgeCaCertPath = caCertFile
	hostedEdgeCaKeyPath = caKeyFile
	hostedEdgeClientCertDir = clientDir

	userData := "#cloud-config\nhostname: edge-ichabod\naxonwall:\n  hub: wss://10.11.5.2:2966/ws/satellite\n  id: edge-ichabod\n  token: ztp_test\n"
	out := injectHostedEdgeClientMtlsCert(userData)
	if !strings.Contains(out, "  client_cert: |\n    -----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected injected client_cert block, got:\n%s", out)
	}
	if !strings.Contains(out, "  client_key: |\n    -----BEGIN PRIVATE KEY-----") {
		t.Fatalf("expected injected client_key block, got:\n%s", out)
	}

	certBytes, err := os.ReadFile(filepath.Join(clientDir, "client.crt"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(certBytes)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caParsed, _ := x509.ParseCertificate(caDer)
	pool := x509.NewCertPool()
	pool.AddCert(caParsed)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client cert did not verify against CA: %v", err)
	}
	if !slices.Contains(leaf.DNSNames, "edge-ichabod") {
		t.Fatalf("expected DNSNames to contain edge-ichabod, got %v", leaf.DNSNames)
	}
}
