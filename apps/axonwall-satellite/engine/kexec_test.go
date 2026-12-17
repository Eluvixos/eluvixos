//go:build linux

package engine

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func testRSAKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	pubPath := filepath.Join(t.TempDir(), "release-signing.pub")
	if err := os.WriteFile(pubPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	return priv, pubPath
}

func TestBuildEdgeKexecCmdline(t *testing.T) {
	running := "quiet lsm=lockdown,yama,integrity,bpf axonwall.sku=sku-vm-virtio"
	got, err := BuildEdgeKexecCmdline(running, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != running {
		t.Fatalf("got %q want %q", got, running)
	}

	if _, err := BuildEdgeKexecCmdline(running, "quiet\naxonwall.insecure_bootstrap=1"); err == nil {
		t.Fatal("expected control character error")
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet axonwall.insecure_bootstrap=1"); err == nil {
		t.Fatal("expected insecure_bootstrap override rejection")
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet lockdown=none"); err == nil {
		t.Fatal("expected lockdown=none override rejection")
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet lockdown=integrity"); err == nil {
		t.Fatal("expected lockdown=integrity override rejection when running lacks integrity/none")
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet lsm=yama,bpf"); err == nil {
		t.Fatal("expected lsm=yama,bpf override rejection without lockdown")
	}
	if _, err := BuildEdgeKexecCmdline("quiet axonwall.sku=sku-vm-virtio", "quiet lsm=yama,bpf"); err == nil {
		t.Fatal("expected lsm=yama,bpf override rejection when running did not omit lockdown")
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet axonwall.imds=1"); err == nil {
		t.Fatal("expected axonwall.imds=1 override rejection")
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet axonwall.imds=true"); err == nil {
		t.Fatal("expected axonwall.imds=true override rejection")
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet axonwall.imds=yes"); err == nil {
		t.Fatal("expected axonwall.imds=yes override rejection")
	}
	if _, err := BuildEdgeKexecCmdline("quiet lsm=lockdown,yama lockdown=confidentiality", "quiet lockdown=integrity"); err == nil {
		t.Fatal("expected downgrade from lockdown=confidentiality to lockdown=integrity to be rejected")
	}
	if _, err := BuildEdgeKexecCmdline("quiet lsm=lockdown,yama lockdown=integrity", "quiet lockdown=integrity"); err != nil {
		t.Fatalf("unexpected error preserving lockdown=integrity: %v", err)
	}
	if _, err := BuildEdgeKexecCmdline("quiet axonwall.imds=1", "quiet axonwall.imds=1"); err != nil {
		t.Fatalf("unexpected error preserving axonwall.imds=1: %v", err)
	}
	if _, err := BuildEdgeKexecCmdline(running, "quiet lsm=lockdown,yama,bpf"); err != nil {
		t.Fatalf("unexpected error preserving lockdown in lsm=: %v", err)
	}
	okOverride, err := BuildEdgeKexecCmdline(running, "quiet axonwall.slot=B")
	if err != nil {
		t.Fatalf("unexpected error for valid override: %v", err)
	}
	if okOverride != "quiet axonwall.slot=B" {
		t.Fatalf("got %q", okOverride)
	}
}

func TestKexecEngineStageValidationAndSigning(t *testing.T) {
	payload := []byte("fake-signed-efi-uki-image-payload")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	priv, pubPath := testRSAKeyPair(t)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign digest: %v", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	cmdlineFile := filepath.Join(t.TempDir(), "cmdline")
	if err := os.WriteFile(cmdlineFile, []byte("quiet axonwall.sku=sku-vm-virtio\n"), 0o600); err != nil {
		t.Fatalf("write cmdline: %v", err)
	}

	var calls []string
	var seenCmdline string
	var seenAccMode int
	makeEngine := func(usePubKey bool) *KexecEngine {
		ke := NewKexecEngine(nil)
		ke.httpClient = srv.Client()
		ke.procCmdlinePath = cmdlineFile
		ke.tmpDir = t.TempDir()
		if usePubKey {
			ke.releasePubKeyPath = pubPath
		} else {
			ke.releasePubKeyPath = filepath.Join(t.TempDir(), "missing.pub")
		}
		ke.kexecFileLoad = func(kernelFd, initrdFd int, cmdline string, flags uintptr) error {
			switch flags {
			case kexecFileNoInitramfs:
				calls = append(calls, "load")
				seenCmdline = cmdline
				fl, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(kernelFd), syscall.F_GETFL, 0)
				if errno != 0 {
					return errno
				}
				seenAccMode = int(fl & syscall.O_ACCMODE)
			case kexecFileUnload:
				calls = append(calls, "unload")
			default:
				calls = append(calls, "other")
			}
			return nil
		}
		return ke
	}

	// Non-HTTPS rejected
	ke := makeEngine(false)
	if _, err := ke.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL: "http://example.com/uki.efi",
		Sha256:   hexSum,
	}); err == nil {
		t.Fatal("expected http:// rejection")
	}

	// Credentialed URL rejected
	if _, err := ke.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL: "https://user:pass@example.com/uki.efi",
		Sha256:   hexSum,
	}); err == nil {
		t.Fatal("expected userinfo rejection")
	}

	// Invalid SHA-256 rejected
	if _, err := ke.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL: srv.URL + "/uki.efi",
		Sha256:   "not-a-sha",
	}); err == nil {
		t.Fatal("expected invalid sha256 rejection")
	}

	// Oversized payload rejected
	keMax := makeEngine(false)
	keMax.maxImageBytes = 8
	if _, err := keMax.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL: srv.URL + "/uki.efi",
		Sha256:   hexSum,
	}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected size limit error, got %v", err)
	}

	// SHA mismatch rejected
	badSha := strings.Repeat("0", 64)
	if _, err := ke.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL: srv.URL + "/uki.efi",
		Sha256:   badSha,
	}); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch, got %v", err)
	}

	// Missing signature rejected when pubkey is pinned
	keSigned := makeEngine(true)
	if _, err := keSigned.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL: srv.URL + "/uki.efi",
		Sha256:   hexSum,
	}); err == nil || !strings.Contains(err.Error(), "signatureBase64 is required") {
		t.Fatalf("expected missing signature rejection, got %v", err)
	}

	// Hunt S4-8: missing trust anchor + no signature must fail closed,
	// not fall back to hub-supplied URL+sha256 only.
	keNoAnchor := makeEngine(false)
	if _, err := keNoAnchor.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL: srv.URL + "/uki.efi",
		Sha256:   hexSum,
	}); err == nil || !strings.Contains(err.Error(), "refusing unsigned kexec update") {
		t.Fatalf("expected missing-anchor rejection, got %v", err)
	}

	// Bad RSA signature rejected
	if _, err := keSigned.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL:        srv.URL + "/uki.efi",
		Sha256:          hexSum,
		SignatureBase64: base64.StdEncoding.EncodeToString([]byte("bad-sig")),
	}); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("expected bad signature rejection, got %v", err)
	}

	// Valid RSA signature + DryRun -> load then unload, preserving running cmdline
	calls = nil
	gotCmdline, err := keSigned.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL:        srv.URL + "/uki.efi",
		Sha256:          hexSum,
		SignatureBase64: sigB64,
		DryRun:          true,
	})
	if err != nil {
		t.Fatalf("dry-run stage failed: %v", err)
	}
	if len(calls) != 2 || calls[0] != "load" || calls[1] != "unload" {
		t.Fatalf("expected [load unload], got %v", calls)
	}
	if gotCmdline != "quiet axonwall.sku=sku-vm-virtio" || seenCmdline != gotCmdline {
		t.Fatalf("unexpected cmdline got=%q seen=%q", gotCmdline, seenCmdline)
	}
	if seenAccMode != syscall.O_RDONLY {
		t.Fatalf("expected kexecFileLoad kernelFd to be opened O_RDONLY (%d), got access mode %d", syscall.O_RDONLY, seenAccMode)
	}

	// Whitespace-only Cmdline override with missing procCmdlinePath must fail
	keMissingProc := makeEngine(true)
	keMissingProc.procCmdlinePath = filepath.Join(t.TempDir(), "missing-cmdline")
	if _, err := keMissingProc.StageUpdate(context.Background(), KexecUpdatePayload{
		ImageURL:        srv.URL + "/uki.efi",
		Sha256:          hexSum,
		SignatureBase64: sigB64,
		Cmdline:         "   \t  ",
	}); err == nil {
		t.Fatal("expected error for whitespace-only Cmdline when procCmdlinePath is unreadable")
	}
}

func TestKexecExecuteOrder(t *testing.T) {
	ke := NewKexecEngine(nil)
	var seq []string
	ke.petWatchdog = func() bool {
		seq = append(seq, "pet")
		return true
	}
	ke.syncFS = func() {
		seq = append(seq, "sync")
	}
	ke.rebootKexec = func() error {
		seq = append(seq, "reboot")
		return nil
	}
	if err := ke.ExecuteKexec(); err != nil {
		t.Fatalf("ExecuteKexec failed: %v", err)
	}
	if strings.Join(seq, "->") != "pet->sync->reboot" {
		t.Fatalf("got execution order %v", seq)
	}
}
