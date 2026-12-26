package engine

// Round-5 bug-hunt (2026-11-27) slice-A regression tests. Each test
// re-adds, permanently, the hunt's repro for one slice-A finding
// (the hunt's repro tests were temp files and were deleted).

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeSystemctl installs a stub `systemctl` on PATH that logs every
// invocation and tracks one unit's active state in a file. It returns
// the bin dir (to prepend to PATH), the log path, and the state path
// (present = unit active). enable --now activates, disable --now
// deactivates, is-active exits 0 iff the state file exists.
func fakeSystemctl(t *testing.T) (binDir, logPath, statePath string) {
	t.Helper()
	binDir = t.TempDir()
	logPath = filepath.Join(t.TempDir(), "systemctl.log")
	statePath = filepath.Join(t.TempDir(), "k3s.active")
	script := fmt.Sprintf(`#!/bin/sh
echo "$@" >> %q
state=%q
case "$*" in
*is-active*) if [ -f "$state" ]; then exit 0; else exit 3; fi ;;
*enable\ --now*) touch "$state"; exit 0 ;;
*disable\ --now*) rm -f "$state"; exit 0 ;;
*) exit 0 ;;
esac
`, logPath, statePath)
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(script), 0755); err != nil {
		t.Fatalf("write fake systemctl: %v", err)
	}
	return binDir, logPath, statePath
}

// armorPGPTestKey renders raw OpenPGP packet bytes as an armored
// public-key block (with CRC24), the form packages.ntop.org serves.
func armorPGPTestKey(t *testing.T, raw []byte) string {
	t.Helper()
	crc := uint32(0xB704CE)
	for _, b := range raw {
		crc ^= uint32(b) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	crc &= 0xFFFFFF
	b64 := base64.StdEncoding.EncodeToString(raw)
	var sb strings.Builder
	sb.WriteString("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n")
	for i := 0; i < len(b64); i += 64 {
		end := i + 64
		if end > len(b64) {
			end = len(b64)
		}
		sb.WriteString(b64[i:end] + "\n")
	}
	crcBytes := []byte{byte(crc >> 16), byte(crc >> 8), byte(crc)}
	sb.WriteString("=" + base64.StdEncoding.EncodeToString(crcBytes) + "\n")
	sb.WriteString("-----END PGP PUBLIC KEY BLOCK-----\n")
	return sb.String()
}

// ---------------------------------------------------------------- R5-A-H1

func TestR5AH1_OfflineCacheWithoutManifestFailsClosed(t *testing.T) {
	t.Run("manifestless debian cache with archives errors", func(t *testing.T) {
		cacheRoot := t.TempDir()
		debDir := filepath.Join(cacheRoot, "debian")
		if err := os.MkdirAll(debDir, 0755); err != nil {
			t.Fatal(err)
		}
		// The hunt repro: a fake .deb with no manifest.json.
		if err := os.WriteFile(filepath.Join(debDir, "suricata_1.0_amd64.deb"), []byte("fake-deb-bytes"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := verifyAndCollectOfflinePackages(cacheRoot, "debian", []string{"suricata"}); err == nil {
			t.Fatalf("manifest-less cache must fail closed, got ok=%v err=nil (old code returned ok=true and installed the unverified archive)", ok)
		}
	})

	t.Run("manifestless alpine cache with archives errors", func(t *testing.T) {
		cacheRoot := t.TempDir()
		apkDir := filepath.Join(cacheRoot, "alpine")
		if err := os.MkdirAll(apkDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(apkDir, "suricata-7.0.0-r0.apk"), []byte("fake-apk-bytes"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := verifyAndCollectOfflinePackages(cacheRoot, "alpine", []string{"suricata"}); err == nil {
			t.Fatal("manifest-less alpine cache must fail closed, got err=nil")
		}
	})

	t.Run("empty cache dir still falls through to online install", func(t *testing.T) {
		cacheRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(cacheRoot, "debian"), 0755); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := verifyAndCollectOfflinePackages(cacheRoot, "debian", []string{"suricata"}); err != nil || ok {
			t.Fatalf("empty cache must return ok=false err=nil, got ok=%v err=%v", ok, err)
		}
	})
}

// ---------------------------------------------------------------- R5-A-M2

func TestR5AM2_UninstallHarvesterStopsCollection(t *testing.T) {
	thm := NewThreatHarvesterManager(nil, nil, nil, nil)
	// Simulate a running harvester without attaching eBPF
	// (SetEnabled(true) would try to attach hooks in the sandbox).
	thm.mu.Lock()
	thm.cfg.Enabled = true
	thm.mu.Unlock()

	pm := newBundledTestPM(t)
	pm.SetThreatHarvesterManager(thm)
	// The harvester def lists OS packages; override it with none so
	// the uninstall does not shell out to apt-get in the test.
	overridePluginDefsForTest(t, PluginDefinition{ID: "ebpf-threat-harvester"})
	pm.mu.Lock()
	pm.installedMap["ebpf-threat-harvester"] = time.Now().UTC().Format(time.RFC3339)
	pm.mu.Unlock()

	resp := pm.UninstallPlugin("ebpf-threat-harvester")
	if !resp.Success {
		t.Fatalf("UninstallPlugin(ebpf-threat-harvester) failed: %+v", resp)
	}
	if thm.SnapshotStatus().Config.Enabled {
		t.Fatal("uninstalling ebpf-threat-harvester must stop collection (setHarvesterEnabled(false)), but the harvester is still enabled")
	}
}

// ---------------------------------------------------------------- R5-A-M3

func TestR5AM3_ResolversRefuseTamperedStagedBinaries(t *testing.T) {
	t.Setenv("PATH", shOnlyPATH(t))
	pm := newBundledTestPM(t)
	pluginDir := stageCoreK3sTree(t, pm)
	restore := SetK3sPathsForTest(t.TempDir(), t.TempDir(), filepath.Dir(pluginDir), t.TempDir())
	defer restore()

	if p, err := resolveK3sBinary(); err != nil || p != filepath.Join(pluginDir, "bin", "k3s") {
		t.Fatalf("healthy staged k3s must resolve, got %q err=%v", p, err)
	}

	// Tamper the staged bytes: the resolver must refuse the copy.
	k3sPath := filepath.Join(pluginDir, "bin", "k3s")
	if err := os.WriteFile(k3sPath, []byte("tampered-k3s-bytes"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveK3sBinary(); err == nil {
		t.Fatal("tampered staged k3s binary must be refused, got nil error")
	}

	// Restore the bytes but drop bundled.json: a missing record is
	// also a refusal, not a silent pass.
	stagePluginFile(t, pm, "core-k3s", "bin/k3s", "#!/bin/sh\necho fake-k3s \"$@\"\n", 0755)
	if err := os.Remove(filepath.Join(pluginDir, "bundled.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveK3sBinary(); err == nil {
		t.Fatal("staged k3s with no bundled.json record must be refused, got nil error")
	}
}

func TestR5AM3_KubectlSymlinkVerifiedAgainstRecord(t *testing.T) {
	t.Setenv("PATH", shOnlyPATH(t))
	pm := newBundledTestPM(t)
	pluginDir := stageCoreK3sTree(t, pm)
	restore := SetK3sPathsForTest(t.TempDir(), t.TempDir(), filepath.Dir(pluginDir), t.TempDir())
	defer restore()

	if err := pm.ensureCoreK3sBinSymlinks(); err != nil {
		t.Fatalf("ensureCoreK3sBinSymlinks: %v", err)
	}
	if err := pm.recordGeneratedBundledFiles("core-k3s", []string{"bin/kubectl", "bin/crictl", "bin/ctr"}); err != nil {
		t.Fatalf("recordGeneratedBundledFiles: %v", err)
	}
	kubectlPath := filepath.Join(pluginDir, "bin", "kubectl")
	if p, err := resolveCoreK3sKubectl(); err != nil || p != kubectlPath {
		t.Fatalf("healthy staged kubectl must resolve, got %q err=%v", p, err)
	}

	// Repoint the symlink at a different binary: the recorded link
	// target no longer matches, so the resolver must refuse it.
	if err := os.Remove(kubectlPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("k9s", kubectlPath); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCoreK3sKubectl(); err == nil {
		t.Fatal("repointed kubectl symlink must be refused, got nil error")
	}
}

func TestR5AM3_RosenpassResolverRefusesTamperedBinary(t *testing.T) {
	t.Setenv("PATH", shOnlyPATH(t))
	stateDir := t.TempDir()
	t.Setenv("AXONWALL_STATE_DIR", stateDir)

	const rpContent = "fake-rosenpass-binary"
	sum := sha256HexBytes([]byte(rpContent))
	rpDir := filepath.Join(stateDir, "rosenpass")
	if err := os.MkdirAll(filepath.Join(rpDir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rpDir, "bin", "rosenpass"), []byte(rpContent), 0755); err != nil {
		t.Fatal(err)
	}
	overridePluginDefsForTest(t, PluginDefinition{
		ID:       "rosenpass",
		Binaries: []PluginBundledBinary{{Kind: "binary", Name: "rosenpass", SHA256: sum, URL: "https://example.invalid/rp"}},
	})
	rec := bundledBinariesFile{
		PluginID: "rosenpass",
		Sources:  map[string]string{"rosenpass": sum},
		Files:    []bundledBinaryRecord{{Path: "bin/rosenpass", SHA256: sum, Entry: "rosenpass", Kind: "binary"}},
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rpDir, "bundled.json"), recBytes, 0644); err != nil {
		t.Fatal(err)
	}

	if p := resolveRosenpassBinary(); p != filepath.Join(rpDir, "bin", "rosenpass") {
		t.Fatalf("healthy staged rosenpass must resolve, got %q", p)
	}
	if err := os.WriteFile(filepath.Join(rpDir, "bin", "rosenpass"), []byte("tampered-rosenpass"), 0755); err != nil {
		t.Fatal(err)
	}
	if p := resolveRosenpassBinary(); p != "" {
		t.Fatalf("tampered staged rosenpass must be refused (\"\"), got %q", p)
	}
}

// ---------------------------------------------------------------- R5-A-M4

func TestR5AM4_VOWDoesNotOwnK3sService(t *testing.T) {
	def, ok := findExtensionPluginDefinition("vigilant-octo-waffle")
	if !ok {
		t.Fatal("vigilant-octo-waffle definition not found")
	}
	for _, unit := range def.SystemdUnits {
		if unit == "k3s.service" {
			t.Fatal("vigilant-octo-waffle must not list k3s.service: disabling VOW must never stop the cluster")
		}
	}
	coreDef, ok := findPluginDefinition("core-k3s")
	if !ok {
		t.Fatal("core-k3s definition not found")
	}
	found := false
	for _, unit := range coreDef.SystemdUnits {
		if unit == "k3s.service" {
			found = true
		}
	}
	if !found {
		t.Fatal("core-k3s must still own k3s.service")
	}
}

func TestR5AM4_CoreK3sDisableStopsUnit(t *testing.T) {
	binDir, logPath, statePath := fakeSystemctl(t)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Simulate a running k3s.
	if err := os.WriteFile(statePath, []byte("active\n"), 0644); err != nil {
		t.Fatal(err)
	}
	pm := newBundledTestPM(t)
	resp := pm.DisablePlugin("core-k3s")
	if !resp.Success {
		t.Fatalf("DisablePlugin(core-k3s) failed: %+v", resp)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), "disable --now k3s.service") {
		t.Fatalf("disable must actually stop k3s.service via systemctl, log was:\n%s", logBytes)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("k3s.service must be inactive after DisablePlugin(core-k3s)")
	}
	pm.mu.RLock()
	disabled := pm.disabledMap["core-k3s"]
	pm.mu.RUnlock()
	if !disabled {
		t.Fatal("core-k3s must be recorded disabled after disable")
	}
}

func TestR5AM4_EnableDisablePluginUnitsUseSystemctl(t *testing.T) {
	binDir, logPath, statePath := fakeSystemctl(t)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	pm := newBundledTestPM(t)
	pluginDir := stageCoreK3sTree(t, pm)
	if err := pm.ensureCoreK3sBinSymlinks(); err != nil {
		t.Fatalf("ensureCoreK3sBinSymlinks: %v", err)
	}
	if err := pm.recordGeneratedBundledFiles("core-k3s", []string{"bin/kubectl", "bin/crictl", "bin/ctr"}); err != nil {
		t.Fatalf("recordGeneratedBundledFiles: %v", err)
	}
	unitDir := t.TempDir()
	unitContent := fmt.Sprintf("[Service]\nExecStart=%s server\n", filepath.Join(pluginDir, "bin", "k3s"))
	if err := os.WriteFile(filepath.Join(unitDir, "k3s.service"), []byte(unitContent), 0644); err != nil {
		t.Fatal(err)
	}
	origDirs := systemdUnitSearchDirs
	systemdUnitSearchDirs = []string{unitDir}
	t.Cleanup(func() { systemdUnitSearchDirs = origDirs })

	def, ok := lookupPluginDefinition("core-k3s")
	if !ok {
		t.Fatal("core-k3s definition not found")
	}
	if err := pm.enablePluginUnits(def); err != nil {
		t.Fatalf("enablePluginUnits(core-k3s): %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatal("enable must mark k3s.service active")
	}
	if err := disablePluginUnits(def); err != nil {
		t.Fatalf("disablePluginUnits(core-k3s): %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("disable must mark k3s.service inactive")
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), "enable --now k3s.service") || !strings.Contains(string(logBytes), "disable --now k3s.service") {
		t.Fatalf("expected enable --now and disable --now for k3s.service in systemctl log:\n%s", logBytes)
	}
}

func TestVerifyPluginUnitBinaries_SearchOrderTemplateAndSymlinkCanonicalization(t *testing.T) {
	binDir, _, _ := fakeSystemctl(t)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	etcDir := t.TempDir()
	libDir := t.TempDir()
	usrLibDir := t.TempDir()
	origDirs := systemdUnitSearchDirs
	systemdUnitSearchDirs = []string{etcDir, libDir, usrLibDir}
	t.Cleanup(func() { systemdUnitSearchDirs = origDirs })

	// 1. Precedence order + template unit fallback (<prefix>@.<suffix>)
	execBin := filepath.Join(t.TempDir(), "wg-quick")
	if err := os.WriteFile(execBin, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(usrLibDir, "wg-quick@.service"), []byte("[Service]\nExecStart="+execBin+" up %i\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// /etc override takes precedence over /usr/lib; an unexecutable path in /etc must fail even if /usr/lib is valid.
	if err := os.WriteFile(filepath.Join(libDir, "override.service"), []byte("[Service]\nExecStart="+execBin+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "override.service"), []byte("[Service]\nExecStart=/nonexistent/missing-bin\n"), 0644); err != nil {
		t.Fatal(err)
	}

	pm := newBundledTestPM(t)
	tmplDef := PluginDefinition{ID: "test-wg-tmpl", SystemdUnits: []string{"wg-quick@wg0.service"}}
	if err := pm.verifyPluginUnitBinaries(tmplDef); err != nil {
		t.Fatalf("expected template unit in /usr/lib/systemd/system to verify: %v", err)
	}
	overrideDef := PluginDefinition{ID: "test-override", SystemdUnits: []string{"override.service"}}
	if err := pm.verifyPluginUnitBinaries(overrideDef); err == nil {
		t.Fatal("expected /etc/systemd/system unit to take precedence over /lib/systemd/system")
	}

	// 2. Canonicalized pluginDir via EvalSymlinks prevents bypassing bundled.json check
	realRoot := t.TempDir()
	linkRoot := filepath.Join(t.TempDir(), "axonwall-plugins-test-link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	pmSym := NewPluginManager(linkRoot)
	pDir, err := pmSym.pluginDir("sym-plug")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pDir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	unverifiedRealBin := filepath.Join(realRoot, "sym-plug", "bin", "rogue")
	if err := os.WriteFile(unverifiedRealBin, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "sym-plug.service"), []byte("[Service]\nExecStart="+unverifiedRealBin+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	symDef := PluginDefinition{ID: "sym-plug", SystemdUnits: []string{"sym-plug.service"}}
	if err := pmSym.verifyPluginUnitBinaries(symDef); err == nil || !strings.Contains(err.Error(), "not recorded in bundled.json") {
		t.Fatalf("expected symlink-canonicalized pluginDir to reject unverified binary, got err=%v", err)
	}

	// 3. Bare system binary (e.g. Debian 13 slapd.service `ExecStart=sh -c ...`) resolves in fixed system bin dirs
	if err := os.WriteFile(filepath.Join(etcDir, "bare-sh.service"), []byte("[Service]\nExecStart=sh -c 'true'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := pm.verifyPluginUnitBinaries(PluginDefinition{ID: "test-bare-sh", SystemdUnits: []string{"bare-sh.service"}}); err != nil {
		t.Fatalf("expected bare system binary 'sh' to verify: %v", err)
	}
	// Relative path with slash and nonexistent bare name must still be rejected
	for _, execLine := range []string{"./evil", "nonexistent_bare_bin_xyz"} {
		if err := os.WriteFile(filepath.Join(etcDir, "bad-rel.service"), []byte("[Service]\nExecStart="+execLine+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := pm.verifyPluginUnitBinaries(PluginDefinition{ID: "test-bad-rel", SystemdUnits: []string{"bad-rel.service"}}); err == nil {
			t.Fatalf("expected ExecStart=%s to be rejected", execLine)
		}
	}
}

// ---------------------------------------------------------------- R5-A-M5

func TestR5AM5_UndeployManifestWithoutClusterRemovesFile(t *testing.T) {
	t.Setenv("PATH", shOnlyPATH(t))
	manifestDir := t.TempDir()
	restore := SetK3sPathsForTest(t.TempDir(), manifestDir, t.TempDir(), t.TempDir())
	defer restore()

	manifest := filepath.Join(manifestDir, "axonwall-netbox.yaml")
	if err := os.WriteFile(manifest, []byte("apiVersion: v1\nkind: ConfigMap\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := undeployK3sManifest("axonwall-netbox.yaml"); err != nil {
		t.Fatalf("undeploy with no cluster must remove the file, got: %v", err)
	}
	if _, err := os.Stat(manifest); !os.IsNotExist(err) {
		t.Fatal("manifest file must be removed after undeploy")
	}
	// Nothing staged is a no-op.
	if err := undeployK3sManifest("axonwall-netbox.yaml"); err != nil {
		t.Fatalf("undeploy with nothing staged must be a no-op, got: %v", err)
	}
}

func TestR5AM5_UndeployManifestKeepsFileWhenDeleteFails(t *testing.T) {
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte("#!/bin/sh\necho 'Error from server: boom' >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+shOnlyPATH(t))
	manifestDir := t.TempDir()
	restore := SetK3sPathsForTest(t.TempDir(), manifestDir, t.TempDir(), t.TempDir())
	defer restore()

	manifest := filepath.Join(manifestDir, "axonwall-netbox.yaml")
	if err := os.WriteFile(manifest, []byte("apiVersion: v1\nkind: ConfigMap\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := undeployK3sManifest("axonwall-netbox.yaml"); err == nil {
		t.Fatal("a failing kubectl delete must fail the undeploy")
	}
	if _, err := os.Stat(manifest); err != nil {
		t.Fatal("manifest file must be left in place for retry after a failed delete")
	}
}

func TestR5AM5_DisableNetboxUndeploysManifest(t *testing.T) {
	t.Setenv("PATH", shOnlyPATH(t))
	manifestDir := t.TempDir()
	restore := SetK3sPathsForTest(t.TempDir(), manifestDir, t.TempDir(), t.TempDir())
	defer restore()

	manifest := filepath.Join(manifestDir, "axonwall-netbox.yaml")
	if err := os.WriteFile(manifest, []byte("apiVersion: v1\nkind: ConfigMap\n"), 0644); err != nil {
		t.Fatal(err)
	}
	pm := newBundledTestPM(t)
	resp := pm.DisablePlugin("netbox")
	if !resp.Success {
		t.Fatalf("DisablePlugin(netbox) failed: %+v", resp)
	}
	if _, err := os.Stat(manifest); !os.IsNotExist(err) {
		t.Fatal("disabling netbox must undeploy (remove) the staged manifest, not just the plugin record")
	}
}

func TestR5AM5_DisableLLDPWithoutDaemonIsNoop(t *testing.T) {
	tm := NewTopologyManager(t.TempDir(), nil, nil, nil, nil, nil)
	if err := tm.DisableLLDP(); err != nil {
		t.Fatalf("DisableLLDP with no lldpd present must not fail: %v", err)
	}
}

// ---------------------------------------------------------------- R5-A-M6

func TestR5AM6_NtopRepoPinsFingerprintAndCodename(t *testing.T) {
	validPkt, validFP := buildTestOpenPGPV4KeyPacket([]byte("ntop-test-key-material-01"))
	roguePkt, _ := buildTestOpenPGPV4KeyPacket([]byte("rogue-extra-key-material-02"))
	validSum := sha256.Sum256(validPkt)
	validSHA := hex.EncodeToString(validSum[:])

	var keyMode string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch keyMode {
		case "rogue":
			_, _ = w.Write([]byte(armorPGPTestKey(t, roguePkt)))
		default:
			_, _ = w.Write([]byte(armorPGPTestKey(t, validPkt)))
		}
	}))
	defer srv.Close()

	osRel := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(osRel, []byte("ID=debian\nVERSION_CODENAME=trixie\n"), 0644); err != nil {
		t.Fatal(err)
	}
	opts := func(tmp string) ntopRepoOptions {
		return ntopRepoOptions{
			osReleasePath:     osRel,
			keyURL:            srv.URL,
			keyringPath:       filepath.Join(tmp, "ntop-archive-keyring.gpg"),
			listPath:          filepath.Join(tmp, "ntop.list"),
			pinnedFingerprint: validFP,
			pinnedSHA256s:     []string{validSHA},
			httpClient:        srv.Client(),
			skipAptUpdate:     true,
			skipPrereqs:       true,
		}
	}

	t.Run("valid pinned key writes keyring and list with validated codename", func(t *testing.T) {
		keyMode = "valid"
		tmp := t.TempDir()
		o := opts(tmp)
		if err := prepareNtopAptRepoWithOptions(o); err != nil {
			t.Fatalf("valid pinned ntop key must be accepted: %v", err)
		}
		listBytes, err := os.ReadFile(o.listPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(listBytes), "trixie") || !strings.Contains(string(listBytes), o.keyringPath) {
			t.Fatalf("sources list must use the validated codename and the keyring path, got %q", listBytes)
		}
		if _, err := os.Stat(o.keyringPath); err != nil {
			t.Fatalf("keyring must be written: %v", err)
		}
	})

	t.Run("rogue key rejected and keyring not written", func(t *testing.T) {
		keyMode = "rogue"
		tmp := t.TempDir()
		o := opts(tmp)
		if err := prepareNtopAptRepoWithOptions(o); err == nil {
			t.Fatal("rogue ntop key must be rejected")
		}
		if _, statErr := os.Stat(o.keyringPath); !os.IsNotExist(statErr) {
			t.Fatal("keyring file must not be written on verification failure")
		}
	})

	t.Run("injected codename rejected", func(t *testing.T) {
		keyMode = "valid"
		badRel := filepath.Join(t.TempDir(), "os-release")
		if err := os.WriteFile(badRel, []byte("ID=debian\nVERSION_CODENAME=\"trixie;id\"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		o := opts(t.TempDir())
		o.osReleasePath = badRel
		if err := prepareNtopAptRepoWithOptions(o); err == nil {
			t.Fatal("injected codename must be rejected (hardcoded trixie is gone)")
		}
	})

	t.Run("production pin constants are the fetched ntop key", func(t *testing.T) {
		// Anchored 2026-11-28 by fetching https://packages.ntop.org/apt/ntop.key
		// (rsa4096, uid Luca Deri). A key rotation must update these
		// deliberately; a silent drift would fail the install closed.
		if ntopArchiveKeyFingerprint != "8E07231F05757F56FECE39773D84C955924F7599" {
			t.Fatalf("ntopArchiveKeyFingerprint drifted: %q", ntopArchiveKeyFingerprint)
		}
		if ntopArchiveKeySHA256 != "beb94cc505029f22825404d22a7a28f74610dbebd8844cc3354d4caa26b46058" {
			t.Fatalf("ntopArchiveKeySHA256 drifted: %q", ntopArchiveKeySHA256)
		}
	})
}

// ---------------------------------------------------------------- R5-A-M7

func TestR5AM7_LocalDocsBundleRequiresSignatureWhenKeysConfigured(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	validTar := buildSyntheticDocsTarGz(t, map[string]string{
		"docs/index.html": "<html><body>Ok</body></html>",
	})
	tarSum := sha256.Sum256(validTar)
	shaBytes := []byte(fmt.Sprintf("%s  eluvixos-docs-latest.tar.gz\n", hex.EncodeToString(tarSum[:])))
	d := sha256.Sum256(shaBytes)
	sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, d[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	setup := func(t *testing.T, withSig, withSHAFile bool, envSHA string) *PluginManager {
		t.Helper()
		tmpDir := t.TempDir()
		bundlePath := filepath.Join(tmpDir, "eluvixos-docs-latest.tar.gz")
		if err := os.WriteFile(bundlePath, validTar, 0644); err != nil {
			t.Fatal(err)
		}
		if withSHAFile {
			if err := os.WriteFile(bundlePath+".sha256", shaBytes, 0644); err != nil {
				t.Fatal(err)
			}
		}
		if withSig {
			if err := os.WriteFile(bundlePath+".sha256.sig", sig, 0644); err != nil {
				t.Fatal(err)
			}
		}
		pubPath := writeTestRSAPubkeyPEM(t, tmpDir, privKey)
		pm := NewPluginManager(filepath.Join(tmpDir, "plugins"))
		pm.releaseKeyPaths = []string{pubPath}
		t.Setenv("AXONWALL_DOCS_BUNDLE_PATH", bundlePath)
		if envSHA != "" {
			t.Setenv("AXONWALL_DOCS_BUNDLE_SHA256", envSHA)
		}
		return pm
	}

	t.Run("missing sig fails closed", func(t *testing.T) {
		pm := setup(t, false, true, "")
		res := pm.InstallPlugin("docs-portal")
		if res.Success {
			t.Fatal("local docs bundle with signing keys configured but no .sig must fail closed")
		}
		if !strings.Contains(res.Message, "signature") {
			t.Fatalf("failure must name the missing signature, got %q", res.Message)
		}
		if pm.isDocsBundleInstalled() {
			t.Fatal("docs bundle must not be installed after the signature failure")
		}
	})

	t.Run("hash via env without checksum file fails closed", func(t *testing.T) {
		pm := setup(t, false, false, hex.EncodeToString(tarSum[:]))
		res := pm.InstallPlugin("docs-portal")
		if res.Success {
			t.Fatal("local docs bundle with hash supplied via env (no .sha256 file to verify a signature against) must fail closed when keys are configured")
		}
		if !strings.Contains(res.Message, "checksum file") {
			t.Fatalf("failure must name the missing checksum file, got %q", res.Message)
		}
	})

	t.Run("valid signature installs", func(t *testing.T) {
		pm := setup(t, true, true, "")
		res := pm.InstallPlugin("docs-portal")
		if !res.Success {
			t.Fatalf("signed local docs bundle must install: %+v", res)
		}
		if !pm.isDocsBundleInstalled() {
			t.Fatal("docs bundle must be marked installed")
		}
	})
}

// ---------------------------------------------------------------- R5-A-L1

func TestR5AL1_CorruptPluginStateLogsLoudly(t *testing.T) {
	dir, err := os.MkdirTemp("", "axonwall-plugins-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	pm := NewPluginManager(dir)
	pm.mu.Lock()
	pm.installedMap["suricata"] = time.Now().UTC().Format(time.RFC3339)
	if err := pm.saveStateLocked(); err != nil {
		pm.mu.Unlock()
		t.Fatalf("saveStateLocked: %v", err)
	}
	pm.mu.Unlock()

	// Round-trip: a fresh manager loads the saved state, and the
	// save was atomic (valid JSON, not a torn write).
	pm2 := NewPluginManager(dir)
	pm2.mu.RLock()
	_, loaded := pm2.installedMap["suricata"]
	pm2.mu.RUnlock()
	if !loaded {
		t.Fatal("saved plugin state must load in a fresh manager")
	}

	// Corrupt the state file: the next load must log a loud error
	// naming the file instead of silently resetting all plugins.
	if err := os.WriteFile(filepath.Join(dir, "plugins.json"), []byte("{not json"), 0644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)
	_ = NewPluginManager(dir)
	if !strings.Contains(buf.String(), "plugins.json") || !strings.Contains(buf.String(), "ERROR") {
		t.Fatalf("corrupt state must log a loud ERROR naming the file, got %q", buf.String())
	}
}

// ---------------------------------------------------------------- R5-A-L2

func TestR5AL2_GeneratedSymlinksRecordedAndVerified(t *testing.T) {
	pm := newBundledTestPM(t)
	pluginDir := stageCoreK3sTree(t, pm)
	if err := pm.ensureCoreK3sBinSymlinks(); err != nil {
		t.Fatalf("ensureCoreK3sBinSymlinks: %v", err)
	}
	if err := pm.recordGeneratedBundledFiles("core-k3s", []string{"bin/kubectl", "bin/crictl", "bin/ctr"}); err != nil {
		t.Fatalf("recordGeneratedBundledFiles: %v", err)
	}
	def, ok := lookupPluginDefinition("core-k3s")
	if !ok {
		t.Fatal("core-k3s definition not found")
	}
	// A healthy recorded tree verifies (the old code had no record
	// for the generated symlinks, so they were never hashed).
	if err := pm.verifyBundledBinaries(def); err != nil {
		t.Fatalf("verifyBundledBinaries on a healthy recorded tree: %v", err)
	}
	// Repointing a recorded symlink must fail verification.
	kubectlPath := filepath.Join(pluginDir, "bin", "kubectl")
	if err := os.Remove(kubectlPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("k9s", kubectlPath); err != nil {
		t.Fatal(err)
	}
	if err := pm.verifyBundledBinaries(def); err == nil {
		t.Fatal("verifyBundledBinaries must fail when a recorded symlink is repointed")
	}
}

// ---------------------------------------------------------------- R5-A-L3

func TestR5AL3_ExtractionSizeLimiterTrips(t *testing.T) {
	// Unit-level: a limiter already at the cap refuses one more byte.
	l := &extractSizeLimiter{total: maxArchiveExtractBytes}
	if _, err := io.Copy(io.Discard, l.reader(strings.NewReader("x"))); err == nil {
		t.Fatal("limiter at the 1 GiB cap must refuse further bytes")
	}
	// A limiter under the cap passes bytes through unchanged.
	l2 := &extractSizeLimiter{}
	out, err := io.ReadAll(l2.reader(strings.NewReader("hello")))
	if err != nil || string(out) != "hello" {
		t.Fatalf("limiter under the cap must pass bytes through, got %q err=%v", out, err)
	}
}

func TestR5AL3_DecompressionBombRefused(t *testing.T) {
	// End-to-end: a zip whose single member decompresses past the
	// 1 GiB cap (1 GiB of zeros compresses to ~1 MB) must fail the
	// extraction instead of filling the disk.
	//
	// NOTE: the scratch dirs live in the package directory, not
	// t.TempDir(): the extraction legitimately writes up to the 1 GiB
	// cap before the limiter trips, and the sandbox's /tmp is a 512M
	// tmpfs, so the test would die with ENOSPC there instead of
	// proving the cap. Both dirs are removed on cleanup.
	scratchBase := "."
	var dotStat, tmpStat syscall.Statfs_t
	if syscall.Statfs(".", &dotStat) == nil && syscall.Statfs(os.TempDir(), &tmpStat) == nil {
		if tmpStat.Bavail*uint64(tmpStat.Bsize) > dotStat.Bavail*uint64(dotStat.Bsize) {
			scratchBase = ""
		}
	}
	pluginDir, err := os.MkdirTemp(scratchBase, "r5a-l3-bomb-plugin-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(pluginDir) })
	zipDir, err := os.MkdirTemp(scratchBase, "r5a-l3-bomb-zip-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(zipDir) })
	zipPath := filepath.Join(zipDir, "bomb.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "bigbin", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	// Stream zeros through a flate writer at best speed; the zip
	// writer's own deflate does the compression.
	zeros := make([]byte, 1<<20)
	remaining := int64(maxArchiveExtractBytes) + 1
	for remaining > 0 {
		n := int64(len(zeros))
		if remaining < n {
			n = remaining
		}
		if _, err := w.Write(zeros[:n]); err != nil {
			t.Fatal(err)
		}
		remaining -= n
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// Sanity: the test fixture itself must stay small.
	if info, err := os.Stat(zipPath); err != nil {
		t.Fatal(err)
	} else if info.Size() > 8<<20 {
		t.Fatalf("bomb fixture unexpectedly large: %d bytes", info.Size())
	}
	if _, err := extractArchiveBinary(zipPath, "zip", "bigbin", "bigbin", pluginDir); err == nil {
		t.Fatal("extracting a >1 GiB member must fail with a decompression-bomb error")
	} else if !strings.Contains(err.Error(), "decompression bomb") {
		t.Fatalf("expected a decompression-bomb error, got: %v", err)
	}
}

// ---------------------------------------------------------------- R5-A-L6

func TestR5AL6_HeadscaleBinaryMismatchRefused(t *testing.T) {
	f := filepath.Join(t.TempDir(), "headscale")
	if err := os.WriteFile(f, []byte("not-the-real-headscale"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := verifyHeadscaleBinary(f); err == nil {
		t.Fatal("a headscale binary whose sha256 does not match the pin must be refused")
	} else if !strings.Contains(err.Error(), "does not match pinned sha256") {
		t.Fatalf("expected a pinned-sha256 mismatch error, got: %v", err)
	}
	if err := verifyHeadscaleBinary(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing headscale binary must fail verification")
	}
}

// ---------------------------------------------------------------- R5-A-L7

func TestR5AL7_NoInitReportsHonestly(t *testing.T) {
	t.Setenv("PATH", shOnlyPATH(t)) // only sh: no systemctl, no rc-service
	def := PluginDefinition{
		ID:           "test-noinit-unit",
		SystemdUnits: []string{"test-noinit.service"},
	}
	if err := NewPluginManager(t.TempDir()).enablePluginUnits(def); err == nil || !strings.Contains(err.Error(), "neither systemctl nor rc-service") {
		t.Fatalf("enable without any init must fail honestly, got err=%v", err)
	}
	if err := disablePluginUnits(def); err == nil || !strings.Contains(err.Error(), "neither systemctl nor rc-service") {
		t.Fatalf("disable without any init must fail honestly, got err=%v", err)
	}
}
