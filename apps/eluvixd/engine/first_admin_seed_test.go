package engine

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeWireEd25519AuthorizedKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	var wire []byte
	appendStr := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		wire = append(wire, lenBuf[:]...)
		wire = append(wire, b...)
	}
	appendStr([]byte("ssh-ed25519"))
	appendStr(pub)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire)
	if comment != "" {
		line += " " + comment
	}
	return line
}

type seedFakeLDAPExecutor struct {
	searchEntries []map[string][]string
	addedLDIFs    []string
	modifiedLDIFs []string
	deletedDNs    []string
}

func (f *seedFakeLDAPExecutor) Search(_, _ string, _ []string) ([]map[string][]string, error) {
	return f.searchEntries, nil
}
func (f *seedFakeLDAPExecutor) Add(ldif string) error {
	f.addedLDIFs = append(f.addedLDIFs, ldif)
	return nil
}
func (f *seedFakeLDAPExecutor) Modify(ldif string) error {
	f.modifiedLDIFs = append(f.modifiedLDIFs, ldif)
	return nil
}
func (f *seedFakeLDAPExecutor) Delete(dn string) error {
	f.deletedDNs = append(f.deletedDNs, dn)
	return nil
}

func TestFirstAdminSeedEmbeddedAndOfflineGitHubFetch(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	capturedAdd := filepath.Join(tmp, "ldapadd.ldif")
	capturedMod := filepath.Join(tmp, "ldapmodify.ldif")
	writeExec := func(name, body string) {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec("ldapsearch", "exit 0")
	writeExec("ldapadd", "cat >> '"+capturedAdd+"'\nexit 0")
	writeExec("ldapmodify", "cat >> '"+capturedMod+"'\nexit 0")

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+":"+origPath)

	passFile := filepath.Join(tmp, "daemon.pw")
	if err := os.WriteFile(passFile, []byte("0123456789abcdef0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	oldDaemonPass := daemonPassFile
	daemonPassFile = passFile
	defer func() { daemonPassFile = oldDaemonPass }()

	edKey := makeWireEd25519AuthorizedKey(t, "github:octocat")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/octocat.keys" {
			_, _ = w.Write([]byte(edKey + "\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	oldOrigin, oldClient := githubKeysOrigin, githubKeysHTTPClient
	githubKeysOrigin, githubKeysHTTPClient = srv.URL, srv.Client()
	defer func() { githubKeysOrigin, githubKeysHTTPClient = oldOrigin, oldClient }()

	seedPath := filepath.Join(tmp, "first-admin.seed.json")
	oldSeed := firstAdminSeedPath
	firstAdminSeedPath = seedPath
	defer func() { firstAdminSeedPath = oldSeed }()

	hash, err := HashSSHA("StrongPass123!")
	if err != nil {
		t.Fatal(err)
	}
	seed := FirstAdminLDAPSeed{
		Mode:             "embedded",
		BaseDN:           "dc=eluvix,dc=local",
		Username:         "djehauti",
		Comment:          "First Admin",
		SSHAPasswordHash: hash,
		GitHubUsername:   "octocat",
	}
	raw, _ := json.Marshal(seed)
	if err := os.WriteFile(seedPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	dm := &DirectoryManager{
		baseDN:   "dc=eluvix,dc=local",
		serverID: 1,
		haRole:   "MASTER",
		policy:   DefaultPasswordPolicyConfig(),
	}
	if err := dm.applyEmbeddedFirstAdminSeed(); err != nil {
		t.Fatalf("applyEmbeddedFirstAdminSeed: %v", err)
	}

	added, err := os.ReadFile(capturedAdd)
	if err != nil {
		t.Fatalf("read captured ldapadd: %v", err)
	}
	addedStr := string(added)
	for _, want := range []string{
		"dn: uid=djehauti,ou=users,dc=eluvix,dc=local",
		"objectClass: ldapPublicKey",
		"userPassword: " + hash,
		"sshPublicKey: " + edKey,
	} {
		if !strings.Contains(addedStr, want) {
			t.Errorf("ldapadd LDIF missing %q:\n%s", want, addedStr)
		}
	}
	if _, err := os.Stat(seedPath); !os.IsNotExist(err) {
		t.Errorf("expected seed file to be consumed and removed, stat err=%v", err)
	}
}

func TestExternalLDAPProvisionRFC2307AndFreeIPA(t *testing.T) {
	edKey := makeWireEd25519AuthorizedKey(t, "ops-key")
	// 1. FreeIPA new user -> ipaSshPubKey + admins group member
	ipaExec := &seedFakeLDAPExecutor{}
	ipaCfg := &ExternalLDAPConfig{
		Enabled: true,
		URI:     "ldaps://ipa.corp.example:636",
		BaseDN:  "dc=corp,dc=example",
		Schema:  "freeipa",
	}
	seed := &FirstAdminLDAPSeed{
		Mode:     "external",
		Username: "alice",
		SSHKeys:  []string{edKey},
	}
	if err := provisionUserIntoExternalLDAP(ipaCfg, ipaExec, seed); err != nil {
		t.Fatalf("freeipa provision failed: %v", err)
	}
	if len(ipaExec.addedLDIFs) != 1 || !strings.Contains(ipaExec.addedLDIFs[0], "ipaSshPubKey: "+edKey) {
		t.Fatalf("expected ipaSshPubKey in added LDIF, got %+v", ipaExec.addedLDIFs)
	}
	if len(ipaExec.modifiedLDIFs) != 1 || !strings.Contains(ipaExec.modifiedLDIFs[0], "dn: cn=admins,cn=groups,cn=accounts,dc=corp,dc=example") {
		t.Fatalf("expected admins group membership modify, got %+v", ipaExec.modifiedLDIFs)
	}

	// 2. RFC2307 existing user -> sshPublicKey converge via ldapmodify
	rfcExec := &seedFakeLDAPExecutor{
		searchEntries: []map[string][]string{{"dn": {"uid=alice,ou=users,dc=corp,dc=example"}, "uid": {"alice"}}},
	}
	rfcCfg := &ExternalLDAPConfig{
		Enabled: true,
		URI:     "ldaps://ldap.corp.example:636",
		BaseDN:  "dc=corp,dc=example",
		Schema:  "rfc2307",
	}
	if err := provisionUserIntoExternalLDAP(rfcCfg, rfcExec, seed); err != nil {
		t.Fatalf("rfc2307 provision failed: %v", err)
	}
	if len(rfcExec.addedLDIFs) != 0 {
		t.Fatalf("did not expect ldapadd for existing user")
	}
	if len(rfcExec.modifiedLDIFs) < 1 || !strings.Contains(rfcExec.modifiedLDIFs[0], "replace: sshPublicKey") {
		t.Fatalf("expected sshPublicKey replace modify, got %+v", rfcExec.modifiedLDIFs)
	}
}

func TestSSSDConfigExternalTLSAndStartTLS(t *testing.T) {
	tmp := t.TempDir()
	caPath := filepath.Join(tmp, "ldap-ca.crt")
	if err := os.WriteFile(caPath, []byte("FAKE-CA"), 0644); err != nil {
		t.Fatal(err)
	}
	shape := FreeIPAShape("dc=corp,dc=example", "ldap://ipa.corp.example:389", caPath)
	cfg, err := buildSSSDConfigForShape(shape, "", "uid=svc,cn=users,cn=accounts,dc=corp,dc=example", "secret1234567890", "")
	if err != nil {
		t.Fatalf("buildSSSDConfigForShape: %v", err)
	}
	for _, want := range []string{
		"ldap_id_use_start_tls = True",
		"ldap_tls_reqcert = demand",
		"ldap_tls_cacert = " + caPath,
		"ldap_user_ssh_public_key = ipaSshPubKey",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("sssd.conf missing %q:\n%s", want, cfg)
		}
	}
}

func TestFirstAdminPendingLocalGitHubKeys(t *testing.T) {
	tmp := t.TempDir()
	edKey := makeWireEd25519AuthorizedKey(t, "laptop")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(edKey + "\n" + edKey + "\n"))
	}))
	defer srv.Close()

	oldOrigin, oldClient := githubKeysOrigin, githubKeysHTTPClient
	githubKeysOrigin, githubKeysHTTPClient = srv.URL, srv.Client()
	defer func() { githubKeysOrigin, githubKeysHTTPClient = oldOrigin, oldClient }()

	oldHome, oldPend := localHomeBaseDir, pendingLocalGitHubKeysPath
	localHomeBaseDir = filepath.Join(tmp, "home")
	pendingLocalGitHubKeysPath = filepath.Join(tmp, "github-keys-pending.json")
	defer func() { localHomeBaseDir, pendingLocalGitHubKeysPath = oldHome, oldPend }()

	data, _ := json.Marshal(PendingLocalGitHubKeys{Username: "testuser", GitHubUsername: "octocat"})
	if err := os.WriteFile(pendingLocalGitHubKeysPath, data, 0600); err != nil {
		t.Fatal(err)
	}

	if err := ApplyPendingLocalGitHubKeys(); err != nil {
		t.Fatalf("ApplyPendingLocalGitHubKeys: %v", err)
	}
	akPath := filepath.Join(localHomeBaseDir, "testuser", ".ssh", "authorized_keys")
	akData, err := os.ReadFile(akPath)
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if strings.Count(string(akData), "ssh-ed25519 ") != 1 {
		t.Fatalf("expected deduplicated single key, got:\n%s", string(akData))
	}
	if info, err := os.Stat(filepath.Dir(akPath)); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf(".ssh mode = %v, err = %v; want 0700", info.Mode().Perm(), err)
	}
	if info, err := os.Stat(akPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("authorized_keys mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
	}
}
