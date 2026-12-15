package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestK3sGetStatusReportsDownWhenProbesFail(t *testing.T) {
	// A-H2 (round 2): GetStatus fabricated a healthy 2-node cluster with
	// bound volumes out of constants, even with k3s stopped or never
	// installed — and a peer IP alone reported a joined cluster.
	// Isolate PATH so a running k3s.service on the developer workstation
	// cannot cause host systemctl to report ServiceActive=true.
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\nexit 3\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	mgr := NewK3sManager()
	mgr.cfg = K3sRuntimeBundle{Enabled: true, PeerIp: "10.0.0.2"}

	st := mgr.GetStatus()
	if st.Enabled != true {
		t.Errorf("expected Enabled=true from config, got false")
	}
	if st.ServiceActive {
		t.Errorf("expected ServiceActive=false with no k3s service, got true")
	}
	if st.Running {
		t.Errorf("expected Running=false with no k3s service, got true")
	}
	if st.ClusterJoined || st.HaAutoJoined {
		t.Errorf("expected ClusterJoined/HaAutoJoined=false for a peer IP with no join, got %v/%v", st.ClusterJoined, st.HaAutoJoined)
	}
	if st.Role != "primary-server" {
		t.Errorf("expected role primary-server, got %q", st.Role)
	}
	if len(st.Nodes) != 0 {
		t.Errorf("expected no nodes without a probe, got %+v", st.Nodes)
	}
	if len(st.Volumes) != 0 {
		t.Errorf("expected no volumes without a probe, got %+v", st.Volumes)
	}
	if st.OpenEbsReady || st.OpenEbsHealthy {
		t.Errorf("expected OpenEBS not ready/healthy without a probe, got %v/%v", st.OpenEbsReady, st.OpenEbsHealthy)
	}
}

func TestK3sGetStatusProbesRealNodes(t *testing.T) {
	dir := t.TempDir()
	fixtures := filepath.Join(dir, "fixtures")
	if err := os.MkdirAll(fixtures, 0755); err != nil {
		t.Fatal(err)
	}
	writeFixture := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fixtures, name), []byte(content), 0644); err != nil {
			t.Fatalf("Failed to write fixture %s: %v", name, err)
		}
	}
	writeFixture("nodes.json", `{"items": [
		{"metadata": {"name": "node-a", "labels": {"node-role.kubernetes.io/control-plane": "true"}},
		 "status": {"conditions": [{"type": "Ready", "status": "True"}],
		 "nodeInfo": {"kubeletVersion": "v1.31.2+k3s1"},
		 "addresses": [{"type": "InternalIP", "address": "10.0.0.1"}]}},
		{"metadata": {"name": "node-b", "labels": {}},
		 "status": {"conditions": [{"type": "Ready", "status": "False"}],
		 "nodeInfo": {"kubeletVersion": "v1.31.2+k3s1"},
		 "addresses": [{"type": "InternalIP", "address": "10.0.0.2"}]}}
	]}`)
	writeFixture("pvc.json", `{"items": [
		{"metadata": {"name": "pvc-data", "namespace": "default"},
		 "spec": {"storageClassName": "axonwall-zfs-local"},
		 "status": {"phase": "Bound", "capacity": {"storage": "20Gi"}}}
	]}`)
	writeFixture("pods.json", `{"items": [
		{"status": {"phase": "Running", "containerStatuses": [{"ready": true}]}}
	]}`)

	// Fake systemctl reporting the k3s unit active, and a fake kubectl
	// answering from the fixtures above.
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	kubectlScript := "#!/bin/sh\n" +
		"case \"$2\" in\n" +
		"  nodes) cat \"$KUBECTL_FIXTURES/nodes.json\";;\n" +
		"  pvc) cat \"$KUBECTL_FIXTURES/pvc.json\";;\n" +
		"  pods) cat \"$KUBECTL_FIXTURES/pods.json\";;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte(kubectlScript), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("KUBECTL_FIXTURES", fixtures)

	mgr := NewK3sManager()
	mgr.cfg = K3sRuntimeBundle{Enabled: true, PeerIp: "10.0.0.2"}

	st := mgr.GetStatus()
	if !st.ServiceActive {
		t.Errorf("expected ServiceActive=true with the fake systemctl, got false")
	}
	if !st.Running {
		t.Errorf("expected Running=true with kubectl answering, got false")
	}
	if len(st.Nodes) != 2 {
		t.Fatalf("expected 2 probed nodes, got %+v", st.Nodes)
	}
	if st.Nodes[0].Name != "node-a" || st.Nodes[0].Status != "Ready" || st.Nodes[0].Version != "v1.31.2+k3s1" || st.Nodes[0].InternalIp != "10.0.0.1" {
		t.Errorf("unexpected first node: %+v", st.Nodes[0])
	}
	if st.Nodes[1].Name != "node-b" || st.Nodes[1].Status != "NotReady" {
		t.Errorf("unexpected second node: %+v", st.Nodes[1])
	}
	if st.ClusterJoined || st.HaAutoJoined {
		t.Errorf("a peer IP must not report a joined cluster, got %v/%v", st.ClusterJoined, st.HaAutoJoined)
	}
	if st.Role != "primary-server" {
		t.Errorf("expected role primary-server without a join, got %q", st.Role)
	}
	if len(st.Volumes) != 1 || st.Volumes[0].Name != "pvc-data" || st.Volumes[0].Status != "Bound" || st.Volumes[0].Capacity != "20Gi" {
		t.Errorf("unexpected volumes: %+v", st.Volumes)
	}
	if !st.OpenEbsReady || !st.OpenEbsHealthy {
		t.Errorf("expected OpenEBS ready/healthy with all pods running, got %v/%v", st.OpenEbsReady, st.OpenEbsHealthy)
	}

	// A latched join is still reported — but only the latch, never the peer IP.
	mgr.haAutoJoined = true
	st = mgr.GetStatus()
	if !st.ClusterJoined || !st.HaAutoJoined || st.Role != "secondary-ha-server" {
		t.Errorf("expected joined=true/role secondary-ha-server after a join, got %+v", st)
	}
}

func TestDetectSingleNodeEtcdPeerIpDrift(t *testing.T) {
	singleNodeLog := `Dec 06 10:05:05 ichabod k3s[213085]: time="2026-12-06T10:05:05Z" level=info msg="Failed to test data store connection: this server is a not a member of the etcd cluster. Found [ichabod-55eb768f=https://10.11.5.1:2380], expect: ichabod-55eb768f=https://10.11.5.2:2380"`
	node, oldURL, newURL, drifted := detectSingleNodeEtcdPeerIpDrift(singleNodeLog)
	if !drifted || node != "ichabod-55eb768f" || oldURL != "https://10.11.5.1:2380" || newURL != "https://10.11.5.2:2380" {
		t.Fatalf("expected single-node drift detection, got node=%q old=%q new=%q drifted=%v", node, oldURL, newURL, drifted)
	}

	// Multi-node HA cluster must NEVER report drifted=true (unsafe to --cluster-reset)
	haLog := `time="2026-12-06T10:05:05Z" level=info msg="Failed to test data store connection: this server is a not a member of the etcd cluster. Found [nodeA-1=https://10.11.5.1:2380, nodeB-2=https://10.11.5.2:2380], expect: nodeA-1=https://10.11.5.3:2380"`
	if _, _, _, drifted := detectSingleNodeEtcdPeerIpDrift(haLog); drifted {
		t.Fatal("expected multi-node HA etcd mismatch NOT to trigger single-node auto-reset")
	}

	// Same IP must return false
	sameLog := `Failed to test data store connection: this server is a not a member of the etcd cluster. Found [ichabod-55eb768f=https://10.11.5.2:2380], expect: ichabod-55eb768f=https://10.11.5.2:2380`
	if _, _, _, drifted := detectSingleNodeEtcdPeerIpDrift(sameLog); drifted {
		t.Fatal("expected matching peer URL not to report drift")
	}
}

func TestK3sConfigJoinsRemoteServerAndMemlockLimit(t *testing.T) {
	standaloneYaml := `# Axonwall K3s
cluster-init: true
node-ip: "10.11.5.2"
`
	if k3sConfigJoinsRemoteServer(standaloneYaml) {
		t.Fatal("expected standalone cluster-init config not to report server join")
	}

	commentedYaml := `# server: https://10.11.5.1:6443
cluster-init: true
`
	if k3sConfigJoinsRemoteServer(commentedYaml) {
		t.Fatal("expected commented server line not to report server join")
	}

	joiningYaml := `server: https://10.11.5.1:6443
node-ip: "10.11.5.3"
`
	if !k3sConfigJoinsRemoteServer(joiningYaml) {
		t.Fatal("expected explicit server: line to report remote server join")
	}

	if !strings.Contains(defaultK3sServiceUnit(), "LimitMEMLOCK=infinity") {
		t.Fatal("expected defaultK3sServiceUnit to set LimitMEMLOCK=infinity")
	}
}

func TestApplyVowConfigStagesAndCleansTrustedOperatorsManifest(t *testing.T) {
	tmpDir := t.TempDir()
	etcDir := filepath.Join(tmpDir, "etc-k3s")
	manifestDir := filepath.Join(tmpDir, "manifests")
	stateDir := filepath.Join(tmpDir, "state")
	vowDir := filepath.Join(tmpDir, "etc-vow")
	restore := SetK3sPathsForTest(etcDir, manifestDir, stateDir, vowDir)
	defer restore()

	mgr := NewK3sManager()
	argoApp := `apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: argocd
  namespace: argocd
spec:
  project: default
  destination:
    server: https://kubernetes.default.svc
    namespace: argocd
`
	raw, err := json.Marshal(VowRuntimeBundle{
		Enabled:                  true,
		K3sDependencyMet:         true,
		CombinedK3sManifestsYaml: argoApp,
		EnablerEnv:               "VOW_ENABLED=1\n",
		AuthzYaml:                "version: 1\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ApplyVowConfig(raw); err != nil {
		t.Fatalf("ApplyVowConfig failed: %v", err)
	}

	opPath := filepath.Join(manifestDir, "01-axonwall-vow-operators.yaml")
	opBytes, err := os.ReadFile(opPath)
	if err != nil {
		t.Fatalf("expected %s to be created: %v", opPath, err)
	}
	if !strings.Contains(string(opBytes), "kind: HelmChart") || !strings.Contains(string(opBytes), "name: vow-argocd") {
		t.Fatalf("unexpected operators bootstrap manifest:\n%s", string(opBytes))
	}

	disabledRaw, _ := json.Marshal(VowRuntimeBundle{Enabled: false, K3sDependencyMet: true})
	if err := mgr.ApplyVowConfig(disabledRaw); err != nil {
		t.Fatalf("ApplyVowConfig disable failed: %v", err)
	}
	if _, err := os.Stat(opPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed when VOW disabled, stat err=%v", opPath, err)
	}
}

func TestWorkstreamsUpstreamRemediationHelpers(t *testing.T) {
	// 1. VOW CRD detection
	crds := requiredVowCrds("apiVersion: argoproj.io/v1alpha1\n---\napiVersion: helm.toolkit.fluxcd.io/v2\n")
	if len(crds) != 3 {
		t.Fatalf("expected 3 VOW CRDs, got %v", crds)
	}

	// 2. Node scheduling sets svccontroller.k3s.cattle.io/enablelb=true on edge role
	patchBytes, err := buildNodeSchedulingMergePatch(map[string]string{}, nil, K3sNodeUpdateRequest{
		NodeName: "klaxon",
		Roles:    []string{"edge"},
	})
	if err != nil {
		t.Fatalf("buildNodeSchedulingMergePatch edge failed: %v", err)
	}
	if !strings.Contains(string(patchBytes), `"svccontroller.k3s.cattle.io/enablelb":"true"`) {
		t.Fatalf("expected edge role to set svccontroller.k3s.cattle.io/enablelb=true, got %s", string(patchBytes))
	}

	// 3. ProbeK3sBpfRuntimeHealth returns structured health without panicking
	bpfHealth := ProbeK3sBpfRuntimeHealth()
	if bpfHealth == nil {
		t.Fatal("expected non-nil ProbeK3sBpfRuntimeHealth")
	}

	// 4. Vigilante local chart embedding replaces unresolved repo with chartContent when local chart dir exists
	tmpCharts := t.TempDir()
	vigilChart := filepath.Join(tmpCharts, "vigil")
	if err := os.MkdirAll(filepath.Join(vigilChart, "templates"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vigilChart, "Chart.yaml"), []byte("apiVersion: v2\nname: vigil\nversion: 0.1.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	origDirs := vigilanteLocalChartsDirs
	vigilanteLocalChartsDirs = []string{tmpCharts}
	t.Cleanup(func() { vigilanteLocalChartsDirs = origDirs })

	manifestIn := "apiVersion: helm.cattle.io/v1\nkind: HelmChart\nmetadata:\n  name: vigilante-vigil-soc\n  namespace: kube-system\nspec:\n  chart: oci://ghcr.io/axonwall/charts/vigil\n  targetNamespace: vigilante-soc\n"
	embedded := embedLocalVigilanteHelmCharts(manifestIn)
	if !strings.Contains(embedded, "chartContent:") || strings.Contains(embedded, "repo:") {
		t.Fatalf("expected local chartContent embedded and repo cleared, got:\n%s", embedded)
	}
}
