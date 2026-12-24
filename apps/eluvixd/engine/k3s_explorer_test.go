package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseK8sQuantities(t *testing.T) {
	if got := parseK8sCPU("250m"); got != 250 {
		t.Errorf("parseK8sCPU(250m) = %d, want 250", got)
	}
	if got := parseK8sCPU("4"); got != 4000 {
		t.Errorf("parseK8sCPU(4) = %d, want 4000", got)
	}
	if got := parseK8sCPU("0.5"); got != 500 {
		t.Errorf("parseK8sCPU(0.5) = %d, want 500", got)
	}
	if got := parseK8sCPU("500000000n"); got != 500 {
		t.Errorf("parseK8sCPU(500000000n) = %d, want 500", got)
	}
	if got := parseK8sCPU("2000u"); got != 2 {
		t.Errorf("parseK8sCPU(2000u) = %d, want 2", got)
	}

	if got := parseK8sMemory("1Gi"); got != 1024*1024*1024 {
		t.Errorf("parseK8sMemory(1Gi) = %d, want %d", got, 1024*1024*1024)
	}
	if got := parseK8sMemory("512Mi"); got != 512*1024*1024 {
		t.Errorf("parseK8sMemory(512Mi) = %d, want %d", got, 512*1024*1024)
	}
	if got := parseK8sMemory("2048Ki"); got != 2048*1024 {
		t.Errorf("parseK8sMemory(2048Ki) = %d, want %d", got, 2048*1024)
	}
	if got := parseK8sMemory("500M"); got != 500_000_000 {
		t.Errorf("parseK8sMemory(500M) = %d, want 500000000", got)
	}
}

func TestValidateK8sExplorerInputsRejectsInjection(t *testing.T) {
	badResources := []string{"", "-rf", "--all-namespaces", "pods;id", "../secrets", "pods/exec"}
	for _, r := range badResources {
		if validK8sResourceArg(r) {
			t.Errorf("expected resource %q to be rejected", r)
		}
	}
	goodResources := []string{"pods", "po", "svc", "applications.argoproj.io", "persistentvolumeclaims"}
	for _, r := range goodResources {
		if !validK8sResourceArg(r) {
			t.Errorf("expected resource %q to be valid", r)
		}
	}

	badNames := []string{"", "-flag", "../etc", "foo/bar", "foo;id"}
	for _, n := range badNames {
		if validK8sObjectName(n) {
			t.Errorf("expected object name %q to be rejected", n)
		}
	}
	goodNames := []string{"minio-0", "system:kube-scheduler", "cert-manager.io"}
	for _, n := range goodNames {
		if !validK8sObjectName(n) {
			t.Errorf("expected object name %q to be valid", n)
		}
	}

	if validK8sLabelSelector("-n kube-system") || validK8sLabelSelector("app=foo;rm") {
		t.Errorf("expected dangerous label selectors to be rejected")
	}
	if !validK8sLabelSelector("app.kubernetes.io/name in (minio,grafana),env!=dev") {
		t.Errorf("expected valid set-based label selector to pass")
	}

	mgr := NewK3sManager()
	repNeg := -1
	if _, err := mgr.ExecuteK3sAction(context.Background(), K3sActionRequest{
		Action: "scale", Resource: "deployments", Namespace: "default", Name: "app", Replicas: &repNeg,
	}); err == nil {
		t.Errorf("expected negative replica scale to fail validation")
	}
	if _, err := mgr.ExecuteK3sAction(context.Background(), K3sActionRequest{
		Action: "apply-yaml", Yaml: ":\n\t::bad: [yaml",
	}); err == nil {
		t.Errorf("expected invalid YAML apply to fail validation")
	}
}

func setupFakeKubectlExplorerEnv(t *testing.T) (fixturesDir, logFile string) {
	t.Helper()
	dir := t.TempDir()
	fixturesDir = filepath.Join(dir, "fixtures")
	binDir := filepath.Join(dir, "bin")
	logFile = filepath.Join(dir, "kubectl-invocations.log")
	if err := os.MkdirAll(fixturesDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}

	writeFix := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fixturesDir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	writeFix("nodes.json", `{"items": [
		{
			"metadata": {"name": "axon-node-1", "labels": {"node-role.kubernetes.io/control-plane": "true", "node-role.kubernetes.io/master": "true"}, "creationTimestamp": "2026-11-10T00:00:00Z"},
			"spec": {"unschedulable": false},
			"status": {
				"conditions": [{"type": "Ready", "status": "True"}],
				"addresses": [{"type": "InternalIP", "address": "10.80.0.10"}],
				"capacity": {"cpu": "8", "memory": "16Gi", "pods": "110"},
				"allocatable": {"cpu": "7800m", "memory": "15Gi", "pods": "110"},
				"nodeInfo": {"kubeletVersion": "v1.32.3+k3s1", "osImage": "Debian GNU/Linux 13", "kernelVersion": "6.12.15-axonwall", "containerRuntimeVersion": "containerd://2.0.0"}
			}
		}
	]}`)

	writeFix("pods.json", `{"items": [
		{
			"metadata": {
				"name": "web-7f8d9-abc", "namespace": "apps", "uid": "pod-uid-1",
				"labels": {"app": "web"}, "creationTimestamp": "2026-11-18T12:00:00Z",
				"ownerReferences": [{"kind": "ReplicaSet", "name": "web-7f8d9"}]
			},
			"spec": {
				"nodeName": "axon-node-1",
				"serviceAccountName": "web-sa",
				"hostUsers": false,
				"containers": [{
					"name": "web", "image": "nginx:1.27",
					"resources": {"requests": {"cpu": "250m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}}
				}],
				"volumes": [
					{"name": "data", "persistentVolumeClaim": {"claimName": "web-pvc"}},
					{"name": "creds", "secret": {"secretName": "web-secret"}}
				]
			},
			"status": {
				"phase": "Running", "podIP": "10.42.0.15",
				"containerStatuses": [{"name": "web", "ready": true, "restartCount": 2}]
			}
		}
	]}`)

	writeFix("deployments.json", `{"items": [
		{
			"metadata": {"name": "web", "namespace": "apps", "creationTimestamp": "2026-11-18T11:00:00Z"},
			"spec": {"replicas": 1, "selector": {"matchLabels": {"app": "web"}}, "template": {"spec": {"containers": [{"name": "web", "image": "nginx:1.27"}]}}},
			"status": {"readyReplicas": 1, "availableReplicas": 1}
		}
	]}`)

	writeFix("replicasets.json", `{"items": [
		{
			"metadata": {"name": "web-7f8d9", "namespace": "apps", "ownerReferences": [{"kind": "Deployment", "name": "web"}]},
			"spec": {"replicas": 1}, "status": {"readyReplicas": 1}
		}
	]}`)

	writeFix("services.json", `{"items": [
		{
			"metadata": {"name": "web-svc", "namespace": "apps", "creationTimestamp": "2026-11-18T11:00:00Z"},
			"spec": {"type": "ClusterIP", "clusterIP": "10.43.10.20", "selector": {"app": "web"}, "ports": [{"port": 80, "targetPort": 8080, "protocol": "TCP"}]},
			"status": {}
		}
	]}`)

	writeFix("ingresses.json", `{"items": [
		{
			"metadata": {"name": "web-ing", "namespace": "apps", "creationTimestamp": "2026-11-18T11:00:00Z"},
			"spec": {
				"ingressClassName": "traefik",
				"tls": [{"hosts": ["web.axonwall.lan"], "secretName": "web-tls"}],
				"rules": [{"host": "web.axonwall.lan", "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web-svc", "port": {"number": 80}}}}]}}]
			},
			"status": {"loadBalancer": {"ingress": [{"ip": "10.80.0.10"}]}}
		}
	]}`)

	writeFix("endpoints.json", `{"items": [
		{"metadata": {"name": "web-svc", "namespace": "apps"}, "subsets": [{"addresses": [{"ip": "10.42.0.15", "targetRef": {"uid": "pod-uid-1"}}]}]}
	]}`)

	writeFix("pvc.json", `{"items": [
		{
			"metadata": {"name": "web-pvc", "namespace": "apps", "creationTimestamp": "2026-11-18T10:00:00Z"},
			"spec": {"storageClassName": "axonwall-replicated-ha", "volumeName": "pvc-vol-1", "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "20Gi"}}},
			"status": {"phase": "Bound", "capacity": {"storage": "20Gi"}}
		}
	]}`)

	writeFix("pv.json", `{"items": []}`)

	writeFix("storageclass.json", `{"items": [
		{"metadata": {"name": "axonwall-replicated-ha", "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}}, "provisioner": "io.openebs.csi-mayastor"}
	]}`)

	writeFix("namespaces.json", `{"items": [
		{"metadata": {"name": "apps", "creationTimestamp": "2026-11-10T00:00:00Z"}, "status": {"phase": "Active"}}
	]}`)

	writeFix("events.json", `{"items": [
		{"type": "Normal", "reason": "Started", "metadata": {"namespace": "apps"}, "involvedObject": {"kind": "Pod", "name": "web-7f8d9-abc"}, "message": "Started container web", "count": 1, "lastTimestamp": "2026-11-19T00:00:00Z", "source": {"component": "kubelet"}}
	]}`)

	b64Pass := base64.StdEncoding.EncodeToString([]byte("super-secret-token-42"))
	writeFix("secrets.json", `{"items": [
		{
			"kind": "Secret", "apiVersion": "v1", "type": "Opaque",
			"metadata": {"name": "web-secret", "namespace": "apps", "uid": "sec-1", "creationTimestamp": "2026-11-18T00:00:00Z"},
			"data": {"API_TOKEN": "`+b64Pass+`"}
		}
	]}`)

	writeFix("secret_one.json", `{
		"kind": "Secret", "apiVersion": "v1", "type": "Opaque",
		"metadata": {
			"name": "web-secret", "namespace": "apps", "uid": "sec-1",
			"annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"API_TOKEN\":\"`+b64Pass+`\"}}"}
		},
		"data": {"API_TOKEN": "`+b64Pass+`"}
	}`)

	writeFix("secret_one.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: web-secret\n  namespace: apps\n  annotations:\n    kubectl.kubernetes.io/last-applied-configuration: secret-json-here\ndata:\n  API_TOKEN: "+b64Pass+"\ntype: Opaque\n")

	writeFix("api_resources.txt", "pods                              po           v1                                true         Pod                              create delete get list watch\nservices                          svc          v1                                true         Service                          create delete get list\ncertificates                      cert,certs   cert-manager.io/v1                true         Certificate                      create delete get list\nclusterissuers                                 cert-manager.io/v1                false        ClusterIssuer                    create delete get list\n")

	kubectlScript := `#!/bin/sh
echo "$*" >> "` + logFile + `"
cmd="$1"
case "$cmd" in
  api-resources)
    cat "` + fixturesDir + `/api_resources.txt"
    exit 0
    ;;
  top)
    if [ "$2" = "nodes" ]; then
      echo "axon-node-1   310m   4%   2048Mi   13%"
    else
      echo "apps   web-7f8d9-abc   120m   192Mi"
    fi
    exit 0
    ;;
  get)
    res="$2"
    all_args="$*"
    case "$res" in
      nodes|node) cat "` + fixturesDir + `/nodes.json";;
      pods|pod) cat "` + fixturesDir + `/pods.json";;
      deployments|deployment) cat "` + fixturesDir + `/deployments.json";;
      replicasets|replicaset) cat "` + fixturesDir + `/replicasets.json";;
      services|service) cat "` + fixturesDir + `/services.json";;
      ingresses|ingress) cat "` + fixturesDir + `/ingresses.json";;
      endpoints) cat "` + fixturesDir + `/endpoints.json";;
      pvc|persistentvolumeclaims) cat "` + fixturesDir + `/pvc.json";;
      pv|persistentvolumes) cat "` + fixturesDir + `/pv.json";;
      storageclass|storageclasses) cat "` + fixturesDir + `/storageclass.json";;
      namespaces|namespace) cat "` + fixturesDir + `/namespaces.json";;
      events|event) cat "` + fixturesDir + `/events.json";;
      secrets|secret)
        if echo "$all_args" | grep -q "web-secret"; then
          if echo "$all_args" | grep -q " -o yaml"; then
            cat "` + fixturesDir + `/secret_one.yaml"
          else
            cat "` + fixturesDir + `/secret_one.json"
          fi
        else
          cat "` + fixturesDir + `/secrets.json"
        fi
        ;;
      *)
        echo '{"items":[]}'
        ;;
    esac
    exit 0
    ;;
  describe)
    echo "Name: web-secret"
    echo "Data"
    echo "===="
    echo "API_TOKEN: 21 bytes"
    exit 0
    ;;
  logs)
    echo "2026-11-19T00:00:00Z INFO server listening on :8080"
    exit 0
    ;;
  scale|rollout|cordon|uncordon|delete|apply|exec|create|patch|drain)
    echo "action $cmd executed: $*"
    exit 0
    ;;
esac
echo "unexpected command $*" >&2
exit 1
`
	if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte(kubectlScript), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	return fixturesDir, logFile
}

func TestK3sExplorerPulseAndTopology(t *testing.T) {
	setupFakeKubectlExplorerEnv(t)
	mgr := NewK3sManager()

	pulse, err := mgr.GetClusterPulse(context.Background())
	if err != nil {
		t.Fatalf("GetClusterPulse returned error: %v", err)
	}
	if !pulse.Available || !pulse.MetricsAvailable {
		t.Fatalf("expected pulse.Available=true and MetricsAvailable=true, got %v/%v (%s)", pulse.Available, pulse.MetricsAvailable, pulse.Error)
	}
	if pulse.Counts.NodesReady != 1 || pulse.Counts.PodsRunning != 1 || pulse.Counts.TotalRestarts != 2 {
		t.Errorf("unexpected pulse counts: %+v", pulse.Counts)
	}
	if len(pulse.Nodes) != 1 || pulse.Nodes[0].CpuRequestsMillis != 250 || pulse.Nodes[0].CpuUsageMillis == nil || *pulse.Nodes[0].CpuUsageMillis != 310 {
		t.Errorf("unexpected node pulse telemetry: %+v", pulse.Nodes)
	}
	if len(pulse.StorageByClass) != 1 || pulse.StorageByClass[0].TotalBytes != 20*1024*1024*1024 {
		t.Errorf("unexpected storageByClass: %+v", pulse.StorageByClass)
	}

	// R4-C-M1 residual: the dedicated GitOps probe rides the pulse.
	// The fixture cluster has no ArgoCD/Flux deployments, so both
	// engines must report notInstalled — never a silent omission.
	if len(pulse.GitOpsEngines) != 2 {
		t.Fatalf("expected 2 gitOpsEngines, got %+v", pulse.GitOpsEngines)
	}
	for _, eng := range pulse.GitOpsEngines {
		if eng.Status != "notInstalled" {
			t.Errorf("expected engine %s notInstalled on a fixture with no gitops deployments, got %+v", eng.Engine, eng)
		}
		if len(eng.Deployments) != 3 {
			t.Errorf("expected 3 core deployments listed for %s, got %d", eng.Engine, len(eng.Deployments))
		}
	}

	// Verify topology edges across all 5 layers: Ingress -> Service -> Pod, Deployment -> Pod, Pod -> Node, Pod -> PVC
	edgeRelations := make(map[string]bool)
	for _, e := range pulse.Topology.Edges {
		edgeRelations[e.Source+"|"+e.Target+"|"+e.Relation] = true
	}
	expectedEdges := []string{
		"ingress/apps/web-ing|service/apps/web-svc|ingress-to-service",
		"service/apps/web-svc|pod/apps/web-7f8d9-abc|service-to-pod",
		"deployment/apps/web|pod/apps/web-7f8d9-abc|workload-to-pod",
		"pod/apps/web-7f8d9-abc|node/axon-node-1|pod-to-node",
		"pod/apps/web-7f8d9-abc|pvc/apps/web-pvc|pod-to-pvc",
	}
	for _, exp := range expectedEdges {
		if !edgeRelations[exp] {
			t.Errorf("missing expected topology edge %s; got edges=%+v", exp, pulse.Topology.Edges)
		}
	}
}

func TestGitOpsEnginesFromDeployments(t *testing.T) {
	dep := func(ns, name string, desired, avail int) map[string]any {
		return map[string]any{
			"metadata": map[string]any{"name": name, "namespace": ns},
			"spec":     map[string]any{"replicas": desired},
			"status":   map[string]any{"availableReplicas": avail},
		}
	}
	argocdAll := []map[string]any{
		dep("argocd", "argocd-server", 1, 1),
		dep("argocd", "argocd-application-controller", 1, 1),
		dep("argocd", "argocd-repo-server", 1, 1),
	}
	fluxAll := []map[string]any{
		dep("flux-system", "source-controller", 1, 1),
		dep("flux-system", "kustomize-controller", 1, 1),
		dep("flux-system", "helm-controller", 1, 1),
	}
	concat := func(lists ...[]map[string]any) []map[string]any {
		var out []map[string]any
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}
	argocdDown := []map[string]any{
		dep("argocd", "argocd-server", 2, 1),
		dep("argocd", "argocd-application-controller", 1, 1),
		dep("argocd", "argocd-repo-server", 1, 1),
	}
	cases := []struct {
		name  string
		items []map[string]any
		want  map[string]string // engine -> status
	}{
		{"empty cluster", nil, map[string]string{"argocd": "notInstalled", "flux": "notInstalled"}},
		{"both engines ready", concat(argocdAll, fluxAll), map[string]string{"argocd": "ready", "flux": "ready"}},
		{"argocd server down", concat(argocdDown, fluxAll), map[string]string{"argocd": "degraded", "flux": "ready"}},
		{"flux partial install", concat(argocdAll, []map[string]any{dep("flux-system", "source-controller", 1, 1)}), map[string]string{"argocd": "ready", "flux": "degraded"}},
		{"unrelated deployments only", []map[string]any{dep("apps", "web", 1, 1)}, map[string]string{"argocd": "notInstalled", "flux": "notInstalled"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := gitOpsEnginesFromDeployments(tc.items)
			if len(got) != 2 {
				t.Fatalf("expected 2 engines, got %+v", got)
			}
			for _, eng := range got {
				if eng.Status != tc.want[eng.Engine] {
					t.Errorf("engine %s: got status %q, want %q (deployments=%+v)", eng.Engine, eng.Status, tc.want[eng.Engine], eng.Deployments)
				}
				if len(eng.Deployments) != 3 {
					t.Errorf("engine %s: expected all 3 core deployments listed, got %d", eng.Engine, len(eng.Deployments))
				}
			}
		})
	}

	// A missing core deployment is listed as not-ready, not omitted.
	got := gitOpsEnginesFromDeployments([]map[string]any{dep("argocd", "argocd-server", 1, 1)})
	var argocd *K3sGitOpsEnginePulse
	for i := range got {
		if got[i].Engine == "argocd" {
			argocd = &got[i]
		}
	}
	if argocd == nil || argocd.Status != "degraded" {
		t.Fatalf("expected argocd degraded with only the server present, got %+v", argocd)
	}
	missing := 0
	for _, d := range argocd.Deployments {
		if !d.Ready {
			missing++
		}
	}
	if missing != 2 {
		t.Errorf("expected the 2 absent core deployments listed as not-ready, got %+v", argocd.Deployments)
	}
}

func TestK3sExplorerSecretRedactionAndDecode(t *testing.T) {
	setupFakeKubectlExplorerEnv(t)
	mgr := NewK3sManager()

	// ListResources must NEVER include secret values
	listResp, err := mgr.ListResources(context.Background(), "secrets", "apps", "")
	if err != nil || len(listResp.Items) != 1 {
		t.Fatalf("ListResources(secrets) failed: err=%v, resp=%+v", err, listResp)
	}
	if listResp.Items[0].Summary["dataCount"] != 1 {
		t.Errorf("expected dataCount=1, got %v", listResp.Items[0].Summary["dataCount"])
	}

	// InspectResource with decodeSecret=false MUST redact JSON, YAML, and last-applied annotation
	redacted, err := mgr.InspectResource(context.Background(), "secrets", "apps", "web-secret", false)
	if err != nil {
		t.Fatalf("InspectResource(decode=false) failed: %v", err)
	}
	if !redacted.SecretRedacted || len(redacted.DecodedSecretData) != 0 {
		t.Errorf("expected SecretRedacted=true and no DecodedSecretData")
	}
	if strings.Contains(redacted.Yaml, "c3VwZXItc2VjcmV0") || strings.Contains(redacted.Yaml, "secret-json-here") {
		t.Errorf("Secret YAML still contained unredacted data or last-applied annotation: %s", redacted.Yaml)
	}

	// InspectResource with decodeSecret=true MUST decode UTF-8 value cleanly
	decoded, err := mgr.InspectResource(context.Background(), "secrets", "apps", "web-secret", true)
	if err != nil {
		t.Fatalf("InspectResource(decode=true) failed: %v", err)
	}
	if decoded.DecodedSecretData["API_TOKEN"] != "super-secret-token-42" {
		t.Errorf("expected decoded API_TOKEN='super-secret-token-42', got %q", decoded.DecodedSecretData["API_TOKEN"])
	}
}

func TestK3sExplorerActionsLogsAndDiscovery(t *testing.T) {
	_, logFile := setupFakeKubectlExplorerEnv(t)
	mgr := NewK3sManager()

	apis, err := mgr.ListAPIResources(context.Background())
	if err != nil || len(apis) != 4 {
		t.Fatalf("ListAPIResources failed: err=%v, count=%d", err, len(apis))
	}
	if apis[2].Name != "certificates" || len(apis[2].ShortNames) != 2 || !apis[2].Namespaced {
		t.Errorf("unexpected parsed CRD entry: %+v", apis[2])
	}
	if apis[3].Namespaced != false {
		t.Errorf("expected clusterissuers Namespaced=false")
	}

	logsResp, err := mgr.GetPodLogs(context.Background(), K3sLogsRequest{
		Namespace: "apps", Resource: "deployments", Name: "web", Tail: 100,
	})
	if err != nil || logsResp.LinesCount != 1 {
		t.Fatalf("GetPodLogs failed: err=%v, resp=%+v", err, logsResp)
	}

	reps := 3
	actResp, err := mgr.ExecuteK3sAction(context.Background(), K3sActionRequest{
		Action: "scale", Resource: "deployments", Namespace: "apps", Name: "web", Replicas: &reps,
	})
	if err != nil || !actResp.Success {
		t.Fatalf("scale failed: err=%v, resp=%+v", err, actResp)
	}

	dryResp, err := mgr.ExecuteK3sAction(context.Background(), K3sActionRequest{
		Action: "apply-yaml", DryRun: true, Yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: test\n",
	})
	if err != nil || !dryResp.Success {
		t.Fatalf("apply-yaml dry-run failed: err=%v, resp=%+v", err, dryResp)
	}

	logBytes, _ := os.ReadFile(logFile)
	if !strings.Contains(string(logBytes), "scale deployment/web -n apps --replicas=3") {
		t.Errorf("expected scale invocation in log, got:\n%s", string(logBytes))
	}
	if !strings.Contains(string(logBytes), "apply -f - --dry-run=server") {
		t.Errorf("expected dry-run apply invocation in log, got:\n%s", string(logBytes))
	}
}

func TestK3sExplorerPulseFailsClosedWhenUnreachable(t *testing.T) {
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte("#!/bin/sh\necho 'connection refused' >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	mgr := NewK3sManager()
	pulse, err := mgr.GetClusterPulse(context.Background())
	if err != nil {
		t.Fatalf("expected fail-closed struct without fatal error, got %v", err)
	}
	if pulse.Available {
		t.Errorf("expected Available=false when kubectl fails")
	}
	if !strings.Contains(pulse.Error, "connection refused") {
		t.Errorf("expected connection refused in pulse.Error, got %q", pulse.Error)
	}
}

func TestK3sExplorerPulseTelemetryUpgrade(t *testing.T) {
	fixturesDir, _ := setupFakeKubectlExplorerEnv(t)

	writeFix := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fixturesDir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Nodes: one with DiskPressure + MemoryPressure and ephemeral-storage, one healthy with False pressure conditions
	writeFix("nodes.json", `{"items": [
		{
			"metadata": {"name": "node-pressured", "labels": {"node-role.kubernetes.io/control-plane": "true"}, "creationTimestamp": "2026-11-10T00:00:00Z"},
			"spec": {"unschedulable": false},
			"status": {
				"conditions": [
					{"type": "Ready", "status": "True"},
					{"type": "DiskPressure", "status": "True", "reason": "KubeletHasDiskPressure"},
					{"type": "MemoryPressure", "status": "True", "reason": "KubeletHasInsufficientMemory"},
					{"type": "PIDPressure", "status": "False"}
				],
				"addresses": [{"type": "InternalIP", "address": "10.80.0.10"}],
				"capacity": {"cpu": "8", "memory": "16Gi", "ephemeral-storage": "100Gi", "pods": "110"},
				"allocatable": {"cpu": "7800m", "memory": "15Gi", "ephemeral-storage": "90Gi", "pods": "110"},
				"nodeInfo": {"kubeletVersion": "v1.32.3+k3s1"}
			}
		},
		{
			"metadata": {"name": "node-clean", "labels": {}, "creationTimestamp": "2026-11-10T00:00:00Z"},
			"spec": {"unschedulable": false},
			"status": {
				"conditions": [
					{"type": "Ready", "status": "True"},
					{"type": "DiskPressure", "status": "False"},
					{"type": "NetworkUnavailable", "status": "False"}
				],
				"addresses": [{"type": "InternalIP", "address": "10.80.0.11"}],
				"capacity": {"cpu": "4", "memory": "8Gi", "ephemeral-storage": "50Gi", "pods": "110"},
				"allocatable": {"cpu": "3800m", "memory": "7Gi", "ephemeral-storage": "45Gi", "pods": "110"},
				"nodeInfo": {"kubeletVersion": "v1.32.3+k3s1"}
			}
		}
	]}`)

	// Pods covering: healthy Running, Succeeded, Running-but-NotReady, Pending/Unschedulable (0 restarts),
	// Pending/ImagePullBackOff (0 restarts), Running/CrashLoopBackOff (5 restarts), Init-stuck (1 restart), Failed/Evicted (0 restarts)
	writeFix("pods.json", `{"items": [
		{
			"metadata": {"name": "healthy-ok", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"nodeName": "node-clean", "containers": [{"name": "app"}]},
			"status": {"phase": "Running", "containerStatuses": [{"name": "app", "ready": true, "restartCount": 0}]}
		},
		{
			"metadata": {"name": "batch-done", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"nodeName": "node-clean", "containers": [{"name": "job"}]},
			"status": {"phase": "Succeeded", "containerStatuses": [{"name": "job", "ready": false, "restartCount": 0, "state": {"terminated": {"reason": "Completed", "exitCode": 0}}}]}
		},
		{
			"metadata": {"name": "running-not-ready", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"nodeName": "node-clean", "containers": [{"name": "app"}]},
			"status": {
				"phase": "Running",
				"containerStatuses": [{"name": "app", "ready": false, "restartCount": 0}],
				"conditions": [{"type": "Ready", "status": "False", "reason": "ContainersNotReady", "message": "containers with unready status: [app]"}]
			}
		},
		{
			"metadata": {"name": "pending-unsched", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"containers": [{"name": "app"}]},
			"status": {
				"phase": "Pending",
				"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "0/2 nodes are available: 2 Insufficient memory."}]
			}
		},
		{
			"metadata": {"name": "img-pull-zero", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"nodeName": "node-clean", "containers": [{"name": "app"}]},
			"status": {
				"phase": "Pending",
				"containerStatuses": [{"name": "app", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff", "message": "Back-off pulling image bad/img:latest"}}}]
			}
		},
		{
			"metadata": {"name": "crash-looper", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"nodeName": "node-pressured", "containers": [{"name": "app"}]},
			"status": {
				"phase": "Running",
				"containerStatuses": [{"name": "app", "ready": false, "restartCount": 5, "state": {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off 5m0s restarting failed container"}}}]
			}
		},
		{
			"metadata": {"name": "init-stuck", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"nodeName": "node-clean", "containers": [{"name": "app"}]},
			"status": {
				"phase": "Pending",
				"initContainerStatuses": [{"name": "init-db", "ready": false, "restartCount": 1, "state": {"waiting": {"reason": "ErrImagePull", "message": "pull access denied"}}}]
			}
		},
		{
			"metadata": {"name": "evicted-pod", "namespace": "apps", "creationTimestamp": "2026-11-18T12:00:00Z"},
			"spec": {"nodeName": "node-pressured", "containers": [{"name": "app"}]},
			"status": {
				"phase": "Failed",
				"reason": "Evicted",
				"message": "The node was low on resource: ephemeral-storage."
			}
		}
	]}`)

	// PVs: Bound, Released, Failed
	writeFix("pv.json", `{"items": [
		{
			"metadata": {"name": "pv-bound"},
			"spec": {
				"capacity": {"storage": "20Gi"},
				"storageClassName": "axonwall-replicated-ha",
				"persistentVolumeReclaimPolicy": "Delete",
				"claimRef": {"namespace": "apps", "name": "web-pvc"}
			},
			"status": {"phase": "Bound"}
		},
		{
			"metadata": {"name": "pv-released"},
			"spec": {
				"capacity": {"storage": "10Gi"},
				"storageClassName": "local-path",
				"persistentVolumeReclaimPolicy": "Retain",
				"claimRef": {"namespace": "legacy", "name": "old-pvc"}
			},
			"status": {"phase": "Released"}
		},
		{
			"metadata": {"name": "pv-failed"},
			"spec": {
				"capacity": {"storage": "5Gi"},
				"storageClassName": "local-path",
				"persistentVolumeReclaimPolicy": "Retain"
			},
			"status": {"phase": "Failed"}
		}
	]}`)

	mgr := NewK3sManager()
	pulse, err := mgr.GetClusterPulse(context.Background())
	if err != nil {
		t.Fatalf("GetClusterPulse error: %v", err)
	}

	// Counts checks
	if pulse.Counts.PodsNotReady != 2 {
		t.Errorf("Counts.PodsNotReady = %d, want 2 (running-not-ready + crash-looper)", pulse.Counts.PodsNotReady)
	}
	if pulse.Counts.PodsUnhealthy != 6 {
		t.Errorf("Counts.PodsUnhealthy = %d, want 6", pulse.Counts.PodsUnhealthy)
	}
	if pulse.Counts.NodesWithPressure != 1 {
		t.Errorf("Counts.NodesWithPressure = %d, want 1", pulse.Counts.NodesWithPressure)
	}
	if pulse.Counts.PvsTotal != 3 || pulse.Counts.PvsReleased != 1 || pulse.Counts.PvsFailed != 1 {
		t.Errorf("PV counts = total:%d released:%d failed:%d, want 3/1/1", pulse.Counts.PvsTotal, pulse.Counts.PvsReleased, pulse.Counts.PvsFailed)
	}

	// Node ephemeral storage & pressure conditions
	if len(pulse.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(pulse.Nodes))
	}
	n0 := pulse.Nodes[0]
	if n0.EphemeralStorageCapacityBytes != 100*1024*1024*1024 || n0.EphemeralStorageAllocatableBytes != 90*1024*1024*1024 {
		t.Errorf("node-pressured ephemeral storage = %d/%d, want 100Gi/90Gi", n0.EphemeralStorageCapacityBytes, n0.EphemeralStorageAllocatableBytes)
	}
	if len(n0.PressureConditions) != 2 || n0.PressureConditions[0] != "DiskPressure" || n0.PressureConditions[1] != "MemoryPressure" {
		t.Errorf("node-pressured PressureConditions = %v, want [DiskPressure MemoryPressure]", n0.PressureConditions)
	}
	n1 := pulse.Nodes[1]
	if len(n1.PressureConditions) != 0 || n1.PressureConditions == nil {
		t.Errorf("node-clean PressureConditions = %#v, want non-nil empty slice", n1.PressureConditions)
	}

	// UnhealthyPods order (restarts desc, then name asc) and Reason/Message extraction
	if len(pulse.UnhealthyPods) != 6 {
		t.Fatalf("expected 6 unhealthyPods, got %d: %+v", len(pulse.UnhealthyPods), pulse.UnhealthyPods)
	}
	wantOrder := []struct {
		name     string
		restarts int
		reason   string
		msgSub   string
	}{
		{"crash-looper", 5, "CrashLoopBackOff", "back-off 5m0s"},
		{"init-stuck", 1, "ErrImagePull", "pull access denied"},
		{"evicted-pod", 0, "Evicted", "ephemeral-storage"},
		{"img-pull-zero", 0, "ImagePullBackOff", "Back-off pulling image"},
		{"pending-unsched", 0, "Unschedulable", "Insufficient memory"},
		{"running-not-ready", 0, "ContainersNotReady", "unready status"},
	}
	for i, want := range wantOrder {
		got := pulse.UnhealthyPods[i]
		if got.Name != want.name || got.Restarts != want.restarts || got.Reason != want.reason || !strings.Contains(got.Message, want.msgSub) {
			t.Errorf("unhealthyPods[%d] = %+v, want name=%s restarts=%d reason=%s msg~=%q", i, got, want.name, want.restarts, want.reason, want.msgSub)
		}
	}

	// PvsSummary checks
	if len(pulse.PvsSummary) != 3 {
		t.Fatalf("expected 3 pvsSummary, got %d", len(pulse.PvsSummary))
	}
	if pulse.PvsSummary[0].Name != "pv-bound" || pulse.PvsSummary[0].CapacityBytes != 20*1024*1024*1024 || pulse.PvsSummary[0].Claim != "apps/web-pvc" || pulse.PvsSummary[0].ReclaimPolicy != "Delete" {
		t.Errorf("unexpected pv-bound summary: %+v", pulse.PvsSummary[0])
	}
	if pulse.PvsSummary[2].Name != "pv-failed" || pulse.PvsSummary[2].Claim != "" || pulse.PvsSummary[2].Phase != "Failed" {
		t.Errorf("unexpected pv-failed summary: %+v", pulse.PvsSummary[2])
	}

	// Verify exact JSON contract keys
	raw, err := json.Marshal(pulse)
	if err != nil {
		t.Fatalf("json.Marshal(pulse) failed: %v", err)
	}
	jsonStr := string(raw)
	for _, key := range []string{
		`"podsNotReady":2`,
		`"podsUnhealthy":6`,
		`"nodesWithPressure":1`,
		`"pvsReleased":1`,
		`"pvsFailed":1`,
		`"ephemeralStorageCapacityBytes":`,
		`"ephemeralStorageAllocatableBytes":`,
		`"pressureConditions":["DiskPressure","MemoryPressure"]`,
		`"unhealthyPods":[`,
		`"warningEvents":[`,
		`"pvsSummary":[`,
		`"reclaimPolicy":"Delete"`,
	} {
		if !strings.Contains(jsonStr, key) {
			t.Errorf("marshaled pulse JSON missing expected fragment %s", key)
		}
	}
}

func TestK3sExplorerPulseCapsAndWarningIsolation(t *testing.T) {
	fixturesDir, _ := setupFakeKubectlExplorerEnv(t)

	// 1. Generate 60 unhealthy pods (0 restarts) to verify UnhealthyPods caps at 50 while Counts.PodsUnhealthy == 60
	var podItems []map[string]any
	for i := 0; i < 60; i++ {
		podItems = append(podItems, map[string]any{
			"metadata": map[string]any{
				"name":              fmt.Sprintf("broken-%02d", i),
				"namespace":         "apps",
				"creationTimestamp": "2026-11-18T12:00:00Z",
			},
			"spec": map[string]any{
				"containers": []map[string]any{{"name": "app"}},
			},
			"status": map[string]any{
				"phase": "Pending",
				"containerStatuses": []map[string]any{{
					"name":         "app",
					"ready":        false,
					"restartCount": 0,
					"state": map[string]any{
						"waiting": map[string]any{
							"reason":  "ImagePullBackOff",
							"message": "pull failed",
						},
					},
				}},
			},
		})
	}
	podsBytes, _ := json.Marshal(map[string]any{"items": podItems})
	if err := os.WriteFile(filepath.Join(fixturesDir, "pods.json"), podsBytes, 0644); err != nil {
		t.Fatal(err)
	}

	// 2. Generate 120 newer Normal events and 55 older Warning events so Normal bursts would evict all Warnings from RecentEvents (top 100),
	//    while WarningEvents preserves the newest 50 Warnings.
	var evItems []map[string]any
	for i := 0; i < 120; i++ {
		evItems = append(evItems, map[string]any{
			"type":           "Normal",
			"reason":         "Pulled",
			"metadata":       map[string]any{"namespace": "apps"},
			"involvedObject": map[string]any{"kind": "Pod", "name": fmt.Sprintf("ok-%03d", i)},
			"message":        "Normal burst event",
			"count":          1,
			"lastTimestamp":  fmt.Sprintf("2026-11-20T12:%02d:%02dZ", i/60, i%60),
			"source":         map[string]any{"component": "kubelet"},
		})
	}
	for i := 0; i < 55; i++ {
		evItems = append(evItems, map[string]any{
			"type":           "Warning",
			"reason":         "FailedScheduling",
			"metadata":       map[string]any{"namespace": "apps"},
			"involvedObject": map[string]any{"kind": "Pod", "name": fmt.Sprintf("warn-pod-%02d", i)},
			"message":        "Insufficient cpu",
			"count":          1,
			"lastTimestamp":  fmt.Sprintf("2026-11-19T10:00:%02dZ", i),
			"source":         map[string]any{"component": "default-scheduler"},
		})
	}
	evBytes, _ := json.Marshal(map[string]any{"items": evItems})
	if err := os.WriteFile(filepath.Join(fixturesDir, "events.json"), evBytes, 0644); err != nil {
		t.Fatal(err)
	}

	mgr := NewK3sManager()
	pulse, err := mgr.GetClusterPulse(context.Background())
	if err != nil {
		t.Fatalf("GetClusterPulse error: %v", err)
	}

	if pulse.Counts.PodsUnhealthy != 60 {
		t.Errorf("Counts.PodsUnhealthy = %d, want 60", pulse.Counts.PodsUnhealthy)
	}
	if len(pulse.UnhealthyPods) != 50 {
		t.Errorf("len(UnhealthyPods) = %d, want 50 (capped)", len(pulse.UnhealthyPods))
	}
	if pulse.UnhealthyPods[0].Name != "broken-00" || pulse.UnhealthyPods[49].Name != "broken-49" {
		t.Errorf("unexpected UnhealthyPods sort/cap boundaries: first=%s last=%s", pulse.UnhealthyPods[0].Name, pulse.UnhealthyPods[49].Name)
	}

	if pulse.Counts.NormalEventsCount != 120 || pulse.Counts.WarningEventsCount != 55 {
		t.Errorf("event counts = normal:%d warning:%d, want 120/55", pulse.Counts.NormalEventsCount, pulse.Counts.WarningEventsCount)
	}
	if len(pulse.RecentEvents) != 100 {
		t.Errorf("len(RecentEvents) = %d, want 100", len(pulse.RecentEvents))
	}
	// All 100 RecentEvents should be Normal because Normal burst is newer
	for _, ev := range pulse.RecentEvents {
		if ev.Type != "Normal" {
			t.Fatalf("expected Normal burst to fill RecentEvents, found %+v", ev)
		}
	}
	// Dedicated WarningEvents must retain top 50 newest Warnings
	if len(pulse.WarningEvents) != 50 {
		t.Fatalf("len(WarningEvents) = %d, want 50", len(pulse.WarningEvents))
	}
	if pulse.WarningEvents[0].InvolvedName != "warn-pod-54" || pulse.WarningEvents[49].InvolvedName != "warn-pod-05" {
		t.Errorf("WarningEvents not sorted newest-first or capped properly: first=%s last=%s", pulse.WarningEvents[0].InvolvedName, pulse.WarningEvents[49].InvolvedName)
	}
}
