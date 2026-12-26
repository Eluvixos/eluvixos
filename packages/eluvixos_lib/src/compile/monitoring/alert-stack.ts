import {
  AlertStackConfigSchema,
  type AlertStackConfig,
  type DesiredState,
} from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import {
  buildUnboundLocalDataOverride,
  indentMultiline,
  resolveApplianceLanIp,
  yamlStr,
} from '../k3s/helpers.js';

export interface CompiledAlertStackBundle {
  enabled: boolean;
  config: AlertStackConfig;
  alertmanagerConfigYaml: string;
  vmAlertRulesYaml: string;
  k3sManifestYaml: string;
  unboundConf: string;
}

/**
 * Compiles Alertmanager + vmalert + K8s Event Watcher (`alert-stack`) plugin manifests.
 */
export function compileAlertStackBundle(
  state?: Partial<DesiredState> | null,
): CompiledAlertStackBundle {
  const safeState = state ?? {};
  const parsed = AlertStackConfigSchema.parse(safeState.alertStack ?? {});
  const enabled = Boolean(
    safeState.alertStack?.enabled ?? isPluginEnabled('alert-stack', safeState),
  );
  const cfg: AlertStackConfig = { ...parsed, enabled };
  const ns = cfg.namespace;

  const ntfyTopic = safeState.gatusNtfy?.ntfyTopic || 'axonwall-alerts';
  const ntfyTarget =
    cfg.ntfyWebhookUrl || `http://ntfy.${ns}.svc.cluster.local/${ntfyTopic}`;

  const webhookReceivers: string[] = [
    `    webhook_configs:`,
    `      - url: ${yamlStr(ntfyTarget)}`,
    `        send_resolved: true`,
  ];
  if (cfg.discordWebhookUrl) {
    webhookReceivers.push(
      `    discord_configs:`,
      `      - webhook_url: ${yamlStr(cfg.discordWebhookUrl)}`,
    );
  }
  if (cfg.slackWebhookUrl) {
    webhookReceivers.push(
      `    slack_configs:`,
      `      - api_url: ${yamlStr(cfg.slackWebhookUrl)}`,
    );
  }

  const alertmanagerConfigYaml = [
    `global:`,
    `  resolve_timeout: 5m`,
    `route:`,
    `  group_by: ['alertname', 'namespace', 'severity']`,
    `  group_wait: 15s`,
    `  group_interval: 2m`,
    `  repeat_interval: 4h`,
    `  receiver: 'axonwall-ntfy'`,
    `receivers:`,
    `  - name: 'axonwall-ntfy'`,
    ...webhookReceivers,
    `inhibit_rules:`,
    `  - source_matchers: ['severity = "critical"']`,
    `    target_matchers: ['severity = "warning"']`,
    `    equal: ['namespace', 'instance']`,
  ].join('\n');

  const vmAlertRulesYaml = [
    `groups:`,
    `  - name: axonwall-infrastructure`,
    `    interval: 30s`,
    `    rules:`,
    `      - alert: AxonwallNodeDown`,
    `        expr: up == 0`,
    `        for: 1m`,
    `        labels: { severity: critical }`,
    `        annotations:`,
    `          summary: "Target {{ $labels.instance }} is down"`,
    `      - alert: AxonwallDiskHigh`,
    `        expr: (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}) > 0.85`,
    `        for: 5m`,
    `        labels: { severity: warning }`,
    `        annotations:`,
    `          summary: "Root filesystem >85% full on {{ $labels.instance }}"`,
    `      - alert: AxonwallPodCrashLooping`,
    `        expr: increase(kube_pod_container_status_restarts_total[15m]) > 3`,
    `        for: 2m`,
    `        labels: { severity: critical }`,
    `        annotations:`,
    `          summary: "Pod {{ $labels.namespace }}/{{ $labels.pod }} crashlooping"`,
    `      - alert: AxonwallCertExpiringSoon`,
    `        expr: (certmanager_certificate_expiration_timestamp_seconds - time()) < 604800`,
    `        for: 10m`,
    `        labels: { severity: warning }`,
    `        annotations:`,
    `          summary: "TLS cert {{ $labels.namespace }}/{{ $labels.name }} expiring within 7d"`,
  ].join('\n');

  const docs: string[] = [
    `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ${ns}`,
    [
      `apiVersion: v1`,
      `kind: ConfigMap`,
      `metadata:\n  name: alertmanager-config\n  namespace: ${ns}`,
      `data:`,
      `  alertmanager.yml: |`,
      indentMultiline(alertmanagerConfigYaml, 4),
    ].join('\n'),
    [
      `apiVersion: apps/v1`,
      `kind: Deployment`,
      `metadata:\n  name: alertmanager\n  namespace: ${ns}`,
      `spec:`,
      `  replicas: 1`,
      `  selector:\n    matchLabels:\n      app: alertmanager`,
      `  template:`,
      `    metadata:\n      labels:\n        app: alertmanager`,
      `    spec:`,
      `      containers:`,
      `        - name: alertmanager`,
      `          image: prom/alertmanager:v0.28.1`,
      `          args: ["--config.file=/etc/alertmanager/alertmanager.yml", "--storage.path=/alertmanager"]`,
      `          ports:\n            - containerPort: 9093`,
      `          volumeMounts:\n            - name: cfg\n              mountPath: /etc/alertmanager\n            - name: data\n              mountPath: /alertmanager`,
      `      volumes:`,
      `        - name: cfg\n          configMap:\n            name: alertmanager-config`,
      `        - name: data\n          emptyDir: {}`,
    ].join('\n'),
    [
      `apiVersion: v1`,
      `kind: Service`,
      `metadata:\n  name: alertmanager\n  namespace: ${ns}`,
      `spec:`,
      `  selector:\n    app: alertmanager`,
      `  ports:\n    - port: 9093\n      targetPort: 9093`,
    ].join('\n'),
  ];

  if (cfg.enableVmAlert) {
    docs.push(
      [
        `apiVersion: v1`,
        `kind: ConfigMap`,
        `metadata:\n  name: vmalert-rules\n  namespace: ${ns}`,
        `data:`,
        `  rules.yml: |`,
        indentMultiline(vmAlertRulesYaml, 4),
      ].join('\n'),
      [
        `apiVersion: apps/v1`,
        `kind: Deployment`,
        `metadata:\n  name: vmalert\n  namespace: ${ns}`,
        `spec:`,
        `  replicas: 1`,
        `  selector:\n    matchLabels:\n      app: vmalert`,
        `  template:`,
        `    metadata:\n      labels:\n        app: vmalert`,
        `    spec:`,
        `      containers:`,
        `        - name: vmalert`,
        `          image: victoriametrics/vmalert:v1.112.0`,
        `          args:`,
        `            - -rule=/etc/vmalert/rules.yml`,
        `            - -datasource.url=${cfg.victoriaMetricsUrl}`,
        `            - -notifier.url=http://alertmanager.${ns}.svc.cluster.local:9093`,
        `          volumeMounts:\n            - name: rules\n              mountPath: /etc/vmalert`,
        `      volumes:\n        - name: rules\n          configMap:\n            name: vmalert-rules`,
      ].join('\n'),
    );
  }

  if (cfg.enableK8sEventWatcher) {
    const watcherScript = [
      `#!/bin/sh`,
      `set -eu`,
      `TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)`,
      `CACERT=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`,
      `API="https://kubernetes.default.svc"`,
      `PODS=$(wget -qO- --ca-certificate="$CACERT" --header="Authorization: Bearer $TOKEN" "$API/api/v1/pods" | grep -oE '"reason":"(CrashLoopBackOff|ImagePullBackOff|ErrImagePull|OOMKilled)"' | sort -u || true)`,
      `CERTS=$(wget -qO- --ca-certificate="$CACERT" --header="Authorization: Bearer $TOKEN" "$API/apis/cert-manager.io/v1/certificates" 2>/dev/null | grep -oE '"status":"False"' | head -n 5 || true)`,
      `MSG=""`,
      `[ -n "$PODS" ] && MSG="$MSG Pods: $PODS"`,
      `[ -n "$CERTS" ] && MSG="$MSG UnreadyCerts: $CERTS"`,
      `if [ -n "$MSG" ]; then`,
      `  wget -qO- --post-data="$MSG" --header="Title: K3s Cluster Alert" --header="Priority: high" -- "$NTFY_TARGET_URL" >/dev/null 2>&1 || true`,
      `fi`,
    ].join('\n');

    docs.push(
      `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: k8s-event-watcher\n  namespace: ${ns}`,
      [
        `apiVersion: rbac.authorization.k8s.io/v1`,
        `kind: ClusterRole`,
        `metadata:\n  name: axonwall-k8s-event-watcher`,
        `rules:`,
        `  - apiGroups: [""]\n    resources: ["pods", "events"]\n    verbs: ["get", "list"]`,
        `  - apiGroups: ["cert-manager.io"]\n    resources: ["certificates"]\n    verbs: ["get", "list"]`,
      ].join('\n'),
      [
        `apiVersion: rbac.authorization.k8s.io/v1`,
        `kind: ClusterRoleBinding`,
        `metadata:\n  name: axonwall-k8s-event-watcher`,
        `roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: axonwall-k8s-event-watcher`,
        `subjects:\n  - kind: ServiceAccount\n    name: k8s-event-watcher\n    namespace: ${ns}`,
      ].join('\n'),
      [
        `apiVersion: v1`,
        `kind: ConfigMap`,
        `metadata:\n  name: k8s-event-watcher-script\n  namespace: ${ns}`,
        `data:`,
        `  watch.sh: |`,
        indentMultiline(watcherScript, 4),
      ].join('\n'),
      [
        `apiVersion: batch/v1`,
        `kind: CronJob`,
        `metadata:\n  name: k8s-event-watcher\n  namespace: ${ns}`,
        `spec:`,
        `  schedule: "*/5 * * * *"`,
        `  concurrencyPolicy: Forbid`,
        `  successfulJobsHistoryLimit: 1`,
        `  failedJobsHistoryLimit: 2`,
        `  jobTemplate:`,
        `    spec:`,
        `      template:`,
        `        spec:`,
        `          serviceAccountName: k8s-event-watcher`,
        `          restartPolicy: OnFailure`,
        `          containers:`,
        `            - name: watcher`,
        `              image: alpine:3.21`,
        `              command: ["/bin/sh", "/scripts/watch.sh"]`,
        `              env:`,
        `                - name: NTFY_TARGET_URL`,
        `                  value: ${yamlStr(ntfyTarget)}`,
        `              volumeMounts:\n                - name: script\n                  mountPath: /scripts`,
        `          volumes:\n            - name: script\n              configMap:\n                name: k8s-event-watcher-script\n                defaultMode: 0755`,
      ].join('\n'),
    );
  }

  if (cfg.ingressEnabled) {
    docs.push(
      [
        `apiVersion: networking.k8s.io/v1`,
        `kind: Ingress`,
        `metadata:`,
        `  name: alertmanager`,
        `  namespace: ${ns}`,
        `  annotations:\n    cert-manager.io/cluster-issuer: ${yamlStr(cfg.tlsIssuer)}`,
        `spec:`,
        `  ingressClassName: traefik`,
        `  tls:`,
        `    - hosts:\n        - ${yamlStr(cfg.alertmanagerHostname)}\n      secretName: alertmanager-tls`,
        `  rules:`,
        `    - host: ${yamlStr(cfg.alertmanagerHostname)}`,
        `      http:`,
        `        paths:`,
        `          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: alertmanager\n                port:\n                  number: 9093`,
      ].join('\n'),
    );
  }

  const lanIp = resolveApplianceLanIp(safeState) || '127.0.0.1';
  const unboundConf = cfg.syncUnboundDns
    ? buildUnboundLocalDataOverride('Alertmanager dashboard', cfg.alertmanagerHostname, lanIp)
    : '';

  return {
    enabled,
    config: cfg,
    alertmanagerConfigYaml,
    vmAlertRulesYaml,
    k3sManifestYaml: docs.join('\n---\n'),
    unboundConf,
  };
}
