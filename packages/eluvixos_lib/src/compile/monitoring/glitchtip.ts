import {
  GlitchTipConfigSchema,
  type DesiredState,
  type GlitchTipConfig,
} from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import {
  buildUnboundLocalDataOverride,
  resolveApplianceLanIp,
  yamlStr,
} from '../k3s/helpers.js';

export interface CompiledGlitchTipBundle {
  enabled: boolean;
  config: GlitchTipConfig;
  k3sManifestYaml: string;
  unboundConf: string;
}

/**
 * Compiles GlitchTip (Sentry-SDK-compatible error tracking) K3s manifests.
 * Uses fail-closed defaults (`ENABLE_USER_REGISTRATION=False`).
 */
export function compileGlitchTipBundle(
  state?: Partial<DesiredState> | null,
): CompiledGlitchTipBundle {
  const safeState = state ?? {};
  const parsed = GlitchTipConfigSchema.parse(safeState.glitchtip ?? {});
  const enabled = Boolean(
    safeState.glitchtip?.enabled ?? isPluginEnabled('glitchtip', safeState),
  );
  const cfg: GlitchTipConfig = { ...parsed, enabled };
  const ns = cfg.namespace;

  const docs: string[] = [
    `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ${ns}`,
    [
      `apiVersion: v1`,
      `kind: Secret`,
      `metadata:\n  name: glitchtip-secrets\n  namespace: ${ns}`,
      `type: Opaque`,
      `stringData:`,
      `  POSTGRES_PASSWORD: "__AXONWALL_GLITCHTIP_POSTGRES_PASSWORD__"`,
      `  SECRET_KEY: "__AXONWALL_GLITCHTIP_SECRET_KEY__"`,
      `  DATABASE_URL: "postgres://glitchtip:__AXONWALL_GLITCHTIP_POSTGRES_PASSWORD__@glitchtip-postgres.${ns}.svc.cluster.local:5432/glitchtip"`,
    ].join('\n'),
    [
      `apiVersion: apps/v1`,
      `kind: StatefulSet`,
      `metadata:\n  name: glitchtip-postgres\n  namespace: ${ns}`,
      `spec:`,
      `  serviceName: glitchtip-postgres`,
      `  replicas: 1`,
      `  selector:\n    matchLabels:\n      app: glitchtip-postgres`,
      `  template:`,
      `    metadata:\n      labels:\n        app: glitchtip-postgres`,
      `    spec:`,
      `      containers:`,
      `        - name: postgres`,
      `          image: postgres:16-alpine`,
      `          env:`,
      `            - name: POSTGRES_USER\n              value: glitchtip`,
      `            - name: POSTGRES_DB\n              value: glitchtip`,
      `            - name: POSTGRES_PASSWORD\n              valueFrom:\n                secretKeyRef:\n                  name: glitchtip-secrets\n                  key: POSTGRES_PASSWORD`,
      `          ports:\n            - containerPort: 5432`,
      `          volumeMounts:\n            - name: pgdata\n              mountPath: /var/lib/postgresql/data`,
      `  volumeClaimTemplates:`,
      `    - metadata:\n        name: pgdata`,
      `      spec:`,
      `        accessModes: ["ReadWriteOnce"]`,
      `        storageClassName: ${yamlStr(cfg.storageClass)}`,
      `        resources:\n          requests:\n            storage: ${cfg.postgresStorageSize}`,
    ].join('\n'),
    [
      `apiVersion: v1`,
      `kind: Service`,
      `metadata:\n  name: glitchtip-postgres\n  namespace: ${ns}`,
      `spec:`,
      `  selector:\n    app: glitchtip-postgres`,
      `  ports:\n    - port: 5432\n      targetPort: 5432`,
    ].join('\n'),
    [
      `apiVersion: apps/v1`,
      `kind: Deployment`,
      `metadata:\n  name: glitchtip-valkey\n  namespace: ${ns}`,
      `spec:`,
      `  replicas: 1`,
      `  selector:\n    matchLabels:\n      app: glitchtip-valkey`,
      `  template:`,
      `    metadata:\n      labels:\n        app: glitchtip-valkey`,
      `    spec:`,
      `      containers:`,
      `        - name: valkey`,
      `          image: valkey/valkey:8-alpine`,
      `          ports:\n            - containerPort: 6379`,
    ].join('\n'),
    [
      `apiVersion: v1`,
      `kind: Service`,
      `metadata:\n  name: glitchtip-valkey\n  namespace: ${ns}`,
      `spec:`,
      `  selector:\n    app: glitchtip-valkey`,
      `  ports:\n    - port: 6379\n      targetPort: 6379`,
    ].join('\n'),
    [
      `apiVersion: apps/v1`,
      `kind: Deployment`,
      `metadata:\n  name: glitchtip-web\n  namespace: ${ns}`,
      `spec:`,
      `  replicas: 1`,
      `  selector:\n    matchLabels:\n      app: glitchtip-web`,
      `  template:`,
      `    metadata:\n      labels:\n        app: glitchtip-web`,
      `    spec:`,
      `      containers:`,
      `        - name: glitchtip`,
      `          image: glitchtip/glitchtip:v4.2`,
      `          ports:\n            - containerPort: 8080`,
      `          env:`,
      `            - name: DATABASE_URL\n              valueFrom:\n                secretKeyRef:\n                  name: glitchtip-secrets\n                  key: DATABASE_URL`,
      `            - name: SECRET_KEY\n              valueFrom:\n                secretKeyRef:\n                  name: glitchtip-secrets\n                  key: SECRET_KEY`,
      `            - name: REDIS_URL\n              value: redis://glitchtip-valkey.${ns}.svc.cluster.local:6379/0`,
      `            - name: GLITCHTIP_DOMAIN\n              value: ${yamlStr(`https://${cfg.hostname}`)}`,
      `            - name: DEFAULT_FROM_EMAIL\n              value: ${yamlStr(cfg.defaultFromEmail)}`,
      `            - name: ENABLE_USER_REGISTRATION\n              value: ${yamlStr(cfg.enableRegistration ? 'True' : 'False')}`,
      `            - name: ENABLE_OPEN_USER_REGISTRATION\n              value: ${yamlStr(cfg.enableRegistration ? 'True' : 'False')}`,
      `          readinessProbe:`,
      `            httpGet:\n              path: /_health/\n              port: 8080`,
      `            initialDelaySeconds: 20`,
      `            periodSeconds: 15`,
    ].join('\n'),
    [
      `apiVersion: apps/v1`,
      `kind: Deployment`,
      `metadata:\n  name: glitchtip-worker\n  namespace: ${ns}`,
      `spec:`,
      `  replicas: 1`,
      `  selector:\n    matchLabels:\n      app: glitchtip-worker`,
      `  template:`,
      `    metadata:\n      labels:\n        app: glitchtip-worker`,
      `    spec:`,
      `      containers:`,
      `        - name: worker`,
      `          image: glitchtip/glitchtip:v4.2`,
      `          command: ["./bin/run-celery-with-beat.sh"]`,
      `          env:`,
      `            - name: DATABASE_URL\n              valueFrom:\n                secretKeyRef:\n                  name: glitchtip-secrets\n                  key: DATABASE_URL`,
      `            - name: SECRET_KEY\n              valueFrom:\n                secretKeyRef:\n                  name: glitchtip-secrets\n                  key: SECRET_KEY`,
      `            - name: REDIS_URL\n              value: redis://glitchtip-valkey.${ns}.svc.cluster.local:6379/0`,
      `            - name: GLITCHTIP_DOMAIN\n              value: ${yamlStr(`https://${cfg.hostname}`)}`,
    ].join('\n'),
    [
      `apiVersion: v1`,
      `kind: Service`,
      `metadata:\n  name: glitchtip-web\n  namespace: ${ns}`,
      `spec:`,
      `  selector:\n    app: glitchtip-web`,
      `  ports:\n    - port: 8080\n      targetPort: 8080`,
    ].join('\n'),
  ];

  if (cfg.ingressEnabled) {
    docs.push(
      [
        `apiVersion: networking.k8s.io/v1`,
        `kind: Ingress`,
        `metadata:`,
        `  name: glitchtip`,
        `  namespace: ${ns}`,
        `  annotations:\n    cert-manager.io/cluster-issuer: ${yamlStr(cfg.tlsIssuer)}`,
        `spec:`,
        `  ingressClassName: traefik`,
        `  tls:`,
        `    - hosts:\n        - ${yamlStr(cfg.hostname)}\n      secretName: glitchtip-tls`,
        `  rules:`,
        `    - host: ${yamlStr(cfg.hostname)}`,
        `      http:`,
        `        paths:`,
        `          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: glitchtip-web\n                port:\n                  number: 8080`,
      ].join('\n'),
    );
  }

  const lanIp = resolveApplianceLanIp(safeState) || '127.0.0.1';
  const unboundConf = cfg.syncUnboundDns
    ? buildUnboundLocalDataOverride('GlitchTip error tracking portal', cfg.hostname, lanIp)
    : '';

  return {
    enabled,
    config: cfg,
    k3sManifestYaml: docs.join('\n---\n'),
    unboundConf,
  };
}
