import {
  GatusNtfyConfigSchema,
  type DesiredState,
  type GatusEndpoint,
  type GatusNtfyConfig,
} from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import {
  buildUnboundLocalDataOverride,
  indentMultiline,
  resolveApplianceLanIp,
  yamlStr,
} from '../k3s/helpers.js';

export interface CompiledGatusNtfyBundle {
  enabled: boolean;
  config: GatusNtfyConfig;
  endpoints: GatusEndpoint[];
  gatusConfigYaml: string;
  k3sManifestYaml: string;
  unboundConf: string;
}

function discoverEndpoints(
  state: Partial<DesiredState>,
  cfg: GatusNtfyConfig,
): GatusEndpoint[] {
  if (!cfg.autoDiscoverFromState) return [...cfg.endpoints];

  const discovered: GatusEndpoint[] = [];
  const seenUrls = new Set<string>();
  const addEndpoint = (ep: GatusEndpoint) => {
    if (seenUrls.has(ep.url)) return;
    seenUrls.add(ep.url);
    discovered.push(ep);
  };

  const lanIp = resolveApplianceLanIp(state);
  if (lanIp) {
    addEndpoint({
      name: 'OpenLDAP LDAPS',
      group: 'identity',
      url: `tcp://${lanIp}:636`,
      interval: cfg.probeInterval,
      conditions: ['[CONNECTED] == true'],
      clientInsecure: false,
    });
  }

  for (const vi of state.ha?.vrrpInstances ?? []) {
    for (const addr of vi.virtualIps ?? []) {
      const ip = addr.split('/')[0]?.trim();
      if (!ip) continue;
      addEndpoint({
        name: `VIP ${vi.name} (${ip})`,
        group: 'ha-vip',
        url: `icmp://${ip}`,
        interval: '30s',
        conditions: ['[CONNECTED] == true'],
        clientInsecure: false,
      });
    }
  }

  for (const node of state.fleet?.nodes ?? []) {
    const rawIp = node.lanAddress || node.wanAddress;
    const ip = rawIp?.split('/')[0]?.trim();
    if (!ip) continue;
    addEndpoint({
      name: `Edge Node ${node.name}`,
      group: 'edge-fleet',
      url: `icmp://${ip}`,
      interval: '30s',
      conditions: ['[CONNECTED] == true'],
      clientInsecure: false,
    });
  }

  for (const wl of state.k3s?.workloads ?? []) {
    if (wl.enabled === false || !wl.ingressHostname) continue;
    addEndpoint({
      name: `${wl.name} (${wl.ingressHostname})`,
      group: 'k3s-ingress',
      url: `https://${wl.ingressHostname}`,
      interval: cfg.probeInterval,
      conditions: [
        '[STATUS] < 400',
        `[CERTIFICATE_EXPIRATION] > ${cfg.certExpiryWarnHours}h`,
      ],
      clientInsecure: false,
    });
  }

  if (state.headscale?.enabled || isPluginEnabled('headscale', state)) {
    const meshDomain = state.headscale?.serverUrl?.trim() || 'https://mesh.axonwall.com:8444';
    addEndpoint({
      name: 'Headscale Mesh API',
      group: 'vpn-mesh',
      url: meshDomain,
      interval: cfg.probeInterval,
      conditions: ['[CONNECTED] == true', '[STATUS] < 500'],
      clientInsecure: false,
    });
  }

  for (const custom of cfg.endpoints) {
    addEndpoint(custom);
  }

  return discovered;
}

/**
 * Compiles the Gatus synthetic probing + ntfy push notification plugin bundle.
 */
export function compileGatusNtfyBundle(
  state?: Partial<DesiredState> | null,
): CompiledGatusNtfyBundle {
  const safeState = state ?? {};
  const parsed = GatusNtfyConfigSchema.parse(safeState.gatusNtfy ?? {});
  const enabled = Boolean(
    safeState.gatusNtfy?.enabled ?? isPluginEnabled('gatus-ntfy', safeState),
  );
  const cfg: GatusNtfyConfig = { ...parsed, enabled };
  const endpoints = discoverEndpoints(safeState, cfg);
  const ns = cfg.namespace;
  const ntfyInternalUrl = `http://ntfy.${ns}.svc.cluster.local/${cfg.ntfyTopic}`;

  const alertingBlocks: string[] = [
    `  custom:`,
    `    url: ${yamlStr(ntfyInternalUrl)}`,
    `    method: POST`,
    `    headers:`,
    `      Title: ${yamlStr('[ALERT_TRIGGERED_OR_RESOLVED] [ENDPOINT_GROUP]/[ENDPOINT_NAME]')}`,
    `      Priority: ${yamlStr('high')}`,
    `      Tags: ${yamlStr('warning,axonwall')}`,
    `    body: ${yamlStr('[ENDPOINT_NAME] ([ENDPOINT_URL]) status changed')}`,
  ];
  if (cfg.discordWebhookUrl) {
    alertingBlocks.push(
      `  discord:`,
      `    webhook-url: ${yamlStr(cfg.discordWebhookUrl)}`,
    );
  }
  if (cfg.slackWebhookUrl) {
    alertingBlocks.push(
      `  slack:`,
      `    webhook-url: ${yamlStr(cfg.slackWebhookUrl)}`,
    );
  }
  if (cfg.matrixHomeserverUrl && cfg.matrixRoomId && cfg.matrixAccessToken) {
    alertingBlocks.push(
      `  matrix:`,
      `    server-url: ${yamlStr(cfg.matrixHomeserverUrl)}`,
      `    access-token: ${yamlStr(cfg.matrixAccessToken)}`,
      `    room-id: ${yamlStr(cfg.matrixRoomId)}`,
    );
  }

  const endpointYaml = endpoints.map((ep) => {
    const lines = [
      `  - name: ${yamlStr(ep.name)}`,
      `    group: ${yamlStr(ep.group)}`,
      `    url: ${yamlStr(ep.url)}`,
      `    interval: ${ep.interval}`,
      `    conditions:`,
      ...ep.conditions.map((c) => `      - ${yamlStr(c)}`),
    ];
    if (ep.clientInsecure) {
      lines.push(`    client:`, `      insecure: true`);
    }
    lines.push(
      `    alerts:`,
      `      - type: custom`,
      `        failure-threshold: 2`,
      `        success-threshold: 1`,
      `        send-on-resolved: true`,
    );
    if (cfg.discordWebhookUrl) lines.push(`      - type: discord`);
    if (cfg.slackWebhookUrl) lines.push(`      - type: slack`);
    if (cfg.matrixHomeserverUrl && cfg.matrixRoomId && cfg.matrixAccessToken) {
      lines.push(`      - type: matrix`);
    }
    return lines.join('\n');
  });

  const gatusConfigYaml = [
    `web:`,
    `  port: 8080`,
    `storage:`,
    `  type: sqlite`,
    `  path: /data/gatus.db`,
    `alerting:`,
    ...alertingBlocks,
    `endpoints:`,
    endpointYaml.length > 0 ? endpointYaml.join('\n') : `  []`,
  ].join('\n');

  const ingressDocs: string[] = [];
  if (cfg.ingressEnabled) {
    ingressDocs.push(
      [
        `apiVersion: networking.k8s.io/v1`,
        `kind: Ingress`,
        `metadata:`,
        `  name: gatus`,
        `  namespace: ${ns}`,
        `  annotations:`,
        `    cert-manager.io/cluster-issuer: ${yamlStr(cfg.tlsIssuer)}`,
        `spec:`,
        `  ingressClassName: traefik`,
        `  tls:`,
        `    - hosts:`,
        `        - ${yamlStr(cfg.gatusHostname)}`,
        `      secretName: gatus-tls`,
        `  rules:`,
        `    - host: ${yamlStr(cfg.gatusHostname)}`,
        `      http:`,
        `        paths:`,
        `          - path: /`,
        `            pathType: Prefix`,
        `            backend:`,
        `              service:`,
        `                name: gatus`,
        `                port:`,
        `                  number: 8080`,
      ].join('\n'),
      [
        `apiVersion: networking.k8s.io/v1`,
        `kind: Ingress`,
        `metadata:`,
        `  name: ntfy`,
        `  namespace: ${ns}`,
        `  annotations:`,
        `    cert-manager.io/cluster-issuer: ${yamlStr(cfg.tlsIssuer)}`,
        `spec:`,
        `  ingressClassName: traefik`,
        `  tls:`,
        `    - hosts:`,
        `        - ${yamlStr(cfg.ntfyHostname)}`,
        `      secretName: ntfy-tls`,
        `  rules:`,
        `    - host: ${yamlStr(cfg.ntfyHostname)}`,
        `      http:`,
        `        paths:`,
        `          - path: /`,
        `            pathType: Prefix`,
        `            backend:`,
        `              service:`,
        `                name: ntfy`,
        `                port:`,
        `                  number: 80`,
      ].join('\n'),
    );
  }

  const k3sManifestYaml = [
    `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ${ns}`,
    [
      `apiVersion: apps/v1`,
      `kind: Deployment`,
      `metadata:\n  name: ntfy\n  namespace: ${ns}`,
      `spec:`,
      `  replicas: 1`,
      `  selector:\n    matchLabels:\n      app: ntfy`,
      `  template:`,
      `    metadata:\n      labels:\n        app: ntfy`,
      `    spec:`,
      `      containers:`,
      `        - name: ntfy`,
      `          image: binwiederhier/ntfy:v2.11.0`,
      `          args: ["serve", "--cache-file", "/var/cache/ntfy/cache.db", "--auth-default-access", "deny-all"]`,
      `          ports:\n            - containerPort: 80`,
      `          volumeMounts:\n            - name: cache\n              mountPath: /var/cache/ntfy`,
      `      volumes:\n        - name: cache\n          emptyDir: {}`,
    ].join('\n'),
    [
      `apiVersion: v1`,
      `kind: Service`,
      `metadata:\n  name: ntfy\n  namespace: ${ns}`,
      `spec:`,
      `  selector:\n    app: ntfy`,
      `  ports:\n    - port: 80\n      targetPort: 80`,
    ].join('\n'),
    [
      `apiVersion: v1`,
      `kind: ConfigMap`,
      `metadata:\n  name: gatus-config\n  namespace: ${ns}`,
      `data:`,
      `  config.yaml: |`,
      indentMultiline(gatusConfigYaml, 4),
    ].join('\n'),
    [
      `apiVersion: apps/v1`,
      `kind: Deployment`,
      `metadata:\n  name: gatus\n  namespace: ${ns}`,
      `spec:`,
      `  replicas: 1`,
      `  selector:\n    matchLabels:\n      app: gatus`,
      `  template:`,
      `    metadata:\n      labels:\n        app: gatus`,
      `    spec:`,
      `      containers:`,
      `        - name: gatus`,
      `          image: twinproduction/gatus:v5.16.0`,
      `          ports:\n            - containerPort: 8080`,
      `          env:\n            - name: GATUS_CONFIG_PATH\n              value: /config/config.yaml`,
      `          volumeMounts:\n            - name: config\n              mountPath: /config\n            - name: data\n              mountPath: /data`,
      `      volumes:`,
      `        - name: config\n          configMap:\n            name: gatus-config`,
      `        - name: data\n          emptyDir: {}`,
    ].join('\n'),
    [
      `apiVersion: v1`,
      `kind: Service`,
      `metadata:\n  name: gatus\n  namespace: ${ns}`,
      `spec:`,
      `  selector:\n    app: gatus`,
      `  ports:\n    - port: 8080\n      targetPort: 8080`,
    ].join('\n'),
    ...ingressDocs,
  ].join('\n---\n');

  const lanIp = resolveApplianceLanIp(safeState) || '127.0.0.1';
  const unboundConf = cfg.syncUnboundDns
    ? [
        buildUnboundLocalDataOverride('Gatus synthetic status portal', cfg.gatusHostname, lanIp),
        buildUnboundLocalDataOverride('ntfy push notification server', cfg.ntfyHostname, lanIp),
      ]
        .filter(Boolean)
        .join('\n')
    : '';

  return {
    enabled,
    config: cfg,
    endpoints,
    gatusConfigYaml,
    k3sManifestYaml,
    unboundConf,
  };
}
