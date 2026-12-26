import {
  BeaverConfigSchema,
  type BeaverConfig,
  type DesiredState,
} from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import {
  buildUnboundLocalDataOverride,
  indentMultiline,
  resolveApplianceLanIp,
  yamlStr,
} from '../k3s/helpers.js';

export interface CompiledBeaverBundle {
  enabled: boolean;
  config: BeaverConfig;
  /** rsyslog drop-in (/etc/rsyslog.d/50-axonwall-beaver.conf). */
  rsyslogConf: string;
  /** syslog-ng drop-in, emitted when ingest.engine is syslog-ng. */
  syslogNgConf: string;
  /** Loki single-binary config (also embedded in the k3s manifest). */
  lokiConfigYaml: string;
  /** Loki k3s manifest; empty when loki is disabled. */
  k3sManifestYaml: string;
  /**
   * Immutable-archive posture document for the provisioner: bucket,
   * object-lock mode/retention, and the bucket policy that denies
   * deletes/retention-shortening. Empty when archive is disabled.
   */
  archivePolicyJson: string;
  unboundConf: string;
}

function lokiPushUrl(cfg: BeaverConfig): string {
  const scheme = cfg.loki.ingressEnabled ? 'https' : 'http';
  return `${scheme}://${cfg.loki.hostname}/loki/api/v1/push`;
}

function assertSafeConfigPath(value: string, label: string): string {
  if (!/^\/[A-Za-z0-9._\/-]+$/.test(value) || value.split('/').includes('..')) {
    throw new Error(`Invalid Beaver ${label}: ${value}`);
  }
  return value;
}

function compileRsyslogConf(cfg: BeaverConfig): string {
  const ing = cfg.ingest;
  const spoolDir = assertSafeConfigPath(ing.spoolDir, 'spoolDir');
  const lines: string[] = [
    '# Managed by EluvixOS Beaver log server -- do not edit.',
    '# Centralized syslog ingest: TLS-first, disk-assisted queue to',
    '# Loki, per-host local archive as the final destination.',
    `global(maxMessageSize="${ing.maxMessageSize}" workDirectory="${spoolDir}")`,
    'module(load="imtcp")',
  ];
  if (ing.udpEnabled) lines.push('module(load="imudp")');
  if (ing.tlsEnabled) {
    const caFile = assertSafeConfigPath(ing.caFile, 'caFile');
    const certFile = assertSafeConfigPath(ing.certFile, 'certFile');
    const keyFile = assertSafeConfigPath(ing.keyFile, 'keyFile');
    lines.push(
      'global(DefaultNetstreamDriver="gtls"',
      `       DefaultNetstreamDriverCAFile="${caFile}"`,
      `       DefaultNetstreamDriverCertFile="${certFile}"`,
      `       DefaultNetstreamDriverKeyFile="${keyFile}")`,
      'module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1"',
      `       StreamDriver.AuthMode="${ing.requireClientCert ? 'x509/name' : 'anon'}")`,
      `input(type="imtcp" port="${ing.tlsPort}" name="beaver-tls")`,
    );
  }
  if (ing.tcpEnabled) {
    lines.push(`input(type="imtcp" port="${ing.tcpPort}" name="beaver-tcp")`);
  }
  if (ing.udpEnabled) {
    lines.push(`input(type="imudp" port="${ing.udpPort}" name="beaver-udp")`);
  }
  for (const cidr of ing.allowedSources) {
    lines.push(`# allowed source: ${cidr} (enforced in nftables by the beaver hook)`);
  }
  lines.push(
    'template(name="BeaverPerHost" type="string"',
    '  string="/var/log/eluvixos-beaver/%HOSTNAME%/%$YEAR%-%$MONTH%-%$DAY%.log")',
    'template(name="BeaverJson" type="list") {',
    '  constant(value="{\\"streams\\":[{\\"stream\\":{\\"job\\":\\"beaver\\",\\"host\\":\\"")',
    '  property(name="hostname")',
    '  constant(value="\\",\\"program\\":\\"")',
    '  property(name="programname")',
    '  constant(value="\\"},\\"values\\":[[\\"")',
    '  property(name="timegenerated" dateFormat="unixtimestamp")',
    '  constant(value="000000000\\",\\"")',
    '  property(name="msg" format="json")',
    '  constant(value="\\"]]}]}")',
    '}',
    'ruleset(name="beaver") {',
    '  action(type="omfile" dynaFile="BeaverPerHost"',
    '         createDirs="on" dirCreateMode="0750" fileCreateMode="0640")',
  );
  if (cfg.loki.enabled) {
    lines.push(
      '  action(type="omhttp"',
      `         server="${cfg.loki.hostname}"`,
      `         serverport="${cfg.loki.ingressEnabled ? 443 : 80}"`,
      `         usehttps="${cfg.loki.ingressEnabled ? 'on' : 'off'}"`,
      '         restpath="loki/api/v1/push"',
      '         template="BeaverJson"',
      '         batch="on" batch.maxsize="100"',
      '         queue.type="LinkedList" queue.filename="beaver-loki"',
      '         queue.maxdiskspace="1g" queue.saveonshutdown="on"',
      '         action.resumeRetryCount="-1")',
    );
  }
  lines.push('}', 'call beaver');
  return lines.join('\n');
}

function compileSyslogNgConf(cfg: BeaverConfig): string {
  const ing = cfg.ingest;
  const lines: string[] = [
    '# Managed by EluvixOS Beaver log server -- do not edit.',
    '@version: 4.1',
    'source s_beaver {',
  ];
  if (ing.tlsEnabled) {
    const keyFile = assertSafeConfigPath(ing.keyFile, 'keyFile');
    const certFile = assertSafeConfigPath(ing.certFile, 'certFile');
    const caFile = assertSafeConfigPath(ing.caFile, 'caFile');
    lines.push(
      `  syslog(ip(0.0.0.0) port(${ing.tlsPort}) transport("tls")`,
      `    tls(key-file("${keyFile}") cert-file("${certFile}")`,
      `        ca-file("${caFile}") peer-verify(${ing.requireClientCert ? 'required-trusted' : 'optional-untrusted'})));`,
    );
  }
  if (ing.tcpEnabled) {
    lines.push(`  network(ip(0.0.0.0) port(${ing.tcpPort}) transport("tcp"));`);
  }
  if (ing.udpEnabled) {
    lines.push(`  network(ip(0.0.0.0) port(${ing.udpPort}) transport("udp"));`);
  }
  lines.push(
    '};',
    'destination d_beaver_files {',
    '  file("/var/log/eluvixos-beaver/${HOST}/${YEAR}-${MONTH}-${DAY}.log"',
    '       create-dirs(yes) dir-perm(0750) perm(0640));',
    '};',
  );
  if (cfg.loki.enabled) {
    lines.push(
      'destination d_beaver_loki {',
      `  http(url("${lokiPushUrl(cfg)}") method("POST")`,
      '       headers("Content-Type: application/json")',
      '       body("{\\"streams\\":[{\\"stream\\":{\\"job\\":\\"beaver\\",\\"host\\":\\"${HOST}\\"},\\"values\\":[[\\"${UNIXTIME}000000000\\",\\"${MSG}\\" ]] }]}")',
      '       disk-buffer(mem-buf-length(10000) disk-buf-size(1073741824) reliable(yes)));',
      '};',
    );
  }
  lines.push(
    'log { source(s_beaver); destination(d_beaver_files);' +
      (cfg.loki.enabled ? ' destination(d_beaver_loki);' : '') +
      ' };',
  );
  return lines.join('\n');
}

function compileLokiConfigYaml(cfg: BeaverConfig): string {
  const retentionHours = cfg.loki.retentionDays * 24;
  const storageLines =
    cfg.loki.storage === 's3'
      ? [
          '  aws:',
          `    s3: ${yamlStr(cfg.archive.endpoint ?? '')}`,
          `    bucketnames: ${yamlStr(cfg.archive.bucket ?? '')}`,
          `    region: ${yamlStr(cfg.archive.region)}`,
          '    s3forcepathstyle: true',
          '    access_key_id: ${BEAVER_S3_ACCESS_KEY}',
          '    secret_access_key: ${BEAVER_S3_SECRET_KEY}',
        ]
      : ['  filesystem:', '    chunks_directory: /loki/chunks', '    rules_directory: /loki/rules'];
  return [
    'auth_enabled: false',
    'server:',
    '  http_listen_port: 3100',
    '  grpc_listen_port: 9096',
    'common:',
    '  instance_addr: 127.0.0.1',
    '  path_prefix: /loki',
    '  storage:',
    ...storageLines,
    '  replication_factor: 1',
    '  ring:',
    '    kvstore:',
    '      store: inmemory',
    'schema_config:',
    '  configs:',
    '    - from: 2024-01-01',
    '      store: tsdb',
    '      object_store: ' + (cfg.loki.storage === 's3' ? 's3' : 'filesystem'),
    '      schema: v13',
    '      index:',
    '        prefix: index_',
    '        period: 24h',
    'limits_config:',
    `  retention_period: ${retentionHours}h`,
    '  reject_old_samples: true',
    '  reject_old_samples_max_age: 168h',
    'compactor:',
    '  working_directory: /loki/compactor',
    '  retention_enabled: true',
    '  delete_request_store: ' + (cfg.loki.storage === 's3' ? 's3' : 'filesystem'),
  ].join('\n');
}

function compileArchivePolicyJson(cfg: BeaverConfig): string {
  if (!cfg.archive.enabled) return '';
  const a = cfg.archive;
  return JSON.stringify(
    {
      beaverArchive: {
        bucket: a.bucket,
        endpoint: a.endpoint,
        region: a.region,
        prefix: a.prefix,
        objectLock: a.objectLockEnabled
          ? { mode: a.objectLockMode, retentionDays: a.retentionDays }
          : null,
        credentialsSecretName: a.credentialsSecretName,
      },
      bucketPolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Sid: 'BeaverDenyDeleteAndRetentionShortening',
            Effect: 'Deny',
            Principal: '*',
            Action: [
              's3:DeleteObject',
              's3:DeleteObjectVersion',
              's3:PutObjectRetention',
              's3:BypassGovernanceRetention',
            ],
            Resource: [`arn:aws:s3:::${a.bucket}/${a.prefix}*`],
          },
        ],
      },
    },
    null,
    2,
  );
}

/**
 * Compiles the Beaver log-server bundle: syslog ingest (rsyslog or
 * syslog-ng, TLS-first), Loki in k3s, and the immutable S3 archive
 * posture. Mix-and-match: enabling the plugins on full EluvixOS and
 * the beaver installer variant both land here; the variant only
 * seeds this DesiredState section (profile defaults differ).
 */
export function compileBeaverBundle(
  state?: Partial<DesiredState> | null,
): CompiledBeaverBundle {
  const safeState = state ?? {};
  const parsed = BeaverConfigSchema.parse(safeState.beaver ?? {});
  const enabled = Boolean(
    safeState.beaver?.enabled ??
      (isPluginEnabled('beaver-log-ingest', safeState) ||
        isPluginEnabled('beaver-loki', safeState)),
  );
  const cfg: BeaverConfig = { ...parsed, enabled };
  const ns = cfg.namespace;
  const lokiConfigYaml = compileLokiConfigYaml(cfg);

  const docs: string[] = [];
  if (cfg.loki.enabled) {
    docs.push(
      `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ${ns}`,
      [
        'apiVersion: v1',
        'kind: ConfigMap',
        `metadata:\n  name: beaver-loki-config\n  namespace: ${ns}`,
        'data:',
        '  loki.yaml: |',
        indentMultiline(lokiConfigYaml, 4),
      ].join('\n'),
      [
        'apiVersion: v1',
        'kind: PersistentVolumeClaim',
        `metadata:\n  name: beaver-loki-data\n  namespace: ${ns}`,
        'spec:',
        '  accessModes: [ReadWriteOnce]',
        `  storageClassName: ${yamlStr(cfg.loki.storageClass)}`,
        '  resources:',
        '    requests:',
        `      storage: ${cfg.loki.storageSize}`,
      ].join('\n'),
      [
        'apiVersion: apps/v1',
        'kind: Deployment',
        `metadata:\n  name: beaver-loki\n  namespace: ${ns}`,
        'spec:',
        '  replicas: 1',
        '  selector:\n    matchLabels:\n      app: beaver-loki',
        '  template:',
        '    metadata:\n      labels:\n        app: beaver-loki',
        '    spec:',
        '      containers:',
        '        - name: loki',
        `          image: ${cfg.loki.image}`,
        '          args: ["-config.file=/etc/loki/loki.yaml", "-config.expand-env=true"]',
        '          ports:\n            - containerPort: 3100',
        '          readinessProbe:',
        '            httpGet:\n              path: /ready\n              port: 3100',
        '            initialDelaySeconds: 10',
        '          envFrom:',
        '            - secretRef:',
        `                name: ${cfg.archive.credentialsSecretName}`,
        '                optional: true',
        '          volumeMounts:',
        '            - name: cfg\n              mountPath: /etc/loki',
        '            - name: data\n              mountPath: /loki',
        '      volumes:',
        '        - name: cfg\n          configMap:\n            name: beaver-loki-config',
        '        - name: data\n          persistentVolumeClaim:\n            claimName: beaver-loki-data',
      ].join('\n'),
      [
        'apiVersion: v1',
        'kind: Service',
        `metadata:\n  name: beaver-loki\n  namespace: ${ns}`,
        'spec:',
        '  selector:\n    app: beaver-loki',
        '  ports:\n    - port: 3100\n      targetPort: 3100',
      ].join('\n'),
    );
    if (cfg.loki.ingressEnabled) {
      docs.push(
        [
          'apiVersion: networking.k8s.io/v1',
          'kind: Ingress',
          'metadata:',
          '  name: beaver-loki',
          `  namespace: ${ns}`,
          `  annotations:\n    cert-manager.io/cluster-issuer: ${yamlStr(cfg.loki.tlsIssuer)}`,
          'spec:',
          '  ingressClassName: traefik',
          '  tls:',
          `    - hosts:\n        - ${yamlStr(cfg.loki.hostname)}\n      secretName: beaver-loki-tls`,
          '  rules:',
          `    - host: ${yamlStr(cfg.loki.hostname)}`,
          '      http:',
          '        paths:',
          '          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: beaver-loki\n                port:\n                  number: 3100',
        ].join('\n'),
      );
    }
  }

  const lanIp = resolveApplianceLanIp(safeState) || '127.0.0.1';
  const unboundConf =
    cfg.syncUnboundDns && cfg.loki.enabled
      ? buildUnboundLocalDataOverride('Beaver Loki log server', cfg.loki.hostname, lanIp)
      : '';

  return {
    enabled,
    config: cfg,
    rsyslogConf: cfg.ingest.engine === 'rsyslog' ? compileRsyslogConf(cfg) : '',
    syslogNgConf: cfg.ingest.engine === 'syslog-ng' ? compileSyslogNgConf(cfg) : '',
    lokiConfigYaml,
    k3sManifestYaml: docs.join('\n---\n'),
    archivePolicyJson: compileArchivePolicyJson(cfg),
    unboundConf,
  };
}
