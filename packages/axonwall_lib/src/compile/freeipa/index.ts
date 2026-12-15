import {
  FreeIpaConfigSchema,
  deriveBaseDn,
  deriveRealm,
  identityDomainProblem,
  normalizeIdentityDomain,
  type DesiredState,
  type FreeIpaConfig,
} from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import { indentMultiline, yamlStr } from '../k3s/helpers.js';

/**
 * FreeIPA HelmChart CR compiler (capability program Phase 4, slice
 * 4.5). DesiredState `freeipa:` -> one k3s HelmChart CR per server
 * (master + replicas; replication is application-level multi-master,
 * never replicas:N) against the axonwall/charts `freeipa` chart.
 *
 * Chart contract (axonwall/charts charts/freeipa/values.yaml, chart
 * 0.1.2 / appVersion 4.13.4): values keys rendered here match that
 * file exactly. The image pin constants below record the mirrored
 * image (ghcr.io/axonwall/freeipa-server almalinux-10-4.13.4 @
 * sha256:7d0e5cb6..., anonymous pull verified 2026-12-15) and are
 * deliberately NOT rendered into values: the bundle validator
 * forbids `image` overrides in Helm values, so the chart default is
 * the only bytes that can run.
 *
 * PENDING BUMP: chart 0.1.3 (axonwall/charts PR #4) flips the chart
 * default to that mirror pin and re-pins the digest; it publishes
 * only when that PR merges. FREEIPA_CHART_VERSION therefore stays at
 * the latest *published* chart, 0.1.2 — whose default still points
 * at upstream quay.io with the dead sha256:b2428a76... digest
 * (upstream re-pushed the tag, old digest 404). Bump the version
 * here AND pinnedHelmChartVersions in the daemon bundle validator
 * to 0.1.3 as soon as it publishes; until then the FreeIPA image
 * pull is broken end-to-end despite the mirror being public.
 *
 * Secrets never pass through values or DesiredState: values carry
 * Secret REFERENCES (freeipa-dm / freeipa-admin, key `password`);
 * the daemon manager (engine/freeipa.go) generates+persist the
 * credentials and writes the Secret objects alongside the CRs.
 * Disable = the manager removes the manifest file; PVCs and Secrets
 * are retained (identity data is never auto-deleted).
 *
 * SPIKE-GATED (D18): chart runtime under hostUsers:false on Axonwall
 * k3s is unverified until the hardware spike reads out. Compiling a
 * CR is intent, not proof of a running FreeIPA.
 */

export const FREEIPA_CHART_REPO = 'oci://ghcr.io/axonwall/charts';
export const FREEIPA_CHART_NAME = 'freeipa';
// k3s HelmChart OCI form: the full OCI reference goes in spec.chart
// with NO spec.repo (k3s's helm job `helm repo add`s spec.repo,
// which rejects OCI registries — lab 2026-12-15).
export const FREEIPA_CHART_REF = `${FREEIPA_CHART_REPO}/${FREEIPA_CHART_NAME}`;
// Latest published chart (tags 0.1.0-0.1.2 public on ghcr.io,
// verified 2026-12-15). 0.1.3 carries the mirror flip and publishes
// on axonwall/charts PR #4 merge — bump then (see header note).
export const FREEIPA_CHART_VERSION = '0.1.2';
export const FREEIPA_APP_VERSION = '4.13.4';
// Public mirror of upstream quay.io/freeipa/freeipa-server; this is
// the chart 0.1.3 default. Anonymous pull of the digest verified
// 2026-12-15.
export const FREEIPA_IMAGE_REPOSITORY = 'ghcr.io/axonwall/freeipa-server';
export const FREEIPA_IMAGE_TAG = 'almalinux-10-4.13.4';
export const FREEIPA_IMAGE_DIGEST =
  'sha256:7d0e5cb6a892bae474f3918084d0fc1da1d7097041e9747a3421608c9bc20db1';
export const FREEIPA_DM_SECRET_NAME = 'freeipa-dm';
export const FREEIPA_ADMIN_SECRET_NAME = 'freeipa-admin';
export const FREEIPA_MANAGED_CONFIG_PATH = '/etc/axonwall/managed/freeipa_config.json';

export interface FreeIpaServerPlan {
  /** Helm release / HelmChart CR name (freeipa, freeipa-2, ...). */
  releaseName: string;
  /** Permanent server FQDN (chart `fqdn`, SAN identity). */
  fqdn: string;
  chartMode: 'master' | 'replica';
  /** Replica join source (chart replica.masterFqdn); '' for master. */
  masterFqdn: string;
  setupCa: boolean;
}

export interface CompiledFreeIpa {
  enabled: boolean;
  k3sDependencyMet: boolean;
  config: FreeIpaConfig;
  namespace: string;
  domain: string;
  realm: string;
  baseDn: string;
  topology: string;
  /** True only for the explicitly-labelled degraded 2-node shape. */
  degraded: boolean;
  servers: FreeIpaServerPlan[];
  /** HelmChart CR documents ('' when disabled/invalid). */
  helmChartYaml: string;
  warnings: string[];
  spikeGated: true;
}

export function resolveFreeIpaConfig(
  state?: Partial<DesiredState> | null,
): FreeIpaConfig {
  const parsed = FreeIpaConfigSchema.parse(state?.freeipa ?? {});
  return { ...parsed, enabled: isPluginEnabled('freeipa', state) && parsed.enabled };
}

/** Effective identity domain for the FreeIPA section, or ''. */
export function freeIpaDomain(state?: Partial<DesiredState> | null): string {
  const domain =
    state?.freeipa?.domain ?? state?.identity?.domain ?? state?.system?.domain ?? '';
  return identityDomainProblem(domain) === null ? normalizeIdentityDomain(domain) : '';
}

/**
 * Permanent server FQDNs: explicit declarations first, then the
 * deterministic derivation ipa.<domain>, ipa2.<domain>, ... so a
 * section without declarations still compiles to stable names (the
 * wizard surfaces them before first install; they cannot rename).
 */
export function freeIpaServerFqdns(
  config: Pick<FreeIpaConfig, 'serverFqdns' | 'replicas'>,
  domain: string,
): string[] {
  const out: string[] = [];
  for (let i = 0; i < config.replicas; i++) {
    const declared = config.serverFqdns[i];
    out.push(
      declared
        ? normalizeIdentityDomain(declared)
        : `${i === 0 ? 'ipa' : `ipa${i + 1}`}.${domain}`,
    );
  }
  return out;
}

function chartValuesYaml(
  config: FreeIpaConfig,
  domain: string,
  realm: string,
  server: FreeIpaServerPlan,
  antiAffinity: string,
): string {
  const lines: string[] = [
    `mode: ${server.chartMode}`,
    `realm: ${yamlStr(realm)}`,
    `domain: ${yamlStr(domain)}`,
    `fqdn: ${yamlStr(server.fqdn)}`,
    'secrets:',
    '  dm:',
    `    name: ${FREEIPA_DM_SECRET_NAME}`,
    '    key: password',
    '  admin:',
    `    name: ${FREEIPA_ADMIN_SECRET_NAME}`,
    '    key: password',
    'replica:',
    `  masterFqdn: ${yamlStr(server.masterFqdn)}`,
    '  otpSecretRef:',
    // Slice 4.11 wires the per-replica OTP Secret reference; the OTP
    // value itself never appears in values, manifests, or logs.
    `    name: ${yamlStr(server.chartMode === 'replica' ? `${server.releaseName}-otp` : '')}`,
    '    key: otp',
    `  setupCa: ${server.setupCa ? 'true' : 'false'}`,
    'dns:',
    `  enabled: ${config.dnsEnabled ? 'true' : 'false'}`,
    `  forwarders: [${config.dnsForwarders.map((f) => yamlStr(f)).join(', ')}]`,
    // CA block is master-only for non-integrated modes: Dogtag
    // replicates to replicas via replica.setupCa, the external
    // chain is master install material, and ca-less has no
    // per-replica leafs. Replicas always render integrated (the
    // chart fences non-integrated replica ca.mode, charts #3);
    // schema + compiler fence non-integrated modes with
    // replicas > 1 entirely (fail-closed).
    'ca:',
    `  mode: ${server.chartMode === 'master' ? config.caMode : 'integrated'}`,
    '  external:',
    `    signer: ${yamlStr(server.chartMode === 'master' ? config.caExternalSigner : '')}`,
    `    chainSecretName: ${yamlStr(server.chartMode === 'master' ? config.caExternalChainSecretName : '')}`,
    '  caLess:',
    `    leafSecretName: ${yamlStr(server.chartMode === 'master' ? config.caLessLeafSecretName : '')}`,
    'persistence:',
    `  size: ${config.pvcSizeGiB}Gi`,
    `  storageClass: ${yamlStr(config.storageClass)}`,
    '  accessMode: ReadWriteOnce',
    'resources:',
    '  requests:',
    `    cpu: ${yamlStr(config.resources.cpuRequest)}`,
    `    memory: ${config.resources.memoryRequestGiB}Gi`,
    '  limits:',
    `    cpu: ${yamlStr(config.resources.cpuLimit)}`,
    `    memory: ${config.resources.memoryLimitGiB}Gi`,
    'affinity:',
    `  antiAffinity: ${antiAffinity}`,
    'topologySpread:',
    '  enabled: true',
    '  maxSkew: 1',
    `  whenUnsatisfiable: ${antiAffinity === 'required' ? 'DoNotSchedule' : 'ScheduleAnyway'}`,
    'service:',
    '  type: ClusterIP',
    'networkPolicy:',
    '  enabled: false',
    'backup:',
    // Operator destination/key passthrough (4.12); disabled until
    // supplied (N6: no default destination or key). Only the
    // master backs up; replicas restore from the master backup.
    `  enabled: ${config.backup.enabled && server.chartMode === 'master'}`,
    `  schedule: ${yamlStr(config.backup.schedule)}`,
    `  destination: ${yamlStr(config.backup.destination ?? '')}`,
    '  encryptionKeySecretRef:',
    `    name: ${yamlStr(config.backup.encryptionKeySecretName ?? '')}`,
    '    key: passphrase',
    `  retention: ${config.backup.retention}`,
  ];
  return lines.join('\n');
}

export function compileFreeIpa(state?: Partial<DesiredState> | null): CompiledFreeIpa {
  const config = resolveFreeIpaConfig(state);
  const k3sDependencyMet = isPluginEnabled('core-k3s', state);
  const domain = freeIpaDomain(state);
  const realm = domain ? deriveRealm(domain) : '';
  const topology = state?.identity?.topology ?? (config.mode === 'ha' ? '' : 'single');
  const degraded = topology === 'degraded-2-node';
  const warnings: string[] = [
    ...(config.enabled && !config.backup.enabled
      ? [
          'FreeIPA backup is disabled (N6: no default destination/key); supply freeipa.backup.destination + encryptionKeySecretName to enable',
        ]
      : []),
    'FreeIPA runtime is spike-gated (D18): chart behaviour under hostUsers:false on Axonwall k3s is unverified until the hardware spike reads out.',
  ];
  if (degraded) {
    warnings.push(
      'Degraded 2-node topology: 2-member etcd loses quorum on either death and 2 FreeIPA replicas leave the CA as a single point of failure. This is labelled degraded, not HA (D3/N5: warn, do not block).',
    );
  }
  if (config.caMode === 'ca-less') {
    warnings.push(
      'CA-less mode: leaf certificate renewal is manual and untracked by certmonger; expiry monitoring in status is mandatory.',
    );
  }
  if (config.caMode === 'external') {
    warnings.push(
      'External CA mode: the IPA CA certificate cannot auto-renew; renewal is an operator CSR round-trip with the external signer.',
    );
  }
  if (!config.dnsEnabled) {
    warnings.push(
      'FreeIPA DNS off: Axonwall publishes the identity SRV records into host BIND (record declarations).',
    );
  }

  // Non-integrated CA modes are single-server only (see ca block
  // in chartValuesYaml). Schema refuses the combination; the
  // compiler fails closed too so a hand-built state cannot emit
  // replica CRs the chart would reject.
  const caReplicaFence = config.replicas > 1 && config.caMode !== 'integrated';
  if (config.enabled && caReplicaFence) {
    warnings.push(
      `freeipa.caMode ${config.caMode} with ${config.replicas} replicas is refused (fail-closed): non-integrated CA modes are single-server only; replicas receive Dogtag via replication. No HelmChart CR is emitted.`,
    );
  }
  const enabled = config.enabled && k3sDependencyMet && domain !== '' && !caReplicaFence;
  if (config.enabled && !k3sDependencyMet) {
    warnings.push('freeipa.enabled but core-k3s is disabled: no HelmChart CR is emitted.');
  }
  if (config.enabled && domain === '') {
    warnings.push(
      'freeipa.enabled but no valid identity domain (freeipa.domain/identity.domain): no HelmChart CR is emitted (fail-closed).',
    );
  }

  const fqdns = domain ? freeIpaServerFqdns(config, domain) : [];
  const servers: FreeIpaServerPlan[] = fqdns.map((fqdn, i) => ({
    releaseName: i === 0 ? 'freeipa' : `freeipa-${i + 1}`,
    fqdn,
    chartMode: i === 0 ? 'master' : 'replica',
    masterFqdn: i === 0 ? '' : fqdns[0]!,
    // HA needs >=2 CA replicas; ca-less has no Dogtag to replicate.
    setupCa: config.caMode !== 'ca-less',
  }));

  // Anti-affinity (4.11): explicit DesiredState knob wins; unset
  // derives required for ha-3-node, preferred otherwise (single /
  // degraded shapes must still schedule). Validation refuses a
  // weaker explicit knob under ha-3-node.
  const antiAffinity =
    config.antiAffinity ?? (topology === 'ha-3-node' ? 'required' : 'preferred');

  const helmChartYaml = enabled
    ? servers
        .map((server) =>
          [
            'apiVersion: helm.cattle.io/v1',
            'kind: HelmChart',
            'metadata:',
            `  name: ${server.releaseName}`,
            '  namespace: kube-system',
            '  labels:',
            '    app.kubernetes.io/managed-by: axonwall',
            '    axonwall.io/freeipa: "true"',
            'spec:',
            `  chart: ${FREEIPA_CHART_REF}`,
            `  version: ${yamlStr(FREEIPA_CHART_VERSION)}`,
            `  targetNamespace: ${config.namespace}`,
            '  createNamespace: true',
            '  valuesContent: |-',
            indentMultiline(chartValuesYaml(config, domain, realm, server, antiAffinity), 4),
          ].join('\n'),
        )
        .join('\n---\n') + '\n'
    : '';

  return {
    enabled,
    k3sDependencyMet,
    config,
    namespace: config.namespace,
    domain,
    realm,
    baseDn: domain ? deriveBaseDn(domain) : '',
    topology,
    degraded,
    servers,
    helmChartYaml,
    warnings,
    spikeGated: true,
  };
}

/**
 * Managed config the daemon mediates from (engine/freeipa.go):
 * secret-free and regenerable. Emitted whenever the section exists
 * so disable propagates (manifest removal, data retained).
 */
export function freeIpaManagedConfig(compiled: CompiledFreeIpa): Record<string, unknown> {
  return {
    enabled: compiled.enabled,
    k3sDependencyMet: compiled.k3sDependencyMet,
    namespace: compiled.namespace,
    domain: compiled.domain,
    realm: compiled.realm,
    baseDn: compiled.baseDn,
    mode: compiled.config.mode,
    replicas: compiled.config.replicas,
    topology: compiled.topology,
    degraded: compiled.degraded,
    dnsEnabled: compiled.config.dnsEnabled,
    caMode: compiled.config.caMode,
    exposure: compiled.config.exposure,
    servers: compiled.servers,
    helmChartYaml: compiled.helmChartYaml,
    warnings: compiled.warnings,
    spikeGated: true,
  };
}
