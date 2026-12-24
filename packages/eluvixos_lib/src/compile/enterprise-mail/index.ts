import {
  EnterpriseMailConfigSchema,
  type DesiredState,
  type EnterpriseMailConfig,
} from '../../schemas/index.js';
import { directoryShapeFromState } from '../../ldap/shape.js';
import type { DnsRecordDeclaration } from '../records/index.js';

// Enterprise mail scaffold compiler (capability program Phase 5,
// slices 5.2-5.4).
//
// SPIKE-GATED: the engine (mailcow vs docker-mailserver) is chosen
// by the 0C spike, and the chart (5.1) does not exist yet. This
// compiler therefore emits NO deployable HelmChart reference -- no
// chart name, no repo, no allowlist entry -- only the wiring shape
// the winner will slot into:
//   - directory binding shape from the active provider (5.3),
//   - gateway edge record declarations for the flip (5.4) plus
//     their rollback set,
//   - a secret-free managed config for the future Go manager.
// `deployable` is hard-false until 5.1 lands; a test pins that.

export const ENTERPRISE_MAIL_MANAGED_CONFIG_PATH =
  '/etc/eluvixos/managed/enterprise_mail_config.json';

export interface CompiledEnterpriseMail {
  enabled: boolean;
  /** Always false in the scaffold: nothing may deploy. */
  deployable: false;
  spikeGated: true;
  config: EnterpriseMailConfig;
  domain: string;
  /** Empty by construction until the 5.1 chart exists. */
  helmChartYaml: '';
  directoryBinding: {
    backend: string;
    uri: string;
    baseDn: string;
    userSearchBase: string;
    groupSearchBase: string;
    serviceAccountBase: string;
  };
  /** Gateway-edge flip declarations (5.4), not yet published. */
  gatewayEdgeDeclarations: DnsRecordDeclaration[];
  /** Rollback = republish the gateway-only declaration set. */
  gatewayRollbackDeclarations: DnsRecordDeclaration[];
  warnings: string[];
}

export function resolveEnterpriseMailConfig(
  state?: Partial<DesiredState> | null,
): EnterpriseMailConfig {
  return EnterpriseMailConfigSchema.parse(state?.enterpriseMail ?? {});
}

export function compileEnterpriseMail(
  state?: Partial<DesiredState> | null,
): CompiledEnterpriseMail {
  const config = resolveEnterpriseMailConfig(state);
  const gateway = state?.mailGateway;
  const domain = (config.domain ?? gateway?.mydomain ?? '').trim().toLowerCase();
  const gatewayHost = (gateway?.myhostname ?? '').trim().toLowerCase();
  const enabled = Boolean(config.enabled && gateway?.backend === 'enterprise');
  const shape = directoryShapeFromState(state as DesiredState);
  const warnings: string[] = [
    'Enterprise mail is a scaffold: engine selection is spike-gated (0C) and no chart deploys yet (5.1). Enabling records intent only.',
  ];
  if (config.enabled && gateway?.backend !== 'enterprise') {
    warnings.push(
      'enterpriseMail.enabled but mailGateway.backend is not enterprise: scaffold stays inert.',
    );
  }

  const owner = 'enterprise-mail';
  const gatewayEdgeDeclarations: DnsRecordDeclaration[] =
    enabled && domain && gatewayHost
      ? [
          // MX stays on the gateway edge (D16); the gateway relays
          // inbound to the mailbox stack.
          { zone: domain, name: '@', type: 'MX', value: `10 ${gatewayHost}`, owner },
          { zone: domain, name: '@', type: 'TXT', value: 'v=spf1 mx -all', owner },
          {
            zone: domain,
            name: `${config.dkimSelector}._domainkey`,
            type: 'TXT',
            // Placeholder shape only: the real DKIM public key is
            // daemon-custodied and published at flip time (5.4).
            value: 'v=DKIM1; k=rsa; p=PENDING-SPIKE-GATED',
            owner,
          },
          { zone: domain, name: 'autoconfig', type: 'CNAME', value: gatewayHost, owner },
          {
            zone: domain,
            name: '_submission._tcp',
            type: 'SRV',
            value: `0 1 587 ${gatewayHost}`,
            owner,
          },
          {
            zone: domain,
            name: '_imaps._tcp',
            type: 'SRV',
            value: `0 1 993 ${gatewayHost}`,
            owner,
          },
        ]
      : [];
  const gatewayRollbackDeclarations: DnsRecordDeclaration[] =
    enabled && domain && gatewayHost
      ? [
          { zone: domain, name: '@', type: 'MX', value: `10 ${gatewayHost}`, owner: 'mail-gateway' },
          { zone: domain, name: '@', type: 'TXT', value: 'v=spf1 mx -all', owner: 'mail-gateway' },
          { zone: domain, name: 'autoconfig', type: 'CNAME', value: gatewayHost, owner: 'mail-gateway' },
        ]
      : [];

  return {
    enabled,
    deployable: false,
    spikeGated: true,
    config,
    domain,
    helmChartYaml: '',
    directoryBinding: {
      backend: shape.backend,
      uri: shape.uri,
      baseDn: shape.baseDn,
      userSearchBase: shape.userSearchBase,
      groupSearchBase: shape.groupSearchBase,
      serviceAccountBase: shape.serviceAccountBase,
    },
    gatewayEdgeDeclarations,
    gatewayRollbackDeclarations,
    warnings,
  };
}

export function enterpriseMailManagedConfig(
  compiled: CompiledEnterpriseMail,
): Record<string, unknown> {
  return {
    enabled: compiled.enabled,
    deployable: false,
    spikeGated: true,
    namespace: compiled.config.namespace,
    domain: compiled.domain,
    mailboxStorageGiB: compiled.config.mailboxStorageGiB,
    dkimSelector: compiled.config.dkimSelector,
    directoryBinding: compiled.directoryBinding,
    warnings: compiled.warnings,
  };
}
