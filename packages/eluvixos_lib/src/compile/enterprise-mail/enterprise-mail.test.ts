import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../../schemas/index.js';
import { compileEnterpriseMail, enterpriseMailManagedConfig } from './index.js';

// Capability program Phase 5 scaffold (5.2-5.4): wiring shape only.
// The engine is spike-gated (0C); nothing deployable may emerge.

function enterpriseState() {
  return DesiredStateSchema.parse({
    capabilities: { k3sEnabled: true },
    identity: { domain: 'id.example.org', topology: 'single' },
    mailGateway: {
      enabled: true,
      backend: 'enterprise',
      myhostname: 'mail.example.org',
      mydomain: 'example.org',
    },
    enterpriseMail: { enabled: true },
  });
}

describe('enterprise mail scaffold (Phase 5)', () => {
  it('emits no deployable chart reference', () => {
    const compiled = compileEnterpriseMail(enterpriseState());
    expect(compiled.enabled).toBe(true);
    expect(compiled.deployable).toBe(false);
    expect(compiled.spikeGated).toBe(true);
    expect(compiled.helmChartYaml).toBe('');
    const managed = JSON.stringify(enterpriseMailManagedConfig(compiled));
    expect(managed).not.toContain('oci://');
    expect(managed).not.toContain('HelmChart');
    expect(compiled.warnings.join(' ')).toContain('spike-gated');
  });

  it('directory binding follows the active provider shape', () => {
    const compiled = compileEnterpriseMail(enterpriseState());
    expect(compiled.directoryBinding.backend).toBe('openldap');
    expect(compiled.directoryBinding.userSearchBase).toContain('ou=users');
  });

  it('gateway edge declarations + rollback shape', () => {
    const compiled = compileEnterpriseMail(enterpriseState());
    const types = compiled.gatewayEdgeDeclarations.map((d) => `${d.name}:${d.type}`);
    expect(types).toContain('@:MX');
    expect(types).toContain('enterprise._domainkey:TXT');
    expect(types).toContain('autoconfig:CNAME');
    expect(types).toContain('_imaps._tcp:SRV');
    expect(
      compiled.gatewayEdgeDeclarations.find((d) => d.type === 'MX')?.value,
    ).toBe('10 mail.example.org');
    expect(compiled.gatewayRollbackDeclarations.every((d) => d.owner === 'mail-gateway')).toBe(
      true,
    );
  });

  it('enum/section mismatch is fenced by validation', () => {
    expect(() =>
      DesiredStateSchema.parse({
        capabilities: { k3sEnabled: true },
        mailGateway: { enabled: true, backend: 'enterprise' },
      }),
    ).toThrow(/enterpriseMail\.enabled/);
    expect(() =>
      DesiredStateSchema.parse({
        capabilities: { k3sEnabled: true },
        mailGateway: { enabled: true, backend: 'mail-gateway' },
        enterpriseMail: { enabled: true },
      }),
    ).toThrow(/mailGateway\.backend enterprise/);
  });

  it('inert when not enabled', () => {
    const compiled = compileEnterpriseMail(DesiredStateSchema.parse({}));
    expect(compiled.enabled).toBe(false);
    expect(compiled.gatewayEdgeDeclarations).toEqual([]);
  });
});
