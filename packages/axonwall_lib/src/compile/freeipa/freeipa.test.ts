import { describe, expect, it } from 'vitest';
import {
  FREEIPA_CHART_REF,
  FREEIPA_CHART_VERSION,
  FREEIPA_IMAGE_DIGEST,
  FREEIPA_IMAGE_REPOSITORY,
  compileFreeIpa,
  freeIpaManagedConfig,
  freeIpaServerFqdns,
} from './index.js';
import { DesiredStateSchema, type DesiredState } from '../../schemas/index.js';

// Capability program Phase 4 slice 4.5: HelmChart CR compiler
// goldens against the axonwall/charts freeipa values contract.
// SPIKE-GATED (D18): compilation is intent, not live proof.

function state(over: Record<string, unknown> = {}): Partial<DesiredState> {
  return {
    k3s: { enabled: true },
    identity: { domain: 'id.example.com', topology: 'single' },
    freeipa: { enabled: true },
    plugins: [{ id: 'freeipa', enabled: true }],
    ...over,
  } as Partial<DesiredState>;
}

describe('compileFreeIpa (4.5)', () => {
  it('renders one pinned HelmChart CR with chart-contract values (golden)', () => {
    const compiled = compileFreeIpa(state());
    expect(compiled.enabled).toBe(true);
    expect(compiled.realm).toBe('ID.EXAMPLE.COM');
    expect(compiled.baseDn).toBe('dc=id,dc=example,dc=com');
    expect(compiled.servers).toEqual([
      {
        releaseName: 'freeipa',
        fqdn: 'ipa.id.example.com',
        chartMode: 'master',
        masterFqdn: '',
        setupCa: true,
      },
    ]);
    const yaml = compiled.helmChartYaml;
    expect(yaml).toContain('apiVersion: helm.cattle.io/v1');
    expect(yaml).toContain(`chart: ${FREEIPA_CHART_REF}`);
    expect(yaml).not.toContain('repo:');
    expect(yaml).toContain(`version: "${FREEIPA_CHART_VERSION}"`);
    expect(yaml).toContain('targetNamespace: freeipa');
    expect(yaml).toContain('mode: master');
    expect(yaml).toContain('realm: "ID.EXAMPLE.COM"');
    expect(yaml).toContain('fqdn: "ipa.id.example.com"');
    expect(yaml).toContain('name: freeipa-dm');
    expect(yaml).toContain('name: freeipa-admin');
    expect(yaml).toContain('size: 20Gi');
    expect(yaml).toContain('storageClass: "axonwall-zfs-local"');
    expect(yaml).toContain('memory: 4Gi');
    expect(yaml).toContain('antiAffinity: preferred');
    // The image pin is the chart default; values never override it
    // (bundle validator forbids `image` in Helm values).
    expect(yaml).not.toContain('image:');
    expect(yaml).not.toContain('quay.io');
    // Pin truth 2026-12-15: chart 0.1.3 published (axonwall/charts
    // PR #4 merge, anonymous pull verified); its default is the
    // public ghcr mirror pin recorded by the image constants.
    expect(FREEIPA_CHART_VERSION).toBe('0.1.3');
    expect(FREEIPA_IMAGE_REPOSITORY).toBe('ghcr.io/axonwall/freeipa-server');
    expect(FREEIPA_IMAGE_DIGEST).toBe(
      'sha256:7d0e5cb6a892bae474f3918084d0fc1da1d7097041e9747a3421608c9bc20db1',
    );
    expect(compiled.spikeGated).toBe(true);
    expect(compiled.warnings.join(' ')).toContain('spike-gated');
  });

  it('renders per-replica CRs for ha-3-node with required anti-affinity', () => {
    const compiled = compileFreeIpa(
      state({
        identity: { domain: 'id.example.com', topology: 'ha-3-node', superMode: true },
        freeipa: { enabled: true, mode: 'ha', replicas: 3 },
      }),
    );
    expect(compiled.servers.map((s) => s.chartMode)).toEqual(['master', 'replica', 'replica']);
    expect(compiled.servers.map((s) => s.fqdn)).toEqual([
      'ipa.id.example.com',
      'ipa2.id.example.com',
      'ipa3.id.example.com',
    ]);
    expect(compiled.servers[1]?.masterFqdn).toBe('ipa.id.example.com');
    expect(compiled.helmChartYaml.match(/kind: HelmChart/g)).toHaveLength(3);
    expect(compiled.helmChartYaml).toContain('name: freeipa-2');
    expect(compiled.helmChartYaml).toContain('antiAffinity: required');
    expect(compiled.helmChartYaml).toContain('whenUnsatisfiable: DoNotSchedule');
    // OTP secret reference only; no OTP value anywhere.
    expect(compiled.helmChartYaml).toContain('name: "freeipa-2-otp"');
    expect(compiled.degraded).toBe(false);
  });

  it('labels degraded-2-node and keeps scheduling soft (N5)', () => {
    const compiled = compileFreeIpa(
      state({
        identity: { domain: 'id.example.com', topology: 'degraded-2-node' },
        freeipa: { enabled: true, mode: 'ha', replicas: 2 },
      }),
    );
    expect(compiled.degraded).toBe(true);
    expect(compiled.warnings.join(' ')).toContain('Degraded 2-node');
    expect(compiled.helmChartYaml).toContain('antiAffinity: preferred');
  });

  it('CA/DNS matrix values pass through exactly', () => {
    const external = compileFreeIpa(
      state({
        freeipa: {
          enabled: true,
          caMode: 'external',
          caExternalSigner: 'step-ca',
          caExternalChainSecretName: 'ipa-ca-chain',
          dnsEnabled: false,
        },
      }),
    );
    expect(external.helmChartYaml).toContain('mode: external');
    expect(external.helmChartYaml).toContain('signer: "step-ca"');
    expect(external.helmChartYaml).toContain('chainSecretName: "ipa-ca-chain"');
    expect(external.helmChartYaml).toContain('enabled: false');
    expect(external.warnings.join(' ')).toContain('cannot auto-renew');

    const caLess = compileFreeIpa(
      state({
        freeipa: { enabled: true, caMode: 'ca-less', caLessLeafSecretName: 'ipa-leafs' },
      }),
    );
    expect(caLess.helmChartYaml).toContain('leafSecretName: "ipa-leafs"');
    expect(caLess.servers[0]?.setupCa).toBe(false);
    expect(caLess.warnings.join(' ')).toContain('manual');
  });

  it('ca.mode fence: non-integrated CA with replicas emits no CR (fail-closed)', () => {
    for (const ca of [
      { caMode: 'external', caExternalSigner: 'step-ca', caExternalChainSecretName: 'ipa-ca-chain' },
      { caMode: 'ca-less', caLessLeafSecretName: 'ipa-leafs' },
    ]) {
      const compiled = compileFreeIpa(
        state({
          identity: { domain: 'id.example.com', topology: 'ha-3-node', superMode: true },
          freeipa: { enabled: true, mode: 'ha', replicas: 3, ...ca },
        }),
      );
      expect(compiled.enabled).toBe(false);
      expect(compiled.helmChartYaml).toBe('');
      expect(compiled.warnings.join(' ')).toContain('single-server only');
    }
    // Integrated HA: replicas render integrated CA, no signer/chain.
    const ha = compileFreeIpa(
      state({
        identity: { domain: 'id.example.com', topology: 'ha-3-node', superMode: true },
        freeipa: { enabled: true, mode: 'ha', replicas: 3 },
      }),
    );
    expect(ha.helmChartYaml.match(/mode: integrated/g)).toHaveLength(3);
    expect(ha.helmChartYaml).not.toContain('mode: external');
    expect(ha.helmChartYaml).not.toContain('mode: ca-less');
  });

  it('fail-closed: no CR without k3s or a valid identity domain', () => {
    const noK3s = compileFreeIpa(state({ k3s: { enabled: false } }));
    expect(noK3s.enabled).toBe(false);
    expect(noK3s.helmChartYaml).toBe('');
    const noDomain = compileFreeIpa(
      state({ identity: { topology: 'single' }, system: { domain: 'local' } }),
    );
    expect(noDomain.enabled).toBe(false);
    expect(noDomain.helmChartYaml).toBe('');
    const disabled = compileFreeIpa(state({ freeipa: { enabled: false } }));
    expect(disabled.enabled).toBe(false);
    expect(disabled.helmChartYaml).toBe('');
  });

  it('explicit server FQDNs win; derivation is deterministic', () => {
    expect(
      freeIpaServerFqdns({ serverFqdns: ['auth.id.example.com'], replicas: 2 }, 'id.example.com'),
    ).toEqual(['auth.id.example.com', 'ipa2.id.example.com']);
  });

  it('managed config is secret-free and carries the CR yaml', () => {
    const compiled = compileFreeIpa(state());
    const managed = freeIpaManagedConfig(compiled);
    expect(managed.enabled).toBe(true);
    expect(String(managed.helmChartYaml)).toContain('kind: HelmChart');
    // Only secret REFERENCES (name + key) ride along, never values.
    expect(JSON.stringify(managed)).toContain('name: freeipa-dm');
    expect(JSON.stringify(managed)).not.toContain('stringData');
  });
});

describe('freeipa backup passthrough (4.12)', () => {
  it('backup values pass through on master only', () => {
    const state = DesiredStateSchema.parse({
      capabilities: { k3sEnabled: true },
      ha: {
        enabled: true,
        nodeId: 'node-a',
        nodes: [
          { id: 'node-a', address: '10.0.0.1', role: 'master', vrrpPriority: 150 },
          { id: 'node-b', address: '10.0.0.2', role: 'backup', vrrpPriority: 120 },
          { id: 'node-c', address: '10.0.0.3', role: 'backup', vrrpPriority: 110 },
        ],
      },
      identity: { domain: 'id.example.org', topology: 'ha-3-node', superMode: true },
      freeipa: {
        enabled: true,
        mode: 'ha',
        replicas: 3,
        backup: {
          enabled: true,
          destination: 's3://bucket/ipa',
          encryptionKeySecretName: 'ipa-backup-key',
          retention: 14,
        },
      },
    });
    const compiled = compileFreeIpa(state);
    expect(compiled.helmChartYaml).toContain('destination: "s3://bucket/ipa"');
    expect(compiled.helmChartYaml).toContain('name: "ipa-backup-key"');
    expect(compiled.helmChartYaml).toContain('retention: 14');
    const enabledCount = compiled.helmChartYaml.split('enabled: true').length - 1;
    // networkPolicy/topologySpread lines aside, backup enabled:true
    // appears exactly once (master release).
    const backupEnabled = compiled.helmChartYaml.match(/backup:\n\s+enabled: true/g) ?? [];
    expect(backupEnabled).toHaveLength(1);
    expect(enabledCount).toBeGreaterThanOrEqual(1);
    expect(compiled.warnings.join(' ')).not.toContain('backup is disabled');
  });
  it('disabled backup warns (N6)', () => {
    const state = DesiredStateSchema.parse({
      capabilities: { k3sEnabled: true },
      identity: { domain: 'id.example.org', topology: 'single' },
      freeipa: { enabled: true },
    });
    const compiled = compileFreeIpa(state);
    expect(compiled.helmChartYaml).toMatch(/backup:\n\s+enabled: false/);
    expect(compiled.warnings.join(' ')).toContain('backup is disabled');
  });
});
