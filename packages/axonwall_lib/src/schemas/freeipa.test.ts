import { describe, expect, it } from 'vitest';
import {
  DesiredStateSchema,
  FreeIpaConfigSchema,
  freeIpaPermanenceProblems,
} from './index.js';
import {
  capabilityProviders,
  enableStarterPack,
  findPluginById,
  findStarterPackById,
  isPluginEnabled,
} from '../plugins/index.js';

// Capability program Phase 4 slice 4.4: FreeIPA plugin manifest,
// DesiredState `freeipa:` section, CA-scenario matrix validation
// (D10 fail-closed, mkcert verdict encoded), realm/domain permanence,
// and the enterprise-identity starter pack. SPIKE-GATED (D18): these
// tests prove intent/validation only, never a live FreeIPA.

const base = {
  k3s: { enabled: true },
  identity: { domain: 'id.example.com', topology: 'single' as const },
  freeipa: { enabled: true },
};

describe('freeipa manifest + starter pack (4.4)', () => {
  it('declares id, dependency, provides, and conflicts', () => {
    const m = findPluginById('freeipa');
    expect(m?.dependencies).toEqual(['core-k3s']);
    expect(m?.provides).toEqual(['directory', 'kerberos', 'dns-authority', 'ca']);
    expect(m?.conflicts).toEqual(['directory-ldap']);
    expect(m?.defaultEnabled).toBe(false);
    const providers = capabilityProviders();
    expect(providers.get('directory')).toContain('freeipa');
    expect(providers.get('directory')).toContain('directory-ldap');
    expect(providers.get('kerberos')).toEqual(['freeipa']);
    expect(providers.get('ca')).toEqual(['freeipa']);
  });

  it('enterprise-identity pack enables freeipa with its k3s dependency', () => {
    expect(findStarterPackById('enterprise-identity')?.pluginIds).toEqual([
      'freeipa',
      'dns-authority',
    ]);
    const res = enableStarterPack('enterprise-identity', DesiredStateSchema.parse({}));
    expect(isPluginEnabled('core-k3s', res.state)).toBe(true);
    expect(isPluginEnabled('freeipa', res.state)).toBe(true);
    expect(res.state.freeipa?.enabled).toBe(true);
    // The pack arms the section only: backend flip is cutover (4.9).
    expect(res.state.identity?.backend ?? 'openldap').toBe('openldap');
  });
});

describe('freeipa DesiredState section (4.4)', () => {
  it('defaults match the chart contract sizing', () => {
    const cfg = FreeIpaConfigSchema.parse({});
    expect(cfg.namespace).toBe('freeipa');
    expect(cfg.mode).toBe('single');
    expect(cfg.replicas).toBe(1);
    expect(cfg.storageClass).toBe('axonwall-zfs-local');
    expect(cfg.pvcSizeGiB).toBe(20);
    expect(cfg.resources).toEqual({
      cpuRequest: '2',
      memoryRequestGiB: 4,
      cpuLimit: '4',
      memoryLimitGiB: 8,
    });
    expect(cfg.dnsEnabled).toBe(true);
    expect(cfg.caMode).toBe('integrated');
  });

  it('accepts single, degraded-2-node, and ha-3-node shapes', () => {
    expect(DesiredStateSchema.safeParse(base).success).toBe(true);
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        identity: { domain: 'id.example.com', topology: 'degraded-2-node' },
        freeipa: { enabled: true, mode: 'ha', replicas: 2 },
      }).success,
    ).toBe(true);
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        ha: {
          enabled: true,
          nodeId: 'node-a',
          nodes: [
            { id: 'node-a', address: '10.0.0.1', role: 'master', vrrpPriority: 150 },
            { id: 'node-b', address: '10.0.0.2', role: 'backup', vrrpPriority: 120 },
            { id: 'node-c', address: '10.0.0.3', role: 'backup', vrrpPriority: 110 },
          ],
        },
        identity: {
          backend: 'freeipa',
          domain: 'id.example.com',
          topology: 'ha-3-node',
          superMode: true,
        },
        freeipa: {
          enabled: true,
          mode: 'ha',
          replicas: 3,
          serverFqdns: ['ipa.id.example.com', 'ipa2.id.example.com', 'ipa3.id.example.com'],
        },
      }).success,
    ).toBe(true);
  });

  it('rejects topology/replica mismatches (negative controls)', () => {
    for (const freeipa of [
      { enabled: true, mode: 'ha', replicas: 1 },
      { enabled: true, mode: 'single', replicas: 2 },
      { enabled: true, mode: 'ha', replicas: 3 }, // topology single
    ]) {
      expect(DesiredStateSchema.safeParse({ ...base, freeipa }).success).toBe(false);
    }
    const res = DesiredStateSchema.safeParse({
      ...base,
      identity: { domain: 'id.example.com', topology: 'ha-3-node' },
      freeipa: { enabled: true, mode: 'ha', replicas: 2 },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.map((i) => i.message).join(' ')).toContain('exactly 3 replicas');
    }
  });

  it('requires core-k3s and a valid identity domain when enabled', () => {
    expect(
      DesiredStateSchema.safeParse({ identity: base.identity, freeipa: { enabled: true } })
        .success,
    ).toBe(false);
    const res = DesiredStateSchema.safeParse({
      k3s: { enabled: true },
      identity: { topology: 'single' },
      freeipa: { enabled: true },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.map((i) => i.message).join(' ')).toContain('identity domain');
    }
    expect(
      DesiredStateSchema.safeParse({ ...base, freeipa: { enabled: true, domain: 'id.local' } })
        .success,
    ).toBe(false);
  });

  it('fences realm/domain agreement and server FQDNs', () => {
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        freeipa: { enabled: true, domain: 'other.example.com' },
      }).success,
    ).toBe(false);
    expect(
      DesiredStateSchema.safeParse({ ...base, freeipa: { enabled: true, realm: 'WRONG.COM' } })
        .success,
    ).toBe(false);
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        freeipa: { enabled: true, serverFqdns: ['ipa.elsewhere.example.com'] },
      }).success,
    ).toBe(false);
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        identity: { domain: 'id.example.com', topology: 'degraded-2-node' },
        freeipa: {
          enabled: true,
          mode: 'ha',
          replicas: 2,
          serverFqdns: ['ipa.id.example.com', 'ipa.id.example.com'],
        },
      }).success,
    ).toBe(false);
  });

  it('rejects backend freeipa with the chart disabled or LDAP exposure off', () => {
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
        freeipa: { enabled: false },
      }).success,
    ).toBe(false);
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
        freeipa: { enabled: true, exposure: { ldap: false, ldaps: false } },
      }).success,
    ).toBe(false);
  });

  it('allows pre-cutover install beside directory-ldap, fences the flip', () => {
    // Migration (4.10): FreeIPA installs while OpenLDAP stays
    // frozen-intact; the conflict bites at identity.backend flip.
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        plugins: [{ id: 'directory-ldap', enabled: true }],
      }).success,
    ).toBe(true);
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
        plugins: [{ id: 'directory-ldap', enabled: true }],
      }).success,
    ).toBe(false);
  });
});

describe('CA-scenario matrix validation (D10, 4.4)', () => {
  it('refuses mkcert as external-CA signer with the verified explanation', () => {
    const res = DesiredStateSchema.safeParse({
      ...base,
      freeipa: {
        enabled: true,
        caMode: 'external',
        caExternalSigner: 'mkcert',
        caExternalChainSecretName: 'ipa-ca-chain',
      },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      const msg = res.error.issues.map((i) => i.message).join(' ');
      expect(msg).toContain('mkcert cannot sign a FreeIPA external CA');
      expect(msg).toContain('pathlen 0');
    }
    // Refused even when the section is disabled: illegal combos never persist.
    expect(
      DesiredStateSchema.safeParse({
        freeipa: { caMode: 'external', caExternalSigner: 'MKCert', caExternalChainSecretName: 'x' },
      }).success,
    ).toBe(false);
  });

  it('external without signer or chain is refused (fail-closed)', () => {
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        freeipa: { enabled: true, caMode: 'external', caExternalChainSecretName: 'chain' },
      }).success,
    ).toBe(false);
    const res = DesiredStateSchema.safeParse({
      ...base,
      freeipa: { enabled: true, caMode: 'external', caExternalSigner: 'step-ca' },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.map((i) => i.message).join(' ')).toContain('caExternalChainSecretName');
    }
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        freeipa: {
          enabled: true,
          caMode: 'external',
          caExternalSigner: 'step-ca',
          caExternalChainSecretName: 'ipa-ca-chain',
        },
      }).success,
    ).toBe(true);
  });

  it('ca-less without leafs is refused; mkcert leaves are acceptable', () => {
    const res = DesiredStateSchema.safeParse({
      ...base,
      freeipa: { enabled: true, caMode: 'ca-less' },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.map((i) => i.message).join(' ')).toContain('caLessLeafSecretName');
    }
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        freeipa: {
          enabled: true,
          caMode: 'ca-less',
          caLessLeafSecretName: 'ipa-leafs',
          caLessLeafSource: 'mkcert',
        },
      }).success,
    ).toBe(true);
  });

  it('non-integrated caMode with replicas > 1 is refused (fail-closed)', () => {
    for (const freeipa of [
      {
        enabled: true, mode: 'ha', replicas: 3, caMode: 'external',
        caExternalSigner: 'step-ca', caExternalChainSecretName: 'ipa-ca-chain',
      },
      {
        enabled: true, mode: 'ha', replicas: 2, caMode: 'ca-less',
        caLessLeafSecretName: 'ipa-leafs',
      },
    ]) {
      const res = DesiredStateSchema.safeParse({ ...base, freeipa });
      expect(res.success).toBe(false);
      if (!res.success) {
        expect(res.error.issues.map((i) => i.message).join(' ')).toContain('single server');
      }
    }
    // Integrated HA and single-server non-integrated stay legal.
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        ha: {
          enabled: true,
          nodeId: 'node-a',
          nodes: [
            { id: 'node-a', address: '10.0.0.1', role: 'master', vrrpPriority: 150 },
            { id: 'node-b', address: '10.0.0.2', role: 'backup', vrrpPriority: 120 },
            { id: 'node-c', address: '10.0.0.3', role: 'backup', vrrpPriority: 110 },
          ],
        },
        identity: { domain: 'id.example.com', topology: 'ha-3-node', superMode: true },
        freeipa: { enabled: true, mode: 'ha', replicas: 3, caMode: 'integrated' },
      }).success,
    ).toBe(true);
  });

  it('DNS-off is orthogonal; dnsAuthority freeipa requires integrated DNS', () => {
    expect(
      DesiredStateSchema.safeParse({ ...base, freeipa: { enabled: true, dnsEnabled: false } })
        .success,
    ).toBe(true);
    expect(
      DesiredStateSchema.safeParse({
        ...base,
        dnsAuthority: { enabled: true, backend: 'freeipa' },
        identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
        freeipa: { enabled: true, dnsEnabled: false },
      }).success,
    ).toBe(false);
  });

  it('enforces PVC and memory floors from the chart contract', () => {
    expect(() => FreeIpaConfigSchema.parse({ pvcSizeGiB: 10 })).toThrow();
    expect(() => FreeIpaConfigSchema.parse({ resources: { memoryRequestGiB: 2 } })).toThrow();
    expect(() =>
      FreeIpaConfigSchema.parse({ resources: { memoryRequestGiB: 8, memoryLimitGiB: 4 } }),
    ).toThrow(/memoryLimitGiB/);
  });
});

describe('realm/domain permanence (4.4)', () => {
  const prev = FreeIpaConfigSchema.parse({
    enabled: true,
    domain: 'id.example.com',
    realm: 'ID.EXAMPLE.COM',
    serverFqdns: ['ipa.id.example.com'],
  });
  it('allows growth and disable, refuses renames', () => {
    expect(freeIpaPermanenceProblems(prev, { ...prev, enabled: false })).toEqual([]);
    expect(
      freeIpaPermanenceProblems(prev, {
        ...prev,
        serverFqdns: ['ipa.id.example.com', 'ipa2.id.example.com'],
      }),
    ).toEqual([]);
    expect(freeIpaPermanenceProblems(prev, { ...prev, domain: 'new.example.com' })[0]).toContain(
      'permanent',
    );
    expect(freeIpaPermanenceProblems(prev, { ...prev, realm: 'NEW.EXAMPLE.COM' })[0]).toContain(
      'salts every Kerberos key',
    );
    expect(
      freeIpaPermanenceProblems(prev, { ...prev, serverFqdns: ['renamed.id.example.com'] })[0],
    ).toContain('replica replacement');
    expect(freeIpaPermanenceProblems(undefined, prev)).toEqual([]);
  });
});

describe('freeipa anti-affinity knob (4.11)', () => {
  const ha3 = (extra: Record<string, unknown>) => ({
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
    freeipa: { enabled: true, mode: 'ha', replicas: 3, ...extra },
  });
  it('ha-3-node refuses a weaker explicit antiAffinity', () => {
    expect(() => DesiredStateSchema.parse(ha3({ antiAffinity: 'preferred' }))).toThrow(
      /antiAffinity required/,
    );
    expect(() => DesiredStateSchema.parse(ha3({ antiAffinity: 'none' }))).toThrow(
      /antiAffinity required/,
    );
  });
  it('ha-3-node accepts required or unset (derived)', () => {
    expect(DesiredStateSchema.parse(ha3({ antiAffinity: 'required' })).freeipa?.antiAffinity).toBe(
      'required',
    );
    expect(DesiredStateSchema.parse(ha3({})).freeipa?.antiAffinity).toBeUndefined();
  });
});

describe('freeipa backup wiring (4.12)', () => {
  const base = (backup: Record<string, unknown>) => ({
    capabilities: { k3sEnabled: true },
    identity: { domain: 'id.example.org', topology: 'single' },
    freeipa: { enabled: true, backup },
  });
  it('backup disabled by default (N6)', () => {
    const state = DesiredStateSchema.parse(base({}));
    expect(state.freeipa?.backup.enabled).toBe(false);
    expect(state.freeipa?.backup.schedule).toBe('17 3 * * *');
    expect(state.freeipa?.backup.retention).toBe(7);
  });
  it('enabled backup without destination or key is refused', () => {
    expect(() => DesiredStateSchema.parse(base({ enabled: true }))).toThrow(/backup\.destination/);
    expect(() =>
      DesiredStateSchema.parse(base({ enabled: true, destination: 's3://bucket/ipa' })),
    ).toThrow(/encryptionKeySecretName/);
    expect(() =>
      DesiredStateSchema.parse(base({ enabled: true, encryptionKeySecretName: 'ipa-backup-key' })),
    ).toThrow(/backup\.destination/);
  });
  it('enabled backup with destination and key parses', () => {
    const state = DesiredStateSchema.parse(
      base({ enabled: true, destination: 's3://bucket/ipa', encryptionKeySecretName: 'ipa-backup-key', retention: 14 }),
    );
    expect(state.freeipa?.backup.retention).toBe(14);
  });
});
