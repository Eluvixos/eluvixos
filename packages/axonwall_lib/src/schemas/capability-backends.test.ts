import { describe, expect, it } from 'vitest';
import {
  DesiredStateSchema,
  deriveBaseDn,
  deriveRealm,
  identityDomainProblem,
  isValidIdentityDomain,
} from './index.js';

// Capability program slice 1.1: backend enums, naming policy (D2), and
// the first DesiredState cross-field validation. Legacy documents must
// parse unchanged; illegal backend combinations must be rejected with
// actionable messages (negative controls).

describe('identity naming policy (D2)', () => {
  it('accepts a real subdomain and the home.arpa fallback', () => {
    expect(isValidIdentityDomain('id.example.com')).toBe(true);
    expect(isValidIdentityDomain('home.arpa')).toBe(true);
    expect(isValidIdentityDomain('corp.home.arpa')).toBe(true);
  });

  it('rejects .local, bare labels, and malformed domains for new identity', () => {
    expect(identityDomainProblem('axonwall.local')).toContain('.local');
    expect(identityDomainProblem('local')).toContain('dotted');
    expect(identityDomainProblem('example')).toContain('dotted');
    expect(identityDomainProblem('-bad.example.com')).toContain('invalid label');
    expect(identityDomainProblem('bad_label.example.com')).toContain('invalid label');
    expect(isValidIdentityDomain('')).toBe(false);
  });

  it('derives realm and base DN from the domain', () => {
    expect(deriveRealm('id.example.com')).toBe('ID.EXAMPLE.COM');
    expect(deriveRealm('Home.ARPA.')).toBe('HOME.ARPA');
    expect(deriveBaseDn('id.example.com')).toBe('dc=id,dc=example,dc=com');
  });
});

describe('backend enums + cross-field validation (slice 1.1)', () => {
  it('legacy documents parse unchanged and default to the lightweight tier', () => {
    const legacy = DesiredStateSchema.parse({
      system: { hostname: 'axonwall', domain: 'local' },
      identity: { ldapEnabled: true },
      mailGateway: { enabled: true },
    });
    expect(legacy.identity?.backend).toBe('openldap');
    expect(legacy.identity?.superMode).toBe(false);
    expect(legacy.mailGateway?.backend).toBe('mail-gateway');

    const fresh = DesiredStateSchema.parse({});
    expect(fresh.system.domain).toBe('local');
  });

  it('accepts a well-formed FreeIPA selection', () => {
    const state = DesiredStateSchema.parse({
      k3s: { enabled: true },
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
        realm: 'ID.EXAMPLE.COM',
        topology: 'ha-3-node',
        superMode: true,
      },
    });
    expect(state.identity?.backend).toBe('freeipa');
  });

  it('accepts FreeIPA naming from a valid system.domain', () => {
    const state = DesiredStateSchema.parse({
      system: { domain: 'home.arpa' },
      capabilities: { k3sEnabled: true },
      identity: { backend: 'freeipa', topology: 'single' },
    });
    expect(state.identity?.topology).toBe('single');
  });

  it('rejects FreeIPA without core-k3s (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.some((i) => i.message.includes('requires core-k3s'))).toBe(true);
    }
  });

  it('rejects FreeIPA without a declared topology (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      k3s: { enabled: true },
      identity: { backend: 'freeipa', domain: 'id.example.com' },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.some((i) => i.message.includes('identity.topology'))).toBe(true);
    }
  });

  it('rejects FreeIPA on a .local identity domain (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      system: { domain: 'axonwall.local' },
      k3s: { enabled: true },
      identity: { backend: 'freeipa', topology: 'single' },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.some((i) => i.message.includes('.local'))).toBe(true);
    }
    // identity.domain itself is fenced at the field level too.
    expect(
      DesiredStateSchema.safeParse({ identity: { domain: 'axonwall.local' } }).success,
    ).toBe(false);
  });

  it('rejects a realm that does not equal the derivation (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      k3s: { enabled: true },
      identity: {
        backend: 'freeipa',
        domain: 'id.example.com',
        realm: 'OTHER.EXAMPLE.COM',
        topology: 'single',
      },
    });
    expect(res.success).toBe(false);
    if (!res.success) {
      expect(res.error.issues.some((i) => i.message.includes('permanent'))).toBe(true);
    }
  });

  it('rejects directory-ldap co-resident with FreeIPA on 389/636 (negative controls)', () => {
    const viaFlag = DesiredStateSchema.safeParse({
      k3s: { enabled: true },
      identity: {
        backend: 'freeipa',
        domain: 'id.example.com',
        topology: 'single',
        ldapEnabled: true,
      },
    });
    expect(viaFlag.success).toBe(false);

    const viaPlugin = DesiredStateSchema.safeParse({
      k3s: { enabled: true },
      identity: { backend: 'freeipa', domain: 'id.example.com', topology: 'single' },
      plugins: [{ id: 'directory-ldap', enabled: true }],
    });
    expect(viaPlugin.success).toBe(false);
    if (!viaPlugin.success) {
      expect(viaPlugin.error.issues.some((i) => i.message.includes('shadowed'))).toBe(true);
    }
  });

  it('rejects super mode without a topology that can carry it (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      identity: { superMode: true, topology: 'single' },
    });
    expect(res.success).toBe(false);
  });

  it('rejects the enterprise mail backend without core-k3s (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      mailGateway: { enabled: true, backend: 'enterprise' },
    });
    expect(res.success).toBe(false);
    const ok = DesiredStateSchema.safeParse({
      k3s: { enabled: true },
      mailGateway: { enabled: true, backend: 'enterprise' },
      // Phase 5 scaffold: the enterprise backend requires its
      // section declared (enum/section must agree).
      enterpriseMail: { enabled: true },
    });
    expect(ok.success).toBe(true);
  });
});
