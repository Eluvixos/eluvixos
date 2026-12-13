import { describe, expect, it } from 'vitest';
import { DesiredStateSchema, QuickCertsConfigSchema } from './index.js';
import {
  disablePluginWithDependents,
  enablePluginWithDependencies,
  findPluginById,
  isPluginEnabled,
} from '../plugins/index.js';

// Capability program slice 1.9: quickCerts section (N10 SAN policy
// default) + manifest.

describe('QuickCertsConfigSchema', () => {
  it('defaults to internal-only SAN policy', () => {
    const cfg = QuickCertsConfigSchema.parse({});
    expect(cfg.enabled).toBe(false);
    expect(cfg.sanPolicy).toBe('internal');
    expect(cfg.widenedAcknowledged).toBe(false);
  });

  it('rejects .local internal domain (negative control)', () => {
    expect(
      QuickCertsConfigSchema.safeParse({ internalDomain: 'axonwall.local' }).success,
    ).toBe(false);
  });

  it('unrestricted policy requires explicit acknowledgement (negative control)', () => {
    const res = DesiredStateSchema.safeParse({
      quickCerts: { enabled: true, sanPolicy: 'unrestricted' },
    });
    expect(res.success).toBe(false);
    const ok = DesiredStateSchema.safeParse({
      quickCerts: { enabled: true, sanPolicy: 'unrestricted', widenedAcknowledged: true },
    });
    expect(ok.success).toBe(true);
  });
});

describe('quick-certs manifest + enablement', () => {
  it('manifest declares mkcert packages and provides quick-certs', () => {
    const m = findPluginById('quick-certs');
    expect(m?.defaultEnabled).toBe(false);
    expect(m?.provides).toEqual(['quick-certs']);
    expect(m?.packages?.debian).toContain('mkcert');
    expect(m?.packages?.alpine).toContain('mkcert');
    expect(m?.menuEntry?.path).toBe('/system/quick-certs');
  });

  it('enable/disable syncs the quickCerts section', () => {
    const fresh = DesiredStateSchema.parse({});
    expect(isPluginEnabled('quick-certs', fresh)).toBe(false);
    const en = enablePluginWithDependencies('quick-certs', fresh);
    expect(en.state.quickCerts?.enabled).toBe(true);
    const dis = disablePluginWithDependents('quick-certs', en.state);
    expect(dis.state.quickCerts?.enabled).toBe(false);
  });
});
