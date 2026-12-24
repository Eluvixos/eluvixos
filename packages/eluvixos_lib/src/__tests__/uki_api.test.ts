import { describe, it, expect } from 'vitest';
import {
  UkiApiPathSchema,
  UkiDesiredConfigSchema,
  translateDesiredStateToUkiConfig,
} from '../uki-api/index.js';
import { BUILTIN_PLUGINS } from '../plugins/index.js';

describe('@eluvixos/lib/uki-api', () => {
  it('translates Ecosystem OS DesiredState into standalone UkiDesiredConfig', () => {
    const cfg = translateDesiredStateToUkiConfig(
      {
        hostedEdge: {
          enabled: true,
          wan: { device: 'ens3' },
          lan: { device: 'ens4' },
          portForwards: [
            { proto: 'tcp', wanPort: 443, targetIp: '10.10.0.2', targetPort: 443, comment: 'https-proxy' },
          ],
          plugins: ['ebpf-threat-harvester'],
        } as any,
        rules: [
          { action: 'pass', protocol: 'tcp', destinationPort: '22', description: 'allow-ssh', enabled: true },
        ] as any,
      },
      { confirmTimeoutSec: 60 },
    );

    const parsed = UkiDesiredConfigSchema.parse(cfg);
    expect(parsed.wanInterface).toBe('ens3');
    expect(parsed.lanInterface).toBe('ens4');
    expect(parsed.firewall?.portForwards).toHaveLength(1);
    expect(parsed.firewall?.rules?.[0]?.dstPort).toBe(22);
    expect(parsed.harvester?.enabled).toBe(true);
    expect(parsed.confirmTimeoutSec).toBe(60);
  });

  it('validates UKI API paths fail-closed against traversal and schemes', () => {
    expect(UkiApiPathSchema.safeParse('/openapi.json').success).toBe(true);
    expect(UkiApiPathSchema.safeParse('/api/v1/config/compile').success).toBe(true);
    expect(UkiApiPathSchema.safeParse('/api/v1/../secret').success).toBe(false);
    expect(UkiApiPathSchema.safeParse('https://evil.example/api/v1/status').success).toBe(false);
    expect(UkiApiPathSchema.safeParse('/etc/passwd').success).toBe(false);
  });

  it('renames custom-kernel-studio plugin metadata to Axonwall Studio', () => {
    const studio = BUILTIN_PLUGINS.find((p) => p.id === 'custom-kernel-studio');
    expect(studio?.menuEntry?.title).toBe('Axonwall Studio');
    expect(studio?.name).toContain('Axonwall Studio');
  });
});
