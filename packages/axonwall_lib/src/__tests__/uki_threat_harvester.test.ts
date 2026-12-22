import { describe, it, expect } from 'vitest';
import { BUILTIN_PLUGINS } from '../plugins/index.js';
import { PluginManifestSchema, UKI_KERNEL_FEATURE_PACKS } from '../schemas/index.js';

describe('ebpf-threat-harvester Edge UKI plugin registration', () => {
  it('registers threat-harvester as a valid UKI kernel feature pack', () => {
    expect(UKI_KERNEL_FEATURE_PACKS).toContain('threat-harvester');
  });

  it('declares edgeUki metadata on ebpf-threat-harvester and passes schema validation', () => {
    const plugin = BUILTIN_PLUGINS.find((p) => p.id === 'ebpf-threat-harvester');
    expect(plugin).toBeDefined();

    const parsed = PluginManifestSchema.parse(plugin);
    expect(parsed.edgeUki).toBeDefined();
    expect(parsed.edgeUki?.featurePack).toBe('threat-harvester');
    expect(parsed.edgeUki?.goBuildTag).toBe('threat_harvester');
    expect(parsed.edgeUki?.kconfig).toContain('CONFIG_NET_CLS_ACT=y');
    expect(parsed.edgeUki?.kconfig).toContain('CONFIG_NET_SCHED=y');
    expect(parsed.edgeUki?.kconfig).toContain('CONFIG_BPF_SYSCALL=y');
    expect(parsed.edgeUki?.kconfig).toContain('CONFIG_DEBUG_INFO_BTF=y');
  });
});
