import { describe, it, expect } from 'vitest';
import { DesiredStateSchema } from '../schemas/index.js';
import {
  BUILTIN_PLUGINS,
  findPluginById,
  getPluginDependencies,
  isPluginEnabled,
  enablePluginWithDependencies,
  disablePluginWithDependents,
} from './index.js';

describe('Virt Manager Studio (virt-manager) plugin', () => {
  it('registers virt-manager as an opt-in extension depending on core-virt', () => {
    const manifest = BUILTIN_PLUGINS.find((p) => p.id === 'virt-manager');
    expect(manifest).toBeDefined();
    expect(findPluginById('virt-manager')).toEqual(manifest);
    expect(manifest?.category).toBe('extension');
    expect(manifest?.defaultEnabled).toBe(false);
    expect(manifest?.dependencies).toEqual(['core-virt']);
    expect(manifest?.privileges).toEqual(['virt.admin']);
    expect(manifest?.menuEntry?.path).toBe('/compute/vms');
    expect(manifest?.packages).toBeUndefined();
    expect(getPluginDependencies('virt-manager')).toEqual(['core-virt']);
  });

  it('defaults to disabled when state is null or DesiredState omits virt-manager', () => {
    expect(isPluginEnabled('virt-manager', null)).toBe(false);
    expect(isPluginEnabled('virt-manager', undefined)).toBe(false);
    const defaultState = DesiredStateSchema.parse({});
    expect(isPluginEnabled('virt-manager', defaultState)).toBe(false);
  });

  it('auto-enables core-virt via dependencies and disables cleanly', () => {
    const baseState = DesiredStateSchema.parse({
      plugins: [],
    });
    const enabled = enablePluginWithDependencies('virt-manager', baseState);
    expect(enabled.autoEnabledDependencies).toContain('core-virt');
    expect(isPluginEnabled('core-virt', enabled.state)).toBe(true);
    expect(isPluginEnabled('virt-manager', enabled.state)).toBe(true);

    const disabled = disablePluginWithDependents('virt-manager', enabled.state);
    expect(disabled.autoDisabledDependents).toEqual([]);
    expect(isPluginEnabled('virt-manager', disabled.state)).toBe(false);
    expect(isPluginEnabled('core-virt', disabled.state)).toBe(true);
  });
});
