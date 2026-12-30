import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../schemas/index.js';
import {
  BUILTIN_PLUGINS,
  CORE_ROLE_PLUGIN_IDS,
  PLUGIN_STARTER_PACKS,
  disablePluginWithDependents,
  enablePluginWithDependencies,
  enableStarterPack,
  findPluginById,
  findStarterPackById,
  getStarterPackPluginIdsWithDeps,
  isPluginEnabled,
} from './index.js';

const NEW_OPT_IN_PLUGIN_IDS = [
  'suricata-ids',
  'crowdsec-bouncer',
  'frr-routing',
  'openvpn',
  'ipsec-strongswan',
  'captive-portal',
  'tls-decryption',
  'identity-aware-proxy',
  'directory-ldap',
  'enterprise-sso',
  'firewall-importer',
  'mcp-ai-control',
  'custom-kernel-studio',
  'high-availability',
  'fleet-controller',
  'etckeeper-audit',
  'web-terminal',
  'packet-diagnostics',
] as const;

const FLIPPED_DEFAULT_OFF_IDS = [
  'cli-workstation',
  'host-malware-rootkit',
  'coroot-ebpf-apm',
] as const;

describe('Lean Router/NGFW Core & Plugin Migration', () => {
  it('enables only core-firewall on null or fresh DesiredState and keeps all 18 new + 3 flipped plugins opt-in', () => {
    const fresh = DesiredStateSchema.parse({});
    expect(isPluginEnabled('core-firewall', null)).toBe(true);
    expect(isPluginEnabled('core-firewall', fresh)).toBe(true);

    for (const id of [...NEW_OPT_IN_PLUGIN_IDS, ...FLIPPED_DEFAULT_OFF_IDS, 'ai-copilot', 'docs-portal']) {
      const manifest = findPluginById(id);
      expect(manifest, `missing manifest for ${id}`).toBeDefined();
      expect(manifest?.defaultEnabled, `${id} must have defaultEnabled: false`).toBe(false);
      expect(isPluginEnabled(id, null), `${id} should default disabled on null state`).toBe(false);
      expect(isPluginEnabled(id, fresh), `${id} should default disabled on fresh state`).toBe(false);
    }
  });

  it('auto-preserves legacy DesiredState enabled configurations on upgrade unless explicitly disabled', () => {
    const legacyState = DesiredStateSchema.parse({
      suricata: { enabled: true },
      crowdsec: { enabled: true },
      frr: { enabled: true },
      openvpn: { enabled: true },
      ipsec: { enabled: true },
      captivePortal: { enabled: true },
      tlsDecryption: { enabled: true },
      zeroTrust: { enabled: true },
      identity: { ldapEnabled: true },
      sso: { enabled: true },
      ha: { enabled: true },
      fleet: { enabled: true },
      mcp: { enabled: true },
      hostDefense: { enabled: true },
      observability: {
        ebpfApm: { enabled: true },
      },
    });

    for (const id of [
      'suricata-ids',
      'crowdsec-bouncer',
      'frr-routing',
      'openvpn',
      'ipsec-strongswan',
      'captive-portal',
      'tls-decryption',
      'identity-aware-proxy',
      'directory-ldap',
      'enterprise-sso',
      'high-availability',
      'fleet-controller',
      'mcp-ai-control',
      'host-malware-rootkit',
      'coroot-ebpf-apm',
    ]) {
      expect(isPluginEnabled(id, legacyState), `${id} should auto-preserve on upgrade`).toBe(true);
      const disabled = disablePluginWithDependents(id, legacyState);
      expect(isPluginEnabled(id, disabled.state), `${id} should disable cleanly`).toBe(false);
    }
  });

  it('toggles all 18 new plugins via enablePluginWithDependencies / disablePluginWithDependents', () => {
    let state = DesiredStateSchema.parse({});
    for (const id of NEW_OPT_IN_PLUGIN_IDS) {
      const en = enablePluginWithDependencies(id, state);
      expect(isPluginEnabled(id, en.state), `${id} enable failed`).toBe(true);
      const dis = disablePluginWithDependents(id, en.state);
      expect(isPluginEnabled(id, dis.state), `${id} disable failed`).toBe(false);
      state = dis.state;
    }
  });

  it('validates all 6 Starter Packs and enables every pack member cleanly', () => {
    expect(PLUGIN_STARTER_PACKS).toHaveLength(6);
    for (const pack of PLUGIN_STARTER_PACKS) {
      expect(findStarterPackById(pack.id)?.id).toBe(pack.id);
      for (const pid of pack.pluginIds) {
        expect(BUILTIN_PLUGINS.some((p) => p.id === pid), `pack ${pack.id} references unknown plugin ${pid}`).toBe(true);
      }
      const res = enableStarterPack(pack.id, DesiredStateSchema.parse({}));
      if (pack.id === 'enterprise-ngfw') {
        expect(res.state.ha?.enabled).not.toBe(true);
        expect(res.haDeferredReason).toContain('High Availability (keepalived) was left off');
      }
      for (const pid of pack.pluginIds) {
        expect(isPluginEnabled(pid, res.state), `pack ${pack.id} failed to enable ${pid}`).toBe(true);
      }
      const withDeps = getStarterPackPluginIdsWithDeps(pack.id);
      for (const pid of pack.pluginIds) {
        expect(withDeps).toContain(pid);
      }
    }
  });

  it('maintains 100% manifest parity between TypeScript BUILTIN_PLUGINS and Go apps/axonwalld/engine/plugins.go', () => {
    const pluginsGoPath = path.resolve(import.meta.dirname, '../../../../apps/eluvixd/engine/plugins.go');
    const goSrc = fs.readFileSync(pluginsGoPath, 'utf8');

    const goMap = new Map<
      string,
      {
        defaultEnabled: boolean;
        dependencies: string[];
        systemdUnits: string[];
        debian: string[];
        alpine: string[];
        arch: string[];
        provides: string[];
        conflicts: string[];
      }
    >();

    const parts = goSrc.split(/\n\t\t\{\n\t\t\tID:\s*"/);
    for (let i = 1; i < parts.length; i++) {
      const chunk = parts[i]!;
      const id = chunk.slice(0, chunk.indexOf('"'));
      const blockEnd = chunk.indexOf('\n\t\t},');
      const body = blockEnd >= 0 ? chunk.slice(0, blockEnd) : chunk.slice(0, 3000);
      const extractSlice = (field: string): string[] => {
        const m = body.match(new RegExp(`${field}:\\s*\\[\\]string\\{([^}]*)\\}`));
        if (!m) return [];
        return [...m[1]!.matchAll(/"([^"]+)"/g)].map((x) => x[1]!);
      };
      goMap.set(id, {
        defaultEnabled: /DefaultEnabled:\s*true/.test(body),
        dependencies: extractSlice('Dependencies'),
        systemdUnits: extractSlice('SystemdUnits'),
        debian: extractSlice('DebianPackages'),
        alpine: extractSlice('AlpinePackages'),
        arch: extractSlice('ArchPackages'),
        provides: extractSlice('Provides'),
        conflicts: extractSlice('Conflicts'),
      });
    }

  // Batch 1 completion: the four moved plugins have no Go literal
  // anymore — their Go definition is the canonical plugin.json
  // embedded in plugin_manifests_generated.go (go generate) and
  // parsed by the manifest reader at startup. Parity for them is
  // asserted against plugin.json itself, plus the generated file
  // embedding the same bytes; the remaining literals still compare
  // against plugins.go.
  const MOVED_PLUGIN_IDS = ['mail-gateway', 'caching-proxy', 'netboot-pxe', 'reverse-proxy-waf', 'dns-authority', 'qemu-guest-agent'] as const;
  const sorted = (arr?: string[]) => [...(arr || [])].sort();
  for (const plugin of BUILTIN_PLUGINS) {
    if (CORE_ROLE_PLUGIN_IDS.has(plugin.id) || plugin.id.startsWith('cli-emacs')) continue;
    if ((MOVED_PLUGIN_IDS as readonly string[]).includes(plugin.id)) continue;
    const g = goMap.get(plugin.id);
    expect(g, `Go extension definition missing for ${plugin.id}`).toBeDefined();
    expect(Boolean(plugin.defaultEnabled), `defaultEnabled mismatch on ${plugin.id}`).toBe(g!.defaultEnabled);
    expect(sorted(plugin.dependencies), `dependencies mismatch on ${plugin.id}`).toEqual(sorted(g!.dependencies));
    expect(sorted(plugin.systemdUnits), `systemdUnits mismatch on ${plugin.id}`).toEqual(sorted(g!.systemdUnits));
    expect(sorted(plugin.packages?.debian), `debian packages mismatch on ${plugin.id}`).toEqual(sorted(g!.debian));
    expect(sorted(plugin.packages?.alpine), `alpine packages mismatch on ${plugin.id}`).toEqual(sorted(g!.alpine));
    expect(sorted(plugin.packages?.arch), `arch packages mismatch on ${plugin.id}`).toEqual(sorted(g!.arch));
    // Capability fields (slice 1.2): TS/Go drift here would make the
    // console's provides/shadowing display lie about the daemon.
    expect(sorted(plugin.provides), `provides mismatch on ${plugin.id}`).toEqual(sorted(g!.provides));
    expect(sorted(plugin.conflicts), `conflicts mismatch on ${plugin.id}`).toEqual(sorted(g!.conflicts));
  }

  const generatedGoPath = path.resolve(
    import.meta.dirname,
    '../../../../apps/eluvixd/engine/plugin_manifests_generated.go',
  );
  const generatedGoSrc = fs.readFileSync(generatedGoPath, 'utf8');
  for (const id of MOVED_PLUGIN_IDS) {
    const pluginJsonPath = path.resolve(import.meta.dirname, `../../../../plugins/plugins/${id}/plugin.json`);
    const rawJson = fs.readFileSync(pluginJsonPath, 'utf8').trim();
    const pj = JSON.parse(rawJson) as {
      id: string;
      version: string;
      defaultEnabled?: boolean;
      dependencies?: string[];
      systemdUnits?: string[];
      packages?: { debian?: string[]; alpine?: string[]; arch?: string[] };
      cliBinaries?: string[];
      provides?: string[];
      conflicts?: string[];
      source?: { repo?: string; official?: boolean };
    };
    const plugin = BUILTIN_PLUGINS.find((p) => p.id === id);
    expect(plugin, `TS manifest missing for moved plugin ${id}`).toBeDefined();
    expect(pj.id).toBe(id);
    expect(plugin!.version, `version mismatch on ${id} (TS vs plugin.json)`).toBe(pj.version);
    expect(Boolean(plugin!.defaultEnabled), `defaultEnabled mismatch on ${id} (TS vs plugin.json)`).toBe(
      Boolean(pj.defaultEnabled),
    );
    expect(sorted(plugin!.dependencies), `dependencies mismatch on ${id} (TS vs plugin.json)`).toEqual(
      sorted(pj.dependencies),
    );
    expect(sorted(plugin!.systemdUnits), `systemdUnits mismatch on ${id} (TS vs plugin.json)`).toEqual(
      sorted(pj.systemdUnits),
    );
    expect(sorted(plugin!.packages?.debian), `debian packages mismatch on ${id} (TS vs plugin.json)`).toEqual(
      sorted(pj.packages?.debian),
    );
    expect(sorted(plugin!.packages?.alpine), `alpine packages mismatch on ${id} (TS vs plugin.json)`).toEqual(
      sorted(pj.packages?.alpine),
    );
    expect(sorted(plugin!.packages?.arch), `arch packages mismatch on ${id} (TS vs plugin.json)`).toEqual(
      sorted(pj.packages?.arch),
    );
    expect(sorted((plugin as { cliBinaries?: string[] }).cliBinaries), `cliBinaries mismatch on ${id}`).toEqual(
      sorted(pj.cliBinaries),
    );
    // Capability fields: plugin.json is canonical once the pin carries
    // them; until then mail-gateway's provides comes from the documented
    // overlay in plugins/index.ts (mirrored in Go). Either way the TS
    // manifest must declare exactly the canonical-or-overlay value.
    const expectedProvides = pj.provides ?? (id === 'mail-gateway' ? ['mail'] : []);
    expect(sorted(plugin!.provides), `provides mismatch on ${id} (TS vs plugin.json)`).toEqual(
      sorted(expectedProvides),
    );
    expect(sorted(plugin!.conflicts), `conflicts mismatch on ${id} (TS vs plugin.json)`).toEqual(
      sorted(pj.conflicts),
    );
    // Provenance: the moved manifests carry source = official from a dual-allowlisted plugins repo.
    expect(['Eluvixos/plugins', 'axonwall/plugins'], `source.repo mismatch on ${id}`).toContain(
      plugin!.source?.repo,
    );
    expect(plugin!.source?.official, `source.official mismatch on ${id}`).toBe(true);
    expect(['Eluvixos/plugins', 'axonwall/plugins'], `plugin.json source.repo mismatch on ${id}`).toContain(
      pj.source?.repo,
    );
    expect(plugin!.source?.repo, `TS vs plugin.json source.repo mismatch on ${id}`).toBe(pj.source?.repo);
    expect(pj.source?.official, `plugin.json source.official mismatch on ${id}`).toBe(true);
    // The Go side embeds this exact plugin.json verbatim.
    expect(
      generatedGoSrc.includes(rawJson),
      `plugin_manifests_generated.go does not embed the canonical plugin.json for ${id} — regenerate with go generate ./engine/`,
    ).toBe(true);
  }

    const ldapPlugin = findPluginById('directory-ldap');
    expect(ldapPlugin?.packages?.alpine).toEqual([
      'openldap',
      'openldap-back-mdb',
      'openldap-clients',
      'openldap-overlay-syncprov',
      'openldap-overlay-ppolicy',
      'openldap-overlay-unique',
      'openldap-overlay-accesslog',
      'sssd',
    ]);
  });
});
