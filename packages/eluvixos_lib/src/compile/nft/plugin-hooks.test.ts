import { describe, expect, it } from 'vitest';
import { DesiredStateSchema } from '../../schemas/index.js';
import {
  BUILTIN_NFT_PLUGIN_HOOKS,
  BUILTIN_PLUGIN_SOURCE,
  OFFICIAL_PLUGINS_SOURCE,
  NftPluginHookRegistry,
  createDefaultNftPluginHookRegistry,
  defaultNftPluginHookRegistry,
  getNftPluginHook,
  type NftPluginHook,
} from './plugin-hooks.js';

const EXPECTED_PLUGIN_IDS = [
  'suricata-ids',
  'crowdsec-bouncer',
  'fail2ban',
  'frr-routing',
  'bgp-looking-glass',
  'rosenpass',
  'core-vigilante',
  'vigilant-octo-waffle',
  'high-availability',
  'netbox',
  'librenms',
  'topology-studio',
  'netflow-collector',
  'observability',
  'gatus-ntfy',
  'alert-stack',
  'glitchtip',
  'beaver-log-ingest',
  'haproxy',
  'freeradius',
  'snmp',
  'nut-ups',
  'ipsec-strongswan',
  'openvpn',
  'mail-gateway',
  'dns-authority',
  'eluvix',
  'freeipa',
  'enterprise-mail',
  'caching-proxy',
  'netboot-pxe',
  'reverse-proxy-waf',
  'core-virt',
  'captive-portal',
];

describe('nft plugin hook registry (Batch 0)', () => {
  it('registers one hook per built-in plugin compiler, all from an official source', () => {
    expect(BUILTIN_NFT_PLUGIN_HOOKS.map((h) => h.pluginId).sort()).toEqual(
      [...EXPECTED_PLUGIN_IDS].sort(),
    );
    for (const hook of BUILTIN_NFT_PLUGIN_HOOKS) {
      expect(hook.source, `${hook.pluginId} must carry a source`).toBeDefined();
      expect(hook.source.official, `${hook.pluginId} must be official`).toBe(true);
      // Batch 1 M1/M2/M3/M4: reverse-proxy-waf, caching-proxy,
      // netboot-pxe, and mail-gateway moved to the official plugins
      // repo; the rest still live in the monorepo.
      const expectedSource =
        hook.pluginId === 'reverse-proxy-waf' ||
        hook.pluginId === 'caching-proxy' ||
        hook.pluginId === 'netboot-pxe' ||
        hook.pluginId === 'mail-gateway' ||
        hook.pluginId === 'dns-authority'
          ? OFFICIAL_PLUGINS_SOURCE
          : BUILTIN_PLUGIN_SOURCE;
      expect(hook.source, `${hook.pluginId} must come from its owning repo`).toEqual(
        expectedSource,
      );
    }
    expect(defaultNftPluginHookRegistry.sources).toEqual([
      BUILTIN_PLUGIN_SOURCE,
      OFFICIAL_PLUGINS_SOURCE,
    ]);
    for (const id of EXPECTED_PLUGIN_IDS) {
      expect(getNftPluginHook(id)?.pluginId, `missing hook for ${id}`).toBe(id);
    }
  });

  it('is built from an ordered list of sources and first registration wins per id', () => {
    const customSource = {
      repo: 'example/custom-plugins',
      url: 'https://example.invalid/custom-plugins',
      ref: 'a'.repeat(40),
      official: false,
    } as const;
    // Hunt #2 S5-10: every official root whose hooks are registered
    // must be a registry root, or register() refuses the claimed
    // provenance (mail-gateway etc. live in OFFICIAL_PLUGINS_SOURCE).
    const registry = new NftPluginHookRegistry([
      BUILTIN_PLUGIN_SOURCE,
      OFFICIAL_PLUGINS_SOURCE,
      customSource,
    ]);
    expect(registry.sources).toEqual([BUILTIN_PLUGIN_SOURCE, OFFICIAL_PLUGINS_SOURCE, customSource]);
    expect(() =>
      new NftPluginHookRegistry([BUILTIN_PLUGIN_SOURCE]).register(
        BUILTIN_NFT_PLUGIN_HOOKS.find((h) => h.pluginId === 'mail-gateway')!,
      ),
    ).toThrow(/claims official provenance/);
    for (const hook of BUILTIN_NFT_PLUGIN_HOOKS) registry.register(hook);

    const customSuricata: NftPluginHook = {
      pluginId: 'suricata-ids',
      source: customSource,
      compileNftRules: () => ({ sets: [], rules: ['custom-rule'] }),
    };
    registry.register(customSuricata);

    // Official wins by default: the custom hook is shadowed, never silent.
    expect(registry.get('suricata-ids')?.source).toEqual(BUILTIN_PLUGIN_SOURCE);
    expect(registry.shadowed('suricata-ids')).toEqual([customSuricata]);

    // A custom-only id registers normally.
    const customOnly: NftPluginHook = { pluginId: 'my-custom-plugin', source: customSource };
    registry.register(customOnly);
    expect(registry.get('my-custom-plugin')).toBe(customOnly);
  });

  it('accepts official hooks from both Eluvixos/plugins and legacy axonwall/plugins roots', () => {
    const registry = new NftPluginHookRegistry([BUILTIN_PLUGIN_SOURCE, OFFICIAL_PLUGINS_SOURCE]);
    const eluvixosHook: NftPluginHook = {
      pluginId: 'official-eluvixos-plugin',
      source: { repo: 'Eluvixos/plugins', official: true },
    };
    const legacyAxonwallHook: NftPluginHook = {
      pluginId: 'official-legacy-plugin',
      source: { repo: 'axonwall/plugins', official: true },
    };
    registry.register(eluvixosHook);
    registry.register(legacyAxonwallHook);
    expect(registry.get('official-eluvixos-plugin')).toBe(eluvixosHook);
    expect(registry.get('official-legacy-plugin')).toBe(legacyAxonwallHook);

    expect(() =>
      registry.register({
        pluginId: 'spoofed-official-plugin',
        source: { repo: 'third-party/plugins', official: true },
      }),
    ).toThrow(/claims official provenance/);
  });

  it('throws on require() for an unregistered id', () => {
    expect(() => createDefaultNftPluginHookRegistry().require('no-such-plugin')).toThrow(
      "No nft plugin hook registered for 'no-such-plugin'",
    );
  });

  it('returns empty contributions when plugins are disabled', () => {
    const state = DesiredStateSchema.parse({});
    for (const id of EXPECTED_PLUGIN_IDS) {
      const hook = getNftPluginHook(id)!;
      if (hook.compileNftRules) {
        expect(hook.compileNftRules(state), `${id} rules`).toEqual({ sets: [], rules: [] });
      }
      if (hook.compileFiles) {
        // Observability always emits its config file, even with nothing enabled.
        if (id === 'observability') {
          expect(hook.compileFiles(state).files.map((f) => f.path)).toEqual([
            '/etc/eluvixos/managed/observability_config.json',
          ]);
        } else {
          expect(hook.compileFiles(state).files, `${id} files`).toEqual([]);
        }
      }
    }
  });

  it('mail-gateway hook emits postfix main.cf + master.cf + managed config and reloads postfix + rspamd when enabled', () => {
    const state = DesiredStateSchema.parse({
      plugins: [{ id: 'mail-gateway', enabled: true }],
      mailGateway: { enabled: true, rspamdEnabled: true },
    });
    const out = getNftPluginHook('mail-gateway')!.compileFiles!(state);
    expect(out.files.map((f) => f.path)).toEqual([
      '/etc/postfix/main.cf',
      '/etc/postfix/master.cf',
      '/etc/eluvixos/managed/mail_gateway_config.json',
    ]);
    expect(out.files[0]!.fileMode).toBe(0o644);
    expect(out.reloadServices).toEqual(['postfix', 'rspamd']);
  });

  it('caching-proxy hook emits squid.conf only when enabled', () => {
    const disabled = DesiredStateSchema.parse({
      plugins: [{ id: 'caching-proxy', enabled: true }],
      cachingProxy: { enabled: false },
    });
    expect(getNftPluginHook('caching-proxy')!.compileFiles!(disabled).files).toEqual([]);
  });

  it('suricata hook returns nft rules for an enabled IPS config', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [
        { name: 'wan', role: 'wan', device: 'eth0', type: 'dhcp', enabled: true },
        { name: 'lan', role: 'lan', device: 'br-lan', type: 'static', ipv4Address: '10.11.5.2/24', enabled: true },
      ],
      plugins: [{ id: 'suricata-ids', enabled: true }],
      suricata: { enabled: true, mode: 'ips', interfaces: ['wan'], homeNet: ['10.11.5.0/24'] },
    });
    const hook = getNftPluginHook('suricata-ids')!;
    const rules = hook.compileNftRules!(state, {
      ifDeviceMap: new Map([
        ['wan', 'eth0'],
        ['lan', 'br-lan'],
      ]),
    });
    expect(rules.rules.length).toBeGreaterThan(0);
    const files = hook.compileFiles!(state, {
      ifDeviceMap: new Map([
        ['wan', 'eth0'],
        ['lan', 'br-lan'],
      ]),
    });
    expect(files.files.map((f) => f.path)).toEqual(['/etc/suricata/suricata.yaml']);
    expect(files.reloadServices).toEqual(['suricata']);
  });

  it('captive-portal hook resolves zones to nft rules and allow-ports', () => {
    const state = DesiredStateSchema.parse({
      interfaces: [
        { name: 'guest', role: 'lan', device: 'eth2', type: 'static', ipv4Address: '10.99.0.1/24', enabled: true },
      ],
      plugins: [{ id: 'captive-portal', enabled: true }],
      captivePortal: {
        enabled: true,
        zones: [
          {
            name: 'guest',
            interface: 'guest',
            enabled: true,
            listenPort: 8999,
            passThroughMacs: [],
            passThroughIps: [],
          },
        ],
      },
    });
    const warnings: string[] = [];
    const out = getNftPluginHook('captive-portal')!.compileNftRules!(state, {
      ifDeviceMap: new Map([['guest', 'eth2']]),
      warnings,
    });
    // Hunt #2 S5-16: hook surfaces the downstream-enforcement warning.
    expect(warnings).toEqual([
      'Captive portal compilation emits HTTP interception only; unauthenticated-traffic blocking and authenticated-session admission require downstream dynamic enforcement.',
    ]);
    expect(out.rules).toContain(
      'iifname "eth2" tcp dport 80 redirect to :8999 comment "captive-guest-http"',
    );
    expect(out.rules.join('\n')).not.toContain('tcp dport 443 redirect');
    expect(out.allowPorts).toEqual([{ dev: 'eth2', port: 8999, safeZoneName: 'guest' }]);
  });

  it('bgp-looking-glass hook emits Caddy vhost and optional WAN HTTPS rule when publicEnabled', () => {
    const state = DesiredStateSchema.parse({
      plugins: [
        { id: 'frr-routing', enabled: true },
        { id: 'bgp-looking-glass', enabled: true },
      ],
      frr: { enabled: true },
      lookingGlass: {
        enabled: true,
        publicEnabled: true,
        publicDomain: 'lg.axonwall.example',
        exposeWanHttps: true,
      },
    });
    const hook = getNftPluginHook('bgp-looking-glass')!;
    const nft = hook.compileNftRules!(state);
    expect(nft.rules).toEqual(['tcp dport 443 accept comment "bgp-looking-glass-https"']);
    const files = hook.compileFiles!(state);
    expect(files.files.map((f) => f.path)).toEqual(['/etc/eluvixos/caddy.d/bgp-looking-glass.caddy']);
    expect(files.files[0]!.content).toContain('lg.axonwall.example {');
    expect(files.files[0]!.content).toContain('rewrite * /lg');
    expect(files.reloadServices).toEqual(['caddy']);
  });

  it('fail2ban hook aggregates core jails and plugin-contributed jails when plugins are enabled', () => {
    const state = DesiredStateSchema.parse({
      plugins: [
        { id: 'fail2ban', enabled: true },
        { id: 'haproxy', enabled: true },
        { id: 'mail-gateway', enabled: true },
      ],
      fail2ban: { enabled: true },
      haproxy: { enabled: true, frontends: [], backends: [] },
      mailGateway: { enabled: true },
    });
    const hook = getNftPluginHook('fail2ban')!;
    const out = hook.compileFiles!(state);
    const paths = out.files.map((f) => f.path);
    expect(paths).toContain('/etc/fail2ban/jail.d/axonwall.conf');
    expect(paths).toContain('/etc/fail2ban/filter.d/axonwall-console.conf');
    expect(paths).toContain('/etc/fail2ban/filter.d/axonwall-haproxy.conf');
    const jailConf = out.files.find((f) => f.path === '/etc/fail2ban/jail.d/axonwall.conf')!.content;
    expect(jailConf).toContain('[haproxy-http-auth]');
    expect(jailConf).toContain('[postfix]');
    expect(jailConf).toContain('[postfix-sasl]');
    expect(out.reloadServices).toEqual(['fail2ban']);
  });
});
