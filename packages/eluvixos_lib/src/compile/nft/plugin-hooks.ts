/**
 * Batch 0 plugin hook registry for the nft compiler.
 *
 * `compile/nft/index.ts` used to statically import every plugin compiler
 * (~24 of its 35 imports). A plugin could not move out of the monorepo
 * without that file changing. The compiler now goes through this registry
 * instead: each plugin contributes a hook
 * `{ pluginId, source, compileNftRules(state), compileFiles(state) }` and
 * the nft compiler calls the hooks, never the plugin modules directly.
 *
 * This file is the composition root: it is the ONLY place that statically
 * imports the built-in plugin compilers. A plugin that moves to
 * `axonwall/plugins` (Batch 1) registers its hook from the submodule path
 * instead, and this file stops importing it. Batch 1 M1 is the first
 * such move: reverse-proxy-waf resolves from the `plugins` submodule
 * (`plugins/plugins/reverse-proxy-waf/compile/index.ts`); Batch 1 M2
 * is the second: caching-proxy resolves the same way
 * (`plugins/plugins/caching-proxy/compile/index.ts`); Batch 1 M3
 * is the third: netboot-pxe resolves the same way
 * (`plugins/plugins/netboot-pxe/compile/index.ts`); Batch 1 M4
 * is the fourth: mail-gateway resolves the same way
 * (`plugins/plugins/mail-gateway/compile/index.ts`); the other
 * hooks still import their monorepo compilers until their own M PRs.
 * A custom plugin repo (design doc §8) registers its hooks against its
 * own source root.
 *
 * Multi-source rules (custom plugin repos design §8):
 * - Hooks are keyed by plugin id and carry a `source` provenance record
 *   (`PluginSource` from the manifest schema: repo, URL, pinned ref,
 *   official flag, plus reserved verification fields). No hook is
 *   trust-free: the verification fields reserve the per-repo catalog
 *   signature (same mechanism as the docs bundle); the trust model (D2)
 *   is decided later and nothing verifies them yet.
 * - The registry is built from an ordered list of sources (roots):
 *   official first, then customs in registration order. Registration is
 *   first-wins per id — a later hook for the same id is recorded as
 *   shadowed, never silently replacing the registered one (design §4:
 *   official wins by default, first-registered wins among customs).
 * - A hook's functions take the whole DesiredState (plus an optional
 *   context for call-site values: interface map, listener scope, the
 *   merged HAProxy config, hosted-edge options). They do not assume a
 *   single manifest root or a single repo.
 *
 * The consumption model is unchanged: built-in hooks compile into
 * `@eluvixos/lib` exactly as before (submodule, build-time, compiled in).
 * No plugin moves in Batch 0.
 */
import {
  type CaptivePortalZone,
  type DesiredState,
  type HaProxyPluginConfig,
  type PluginSource,
  areEquivalentOfficialPluginRepos,
  inferInterfaceRole,
} from '../../schemas/index.js';
import { isValidDevice, isValidIPv4, isValidIPv6, sanitizeIdentifier } from '../../util/index.js';
import { isPluginEnabled, resolveCapabilities } from '../../plugins/index.js';
import { compileSuricata } from '../suricata/index.js';
import { compileCrowdSec } from '../crowdsec/index.js';
import { compileFail2banBundle, type Fail2banContribution } from '../fail2ban/index.js';
import { compileFrr } from '../frr/index.js';
import { compileRosenpass } from '../rosenpass/index.js';
import { compileVigilanteBundle } from '../vigilante/index.js';
import { compileVowBundle } from '../vow/index.js';
import { compileEluvixBundle, ELUVIX_MANAGED_CONFIG_PATH } from '../eluvix/index.js';
import { withHostedEdgeVrrpTracking } from '../ha/index.js';
import { compileNetBoxBundle } from '../netbox/index.js';
import { compileLibreNmsBundle } from '../librenms/index.js';
import { compileTopologyBundle } from '../topology/index.js';
import { compileNetFlowBundle, resolveNetFlowConfig } from '../netflow/index.js';
import { compileObservabilityBundle } from '../observability/index.js';
import { compileGatusNtfyBundle } from '../monitoring/gatus-ntfy.js';
import { compileAlertStackBundle } from '../monitoring/alert-stack.js';
import { compileGlitchTipBundle } from '../monitoring/glitchtip.js';
import { compileBeaverBundle } from '../beaver/index.js';
import { compileHaProxy } from '../haproxy/index.js';
import {
  compileFreeRadiusClients,
  compileFreeRadiusLdapModule,
} from '../freeradius/index.js';
import { compileSnmpd, compileSnmpdPersistentUsers } from '../snmp/index.js';
import { compileNutUps } from '../nut/index.js';
import { compileIpsec, type CompiledIpsec } from '../ipsec/index.js';
import { compileOpenVpn } from '../openvpn/index.js';
// mail-gateway (Phase 3): the canonical compiler lives in
// axonwall/plugins, consumed through the ../mail-gateway/ submodule
// symlink (Batch 1 pattern); ../mail-gateway-integration.ts is the
// monorepo layer (provider-shape binding, daemon managed config).
import {
  compileMailGateway,
  compileMailRecordDeclarations,
  mailBindingFromShape,
  mailGatewayManagedConfig,
  MAIL_GATEWAY_MANAGED_CONFIG_PATH,
} from '../mail-gateway-integration.js';
import {
  directoryShapeForBackend,
  directoryShapeFromState,
  fencedDirectoryUri,
} from '../../ldap/shape.js';
import { deriveBaseDn } from '../../schemas/index.js';
// Batch 1 M2: caching-proxy moved to the official `axonwall/plugins`
// submodule. `../caching-proxy/` is a symlink to the submodule's
// `plugins/caching-proxy/compile/` (the compiler is byte-identical
// to the monorepo copy it replaces); the import path is unchanged so the
// file stays under the lib's rootDir and its `../../schemas/index.js`
// type import keeps resolving to the lib's schemas (see tsconfig
// `preserveSymlinks`). A direct import of the submodule path breaks
// `tsc` (TS6059: outside rootDir; TS2307: schemas import unresolvable).
import { compileCachingProxy } from '../caching-proxy/index.js';
// Batch 1 M3: netboot-pxe moved to the official `axonwall/plugins`
// submodule. `../netboot-pxe/` is a symlink to the submodule's
// `plugins/netboot-pxe/compile/` (the compiler is byte-identical
// to the monorepo copy it replaces); the import path is unchanged so the
// file stays under the lib's rootDir and its `../../schemas/index.js`
// type import keeps resolving to the lib's schemas (see tsconfig
// `preserveSymlinks`). A direct import of the submodule path breaks
// `tsc` (TS6059: outside rootDir; TS2307: schemas import unresolvable).
import { compileNetbootPxe } from '../netboot-pxe/index.js';
// Batch 1 M1: reverse-proxy-waf moved to the official `axonwall/plugins`
// submodule. `../reverse-proxy-waf/` is a symlink to the submodule's
// `plugins/reverse-proxy-waf/compile/` (the compiler is byte-identical
// to the monorepo copy it replaces); the import path is unchanged so the
// file stays under the lib's rootDir and its `../../schemas/index.js`
// type import keeps resolving to the lib's schemas (see tsconfig
// `preserveSymlinks`). A direct import of the submodule path breaks
// `tsc` (TS6059: outside rootDir; TS2307: schemas import unresolvable).
import { compileReverseProxyWaf } from '../reverse-proxy-waf/index.js';
// decknexus: canonical compiler via the ../decknexus/ submodule
// symlink; ../decknexus-integration.ts rewrites the env LDAP lines
// from the active directory provider shape (slice 2.4).
import { decknexusHook as rawDecknexusHook } from '../decknexus-integration.js';
export { compileDecknexusPortKnockNft } from '../decknexus-integration.js';
import {
  compileHostedEdge,
  compileVirtBundle,
  HOSTED_EDGE_VMID,
  type CompiledHostedEdge,
  type CompiledVirtBundle,
} from '../virt/index.js';
import { compileCaptivePortal } from '../../captive/index.js';
import type { DnsRecordDeclaration } from '../records/index.js';
import {
  DNS_AUTHORITY_MANAGED_CONFIG_PATH,
  compileDnsAuthority,
  dnsAuthorityManagedConfig,
} from '../dns-authority-integration.js';
import {
  FREEIPA_MANAGED_CONFIG_PATH,
  compileFreeIpa,
  freeIpaManagedConfig,
} from '../freeipa/index.js';
import { compileFreeIpaExposure } from '../freeipa/exposure.js';
import { compileDnsSecondaryArrangement } from '../freeipa/dns-secondary.js';
import {
  ENTERPRISE_MAIL_MANAGED_CONFIG_PATH,
  compileEnterpriseMail,
  enterpriseMailManagedConfig,
} from '../enterprise-mail/index.js';

export type { DnsRecordDeclaration };

// Shared pure helpers that live in plugin compile modules but are used by
// core orchestration outside the owning plugin's hook (HAProxy hostname
// sanitising for the Headscale WAN-invite settings, WAF cert stems for the
// ACME managed config). Re-exported here so `compile/nft/index.ts` has no
// direct import of any plugin compile module.
export { sanitizeHaProxyHostname } from '../haproxy/index.js';
// Batch 1 M1: resolveWafSslCertStem moved with reverse-proxy-waf to the
// `axonwall/plugins` submodule; re-exported via the `../reverse-proxy-waf/`
// symlink (see the import comment above).
export { resolveWafSslCertStem } from '../reverse-proxy-waf/index.js';

/**
 * The source of the built-in hooks: the monorepo itself. The official
 * plugins still live here in Batch 0; when Batch 1 moves them to the
 * `axonwall/plugins` submodule this becomes that repo
 * (`repo: 'axonwall/plugins'`, `ref` = the submodule pin).
 */
export const BUILTIN_PLUGIN_SOURCE: PluginSource = {
  repo: 'Eluvixos/eluvixos',
  url: 'https://github.com/Eluvixos/eluvixos',
  official: true,
};

/**
 * Batch 1: the source of hooks whose compiler moved to the official
 * `Eluvixos/plugins` (legacy `axonwall/plugins`) repo. `ref` is the
 * `plugins` submodule pin — the exact commit this monorepo consumes —
 * and must advance with the submodule gitlink. (It is not the
 * `source.ref` recorded in the plugin's own `plugin.json`, which is
 * the ref at authoring time.)
 */
export const OFFICIAL_PLUGINS_SOURCE: PluginSource = {
  repo: 'Eluvixos/plugins',
  url: 'https://github.com/Eluvixos/plugins',
  ref: '551bb212378483014d9045fc1302bb16967a7272',
  official: true,
};

/** One file emitted into the compiled output, as in `CompileResult`. */
export interface CompileFile {
  path: string;
  content: string;
  fileMode: number;
}

/** A listener port a plugin needs allowed on an interface (captive portal). */
export interface NftAllowPort {
  dev: string;
  port: number;
  safeZoneName: string;
}

/**
 * What a plugin contributes to the nftables script. `sets` are `set`
 * definition lines for the table's sets section; `rules` are rule lines
 * for the filter chains (input/forward/prerouting — the caller decides
 * placement); `allowPorts` are listener ports resolved alongside the
 * rules. All lines are bare (no leading indentation); the caller indents.
 */
export interface NftRulesContribution {
  sets: string[];
  rules: string[];
  allowPorts?: NftAllowPort[];
}

const EMPTY_NFT: NftRulesContribution = { sets: [], rules: [] };

/** What a plugin contributes as files, plus reloads and warnings. */
export interface NftHookFiles {
  files: CompileFile[];
  reloadServices?: string[];
  warnings?: string[];
}

const EMPTY_FILES: NftHookFiles = { files: [] };

/**
 * Call-site context for a hook. Everything here is computed by
 * `compileNftables` itself (or derived from its options); hooks never
 * reach back into the nft compiler.
 */
export interface NftHookContext {
  /** Shared warnings sink (e.g. captive-portal zones skipped). */
  warnings?: string[];
  /** Options passed to `compileNftables` (hosted-edge ZTP token / CA cert). */
  options?: { hostedEdgeZtpToken?: string; hostedEdgeCaCertPem?: string };
  /** Interface-name → OS device map built by `compileNftables`. */
  ifDeviceMap?: Map<string, string>;
  /**
   * Optional `iifname` expression scoping listener rules to trusted
   * interfaces (netflow / observability). Absent in host mode.
   */
  lanExpr?: string;
  /**
   * The effective HAProxy config after the core compiler merges the
   * plugin config with k3s workloads, the Headscale WAN invite and the
   * ACME HTTP-01 injection. That merge is cross-plugin orchestration
   * owned by the core compiler, so it stays there and the hook only
   * compiles the merged result.
   */
  haproxyConfig?: HaProxyPluginConfig;
  /**
   * Record declarations collected from every hook's
   * `compileRecordDeclarations` (slice 1.3), handed to the active DNS
   * backend hook so it renders other plugins' records into its zones.
   */
  recordDeclarations?: DnsRecordDeclaration[];
  /**
   * Fail2ban jail & filter contributions collected from enabled plugin hooks.
   */
  fail2banContributions?: Fail2banContribution[];
}

/** What a plugin contributes as owned DNS records (slice 1.3). */
export interface RecordDeclarationContribution {
  declarations: DnsRecordDeclaration[];
  warnings?: string[];
}

/**
 * One plugin's contribution to the nft compiler. `compileBundle` is the
 * escape hatch for the two plugins whose compiled output also feeds
 * core-shared files (ipsec xfrm commands and virt vxlan commands in
 * `netdev_config.json`); every other plugin needs only the two hooks.
 */
export interface NftPluginHook<TBundle = unknown> {
  pluginId: string;
  source: PluginSource;
  compileNftRules?: (state: DesiredState, ctx?: NftHookContext) => NftRulesContribution;
  compileFiles?: (state: DesiredState, ctx?: NftHookContext) => NftHookFiles;
  compileBundle?: (state: DesiredState, ctx?: NftHookContext) => TBundle;
  /**
   * Owned DNS records for the active DNS backend to publish (slice
   * 1.3). Collected across all hooks before the DNS hook compiles, so
   * declaration order is registry order -- first-wins conflict
   * resolution (N9) is deterministic.
   */
  compileRecordDeclarations?: (
    state: DesiredState,
    ctx?: NftHookContext,
  ) => RecordDeclarationContribution;
  /**
   * Fail2ban jails and custom filters contributed by this plugin when enabled.
   */
  compileFail2ban?: (state: DesiredState, ctx?: NftHookContext) => Fail2banContribution;
}

/** The compiled virt bundle plus the Hosted Edge VM it was merged with. */
export interface VirtBundleContribution {
  bundle: CompiledVirtBundle;
  hostedEdge?: CompiledHostedEdge;
}

/**
 * Ordered, multi-source hook registry. `roots` is the ordered list of
 * plugin sources (official first, then customs in registration order);
 * the merge/conflict policy lives here, not at each call site
 * (design §8.3/§8.6). First registration wins per id; a later hook for
 * the same id is kept as shadowed so the console can show it instead of
 * silently dropping it.
 */
export class NftPluginHookRegistry {
  readonly sources: PluginSource[];
  private readonly hooks = new Map<string, NftPluginHook<unknown>>();
  private readonly shadowedHooks = new Map<string, Array<NftPluginHook<unknown>>>();

  constructor(roots: PluginSource[]) {
    this.sources = [...roots];
  }

  register(hook: NftPluginHook<unknown>): void {
    // Hunt #2 S5-10: a hook's claimed source must be one of this
    // registry's roots. Previously register() never checked
    // hook.source, so any code could register a hook claiming
    // official provenance (or a repo that was never configured).
    if (!/^[a-z0-9-]+$/.test(hook.pluginId)) {
      throw new Error(`Invalid nft plugin hook id '${hook.pluginId}'`);
    }
    const sourceKnown = this.sources.some(
      // Repo + official flag must match a root (including dual-allowlisted
      // Eluvixos/* <-> axonwall/* official repository aliases). Ref is not
      // compared: a moved plugin's hook may carry its authoring-time ref,
      // which legitimately differs from the submodule pin in the root.
      (root) =>
        (root.repo === hook.source.repo ||
          (Boolean(root.official) &&
            Boolean(hook.source.official) &&
            areEquivalentOfficialPluginRepos(root.repo, hook.source.repo))) &&
        Boolean(root.official) === Boolean(hook.source.official),
    );
    if (!sourceKnown && hook.source.official) {
      throw new Error(
        `Refusing nft plugin hook '${hook.pluginId}': it claims official provenance from '${hook.source.repo}', which is not a registered root of this registry`,
      );
    }
    if (!sourceKnown) {
      console.warn(
        `[plugin-hooks] Hook '${hook.pluginId}' registered from unconfigured source '${hook.source.repo}'; first-registration-wins still protects built-in ids.`,
      );
    }
    if (!this.hooks.has(hook.pluginId)) {
      this.hooks.set(hook.pluginId, hook);
      return;
    }
    const list = this.shadowedHooks.get(hook.pluginId) ?? [];
    list.push(hook);
    this.shadowedHooks.set(hook.pluginId, list);
  }

  get(pluginId: string): NftPluginHook<unknown> | undefined {
    return this.hooks.get(pluginId);
  }

  require(pluginId: string): NftPluginHook<unknown> {
    const hook = this.hooks.get(pluginId);
    if (!hook) throw new Error(`No nft plugin hook registered for '${pluginId}'`);
    return hook;
  }

  list(): Array<NftPluginHook<unknown>> {
    return [...this.hooks.values()];
  }

  /** Hooks shadowed by an earlier registration for the same id. */
  shadowed(pluginId: string): Array<NftPluginHook<unknown>> {
    return [...(this.shadowedHooks.get(pluginId) ?? [])];
  }
}

// ---------------------------------------------------------------------------
// Adapters: one per built-in plugin compiler. Each adapter reproduces
// exactly what `compile/nft/index.ts` did with the direct import — same
// gating, same file paths/modes, same reload services — so the refactor
// is behaviour-preserving. Adapters own their enabled-gating (from state)
// except where the call site must keep it (HAProxy's merged config).
// ---------------------------------------------------------------------------

const suricataHook: NftPluginHook = {
  pluginId: 'suricata-ids',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state, ctx) {
    const config =
      isPluginEnabled('suricata-ids', state) && state.suricata
        ? {
            ...state.suricata,
            interfaces: state.suricata.interfaces
              .map((i) => ctx?.ifDeviceMap?.get(i) || i)
              .filter(isValidDevice),
          }
        : undefined;
    return { sets: [], rules: compileSuricata(config).nftRules };
  },
  compileFiles(state, ctx) {
    if (!(isPluginEnabled('suricata-ids', state) && state.suricata?.enabled)) return EMPTY_FILES;
    const config = {
      ...state.suricata,
      interfaces: state.suricata.interfaces
        .map((i) => ctx?.ifDeviceMap?.get(i) || i)
        .filter(isValidDevice),
    };
    return {
      files: [
        {
          path: '/etc/suricata/suricata.yaml',
          content: compileSuricata(config).suricataYaml,
          fileMode: 0o644,
        },
      ],
      reloadServices: ['suricata'],
    };
  },
};

const crowdsecHook: NftPluginHook = {
  pluginId: 'crowdsec-bouncer',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state) {
    const enabled = isPluginEnabled('crowdsec-bouncer', state) && Boolean(state.crowdsec?.enabled);
    if (!enabled) return EMPTY_NFT;
    const compiled = compileCrowdSec(state.crowdsec);
    return {
      sets: compiled.nftSetDefinition ? compiled.nftSetDefinition.split('\n') : [],
      rules: compiled.nftRule
        ? compiled.nftRule.split('\n').map((l) => l.trim()).filter(Boolean)
        : [],
    };
  },
  compileFiles(state) {
    const enabled = isPluginEnabled('crowdsec-bouncer', state) && Boolean(state.crowdsec?.enabled);
    if (!enabled) return EMPTY_FILES;
    return {
      files: [
        {
          path: '/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml',
          content: compileCrowdSec(state.crowdsec).bouncerYaml,
          fileMode: 0o600,
        },
      ],
      reloadServices: ['crowdsec-firewall-bouncer'],
    };
  },
};

const fail2banHook: NftPluginHook = {
  pluginId: 'fail2ban',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state, ctx) {
    if (!isPluginEnabled('fail2ban', state)) return EMPTY_FILES;
    const contribs = ctx?.fail2banContributions ?? collectHookFail2banContributions(state);
    const compiled = compileFail2banBundle(state, contribs);
    return {
      files: [
        {
          path: '/etc/fail2ban/jail.d/axonwall.conf',
          content: compiled.jailConf,
          fileMode: 0o644,
        },
        ...compiled.filterFiles,
      ],
      reloadServices: ['fail2ban'],
    };
  },
};

const frrHook: NftPluginHook = {
  pluginId: 'frr-routing',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    const capabilities = resolveCapabilities(state);
    if (!(capabilities.firewallEnabled && isPluginEnabled('frr-routing', state) && state.frr?.enabled)) {
      return EMPTY_FILES;
    }
    // Automatically integrate K3s Bare-Metal ServiceLB BGP pools when BGP is active.
    let effectiveFrr = state.frr;
    const bgpLbPools = (state.k3s?.serviceLbPools ?? []).filter(
      (p) => p.mode === 'bgp' || p.mode === 'both',
    );
    if (effectiveFrr.bgp?.enabled && bgpLbPools.length > 0) {
      const mergedNetworks = [...effectiveFrr.bgp.networks];
      for (const pool of bgpLbPools) {
        if (pool.cidr && !mergedNetworks.includes(pool.cidr)) {
          mergedNetworks.push(pool.cidr);
        }
      }
      const mergedNeighbors = [...effectiveFrr.bgp.neighbors];
      if (!mergedNeighbors.some((n) => n.peerIp === '127.0.0.1')) {
        mergedNeighbors.push({
          peerIp: '127.0.0.1',
          remoteAs: effectiveFrr.bgp.asNumber,
          description: 'EluvixOS K3s Cilium BGP Speaker',
          bfd: false,
          nextHopSelf: true,
          softReconfiguration: true,
        });
      }
      effectiveFrr = {
        ...effectiveFrr,
        bgp: {
          ...effectiveFrr.bgp,
          networks: mergedNetworks,
          neighbors: mergedNeighbors,
        },
      };
    }
    const frr = compileFrr(effectiveFrr, state.interfaces);
    return {
      files: [
        { path: '/etc/frr/frr.conf', content: frr.frrConf, fileMode: 0o640 },
        { path: '/etc/frr/daemons', content: frr.daemonsConf, fileMode: 0o640 },
      ],
      reloadServices: ['frr'],
    };
  },
};

const LOOKING_GLASS_DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const bgpLookingGlassHook: NftPluginHook = {
  pluginId: 'bgp-looking-glass',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state) {
    if (
      !(
        isPluginEnabled('bgp-looking-glass', state) &&
        state.lookingGlass?.publicEnabled &&
        state.lookingGlass?.exposeWanHttps === true
      )
    ) {
      return EMPTY_NFT;
    }
    return {
      sets: [],
      rules: ['tcp dport 443 accept comment "bgp-looking-glass-https"'],
    };
  },
  compileFiles(state) {
    const lg = state.lookingGlass;
    const rawDomain = lg?.publicDomain?.trim().toLowerCase() ?? '';
    if (!(isPluginEnabled('bgp-looking-glass', state) && lg?.publicEnabled && LOOKING_GLASS_DOMAIN_RE.test(rawDomain))) {
      return EMPTY_FILES;
    }
    const caddy = [
      '# Managed by EluvixOS BGP Looking Glass plugin',
      `${rawDomain} {`,
      '\t@lg_api {',
      '\t\tmethod GET POST',
      '\t\tpath /api/v1/public/looking-glass',
      '\t}',
      '\thandle @lg_api {',
      '\t\treverse_proxy 127.0.0.1:3000 {',
      '\t\t\theader_up -Next-Action',
      '\t\t\theader_up X-Real-IP {remote_host}',
      '\t\t}',
      '\t}',
      '\t@lg_static {',
      '\t\tmethod GET HEAD',
      '\t\tpath /_next/static/*',
      '\t}',
      '\thandle @lg_static {',
      '\t\treverse_proxy 127.0.0.1:3000 {',
      '\t\t\theader_up -Next-Action',
      '\t\t\theader_up X-Real-IP {remote_host}',
      '\t\t}',
      '\t}',
      '\t@lg_page {',
      '\t\tmethod GET HEAD',
      '\t\tpath /lg /lg/*',
      '\t}',
      '\thandle @lg_page {',
      '\t\treverse_proxy 127.0.0.1:3000 {',
      '\t\t\theader_up -Next-Action',
      '\t\t\theader_up X-Real-IP {remote_host}',
      '\t\t}',
      '\t}',
      '\t@lg_root {',
      '\t\tmethod GET HEAD',
      '\t\tpath /',
      '\t}',
      '\thandle @lg_root {',
      '\t\trewrite * /lg',
      '\t\treverse_proxy 127.0.0.1:3000 {',
      '\t\t\theader_up -Next-Action',
      '\t\t\theader_up X-Real-IP {remote_host}',
      '\t\t}',
      '\t}',
      '\thandle {',
      '\t\trespond "Not Found" 404',
      '\t}',
      '}',
      '',
    ].join('\n');
    return {
      files: [{ path: '/etc/eluvixos/caddy.d/bgp-looking-glass.caddy', content: caddy, fileMode: 0o644 }],
      reloadServices: ['caddy'],
    };
  },
};

const rosenpassHook: NftPluginHook = {
  pluginId: 'rosenpass',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state) {
    if (!state.rosenpass?.enabled) return EMPTY_NFT;
    const rpPort =
      typeof state.rosenpass.listenPort === 'number' &&
      Number.isInteger(state.rosenpass.listenPort) &&
      state.rosenpass.listenPort >= 1 &&
      state.rosenpass.listenPort <= 65535
        ? state.rosenpass.listenPort
        : 9999;
    return { sets: [], rules: [`udp dport ${rpPort} accept comment "rosenpass-pq-kem"`] };
  },
  compileFiles(state) {
    if (!state.rosenpass?.enabled) return EMPTY_FILES;
    return {
      files: [
        {
          path: '/etc/rosenpass/config.toml',
          content: compileRosenpass(state.rosenpass).configToml,
          fileMode: 0o600,
        },
      ],
      reloadServices: ['rosenpass'],
    };
  },
};

const vigilanteHook: NftPluginHook = {
  pluginId: 'core-vigilante',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    const capabilities = resolveCapabilities(state);
    if (!(state.vigilante || capabilities.vigilanteEnabled)) return EMPTY_FILES;
    const compiled = compileVigilanteBundle(state);
    const files: CompileFile[] = [
      {
        path: '/etc/eluvixos/managed/vigilante_config.json',
        content: JSON.stringify(
          {
            ...(state.vigilante ?? { enabled: capabilities.vigilanteEnabled }),
            k3sEnabled: capabilities.k3sEnabled,
            compiledBundle: compiled,
          },
          null,
          2,
        ),
        fileMode: 0o600,
      },
    ];
    if (capabilities.firewallEnabled && state.dns?.enabled && state.vigilante?.enabled) {
      files.push({
        path: '/etc/unbound/unbound.conf.d/vigilante.conf',
        content: compiled.unboundOverrides,
        fileMode: 0o644,
      });
    }
    return { files };
  },
};

const vowHook: NftPluginHook = {
  pluginId: 'vigilant-octo-waffle',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    const requested =
      state.vow?.enabled !== undefined
        ? state.vow.enabled
        : Boolean(state.plugins?.some((p) => p.id === 'vigilant-octo-waffle' && p.enabled));
    if (!requested) return EMPTY_FILES;
    const compiled = compileVowBundle(state);
    const files: CompileFile[] = [
      {
        path: '/etc/eluvixos/managed/vow_config.json',
        content: JSON.stringify(compiled, null, 2),
        fileMode: 0o600,
      },
    ];
    const capabilities = resolveCapabilities(state);
    if (
      capabilities.firewallEnabled &&
      state.dns?.enabled &&
      compiled.enabled &&
      state.vow?.syncUnboundDns !== false
    ) {
      files.push({
        path: '/etc/unbound/unbound.conf.d/vow.conf',
        content: compiled.unboundOverrides,
        fileMode: 0o644,
      });
    }
    return { files };
  },
};

const haHook: NftPluginHook = {
  pluginId: 'high-availability',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    if (!state.ha) return EMPTY_FILES;
    return {
      files: [
        {
          path: '/etc/eluvixos/managed/ha_config.json',
          content: JSON.stringify(withHostedEdgeVrrpTracking(state.ha, state.hostedEdge), null, 2),
          fileMode: 0o600,
        },
      ],
    };
  },
};

const netboxHook: NftPluginHook = {
  pluginId: 'netbox',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    const requested =
      state.netbox?.enabled !== undefined
        ? state.netbox.enabled
        : Boolean(state.plugins?.some((p) => p.id === 'netbox' && p.enabled));
    if (!(state.netbox || requested)) return EMPTY_FILES;
    const compiled = compileNetBoxBundle(state);
    const files: CompileFile[] = [
      {
        path: '/etc/eluvixos/managed/netbox_config.json',
        content: JSON.stringify(
          {
            ...compiled,
            apiToken: state.netbox?.apiToken,
            superuserPassword: state.netbox?.superuserPassword,
          },
          null,
          2,
        ),
        fileMode: 0o600,
      },
    ];
    const capabilities = resolveCapabilities(state);
    if (
      capabilities.firewallEnabled &&
      state.dns?.enabled &&
      compiled.enabled &&
      state.netbox?.syncUnboundDns !== false &&
      compiled.unboundOverrides
    ) {
      files.push({
        path: '/etc/unbound/unbound.conf.d/netbox.conf',
        content: compiled.unboundOverrides,
        fileMode: 0o644,
      });
    }
    return { files };
  },
};

const librenmsHook: NftPluginHook = {
  pluginId: 'librenms',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    const requested =
      state.librenms?.enabled !== undefined
        ? state.librenms.enabled
        : Boolean(state.plugins?.some((p) => p.id === 'librenms' && p.enabled));
    if (!(state.librenms || requested)) return EMPTY_FILES;
    const compiled = compileLibreNmsBundle(state);
    const files: CompileFile[] = [
      {
        path: '/etc/eluvixos/managed/librenms_config.json',
        content: JSON.stringify(
          {
            ...compiled,
            apiToken: state.librenms?.apiToken,
            webhookSecret: state.librenms?.webhookSecret,
            adminPassword: state.librenms?.adminPassword,
            snmpV3AuthPass: state.librenms?.snmpDefaults?.v3AuthPass,
            snmpV3CryptoPass: state.librenms?.snmpDefaults?.v3CryptoPass,
            snmpCommunity: state.librenms?.snmpDefaults?.community,
          },
          null,
          2,
        ),
        fileMode: 0o600,
      },
    ];
    const capabilities = resolveCapabilities(state);
    if (
      capabilities.firewallEnabled &&
      state.dns?.enabled &&
      compiled.enabled &&
      compiled.mode === 'k3s' &&
      state.librenms?.unboundAutoDns !== false &&
      compiled.unboundOverrides
    ) {
      files.push({
        path: '/etc/unbound/unbound.conf.d/librenms.conf',
        content: compiled.unboundOverrides,
        fileMode: 0o644,
      });
    }
    return { files };
  },
};

const topologyHook: NftPluginHook = {
  pluginId: 'topology-studio',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    const requested =
      state.topology?.enabled !== undefined
        ? state.topology.enabled
        : Boolean(state.plugins?.some((p) => p.id === 'topology-studio' && p.enabled));
    if (!(state.topology || requested)) return EMPTY_FILES;
    return {
      files: [
        {
          path: '/etc/eluvixos/managed/topology_config.json',
          content: JSON.stringify(compileTopologyBundle(state), null, 2),
          fileMode: 0o600,
        },
      ],
    };
  },
};

const netflowHook: NftPluginHook = {
  pluginId: 'netflow-collector',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state, ctx) {
    const resolved = resolveNetFlowConfig(state);
    if (!resolved.enabled || resolved.mode === 'exporter') return EMPTY_NFT;
    const lanExpr = ctx?.lanExpr;
    const out: string[] = [];
    for (const l of resolved.listeners ?? []) {
      if (!l.enabled) continue;
      const bind = (l.bindAddress || '').trim();
      if (bind === '127.0.0.1' || bind === '::1') continue;
      const proto = l.transport === 'udp' ? 'udp' : 'tcp';
      if (l.transport === 'tls') {
        out.push(`${proto} dport ${l.port} accept comment "netflow-tls-${sanitizeIdentifier(l.id)}"`);
      } else if (!lanExpr) {
        out.push(`${proto} dport ${l.port} accept comment "netflow-${sanitizeIdentifier(l.id)}"`);
      } else {
        out.push(
          `iifname ${lanExpr} ${proto} dport ${l.port} accept comment "netflow-${sanitizeIdentifier(l.id)}"`,
        );
      }
    }
    return { sets: [], rules: out };
  },
  compileFiles(state) {
    const requested =
      state.netflow?.enabled !== undefined
        ? state.netflow.enabled
        : Boolean(state.plugins?.some((p) => p.id === 'netflow-collector' && p.enabled));
    if (
      !(
        state.netflow ||
        requested ||
        state.observability?.flowExport?.enabled ||
        state.observability?.offload?.enabled
      )
    ) {
      return EMPTY_FILES;
    }
    return {
      files: [
        {
          path: '/etc/eluvixos/managed/netflow_config.json',
          content: JSON.stringify(compileNetFlowBundle(state), null, 2),
          fileMode: 0o600,
        },
      ],
    };
  },
};

const observabilityHook: NftPluginHook = {
  pluginId: 'observability',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state, ctx) {
    const metricsCfg = state.observability?.offload?.metrics;
    if (!metricsCfg?.exposeScrape) return EMPTY_NFT;
    const bind = (metricsCfg.scrapeBind || '127.0.0.1').trim();
    if (bind === '127.0.0.1' || bind === '::1') return EMPTY_NFT;
    const port = Number.isInteger(metricsCfg.scrapePort) ? metricsCfg.scrapePort : 9100;
    const trustExpr = ctx?.lanExpr;
    if (!trustExpr) {
      return { sets: [], rules: [`tcp dport ${port} accept comment "observability-metrics-scrape"`] };
    }
    return {
      sets: [],
      rules: [`iifname ${trustExpr} tcp dport ${port} accept comment "observability-metrics-scrape"`],
    };
  },
  compileFiles(state) {
    return {
      files: [
        {
          path: '/etc/eluvixos/managed/observability_config.json',
          content: JSON.stringify(compileObservabilityBundle(state), null, 2),
          fileMode: 0o600,
        },
      ],
    };
  },
};

const haproxyHook: NftPluginHook = {
  pluginId: 'haproxy',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state, ctx) {
    if (!ctx?.haproxyConfig) return EMPTY_FILES;
    // FreeIPA TCP fronting (4.6) rides the one haproxy.cfg; there is
    // no conf.d include to fragment into.
    const freeIpaExposure = isPluginEnabled('freeipa', state)
      ? compileFreeIpaExposure(state).haproxyTcp
      : '';
    return {
      files: [
        {
          path: '/etc/haproxy/haproxy.cfg',
          content:
            compileHaProxy(ctx.haproxyConfig) +
            (freeIpaExposure ? `\n${freeIpaExposure}` : ''),
          fileMode: 0o640,
        },
      ],
      reloadServices: ['haproxy'],
    };
  },
  compileFail2ban(state) {
    if (!(isPluginEnabled('haproxy', state) && state.haproxy?.enabled)) return {};
    return {
      filters: [
        {
          name: 'axonwall-haproxy',
          description: 'HAProxy 401/403 authentication and abuse rate failures',
          failregex: ['^.*haproxy\\[\\d+\\]: <HOST>:\\d+ .* (?:401|403) \\d+ .*$'],
        },
      ],
      jails: [
        {
          name: 'haproxy-http-auth',
          owner: 'haproxy',
          filter: 'axonwall-haproxy',
          port: '80,443',
          protocol: 'tcp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=haproxy.service',
        },
      ],
    };
  },
};

const freeradiusHook: NftPluginHook = {
  pluginId: 'freeradius',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    if (!state.freeradius?.enabled) return EMPTY_FILES;
    return {
      files: [
        {
          path: '/etc/freeradius/3.0/clients.conf',
          content: compileFreeRadiusClients(state.freeradius),
          fileMode: 0o640,
        },
        {
          path: '/etc/freeradius/3.0/mods-available/ldap',
          content: compileFreeRadiusLdapModule(directoryShapeFromState(state)),
          fileMode: 0o640,
        },
      ],
      reloadServices: ['freeradius'],
    };
  },
  compileFail2ban(state) {
    if (!(isPluginEnabled('freeradius', state) && state.freeradius?.enabled)) return {};
    return {
      filters: [
        {
          name: 'axonwall-freeradius',
          description: 'FreeRADIUS Login incorrect failures',
          failregex: ['^.*radiusd\\[\\d+\\]: .*Login incorrect.*from client .* port \\d+.*<HOST>'],
        },
      ],
      jails: [
        {
          name: 'axonwall-freeradius',
          owner: 'freeradius',
          filter: 'axonwall-freeradius',
          port: '1812,1813',
          protocol: 'udp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=freeradius.service',
        },
      ],
    };
  },
};

const snmpHook: NftPluginHook = {
  pluginId: 'snmp',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state, ctx) {
    if (!state.snmp?.enabled || !ctx?.lanExpr) return EMPTY_NFT;
    const port = Math.max(1, Math.min(65535, Number(state.snmp.listenPort) || 161));
    return { sets: [], rules: [`iifname ${ctx.lanExpr} udp dport ${port} accept comment "snmp-lan"`] };
  },
  compileFiles(state) {
    if (!state.snmp?.enabled) return EMPTY_FILES;
    const lanAddrs = state.interfaces
      .filter((i) => i.enabled && inferInterfaceRole(i) === 'lan' && i.ipv4Address)
      .map((i) => i.ipv4Address!.split('/')[0]!.trim())
      .filter((ip) => isValidIPv4(ip) || isValidIPv6(ip));
    // DHCP LAN has no compile-time address: bind all, nft input policy
    // drop + LAN-only accept below keeps it off WAN.
    const defaultBind = lanAddrs.length > 0 ? Array.from(new Set(['127.0.0.1', ...lanAddrs])) : ['*'];
    const files: CompileFile[] = [
      {
        path: '/etc/snmp/snmpd.conf',
        content: compileSnmpd(state.snmp, defaultBind),
        fileMode: 0o640,
      },
    ];
    const persistentUsersConf = compileSnmpdPersistentUsers(state.snmp);
    if (persistentUsersConf) {
      files.push({
        path: '/var/lib/snmp/snmpd.conf',
        content: persistentUsersConf,
        fileMode: 0o600,
      });
    }
    return { files, reloadServices: ['snmpd'] };
  },
};

const nutHook: NftPluginHook = {
  pluginId: 'nut-ups',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    if (!state.ups?.enabled) return EMPTY_FILES;
    const compiled = compileNutUps(state.ups);
    return {
      files: [
        { path: '/etc/nut/ups.conf', content: compiled.upsConf, fileMode: 0o640 },
        { path: '/etc/nut/nut.conf', content: compiled.nutConf, fileMode: 0o640 },
        { path: '/etc/nut/upsd.users', content: compiled.upsdUsers, fileMode: 0o640 },
        { path: '/etc/nut/upsmon.conf', content: compiled.upsmonConf, fileMode: 0o640 },
      ],
      reloadServices: ['nut-server', 'nut-client'],
    };
  },
};

const ipsecHook: NftPluginHook<CompiledIpsec | undefined> = {
  pluginId: 'ipsec-strongswan',
  source: BUILTIN_PLUGIN_SOURCE,
  compileBundle(state) {
    return isPluginEnabled('ipsec-strongswan', state) && state.ipsec?.enabled
      ? compileIpsec(state.ipsec)
      : undefined;
  },
  compileFiles(state) {
    const compiled =
      isPluginEnabled('ipsec-strongswan', state) && state.ipsec?.enabled
        ? compileIpsec(state.ipsec)
        : undefined;
    if (!compiled) return EMPTY_FILES;
    return {
      files: [
        {
          path: '/etc/swanctl/conf.d/axonwall.conf',
          content: compiled.swanctlConf,
          fileMode: 0o600,
        },
      ],
      reloadServices: ['strongswan'],
    };
  },
  compileFail2ban(state) {
    if (!(isPluginEnabled('ipsec-strongswan', state) && state.ipsec?.enabled)) return {};
    return {
      filters: [
        {
          name: 'axonwall-strongswan',
          description: 'strongSwan IKEv2 authentication failures',
          failregex: ['^.*charon(?:\\[\\d+\\])?: .*(?:authentication of .* failed|IKE_AUTH .* failed).*<HOST>'],
        },
      ],
      jails: [
        {
          name: 'axonwall-strongswan',
          owner: 'ipsec-strongswan',
          filter: 'axonwall-strongswan',
          port: '500,4500',
          protocol: 'udp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=strongswan.service',
        },
      ],
    };
  },
};

const openvpnHook: NftPluginHook = {
  pluginId: 'openvpn',
  source: BUILTIN_PLUGIN_SOURCE,
  compileFiles(state) {
    if (!(isPluginEnabled('openvpn', state) && state.openvpn?.enabled)) return EMPTY_FILES;
    const compiled = compileOpenVpn(state.openvpn);
    const files: CompileFile[] = [];
    const reloadServices: string[] = [];
    for (const srv of compiled.servers) {
      const safeSrv = srv.name.replace(/[^a-zA-Z0-9_-]/g, '_');
      files.push({
        path: `/etc/openvpn/server/${safeSrv}.conf`,
        content: srv.serverConf,
        fileMode: 0o600,
      });
      files.push({
        path: `/etc/openvpn/ccd/${safeSrv}/.keep`,
        content: '# Managed by EluvixOS\n',
        fileMode: 0o600,
      });
      for (const [cn, ccdContent] of Object.entries(srv.ccdFiles)) {
        const safeCn = cn.replace(/[^a-zA-Z0-9_.-]/g, '_');
        if (!safeCn || safeCn.includes('..') || safeCn.startsWith('.')) continue;
        files.push({
          path: `/etc/openvpn/ccd/${safeSrv}/${safeCn}`,
          content: ccdContent,
          fileMode: 0o600,
        });
      }
      for (const [pkiName, pkiContent] of Object.entries(srv.pkiFiles ?? {})) {
        const safePki = pkiName.replace(/[^a-zA-Z0-9_.-]/g, '_');
        if (!safePki || safePki.includes('..') || safePki.startsWith('.')) continue;
        files.push({
          path: `/var/lib/eluvixos/openvpn/${safeSrv}/${safePki}`,
          content: pkiContent,
          fileMode: 0o600,
        });
      }
      reloadServices.push(`openvpn-server@${safeSrv}`);
    }
    return { files, reloadServices };
  },
  compileFail2ban(state) {
    if (!(isPluginEnabled('openvpn', state) && state.openvpn?.enabled)) return {};
    return {
      filters: [
        {
          name: 'axonwall-openvpn',
          description: 'OpenVPN TLS handshake & auth failures',
          failregex: ['^.*openvpn.*\\[\\d+\\]: <HOST>(?::\\d+)? (?:TLS Error|AUTH-FAIL|VERIFY ERROR)'],
        },
      ],
      jails: [
        {
          name: 'axonwall-openvpn',
          owner: 'openvpn',
          filter: 'axonwall-openvpn',
          port: '1194',
          protocol: 'udp',
          backend: 'systemd',
          journalmatch: '_COMM=openvpn',
        },
      ],
    };
  },
};

// mail-gateway (Phase 3, slices 3.1-3.4). The hook emits the
// secret-free subset: main.cf + master.cf (smtpPort drives the
// listener, 3.1), auth-only Dovecot + sender-login map when
// submission is bound to the active directory provider (3.2),
// Rspamd DKIM config (3.3), and the managed config the daemon
// mediates from (DKIM key custody, relay secret by ref, ACME TLS
// paths, postmap, status -- engine/mail_gateway.go). Submission is
// fail-closed: no directory binding (backend plugin disabled, or
// FreeIPA backend before its provider lands) = no submission
// listener, with a compiler warning. Record declarations (3.4)
// flow through the slice 1.3 collector to the active DNS backend;
// the DKIM selector TXT is mediated daemon-side into the
// dns-authority static zone (the public key is daemon-generated,
// so the console compile can never render it).
const mailGatewayHook: NftPluginHook = {
  pluginId: 'mail-gateway',
  source: OFFICIAL_PLUGINS_SOURCE,
  compileFiles(state) {
    if (!(isPluginEnabled('mail-gateway', state) && state.mailGateway?.enabled)) return EMPTY_FILES;
    const cfg = { ...state.mailGateway };
    const submissionWanted = Boolean(cfg.submissionEnabled || cfg.smtpsEnabled);
    if (submissionWanted && !cfg.tlsCertPath && !cfg.tlsKeyPath) {
      // Daemon ACME wiring maintains these managed paths (slice
      // 3.3); status reports loudly when no cert is present yet.
      cfg.tlsCertPath = '/etc/eluvixos/mail-gateway/tls.crt';
      cfg.tlsKeyPath = '/etc/eluvixos/mail-gateway/tls.key';
    }
    const backend = state.identity?.backend ?? 'openldap';
    // Quorum fencing (F5): binding renders the VIP endpoint when
    // enabled; undefined flag-off keeps today's URI (F10).
    const fencedUri = fencedDirectoryUri(state);
    const binding =
      backend === 'openldap' && isPluginEnabled('directory-ldap', state)
        ? mailBindingFromShape(
            directoryShapeForBackend(
              backend,
              state.identity?.baseDn || deriveBaseDn(state.system?.domain || 'axonwall.local'),
              fencedUri ? { uri: fencedUri } : {},
            ),
          )
        : undefined;
    const compiled = compileMailGateway(cfg, { binding });
    if (!compiled) return EMPTY_FILES;
    const reloadServices = ['postfix'];
    if (compiled.rspamdEnabled) reloadServices.push('rspamd');
    if (compiled.dovecotConf) reloadServices.push('dovecot');
    const files = [
      { path: '/etc/postfix/main.cf', content: compiled.mainCf, fileMode: 0o644 },
      { path: '/etc/postfix/master.cf', content: compiled.masterCf, fileMode: 0o644 },
      ...(compiled.dovecotConf
        ? [{ path: '/etc/dovecot/dovecot.conf', content: compiled.dovecotConf, fileMode: 0o644 }]
        : []),
      ...(compiled.dovecotLdapConf
        ? [
            {
              path: '/etc/dovecot/dovecot-ldap.conf.ext',
              content: compiled.dovecotLdapConf,
              fileMode: 0o640,
            },
          ]
        : []),
      ...(compiled.senderLoginMaps
        ? [
            {
              path: '/etc/postfix/sender_login_maps',
              content: compiled.senderLoginMaps,
              fileMode: 0o644,
            },
          ]
        : []),
      ...(compiled.rspamdDkimConf
        ? [
            {
              path: '/etc/rspamd/local.d/dkim_signing.conf',
              content: compiled.rspamdDkimConf,
              fileMode: 0o644,
            },
          ]
        : []),
      {
        path: MAIL_GATEWAY_MANAGED_CONFIG_PATH,
        content: JSON.stringify(mailGatewayManagedConfig(cfg, compiled), null, 2) + '\n',
        fileMode: 0o600,
      },
    ];
    return { files, reloadServices, warnings: compiled.warnings };
  },
  compileRecordDeclarations(state) {
    if (!(isPluginEnabled('mail-gateway', state) && state.mailGateway?.enabled)) {
      return { declarations: [], warnings: [] };
    }
    return compileMailRecordDeclarations(state.mailGateway);
  },
  compileFail2ban(state) {
    if (!(isPluginEnabled('mail-gateway', state) && state.mailGateway?.enabled)) return {};
    return {
      jails: [
        {
          name: 'postfix',
          owner: 'mail-gateway',
          filter: 'postfix',
          port: '25,465,587',
          protocol: 'tcp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=postfix.service',
        },
        {
          name: 'postfix-sasl',
          owner: 'mail-gateway',
          filter: 'postfix[mode=auth]',
          port: '25,465,587,143,993',
          protocol: 'tcp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=postfix.service',
        },
      ],
    };
  },
};

// dns-authority (slices 1.5-1.6). The hook emits the secret-free,
// regenerable subset: named.conf (no TSIG key block, no
// update-policy), static zone files, and the managed config the
// daemon mediates from (TSIG secret injection, dynamic-zone seeding
// write-if-absent, SOA serial persistence, Kea D2 config --
// engine/dns_authority.go). nft: the BIND side port is deliberately
// not opened to any zone -- Unbound reaches it on loopback, Kea D2
// updates from loopback, and secondary/AXFR exposure is an explicit
// operator firewall decision, never auto-opened (fail-closed).
const dnsAuthorityHook: NftPluginHook = {
  pluginId: 'dns-authority',
  source: OFFICIAL_PLUGINS_SOURCE,
  compileNftRules() {
    return EMPTY_NFT;
  },
  compileFiles(state, ctx) {
    if (!(isPluginEnabled('dns-authority', state) && state.dnsAuthority?.enabled)) {
      return EMPTY_FILES;
    }
    const secondary = compileDnsSecondaryArrangement(state);
    const compiled = compileDnsAuthority(state.dnsAuthority, {
      declarations: ctx?.recordDeclarations ?? [],
      ...(secondary.enabled
        ? {
            secondaryArrangement: {
              namedConfSecondary: secondary.namedConfSecondary,
              namedConfDhcpPrimary: secondary.namedConfDhcpPrimary,
            },
          }
        : {}),
    });
    if (!compiled) return EMPTY_FILES;
    return {
      files: [
        { path: '/etc/bind/named.conf', content: compiled.namedConf, fileMode: 0o644 },
        ...compiled.staticZoneFiles.map((f) => ({ ...f, fileMode: 0o644 })),
        {
          path: DNS_AUTHORITY_MANAGED_CONFIG_PATH,
          content: JSON.stringify(
            dnsAuthorityManagedConfig(state.dnsAuthority, compiled),
            null,
            2,
          ) + '\n',
          fileMode: 0o600,
        },
      ],
      reloadServices: ['bind9', 'kea-dhcp-ddns-server'],
      warnings: compiled.warnings,
    };
  },
};

export function getFreeIpaExposedPorts(state: Partial<DesiredState>): number[] {
  if (!isPluginEnabled('freeipa', state)) return [];
  return compileFreeIpaExposure(state).exposedPorts;
}

// freeipa (Phase 4, slice 4.5). The hook emits only the secret-free
// managed config; the daemon manager (engine/freeipa.go) owns DM/
// admin secret generation+persistence and the atomic HelmChart
// manifest write to the k3s manifests dir. Emitted whenever the
// section exists so disable propagates (manifest removed, PVCs and
// Secrets retained). No nft rules here: exposure fronting is slice
// 4.6. SPIKE-GATED runtime (D18).
const freeIpaHook: NftPluginHook = {
  pluginId: 'freeipa',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules() {
    return EMPTY_NFT;
  },
  compileFiles(state) {
    const requested = Boolean(state.plugins?.some((p) => p.id === 'freeipa' && p.enabled));
    if (!(state.freeipa || requested)) return EMPTY_FILES;
    const compiled = compileFreeIpa(state);
    const exposure = compileFreeIpaExposure(state, undefined, compiled);
    const secondary = compileDnsSecondaryArrangement(state);
    const unboundContent = [exposure.unboundOverrides, secondary.unboundForward]
      .filter(Boolean)
      .join('\n');
    return {
      files: [
        {
          path: FREEIPA_MANAGED_CONFIG_PATH,
          content: JSON.stringify(freeIpaManagedConfig(compiled), null, 2) + '\n',
          fileMode: 0o600,
        },
        ...(unboundContent
          ? [
              {
                path: '/etc/unbound/unbound.conf.d/freeipa.conf',
                content: unboundContent,
                fileMode: 0o644,
              },
            ]
          : []),
      ],
      warnings: [...compiled.warnings, ...exposure.warnings, ...secondary.warnings],
    };
  },
  compileRecordDeclarations(state) {
    // SRV/TXT/CNAME/A declarations (4.6) through the 1.3 collector:
    // host BIND when FreeIPA DNS is off, enterprise backend otherwise.
    const exposure = compileFreeIpaExposure(state);
    return { declarations: exposure.recordDeclarations, warnings: [] };
  },
};


// enterprise-mail (Phase 5 scaffold): emits only the secret-free
// managed config recording intent + wiring shape. No HelmChart, no
// record declarations published, nothing deployable until the 0C
// spike winner chart lands (5.1).
// eluvix (Three-Pillar Sovereign AI: Eluvix Brain :3590/:3591 + Switchyard Router :3588).
// Emits secret-free managed runtime state (/etc/eluvixos/managed/eluvix_config.json),
// runtime JSON documents (/etc/eluvixos/eluvix/{eluvix,eluvix-brain}.json), and
// Unbound local-data overrides. apps/eluvixd/engine/eluvix.go owns 0600 secret
// generation/persistence, systemd unit reconciliation, and validated K3s HelmChart writes.
const eluvixHook: NftPluginHook = {
  pluginId: 'eluvix',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules() {
    return EMPTY_NFT;
  },
  compileFiles(state) {
    const requested = Boolean(state.plugins?.some((p) => p.id === 'eluvix' && p.enabled));
    if (!(state.eluvix || requested)) return EMPTY_FILES;
    const compiled = compileEluvixBundle(state);
    const files: CompileFile[] = [
      {
        path: ELUVIX_MANAGED_CONFIG_PATH,
        content: JSON.stringify(compiled.managedConfig, null, 2) + '\n',
        fileMode: 0o600,
      },
    ];
    if (compiled.enabled) {
      files.push({
        path: '/etc/eluvixos/eluvix/eluvix.json',
        content: compiled.eluvixJson + '\n',
        fileMode: 0o640,
      });
      if (compiled.brainEnabled) {
        files.push({
          path: '/etc/eluvixos/eluvix/eluvix-brain.json',
          content: compiled.brainJson + '\n',
          fileMode: 0o640,
        });
      }
    }
    const capabilities = resolveCapabilities(state);
    if (
      capabilities.firewallEnabled &&
      state.dns?.enabled &&
      compiled.enabled &&
      state.eluvix?.syncUnboundDns !== false &&
      compiled.unboundConf
    ) {
      files.push({
        path: '/etc/unbound/unbound.conf.d/eluvix.conf',
        content: compiled.unboundConf,
        fileMode: 0o644,
      });
    }
    return { files, warnings: compiled.warnings };
  },
};

const enterpriseMailHook: NftPluginHook = {
  pluginId: 'enterprise-mail',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules() {
    return EMPTY_NFT;
  },
  compileFiles(state) {
    const requested = Boolean(state.plugins?.some((p) => p.id === 'enterprise-mail' && p.enabled));
    if (!(state.enterpriseMail || requested)) return EMPTY_FILES;
    const compiled = compileEnterpriseMail(state);
    return {
      files: [
        {
          path: ENTERPRISE_MAIL_MANAGED_CONFIG_PATH,
          content: JSON.stringify(enterpriseMailManagedConfig(compiled), null, 2) + '\n',
          fileMode: 0o600,
        },
      ],
      warnings: compiled.warnings,
    };
  },
};

const cachingProxyHook: NftPluginHook = {
  pluginId: 'caching-proxy',
  source: OFFICIAL_PLUGINS_SOURCE,
  compileFiles(state) {
    if (!(isPluginEnabled('caching-proxy', state) && state.cachingProxy?.enabled)) return EMPTY_FILES;
    const squidConf = compileCachingProxy(state.cachingProxy);
    if (!squidConf) return EMPTY_FILES;
    return {
      files: [{ path: '/etc/squid/squid.conf', content: squidConf, fileMode: 0o644 }],
      reloadServices: ['squid'],
    };
  },
  compileFail2ban(state) {
    if (!(isPluginEnabled('caching-proxy', state) && state.cachingProxy?.enabled)) return {};
    return {
      filters: [
        {
          name: 'axonwall-squid',
          description: 'Squid proxy TCP_DENIED / auth brute-force failures',
          failregex: ['^.*squid\\[\\d+\\]: .*TCP_DENIED/(?:401|403|407).*<HOST>'],
        },
      ],
      jails: [
        {
          name: 'axonwall-squid',
          owner: 'caching-proxy',
          filter: 'axonwall-squid',
          port: String(state.cachingProxy.listenPort ?? 3128),
          protocol: 'tcp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=squid.service',
        },
      ],
    };
  },
};

const netbootPxeHook: NftPluginHook = {
  pluginId: 'netboot-pxe',
  source: OFFICIAL_PLUGINS_SOURCE,
  compileFiles(state) {
    if (!(isPluginEnabled('netboot-pxe', state) && state.netbootPxe?.enabled)) return EMPTY_FILES;
    const tftpConf = compileNetbootPxe(state.netbootPxe);
    if (!tftpConf) return EMPTY_FILES;
    return {
      files: [{ path: '/etc/default/tftpd-hpa', content: tftpConf, fileMode: 0o644 }],
      reloadServices: ['tftpd-hpa'],
    };
  },
};

const reverseProxyWafHook: NftPluginHook = {
  pluginId: 'reverse-proxy-waf',
  source: OFFICIAL_PLUGINS_SOURCE,
  compileFiles(state) {
    if (!(isPluginEnabled('reverse-proxy-waf', state) && state.reverseProxyWaf?.enabled)) {
      return EMPTY_FILES;
    }
    const nginxConf = compileReverseProxyWaf(state.reverseProxyWaf);
    if (!nginxConf) return EMPTY_FILES;
    return {
      files: [{ path: '/etc/nginx/conf.d/axonwall-waf.conf', content: nginxConf, fileMode: 0o644 }],
      reloadServices: ['nginx'],
    };
  },
  compileFail2ban(state) {
    if (!(isPluginEnabled('reverse-proxy-waf', state) && state.reverseProxyWaf?.enabled)) return {};
    return {
      jails: [
        {
          name: 'nginx-http-auth',
          owner: 'reverse-proxy-waf',
          filter: 'nginx-http-auth',
          port: '80,443',
          protocol: 'tcp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=nginx.service',
        },
        {
          name: 'nginx-botsearch',
          owner: 'reverse-proxy-waf',
          filter: 'nginx-botsearch',
          port: '80,443',
          protocol: 'tcp',
          backend: 'systemd',
          journalmatch: '_SYSTEMD_UNIT=nginx.service',
        },
      ],
    };
  },
};

const virtHook: NftPluginHook<VirtBundleContribution | undefined> = {
  pluginId: 'core-virt',
  source: BUILTIN_PLUGIN_SOURCE,
  compileBundle(state, ctx) {
    // Hosted Edge VM 100 compiles only with an explicit ZTP token
    // (compileHostedEdge throws without one); the missing-token warning
    // stays in compileNftables, which owns the options.
    let hostedEdge: CompiledHostedEdge | undefined;
    if (state.hostedEdge?.enabled) {
      const ztpToken = ctx?.options?.hostedEdgeZtpToken?.trim() || state.hostedEdge.ztpToken?.trim() || '';
      if (ztpToken) {
        hostedEdge = compileHostedEdge(state, {
          ztpToken,
          caCertPem: ctx?.options?.hostedEdgeCaCertPem,
        });
      }
    }
    const capabilities = resolveCapabilities(state);
    if (!(state.virt || capabilities.virtEnabled || hostedEdge)) return undefined;
    let bundle = compileVirtBundle(state);
    if (hostedEdge) {
      const mergedVms = bundle.vms.filter((v) => v.vmid !== HOSTED_EDGE_VMID);
      mergedVms.unshift(hostedEdge.vmSpec);
      bundle = { ...bundle, vms: mergedVms };
      if (hostedEdge.vmSpec.libvirtXml) {
        bundle.libvirtDomainsXml[HOSTED_EDGE_VMID] = hostedEdge.vmSpec.libvirtXml;
      }
    }
    return { bundle, hostedEdge };
  },
  compileFiles(state, ctx) {
    const compiled = virtHook.compileBundle!(state, ctx);
    if (!compiled) return EMPTY_FILES;
    const capabilities = resolveCapabilities(state);
    return {
      files: [
        {
          path: '/etc/eluvixos/managed/virt_config.json',
          content: JSON.stringify(
            {
              enabled: capabilities.virtEnabled || Boolean(compiled.hostedEdge),
              defaultPool: state.virt?.defaultPool ?? 'tank',
              isoPool: state.virt?.isoPool ?? 'tank',
              backupJobs: state.virt?.backupJobs ?? [],
              securityGroups: state.virt?.securityGroups ?? [],
              ...compiled.bundle,
            },
            null,
            2,
          ),
          fileMode: 0o600,
        },
      ],
    };
  },
};

const captiveHook: NftPluginHook = {
  pluginId: 'captive-portal',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state, ctx) {
    if (
      !(
        isPluginEnabled('captive-portal', state) &&
        state.captivePortal?.enabled &&
        (state.captivePortal.zones?.length ?? 0) > 0
      )
    ) {
      return EMPTY_NFT;
    }
    // Hosted Edge L2 transit bridges must never carry a captive zone.
    const hostedEdgeWanBridge =
      state.hostedEdge?.enabled && isValidDevice(state.hostedEdge.wan?.bridgeName || 'br-wan')
        ? state.hostedEdge.wan?.bridgeName || 'br-wan'
        : null;
    const hostedEdgeLanBridge =
      state.hostedEdge?.enabled && isValidDevice(state.hostedEdge.lan?.bridgeName || 'br-lan')
        ? state.hostedEdge.lan?.bridgeName || 'br-lan'
        : null;
    const resolvedZones: CaptivePortalZone[] = [];
    const allowPorts: NftAllowPort[] = [];
    for (const z of state.captivePortal.zones) {
      if (!z.enabled) continue;
      const dev = ctx?.ifDeviceMap?.get(z.interface) || z.interface;
      if (!isValidDevice(dev)) {
        ctx?.warnings?.push(`Skipped captive portal zone "${z.name}" with invalid interface "${z.interface}".`);
        continue;
      }
      if (dev === hostedEdgeLanBridge || dev === hostedEdgeWanBridge) {
        ctx?.warnings?.push(
          `Skipped captive portal zone "${z.name}" on Hosted Edge L2 transit bridge "${dev}" to prevent hijacking bridged LAN/WAN traffic.`,
        );
        continue;
      }
      const port = Math.max(1, Math.min(65535, Math.trunc(Number(z.listenPort) || 8999)));
      const safeZoneName = sanitizeIdentifier(z.name || 'portal');
      resolvedZones.push({ ...z, interface: dev });
      allowPorts.push({ dev, port, safeZoneName });
    }
    if (resolvedZones.length === 0) return EMPTY_NFT;
    const compiled = compileCaptivePortal({ ...state.captivePortal, zones: resolvedZones });
    if (ctx?.warnings) ctx.warnings.push(...compiled.warnings);
    return {
      sets: [],
      rules: compiled.nftRules,
      allowPorts,
    };
  },
};

function buildMonitoringPluginHook<T extends { enabled: boolean; k3sManifestYaml: string; unboundConf: string }>(
  pluginId: string,
  stateField: 'gatusNtfy' | 'alertStack' | 'glitchtip',
  configJsonName: string,
  manifestName: string,
  unboundName: string,
  compiler: (state: Partial<DesiredState>) => T,
): NftPluginHook {
  return {
    pluginId,
    source: BUILTIN_PLUGIN_SOURCE,
    compileFiles(state) {
      const stateBlock = state[stateField] as { enabled?: boolean; syncUnboundDns?: boolean } | undefined;
      const pluginEntry = state.plugins?.find((p) => p.id === pluginId);
      const requested =
        pluginEntry?.enabled === false
          ? false
          : stateBlock?.enabled !== undefined
            ? stateBlock.enabled
            : Boolean(pluginEntry?.enabled);
      if (!(stateBlock || requested)) return EMPTY_FILES;
      const compiled = compiler(
        pluginEntry?.enabled === false && stateBlock
          ? { ...state, [stateField]: { ...stateBlock, enabled: false } }
          : state,
      );
      const files: CompileFile[] = [
        {
          path: `/etc/eluvixos/managed/${configJsonName}`,
          content: JSON.stringify(compiled, null, 2),
          fileMode: 0o600,
        },
      ];
      if (compiled.enabled) {
        files.push({
          path: `/var/lib/rancher/k3s/server/manifests/${manifestName}`,
          content: compiled.k3sManifestYaml,
          fileMode: 0o644,
        });
      }
      const capabilities = resolveCapabilities(state);
      if (
        capabilities.firewallEnabled &&
        state.dns?.enabled &&
        compiled.enabled &&
        stateBlock?.syncUnboundDns !== false &&
        compiled.unboundConf
      ) {
        files.push({
          path: `/etc/unbound/unbound.conf.d/${unboundName}`,
          content: compiled.unboundConf,
          fileMode: 0o644,
        });
      }
      return { files };
    },
  };
}

const gatusNtfyHook = buildMonitoringPluginHook(
  'gatus-ntfy',
  'gatusNtfy',
  'gatus_ntfy_config.json',
  'axonwall-gatus-ntfy.yaml',
  'gatus-ntfy.conf',
  compileGatusNtfyBundle,
);

const alertStackHook = buildMonitoringPluginHook(
  'alert-stack',
  'alertStack',
  'alert_stack_config.json',
  'axonwall-alert-stack.yaml',
  'alert-stack.conf',
  compileAlertStackBundle,
);

const glitchtipHook = buildMonitoringPluginHook(
  'glitchtip',
  'glitchtip',
  'glitchtip_config.json',
  'axonwall-glitchtip.yaml',
  'glitchtip.conf',
  compileGlitchTipBundle,
);

const beaverHook: NftPluginHook = {
  pluginId: 'beaver-log-ingest',
  source: BUILTIN_PLUGIN_SOURCE,
  compileNftRules(state, ctx) {
    const requested =
      isPluginEnabled('beaver-log-ingest', state) ||
      isPluginEnabled('beaver-loki', state) ||
      state.beaver?.enabled === true;
    if (!requested) return EMPTY_NFT;
    const { config } = compileBeaverBundle(state);
    const ing = config.ingest;
    const listeners: Array<{ proto: string; port: number; name: string }> = [];
    if (ing.tlsEnabled) listeners.push({ proto: 'tcp', port: ing.tlsPort, name: 'tls' });
    if (ing.tcpEnabled) listeners.push({ proto: 'tcp', port: ing.tcpPort, name: 'tcp' });
    if (ing.udpEnabled) listeners.push({ proto: 'udp', port: ing.udpPort, name: 'udp' });
    const v4 = ing.allowedSources.filter((c) => !c.includes(':'));
    const v6 = ing.allowedSources.filter((c) => c.includes(':'));
    const rules: string[] = [];
    for (const l of listeners) {
      if (ing.allowedSources.length === 0) {
        // No source allowlist declared: fail closed unless trusted
        // interfaces are explicitly provided by the compiler.
        if (ctx?.lanExpr && ctx.lanExpr !== '__no_lan__') {
          rules.push(
            `iifname ${ctx.lanExpr} ${l.proto} dport ${l.port} accept comment "beaver-ingest-${l.name}"`,
          );
        }
      } else {
        if (v4.length) rules.push(`ip saddr { ${v4.join(', ')} } ${l.proto} dport ${l.port} accept comment "beaver-ingest-${l.name}"`);
        if (v6.length) rules.push(`ip6 saddr { ${v6.join(', ')} } ${l.proto} dport ${l.port} accept comment "beaver-ingest-${l.name}"`);
      }
    }
    return { sets: [], rules };
  },
  compileFiles(state) {
    const requested =
      isPluginEnabled('beaver-log-ingest', state) ||
      isPluginEnabled('beaver-loki', state) ||
      state.beaver?.enabled === true;
    if (!state.beaver && !requested) return EMPTY_FILES;
    const compiled = compileBeaverBundle(
      requested
        ? state
        : {
            ...state,
            beaver: state.beaver
              ? { ...state.beaver, enabled: false, profile: state.beaver.profile ?? 'home' }
              : undefined,
          },
    );
    const files: CompileFile[] = [
      {
        path: '/etc/eluvixos/managed/beaver_config.json',
        content: JSON.stringify(compiled, null, 2),
        fileMode: 0o600,
      },
    ];
    if (compiled.enabled && compiled.rsyslogConf) {
      files.push({
        path: '/etc/rsyslog.d/50-axonwall-beaver.conf',
        content: compiled.rsyslogConf,
        fileMode: 0o644,
      });
    }
    if (compiled.enabled && compiled.syslogNgConf) {
      files.push({
        path: '/etc/syslog-ng/conf.d/50-axonwall-beaver.conf',
        content: compiled.syslogNgConf,
        fileMode: 0o644,
      });
    }
    if (compiled.enabled && compiled.k3sManifestYaml) {
      files.push({
        path: '/var/lib/rancher/k3s/server/manifests/axonwall-beaver-loki.yaml',
        content: compiled.k3sManifestYaml,
        fileMode: 0o644,
      });
    }
    if (compiled.enabled && compiled.archivePolicyJson) {
      files.push({
        path: '/etc/eluvixos/managed/beaver_archive_policy.json',
        content: compiled.archivePolicyJson,
        fileMode: 0o600,
      });
    }
    const capabilities = resolveCapabilities(state);
    if (
      capabilities.firewallEnabled &&
      state.dns?.enabled &&
      compiled.enabled &&
      state.beaver?.syncUnboundDns !== false &&
      compiled.unboundConf
    ) {
      files.push({
        path: '/etc/unbound/unbound.conf.d/beaver-loki.conf',
        content: compiled.unboundConf,
        fileMode: 0o644,
      });
    }
    return { files };
  },
};

/** Every built-in hook, in the order the nft compiler used to import them. */
export const BUILTIN_NFT_PLUGIN_HOOKS: Array<NftPluginHook<unknown>> = [
  suricataHook,
  crowdsecHook,
  fail2banHook,
  frrHook,
  bgpLookingGlassHook,
  rosenpassHook,
  vigilanteHook,
  vowHook,
  eluvixHook,
  haHook,
  netboxHook,
  librenmsHook,
  topologyHook,
  netflowHook,
  observabilityHook,
  gatusNtfyHook,
  alertStackHook,
  glitchtipHook,
  beaverHook,
  haproxyHook,
  freeradiusHook,
  snmpHook,
  nutHook,
  ipsecHook,
  openvpnHook,
  mailGatewayHook,
  dnsAuthorityHook,
  freeIpaHook,
  enterpriseMailHook,
  cachingProxyHook,
  netbootPxeHook,
  reverseProxyWafHook,
  virtHook,
  captiveHook,
];

/**
 * The default registry: the official sources only — the monorepo, then
 * the official `axonwall/plugins` submodule (Batch 1 moves hooks there
 * one by one; reverse-proxy-waf is the first). Custom repos register
 * afterwards (official first, so first-wins keeps the official hook).
 */
const decknexusPluginHook: NftPluginHook = {
  pluginId: 'decknexus',
  source: rawDecknexusHook.source,
  compileNftRules(state, ctx) {
    if (!isPluginEnabled('decknexus', state)) return EMPTY_NFT;
    return rawDecknexusHook.compileNftRules?.(state as Record<string, unknown>, ctx as never) ?? EMPTY_NFT;
  },
  compileFiles(state, ctx) {
    if (!isPluginEnabled('decknexus', state)) return EMPTY_FILES;
    return rawDecknexusHook.compileFiles?.(state as Record<string, unknown>, ctx as never) ?? EMPTY_FILES;
  },
};

export function createDefaultNftPluginHookRegistry(): NftPluginHookRegistry {
  const registry = new NftPluginHookRegistry([BUILTIN_PLUGIN_SOURCE, OFFICIAL_PLUGINS_SOURCE]);
  for (const hook of BUILTIN_NFT_PLUGIN_HOOKS) registry.register(hook);
  registry.register(decknexusPluginHook);
  return registry;
}

export const defaultNftPluginHookRegistry: NftPluginHookRegistry =
  createDefaultNftPluginHookRegistry();

/**
 * Typed accessor for one hook. The generic carries the hook's bundle type
 * for the `compileBundle` escape hatch (ipsec, virt); hooks without a
 * bundle use the default.
 */
/**
 * Collect record declarations from every registered hook, in registry
 * order. Hooks own their enabled-gating; a hook without the method
 * declares nothing.
 */
export function collectHookRecordDeclarations(
  state: DesiredState,
  registry: NftPluginHookRegistry = defaultNftPluginHookRegistry,
): RecordDeclarationContribution {
  const declarations: DnsRecordDeclaration[] = [];
  const warnings: string[] = [];
  for (const hook of registry.list()) {
    const out = hook.compileRecordDeclarations?.(state);
    if (!out) continue;
    declarations.push(...out.declarations);
    if (out.warnings) warnings.push(...out.warnings);
  }
  return { declarations, warnings };
}

export function collectHookFail2banContributions(
  state: DesiredState,
  registry: NftPluginHookRegistry = defaultNftPluginHookRegistry,
): Fail2banContribution[] {
  const contribs: Fail2banContribution[] = [];
  for (const hook of registry.list()) {
    const out = hook.compileFail2ban?.(state);
    if (!out) continue;
    if ((out.filters?.length ?? 0) > 0 || (out.jails?.length ?? 0) > 0) {
      contribs.push(out);
    }
  }
  return contribs;
}

export function getNftPluginHook<TBundle = unknown>(
  pluginId: string,
  registry: NftPluginHookRegistry = defaultNftPluginHookRegistry,
): NftPluginHook<TBundle> | undefined {
  return registry.get(pluginId) as NftPluginHook<TBundle> | undefined;
}
