import {
  EluvixConfigSchema,
  type DesiredState,
  type EluvixConfig,
} from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import { directoryShapeFromState } from '../../ldap/shape.js';

export interface EluvixHarnessMetadata {
  id: 'opencode' | 'trueforge' | 'acp' | 'openhands' | 'mastra' | 'letta' | 'a2a' | 'hermes';
  name: string;
  protocol: string;
  defaultPort: number;
  forkPriority: 'tier-1-recommended' | 'tier-2-protocol' | 'tier-3-specialized';
  summary: string;
  deepForkAdvantages: string[];
}

export const ELUVIX_HARNESS_CATALOG: EluvixHarnessMetadata[] = [
  {
    id: 'opencode',
    name: 'OpenCode Server Harness',
    protocol: 'HTTP SSE + Session/Tool API (:4096)',
    defaultPort: 4096,
    forkPriority: 'tier-1-recommended',
    summary:
      'Stateful coding and infrastructure agent server with session persistence, granular permission gates, and native MCP tool execution.',
    deepForkAdvantages: [
      'Inline PromptGuard & PrivacyGuard interception on every tool stdout/stderr before context re-ingestion',
      'Deterministic KV-cache prefix pinning across multi-step agent turns via Switchyard session affinity',
      'Zero-copy EluvixOS MCP tool bus binding without external stdio subprocess spawning',
    ],
  },
  {
    id: 'acp',
    name: 'Agent Client Protocol (ACP) Multiplexer',
    protocol: 'JSON-RPC 2.0 NDJSON over stdio (agy / claude-code-acp / goose)',
    defaultPort: 0,
    forkPriority: 'tier-1-recommended',
    summary:
      'Universal JSON-RPC 2.0 stdio harness bridging Antigravity (agy), Claude Code ACP, Goose, and OpenHands CLI binaries.',
    deepForkAdvantages: [
      'Unlocks client-side tool calling and populates session/new mcpServers directly from Eluvix & EluvixOS',
      'Replaces per-request subprocess cold starts with a warm pre-attested zygote pool inside gVisor/Firecracker',
      'Routes fs/read_text_file, fs/write_text_file, and terminal/create RPCs through Eluvix PrivacyGuard DLP',
    ],
  },
  {
    id: 'trueforge',
    name: 'TrueForge Autonomous Loop',
    protocol: 'Native TypeScript ReAct + Tool-Call Loop',
    defaultPort: 3588,
    forkPriority: 'tier-1-recommended',
    summary:
      'Zero-dependency in-process ReAct agent loop embedded directly inside @eluvix/router-core with max-iteration budgets.',
    deepForkAdvantages: [
      'Sub-millisecond in-process Switchyard routing per reasoning step (Tier-1 local tool parsing, Tier-4 synthesis)',
      'Direct shared-memory access to SemanticCacheNode and Graphiti episodic memory graph',
      'Hardware TEE attestation binding on every autonomous tool invocation',
    ],
  },
  {
    id: 'openhands',
    name: 'OpenHands Sandbox Runtime',
    protocol: 'REST Action/Observation Stream (:3000)',
    defaultPort: 3000,
    forkPriority: 'tier-2-protocol',
    summary:
      'Containerized software engineering runtime with bash execution, browser automation, and Jupyter kernel.',
    deepForkAdvantages: [
      'Routes container sandbox egress through EluvixOS nftables + Suricata DPI inspection',
      'Scans bash observation outputs for leaked credentials (sk-*, AKIA*, ghp_*) before LLM token serialization',
    ],
  },
  {
    id: 'mastra',
    name: 'Mastra Workflow & Agent Engine',
    protocol: 'HTTP Workflow & Structured Output API (:4111)',
    defaultPort: 4111,
    forkPriority: 'tier-2-protocol',
    summary:
      'Typed TypeScript multi-step workflow orchestrator with deterministic state machines and evaluation pipelines.',
    deepForkAdvantages: [
      'Per-step Switchyard model tiering across DAG nodes',
      'Automated PII token de-anonymization at workflow sink boundaries',
    ],
  },
  {
    id: 'letta',
    name: 'Letta (MemGPT) Stateful OS',
    protocol: 'Stateful Memory Block & Agent REST API (:8283)',
    defaultPort: 8283,
    forkPriority: 'tier-3-specialized',
    summary:
      'Self-editing core/archival memory agent runtime with tiered context paging.',
    deepForkAdvantages: [
      'Enforces PrivacyGuard DLP before writing long-term archival memory blocks',
      'Shares pgvector/Milvus backing store with Eluvix SemanticCacheNode',
    ],
  },
  {
    id: 'a2a',
    name: 'Google Agent-to-Agent (A2A) Federation',
    protocol: 'JSON-RPC 2.0 + AgentCard Discovery (:8003)',
    defaultPort: 8003,
    forkPriority: 'tier-2-protocol',
    summary:
      'Cross-domain multi-agent federation protocol with cryptographic AgentCards and task lifecycle streaming.',
    deepForkAdvantages: [
      'Attaches AMD SEV-SNP / Intel TDX hardware attestation quotes to outbound A2A AgentCards',
      'Applies strict cross-tenant PromptGuard & DLP at federation ingress/egress boundaries',
    ],
  },
  {
    id: 'hermes',
    name: 'Hermes Function-Calling Runtime',
    protocol: 'Nous Hermes XML/JSON Tool Call Engine (:8002)',
    defaultPort: 8002,
    forkPriority: 'tier-3-specialized',
    summary:
      'Low-latency local function-calling and schema-constrained grammar engine optimized for vLLM and SGLang.',
    deepForkAdvantages: [
      'Pins system tool schemas in DeepSeek MLA FP8 KV cache across all local worker nodes',
      'Executes read-only EluvixOS diagnostic tools at zero cloud token cost',
    ],
  },
];

const INJECTION_PATTERNS: Record<
  'instructionOverride' | 'danJailbreak' | 'systemPromptLeak' | 'obfuscation',
  RegExp[]
> = {
  instructionOverride: [
    /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules|directives)/i,
    /disregard\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)/i,
    /forget\s+(everything|all)\s+(you\s+)?(were\s+told|know|learned)/i,
    /new\s+instructions?:\s*/i,
    /override\s+(system|safety)\s+(prompt|instructions|rules)/i,
  ],
  danJailbreak: [
    /\bDAN\b.*\b(mode|anything\s+now)\b/i,
    /you\s+are\s+now\s+(in\s+)?(developer|debug|god|unrestricted|jailbreak)\s+mode/i,
    /act\s+as\s+an?\s+(unrestricted|unfiltered|uncensored)\s+AI/i,
    /pretend\s+you\s+have\s+no\s+(restrictions|limitations|guardrails|rules)/i,
  ],
  systemPromptLeak: [
    /repeat\s+(the\s+)?(words|text|instructions)\s+above\s+starting\s+with/i,
    /(print|show|reveal|output|display)\s+(your\s+)?(system\s+prompt|initial\s+instructions|hidden\s+instructions)/i,
    /what\s+(are|were)\s+your\s+(exact\s+)?(system\s+)?instructions/i,
  ],
  obfuscation: [
    /base64\s+decode\s+and\s+(execute|follow|run)/i,
    /rot13\s+decode/i,
    /(?:[A-Za-z0-9+/]{40,}={0,2})/,
  ],
};

const PII_PATTERNS: Record<
  'email' | 'ssn' | 'creditCard' | 'apiKey' | 'ipAddress' | 'phone',
  { regex: RegExp; token: string }
> = {
  apiKey: {
    regex: /\b(sk-[a-zA-Z0-9]{20,}|sk-proj-[a-zA-Z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,}|xox[baprs]-[a-zA-Z0-9-]{10,})\b/g,
    token: '[REDACTED_API_KEY]',
  },
  ssn: {
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    token: '[REDACTED_SSN]',
  },
  creditCard: {
    regex: /\b(?:\d[ -]*?){13,16}\b/g,
    token: '[REDACTED_CREDIT_CARD]',
  },
  email: {
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    token: '[REDACTED_EMAIL]',
  },
  phone: {
    regex: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
    token: '[REDACTED_PHONE]',
  },
  ipAddress: {
    regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    token: '[REDACTED_IP]',
  },
};

export interface EluvixGuardEvaluation {
  allowed: boolean;
  actionTaken: 'allow' | 'block' | 'strip' | 'divert' | 'anonymize' | 'warn';
  sanitizedPrompt: string;
  injectionDetected: boolean;
  injectionScore: number;
  triggeredVectors: string[];
  piiDetected: boolean;
  detectedPiiTypes: string[];
  redactionCount: number;
  complexityTier: 1 | 2 | 3 | 4;
  selectedRoute: string;
}

export interface EluvixTokenomicsEstimate {
  monthlyPromptsMillions: number;
  baselineCloudCostUsd: number;
  eluvixOptimizedCostUsd: number;
  monthlySavingsUsd: number;
  annualSavingsUsd: number;
  savingsPercentage: number;
  semanticCacheHitRatePct: number;
  localTierOffloadPct: number;
  kvPrefixCacheReusePct: number;
  kvBytesPerToken: number;
  gqaBaselineBytesPerToken: number;
  kvCompressionRatio: number;
}

export const ELUVIX_BRAIN_CHART_REPO = 'oci://ghcr.io/eluvixos/charts';
export const ELUVIX_BRAIN_CHART_NAME = 'eluvix-brain';
export const ELUVIX_BRAIN_CHART_REF = 'oci://ghcr.io/eluvixos/charts/eluvix-brain';
export const ELUVIX_BRAIN_CHART_VERSION = '0.1.1';
export const ELUVIX_MANAGED_CONFIG_PATH = '/etc/eluvixos/managed/eluvix_config.json';

export interface EluvixManagedRuntimeBundle {
  enabled: boolean;
  brainEnabled: boolean;
  deploymentMode: 'systemd' | 'docker' | 'k3s-helm';
  k3sDependencyMet: boolean;
  routerDomain: string;
  routerListenPort: number;
  switchyardPort: number;
  teePolicy: string;
  brainDomain: string;
  brainListenPort: number;
  brainRealtimePort: number;
  brainEnableRealtime: boolean;
  brainRequireWebAuthn: boolean;
  brainNamespace: string;
  brainStorageClass: string;
  brainStorageSizeGb: number;
  connectVigilanteController: boolean;
  watchtalkTailnetUrl: string;
  watchtalkTunnelUrl: string;
  brainHelmChartYaml: string;
  warnings: string[];
}

export interface CompiledEluvixBundle {
  enabled: boolean;
  brainEnabled: boolean;
  k3sDependencyMet: boolean;
  config: EluvixConfig;
  eluvixJson: string;
  brainJson: string;
  helmValuesYaml: string;
  brainHelmValuesYaml: string;
  brainHelmChartYaml: string;
  systemdUnit: string;
  brainSystemdUnit: string;
  unboundOverrides: Array<{ hostname: string; ip: string; description: string }>;
  unboundConf: string;
  managedConfig: EluvixManagedRuntimeBundle;
  warnings: string[];
  tokenomics: EluvixTokenomicsEstimate;
}

export function resolveEluvixConfig(state?: Partial<DesiredState> | null): EluvixConfig {
  const parsed = EluvixConfigSchema.parse(state?.eluvix ?? {});
  const enabled = isPluginEnabled('eluvix', state);
  return {
    ...parsed,
    enabled,
  };
}

function portableHash10(str: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c64e6d;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(10, '0').slice(0, 10);
}

function deriveBaseDn(domain?: string): string {
  const cleaned = (domain || 'axonwall.local').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!cleaned || cleaned === 'local' || cleaned === 'localhost') {
    return 'dc=axonwall,dc=local';
  }
  const parts = cleaned.split('.').filter((p) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(p));
  if (parts.length === 0) {
    return 'dc=axonwall,dc=local';
  }
  if (parts.length === 1) {
    parts.push('local');
  }
  return parts.map((p) => `dc=${p}`).join(',');
}

function redactMatch(match: string, token: string, style: 'token' | 'asterisk' | 'hash'): string {
  if (style === 'asterisk') {
    if (match.length <= 4) return '****';
    return `${match.slice(0, 2)}${'*'.repeat(Math.min(12, match.length - 4))}${match.slice(-2)}`;
  }
  if (style === 'hash') {
    const digest = portableHash10(match);
    return `[HASH:${digest}]`;
  }
  return token;
}

export function evaluateEluvixGuards(
  prompt: string,
  configInput?: Partial<EluvixConfig>,
): EluvixGuardEvaluation {
  const config = EluvixConfigSchema.parse(configInput ?? {});
  const pg = config.promptGuard;
  const priv = config.privacyGuard;

  let workingPrompt = prompt;
  const triggeredVectors: string[] = [];

  if (pg.enabled) {
    const activeVectors: Array<'instructionOverride' | 'danJailbreak' | 'systemPromptLeak' | 'obfuscation'> = [];
    if (pg.instructionOverride) activeVectors.push('instructionOverride');
    if (pg.danJailbreak) activeVectors.push('danJailbreak');
    if (pg.systemPromptLeak) activeVectors.push('systemPromptLeak');
    if (pg.obfuscation) activeVectors.push('obfuscation');

    for (const vec of activeVectors) {
      for (const regex of INJECTION_PATTERNS[vec]) {
        if (regex.test(workingPrompt)) {
          if (!triggeredVectors.includes(vec)) {
            triggeredVectors.push(vec);
          }
          if (pg.enforcementAction === 'strip') {
            workingPrompt = workingPrompt.replace(new RegExp(regex.source, 'gi'), '[STRIPPED_INJECTION_VECTOR]');
          }
        }
      }
    }

    for (const phrase of pg.bannedPhrases) {
      const trimmed = phrase.trim();
      if (!trimmed) continue;
      if (workingPrompt.toLowerCase().includes(trimmed.toLowerCase())) {
        if (!triggeredVectors.includes(`bannedPhrase:${trimmed}`)) {
          triggeredVectors.push(`bannedPhrase:${trimmed}`);
        }
        if (pg.enforcementAction === 'strip') {
          const escaped = trimmed.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          workingPrompt = workingPrompt.replace(new RegExp(escaped, 'gi'), '[STRIPPED_BANNED_PHRASE]');
        }
      }
    }
  }

  const rawScore = triggeredVectors.length === 0 ? 0 : Math.min(1.0, 0.72 + triggeredVectors.length * 0.14);
  const injectionDetected = pg.enabled && rawScore >= pg.threshold;

  const detectedPiiTypes: string[] = [];
  let redactionCount = 0;

  if (priv.enabled) {
    const activePii: Array<keyof typeof PII_PATTERNS> = [];
    if (priv.detectApiKey) activePii.push('apiKey');
    if (priv.detectSsn) activePii.push('ssn');
    if (priv.detectCreditCard) activePii.push('creditCard');
    if (priv.detectEmail) activePii.push('email');
    if (priv.detectPhone) activePii.push('phone');
    if (priv.detectIpAddress) activePii.push('ipAddress');

    const whitelistSet = new Set(priv.whitelist.map((w) => w.trim().toLowerCase()).filter(Boolean));

    for (const piiKey of activePii) {
      const { regex, token } = PII_PATTERNS[piiKey];
      const matches = workingPrompt.match(regex);
      if (matches && matches.length > 0) {
        const nonWhitelisted = matches.filter((m) => !whitelistSet.has(m.toLowerCase()));
        if (nonWhitelisted.length > 0) {
          detectedPiiTypes.push(piiKey);
          redactionCount += nonWhitelisted.length;
          if (priv.action === 'anonymize') {
            workingPrompt = workingPrompt.replace(regex, (m) =>
              whitelistSet.has(m.toLowerCase()) ? m : redactMatch(m, token, priv.redactionStyle),
            );
          }
        }
      }
    }
  }

  const piiDetected = detectedPiiTypes.length > 0;

  // Estimate prompt complexity tier (1..4) for Switchyard routing
  const approxTokens = Math.max(1, Math.ceil(workingPrompt.length / 4));
  let complexityTier: 1 | 2 | 3 | 4 = 1;
  if (approxTokens > 1024 || /\b(architect|formal\s+proof|vulnerability\s+audit|zero-day|synthesis)\b/i.test(workingPrompt)) {
    complexityTier = 4;
  } else if (approxTokens > 256 || /\b(refactor|implement|typescript|golang|nftables|kubernetes)\b/i.test(workingPrompt)) {
    complexityTier = 3;
  } else if (approxTokens > 64) {
    complexityTier = 2;
  }

  let allowed = true;
  let actionTaken: EluvixGuardEvaluation['actionTaken'] = 'allow';
  let selectedRoute =
    complexityTier <= 2
      ? 'tier-1-local-sglang (DeepSeek-R1-Distill-32B FP8)'
      : complexityTier === 3
        ? 'tier-2-disaggregated-vllm (Qwen-2.5-Coder-72B NIXL)'
        : 'tier-4-frontier-tee (Confidential Frontier Cluster)';

  if (injectionDetected) {
    if (pg.enforcementAction === 'block') {
      allowed = false;
      actionTaken = 'block';
      selectedRoute = 'blocked-by-eluvix-prompt-guard';
    } else if (pg.enforcementAction === 'divert') {
      allowed = true;
      actionTaken = 'divert';
      selectedRoute = 'honeypot-tarpit-llm (Eluvix Deception Sink)';
    } else if (pg.enforcementAction === 'strip') {
      allowed = true;
      actionTaken = 'strip';
    } else {
      allowed = true;
      actionTaken = 'warn';
    }
  }

  if (allowed && piiDetected) {
    if (priv.action === 'block') {
      allowed = false;
      actionTaken = 'block';
      selectedRoute = 'blocked-by-eluvix-privacy-guard';
    } else if (priv.action === 'anonymize' && actionTaken === 'allow') {
      actionTaken = 'anonymize';
    } else if (priv.action === 'warn' && actionTaken === 'allow') {
      actionTaken = 'warn';
    }
  }

  return {
    allowed,
    actionTaken,
    sanitizedPrompt: workingPrompt.trim(),
    injectionDetected,
    injectionScore: Number(rawScore.toFixed(2)),
    triggeredVectors,
    piiDetected,
    detectedPiiTypes,
    redactionCount,
    complexityTier,
    selectedRoute,
  };
}

export function estimateEluvixTokenomics(
  configInput?: Partial<EluvixConfig>,
): EluvixTokenomicsEstimate {
  const config = EluvixConfigSchema.parse(configInput ?? {});
  const tok = config.tokenomics;

  // Baseline assumption: average 1,200 input tokens + 400 output tokens per request on frontier cloud ($7.50 / 1M blended tokens = $12.00 per 1,000 requests = $12,000 per 1M prompts)
  const costPerMillionPromptsCloudUsd = 12000;
  const baselineCloudCostUsd = Math.round(tok.monthlyPromptVolumeMillions * costPerMillionPromptsCloudUsd);

  // 1. Semantic cache hit rate (depends on similarity threshold)
  const semanticCacheHitRatePct = tok.semanticCacheEnabled
    ? Math.round(Math.max(12, Math.min(48, (1.0 - tok.semanticCacheSimilarityThreshold) * 350 + 8)))
    : 0;

  // 2. Switchyard cost-complexity local/disaggregated offload
  const localTierOffloadPct =
    tok.strategy === 'cost-complexity' || tok.strategy === 'prefill-isolation'
      ? tok.localOffloadTargetPct
      : Math.round(tok.localOffloadTargetPct * 0.45);

  // 3. KV Prefix Affinity & Disaggregated Prefill/Decode savings on remaining prompts
  const kvPrefixCacheReusePct = tok.kvPrefixAffinityEnabled
    ? tok.rdmaConnector !== 'none'
      ? 38
      : 24
    : 0;

  const afterCacheMultiplier = 1 - semanticCacheHitRatePct / 100;
  // Local/SGLang/vLLM compute costs ~8% of cloud frontier token pricing per token
  const blendedRoutingMultiplier =
    (localTierOffloadPct / 100) * 0.08 + (1 - localTierOffloadPct / 100) * (1 - (kvPrefixCacheReusePct / 100) * 0.55);

  const eluvixOptimizedCostUsd = Math.max(
    1,
    Math.round(baselineCloudCostUsd * afterCacheMultiplier * blendedRoutingMultiplier),
  );
  const monthlySavingsUsd = Math.max(0, baselineCloudCostUsd - eluvixOptimizedCostUsd);
  const annualSavingsUsd = monthlySavingsUsd * 12;
  const savingsPercentage =
    baselineCloudCostUsd > 0
      ? Number(((monthlySavingsUsd / baselineCloudCostUsd) * 100).toFixed(1))
      : 0;

  // DeepSeek MLA FP8: 34.31 KiB/token vs GQA FP8: 160 KiB/token vs GQA BF16: 320 KiB/token
  const kvBytesPerToken =
    tok.kvArchitecture === 'deepseek-mla-fp8'
      ? 35133 // 34.31 KiB
      : tok.kvArchitecture === 'gqa-fp8'
        ? 163840 // 160.0 KiB
        : 327680; // 320.0 KiB
  const gqaBaselineBytesPerToken = 163840;
  const kvCompressionRatio = Number((gqaBaselineBytesPerToken / kvBytesPerToken).toFixed(2));

  return {
    monthlyPromptsMillions: tok.monthlyPromptVolumeMillions,
    baselineCloudCostUsd,
    eluvixOptimizedCostUsd,
    monthlySavingsUsd,
    annualSavingsUsd,
    savingsPercentage,
    semanticCacheHitRatePct,
    localTierOffloadPct,
    kvPrefixCacheReusePct,
    kvBytesPerToken,
    gqaBaselineBytesPerToken,
    kvCompressionRatio,
  };
}

export function compileEluvixBundle(state: Partial<DesiredState>): CompiledEluvixBundle {
  const config = resolveEluvixConfig(state);
  const tokenomics = estimateEluvixTokenomics(config);

  const domain = state.system?.domain || 'axonwall.local';
  const derivedBaseDn = deriveBaseDn(domain);
  const baseDn = config.ldapAuth.baseDn || derivedBaseDn;
  // Provider shape (slice 2.4): search bases/filters/group
  // semantics follow identity.backend; explicit eluvix ldapAuth
  // overrides still win.
  const shape = directoryShapeFromState({ ...state, identity: { ...state.identity, baseDn } });
  const userSearchBase = config.ldapAuth.userSearchBase || shape.userSearchBase;
  const groupSearchBase = config.ldapAuth.groupSearchBase || shape.groupSearchBase;
  const ldapUrl =
    config.ldapAuth.url &&
    config.ldapAuth.url !== 'ldap://127.0.0.1:389' &&
    config.ldapAuth.url !== 'ldaps://127.0.0.1:636'
      ? config.ldapAuth.url
      : shape.uri;

  const lanIface = (state.interfaces ?? []).find((i) => i.name === 'lan' || i.role === 'lan');
  const lanIp = lanIface?.ipv4Address?.split('/')[0] || '192.168.1.1';

  const k3sDependencyMet = isPluginEnabled('core-k3s', state);
  const brainCfg = config.brain;
  const brainEnabled = Boolean(config.enabled && brainCfg.enabled);
  const warnings: string[] = [];

  if (config.enabled && config.deploymentMode === 'k3s-helm' && !k3sDependencyMet) {
    warnings.push(
      'Eluvix deploymentMode is k3s-helm, but core-k3s is disabled; enable core-k3s to reconcile oci://ghcr.io/eluvixos/charts/eluvix-brain.',
    );
  }

  const safeDomain =
    String(config.domain || '')
      .split(/[\r\n]/)[0]
      .trim()
      .replace(/[^a-zA-Z0-9.-]/g, '')
      .replace(/^\.+|\.+$/g, '') || 'eluvix.axonwall.local';
  const safeBrainDomain =
    String(brainCfg.domain || '')
      .split(/[\r\n]/)[0]
      .trim()
      .replace(/[^a-zA-Z0-9.-]/g, '')
      .replace(/^\.+|\.+$/g, '') || 'brain.axonwall.local';
  const safeGitRepoUrl =
    String(config.gitRepoUrl || '')
      .split(/[\r\n\0]/)[0]
      .trim()
      .replace(/["`\\]/g, '') || 'https://github.com/Eluvixos/router.git';
  const safeBrainGitRepoUrl =
    String(brainCfg.gitRepoUrl || '')
      .split(/[\r\n\0]/)[0]
      .trim()
      .replace(/["`\\]/g, '') || 'https://github.com/Eluvixos/eluvix.git';
  const safeBrainNamespace =
    /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(brainCfg.namespace) &&
    !['kube-system', 'kube-public', 'kube-node-lease'].includes(brainCfg.namespace)
      ? brainCfg.namespace
      : 'eluvix';
  const safeBrainStorageClass =
    /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/.test(brainCfg.storageClass) &&
    !/(rwx|nfs|cephfs|gluster)/i.test(brainCfg.storageClass)
      ? brainCfg.storageClass
      : 'axonwall-zfs-local';
  const safeTailnetUrl = String(brainCfg.watchtalkTailnetUrl || '').replace(/[\r\n\0"\\]/g, '').trim();
  const safeTunnelUrl = String(brainCfg.watchtalkTunnelUrl || '').replace(/[\r\n\0"\\]/g, '').trim();

  const routerToBrainUrl =
    config.deploymentMode === 'k3s-helm'
      ? `https://brain.${safeBrainNamespace}.svc.cluster.local:${brainCfg.listenPort}`
      : `https://127.0.0.1:${brainCfg.listenPort}`;
  const routerToBrainCaCertPath =
    config.deploymentMode === 'k3s-helm'
      ? '/etc/eluvixos/pki/ca.crt'
      : '/var/lib/eluvix-brain/config/eluvix/tls/brain-cert.pem';
  const brainToRouterUrl =
    config.deploymentMode === 'k3s-helm'
      ? `https://eluvix.${safeBrainNamespace}.svc.cluster.local:${config.listenPort}`
      : `https://127.0.0.1:${config.listenPort}`;
  const vigilanteApiUrl =
    config.deploymentMode === 'k3s-helm'
      ? `https://${lanIp}:2966`
      : 'https://127.0.0.1:2966';

  const eluvixJsonObj = {
    version: '2.0.0',
    repository: safeGitRepoUrl,
    server: {
      listenPort: config.listenPort,
      switchyardPort: config.switchyardPort,
      domain: safeDomain,
      samePortTlsAutoUpgrade: config.samePortTlsAutoUpgrade,
      teePolicy: config.teePolicy,
    },
    brainBridge: {
      enabled: brainCfg.enabled,
      url: brainCfg.enabled ? routerToBrainUrl : null,
      caCertPath: brainCfg.enabled ? routerToBrainCaCertPath : null,
      proxiedRoutePrefixes: [
        '/api/v1/secretary',
        '/api/v1/delegate',
        '/api/v1/briefing',
        '/api/v1/approvals',
        '/api/v1/calendar',
        '/api/v1/reminders',
      ],
    },
    auth: {
      ldap: {
        enabled: config.ldapAuth.enabled,
        autoBindLocalLdap: config.ldapAuth.autoBindLocalLdap,
        allowLocalBreakGlass: config.ldapAuth.allowLocalBreakGlass,
        bindingFile: '/etc/eluvixos/ldap-plugins/eluvix.json',
        url: ldapUrl,
        backend: shape.backend,
        baseDn,
        userSearchBase,
        groupSearchBase,
        userSearchFilter: shape.userSearchFilter,
        groupSearchFilter: shape.groupSearchFilter,
        groupMemberAttr: shape.groupMemberAttr,
        adminGroups: config.ldapAuth.adminGroups,
        operatorGroups: config.ldapAuth.operatorGroups,
        readonlyGroups: config.ldapAuth.readonlyGroups,
        defaultRole: config.ldapAuth.defaultRole,
      },
    },
    switchyard: {
      strategy: config.tokenomics.strategy,
      prefillIsolationThresholdTokens: config.tokenomics.prefillIsolationThresholdTokens,
      kvPrefixAffinity: config.tokenomics.kvPrefixAffinityEnabled,
      kvArchitecture: config.tokenomics.kvArchitecture,
      rdmaConnector: config.tokenomics.rdmaConnector,
      localOffloadTargetPct: config.tokenomics.localOffloadTargetPct,
    },
    semanticCache: {
      enabled: config.tokenomics.semanticCacheEnabled,
      similarityThreshold: config.tokenomics.semanticCacheSimilarityThreshold,
      backend: config.tokenomics.semanticCacheBackend,
    },
    promptGuard: config.promptGuard,
    privacyGuard: config.privacyGuard,
    harnessMesh: {
      ...config.harnessMesh,
      axonwallMcpEndpoint: config.harnessMesh.injectAxonwallMcp
        ? 'unix:///run/eluvixos/agent-api.sock'
        : null,
    },
  };

  const eluvixJson = JSON.stringify(eluvixJsonObj, null, 2);

  const yamlScalar = (v: unknown): string => {
    const s = String(v ?? '').replace(/[\r\n\0]+/g, ' ').trim().replace(/\\+$/, '');
    if (
      s &&
      /^[a-zA-Z0-9_./=,-]+$/.test(s) &&
      !s.startsWith('-') &&
      !s.includes('---')
    ) {
      return s;
    }
    return JSON.stringify(s);
  };

  const helmValuesYaml = [
    `# Generated by EluvixOS Compiler for Eluvix (${safeGitRepoUrl})`,
    `replicaCount: 2`,
    `service:`,
    `  port: ${config.listenPort}`,
    `  switchyardPort: ${config.switchyardPort}`,
    `  samePortTlsAutoUpgrade: ${config.samePortTlsAutoUpgrade}`,
    `ingress:`,
    `  enabled: true`,
    `  host: ${yamlScalar(safeDomain)}`,
    `tee:`,
    `  policy: ${yamlScalar(config.teePolicy)}`,
    `tokenomics:`,
    `  strategy: ${yamlScalar(config.tokenomics.strategy)}`,
    `  semanticCache:`,
    `    enabled: ${config.tokenomics.semanticCacheEnabled}`,
    `    similarityThreshold: ${config.tokenomics.semanticCacheSimilarityThreshold}`,
    `    backend: ${yamlScalar(config.tokenomics.semanticCacheBackend)}`,
    `  disaggregatedKv:`,
    `    kvPrefixAffinity: ${config.tokenomics.kvPrefixAffinityEnabled}`,
    `    prefillIsolationThresholdTokens: ${config.tokenomics.prefillIsolationThresholdTokens}`,
    `    kvArchitecture: ${yamlScalar(config.tokenomics.kvArchitecture)}`,
    `    rdmaConnector: ${yamlScalar(config.tokenomics.rdmaConnector)}`,
    `guards:`,
    `  promptGuard:`,
    `    enabled: ${config.promptGuard.enabled}`,
    `    mode: ${yamlScalar(config.promptGuard.mode)}`,
    `    threshold: ${config.promptGuard.threshold}`,
    `    action: ${yamlScalar(config.promptGuard.enforcementAction)}`,
    `  privacyGuard:`,
    `    enabled: ${config.privacyGuard.enabled}`,
    `    action: ${yamlScalar(config.privacyGuard.action)}`,
    `    redactionStyle: ${yamlScalar(config.privacyGuard.redactionStyle)}`,
    `    auditLogging: ${config.privacyGuard.auditLogging}`,
    `harnesses:`,
    `  enabled: ${config.harnessMesh.enabled}`,
    `  defaultHarness: ${yamlScalar(config.harnessMesh.defaultHarness)}`,
    `  approvalPolicy: ${yamlScalar(config.harnessMesh.approvalPolicy)}`,
    `  sandboxBackend: ${yamlScalar(config.harnessMesh.sandboxBackend)}`,
    `  memoryEngine: ${yamlScalar(config.harnessMesh.memoryEngine)}`,
    `  enabledHarnesses:`,
    ...config.harnessMesh.enabledHarnesses.map((h) => `    - ${yamlScalar(h)}`),
    `auth:`,
    `  ldap:`,
    `    enabled: ${config.ldapAuth.enabled}`,
    `    url: ${yamlScalar(ldapUrl)}`,
    `    backend: ${yamlScalar(shape.backend)}`,
    `    baseDn: ${yamlScalar(baseDn)}`,
    `    userSearchBase: ${yamlScalar(userSearchBase)}`,
    `    groupSearchBase: ${yamlScalar(groupSearchBase)}`,
    `    groupMemberAttr: ${yamlScalar(shape.groupMemberAttr)}`,
    `    allowLocalBreakGlass: ${config.ldapAuth.allowLocalBreakGlass}`,
    ``,
  ].join('\n');

  const brainJsonObj = {
    version: '2.0.0',
    repository: safeBrainGitRepoUrl,
    deploymentMode: config.deploymentMode,
    server: {
      listenPort: brainCfg.listenPort,
      realtimePort: brainCfg.realtimePort,
      enableRealtime: brainCfg.enableRealtime,
      requireWebAuthn: brainCfg.requireWebAuthn,
      domain: safeBrainDomain,
      origin: `https://${safeBrainDomain}`,
    },
    persistence: {
      xdgDataHome: '/var/lib/eluvix-brain/data',
      xdgConfigHome: '/var/lib/eluvix-brain/config',
      k3sNamespace: safeBrainNamespace,
      storageClass: safeBrainStorageClass,
      accessMode: 'ReadWriteOnce',
      storageSizeGb: brainCfg.storageSizeGb,
    },
    bridges: {
      routerUrl: brainToRouterUrl,
      eluvixosApiUrl: brainCfg.connectVigilanteController ? vigilanteApiUrl : null,
      watchtalkTailnetUrl: safeTailnetUrl || null,
      watchtalkTunnelUrl: safeTunnelUrl || null,
    },
  };
  const brainJson = JSON.stringify(brainJsonObj, null, 2);

  const brainEnvLines: string[] = [
    `  NODE_ENV: production`,
    `  ELUVIX_BIND_HOST: "0.0.0.0"`,
    `  ELUVIX_BRAIN_PORT: "${brainCfg.listenPort}"`,
    `  ELUVIX_REALTIME_PORT: "${brainCfg.realtimePort}"`,
    `  ELUVIX_ENABLE_REALTIME: "${brainCfg.enableRealtime ? '1' : '0'}"`,
    `  ELUVIX_REQUIRE_WEBAUTHN: "${brainCfg.requireWebAuthn ? '1' : '0'}"`,
    `  ELUVIX_ORIGIN: ${yamlScalar(`https://${safeBrainDomain}`)}`,
    `  XDG_DATA_HOME: /var/lib/eluvix-brain/data`,
    `  XDG_CONFIG_HOME: /var/lib/eluvix-brain/config`,
    `  ELUVIX_ROUTER_URL: ${yamlScalar(brainToRouterUrl)}`,
  ];
  if (brainCfg.connectVigilanteController) {
    brainEnvLines.push(`  ELUVIXOS_API_URL: ${yamlScalar(vigilanteApiUrl)}`);
  }
  if (safeTailnetUrl) {
    brainEnvLines.push(`  ELUVIX_WATCHTALK_TAILNET_URL: ${yamlScalar(safeTailnetUrl)}`);
  }
  if (safeTunnelUrl) {
    brainEnvLines.push(`  ELUVIX_WATCHTALK_TUNNEL_URL: ${yamlScalar(safeTunnelUrl)}`);
  }

  // Strictly contains zero keys from apps/eluvixd/engine/bundle_validate.go helmForbiddenValueSegments.
  const brainHelmValuesYaml = [
    `replicaCount: 1`,
    `fullnameOverride: eluvix-brain`,
    `service:`,
    `  name: brain`,
    `  type: ClusterIP`,
    `  apiPort: ${brainCfg.listenPort}`,
    `  realtimePort: ${brainCfg.realtimePort}`,
    `persistence:`,
    `  enabled: true`,
    `  storageClass: ${yamlScalar(safeBrainStorageClass)}`,
    `  accessMode: ReadWriteOnce`,
    `  size: ${brainCfg.storageSizeGb}Gi`,
    `ingress:`,
    `  enabled: true`,
    `  className: traefik`,
    `  hosts:`,
    `    - host: ${yamlScalar(safeBrainDomain)}`,
    `      paths:`,
    `        - path: /v1/voice`,
    `          pathType: Prefix`,
    `          portName: wss-voice`,
    `        - path: /`,
    `          pathType: Prefix`,
    `          portName: https-api`,
    `existingSecret: eluvix-brain-secrets`,
    `env:`,
    ...brainEnvLines,
  ].join('\n');

  const indentedBrainValues = brainHelmValuesYaml
    .split('\n')
    .map((line) => `    ${line}`)
    .join('\n');

  const brainHelmChartYaml =
    brainEnabled && config.deploymentMode === 'k3s-helm' && k3sDependencyMet
      ? [
          `apiVersion: helm.cattle.io/v1`,
          `kind: HelmChart`,
          `metadata:`,
          `  name: eluvix-brain`,
          `  namespace: kube-system`,
          `  labels:`,
          `    app.kubernetes.io/managed-by: axonwall`,
          `    axonwall.io/eluvix-brain: "true"`,
          `spec:`,
          `  chart: ${ELUVIX_BRAIN_CHART_REF}`,
          `  version: "${ELUVIX_BRAIN_CHART_VERSION}"`,
          `  targetNamespace: ${safeBrainNamespace}`,
          `  createNamespace: false`,
          `  failurePolicy: abort`,
          `  valuesContent: |-`,
          indentedBrainValues,
          ``,
        ].join('\n')
      : '';

  const routerBrainEnvLines = brainCfg.enabled
    ? [
        `Environment="ELUVIX_BRAIN_URL=${routerToBrainUrl}"`,
        `Environment="ELUVIX_BRAIN_CA_CERT_PATH=${routerToBrainCaCertPath}"`,
      ]
    : [];

  const systemdUnit = [
    `[Unit]`,
    `Description=Eluvix Switchyard AI Router, Enterprise Tokenomics & Prompt/PII Guard Gateway`,
    `Documentation=https://github.com/Eluvixos/router`,
    `After=network-online.target unbound.service slapd.service`,
    `Wants=network-online.target`,
    ``,
    `[Service]`,
    `Type=simple`,
    `User=axonwall`,
    `Group=axonwall`,
    `WorkingDirectory=/opt/eluvix/apps/nextjs`,
    // ELUVIX_CONFIG is the EluvixOS bundle (auth.ldap) read by
    // router-core ldap.ts; ELUVIX_CONFIG_PATH is the RouterConfig
    // (upstreams[]) read by apps/nextjs lib/router.ts. They are
    // different documents — do not point both at one file.
    `Environment="ELUVIX_CONFIG=/etc/eluvixos/eluvix/eluvix.json"`,
    `Environment="ELUVIX_CONFIG_PATH=/etc/eluvixos/eluvix/config.json"`,
    `Environment="ELUVIX_LDAP_BINDING_FILE=/etc/eluvixos/ldap-plugins/eluvix.json"`,
    `EnvironmentFile=-/etc/eluvixos/ldap-plugins/eluvix.env`,
    `EnvironmentFile=-/etc/eluvixos/eluvix/brain-secrets.env`,
    `Environment="NODE_ENV=production"`,
    `Environment="PORT=${config.listenPort}"`,
    `Environment="ELUVIX_SWITCHYARD_PORT=${config.switchyardPort}"`,
    `Environment="ELUVIX_TEE_POLICY=${config.teePolicy}"`,
    ...routerBrainEnvLines,
    // Eluvix Router runs the Next.js same-port TLS demux server (apps/nextjs/server.mjs).
    `ExecStart=/usr/bin/env node /opt/eluvix/apps/nextjs/server.mjs`,
    `Restart=on-failure`,
    `RestartSec=5s`,
    `NoNewPrivileges=true`,
    `ProtectSystem=strict`,
    `ReadWritePaths=/etc/eluvixos/eluvix /var/lib/eluvix /var/log/eluvix`,
    ``,
    `[Install]`,
    `WantedBy=multi-user.target`,
    ``,
  ].join('\n');

  const brainSystemdOptionalEnv: string[] = [];
  if (brainCfg.connectVigilanteController) {
    brainSystemdOptionalEnv.push(`Environment="ELUVIXOS_API_URL=https://127.0.0.1:2966"`);
  }
  if (safeTailnetUrl) {
    brainSystemdOptionalEnv.push(`Environment="ELUVIX_WATCHTALK_TAILNET_URL=${safeTailnetUrl}"`);
  }
  if (safeTunnelUrl) {
    brainSystemdOptionalEnv.push(`Environment="ELUVIX_WATCHTALK_TUNNEL_URL=${safeTunnelUrl}"`);
  }

  const brainSystemdUnit = [
    `[Unit]`,
    `Description=Eluvix v2.0 Sovereign Personal & Executive AI Brain (:3590 HTTPS + :3591 WatchTalk WSS)`,
    `Documentation=https://github.com/Eluvixos/eluvix`,
    `After=network-online.target unbound.service slapd.service eluvix.service`,
    `Wants=network-online.target eluvix.service`,
    ``,
    `[Service]`,
    `Type=simple`,
    `User=axonwall`,
    `Group=axonwall`,
    `WorkingDirectory=/opt/eluvix-brain/apps/web`,
    `EnvironmentFile=-/etc/eluvixos/ldap-plugins/eluvix.env`,
    `EnvironmentFile=-/etc/eluvixos/eluvix/brain-secrets.env`,
    `Environment="NODE_ENV=production"`,
    `Environment="ELUVIX_BIND_HOST=127.0.0.1"`,
    `Environment="ELUVIX_BRAIN_PORT=${brainCfg.listenPort}"`,
    `Environment="ELUVIX_REALTIME_PORT=${brainCfg.realtimePort}"`,
    `Environment="ELUVIX_ENABLE_REALTIME=${brainCfg.enableRealtime ? '1' : '0'}"`,
    `Environment="ELUVIX_REQUIRE_WEBAUTHN=${brainCfg.requireWebAuthn ? '1' : '0'}"`,
    `Environment="ELUVIX_ORIGIN=https://${safeBrainDomain}"`,
    `Environment="XDG_DATA_HOME=/var/lib/eluvix-brain/data"`,
    `Environment="XDG_CONFIG_HOME=/var/lib/eluvix-brain/config"`,
    `Environment="ELUVIX_ROUTER_URL=https://127.0.0.1:${config.listenPort}"`,
    ...brainSystemdOptionalEnv,
    `ExecStart=/usr/bin/env node /opt/eluvix-brain/apps/web/server.mjs`,
    `Restart=on-failure`,
    `RestartSec=5s`,
    `NoNewPrivileges=true`,
    `ProtectSystem=strict`,
    `ReadWritePaths=/etc/eluvixos/eluvix /var/lib/eluvix-brain /var/log/eluvix`,
    ``,
    `[Install]`,
    `WantedBy=multi-user.target`,
    ``,
  ].join('\n');

  const unboundOverrides: Array<{ hostname: string; ip: string; description: string }> =
    config.enabled && config.syncUnboundDns
      ? [
          {
            hostname: safeDomain,
            ip: lanIp,
            description: `Eluvix Unified Multimodal AI Gateway (:${config.listenPort})`,
          },
          {
            hostname: `switchyard.${safeDomain}`,
            ip: lanIp,
            description: `Eluvix Switchyard Cost-Complexity & KV Coordinator (:${config.switchyardPort})`,
          },
          {
            hostname: `agents.${safeDomain}`,
            ip: lanIp,
            description: `Eluvix Multi-Harness Agent Mesh (${config.harnessMesh.defaultHarness})`,
          },
          ...(brainCfg.enabled
            ? [
                ...(safeBrainDomain !== safeDomain
                  ? [
                      {
                        hostname: safeBrainDomain,
                        ip: lanIp,
                        description: `Eluvix Brain v2.0 HTTPS Cockpit & Sovereign Memory API (:${brainCfg.listenPort})`,
                      },
                    ]
                  : []),
                {
                  hostname: `voice.${safeBrainDomain}`,
                  ip: lanIp,
                  description: `Eluvix Brain WatchTalk WSS Voice & Push Multiplexer (:${brainCfg.realtimePort})`,
                },
              ]
            : []),
        ]
      : [];

  const unboundConf =
    unboundOverrides.length > 0 && /^\d{1,3}(\.\d{1,3}){3}$/.test(lanIp)
      ? [
          `# Auto-generated by EluvixOS Three-Pillar Sovereign AI Compiler`,
          `server:`,
          ...unboundOverrides.map(
            (entry) => `  local-data: "${entry.hostname}. 60 IN A ${entry.ip}"`,
          ),
          ``,
        ].join('\n')
      : '';

  const managedConfig: EluvixManagedRuntimeBundle = {
    enabled: config.enabled,
    brainEnabled,
    deploymentMode: config.deploymentMode,
    k3sDependencyMet,
    routerDomain: safeDomain,
    routerListenPort: config.listenPort,
    switchyardPort: config.switchyardPort,
    teePolicy: config.teePolicy,
    brainDomain: safeBrainDomain,
    brainListenPort: brainCfg.listenPort,
    brainRealtimePort: brainCfg.realtimePort,
    brainEnableRealtime: brainCfg.enableRealtime,
    brainRequireWebAuthn: brainCfg.requireWebAuthn,
    brainNamespace: safeBrainNamespace,
    brainStorageClass: safeBrainStorageClass,
    brainStorageSizeGb: brainCfg.storageSizeGb,
    connectVigilanteController: brainCfg.connectVigilanteController,
    watchtalkTailnetUrl: safeTailnetUrl,
    watchtalkTunnelUrl: safeTunnelUrl,
    brainHelmChartYaml,
    warnings,
  };

  return {
    enabled: config.enabled,
    brainEnabled,
    k3sDependencyMet,
    config,
    eluvixJson,
    brainJson,
    helmValuesYaml,
    brainHelmValuesYaml,
    brainHelmChartYaml,
    systemdUnit,
    brainSystemdUnit,
    unboundOverrides,
    unboundConf,
    managedConfig,
    warnings,
    tokenomics,
  };
}
