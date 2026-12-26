/**
 * decknexus monorepo integration (capability program slice 2.4).
 *
 * The canonical DeckNexus compiler lives in axonwall/plugins
 * (plugins/decknexus/compile) and is consumed through the
 * `compile/decknexus/` submodule symlink (Batch 1 pattern). The
 * plugin compiler hardcodes the OpenLDAP directory shape; the
 * monorepo layer rewrites the emitted env file's LDAP lines from
 * the active directory provider shape (identity.backend selects
 * URI/bases/filters/group semantics), so a FreeIPA backend moves
 * DeckNexus to the enterprise DIT without forking the compiler.
 */
import { directoryShapeForBackend, fencedDirectoryUri, type FencingEndpointState } from '../ldap/shape.js';
import {
  decknexusHook as rawDecknexusHook,
  DECKNEXUS_ENV_PATH,
} from './decknexus/index.js';

export { DECKNEXUS_CADDY_PATH, DECKNEXUS_ENV_PATH } from './decknexus/index.js';

interface PortKnockStep {
  port: number;
  proto?: 'tcp' | 'udp';
}

interface PortKnockConfig {
  enabled?: boolean;
  sequence?: PortKnockStep[];
  stageTimeoutSeconds?: number;
  openDurationSeconds?: number;
  allowCidrsBypass?: string[];
}

type DecknexusState = Record<string, unknown> &
  FencingEndpointState & {
    identity?: { backend?: string; baseDn?: string; domain?: string };
    system?: { domain?: string };
    decknexus?: {
      enabled?: boolean;
      domain?: string;
      exposeWanHttps?: boolean;
      portKnock?: PortKnockConfig;
    };
  };

const isStrictIPv4OrCidr = (raw: string): boolean => {
  const s = raw.trim();
  const parts = s.split('/');
  if (parts.length > 2) return false;
  const octets = parts[0].split('.');
  if (octets.length !== 4) return false;
  for (const o of octets) {
    if (!/^\d{1,3}$/.test(o)) return false;
    const n = Number(o);
    if (n < 0 || n > 255) return false;
  }
  if (parts.length === 2) {
    if (!/^\d{1,2}$/.test(parts[1])) return false;
    const p = Number(parts[1]);
    if (p < 0 || p > 32) return false;
  }
  return true;
};

export function compileDecknexusPortKnockNft(cfg: DecknexusState['decknexus']): {
  sets: string[];
  rules: string[];
} {
  if (!cfg?.enabled || cfg.exposeWanHttps !== true) return { sets: [], rules: [] };
  const knock = cfg.portKnock;
  if (!knock?.enabled) {
    return {
      sets: [],
      rules: ['tcp dport 443 accept comment "decknexus-portal-https"'],
    };
  }

  // Fail closed when sequence is missing, outside 2-5 entries, or contains duplicates.
  if (!Array.isArray(knock.sequence) || knock.sequence.length < 2 || knock.sequence.length > 5) {
    return { sets: [], rules: [] };
  }
  const seenSteps = new Set<string>();
  const sequence: Array<{ port: number; proto: 'tcp' | 'udp' }> = [];
  for (const s of knock.sequence) {
    const port = Math.trunc(Number(s.port));
    const proto: 'tcp' | 'udp' = s.proto === 'udp' ? 'udp' : 'tcp';
    if (!Number.isInteger(port) || port < 1024 || port > 65535) return { sets: [], rules: [] };
    const key = `${proto}:${port}`;
    if (seenSteps.has(key)) return { sets: [], rules: [] };
    seenSteps.add(key);
    sequence.push({ port, proto });
  }

  const stageTimeout = Math.min(60, Math.max(3, Math.trunc(Number(knock.stageTimeoutSeconds) || 15)));
  const openDuration = Math.min(86400, Math.max(60, Math.trunc(Number(knock.openDurationSeconds) || 3600)));

  const sets: string[] = [];
  for (let i = 1; i < sequence.length; i++) {
    sets.push(
      `set decknexus_knock_s${i} { type ipv4_addr; flags dynamic,timeout; size 1024; timeout ${stageTimeout}s; }`,
    );
  }
  sets.push(
    `set decknexus_knock_allowed { type ipv4_addr; flags dynamic,timeout; size 1024; timeout ${openDuration}s; }`,
  );

  const rules: string[] = [];
  for (let i = 0; i < sequence.length; i++) {
    const step = sequence[i];
    const stageNum = i + 1;
    const synMatch = step.proto === 'tcp' ? 'tcp flags & (fin|syn|rst|ack) == syn ' : '';
    const rateMatch = 'limit rate 30/minute burst 10 packets ';
    if (i === 0) {
      rules.push(
        `${synMatch}${step.proto} dport ${step.port} ${rateMatch}add @decknexus_knock_s1 { ip saddr } drop comment "decknexus-knock-stage-1"`,
      );
    } else if (i === sequence.length - 1) {
      rules.push(
        `${synMatch}${step.proto} dport ${step.port} ip saddr @decknexus_knock_s${i} ${rateMatch}add @decknexus_knock_allowed { ip saddr } drop comment "decknexus-knock-unlock"`,
      );
    } else {
      rules.push(
        `${synMatch}${step.proto} dport ${step.port} ip saddr @decknexus_knock_s${i} ${rateMatch}add @decknexus_knock_s${stageNum} { ip saddr } drop comment "decknexus-knock-stage-${stageNum}"`,
      );
    }
  }

  const bypassCidrs = (knock.allowCidrsBypass ?? []).map((c) => String(c).trim()).filter(isStrictIPv4OrCidr);
  if (bypassCidrs.length > 0) {
    rules.push(
      `ip saddr { ${bypassCidrs.join(', ')} } tcp dport 443 accept comment "decknexus-portal-https-bypass"`,
    );
  }
  rules.push(
    'ip saddr @decknexus_knock_allowed tcp dport 443 accept comment "decknexus-portal-https-knocked"',
  );

  return { sets, rules };
}

function ldapEnvLines(state: DecknexusState): string[] {
  const identityDomain = state.identity?.domain || state.system?.domain || 'axonwall.local';
  const derivedBaseDn = identityDomain
    .trim()
    .toLowerCase()
    .replace(/\.$/, '')
    .split('.')
    .filter(Boolean)
    .map((label) => `dc=${label}`)
    .join(',');
  const baseDn = state.identity?.baseDn?.trim() || derivedBaseDn;
  // Quorum fencing (F5): VIP endpoint when enabled; undefined
  // flag-off keeps today's URI byte-identical (F10).
  const fencedUri = fencedDirectoryUri(state);
  const shape = directoryShapeForBackend(
    state.identity?.backend === 'freeipa' ? 'freeipa' : 'openldap',
    baseDn,
    fencedUri ? { uri: fencedUri } : {},
  );
  const knockEnabled = Boolean(state.decknexus?.portKnock?.enabled);
  return [
    `DECKNEXUS_LDAP_URL=${shape.uri}`,
    `DECKNEXUS_LDAP_BACKEND=${shape.backend}`,
    `DECKNEXUS_LDAP_BASE_DN=${baseDn}`,
    `DECKNEXUS_LDAP_USER_SEARCH_BASE=${shape.userSearchBase}`,
    `DECKNEXUS_LDAP_GROUP_SEARCH_BASE=${shape.groupSearchBase}`,
    `DECKNEXUS_LDAP_GROUP_SEARCH_FILTER=${shape.groupSearchFilter}`,
    `DECKNEXUS_LDAP_GROUP_MEMBER_ATTR=${shape.groupMemberAttr}`,
    `DECKNEXUS_PORT_KNOCK_ENABLED=${knockEnabled ? 'true' : 'false'}`,
    `AXONWALL_RESET_REDEEM_URL=http://127.0.0.1:8080/v1/system/directory/reset-links/redeem`,
  ];
}

export const decknexusHook: typeof rawDecknexusHook = {
  pluginId: rawDecknexusHook.pluginId,
  source: rawDecknexusHook.source,
  compileNftRules(state) {
    const typed = state as DecknexusState;
    return compileDecknexusPortKnockNft(typed.decknexus);
  },
  compileFiles(state, ctx) {
    const out = rawDecknexusHook.compileFiles?.(state, ctx) ?? { files: [] };
    if (out.files.length === 0) return out;
    const lines = ldapEnvLines(state as DecknexusState);
    return {
      ...out,
      files: out.files.map((file) =>
        file.path === DECKNEXUS_ENV_PATH
          ? {
              ...file,
              content: file.content.replace(
                /^DECKNEXUS_LDAP_URL=.*$/m,
                lines.join('\n'),
              ),
            }
          : file,
      ),
    };
  },
};
