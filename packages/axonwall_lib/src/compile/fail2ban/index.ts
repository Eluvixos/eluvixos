import type { DesiredState } from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';

export interface Fail2banFilterSpec {
  name: string;
  failregex: string[];
  ignoreregex?: string[];
  description?: string;
}

export interface Fail2banJailSpec {
  name: string;
  owner: string;
  enabled?: boolean;
  filter: string;
  port?: string;
  protocol?: 'tcp' | 'udp' | 'all';
  backend?: 'systemd' | 'auto' | 'polling';
  journalmatch?: string;
  logpath?: string;
  maxretry?: number;
  findtime?: string;
  bantime?: string;
  banaction?: string;
  description?: string;
}

export interface Fail2banContribution {
  filters?: Fail2banFilterSpec[];
  jails?: Fail2banJailSpec[];
}

export interface CompiledFail2banBundle {
  jailConf: string;
  filterFiles: Array<{ path: string; content: string; fileMode: number }>;
  jails: Fail2banJailSpec[];
}

const SAFE_IDENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/;
const SAFE_FILTER_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}(?:\[[a-zA-Z0-9_,=-]{1,64}\])?$/;
const SAFE_DURATION_RE = /^[0-9]+[smhdw]?$/;
const SAFE_PORT_RE = /^[a-zA-Z0-9,:-]{1,128}$/;
const SAFE_IP_RE = /^[0-9a-fA-F.:/]{2,64}$/;

export function sanitizeFail2banIdent(raw: string): string | null {
  const clean = raw.trim();
  return SAFE_IDENT_RE.test(clean) ? clean : null;
}

export function sanitizeFail2banFilter(raw: string): string | null {
  const clean = raw.trim();
  return SAFE_FILTER_RE.test(clean) ? clean : null;
}

export function sanitizeFail2banDuration(raw: string | undefined, fallback: string): string {
  const clean = (raw ?? '').trim();
  return SAFE_DURATION_RE.test(clean) ? clean : fallback;
}

export function sanitizeFail2banPort(raw: string | undefined): string | undefined {
  const clean = (raw ?? '').trim();
  return clean && SAFE_PORT_RE.test(clean) ? clean : undefined;
}

export function sanitizeIniValue(raw: string): string {
  return raw.replace(/[\r\n\0]/g, ' ').trim();
}

export function sanitizeIgnoreIps(rawIps: string[] | undefined): string[] {
  const out = new Set<string>(['127.0.0.1/8', '::1']);
  for (const item of rawIps ?? []) {
    const clean = item.trim();
    if (SAFE_IP_RE.test(clean)) {
      out.add(clean);
    }
  }
  return [...out];
}

const CORE_FILTERS: Fail2banFilterSpec[] = [
  {
    name: 'axonwall-console',
    description: 'Axonwall Web Console & API authentication failures',
    failregex: [
      '^.*Failed (?:admin |console |LDAP )?login attempt .* from <HOST>(?:\\s|$)',
      '^.*Invalid credentials for .* from <HOST>(?:\\s|$)',
    ],
    ignoreregex: [],
  },
  {
    name: 'axonwall-controller',
    description: 'Axonwall Fleet Controller / ZTP authentication rejections',
    failregex: [
      '^.*(?:Rejected connection|Invalid fleet-admin token|auth failure) .*?(?:from|ip=) <HOST>(?:\\s|$)',
    ],
    ignoreregex: [],
  },
  {
    name: 'axonwall-slapd',
    description: 'OpenLDAP (slapd) invalid credential bind failures',
    failregex: [
      '^.*slapd\\[\\d+\\]: conn=\\d+ op=\\d+ RESULT tag=97 err=49.*? IP=<HOST>(?::\\d+|\\s|$)',
      '^.*ldap.*authentication failed.*from <HOST>(?:\\s|$)',
    ],
    ignoreregex: [],
  },
  {
    name: 'axonwall-headscale',
    description: 'Headscale mesh coordinator unauthorized / preauth failures',
    failregex: [
      '^.*headscale\\[\\d+\\]: .*(?:unauthorized|invalid authkey|permission denied).*<HOST>',
    ],
    ignoreregex: [],
  },
];

function buildCoreJails(state: DesiredState, banAction: string): Fail2banJailSpec[] {
  const cfg = state.fail2ban;
  const sshPort = sanitizeFail2banPort(
    state.system?.sshPort !== undefined ? String(state.system.sshPort) : undefined,
  ) ?? '22';

  const jails: Fail2banJailSpec[] = [
    {
      name: 'sshd',
      owner: 'core',
      enabled: true,
      filter: 'sshd',
      port: sshPort,
      protocol: 'tcp',
      backend: 'systemd',
      journalmatch: '_SYSTEMD_UNIT=ssh.service + _COMM=sshd',
      description: 'OpenSSH daemon brute-force protection',
    },
    {
      name: 'axonwall-console',
      owner: 'core',
      enabled: true,
      filter: 'axonwall-console',
      port: '3000,443',
      protocol: 'tcp',
      backend: 'systemd',
      journalmatch: '_SYSTEMD_UNIT=axonwall-ui.service',
      description: 'Axonwall Web Console login brute-force protection',
    },
    {
      name: 'axonwall-controller',
      owner: 'core',
      enabled: true,
      filter: 'axonwall-controller',
      port: '8443',
      protocol: 'tcp',
      backend: 'systemd',
      journalmatch: '_SYSTEMD_UNIT=axonwall-controller.service',
      description: 'Axonwall Fleet Controller & ZTP authentication protection',
    },
    {
      name: 'recidive',
      owner: 'core',
      enabled: cfg?.recidiveEnabled !== false,
      filter: 'recidive',
      port: 'all',
      protocol: 'all',
      backend: 'systemd',
      journalmatch: '_SYSTEMD_UNIT=fail2ban.service',
      bantime: '1w',
      findtime: '1d',
      maxretry: 5,
      banaction: banAction === 'iptables-multiport' ? 'iptables-allports' : 'nftables-allports',
      description: 'Long-term repeat-offender jail across all Axonwall jails',
    },
  ];

  if (isPluginEnabled('directory-ldap', state)) {
    jails.push({
      name: 'axonwall-slapd',
      owner: 'directory-ldap',
      enabled: true,
      filter: 'axonwall-slapd',
      port: '389,636',
      protocol: 'tcp',
      backend: 'systemd',
      journalmatch: '_SYSTEMD_UNIT=slapd.service',
      description: 'OpenLDAP directory bind brute-force protection',
    });
  }

  if (isPluginEnabled('headscale', state)) {
    jails.push({
      name: 'axonwall-headscale',
      owner: 'headscale',
      enabled: true,
      filter: 'axonwall-headscale',
      port: '8080,443',
      protocol: 'tcp',
      backend: 'systemd',
      journalmatch: '_SYSTEMD_UNIT=headscale.service',
      description: 'Headscale coordinator unauthorized request protection',
    });
  }

  return jails;
}

function renderFilterFile(spec: Fail2banFilterSpec): string {
  const lines: string[] = [
    `# Managed by Axonwall Fail2ban Compiler (${sanitizeIniValue(spec.name)})`,
    ...(spec.description ? [`# ${sanitizeIniValue(spec.description)}`] : []),
    '[Definition]',
    ...spec.failregex.map((rx, idx) =>
      idx === 0 ? `failregex = ${sanitizeIniValue(rx)}` : `            ${sanitizeIniValue(rx)}`,
    ),
  ];
  const ignores = (spec.ignoreregex ?? []).map((rx) => sanitizeIniValue(rx)).filter(Boolean);
  if (ignores.length > 0) {
    ignores.forEach((rx, idx) => {
      lines.push(idx === 0 ? `ignoreregex = ${rx}` : `              ${rx}`);
    });
  } else {
    lines.push('ignoreregex =');
  }
  lines.push('');
  return lines.join('\n');
}

export function compileFail2banBundle(
  state: DesiredState,
  pluginContributions: Fail2banContribution[] = [],
): CompiledFail2banBundle {
  const cfg = state.fail2ban;
  const banAction = sanitizeIniValue(cfg?.banAction ?? '') || 'nftables-multiport';
  const bantime = sanitizeFail2banDuration(cfg?.bantime, '1h');
  const findtime = sanitizeFail2banDuration(cfg?.findtime, '10m');
  const maxretry =
    typeof cfg?.maxretry === 'number' && Number.isFinite(cfg.maxretry)
      ? Math.max(1, Math.min(100, Math.trunc(cfg.maxretry)))
      : 5;
  const bantimeIncrement = cfg?.bantimeIncrement !== false;
  const ignoreIps = sanitizeIgnoreIps(cfg?.ignoreIps);

  // Collect custom filters (core first, then plugin contributions; deterministic first-wins).
  const filterMap = new Map<string, Fail2banFilterSpec>();
  for (const f of CORE_FILTERS) {
    const safeName = sanitizeFail2banIdent(f.name);
    if (safeName && !filterMap.has(safeName)) {
      filterMap.set(safeName, { ...f, name: safeName });
    }
  }
  for (const contrib of pluginContributions) {
    for (const f of contrib.filters ?? []) {
      const safeName = sanitizeFail2banIdent(f.name);
      if (safeName && f.failregex.length > 0 && !filterMap.has(safeName)) {
        filterMap.set(safeName, { ...f, name: safeName });
      }
    }
  }

  // Collect jails: core -> plugin contributions -> customJails (first-wins on name).
  const jailMap = new Map<string, Fail2banJailSpec>();
  const registerJail = (raw: Fail2banJailSpec) => {
    const safeName = sanitizeFail2banIdent(raw.name);
    const safeFilter = sanitizeFail2banFilter(raw.filter);
    if (!safeName || !safeFilter || jailMap.has(safeName)) return;
    jailMap.set(safeName, {
      ...raw,
      name: safeName,
      filter: safeFilter,
      port: sanitizeFail2banPort(raw.port),
      bantime: raw.bantime ? sanitizeFail2banDuration(raw.bantime, bantime) : undefined,
      findtime: raw.findtime ? sanitizeFail2banDuration(raw.findtime, findtime) : undefined,
      maxretry:
        typeof raw.maxretry === 'number' && Number.isFinite(raw.maxretry)
          ? Math.max(1, Math.min(100, Math.trunc(raw.maxretry)))
          : undefined,
    });
  };

  for (const j of buildCoreJails(state, banAction)) registerJail(j);
  for (const contrib of pluginContributions) {
    for (const j of contrib.jails ?? []) registerJail(j);
  }
  for (const cj of cfg?.customJails ?? []) {
    registerJail({
      name: cj.name,
      owner: 'custom',
      enabled: cj.enabled,
      filter: cj.filter,
      port: cj.port,
      protocol: cj.protocol,
      backend: cj.backend,
      journalmatch: cj.journalmatch,
      logpath: cj.logpath,
      maxretry: cj.maxretry,
      findtime: cj.findtime,
      bantime: cj.bantime,
    });
  }

  // Apply per-jail overrides from state.fail2ban.jailOverrides
  const overrides = cfg?.jailOverrides ?? {};
  const finalJails: Fail2banJailSpec[] = [];
  for (const jail of jailMap.values()) {
    const ov = overrides[jail.name];
    finalJails.push({
      ...jail,
      enabled: ov?.enabled ?? jail.enabled ?? true,
      maxretry:
        typeof ov?.maxretry === 'number' && Number.isFinite(ov.maxretry)
          ? Math.max(1, Math.min(100, Math.trunc(ov.maxretry)))
          : jail.maxretry,
      findtime: ov?.findtime ? sanitizeFail2banDuration(ov.findtime, findtime) : jail.findtime,
      bantime: ov?.bantime ? sanitizeFail2banDuration(ov.bantime, bantime) : jail.bantime,
      port: ov?.port ? sanitizeFail2banPort(ov.port) ?? jail.port : jail.port,
    });
  }

  const lines: string[] = [
    '# Managed by Axonwall Fail2ban Compiler — do not edit by hand.',
    '',
    '[DEFAULT]',
    `banaction = ${banAction}`,
    `banaction_allports = ${banAction === 'iptables-multiport' ? 'iptables-allports' : 'nftables-allports'}`,
    `bantime = ${bantime}`,
    `findtime = ${findtime}`,
    `maxretry = ${maxretry}`,
    `bantime.increment = ${bantimeIncrement ? 'true' : 'false'}`,
    'backend = systemd',
    `ignoreip = ${ignoreIps.join(' ')}`,
    '',
  ];

  for (const jail of finalJails) {
    lines.push(`[${jail.name}]`);
    lines.push(`enabled = ${jail.enabled !== false ? 'true' : 'false'}`);
    lines.push(`filter = ${jail.filter}`);
    if (jail.port) lines.push(`port = ${jail.port}`);
    if (jail.protocol) lines.push(`protocol = ${sanitizeIniValue(jail.protocol)}`);
    if (jail.backend) lines.push(`backend = ${sanitizeIniValue(jail.backend)}`);
    if (jail.journalmatch) lines.push(`journalmatch = ${sanitizeIniValue(jail.journalmatch)}`);
    if (jail.logpath) lines.push(`logpath = ${sanitizeIniValue(jail.logpath)}`);
    if (jail.banaction) lines.push(`banaction = ${sanitizeIniValue(jail.banaction)}`);
    if (typeof jail.maxretry === 'number') lines.push(`maxretry = ${jail.maxretry}`);
    if (jail.findtime) lines.push(`findtime = ${jail.findtime}`);
    if (jail.bantime) lines.push(`bantime = ${jail.bantime}`);
    lines.push('');
  }

  const filterFiles = [...filterMap.values()].map((spec) => ({
    path: `/etc/fail2ban/filter.d/${spec.name}.conf`,
    content: renderFilterFile(spec),
    fileMode: 0o644,
  }));

  return {
    jailConf: lines.join('\n'),
    filterFiles,
    jails: finalJails,
  };
}
