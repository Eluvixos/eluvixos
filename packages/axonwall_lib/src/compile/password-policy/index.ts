import type { DesiredState, PasswordPolicy } from '../../schemas/index.js';
import { directoryShapeFromState } from '../../ldap/shape.js';

export interface ProviderPolicyStatus {
  id: 'axonwall' | 'openldap' | 'freeipa' | 'keycloak' | 'authelia' | 'decknexus' | 'pam';
  name: string;
  enabled: boolean;
  syncActive: boolean;
  mode: string;
  capabilities: {
    forceResetOnAdminChange: boolean;
    complexityRules: boolean;
    lockout: boolean;
    history: boolean;
    maxAge: boolean;
    oneTimeResetLinks: boolean;
    portKnockStealth?: boolean;
  };
  summary: string;
}

export interface CompiledPasswordPolicyBundle {
  policy: PasswordPolicy;
  providers: ProviderPolicyStatus[];
  openldapPpolicyLdif: string;
  freeipaPwpolicyLdif: string;
  freeipaCliArgs: string[];
  keycloakRealmPolicy: {
    passwordPolicyExpression: string;
    bruteForceProtected: boolean;
    failureFactor: number;
    waitIncrementSeconds: number;
    maxFailureWaitSeconds: number;
    adminResetRequiredAction: 'UPDATE_PASSWORD' | 'OPTIONAL';
    ldapFederation: {
      editMode: 'WRITABLE';
      usePasswordModifyExtendedOp: boolean;
      syncRegistrations: boolean;
    };
  };
  autheliaConfigYaml: string;
  pamPwqualityConf: string;
  pamFaillockConf: string;
  decknexusSummary: {
    domain: string;
    resetLinksEnabled: boolean;
    resetUrlTemplate: string;
    resetLinkTtlMinutes: number;
    portKnockEnabled: boolean;
    portKnockSequence: Array<{ port: number; proto: 'tcp' | 'udp' }>;
    portKnockStageTimeoutSeconds: number;
    portKnockOpenDurationSeconds: number;
    portKnockBypassCidrs: string[];
  };
}

export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  minLength: 12,
  maxFailures: 5,
  lockoutDurationSeconds: 900,
  historyCount: 5,
  maxAgeDays: 0,
  minAgeHours: 0,
  requireUppercase: true,
  requireLowercase: true,
  requireDigit: true,
  requireSymbol: false,
  forceResetOnAdminChange: true,
  resetLinkTtlMinutes: 30,
  decknexusResetLinksEnabled: true,
  syncKeycloakPolicy: true,
  syncAutheliaPolicy: true,
  syncPamPwquality: true,
};

export function resolvePasswordPolicy(raw?: Partial<PasswordPolicy> | null): PasswordPolicy {
  return {
    ...DEFAULT_PASSWORD_POLICY,
    ...(raw ?? {}),
  };
}

export function validatePasswordAgainstPolicy(
  password: string,
  rawPolicy?: Partial<PasswordPolicy> | null,
): { valid: boolean; errors: string[] } {
  const policy = resolvePasswordPolicy(rawPolicy);
  const errors: string[] = [];
  if (password.length < policy.minLength) {
    errors.push(`Password must be at least ${policy.minLength} characters long.`);
  }
  if (policy.requireUppercase && !/[A-Z]/.test(password)) {
    errors.push('Password must include at least one uppercase letter.');
  }
  if (policy.requireLowercase && !/[a-z]/.test(password)) {
    errors.push('Password must include at least one lowercase letter.');
  }
  if (policy.requireDigit && !/[0-9]/.test(password)) {
    errors.push('Password must include at least one numeric digit.');
  }
  if (policy.requireSymbol && !/[^A-Za-z0-9]/.test(password)) {
    errors.push('Password must include at least one special character.');
  }
  return {
    valid: errors.length === 0,
    errors,
  };
}

export function buildKeycloakPasswordPolicyExpression(policy: PasswordPolicy): string {
  const clauses: string[] = [
    `length(${policy.minLength})`,
    'notUsername',
  ];
  if (policy.requireUppercase) clauses.push('upperCase(1)');
  if (policy.requireLowercase) clauses.push('lowerCase(1)');
  if (policy.requireDigit) clauses.push('digits(1)');
  if (policy.requireSymbol) clauses.push('specialChars(1)');
  if (policy.historyCount > 0) clauses.push(`passwordHistory(${policy.historyCount})`);
  if (policy.maxAgeDays > 0) clauses.push(`forceExpiredPasswordChange(${policy.maxAgeDays})`);
  return clauses.join(' and ');
}

function deriveBaseDnFromState(state: Partial<DesiredState>): string {
  if (state.identity?.baseDn?.trim()) return state.identity.baseDn.trim();
  const domain = state.identity?.domain || state.system?.domain || 'axonwall.local';
  return domain
    .trim()
    .toLowerCase()
    .replace(/\.$/, '')
    .split('.')
    .filter(Boolean)
    .map((l) => `dc=${l}`)
    .join(',');
}

export function compilePasswordPolicyBundle(
  state: Partial<DesiredState>,
): CompiledPasswordPolicyBundle {
  const policy = resolvePasswordPolicy(state.identity?.passwordPolicy);
  const shape = directoryShapeFromState(state);
  const baseDn = deriveBaseDnFromState(state);
  const maxAgeSeconds = policy.maxAgeDays * 86400;
  const minAgeSeconds = policy.minAgeHours * 3600;
  const minClasses = [
    policy.requireUppercase,
    policy.requireLowercase,
    policy.requireDigit,
    policy.requireSymbol,
  ].filter(Boolean).length;

  const openldapPpolicyLdif = [
    `dn: cn=default,ou=policies,${baseDn}`,
    'changetype: modify',
    'replace: pwdMinLength',
    `pwdMinLength: ${policy.minLength}`,
    '-',
    'replace: pwdInHistory',
    `pwdInHistory: ${policy.historyCount}`,
    '-',
    'replace: pwdMaxFailure',
    `pwdMaxFailure: ${policy.maxFailures}`,
    '-',
    'replace: pwdLockoutDuration',
    `pwdLockoutDuration: ${policy.lockoutDurationSeconds}`,
    '-',
    'replace: pwdMaxAge',
    `pwdMaxAge: ${maxAgeSeconds}`,
    '-',
    'replace: pwdMinAge',
    `pwdMinAge: ${minAgeSeconds}`,
    '-',
    'replace: pwdMustChange',
    `pwdMustChange: ${policy.forceResetOnAdminChange ? 'TRUE' : 'FALSE'}`,
    '-',
    'replace: pwdSafeModify',
    'pwdSafeModify: TRUE',
    '-',
    'replace: pwdCheckQuality',
    'pwdCheckQuality: 2',
  ].join('\n');

  const freeipaPwpolicyLdif = [
    `dn: cn=global_policy,cn=pwpolicy,cn=etc,${baseDn}`,
    'changetype: modify',
    'replace: krbPwdMinLength',
    `krbPwdMinLength: ${policy.minLength}`,
    '-',
    'replace: krbPwdHistoryLength',
    `krbPwdHistoryLength: ${policy.historyCount}`,
    '-',
    'replace: krbPwdMaxFailure',
    `krbPwdMaxFailure: ${policy.maxFailures}`,
    '-',
    'replace: krbPwdLockoutDuration',
    `krbPwdLockoutDuration: ${policy.lockoutDurationSeconds}`,
    '-',
    'replace: krbMaxPwdLife',
    `krbMaxPwdLife: ${maxAgeSeconds}`,
    '-',
    'replace: krbMinPwdLife',
    `krbMinPwdLife: ${minAgeSeconds}`,
    '-',
    'replace: krbPwdMinDiffChars',
    `krbPwdMinDiffChars: ${minClasses}`,
  ].join('\n');

  const freeipaCliArgs = [
    'ipa',
    'pwpolicy-mod',
    'global_policy',
    `--minlength=${policy.minLength}`,
    `--history=${policy.historyCount}`,
    `--maxfail=${policy.maxFailures}`,
    `--lockouttime=${policy.lockoutDurationSeconds}`,
    `--maxlife=${policy.maxAgeDays}`,
    `--minlife=${policy.minAgeHours}`,
    `--minclasses=${minClasses}`,
  ];

  const kcExpr = buildKeycloakPasswordPolicyExpression(policy);
  const keycloakRealmPolicy = {
    passwordPolicyExpression: kcExpr,
    bruteForceProtected: policy.maxFailures > 0,
    failureFactor: policy.maxFailures || 30,
    waitIncrementSeconds: policy.lockoutDurationSeconds,
    maxFailureWaitSeconds: Math.max(policy.lockoutDurationSeconds * 2, 1800),
    adminResetRequiredAction: (policy.forceResetOnAdminChange ? 'UPDATE_PASSWORD' : 'OPTIONAL') as
      | 'UPDATE_PASSWORD'
      | 'OPTIONAL',
    ldapFederation: {
      editMode: 'WRITABLE' as const,
      usePasswordModifyExtendedOp: true,
      syncRegistrations: true,
    },
  };

  const autheliaConfigYaml = [
    '# Generated by Axonwall Password Policy Compiler',
    'password_policy:',
    '  standard:',
    '    enabled: true',
    `    min_length: ${policy.minLength}`,
    '    max_length: 128',
    `    require_uppercase: ${policy.requireUppercase}`,
    `    require_lowercase: ${policy.requireLowercase}`,
    `    require_number: ${policy.requireDigit}`,
    `    require_special: ${policy.requireSymbol}`,
    'regulation:',
    `  max_retries: ${policy.maxFailures}`,
    `  find_time: ${Math.min(policy.lockoutDurationSeconds, 900)}s`,
    `  ban_time: ${policy.lockoutDurationSeconds}s`,
    'identity_validation:',
    '  reset_password:',
    `    jwt_lifespan: ${policy.resetLinkTtlMinutes}m`,
    'authentication_backend:',
    '  password_reset:',
    `    disable: ${!policy.decknexusResetLinksEnabled}`,
    '  ldap:',
    '    implementation: custom',
    `    address: ${shape.uri}`,
    `    base_dn: ${baseDn}`,
    `    users_filter: "(&({username_attribute}={input})${shape.backend === 'freeipa' ? '(objectClass=person)' : '(objectClass=inetOrgPerson)'})"`,
  ].join('\n');

  const pamPwqualityConf = [
    '# /etc/security/pwquality.conf - Managed by Axonwall Password Policy',
    `minlen = ${policy.minLength}`,
    `dcredit = ${policy.requireDigit ? -1 : 0}`,
    `ucredit = ${policy.requireUppercase ? -1 : 0}`,
    `lcredit = ${policy.requireLowercase ? -1 : 0}`,
    `ocredit = ${policy.requireSymbol ? -1 : 0}`,
    `minclass = ${minClasses}`,
    'enforce_for_root',
  ].join('\n');

  const pamFaillockConf = [
    '# /etc/security/faillock.conf - Managed by Axonwall Password Policy',
    `deny = ${policy.maxFailures}`,
    `fail_interval = ${Math.min(policy.lockoutDurationSeconds, 900)}`,
    `unlock_time = ${policy.lockoutDurationSeconds}`,
    'even_deny_root',
  ].join('\n');

  const pluginsRaw = ((state as Record<string, unknown>).plugins as Record<string, { enabled?: boolean }> | undefined) ?? {};
  const vowApps = new Set<string>(((state as Record<string, unknown>).vow as { apps?: string[] } | undefined)?.apps ?? []);
  const decknexusCfg = (state as Record<string, unknown>).decknexus as DesiredState['decknexus'] | undefined;
  const dnDomain = decknexusCfg?.domain || 'portal.axonwall.local';
  const knockCfg = decknexusCfg?.portKnock;
  const knockSeq = knockCfg?.sequence?.length
    ? knockCfg.sequence
    : [
        { port: 17411, proto: 'tcp' as const },
        { port: 28933, proto: 'udp' as const },
        { port: 41209, proto: 'tcp' as const },
      ];

  const keycloakEnabled = Boolean(vowApps.has('keycloak') || (state.sso?.enabled && state.sso?.provider === 'oidc'));
  const autheliaEnabled = Boolean(pluginsRaw['authelia']?.enabled || state.sso?.enabled);
  const freeipaEnabled = state.identity?.backend === 'freeipa';
  const openldapEnabled = state.identity?.backend !== 'freeipa';
  const decknexusEnabled = Boolean(decknexusCfg?.enabled || pluginsRaw['decknexus']?.enabled);

  const providers: ProviderPolicyStatus[] = [
    {
      id: 'axonwall',
      name: 'Axonwall Console & Local Auth',
      enabled: true,
      syncActive: true,
      mode: 'Native JWT + Force-Change Modal + One-Time Tokens',
      capabilities: {
        forceResetOnAdminChange: true,
        complexityRules: true,
        lockout: true,
        history: false,
        maxAge: true,
        oneTimeResetLinks: true,
      },
      summary: `Min ${policy.minLength} chars, ${policy.maxFailures} max failures / ${policy.lockoutDurationSeconds}s lockout, admin reset forces pwdReset=${policy.forceResetOnAdminChange}.`,
    },
    {
      id: 'openldap',
      name: 'OpenLDAP (slapd + ppolicy)',
      enabled: openldapEnabled,
      syncActive: openldapEnabled,
      mode: openldapEnabled ? 'Primary Directory (cn=default,ou=policies)' : 'Standby (FreeIPA Active)',
      capabilities: {
        forceResetOnAdminChange: true,
        complexityRules: true,
        lockout: true,
        history: true,
        maxAge: true,
        oneTimeResetLinks: true,
      },
      summary: `pwdMinLength=${policy.minLength}, pwdInHistory=${policy.historyCount}, pwdMustChange=${policy.forceResetOnAdminChange ? 'TRUE' : 'FALSE'}, pwdLockoutDuration=${policy.lockoutDurationSeconds}s.`,
    },
    {
      id: 'freeipa',
      name: 'FreeIPA (krbPwdPolicy / K3s)',
      enabled: freeipaEnabled,
      syncActive: freeipaEnabled,
      mode: freeipaEnabled ? 'Enterprise Directory (global_policy)' : 'Available via Identity Tier',
      capabilities: {
        forceResetOnAdminChange: true,
        complexityRules: true,
        lockout: true,
        history: true,
        maxAge: true,
        oneTimeResetLinks: true,
      },
      summary: `krbPwdMinLength=${policy.minLength}, krbPwdHistoryLength=${policy.historyCount}, minClasses=${minClasses}, admin-set passwords expire on first bind.`,
    },
    {
      id: 'keycloak',
      name: 'Keycloak IAM / OIDC',
      enabled: keycloakEnabled,
      syncActive: policy.syncKeycloakPolicy,
      mode: keycloakEnabled ? 'Active Realm Policy + LDAP Federation' : 'Ready (VOW / OIDC)',
      capabilities: {
        forceResetOnAdminChange: true,
        complexityRules: true,
        lockout: true,
        history: true,
        maxAge: true,
        oneTimeResetLinks: true,
      },
      summary: `Expression: ${kcExpr}; requiredAction=${keycloakRealmPolicy.adminResetRequiredAction}.`,
    },
    {
      id: 'authelia',
      name: 'Authelia 2FA Portal',
      enabled: autheliaEnabled,
      syncActive: policy.syncAutheliaPolicy,
      mode: autheliaEnabled ? 'Active LDAP-Backed Portal' : 'Ready (SSO / Proxy)',
      capabilities: {
        forceResetOnAdminChange: true,
        complexityRules: true,
        lockout: true,
        history: false,
        maxAge: false,
        oneTimeResetLinks: true,
      },
      summary: `standard.min_length=${policy.minLength}, regulation.max_retries=${policy.maxFailures}, reset_password.jwt_lifespan=${policy.resetLinkTtlMinutes}m.`,
    },
    {
      id: 'decknexus',
      name: 'DeckNexus Self-Service Portal',
      enabled: decknexusEnabled,
      syncActive: policy.decknexusResetLinksEnabled,
      mode: knockCfg?.enabled ? 'Stealth Port-Knock WAN + One-Time Reset' : 'Standard Portal',
      capabilities: {
        forceResetOnAdminChange: true,
        complexityRules: true,
        lockout: true,
        history: true,
        maxAge: true,
        oneTimeResetLinks: true,
        portKnockStealth: Boolean(knockCfg?.enabled),
      },
      summary: `Reset links ${policy.decknexusResetLinksEnabled ? 'enabled' : 'disabled'} (TTL ${policy.resetLinkTtlMinutes}m); port-knock ${knockCfg?.enabled ? `armed (${knockSeq.map((s) => `${s.port}/${s.proto}`).join(' -> ')})` : 'off'}.`,
    },
    {
      id: 'pam',
      name: 'Linux PAM / SSH (pwquality + faillock)',
      enabled: true,
      syncActive: policy.syncPamPwquality,
      mode: 'Host /etc/security/{pwquality,faillock}.conf',
      capabilities: {
        forceResetOnAdminChange: true,
        complexityRules: true,
        lockout: true,
        history: true,
        maxAge: true,
        oneTimeResetLinks: false,
      },
      summary: `minlen=${policy.minLength}, minclass=${minClasses}, deny=${policy.maxFailures}, unlock_time=${policy.lockoutDurationSeconds}s.`,
    },
  ];

  return {
    policy,
    providers,
    openldapPpolicyLdif,
    freeipaPwpolicyLdif,
    freeipaCliArgs,
    keycloakRealmPolicy,
    autheliaConfigYaml,
    pamPwqualityConf,
    pamFaillockConf,
    decknexusSummary: {
      domain: dnDomain,
      resetLinksEnabled: policy.decknexusResetLinksEnabled,
      resetUrlTemplate: `https://${dnDomain}/reset-password?token=<one-time-token>`,
      resetLinkTtlMinutes: policy.resetLinkTtlMinutes,
      portKnockEnabled: Boolean(knockCfg?.enabled),
      portKnockSequence: knockSeq,
      portKnockStageTimeoutSeconds: knockCfg?.stageTimeoutSeconds ?? 15,
      portKnockOpenDurationSeconds: knockCfg?.openDurationSeconds ?? 3600,
      portKnockBypassCidrs: knockCfg?.allowCidrsBypass ?? [],
    },
  };
}
