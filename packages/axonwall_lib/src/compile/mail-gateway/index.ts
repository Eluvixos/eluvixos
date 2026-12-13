/**
 * Boundary: the canonical compiler lives in axonwall/plugins
 * (plugins/mail-gateway/compile, PR #1). The submodule pin predates
 * the Phase 3 extension, so this monorepo copy implements the same
 * contract (same mailGateway field names/shapes, output files,
 * warnings) plus monorepo integration (provider-shape binding,
 * daemon managed config, record declarations via the slice 1.3
 * collector); at the pin bump it is replaced by the submodule
 * symlink (Batch 1 pattern) and this directory is deleted. Do not
 * edit the submodule copy from here.
 */
import type { MailGatewayConfig } from '../../schemas/index.js';
import type { DirectoryProviderShape } from '../../ldap/index.js';
import type { DnsRecordDeclaration } from '../records/index.js';

/**
 * mail-gateway compiler: DesiredState `mailGateway` section -> Postfix
 * (+ Rspamd / Dovecot-auth) configuration.
 *
 * Capability program Phase 3 (slices 3.1-3.4, plugins-repo half):
 * master.cf generation with submission (587) / smtps (465) listeners,
 * the smtpPort latent-bug fix (the configured port now drives the
 * Postfix listener, not only the nft rule), SASL submission auth via
 * auth-only Dovecot `auth_bind` against the active directory backend,
 * sender-login maps, Rspamd DKIM signing, relayhost/smart-host, and
 * mail DNS record declarations. No mailboxes: this stays a relay +
 * submission gateway and the edge MX filter in the enterprise tier.
 *
 * Secrets and directory binding values never come from DesiredState:
 * the daemon passes the active provider's binding (URI/base/user-DN
 * template/CA path, from the binding-file contract) and any persisted
 * secret values via compile options. Missing binding = submission is
 * fail-closed (no submission listener emitted), never unauthenticated.
 *
 * The extended config fields below are the contract the monorepo
 * DesiredState schema grows to match (see config.schema.json copy);
 * all are optional so existing DesiredState documents compile
 * unchanged.
 */
/**
 * Compiler input: the DesiredState mailGateway section (extended
 * Phase 3 fields live in MailGatewayConfigSchema, matching the
 * plugins config.schema.json contract). Partial so existing
 * documents and test literals compile unchanged; defaults are
 * applied by the schema at parse time and defensively here.
 */
export type MailGatewayCompilerConfig = Partial<MailGatewayConfig>;

/** Directory binding values supplied by the daemon from the active provider. */
export interface MailDirectoryBinding {
  uri: string;
  baseDn: string;
  /** User DN template containing %u, e.g. 'uid=%u,ou=users,dc=example,dc=org' (OpenLDAP) or 'uid=%u,cn=users,cn=accounts,dc=example,dc=org' (FreeIPA). */
  userDnTemplate: string;
  caCertPath?: string;
}

export interface MailGatewayCompileOptions {
  binding?: MailDirectoryBinding;
  /** Daemon-persisted relay credential value, when relayUsername is set. */
  relaySecret?: string;
  /** DKIM private key path (daemon-generated/persisted, rotation by selector). */
  dkimKeyPath?: string;
}

export interface CompiledMailGateway {
  mainCf: string;
  masterCf: string;
  /** Auth-only Dovecot config; null when submission is disabled/fail-closed. */
  dovecotConf: string | null;
  dovecotLdapConf: string | null;
  /** Rspamd DKIM signing module config; null when DKIM is disabled. */
  rspamdDkimConf: string | null;
  /** /etc/postfix/sender_login_maps content; null when submission is off. */
  senderLoginMaps: string | null;
  /** /etc/postfix/sasl_passwd content (0600); null when no relay credential. */
  saslPasswd: string | null;
  rspamdEnabled: boolean;
  /** TCP listener ports for the monorepo nft hook (zone-scoped rules). */
  listenPorts: number[];
  warnings: string[];
}

function sanitizeScalar(val: string, fallback: string): string {
  const cleaned = val.replace(/[\r\n\x00#;]/g, '').trim();
  return cleaned || fallback;
}

function sanitizeNetworkEntry(val: string): string {
  const cleaned = val.replace(/[\r\n\x00#;]/g, '').trim();
  const m4 = cleaned.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/);
  if (m4) {
    const octets = [Number(m4[1]), Number(m4[2]), Number(m4[3]), Number(m4[4])];
    const prefix = m4[5] !== undefined ? Number(m4[5]) : 32;
    if (octets.every((o) => o >= 0 && o <= 255) && prefix >= 0 && prefix <= 32) {
      return cleaned;
    }
    return '';
  }
  const m6 = cleaned.match(/^\[?([0-9a-fA-F:]+)\]?(?:\/(\d{1,3}))?$/);
  if (m6 && m6[1].includes(':')) {
    const prefix = m6[2] !== undefined ? Number(m6[2]) : 128;
    if (prefix >= 0 && prefix <= 128) {
      return cleaned;
    }
  }
  return '';
}


function sanitizeHostname(val: string | undefined, fallback: string): string {
  const cleaned = sanitizeScalar(String(val ?? ''), '');
  return /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(cleaned) ? cleaned.toLowerCase() : fallback;
}

function validPort(port: number | undefined, fallback: number): number {
  return Number.isInteger(port) && (port as number) >= 1 && (port as number) <= 65535 ? (port as number) : fallback;
}

function validBinding(binding?: MailDirectoryBinding): binding is MailDirectoryBinding {
  if (!binding) return false;
  if (!/^ldaps?:\/\/[^\s]+$/.test(binding.uri)) return false;
  if (!binding.baseDn || /[\r\n\x00]/.test(binding.baseDn)) return false;
  if (!binding.userDnTemplate?.includes('%u') || /[\r\n\x00]/.test(binding.userDnTemplate)) return false;
  if (binding.caCertPath && /[\r\n\x00\s]/.test(binding.caCertPath)) return false;
  return true;
}

const MASTER_CF_SERVICES = [
  'pickup    unix  n       -       y       60      1       pickup',
  'cleanup   unix  n       -       y       -       -       cleanup',
  'qmgr      unix  n       -       n       300     1       qmgr',
  'tlsmgr    unix  -       -       y       1000    1       tlsmgr',
  'rewrite   unix  -       -       y       -       -       trivial-rewrite',
  'bounce    unix  -       -       y       -       0       bounce',
  'defer     unix  -       -       y       -       0       bounce',
  'trace     unix  -       -       y       -       0       bounce',
  'verify    unix  -       -       y       -       1       verify',
  'flush     unix  n       -       y       1000    0       flush',
  'proxymap  unix  -       -       n       -       -       proxymap',
  'proxywrite unix -       -       n       -       1       proxymap',
  'smtp      unix  -       -       y       -       -       smtp',
  'relay     unix  -       -       y       -       -       smtp',
  'showq     unix  n       -       y       -       -       showq',
  'error     unix  -       -       y       -       -       error',
  'retry     unix  -       -       y       -       -       error',
  'discard   unix  -       -       y       -       -       discard',
  'local     unix  -       n       n       -       -       local',
  'virtual   unix  -       n       n       -       -       virtual',
  'lmtp      unix  -       -       y       -       -       lmtp',
  'anvil     unix  -       -       y       -       1       anvil',
  'scache    unix  -       -       y       -       1       scache',
  'postlog   unix-dgram n    -       n       -       1       postlogd',
];

function serviceName(port: number, wellKnown: string, wellKnownPort: number): string {
  return port === wellKnownPort ? wellKnown : String(port);
}

export function compileMailGateway(
  config?: MailGatewayCompilerConfig,
  opts: MailGatewayCompileOptions = {},
): CompiledMailGateway | null {
  if (!config || !config.enabled) return null;
  const warnings: string[] = [];
  const myhostname = sanitizeHostname(config.myhostname, 'mail.axonwall.local');
  const mydomain = sanitizeHostname(config.mydomain, 'axonwall.local');
  const mynetworks = (config.mynetworks ?? ['127.0.0.0/8']).map((n) => sanitizeNetworkEntry(n)).filter(Boolean).join(', ');
  const relayDomains = (config.relayDomains ?? []).map((d) => sanitizeScalar(d, '')).filter(Boolean).join(', ');
  const smtpPort = validPort(config.smtpPort, 25);
  const submissionPort = validPort(config.submissionPort, 587);
  const smtpsPort = validPort(config.smtpsPort, 465);

  const submissionWanted = Boolean(config.submissionEnabled || config.smtpsEnabled);
  const bindingOk = validBinding(opts.binding);
  if (submissionWanted && !bindingOk) {
    warnings.push(
      'submission enabled but no valid directory binding was supplied by the daemon; submission listeners are fail-closed (not emitted)',
    );
  }
  const submissionActive = submissionWanted && bindingOk;
  const tlsCertPath = config.tlsCertPath && !/[\s\r\n\x00]/.test(config.tlsCertPath) ? config.tlsCertPath : null;
  const tlsKeyPath = config.tlsKeyPath && !/[\s\r\n\x00]/.test(config.tlsKeyPath) ? config.tlsKeyPath : null;
  if (submissionActive && !(tlsCertPath && tlsKeyPath)) {
    warnings.push('submission enabled without a TLS cert/key path; submission requires TLS and will refuse AUTH until ACME/cert wiring supplies one');
  }

  const relayhost = config.relayhost ? sanitizeHostname(config.relayhost, '') : '';
  if (config.relayhost && !relayhost) warnings.push(`relayhost ${JSON.stringify(config.relayhost)} is not a hostname; ignored`);
  const relayPort = validPort(config.relayPort, 587);
  const relayUsername = config.relayUsername ? sanitizeScalar(config.relayUsername, '') : '';
  let saslPasswd: string | null = null;
  if (relayhost && relayUsername) {
    if (opts.relaySecret) {
      saslPasswd = `[${relayhost}]:${relayPort} ${relayUsername}:${opts.relaySecret}\n`;
    } else {
      warnings.push(
        `relayhost authentication configured (secret ref ${JSON.stringify(config.relaySecretRef ?? 'unset')}) but no daemon-persisted secret was supplied; relay will be attempted without AUTH`,
      );
    }
  }

  const dkimSelector = /^[a-z0-9-]+$/i.test(config.dkimSelector ?? '') ? (config.dkimSelector as string) : 'axonwall';
  const dkimActive = Boolean(config.dkimEnabled && config.rspamdEnabled);
  if (config.dkimEnabled && !config.rspamdEnabled) {
    warnings.push('DKIM signing requires Rspamd (rspamdEnabled); DKIM config not emitted');
  }

  const lines = [
    '# /etc/postfix/main.cf - Managed by Axonwall Mail Gateway Plugin',
    `myhostname = ${myhostname}`,
    `mydomain = ${mydomain}`,
    `mynetworks = ${mynetworks || '127.0.0.0/8'}`,
    ...(relayDomains ? [`relay_domains = ${relayDomains}`] : []),
    'inet_interfaces = all',
    'smtpd_tls_security_level = may',
    ...(tlsCertPath && tlsKeyPath
      ? [`smtpd_tls_cert_file = ${tlsCertPath}`, `smtpd_tls_key_file = ${tlsKeyPath}`, 'smtpd_tls_auth_only = yes']
      : []),
    // Relay AUTH must never ride plaintext: a credentialed relayhost forces encrypt.
    `smtp_tls_security_level = ${config.outboundTlsSecurityLevel === 'encrypt' || saslPasswd ? 'encrypt' : 'may'}`,
    ...(relayhost ? [`relayhost = [${relayhost}]:${relayPort}`] : []),
    ...(saslPasswd
      ? [
          'smtp_sasl_auth_enable = yes',
          'smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd',
          'smtp_sasl_security_options = noanonymous',
        ]
      : []),
    ...(submissionActive
      ? [
          'smtpd_sasl_type = dovecot',
          'smtpd_sasl_path = private/auth',
          'smtpd_sasl_auth_enable = no',
          'smtpd_sender_login_maps = hash:/etc/postfix/sender_login_maps',
        ]
      : []),
    ...(config.rspamdEnabled ? ['smtpd_milters = inet:127.0.0.1:11332', 'non_smtpd_milters = inet:127.0.0.1:11332', 'milter_default_action = accept'] : []),
  ];

  const submissionOverrides = [
    '  -o syslog_name=postfix/submission',
    '  -o smtpd_tls_security_level=encrypt',
    '  -o smtpd_sasl_auth_enable=yes',
    '  -o smtpd_client_restrictions=permit_sasl_authenticated,reject',
    '  -o smtpd_sender_restrictions=reject_sender_login_mismatch',
    '  -o milter_macro_daemon_name=ORIGINATING',
  ];
  const masterLines = [
    '# /etc/postfix/master.cf - Managed by Axonwall Mail Gateway Plugin',
    '# service type  private unpriv  chroot  wakeup  maxproc command + args',
    `${serviceName(smtpPort, 'smtp', 25)}      inet  n       -       y       -       -       smtpd`,
    ...(submissionActive && config.submissionEnabled
      ? [
          `${serviceName(submissionPort, 'submission', 587)} inet n       -       y       -       -       smtpd`,
          ...submissionOverrides,
        ]
      : []),
    ...(submissionActive && config.smtpsEnabled
      ? [
          `${serviceName(smtpsPort, 'smtps', 465)}     inet  n       -       y       -       -       smtpd`,
          '  -o syslog_name=postfix/smtps',
          '  -o smtpd_tls_wrappermode=yes',
          '  -o smtpd_sasl_auth_enable=yes',
          '  -o smtpd_client_restrictions=permit_sasl_authenticated,reject',
          '  -o smtpd_sender_restrictions=reject_sender_login_mismatch',
          '  -o milter_macro_daemon_name=ORIGINATING',
        ]
      : []),
    ...MASTER_CF_SERVICES,
  ];

  let dovecotConf: string | null = null;
  let dovecotLdapConf: string | null = null;
  let senderLoginMaps: string | null = null;
  if (submissionActive && opts.binding) {
    dovecotConf = [
      '# /etc/dovecot/dovecot.conf - Managed by Axonwall Mail Gateway Plugin',
      '# Auth-only Dovecot: SASL for Postfix submission, no mailboxes, no IMAP/POP3 listeners.',
      'protocols = imap',
      'service imap-login {',
      '  inet_listener imap { port = 0 }',
      '  inet_listener imaps { port = 0 }',
      '}',
      ...(tlsCertPath && tlsKeyPath ? ['ssl = required', `ssl_cert = <${tlsCertPath}`, `ssl_key = <${tlsKeyPath}`] : ['ssl = no']),
      'auth_mechanisms = plain login',
      '# Plaintext AUTH is safe here only because Postfix enforces TLS before AUTH',
      '# (smtpd_tls_auth_only + submission smtpd_tls_security_level=encrypt) and the',
      '# auth socket is a unix socket inside the Postfix spool.',
      'disable_plaintext_auth = no',
      'passdb {',
      '  driver = ldap',
      '  args = /etc/dovecot/dovecot-ldap.conf.ext',
      '}',
      'userdb {',
      '  driver = static',
      '  args = uid=mail gid=mail home=/nonexistent',
      '}',
      'service auth {',
      '  unix_listener /var/spool/postfix/private/auth {',
      '    mode = 0660',
      '    user = postfix',
      '    group = postfix',
      '  }',
      '}',
      '',
    ].join('\n');
    dovecotLdapConf = [
      '# /etc/dovecot/dovecot-ldap.conf.ext - Managed by Axonwall Mail Gateway Plugin',
      '# auth_bind against the active directory provider (OpenLDAP or FreeIPA,',
      '# one mechanism both tiers; values come from the daemon binding file).',
      `uris = ${opts.binding.uri}`,
      `base = ${opts.binding.baseDn}`,
      'ldap_version = 3',
      'auth_bind = yes',
      `auth_bind_userdn = ${opts.binding.userDnTemplate}`,
      ...(opts.binding.caCertPath ? [`tls_ca_cert_file = ${opts.binding.caCertPath}`] : []),
      'deref = never',
      '',
    ].join('\n');

    const mapLines: string[] = ['# /etc/postfix/sender_login_maps - Managed by Axonwall Mail Gateway Plugin'];
    for (const entry of config.senderLogins ?? []) {
      const login = sanitizeScalar(String(entry.login ?? ''), '');
      if (!login || /\s/.test(login)) {
        warnings.push(`senderLogins entry with invalid login ${JSON.stringify(entry.login)} ignored`);
        continue;
      }
      for (const address of entry.addresses ?? []) {
        const addr = sanitizeScalar(String(address), '').toLowerCase();
        if (!/^[^@\s]+@[^@\s]+$/.test(addr)) {
          warnings.push(`senderLogins address ${JSON.stringify(address)} for ${login} is not an email address; ignored`);
          continue;
        }
        mapLines.push(`${addr} ${login}`);
      }
    }
    if (mapLines.length === 1) {
      warnings.push(
        'submission enabled with no senderLogins entries; reject_sender_login_mismatch will block all authenticated sending until sender logins are declared',
      );
    }
    senderLoginMaps = mapLines.join('\n') + '\n';
  }

  const rspamdDkimConf = dkimActive
    ? [
        '# /etc/rspamd/local.d/dkim_signing.conf - Managed by Axonwall Mail Gateway Plugin',
        'enabled = true;',
        'sign_authenticated = true;',
        'sign_local = true;',
        'use_domain = "header";',
        `selector = "${dkimSelector}";`,
        `path = "${opts.dkimKeyPath ?? '/var/lib/axonwall/mail-gateway/dkim/$domain.$selector.key'}";`,
        'allow_username_mismatch = false;',
        '',
      ].join('\n')
    : null;

  const listenPorts = [
    smtpPort,
    ...(submissionActive && config.submissionEnabled ? [submissionPort] : []),
    ...(submissionActive && config.smtpsEnabled ? [smtpsPort] : []),
  ];

  return {
    mainCf: lines.join('\n') + '\n',
    masterCf: masterLines.join('\n') + '\n',
    dovecotConf,
    dovecotLdapConf,
    rspamdDkimConf,
    senderLoginMaps,
    saslPasswd,
    rspamdEnabled: Boolean(config.rspamdEnabled),
    listenPorts,
    warnings,
  };
}

/** Record declaration shape spoken to the slice 1.3 collector. */
export type MailRecordDeclaration = DnsRecordDeclaration & { zone: string; owner: string };

/**
 * DNS records this plugin owns (slice 3.4), for the record-declaration
 * collector to render into whichever DNS backend is active. The DKIM
 * TXT is emitted only when the daemon supplies the public key --
 * never a placeholder key.
 */
export function compileMailRecordDeclarations(
  config?: MailGatewayCompilerConfig,
  opts: { dkimPublicKey?: string } = {},
): { declarations: MailRecordDeclaration[]; warnings: string[] } {
  const warnings: string[] = [];
  if (!config || !config.enabled) return { declarations: [], warnings };
  const myhostname = sanitizeHostname(config.myhostname, 'mail.axonwall.local');
  const mydomain = sanitizeHostname(config.mydomain, 'axonwall.local');
  const owner = 'mail-gateway';
  const declarations: MailRecordDeclaration[] = [
    { zone: mydomain, name: '@', type: 'MX', value: `10 ${myhostname}`, owner },
    { zone: mydomain, name: '@', type: 'TXT', value: sanitizeScalar(config.spfValue ?? 'v=spf1 mx -all', 'v=spf1 mx -all'), owner },
    {
      zone: mydomain,
      name: '_dmarc',
      type: 'TXT',
      value: `v=DMARC1; p=${config.dmarcPolicy ?? 'none'}`,
      owner,
    },
    { zone: mydomain, name: 'autoconfig', type: 'CNAME', value: myhostname, owner },
  ];
  if (config.submissionEnabled || config.smtpsEnabled) {
    declarations.push({
      zone: mydomain,
      name: '_submission._tcp',
      type: 'SRV',
      value: `0 1 ${validPort(config.submissionPort, 587)} ${myhostname}`,
      owner,
    });
  }
  if (config.dkimEnabled) {
    const selector = /^[a-z0-9-]+$/i.test(config.dkimSelector ?? '') ? (config.dkimSelector as string) : 'axonwall';
    const publicKey = (opts.dkimPublicKey ?? '').replace(/\s+/g, '');
    if (/^[A-Za-z0-9+/=]+$/.test(publicKey) && publicKey.length >= 100) {
      declarations.push({
        zone: mydomain,
        name: `${selector}._domainkey`,
        type: 'TXT',
        value: `v=DKIM1; k=rsa; p=${publicKey}`,
        owner,
      });
    } else {
      warnings.push('DKIM enabled but no valid DKIM public key was supplied by the daemon; DKIM TXT declaration not emitted');
    }
  }
  return { declarations, warnings };
}

/**
 * Directory binding from the active provider shape (slices 2.2/3.2):
 * submission auth_bind values come from the provider, never from
 * hardcoded DIT. Both shapes produce the same Dovecot mechanism.
 */
export function mailBindingFromShape(shape: DirectoryProviderShape): MailDirectoryBinding {
  return {
    uri: shape.uri,
    baseDn: shape.baseDn,
    userDnTemplate: shape.userDnTemplate,
    ...(shape.tlsCaFile ? { caCertPath: shape.tlsCaFile } : {}),
  };
}

export const MAIL_GATEWAY_MANAGED_CONFIG_PATH = '/etc/axonwall/managed/mail_gateway_config.json';

/**
 * Daemon managed config (slices 3.3/3.5): the secret-free desired
 * mail state the daemon mediates from -- DKIM key generation and
 * persistence, relay secret resolution by ref name, ACME TLS path
 * wiring, queue/record status. Secret VALUES never appear here:
 * relaySecretRef is a name, the DKIM key is daemon-generated.
 */
export interface MailGatewayManagedConfig {
  enabled: boolean;
  backend: string;
  myhostname: string;
  mydomain: string;
  smtpPort: number;
  submissionEnabled: boolean;
  submissionPort: number;
  smtpsEnabled: boolean;
  smtpsPort: number;
  rspamdEnabled: boolean;
  dkimEnabled: boolean;
  dkimSelector: string;
  relayhost: string;
  relayPort: number;
  relayUsername: string;
  relaySecretRef: string;
  tlsCertPath: string;
  tlsKeyPath: string;
  /** Record declarations this gateway owns (DKIM TXT pending daemon key). */
  recordDeclarations: MailRecordDeclaration[];
  warnings: string[];
}

export function mailGatewayManagedConfig(
  config: MailGatewayCompilerConfig,
  compiled: CompiledMailGateway,
): MailGatewayManagedConfig {
  const records = compileMailRecordDeclarations(config);
  return {
    enabled: Boolean(config.enabled),
    backend: config.backend ?? 'mail-gateway',
    myhostname: sanitizeHostname(config.myhostname, 'mail.axonwall.local'),
    mydomain: sanitizeHostname(config.mydomain, 'axonwall.local'),
    smtpPort: validPort(config.smtpPort, 25),
    submissionEnabled: Boolean(config.submissionEnabled),
    submissionPort: validPort(config.submissionPort, 587),
    smtpsEnabled: Boolean(config.smtpsEnabled),
    smtpsPort: validPort(config.smtpsPort, 465),
    rspamdEnabled: Boolean(config.rspamdEnabled),
    dkimEnabled: Boolean(config.dkimEnabled),
    dkimSelector: /^[a-z0-9-]+$/i.test(config.dkimSelector ?? '')
      ? (config.dkimSelector as string)
      : 'axonwall',
    relayhost: config.relayhost ? sanitizeHostname(config.relayhost, '') : '',
    relayPort: validPort(config.relayPort, 587),
    relayUsername: config.relayUsername ? sanitizeScalar(config.relayUsername, '') : '',
    relaySecretRef: config.relaySecretRef ? sanitizeScalar(config.relaySecretRef, '') : '',
    tlsCertPath: config.tlsCertPath ?? '',
    tlsKeyPath: config.tlsKeyPath ?? '',
    recordDeclarations: records.declarations,
    warnings: [...compiled.warnings, ...records.warnings],
  };
}
