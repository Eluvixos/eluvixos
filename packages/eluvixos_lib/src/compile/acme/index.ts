import type { AcmeConfig, AcmeAccount, DesiredState } from '../../schemas/index.js';

export interface CompiledAcme {
  renewScript: string;
  hookScripts: Record<string, string>; // service -> reload command
  deployHooks: { path: string; content: string }[];
}

export interface AcmeManagedAccount {
  name: string;
  email?: string;
  directoryUrl: string;
  eabKid?: string;
  eabHmacKey?: string;
  enabled: boolean;
}

export interface AcmeManagedCertificate {
  name: string;
  safeName: string;
  domain: string;
  altNames: string[];
  challengeType: 'http-01' | 'dns-01';
  dnsProvider?: string;
  dnsApiToken?: string;
  dnsZoneDomain?: string;
  accountName?: string;
  autoRenew: boolean;
  renewDaysBeforeExpiry: number;
  deployServices: string[];
}

export interface AcmeManagedImportedCert {
  name: string;
  safeName: string;
  certPem: string;
  keyPem?: string;
  caPem?: string;
  expiresAt?: string;
}

export interface AcmeManagedConfig {
  enabled: boolean;
  acmeEnabled: boolean;
  http01ListenPort: number;
  accounts: AcmeManagedAccount[];
  certificates: AcmeManagedCertificate[];
  importedCertificates: AcmeManagedImportedCert[];
  requiredCertNames: Array<{ name: string; safeName: string }>;
}

const DOMAIN_REGEX = /^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

const SAFE_ACME_URL_RE = /^https:\/\/[^\s'"`\\$;|&<>\r\n\x00]+$/;

function shSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function acmeDirectoryUrl(acc?: AcmeAccount): string {
  const raw = acc?.caDirectoryUrl?.trim() || 'https://acme-v02.api.letsencrypt.org/directory';
  if (!SAFE_ACME_URL_RE.test(raw)) {
    throw new Error(`Invalid ACME directory URL: ${raw}`);
  }
  return raw;
}

function safeAcmeName(name: string): string {
  return name.replace(/[^a-zA-Z0-9_-]/g, '_');
}

/**
 * Compiles AcmeConfig and active HAProxy SSL cert references into the daemon-managed
 * /etc/eluvixos/managed/acme_config.json payload consumed by axonwalld's native ACME manager.
 */
export function compileAcmeManagedConfig(
  state: Pick<DesiredState, 'acme' | 'haproxy' | 'mailGateway'>,
  extraSslCertNames: string[] = [],
): AcmeManagedConfig {
  const acme = state.acme;
  const accounts = (acme?.accounts ?? []).map((acc) => ({
    name: acc.name,
    ...(acc.email?.trim() ? { email: acc.email.trim() } : {}),
    directoryUrl: acmeDirectoryUrl(acc),
    ...(acc.eabKid?.trim() ? { eabKid: acc.eabKid.trim() } : {}),
    ...(acc.eabHmacKey?.trim() ? { eabHmacKey: acc.eabHmacKey.trim() } : {}),
    enabled: acc.enabled !== false,
  }));

  const certificates: AcmeManagedCertificate[] = (acme?.certificates ?? []).map((cert) => ({
    name: cert.name,
    safeName: safeAcmeName(cert.name),
    domain: cert.domain,
    altNames: cert.altNames ?? [],
    challengeType: cert.challengeType ?? 'http-01',
    ...(cert.dnsProvider ? { dnsProvider: cert.dnsProvider } : {}),
    ...(cert.dnsApiToken?.trim() ? { dnsApiToken: cert.dnsApiToken.trim() } : {}),
    ...(cert.dnsZoneDomain?.trim() ? { dnsZoneDomain: cert.dnsZoneDomain.trim() } : {}),
    ...(cert.accountName ? { accountName: cert.accountName } : {}),
    autoRenew: cert.autoRenew !== false,
    renewDaysBeforeExpiry: cert.renewDaysBeforeExpiry ?? 30,
    deployServices: cert.deployServices ?? ['webgui'],
  }));

  // Mail submission TLS (slice 3.3): when the gateway wants
  // submission/SMTPS and no operator TLS paths are set, the mail
  // hostname needs an ACME certificate. Only when ACME itself is
  // enabled -- a bootstrap self-signed cert would make submission
  // TLS present but untrusted, which must stay a loud status, not
  // a silent substitute. The daemon splits the combined PEM into
  // the managed postfix paths (engine/mail_gateway.go).
  const mail = state.mailGateway;
  if (
    acme?.enabled &&
    mail?.enabled &&
    (mail.submissionEnabled || mail.smtpsEnabled) &&
    !mail.tlsCertPath &&
    !mail.tlsKeyPath &&
    mail.myhostname &&
    DOMAIN_REGEX.test(mail.myhostname) &&
    !certificates.some((c) => c.domain === mail.myhostname)
  ) {
    certificates.push({
      name: mail.myhostname,
      safeName: safeAcmeName(mail.myhostname),
      domain: mail.myhostname,
      altNames: [],
      challengeType: 'http-01',
      autoRenew: true,
      renewDaysBeforeExpiry: 30,
      deployServices: ['postfix', 'dovecot'],
    });
  }

  const importedCertificates: AcmeManagedImportedCert[] = (acme?.importedCertificates ?? []).map((ic) => ({
    name: ic.name,
    safeName: safeAcmeName(ic.name),
    certPem: ic.certPem,
    ...(ic.keyPem ? { keyPem: ic.keyPem } : {}),
    ...(ic.caPem ? { caPem: ic.caPem } : {}),
    ...(ic.expiresAt ? { expiresAt: ic.expiresAt } : {}),
  }));

  const requiredMap = new Map<string, { name: string; safeName: string }>();
  const addReq = (raw?: string) => {
    if (!raw || !raw.trim()) return;
    const name = raw.trim();
    const safeName = safeAcmeName(name);
    if (!safeName || requiredMap.has(safeName)) return;
    requiredMap.set(safeName, { name, safeName });
  };

  for (const cert of certificates) {
    if ((cert.deployServices ?? []).includes('haproxy')) {
      addReq(cert.name);
    }
  }
  if (state.haproxy?.enabled) {
    for (const fe of state.haproxy.frontends ?? []) {
      if (!fe.ssl) continue;
      addReq(fe.certName);
      for (const cn of fe.certNames ?? []) {
        addReq(cn);
      }
    }
  }
  for (const extra of extraSslCertNames) {
    addReq(extra);
  }

  const acmeEnabled = Boolean(acme?.enabled);
  const enabled = acmeEnabled || importedCertificates.length > 0 || requiredMap.size > 0;

  return {
    enabled,
    acmeEnabled,
    http01ListenPort: acme?.http01ListenPort ?? 43580,
    accounts,
    certificates,
    importedCertificates,
    requiredCertNames: Array.from(requiredMap.values()),
  };
}

/**
 * Compiles AcmeConfig into automated certificate issuance and post-renewal deployment scripts.
 * Supports HTTP-01 and DNS-01 challenges, and automatic service reload hooks.
 */
export function compileAcme(config?: AcmeConfig): CompiledAcme {
  if (!config || !config.enabled || !config.certificates || config.certificates.length === 0) {
    return {
      renewScript: '#!/bin/bash\n# ACME automated certificates disabled\nexit 0\n',
      hookScripts: {},
      deployHooks: [],
    };
  }

  const lines: string[] = [
    '#!/bin/bash',
    '# Axonwall Automated ACME Certificate Renewal Script',
    'set -e',
    '',
    'mkdir -p /var/www/acme-challenge/.well-known/acme-challenge',
    'mkdir -p /var/lib/eluvixos/certs',
    '',
  ];

  const hookScripts: Record<string, string> = {
    webgui: 'systemctl reload-or-restart axonwall || true',
    openvpn: 'systemctl reload-or-restart openvpn-server@*.service || true',
    ipsec: 'swanctl --load-creds && swanctl --load-conns || true',
    haproxy: 'systemctl reload haproxy || true',
  };

  const accounts = config.accounts || [];
  const defaultAccount = accounts.find((acc) => acc.enabled !== false && acc.email && acc.email.trim())
    || accounts.find((acc) => acc.enabled !== false);

  const deployHooks: { path: string; content: string }[] = [];

  for (const cert of config.certificates) {
    const safeName = safeAcmeName(cert.name);
    const safeDns = (cert.dnsProvider || 'cloudflare').replace(/[^a-zA-Z0-9_-]/g, '_');

    const certAccount = (cert.accountName
      ? accounts.find((acc) => acc.enabled !== false && acc.name === cert.accountName)
      : undefined) || defaultAccount;
    const rawEmail = certAccount?.email?.trim() || '';
    const safeEmail = /^[a-zA-Z0-9.!#$%&*+/=?^_`{|}~@-]+$/.test(rawEmail) ? rawEmail : '';
    const emailFlag = safeEmail ? `--email ${shSingleQuote(safeEmail)}` : '--register-unsafely-without-email';
    const dirUrl = acmeDirectoryUrl(certAccount);
    const serverFlag = dirUrl ? `--server ${shSingleQuote(dirUrl)}` : '';

    if (!DOMAIN_REGEX.test(cert.domain)) {
      throw new Error(`Invalid domain name in certificate config: ${cert.domain}`);
    }

    const domainArgs = [cert.domain];
    for (const alt of cert.altNames || []) {
      if (!DOMAIN_REGEX.test(alt)) {
        throw new Error(`Invalid altName in certificate config: ${alt}`);
      }
      domainArgs.push(alt);
    }

    lines.push(`### Certificate: ${cert.domain} ###`);
    const allDomains = domainArgs.map((d) => `-d '${d}'`).join(' ');

    if (cert.challengeType === 'http-01') {
      lines.push(
        `# HTTP-01 Webroot challenge`,
        `certbot certonly --webroot -w /var/www/acme-challenge \\`,
        `  ${allDomains} \\`,
        `  --non-interactive --agree-tos ${serverFlag} ${emailFlag} \\`,
        `  --deploy-hook "/var/lib/eluvixos/certs/deploy-${safeName}.sh" || true`
      );
    } else {
      lines.push(
        `# DNS-01 API challenge via ${safeDns}`,
        `certbot certonly --dns-${safeDns} \\`,
        `  ${allDomains} \\`,
        `  --non-interactive --agree-tos ${serverFlag} ${emailFlag} \\`,
        `  --deploy-hook "/var/lib/eluvixos/certs/deploy-${safeName}.sh" || true`
      );
    }

    // Deploy hook commands for this certificate
    const reloadCommands = (cert.deployServices || []).flatMap((svc) =>
      Object.prototype.hasOwnProperty.call(hookScripts, svc) ? [hookScripts[svc]] : [],
    );
    deployHooks.push({
      path: `/var/lib/eluvixos/certs/deploy-${safeName}.sh`,
      content: [
        '#!/bin/bash',
        `# Auto-generated deploy hook for ${safeName}`,
        'set -e',
        ...reloadCommands,
        '',
      ].join('\n'),
    });
    lines.push('');
  }

  return {
    renewScript: lines.join('\n') + '\n',
    hookScripts,
    deployHooks,
  };
}
