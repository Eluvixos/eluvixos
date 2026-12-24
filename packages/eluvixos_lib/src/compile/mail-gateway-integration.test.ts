import { describe, expect, it } from 'vitest';
import { MailGatewayConfigSchema } from '../schemas/index.js';
import { freeIpaShape, openLdapShape } from '../ldap/index.js';
import { compileDnsAuthority } from './dns-authority-integration.js';
import { DnsAuthorityConfigSchema } from '../schemas/index.js';
import {
  compileMailGateway,
  compileMailRecordDeclarations,
  mailBindingFromShape,
  mailGatewayManagedConfig,
} from './mail-gateway-integration.js';

// Capability program Phase 3 (slices 3.1-3.4), monorepo integration
// of the axonwall/plugins mail-gateway contract: master.cf +
// smtpPort regression, submission auth_bind both provider shapes,
// sender-spoof negative control, DKIM/relay, record declarations
// rendered into a BIND zone.

function config(overrides: Record<string, unknown> = {}) {
  return MailGatewayConfigSchema.parse({
    enabled: true,
    myhostname: 'mail.example.org',
    mydomain: 'example.org',
    rspamdEnabled: true,
    ...overrides,
  });
}

const OPENLDAP_BINDING = mailBindingFromShape(openLdapShape('dc=example,dc=org'));
const FREEIPA_BINDING = mailBindingFromShape(
  freeIpaShape('dc=example,dc=org', { uri: 'ldaps://ipa.example.org:636', tlsCaFile: '/etc/ipa/ca.crt' }),
);

describe('compileMailGateway master.cf (3.1)', () => {
  it('smtpPort drives the Postfix listener, not only nft (latent-bug regression)', () => {
    const compiled = compileMailGateway(config({ smtpPort: 2525 }))!;
    expect(compiled.masterCf).toContain('2525      inet  n       -       y       -       -       smtpd');
    expect(compiled.masterCf).not.toMatch(/^smtp\s+inet/m);
    expect(compiled.listenPorts).toEqual([2525]);
  });

  it('default smtp listener keeps the smtp service name', () => {
    const compiled = compileMailGateway(config())!;
    expect(compiled.masterCf).toContain('smtp      inet  n       -       y       -       -       smtpd');
    expect(compiled.mainCf).toContain('smtpd_milters = inet:127.0.0.1:11332');
  });
});

describe('submission SASL auth_bind (3.2)', () => {
  const submission = {
    submissionEnabled: true,
    smtpsEnabled: true,
    tlsCertPath: '/etc/eluvixos/mail-gateway/tls.crt',
    tlsKeyPath: '/etc/eluvixos/mail-gateway/tls.key',
    senderLogins: [{ login: 'alice', addresses: ['alice@example.org'] }],
  };

  it('OpenLDAP shape golden: auth_bind, TLS required, no mailboxes', () => {
    const compiled = compileMailGateway(config(submission), { binding: OPENLDAP_BINDING })!;
    expect(compiled.masterCf).toContain('submission inet');
    expect(compiled.masterCf).toContain('-o smtpd_tls_security_level=encrypt');
    expect(compiled.masterCf).toContain('-o smtpd_sender_restrictions=reject_sender_login_mismatch');
    expect(compiled.masterCf).toContain('smtps     inet');
    expect(compiled.masterCf).toContain('-o smtpd_tls_wrappermode=yes');
    expect(compiled.dovecotLdapConf).toContain('auth_bind = yes');
    expect(compiled.dovecotLdapConf).toContain('auth_bind_userdn = uid=%u,ou=users,dc=example,dc=org');
    expect(compiled.dovecotConf).toContain('inet_listener imap { port = 0 }');
    expect(compiled.dovecotConf).toContain('ssl = required');
    expect(compiled.listenPorts).toEqual([25, 587, 465]);
  });

  it('FreeIPA shape golden: same mechanism, enterprise DIT', () => {
    const compiled = compileMailGateway(config(submission), { binding: FREEIPA_BINDING })!;
    expect(compiled.dovecotLdapConf).toContain('uris = ldaps://ipa.example.org:636');
    expect(compiled.dovecotLdapConf).toContain(
      'auth_bind_userdn = uid=%u,cn=users,cn=accounts,dc=example,dc=org',
    );
    expect(compiled.dovecotLdapConf).toContain('tls_ca_cert_file = /etc/ipa/ca.crt');
    expect(compiled.dovecotLdapConf).not.toContain('ou=users');
  });

  it('negative control: no binding = no submission listener (fail-closed)', () => {
    const compiled = compileMailGateway(config(submission))!;
    expect(compiled.masterCf).not.toContain('submission inet');
    expect(compiled.dovecotConf).toBeNull();
    expect(compiled.warnings.join(' ')).toContain('fail-closed');
    expect(compiled.listenPorts).toEqual([25]);
  });

  it('sender-spoof negative control: map fences login to own addresses only', () => {
    const compiled = compileMailGateway(config(submission), { binding: OPENLDAP_BINDING })!;
    expect(compiled.senderLoginMaps).toContain('alice@example.org alice');
    // A spoofed sender (bob@) has no map entry, so
    // reject_sender_login_mismatch rejects it for alice's login.
    expect(compiled.senderLoginMaps).not.toContain('bob@example.org');
    expect(compiled.mainCf).toContain('smtpd_sender_login_maps = hash:/etc/postfix/sender_login_maps');
  });

  it('negative control: empty senderLogins blocks authenticated sending with a warning', () => {
    const compiled = compileMailGateway(
      config({ ...submission, senderLogins: [] }),
      { binding: OPENLDAP_BINDING },
    )!;
    expect(compiled.warnings.join(' ')).toContain('block all authenticated sending');
  });
});

describe('DKIM + relayhost (3.3)', () => {
  it('DKIM signing config with selector; rotation is by selector', () => {
    const compiled = compileMailGateway(config({ dkimEnabled: true, dkimSelector: 'mail2026' }))!;
    expect(compiled.rspamdDkimConf).toContain('selector = "mail2026";');
    expect(compiled.rspamdDkimConf).toContain('sign_authenticated = true;');
    expect(compiled.rspamdDkimConf).toContain('allow_username_mismatch = false;');
  });

  it('negative control: DKIM without Rspamd emits no signing config', () => {
    const compiled = compileMailGateway(config({ dkimEnabled: true, rspamdEnabled: false }))!;
    expect(compiled.rspamdDkimConf).toBeNull();
    expect(compiled.warnings.join(' ')).toContain('requires Rspamd');
  });

  it('credentialed relay forces outbound TLS encrypt and renders sasl_passwd', () => {
    const compiled = compileMailGateway(
      config({
        relayhost: 'smtp.provider.example',
        relayUsername: 'relay-user',
        relaySecretRef: 'provider-relay',
        outboundTlsSecurityLevel: 'may',
      }),
      { relaySecret: 'daemon-persisted-value' },
    )!;
    expect(compiled.mainCf).toContain('relayhost = [smtp.provider.example]:587');
    expect(compiled.mainCf).toContain('smtp_tls_security_level = encrypt');
    expect(compiled.saslPasswd).toBe('[smtp.provider.example]:587 relay-user:daemon-persisted-value\n');
  });

  it('negative control: relay auth without daemon secret warns, no sasl_passwd', () => {
    const compiled = compileMailGateway(
      config({ relayhost: 'smtp.provider.example', relayUsername: 'relay-user', relaySecretRef: 'provider-relay' }),
    )!;
    expect(compiled.saslPasswd).toBeNull();
    expect(compiled.warnings.join(' ')).toContain('no daemon-persisted secret');
  });

  it('managed config carries refs and declarations, never secret values', () => {
    const cfg = config({ dkimEnabled: true, relayhost: 'smtp.provider.example', relaySecretRef: 'provider-relay' });
    const managed = mailGatewayManagedConfig(cfg, compileMailGateway(cfg)!);
    expect(managed.relaySecretRef).toBe('provider-relay');
    expect(JSON.stringify(managed)).not.toContain('daemon-persisted-value');
    expect(managed.recordDeclarations.map((d) => d.type)).toContain('MX');
  });
});

describe('mail record declarations (3.4)', () => {
  it('MX/SPF/DMARC/autoconfig/submission SRV; DKIM TXT only with a real key', () => {
    const { declarations, warnings } = compileMailRecordDeclarations(
      config({ submissionEnabled: true, dkimEnabled: true, dmarcPolicy: 'reject' }),
    );
    const byName = new Map(declarations.map((d) => [`${d.name} ${d.type}`, d.value]));
    expect(byName.get('@ MX')).toBe('10 mail.example.org');
    expect(byName.get('@ TXT')).toBe('v=spf1 mx -all');
    expect(byName.get('_dmarc TXT')).toBe('v=DMARC1; p=reject');
    expect(byName.get('autoconfig CNAME')).toBe('mail.example.org');
    expect(byName.get('_submission._tcp SRV')).toBe('0 1 587 mail.example.org');
    expect(declarations.some((d) => d.name.endsWith('_domainkey'))).toBe(false);
    expect(warnings.join(' ')).toContain('DKIM TXT declaration not emitted');

    const key = 'A'.repeat(392);
    const withKey = compileMailRecordDeclarations(config({ dkimEnabled: true }), { dkimPublicKey: key });
    expect(withKey.declarations.some((d) => d.value === `v=DKIM1; k=rsa; p=${key}`)).toBe(true);
  });

  it('declarations render into the BIND zone golden via the collector', () => {
    const { declarations } = compileMailRecordDeclarations(
      config({ myhostname: 'mail.home.arpa', mydomain: 'home.arpa', submissionEnabled: true }),
    );
    const dns = compileDnsAuthority(
      DnsAuthorityConfigSchema.parse({
        enabled: true,
        zones: [{ name: 'home.arpa', records: [] }],
      }),
      { serial: 7, declarations },
    )!;
    const zone = dns.staticZoneFiles[0]!.content;
    expect(zone).toContain('@ 3600 IN MX 10 mail.home.arpa.');
    expect(zone).toContain('_dmarc 3600 IN TXT "v=DMARC1; p=none"');
    expect(zone).toContain('autoconfig 3600 IN CNAME mail.home.arpa.');
    expect(zone).toContain('_submission._tcp 3600 IN SRV 0 1 587 mail.home.arpa.');
  });

  it('negative control: DKIM disabled declares no selector TXT and warns about nothing', () => {
    const { declarations, warnings } = compileMailRecordDeclarations(
      config({ dkimEnabled: false }),
      { dkimPublicKey: 'A'.repeat(392) },
    );
    expect(declarations.some((d) => d.name.endsWith('_domainkey'))).toBe(false);
    expect(warnings.join(' ')).not.toContain('DKIM');
  });

  it('selector rotation re-renders the DKIM declaration name', () => {
    const key = 'B'.repeat(392);
    const a = compileMailRecordDeclarations(config({ dkimEnabled: true, dkimSelector: 'axonwall' }), {
      dkimPublicKey: key,
    }).declarations;
    const b = compileMailRecordDeclarations(config({ dkimEnabled: true, dkimSelector: 'mail2027' }), {
      dkimPublicKey: key,
    }).declarations;
    expect(a.some((d) => d.name === 'axonwall._domainkey')).toBe(true);
    expect(b.some((d) => d.name === 'mail2027._domainkey')).toBe(true);
  });
});
