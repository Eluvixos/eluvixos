/**
 * mail-gateway monorepo integration (capability program Phase 3,
 * slices 3.2-3.5).
 *
 * The canonical Postfix/Rspamd/Dovecot-auth compiler lives in
 * axonwall/plugins (plugins/mail-gateway/compile) and is consumed
 * through the `compile/mail-gateway/` submodule symlink (Batch 1
 * pattern). This module is the monorepo-side layer the plugin
 * compiler deliberately does not carry: the provider-shape directory
 * binding and the secret-free daemon managed config
 * (engine/mail_gateway.go mediates DKIM key custody, the relay
 * secret by ref name, and ACME TLS paths from it).
 *
 * The compiler input here is `Partial<MailGatewayConfig>`: the
 * DesiredState schema carries the extended Phase 3 fields with
 * defaults, and existing documents/test literals compile unchanged.
 */
import type { MailGatewayConfig } from '../schemas/index.js';
import type { DirectoryProviderShape } from '../ldap/shape.js';
import {
  compileMailGateway as compileMailGatewayPlugin,
  compileMailRecordDeclarations as compileMailRecordDeclarationsPlugin,
  type CompiledMailGateway,
  type MailDirectoryBinding,
  type MailGatewayCompileOptions,
} from './mail-gateway/index.js';
import type { DnsRecordDeclaration } from './records/index.js';

export type { CompiledMailGateway, MailDirectoryBinding, MailGatewayCompileOptions };

export type MailGatewayCompilerConfig = Partial<MailGatewayConfig>;

/** Record declaration shape spoken to the slice 1.3 collector. */
export type MailRecordDeclaration = DnsRecordDeclaration & { zone: string; owner: string };

export function compileMailGateway(
  config?: MailGatewayCompilerConfig,
  opts: MailGatewayCompileOptions = {},
): CompiledMailGateway | null {
  return compileMailGatewayPlugin(
    config as Parameters<typeof compileMailGatewayPlugin>[0],
    opts,
  );
}

/**
 * DNS records this plugin owns (slice 3.4), for the record-declaration
 * collector to render into whichever DNS backend is active. The DKIM
 * TXT declaration is emitted only when the public key is supplied --
 * never a placeholder key. The console compile never has the key
 * (daemon-generated), so on the host-BIND backend the daemon
 * mediates the selector TXT into the dns-authority static zone's
 * mediated-records block at apply time (engine/dns_authority.go);
 * this declaration path serves backends that receive the key.
 */
export function compileMailRecordDeclarations(
  config?: MailGatewayCompilerConfig,
  opts: { dkimPublicKey?: string } = {},
): { declarations: MailRecordDeclaration[]; warnings: string[] } {
  const out = compileMailRecordDeclarationsPlugin(
    config as Parameters<typeof compileMailRecordDeclarationsPlugin>[0],
    opts,
  );
  return {
    declarations: out.declarations as MailRecordDeclaration[],
    // Normalize the plugin compiler's DKIM warning to the daemon-
    // mediation wording so operators are not told the TXT is lost
    // (identity mapping at the current pin; kept so an older or
    // reworded compiler warning cannot regress the message).
    warnings: out.warnings.map((w) =>
      w.includes('DKIM TXT declaration not emitted')
        ? 'DKIM enabled but no valid DKIM public key was supplied at compile time; DKIM TXT declaration not emitted (daemon mediates it into the dns-authority zone at apply time)'
        : w,
    ),
  };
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
  /** Record declarations this gateway owns (DKIM TXT mediated daemon-side). */
  recordDeclarations: MailRecordDeclaration[];
  warnings: string[];
}

function sanitizeScalar(val: string, fallback: string): string {
  const cleaned = val.replace(/[\r\n\x00#;]/g, '').trim();
  return cleaned || fallback;
}

function sanitizeHostname(val: string | undefined, fallback: string): string {
  const cleaned = sanitizeScalar(String(val ?? ''), '');
  return /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(cleaned) ? cleaned.toLowerCase() : fallback;
}

function validPort(port: number | undefined, fallback: number): number {
  return Number.isInteger(port) && (port as number) >= 1 && (port as number) <= 65535
    ? (port as number)
    : fallback;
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
