import type { OpenVpnConfig, OpenVpnServer } from '../../schemas/index.js';
import { isValidCIDR, isValidIPv4 } from '../../util/index.js';

export interface CompiledOpenVpnServer {
  name: string;
  devName: string;
  serverConf: string;
  ccdFiles: Record<string, string>; // filename -> content
  pkiFiles: Record<string, string>; // filename -> PEM/key content under /var/lib/axonwall/openvpn/<name>/
}

export interface CompiledOpenVpn {
  servers: CompiledOpenVpnServer[];
}

/**
 * Compiles OpenVpnConfig into OpenVPN 2.6 configuration files with Linux Kernel Data Channel Offload (DCO).
 * Also outputs Client-Specific Override (CSO) configuration files.
 */
export function compileOpenVpn(config?: OpenVpnConfig): CompiledOpenVpn {
  if (!config || !config.enabled || !config.servers || config.servers.length === 0) {
    return { servers: [] };
  }

  const servers: CompiledOpenVpnServer[] = [];
  const usedDevNames = new Set<string>();
  const usedSafeNames = new Set<string>();
  let enabledIdx = 0;

  for (const server of config.servers) {
    if (!server.enabled) continue;
    // Hunt #2 S5-16/S5-7: duplicate sanitized names overwrite each
    // other's config/PKI/CCD directories. Fail loudly.
    const safeName = server.name.replace(/[^a-zA-Z0-9_-]/g, '_');
    if (usedSafeNames.has(safeName)) {
      throw new Error(`Duplicate OpenVPN server name after sanitization: '${server.name}'`);
    }
    usedSafeNames.add(safeName);
    servers.push(compileSingleServer(server, enabledIdx, usedDevNames));
    enabledIdx++;
  }

  return { servers };
}

function sanitizeSingleToken(val: string | undefined, fallback: string): string {
  const cleaned = (val ?? '').replace(/[^a-zA-Z0-9_.:-]/g, '');
  return cleaned || fallback;
}

function resolveUniqueDevName(rawDevName: string | undefined, usedDevNames: Set<string>): string {
  let candidate = (rawDevName || 'ovpn-dco0').replace(/[^a-zA-Z0-9_-]/g, '') || 'ovpn-dco0';
  if (usedDevNames.has(candidate)) {
    if (rawDevName && rawDevName !== 'ovpn-dco0') {
      throw new Error(`Duplicate OpenVPN devName '${rawDevName}'`);
    }
    let idx = 1;
    while (usedDevNames.has(`ovpn-dco${idx}`)) idx++;
    candidate = `ovpn-dco${idx}`;
  }
  usedDevNames.add(candidate);
  return candidate;
}

function parseIpv4Cidr(value: string, label: string): { ip: string; prefix: number } {
  const trimmed = value.trim();
  if (!isValidCIDR(trimmed) || trimmed.includes(':')) {
    throw new Error(`Invalid ${label} '${value}' (expected an IPv4 CIDR)`);
  }
  const [ip, prefixStr] = trimmed.split('/');
  return { ip: ip!, prefix: Number.parseInt(prefixStr!, 10) };
}

function compileSingleServer(
  server: OpenVpnServer,
  serverIdx: number,
  usedDevNames: Set<string>,
): CompiledOpenVpnServer {
  const safeName = server.name.replace(/[^a-zA-Z0-9_-]/g, '_');
  const safeCommentName = server.name.replace(/[\r\n]+/g, ' ').trim();
  const safeDevName = resolveUniqueDevName(server.devName, usedDevNames);
  // Hunt #2 S5-16: validate, don't token-mangle. A server without
  // ca/cert/key used to compile into a config OpenVPN refuses (or
  // worse, an unauthenticated one); refuse here with a clear error.
  if (!server.caCert?.trim() || !server.serverCert?.trim() || !server.serverKey?.trim()) {
    throw new Error(
      `OpenVPN server '${server.name}' is missing caCert/serverCert/serverKey; refusing to compile an unauthenticated server`,
    );
  }
  if (!Number.isInteger(server.port) || server.port < 1 || server.port > 65535) {
    throw new Error(`Invalid OpenVPN port '${server.port}' for server '${server.name}'`);
  }
  const { ip: networkIp, prefix } = parseIpv4Cidr(server.tunnelNetwork, 'OpenVPN tunnelNetwork');
  const netmask = cidrToNetmask(prefix);
  const safeCipher = sanitizeSingleToken(server.cipher, 'AES-256-GCM');
  if (!/^[A-Z0-9]+(-[A-Z0-9]+)*$/.test(safeCipher.toUpperCase())) {
    throw new Error(`Invalid OpenVPN cipher '${server.cipher}'`);
  }
  const safeAuth = sanitizeSingleToken(server.authDigest, 'SHA256');
  if (!/^(SHA1|SHA224|SHA256|SHA384|SHA512)$/.test(safeAuth.toUpperCase())) {
    throw new Error(`Invalid OpenVPN authDigest '${server.authDigest}'`);
  }
  const safeDevType = server.deviceType === 'tap' ? 'tap' : 'tun';
  const isCbcCipher = safeCipher.toUpperCase().includes('CBC');
  const effectiveDco = server.dcoEnabled !== false && safeDevType === 'tun' && !isCbcCipher;

  const lines: string[] = [
    `# Axonwall OpenVPN 2.6 Server: ${safeCommentName}`,
    `# Mode: ${effectiveDco ? 'Linux Kernel DCO (Data Channel Offload)' : 'Standard tun/tap'}`,
    `proto ${server.protocol === 'tcp' ? 'tcp-server' : 'udp'}`,
    `port ${server.port}`,
    `dev ${safeDevName}`,
    `dev-type ${safeDevType}`,
    'topology subnet',
    `server ${networkIp} ${netmask}`,
    `data-ciphers ${isCbcCipher ? `${safeCipher}:AES-256-GCM:CHACHA20-POLY1305` : `${safeCipher}:CHACHA20-POLY1305`}`,
    ...(isCbcCipher ? [`data-ciphers-fallback ${safeCipher}`] : []),
    `auth ${safeAuth}`,
    'keepalive 10 120',
    'persist-key',
    'persist-tun',
    `client-config-dir /etc/openvpn/ccd/${safeName}`,
  ];

  if (effectiveDco) {
    lines.push('# Kernel DCO optimization enabled (ovpn-dco)');
  } else {
    lines.push('disable-dco');
  }

  if (server.clientToClient) {
    lines.push('client-to-client');
  }

  if (server.duplicateCn) {
    lines.push('duplicate-cn');
  }

  if (server.localNetwork) {
    const { ip: localIp, prefix: localPrefix } = parseIpv4Cidr(server.localNetwork, 'OpenVPN localNetwork');
    lines.push(`push "route ${localIp} ${cidrToNetmask(localPrefix)}"`);
  }

  if (server.caCert) {
    lines.push(`ca /var/lib/axonwall/openvpn/${safeName}/ca.crt`);
  }
  if (server.serverCert) {
    lines.push(`cert /var/lib/axonwall/openvpn/${safeName}/server.crt`);
  }
  if (server.serverKey) {
    lines.push(`key /var/lib/axonwall/openvpn/${safeName}/server.key`);
  }
  if (server.dhParams) {
    lines.push(`dh /var/lib/axonwall/openvpn/${safeName}/dh.pem`);
  } else {
    lines.push('dh none');
  }
  if (server.tlsCryptKey) {
    lines.push(`tls-crypt /var/lib/axonwall/openvpn/${safeName}/tls-crypt.key`);
  } else if (server.tlsAuthKey) {
    const dirSuffix = server.tlsAuthDirection === '0' || server.tlsAuthDirection === '1' ? ` ${server.tlsAuthDirection}` : '';
    lines.push(`tls-auth /var/lib/axonwall/openvpn/${safeName}/tls-auth.key${dirSuffix}`);
  }

  const statusPath = serverIdx === 0
    ? '/var/log/axonwall/openvpn-status.log'
    : `/var/log/axonwall/openvpn-${safeName}-status.log`;
  lines.push('verb 3');
  lines.push(`status ${statusPath} 10`);

  // Client-Specific Overrides (CSO)
  const ccdFiles: Record<string, string> = {};
  if (server.cso && server.cso.length > 0) {
    for (const cso of server.cso) {
      const safeCn = cso.commonName.replace(/[^a-zA-Z0-9_.-]/g, '_');
      if (!safeCn || safeCn.includes('..') || safeCn.startsWith('.')) {
        continue;
      }
      if (ccdFiles[safeCn] !== undefined) {
        throw new Error(`Duplicate OpenVPN CSO common name after sanitization: '${cso.commonName}'`);
      }
      const csoLines: string[] = [`# Client Specific Override for ${safeCn}`];
      if (cso.assignedIp) {
        if (!isValidIPv4(cso.assignedIp.trim())) {
          throw new Error(`Invalid OpenVPN CSO assignedIp '${cso.assignedIp}' for '${cso.commonName}'`);
        }
        csoLines.push(`ifconfig-push ${cso.assignedIp.trim()} ${netmask}`);
      }
      for (const route of cso.pushRoutes) {
        const { ip: rIp, prefix: rPrefix } = parseIpv4Cidr(route, 'OpenVPN CSO pushRoute');
        csoLines.push(`push "route ${rIp} ${cidrToNetmask(rPrefix)}"`);
      }
      ccdFiles[safeCn] = csoLines.join('\n') + '\n';
    }
  }

  const pkiFiles: Record<string, string> = {};
  if (server.caCert?.trim()) pkiFiles['ca.crt'] = server.caCert.trim() + '\n';
  if (server.serverCert?.trim()) pkiFiles['server.crt'] = server.serverCert.trim() + '\n';
  if (server.serverKey?.trim()) pkiFiles['server.key'] = server.serverKey.trim() + '\n';
  if (server.dhParams?.trim()) pkiFiles['dh.pem'] = server.dhParams.trim() + '\n';
  if (server.tlsCryptKey?.trim()) pkiFiles['tls-crypt.key'] = server.tlsCryptKey.trim() + '\n';
  if (server.tlsAuthKey?.trim()) pkiFiles['tls-auth.key'] = server.tlsAuthKey.trim() + '\n';

  return {
    name: safeName,
    devName: safeDevName,
    serverConf: lines.join('\n') + '\n',
    ccdFiles,
    pkiFiles,
  };
}

/**
 * Generates client .ovpn configuration file for road warrior export.
 */
export function generateClientOvpnProfile(params: {
  serverHost: string;
  serverPort: number;
  protocol?: 'udp' | 'tcp';
  cipher?: string;
  caCert?: string;
  clientCert?: string;
  clientKey?: string;
}): string {
  const proto = params.protocol === 'tcp' ? 'tcp' : 'udp';
  const cipher = sanitizeSingleToken(params.cipher, 'AES-256-GCM');
  const safeHost = sanitizeSingleToken(params.serverHost, '127.0.0.1');
  const safePort = Number.isFinite(params.serverPort)
    ? Math.max(1, Math.min(65535, Math.trunc(params.serverPort)))
    : 1194;

  const lines: string[] = [
    'client',
    `dev tun`,
    `proto ${proto}`,
    `remote ${safeHost} ${safePort}`,
    'resolv-retry infinite',
    'nobind',
    'persist-key',
    'persist-tun',
    'remote-cert-tls server',
    `data-ciphers ${cipher}:CHACHA20-POLY1305`,
    'verb 3',
  ];

const PEM_BLOCK_SEQUENCE_REGEX =
  /^(?:\s*-----BEGIN [A-Z0-9 ]+-----\r?\n[A-Za-z0-9+/=\r\n]+?\r?\n-----END [A-Z0-9 ]+-----\s*)+$/;

function validatePemBlock(raw: string, label: string): string {
  const trimmed = String(raw).replace(/\0/g, '').trim();
  if (!trimmed || /[<>]/.test(trimmed) || !PEM_BLOCK_SEQUENCE_REGEX.test(trimmed)) {
    throw new Error(`Invalid PEM block for OpenVPN ${label}`);
  }
  return trimmed;
}

  if (params.caCert) {
    lines.push('<ca>', validatePemBlock(params.caCert, 'caCert'), '</ca>');
  }
  if (params.clientCert) {
    lines.push('<cert>', validatePemBlock(params.clientCert, 'clientCert'), '</cert>');
  }
  if (params.clientKey) {
    lines.push('<key>', validatePemBlock(params.clientKey, 'clientKey'), '</key>');
  }

  return lines.join('\n') + '\n';
}

function cidrToNetmask(prefix: number): string {
  let rem = Number.isNaN(prefix) ? 24 : Math.max(0, Math.min(32, prefix));
  const mask = [];
  for (let i = 0; i < 4; i++) {
    const n = Math.max(0, Math.min(rem, 8));
    mask.push(256 - Math.pow(2, 8 - n));
    rem -= n;
  }
  return mask.join('.');
}
