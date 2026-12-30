import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { DEFAULT_ORG_ID, DEFAULT_SITE_ID, normalizeOrgId, normalizeSiteId } from './fleet-central.js';
import { writeFileAtomicSync } from './atomic-config.js';

export interface ImmutableVaultAttestationSummary {
  healthy: boolean;
  checkedAt: string;
  applianceVersion?: string;
  wormBucket?: string;
  wormMode?: string;
  retentionDays?: number;
  s3EndpointUp?: boolean;
  pbsS3Bucket?: string;
  pbsEnabled?: boolean;
  pbsDatastore?: string;
  pbsAuthId?: string;
  zfsPool?: string;
  zfsHoldCount?: number;
  zfsNewestSnapshot?: string;
  day0Sealed?: boolean;
  mgmtSubnets?: string;
  ingestSubnets?: string;
  attestationSha256?: string;
  error?: string;
}

interface StoredImmutableVaultTarget {
  id: string;
  name: string;
  orgId: string;
  siteId: string;
  endpointUrl: string;
  tlsFingerprintSha256: string;
  attestToken: string;
  createdAt: string;
  createdBy: string;
  lastPolledAt?: string;
  lastAttestation?: ImmutableVaultAttestationSummary;
}

export interface PublicImmutableVaultTarget {
  id: string;
  name: string;
  orgId: string;
  siteId: string;
  endpointUrl: string;
  tlsFingerprintSha256: string;
  tokenHint: string;
  createdAt: string;
  createdBy: string;
  lastPolledAt?: string;
  lastAttestation?: ImmutableVaultAttestationSummary;
}

export interface RegisterImmutableVaultInput {
  id?: string;
  name: string;
  orgId?: string;
  siteId?: string;
  endpointUrl: string;
  tlsFingerprintSha256: string;
  attestToken: string;
  createdBy: string;
}

export interface PollImmutableVaultOptions {
  timeoutMs?: number;
  allowLoopback?: boolean;
}

export function normalizeSha256Fingerprint(raw: string): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/^sha256:/i, '')
    .replace(/[:\s-]/g, '')
    .toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(cleaned)) {
    throw new Error('tlsFingerprintSha256 must be a 64-character hex SHA-256 leaf certificate fingerprint');
  }
  const pairs: string[] = [];
  for (let i = 0; i < 64; i += 2) {
    pairs.push(cleaned.slice(i, i + 2));
  }
  return pairs.join(':');
}

export function normalizeVaultEndpointUrl(raw: string, allowLoopback = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(String(raw || '').trim());
  } catch {
    throw new Error('endpointUrl must be a valid https:// URL (e.g. https://permafrost.dc.internal:8443)');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('endpointUrl must use https:// (plaintext http:// is forbidden for Spec 007 Vault attestation)');
  }
  if (parsed.username || parsed.password) {
    throw new Error('endpointUrl must not embed URL credentials');
  }
  if (!parsed.hostname) {
    throw new Error('endpointUrl hostname is required');
  }
  const hostLower = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!allowLoopback && (hostLower === 'localhost' || hostLower.endsWith('.localhost'))) {
    throw new Error('Loopback vault endpoints are blocked by SSRF policy');
  }
  const ipKind = net.isIP(hostLower);
  if (ipKind !== 0) {
    assertSafeVaultTargetIp(hostLower, allowLoopback);
  }
  const port = parsed.port || '8443';
  const portNum = Number(port);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error('endpointUrl port must be between 1 and 65535');
  }
  return new URL(`https://${parsed.hostname}:${portNum}`);
}

export function assertSafeVaultTargetIp(ipRaw: string, allowLoopback = false): void {
  const ip = ipRaw.replace(/^\[|\]$/g, '').toLowerCase();
  if (ip.startsWith('::ffff:')) {
    const mappedV4 = ip.slice('::ffff:'.length);
    if (net.isIPv4(mappedV4)) {
      assertSafeVaultTargetIp(mappedV4, allowLoopback);
      return;
    }
  }
  const family = net.isIP(ip);
  if (family === 4) {
    const octets = ip.split('.').map((n) => Number(n));
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      throw new Error(`Invalid IPv4 address: ${ipRaw}`);
    }
    const [a, b] = octets;
    if (a === 0) {
      throw new Error(`Blocked unspecified IPv4 address (${ipRaw})`);
    }
    if (a === 127) {
      if (!allowLoopback) {
        throw new Error(`Blocked loopback IPv4 address (${ipRaw})`);
      }
      return;
    }
    if (a === 169 && b === 254) {
      throw new Error(`Blocked link-local / cloud-metadata IPv4 address (${ipRaw})`);
    }
    if (a >= 224) {
      throw new Error(`Blocked multicast / reserved IPv4 address (${ipRaw})`);
    }
    return;
  }
  if (family === 6) {
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') {
      throw new Error(`Blocked unspecified IPv6 address (${ipRaw})`);
    }
    if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') {
      if (!allowLoopback) {
        throw new Error(`Blocked loopback IPv6 address (${ipRaw})`);
      }
      return;
    }
    if (/^fe[89ab][0-9a-f]:/.test(ip) || ip.startsWith('fe80:')) {
      throw new Error(`Blocked link-local IPv6 address (${ipRaw})`);
    }
    if (ip.startsWith('ff')) {
      throw new Error(`Blocked multicast IPv6 address (${ipRaw})`);
    }
    return;
  }
  throw new Error(`Invalid IP address: ${ipRaw}`);
}

function maskTokenHint(token: string): string {
  const t = token.trim();
  if (t.length <= 8) return '••••••••';
  return `${t.slice(0, 6)}…${t.slice(-4)}`;
}

function toPublicTarget(t: StoredImmutableVaultTarget): PublicImmutableVaultTarget {
  return {
    id: t.id,
    name: t.name,
    orgId: t.orgId,
    siteId: t.siteId,
    endpointUrl: t.endpointUrl,
    tlsFingerprintSha256: t.tlsFingerprintSha256,
    tokenHint: maskTokenHint(t.attestToken),
    createdAt: t.createdAt,
    createdBy: t.createdBy,
    ...(t.lastPolledAt ? { lastPolledAt: t.lastPolledAt } : {}),
    ...(t.lastAttestation ? { lastAttestation: t.lastAttestation } : {}),
  };
}

function slugifyVaultId(rawName: string): string {
  const base = String(rawName || 'permafrost')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 44) || 'permafrost';
  const suffix = crypto.randomBytes(3).toString('hex');
  return `${base}-${suffix}`;
}

function decodeChunkedBody(buf: Buffer): Buffer {
  const out: Buffer[] = [];
  let offset = 0;
  while (offset < buf.length) {
    const lineEnd = buf.indexOf('\r\n', offset);
    if (lineEnd === -1) break;
    const sizeHex = buf.subarray(offset, lineEnd).toString('ascii').split(';')[0].trim();
    const chunkSize = parseInt(sizeHex, 16);
    if (!Number.isFinite(chunkSize) || chunkSize < 0) {
      throw new Error('Malformed chunked HTTP response from vault');
    }
    offset = lineEnd + 2;
    if (chunkSize === 0) break;
    if (offset + chunkSize > buf.length) {
      throw new Error('Truncated chunked HTTP response from vault');
    }
    out.push(buf.subarray(offset, offset + chunkSize));
    offset += chunkSize + 2;
  }
  return Buffer.concat(out);
}

async function resolveAndPinTargetAddress(
  hostnameRaw: string,
  allowLoopback: boolean,
): Promise<{ address: string; family: 4 | 6 }> {
  const host = hostnameRaw.replace(/^\[|\]$/g, '');
  const literalFamily = net.isIP(host);
  if (literalFamily === 4 || literalFamily === 6) {
    assertSafeVaultTargetIp(host, allowLoopback);
    return { address: host, family: literalFamily };
  }
  const records = await dns.promises.lookup(host, { all: true, verbatim: true });
  if (!records.length) {
    throw new Error(`DNS lookup returned no addresses for ${host}`);
  }
  for (const rec of records) {
    assertSafeVaultTargetIp(rec.address, allowLoopback);
  }
  const chosen = records[0];
  return { address: chosen.address, family: chosen.family === 6 ? 6 : 4 };
}

/**
 * Establishes a TLS connection to the DNS-pinned IP, verifies the leaf X.509
 * SHA-256 fingerprint using crypto.timingSafeEqual on `secureConnect` BEFORE
 * writing any HTTP bytes or Authorization header, and then executes
 * GET /api/v1/vault/attestation directly over that verified TLSSocket.
 */
export async function fetchPinnedVaultAttestation(
  endpointUrlRaw: string,
  pinnedFingerprintRaw: string,
  attestToken: string,
  opts: PollImmutableVaultOptions = {},
): Promise<ImmutableVaultAttestationSummary> {
  const allowLoopback =
    Boolean(opts.allowLoopback) || process.env.ELUVIXOS_ALLOW_LOOPBACK_VAULT_POLL === '1';
  const timeoutMs = Math.max(1000, Math.min(opts.timeoutMs ?? 8000, 30000));
  const normalizedPin = normalizeSha256Fingerprint(pinnedFingerprintRaw);
  const expectedDigest = Buffer.from(normalizedPin.replace(/:/g, ''), 'hex');
  const parsedUrl = normalizeVaultEndpointUrl(endpointUrlRaw, allowLoopback);
  const port = Number(parsedUrl.port || '8443');
  const hostNoBrackets = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  const cleanToken = String(attestToken || '').trim();
  if (!cleanToken || /[\r\n]/.test(cleanToken)) {
    throw new Error('Invalid attestation Bearer token');
  }
  const { address: pinnedIp } = await resolveAndPinTargetAddress(hostNoBrackets, allowLoopback);

  const verifiedSocket = await new Promise<tls.TLSSocket>((resolve, reject) => {
    const sock = tls.connect({
      host: pinnedIp,
      port,
      ...(net.isIP(hostNoBrackets) === 0 ? { servername: hostNoBrackets } : {}),
      rejectUnauthorized: false,
      ALPNProtocols: ['http/1.1'],
    });

    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    sock.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    sock.once('secureConnect', () => {
      clearTimeout(timer);
      try {
        const peer = sock.getPeerCertificate(false);
        if (!peer || !peer.raw || !Buffer.isBuffer(peer.raw) || peer.raw.length === 0) {
          sock.destroy();
          reject(new Error('TLS_PIN_MISMATCH: peer presented no X.509 leaf certificate'));
          return;
        }
        const actualDigest = crypto.createHash('sha256').update(peer.raw).digest();
        if (
          actualDigest.length !== expectedDigest.length ||
          !crypto.timingSafeEqual(actualDigest, expectedDigest)
        ) {
          const actualFmt = actualDigest
            .toString('hex')
            .toUpperCase()
            .match(/.{1,2}/g)!
            .join(':');
          sock.destroy();
          reject(
            new Error(
              `TLS_PIN_MISMATCH: leaf SHA-256 ${actualFmt} does not match pinned ${normalizedPin} (aborted before sending Bearer token)`,
            ),
          );
          return;
        }
        resolve(sock);
      } catch (err) {
        sock.destroy();
        reject(err);
      }
    });
  });

  const rawBody = await new Promise<{ statusCode: number; text: string }>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const readTimer = setTimeout(() => {
      verifiedSocket.destroy();
      reject(new Error(`Vault attestation HTTP read timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    verifiedSocket.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > 512 * 1024) {
        clearTimeout(readTimer);
        verifiedSocket.destroy();
        reject(new Error('Vault attestation payload exceeded 512 KiB limit'));
        return;
      }
      chunks.push(chunk);
    });

    verifiedSocket.once('error', (err) => {
      clearTimeout(readTimer);
      reject(err);
    });

    verifiedSocket.once('end', () => {
      clearTimeout(readTimer);
      try {
        const full = Buffer.concat(chunks);
        const sep = full.indexOf('\r\n\r\n');
        if (sep === -1) {
          reject(new Error('Malformed HTTP response from vault (missing header terminator)'));
          return;
        }
        const rawHead = full.subarray(0, sep).toString('latin1');
        const bodySlice = full.subarray(sep + 4);
        const lines = rawHead.split('\r\n');
        const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})\b/.exec(lines[0] || '');
        if (!statusMatch) {
          reject(new Error('Malformed HTTP status line from vault'));
          return;
        }
        const statusCode = Number(statusMatch[1]);
        let isChunked = false;
        for (let i = 1; i < lines.length; i++) {
          const idx = lines[i].indexOf(':');
          if (idx > 0) {
            const hName = lines[i].slice(0, idx).trim().toLowerCase();
            const hVal = lines[i].slice(idx + 1).trim().toLowerCase();
            if (hName === 'transfer-encoding' && hVal.includes('chunked')) {
              isChunked = true;
            }
          }
        }
        const decoded = isChunked ? decodeChunkedBody(bodySlice) : bodySlice;
        resolve({ statusCode, text: decoded.toString('utf8') });
      } catch (err) {
        reject(err);
      }
    });

    const reqWire = [
      'GET /api/v1/vault/attestation HTTP/1.1',
      `Host: ${parsedUrl.host}`,
      'Accept: application/json',
      `Authorization: Bearer ${cleanToken}`,
      'Connection: close',
      '',
      '',
    ].join('\r\n');
    verifiedSocket.write(reqWire, 'utf8');
  });

  if (rawBody.statusCode < 200 || rawBody.statusCode >= 300) {
    throw new Error(`Vault returned HTTP ${rawBody.statusCode} on /api/v1/vault/attestation`);
  }

  let parsed: Record<string, any>;
  try {
    parsed = JSON.parse(rawBody.text);
  } catch {
    throw new Error('Vault returned malformed JSON on /api/v1/vault/attestation');
  }

  const snap = (parsed.snapshot && typeof parsed.snapshot === 'object' ? parsed.snapshot : parsed) as Record<
    string,
    any
  >;
  const checkedAt = new Date().toISOString();
  const s3Up = Boolean(snap.s3EndpointUp ?? snap.s3?.up ?? true);
  const wormMode = String(snap.wormMode ?? snap.worm?.mode ?? 'COMPLIANCE');
  const retentionDays = Number(snap.retentionDays ?? snap.worm?.retentionDays ?? 0) || undefined;

  return {
    healthy: s3Up && wormMode.toUpperCase() === 'COMPLIANCE',
    checkedAt,
    applianceVersion: typeof snap.version === 'string' ? snap.version : undefined,
    wormBucket:
      typeof snap.wormBucket === 'string'
        ? snap.wormBucket
        : typeof snap.bucket === 'string'
          ? snap.bucket
          : undefined,
    wormMode,
    retentionDays,
    s3EndpointUp: s3Up,
    pbsS3Bucket: typeof snap.pbsS3Bucket === 'string' && snap.pbsS3Bucket ? snap.pbsS3Bucket : undefined,
    pbsEnabled: Boolean(snap.pbsEnabled ?? snap.pbs?.enabled ?? false),
    pbsDatastore: typeof snap.pbsDatastore === 'string' && snap.pbsDatastore ? snap.pbsDatastore : undefined,
    pbsAuthId: typeof snap.pbsAuthId === 'string' && snap.pbsAuthId ? snap.pbsAuthId : undefined,
    zfsPool: typeof snap.zfsPool === 'string' && snap.zfsPool ? snap.zfsPool : undefined,
    zfsHoldCount: typeof snap.zfsHoldCount === 'number' ? snap.zfsHoldCount : undefined,
    zfsNewestSnapshot:
      typeof snap.zfsNewestSnapshot === 'string' && snap.zfsNewestSnapshot ? snap.zfsNewestSnapshot : undefined,
    day0Sealed: Boolean(snap.day0Sealed),
    mgmtSubnets: typeof snap.mgmtSubnets === 'string' ? snap.mgmtSubnets : undefined,
    ingestSubnets: typeof snap.ingestSubnets === 'string' ? snap.ingestSubnets : undefined,
    attestationSha256:
      typeof parsed.attestationSha256 === 'string'
        ? parsed.attestationSha256
        : typeof snap.attestationSha256 === 'string'
          ? snap.attestationSha256
          : undefined,
  };
}

export class ImmutableVaultRegistry {
  private readonly storePath: string;
  private targets = new Map<string, StoredImmutableVaultTarget>();

  constructor(varDir: string) {
    this.storePath = path.join(varDir, 'immutable-vault-targets.json');
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!fs.existsSync(this.storePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.storePath, 'utf8'));
      const list = Array.isArray(raw?.targets) ? raw.targets : [];
      for (const item of list) {
        if (item && typeof item.id === 'string' && typeof item.endpointUrl === 'string') {
          this.targets.set(item.id, item as StoredImmutableVaultTarget);
        }
      }
    } catch {
      // Ignore corrupt or empty initial file; next mutation writes atomically.
    }
  }

  private saveToDisk(): void {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    const payload = JSON.stringify(
      {
        version: 1,
        targets: Array.from(this.targets.values()),
      },
      null,
      2,
    );
    writeFileAtomicSync(this.storePath, payload, 0o600);
  }

  listTargets(filter?: {
    orgId?: string;
    siteId?: string;
    allowedSiteIds?: string[];
  }): PublicImmutableVaultTarget[] {
    const out: PublicImmutableVaultTarget[] = [];
    for (const t of this.targets.values()) {
      if (filter?.orgId && t.orgId !== filter.orgId) continue;
      if (filter?.siteId && t.siteId !== normalizeSiteId(filter.siteId)) continue;
      if (filter?.allowedSiteIds?.length && !filter.allowedSiteIds.includes(t.siteId)) continue;
      out.push(toPublicTarget(t));
    }
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }

  getTargetScope(id: string): { orgId: string; siteId: string } | null {
    const found = this.targets.get(id);
    return found ? { orgId: found.orgId, siteId: found.siteId } : null;
  }

  registerTarget(
    input: RegisterImmutableVaultInput,
    opts?: { allowLoopback?: boolean },
  ): PublicImmutableVaultTarget {
    const allowLoopback =
      Boolean(opts?.allowLoopback) || process.env.ELUVIXOS_ALLOW_LOOPBACK_VAULT_POLL === '1';
    const name = String(input.name || '').trim();
    if (!name || name.length > 80) {
      throw new Error('name is required (1..80 characters)');
    }
    const id = input.id ? String(input.id).trim().toLowerCase() : slugifyVaultId(name);
    if (!/^[a-z0-9][a-z0-9._-]{1,62}$/.test(id)) {
      throw new Error('id must match ^[a-z0-9][a-z0-9._-]{1,62}$');
    }
    const attestToken = String(input.attestToken || '').trim();
    if (attestToken.length < 16 || /[\r\n]/.test(attestToken)) {
      throw new Error('attestToken must be at least 16 characters with no control characters');
    }
    const normalizedUrl = normalizeVaultEndpointUrl(input.endpointUrl, allowLoopback);
    const tlsFingerprintSha256 = normalizeSha256Fingerprint(input.tlsFingerprintSha256);
    const orgId = normalizeOrgId(input.orgId || DEFAULT_ORG_ID);
    const siteId = normalizeSiteId(input.siteId || DEFAULT_SITE_ID);
    const existing = this.targets.get(id);

    const record: StoredImmutableVaultTarget = {
      id,
      name,
      orgId,
      siteId,
      endpointUrl: normalizedUrl.origin,
      tlsFingerprintSha256,
      attestToken,
      createdAt: existing?.createdAt ?? new Date().toISOString(),
      createdBy: input.createdBy || existing?.createdBy || 'admin',
      ...(existing?.lastPolledAt ? { lastPolledAt: existing.lastPolledAt } : {}),
      ...(existing?.lastAttestation ? { lastAttestation: existing.lastAttestation } : {}),
    };
    this.targets.set(id, record);
    this.saveToDisk();
    return toPublicTarget(record);
  }

  removeTarget(id: string): boolean {
    const existed = this.targets.delete(id);
    if (existed) {
      this.saveToDisk();
    }
    return existed;
  }

  async pollTarget(id: string, opts?: PollImmutableVaultOptions): Promise<PublicImmutableVaultTarget> {
    const target = this.targets.get(id);
    if (!target) {
      throw new Error(`Immutable vault target "${id}" not found`);
    }
    const nowIso = new Date().toISOString();
    try {
      const summary = await fetchPinnedVaultAttestation(
        target.endpointUrl,
        target.tlsFingerprintSha256,
        target.attestToken,
        opts,
      );
      target.lastPolledAt = nowIso;
      target.lastAttestation = summary;
    } catch (err: any) {
      target.lastPolledAt = nowIso;
      target.lastAttestation = {
        healthy: false,
        checkedAt: nowIso,
        error: err?.message || String(err),
      };
    }
    this.saveToDisk();
    return toPublicTarget(target);
  }
}
