import promClient from 'prom-client';
import { compileNftables, compileSatelliteNftables } from '@eluvixos/lib/compile/nft';
import { buildHostedEdgeSyncPlan } from '@eluvixos/lib/compile/virt';
import { lintRuleset } from '@eluvixos/lib/lint';
import { DesiredStateSchema, type DesiredState } from '@eluvixos/lib/schemas';
import { UkiTunnelRequestSchema } from '@eluvixos/lib/uki-api';
import { requestDirectUkiApi } from './uki-client.js';
import {
  casWitnessOnVault,
  ensureHubVaultKeyring,
  normalizeVaultPolicyForNode,
  pullDecryptedBundleFromVault,
  pushEncryptedBundleToVault,
} from './edge-vault-hub.js';
export {
  casWitnessOnVault,
  ensureHubVaultKeyring,
  normalizeVaultPolicyForNode,
  pullDecryptedBundleFromVault,
  pushEncryptedBundleToVault,
};
import {
  ImmutableVaultRegistry,
  assertSafeVaultTargetIp,
  fetchPinnedVaultAttestation,
  normalizeSha256Fingerprint,
  normalizeVaultEndpointUrl,
} from './immutable-vault-registry.js';
export {
  ImmutableVaultRegistry,
  assertSafeVaultTargetIp,
  fetchPinnedVaultAttestation,
  normalizeSha256Fingerprint,
  normalizeVaultEndpointUrl,
};
import {
  DEFAULT_ORG_ID,
  DEFAULT_SITE_ID,
  FLEET_ROLE_RANK,
  ROLLOUT_RINGS,
  FleetCentralStore,
  StagedRolloutEngine,
  authorizeFleetAccess,
  isValidFleetRole,
  isValidScopeId,
  migrateLegacyNodeScope,
  normalizeOrgId,
  normalizeSiteId,
  resolveFleetPrincipal,
  secureFleetTokenEquals,
  type CreateRolloutInput,
  type FleetDesiredRevision,
  type FleetDriftEntry,
  type FleetDriftReport,
  type FleetDriftStatus,
  type FleetNodeScope,
  type FleetOrganization,
  type FleetPairingSession,
  type FleetPrincipal,
  type FleetRole,
  type FleetScopedTokenRecord,
  type FleetSite,
  type RolloutRingName,
  type StagedRollout,
} from './fleet-central.js';
export {
  DEFAULT_ORG_ID,
  DEFAULT_SITE_ID,
  FLEET_ROLE_RANK,
  ROLLOUT_RINGS,
  FleetCentralStore,
  StagedRolloutEngine,
  authorizeFleetAccess,
  isValidFleetRole,
  isValidScopeId,
  migrateLegacyNodeScope,
  normalizeOrgId,
  normalizeSiteId,
  resolveFleetPrincipal,
  secureFleetTokenEquals,
  type CreateRolloutInput,
  type FleetDesiredRevision,
  type FleetDriftEntry,
  type FleetDriftReport,
  type FleetDriftStatus,
  type FleetNodeScope,
  type FleetOrganization,
  type FleetPairingSession,
  type FleetPrincipal,
  type FleetRole,
  type FleetScopedTokenRecord,
  type FleetSite,
  type RolloutRingName,
  type StagedRollout,
};
import type { EdgeVaultTier, VaultTransportFn } from '@eluvixos/lib/edge-vault';
import * as crypto from 'node:crypto';

export interface CompiledBundle {
  jobId: string;
  bundleHash: string;
  nftScript: string;
  files: { path: string, content: string, fileMode: number }[];
  reloadServices: string[];
  warnings: string[];
  generatedAt: string;
}

export function buildArtifactBundle(jobId: string, state: DesiredState): CompiledBundle {
  // 1. Run linter
  const issues = lintRuleset(state);
  const warnings = issues.map((i) => `[${i.severity.toUpperCase()}] ${i.message}`);

  // 2. Compile to atomic nftables ruleset
  const { nftScript, files, reloadServices } = compileNftables(
    state,
    resolveHostedEdgeCompileOptions(resolveControllerDirs()),
  );

  // 3. Compute deterministic bundle hash over nftScript, files, and reloadServices
  const hashInput = JSON.stringify({
    nftScript,
    files: [...files]
      .sort((a, b) => a.path.localeCompare(b.path))
      .map((f) => ({ path: f.path, content: f.content, fileMode: f.fileMode })),
    reloadServices: [...reloadServices].sort(),
  });
  const hash = crypto.createHash('sha256').update(hashInput).digest('hex');

  return {
    jobId,
    bundleHash: hash,
    nftScript,
    files,
    reloadServices,
    warnings,
    generatedAt: new Date().toISOString(),
  };
}

import { WebSocketServer, WebSocket } from 'ws';
import * as http from 'node:http';
import * as https from 'node:https';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { readAgentToken, resolveControllerDirs, resolveHostedEdgeCompileOptions, validateAgentTokenStat, validateEnvPath } from './dev-paths.js';
export { readAgentToken, resolveControllerDirs, resolveHostedEdgeCompileOptions, validateAgentTokenStat };
import { readCanonicalConfig, writeCanonicalConfig } from './atomic-config.js';
import { verifyToken } from '@eluvixos/lib/ldap';
import {
  isSessionRevokedAgainst,
  parseRevokedJtis,
  parseUserSessionEpochs,
  type RevocableSessionClaims,
} from '@eluvixos/lib/session-revocation';
import { isPluginEnabled } from '@eluvixos/lib/plugins';
import {
  bridgeSatelliteFlowsAndLogs,
  bridgeSatelliteMetricsToVM,
  isValidSatelliteId,
  readCachedDesiredStateBestEffort,
  sanitizeSatelliteFirewallLog,
  sanitizeSatelliteFlowRecord,
} from './telemetry-bridge.js';
import * as os from 'node:os';
import * as child_process from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { listUsers, createUser, createPreAuthKey } from './headscale.js';
import { authenticateMcpToken, createMcpApiKeyRecord, listMcpApiKeys, revokeMcpApiKeyRecord } from './mcp/authz.js';
import { processMcpJsonRpcMessage, MCP_RESOURCES_CATALOG, MCP_TOOLS_CATALOG, newMcpApplyJobId, insertMcpRuleIntoState, desiredStateLockPath, type JsonRpcRequest } from './mcp/server.js';
import { acquireMcpLockFile } from './mcp/lockfile.js';
import { recordMcpAuditEntry, verifyMcpAuditChain, queryMcpAuditEntries, reanchorLegacySha256AuditLog } from './mcp/audit.js';
import { isMcpServerEnabled, getMcpServerStatus, saveMcpSettings } from '@eluvixos/lib/mcp';
// R4-B-M1: canonical-config helpers, exported for tests (the
// DesiredState / keys / settings loads all go through them).
export { assertConfigFileSafe, readCanonicalConfig, writeCanonicalConfig, writeFileAtomicSync } from './atomic-config.js';

export interface ControllerTlsConfig {
  cert: Buffer | string;
  key: Buffer | string;
  ca?: Buffer | string;
  isFallback?: boolean;
}

// Returns true when the leaf at certPath chains to caPath, false when
// openssl ran and rejected it, and null when the check itself could not
// run (openssl missing). A rejected leaf must never be served: it is the
// permanent bad-leaf trap of B-H3, where a self-signed leaf minted under
// an operator CA keeps CA-pinned satellites rejected forever.
function leafChainsToCa(certPath: string, caPath: string): boolean | null {
  try {
    child_process.execFileSync('openssl', ['verify', '-CAfile', caPath, certPath], { timeout: 15000, stdio: 'ignore' });
    return true;
  } catch (err: any) {
    if (err && typeof err.status === 'number') return false;
    return null;
  }
}

// Operator-CA mode is: ca.crt exists on disk but no matching on-box CA
// key exists, so this controller cannot issue a leaf that chains to the
// operator CA. Minting a self-signed leaf in that mode is exactly the
// B-H3 failure (the rotate tool deliberately refuses, then the
// controller undid the refusal). Fail startup loudly instead of
// minting, and never let the emergency fallback paper over it either.
function assertNotOperatorCaWithoutKey(caPath: string, caKeyPath: string): void {
  if (fs.existsSync(caPath) && !fs.existsSync(caKeyPath)) {
    throw new Error(
      '[EluvixOS Controller] Refusing to mint a self-signed hub certificate: ca.crt exists but no ' +
      'matching on-box CA key was found (operator-CA mode). Install an operator-issued hub.crt/hub.key ' +
      'pair that chains to ca.crt, or remove ca.crt to use appliance-CA provisioning.'
    );
  }
}

const HUB_CERT_SAN = 'DNS:localhost,DNS:axonwall.local,IP:127.0.0.1';

// B-M8: true when the cert at certPath is signed for the key at keyPath,
// false when they are a mismatched pair, null when either file cannot be
// parsed. Compared via the SPKI form of the public key (no openssl
// subprocess). Callers treat anything but `true` as unusable: a pair the
// server cannot parse would crash https.createServer just as surely as a
// mismatched one, so both fall through to re-provisioning.
export function certKeyPairBuffersMatch(certBuf: Buffer | string, keyBuf: Buffer | string): boolean | null {
  try {
    const cert = new crypto.X509Certificate(certBuf);
    const key = crypto.createPrivateKey(keyBuf);
    const certPub = cert.publicKey.export({ type: 'spki', format: 'der' });
    const keyPub = crypto.createPublicKey(key).export({ type: 'spki', format: 'der' });
    return Buffer.compare(certPub as Buffer, keyPub as Buffer) === 0;
  } catch {
    return null;
  }
}

export function certKeyPairMatches(certPath: string, keyPath: string): boolean | null {
  try {
    return certKeyPairBuffersMatch(fs.readFileSync(certPath), fs.readFileSync(keyPath));
  } catch {
    return null;
  }
}

// B2-M9: mint a pure self-signed hub certificate. Split out of
// generateSignedOrSelfSignedCert so the emergency fallback can
// reach it directly when the CA-signed path throws (unusable
// ca.key) instead of letting the throw kill the whole fallback
// and the controller start in plaintext HTTP.
// B-M8: the key is written to a temp path and renamed into place only
// after the cert is written — a mint interrupted between the key and
// the cert used to leave the new key next to the old cert.
function generateSelfSignedCert(targetKeyPath: string, targetCertPath: string, days: string): void {
  const tmpKeyPath = `${targetKeyPath}.tmp-${process.pid}`;
  try {
    child_process.execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        tmpKeyPath,
        '-out',
        targetCertPath,
        '-days',
        days,
        '-subj',
        '/O=Axonwall/OU=Appliance/CN=axonwall',
        '-addext',
        `subjectAltName=${HUB_CERT_SAN}`,
      ],
      { timeout: 15000, stdio: 'ignore' }
    );
    fs.renameSync(tmpKeyPath, targetKeyPath);
  } finally {
    try { fs.unlinkSync(tmpKeyPath); } catch {}
  }
}

// Mint a hub certificate signed by the on-box CA when a CA key
// exists, otherwise a pure self-signed one. Throws when the CA
// path is chosen but openssl fails (e.g. ca.key exists but is
// corrupt or does not match ca.crt) — callers that must stay
// encrypted fall back to generateSelfSignedCert instead.
function generateSignedOrSelfSignedCert(
  targetKeyPath: string,
  targetCertPath: string,
  days: string,
  caPath: string,
  caKeyPath: string,
): void {
  if (fs.existsSync(caPath) && fs.existsSync(caKeyPath)) {
    const csrPath = `${targetCertPath}.csr`;
    const extPath = `${targetCertPath}.ext`;
    // B-M8: the new key goes to a temp path and is renamed into place
    // only after the cert is signed. The old code wrote the new key
    // straight to targetKeyPath first, so an interruption between the
    // two openssl calls (timeout, disk-full extfile write) left the
    // new key next to the OLD cert — a poisoned pair that crash-loops
    // the controller on the next restart. On any failure the temp key
    // is removed and the previous key stays intact.
    const tmpKeyPath = `${targetKeyPath}.tmp-${process.pid}`;
    try {
      child_process.execFileSync(
        'openssl',
        [
          'req',
          '-newkey',
          'rsa:2048',
          '-nodes',
          '-keyout',
          tmpKeyPath,
          '-out',
          csrPath,
          '-subj',
          '/O=Axonwall/OU=Appliance/CN=axonwall',
        ],
        { timeout: 15000, stdio: 'ignore' }
      );
      fs.writeFileSync(
        extPath,
        `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${HUB_CERT_SAN}\n`,
        { mode: 0o600 }
      );
      child_process.execFileSync(
        'openssl',
        [
          'x509',
          '-req',
          '-in',
          csrPath,
          '-CA',
          caPath,
          '-CAkey',
          caKeyPath,
          '-CAcreateserial',
          '-out',
          targetCertPath,
          '-days',
          days,
          '-sha256',
          '-extfile',
          extPath,
        ],
        { timeout: 15000, stdio: 'ignore' }
      );
      fs.renameSync(tmpKeyPath, targetKeyPath);
    } finally {
      try { fs.unlinkSync(csrPath); } catch {}
      try { fs.unlinkSync(extPath); } catch {}
      try { fs.unlinkSync(tmpKeyPath); } catch {}
    }
  } else {
    generateSelfSignedCert(targetKeyPath, targetCertPath, days);
  }
}

// B2-M9: a freshly minted leaf that does not chain to the on-disk
// CA is a provisioning bug, not a usable certificate — serving it
// would put the controller in the B-H3 bad-leaf trap, and
// re-minting would just reproduce it identically forever. Fail
// startup loudly. Only an explicit `false` throws (a `null` means
// openssl could not run, and the check is skipped rather than
// failing a healthy mint); only when a CA file exists, since
// `openssl verify` fails on a missing CA file.
export function verifyFreshLeafOrThrow(certPath: string, caPath: string): void {
  if (!fs.existsSync(caPath)) return;
  if (leafChainsToCa(certPath, caPath) === false) {
    throw new Error(
      `[EluvixOS Controller] Freshly minted hub certificate does not chain to the on-disk CA (${caPath}); refusing to serve it. Regenerate the CA or remove the stale CA certificate.`
    );
  }
}

// B2-M9: mint a 30-day emergency certificate in a temp dir. Tries
// the CA-signed path first (when a CA key exists), then a pure
// self-signed cert when the CA path throws (unusable ca.key) or
// the minted leaf does not chain to the on-disk CA. A leaf that
// does not chain is never served (B-H3 trap). Returns null only
// when both paths fail.
function mintEmergencyTlsCert(caPath: string, caKeyPath: string): { cert: Buffer; key: Buffer } | null {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-tls-'));
  const tmpKey = path.join(tmpDir, 'hub.key');
  const tmpCert = path.join(tmpDir, 'hub.crt');
  try {
    let caSigned = true;
    try {
      generateSignedOrSelfSignedCert(tmpKey, tmpCert, '30', caPath, caKeyPath);
    } catch (mintErr) {
      console.warn('[EluvixOS Controller] CA-signed emergency certificate failed; minting a pure self-signed fallback instead:', mintErr);
      generateSelfSignedCert(tmpKey, tmpCert, '30');
      caSigned = false;
    }
    // A CA-signed emergency leaf that does not chain to the
    // on-disk CA must not be served (B-H3 trap) — replace it with
    // a pure self-signed one. A self-signed fallback has nothing
    // to chain to, so it is served as-is.
    if (caSigned && fs.existsSync(caPath) && leafChainsToCa(tmpCert, caPath) === false) {
      console.warn('[EluvixOS Controller] Emergency CA-signed certificate does not chain to the on-disk CA; minting a pure self-signed fallback instead.');
      generateSelfSignedCert(tmpKey, tmpCert, '30');
    }
    const cert = fs.readFileSync(tmpCert);
    const key = fs.readFileSync(tmpKey);
    if (cert.length > 0 && key.length > 0) return { cert, key };
    return null;
  } catch (err) {
    console.error('[EluvixOS Controller] Critical error generating emergency TLS certificate:', err);
    return null;
  } finally {
    try { fs.unlinkSync(tmpKey); } catch {}
    try { fs.unlinkSync(tmpCert); } catch {}
    try { fs.rmdirSync(tmpDir); } catch {}
  }
}

export function ensureControllerTls(
  certPath: string = resolveControllerDirs().certPath,
  keyPath: string = resolveControllerDirs().keyPath,
  caPath: string = resolveControllerDirs().caPath,
  caKeyPath: string = path.join(path.dirname(caPath), 'ca.key')
): ControllerTlsConfig | null {
  // If explicit insecure HTTP is requested for testing/mocking
  if (process.env.AXONWALL_INSECURE_HTTP === '1') {
    console.warn('[EluvixOS Controller] AXONWALL_INSECURE_HTTP=1 is set: running in plaintext mode (DEV/TEST ONLY)');
    return null;
  }

  // 1. Check if cert and key already exist and are non-empty
  if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
    try {
      const certStat = fs.statSync(certPath);
      const keyStat = fs.statSync(keyPath);
      if (certStat.size > 0 && keyStat.size > 0) {
        const cert = fs.readFileSync(certPath);
        const key = fs.readFileSync(keyPath);
        const ca = fs.existsSync(caPath) ? fs.readFileSync(caPath) : undefined;
        if (ca && leafChainsToCa(certPath, caPath) === false) {
          // B-H3: a leaf that does not chain to the on-disk CA is
          // unusable for CA-pinned satellites; do not serve it. Fall
          // through to re-provisioning (or the operator-CA refusal).
          console.warn('[EluvixOS Controller] Existing hub certificate does not chain to the on-disk CA; ignoring it so it can be re-provisioned instead of served.');
        } else if (certKeyPairMatches(certPath, keyPath) !== true) {
          // B-M8: a cert whose key does not match (the poisoned pair
          // an interrupted mint leaves behind) makes
          // https.createServer throw synchronously in main() — a
          // crash loop until someone deletes the certs by hand.
          // Ignore the pair so it is re-provisioned instead of served.
          console.warn('[EluvixOS Controller] Existing hub certificate and key do not match (or could not be parsed); ignoring the pair so it can be re-provisioned instead of served.');
        } else {
          return { cert, key, ca };
        }
      }
    } catch (err) {
      console.warn('[EluvixOS Controller] Existing cert files could not be read:', err);
    }
  }

  // 2. Try provisioning via axonwall-rotate-hub-cert --ensure if available
  const rotateCandidates = ['/usr/local/bin/axonwall-rotate-hub-cert', '/usr/bin/axonwall-rotate-hub-cert'];
  const rotateBin = rotateCandidates.find((p) => fs.existsSync(p));
  if (rotateBin) {
    try {
      console.log(`[EluvixOS Controller] Running ${rotateBin} --ensure to provision hub TLS certificate...`);
      child_process.execFileSync(rotateBin, ['--ensure'], { timeout: 15000, stdio: 'ignore' });
      if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
        const cert = fs.readFileSync(certPath);
        const key = fs.readFileSync(keyPath);
        if (cert.length > 0 && key.length > 0) {
          const ca = fs.existsSync(caPath) ? fs.readFileSync(caPath) : undefined;
          if (ca && leafChainsToCa(certPath, caPath) === false) {
            console.warn('[EluvixOS Controller] Rotated hub certificate does not chain to the on-disk CA; ignoring it so it can be re-provisioned instead of served.');
          } else if (certKeyPairMatches(certPath, keyPath) !== true) {
            // B-M8: same poisoned-pair guard as step 1, for a pair
            // the rotate tool just wrote.
            console.warn('[EluvixOS Controller] Rotated hub certificate and key do not match; ignoring the pair so it can be re-provisioned instead of served.');
          } else {
            return { cert, key, ca };
          }
        }
      }
    } catch (err) {
      console.warn('[EluvixOS Controller] axonwall-rotate-hub-cert execution failed:', err);
    }
  }

  // 3. Try generating directly to certPath/keyPath with openssl.
  // B-H3: never self-generate when an operator CA exists without a
  // matching on-box CA key — fail startup loudly instead.
  assertNotOperatorCaWithoutKey(caPath, caKeyPath);
  // B2-M9: the mint stays in the try (a mint failure falls through
  // to the emergency fallback), but the chain verification and the
  // return are outside it — a freshly minted leaf that does not
  // chain to the on-disk CA is a provisioning bug, and the throw
  // must escape ensureControllerTls and fail startup loudly
  // instead of being swallowed by the catch below (which would
  // fall through to step 4 and mint an identical non-chaining
  // leaf forever).
  let minted: { cert: Buffer; key: Buffer } | null = null;
  try {
    const certDir = path.dirname(certPath);
    if (!fs.existsSync(certDir)) {
      fs.mkdirSync(certDir, { recursive: true, mode: 0o750 });
    }
    generateSignedOrSelfSignedCert(keyPath, certPath, '3650', caPath, caKeyPath);

    if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
      const cert = fs.readFileSync(certPath);
      const key = fs.readFileSync(keyPath);
      try {
        fs.chmodSync(keyPath, 0o600);
        fs.chmodSync(certPath, 0o644);
      } catch {}
      // B-M8: never serve a freshly minted pair whose key does not
      // match its cert — a mint that somehow produced a mismatch is
      // a provisioning bug, and serving it would crash the server.
      // Leaving `minted` null falls through to the emergency fallback.
      if (cert.length > 0 && key.length > 0 && certKeyPairMatches(certPath, keyPath) === true) {
        minted = { cert, key };
      } else if (cert.length > 0 && key.length > 0) {
        console.warn('[EluvixOS Controller] Freshly minted hub certificate and key do not match; ignoring the pair so the emergency fallback is used instead of serving it.');
      }
    }
  } catch (err) {
    console.warn('[EluvixOS Controller] Generating certificate in target directory failed:', err);
  }
  if (minted) {
    console.log('[EluvixOS Controller] Successfully generated local hub certificate via openssl');
    // B-H3: include the on-disk CA when it exists, so the mTLS
    // gate (requestCert) is actually armed for CA-issued satellites.
    const ca = fs.existsSync(caPath) ? fs.readFileSync(caPath) : undefined;
    verifyFreshLeafOrThrow(certPath, caPath);
    return { cert: minted.cert, key: minted.key, ca };
  }

  // 4. Emergency fallback: generate temporary self-signed cert in tmpdir.
  // B-H3: the fallback must not defeat the operator-CA refusal either.
  // B2-M9: the CA-signed path throws when ca.key exists but is
  // unusable — the old code let that throw kill the whole fallback
  // and the controller started in plaintext HTTP. mintEmergencyTlsCert
  // falls back to a pure self-signed cert instead (and never serves
  // a non-chaining leaf), so the controller stays encrypted.
  assertNotOperatorCaWithoutKey(caPath, caKeyPath);
  const ca = fs.existsSync(caPath) ? fs.readFileSync(caPath) : undefined;
  const emergency = mintEmergencyTlsCert(caPath, caKeyPath);
  if (emergency) {
    console.warn(
      '[EluvixOS Controller] Using emergency temporary self-signed TLS certificate to ensure port 2966 stays encrypted'
    );
    return { cert: emergency.cert, key: emergency.key, ca, isFallback: true };
  }
  console.error('[EluvixOS Controller] Critical error generating emergency TLS certificate');
  return null;
}

export {
  authenticateMcpToken,
  createMcpApiKeyRecord,
  listMcpApiKeys,
  revokeMcpApiKeyRecord,
  processMcpJsonRpcMessage,
  MCP_RESOURCES_CATALOG,
  MCP_TOOLS_CATALOG,
  newMcpApplyJobId,
  insertMcpRuleIntoState,
  desiredStateLockPath,
  acquireMcpLockFile,
  recordMcpAuditEntry,
  verifyMcpAuditChain,
  queryMcpAuditEntries,
  reanchorLegacySha256AuditLog,
  isMcpServerEnabled,
  getMcpServerStatus,
  saveMcpSettings,
};

// ========================================================================
// Fleet / HA helpers (exported for tests; used by the handlers in main()).
// B-H2a/B-H2b/B-M6: the HA endpoint must never default an unknown role
// to a state-changing broadcast, never promote without an explicit
// target, and never invent a VIP or forward an unvalidated MAC.
// ========================================================================

const HA_PROMOTE_ROLES = new Set(['master', 'active', 'promote']);
const HA_DEMOTE_ROLES = new Set(['standby', 'demote', 'backup']);

export function isValidMacAddress(value: unknown): boolean {
  return typeof value === 'string' && /^([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})$/.test(value.trim());
}

export function normalizeMacAddress(value: string): string {
  return value.trim().toLowerCase().replace(/-/g, ':');
}

export function isValidCidr(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const parts = value.trim().split('/');
  if (parts.length !== 2) return false;
  const family = net.isIP(parts[0]!);
  if (family !== 4 && family !== 6) return false;
  if (!/^\d{1,3}$/.test(parts[1]!)) return false;
  const prefix = Number(parts[1]);
  return prefix >= 0 && prefix <= (family === 4 ? 32 : 128);
}

export interface HaTransitionRequest {
  role?: unknown;
  state?: unknown;
  type?: unknown;
  satelliteId?: unknown;
  sharedWanMac?: unknown;
  lanVip?: unknown;
}

export interface HaTransitionValidation {
  ok: boolean;
  error?: string;
  status?: number;
  transition?: 'PROMOTE' | 'DEMOTE';
  role?: 'active' | 'standby';
  satelliteId?: string;
  sharedWanMac?: string;
  lanVip?: string;
}

// Validates an /api/v1/fleet/ha-transition payload without touching the
// registry. `fleetLanVip` is the LAN VIP from fleet config (hosted edge
// LAN address); it is the only permitted non-explicit VIP source —
// there is no hardcoded default. Role precedence is role > state > type.
export type FleetSyncBodyValidation =
  | { ok: true; desired: DesiredState | undefined; revision?: number }
  | { ok: false; status: 400; error: string };

// B-H1: parse the POST /api/v1/fleet/sync body. An empty body means
// "re-sync from the on-disk state" (desired === undefined, so
// syncSatelliteDesiredState loads /etc/eluvixos/state.json). A
// non-empty body must be valid JSON matching DesiredStateSchema;
// anything else is a 400. The previous handler silently ignored a
// schema failure and synced `null`, which syncSatelliteDesiredState
// treats as a value (not "load from disk"), so edge satellites were
// pushed hardcoded default interface config.
export function parseFleetSyncBody(body: string): FleetSyncBodyValidation {
  if (!body.trim()) {
    return { ok: true, desired: undefined };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(body);
  } catch {
    return { ok: false, status: 400, error: 'Invalid JSON' };
  }
  // Audit B18: a non-empty sync body must carry a monotonically
  // increasing top-level `revision` (non-negative safe integer).
  // Fail closed when it is missing or malformed: without a revision
  // a stale/replayed DesiredState could silently overwrite newer
  // state. Migration note: callers that used to POST a bare
  // DesiredState must now send { ..., revision: N }; an empty body
  // (re-sync from disk, no payload to replay) still needs no
  // revision. The field is stripped before schema validation so
  // DesiredStateSchema never sees it.
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, status: 400, error: 'Invalid DesiredState body: expected a JSON object' };
  }
  if (!Object.prototype.hasOwnProperty.call(raw, 'revision')) {
    return { ok: false, status: 400, error: 'Missing fleet sync revision: non-empty sync bodies must include a monotonically increasing integer `revision`' };
  }
  const rawRevision = (raw as Record<string, unknown>).revision;
  if (typeof rawRevision !== 'number' || !Number.isSafeInteger(rawRevision) || rawRevision < 0) {
    return { ok: false, status: 400, error: 'Invalid fleet sync revision: expected a non-negative integer' };
  }
  const revision = rawRevision;
  const desiredRaw: Record<string, unknown> = { ...(raw as Record<string, unknown>) };
  delete desiredRaw.revision;
  const parsed = DesiredStateSchema.safeParse(desiredRaw);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const detail = first ? ` (${first.path.join('.') || 'body'}: ${first.message})` : '';
    return { ok: false, status: 400, error: `Invalid DesiredState body${detail}` };
  }
  return { ok: true, desired: parsed.data, revision };
}

// B2-M8: /fleet/sync must fail closed when there is no
// DesiredState anywhere — neither in the request body nor on
// disk. An empty body means "re-sync from disk", so only the
// combination of an absent body and an absent disk state refuses.
export function shouldRefuseFleetSync(desired: DesiredState | undefined, diskState: DesiredState | null): boolean {
  return desired === undefined && diskState === null;
}

// B2-H1: constant-time token comparison that cannot throw on
// multibyte input. `String.length` counts UTF-16 code units while
// `Buffer.from()` counts UTF-8 bytes, so comparing string lengths
// first and then calling `crypto.timingSafeEqual` throws
// ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH for a wrong token with the
// same UTF-16 length but a different byte length (e.g. 29 ASCII +
// 'é'). Both call sites used to do exactly that with no try/catch
// and no uncaughtException handler, so any unauthenticated client
// could crash the whole controller by spraying token lengths.
// Compare byte lengths (never string lengths) before comparing.
export function secureTokenEquals(presented: unknown, expected: unknown): boolean {
  if (typeof presented !== 'string' || typeof expected !== 'string') return false;
  const presentedBuf = Buffer.from(presented);
  const expectedBuf = Buffer.from(expected);
  if (presentedBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(presentedBuf, expectedBuf);
}

// Hunt2 S2-3: UKI/kexec image hashes are computed by streaming
// (never a synchronous whole-image read+hash on the event loop)
// and cached by path+size+mtime, so repeated downloads/listings
// do not re-hash multi-hundred-MB images per request.
const imageHashCache = new Map<string, { size: number; mtimeMs: number; sha256: string }>();

export function hashImageFileStreaming(filePath: string): Promise<string> {
  const st = fs.lstatSync(filePath);
  const cached = imageHashCache.get(filePath);
  if (cached && cached.size === st.size && cached.mtimeMs === st.mtimeMs) {
    return Promise.resolve(cached.sha256);
  }
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk as Buffer));
    stream.on('error', reject);
    stream.on('end', () => {
      const sha256 = hash.digest('hex');
      if (imageHashCache.size > 64) imageHashCache.clear();
      imageHashCache.set(filePath, { size: st.size, mtimeMs: st.mtimeMs, sha256 });
      resolve(sha256);
    });
  });
}

// ========================================================================
// Audit Slice B helpers (B1/B31/B35/B36). Small, exported for tests.
// ========================================================================

// Audit B35: security headers on every controller-originated HTTPS
// response. Applied at the top of the main request handler (which
// covers the fleet/MCP/UI-proxy responses) and on the HTTP->HTTPS
// redirect server below.
export function setControllerSecurityHeaders(res: { setHeader: (name: string, value: string) => void }): void {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
}

// Audit B36: validate one reflected upstream header before it is
// written into a 101 Switching Protocols response. Returns the
// "Name: value" line, or null when the name/value must be dropped
// (CR/LF smuggling or a non-token name).
export function sanitizeReflectedResponseHeader(name: unknown, value: unknown): string | null {
  if (typeof name !== 'string' || typeof value !== 'string') return null;
  if (/[\r\n]/.test(name) || /[\r\n]/.test(value)) return null;
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) return null;
  return `${name}: ${value}`;
}

// Audit B31: read the agent token only from non-symlinked files owned by
// root (or the controller's own uid) with mode 0640 (trusted API group) or
// 0600 or stricter. Delegates to readAgentToken in dev-paths.ts so both
// controller and CLI enforce the exact same O_NOFOLLOW + group checks.
export function readAgentTokenValidated(dirs: ReturnType<typeof resolveControllerDirs>): string | undefined {
  return readAgentToken(dirs);
}

// Audit B1: fingerprint of a satellite's client certificate (SHA-256
// over the DER form when available, else over subject/issuer/serial).
// Stored on the satellite record at enrollment so a later reconnect
// for the same satId can be checked for the same cert identity.
// Returns null when the certificate carries no usable identity.
export function peerCertFingerprint(peerCert: any): string | null {
  try {
    if (!peerCert || typeof peerCert !== 'object') return null;
    const raw = (peerCert as any).raw;
    if (Buffer.isBuffer(raw) && raw.length > 0) {
      return crypto.createHash('sha256').update(raw).digest('hex');
    }
    const subject = (peerCert as any).subject;
    const issuer = (peerCert as any).issuer;
    const serial = (peerCert as any).serialNumber;
    if (subject && issuer && typeof serial === 'string') {
      return crypto.createHash('sha256').update(JSON.stringify({ subject, issuer, serial })).digest('hex');
    }
    return null;
  } catch {
    return null;
  }
}

export function validateHaTransition(payload: HaTransitionRequest, fleetLanVip?: string): HaTransitionValidation {
  const rawRole = String(payload.role ?? payload.state ?? payload.type ?? '').toLowerCase();
  if (!rawRole) {
    return { ok: false, status: 400, error: 'Missing HA role: expected one of master/active/promote (PROMOTE) or standby/demote/backup (DEMOTE)' };
  }
  let transition: 'PROMOTE' | 'DEMOTE';
  if (HA_PROMOTE_ROLES.has(rawRole)) transition = 'PROMOTE';
  else if (HA_DEMOTE_ROLES.has(rawRole)) transition = 'DEMOTE';
  else {
    return { ok: false, status: 400, error: `Unknown HA role "${rawRole}": expected one of master/active/promote (PROMOTE) or standby/demote/backup (DEMOTE)` };
  }
  const satelliteId = typeof payload.satelliteId === 'string' ? payload.satelliteId.trim() : '';
  if (transition === 'PROMOTE' && !satelliteId) {
    return { ok: false, status: 400, error: 'satelliteId is required for PROMOTE: promoting without an explicit target would activate every edge at once' };
  }
  let sharedWanMac: string | undefined;
  if (payload.sharedWanMac !== undefined) {
    if (!isValidMacAddress(payload.sharedWanMac)) {
      return { ok: false, status: 400, error: 'Invalid sharedWanMac: expected a MAC address (e.g. 02:00:00:00:00:01)' };
    }
    sharedWanMac = normalizeMacAddress(payload.sharedWanMac as string);
  }
  let lanVip: string | undefined;
  if (typeof payload.lanVip === 'string' && payload.lanVip.trim() !== '') {
    if (!isValidCidr(payload.lanVip)) {
      return { ok: false, status: 400, error: 'Invalid lanVip: expected an IP/CIDR (e.g. 10.0.0.1/24)' };
    }
    lanVip = payload.lanVip.trim();
  } else if (transition === 'PROMOTE') {
    if (fleetLanVip && isValidCidr(fleetLanVip)) lanVip = fleetLanVip.trim();
    else {
      return { ok: false, status: 400, error: 'lanVip is required for PROMOTE: supply it explicitly or configure the fleet LAN address; no default VIP is assumed' };
    }
  }
  return {
    ok: true,
    transition,
    role: transition === 'PROMOTE' ? 'active' : 'standby',
    satelliteId: satelliteId || undefined,
    sharedWanMac,
    lanVip,
  };
}

export type KexecUpdateValidation =
  | {
      ok: true;
      satelliteId: string;
      imageUrl: string;
      sha256: string;
      cmdline?: string;
      signatureBase64?: string;
      dryRun: boolean;
      persistEsp?: boolean;
      targetSlot?: 'A' | 'B';
    }
  | { ok: false; status: 400; error: string };

export function validateKexecUpdatePayload(payload: any): KexecUpdateValidation {
  const satelliteId = typeof payload?.satelliteId === 'string' ? payload.satelliteId.trim() : '';
  if (!satelliteId || !isValidSatelliteId(satelliteId)) {
    return { ok: false, status: 400, error: 'Valid satelliteId is required for KEXEC_UPDATE' };
  }

  const rawUrl = typeof payload?.imageUrl === 'string' ? payload.imageUrl.trim() : '';
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    return { ok: false, status: 400, error: 'imageUrl must be a valid https:// URL' };
  }
  if (parsedUrl.protocol !== 'https:' || !parsedUrl.hostname || parsedUrl.username || parsedUrl.password) {
    return { ok: false, status: 400, error: 'imageUrl must use https:// with a valid host and no embedded credentials' };
  }

  const sha256 = typeof payload?.sha256 === 'string' ? payload.sha256.trim().toLowerCase() : '';
  if (!/^[a-f0-9]{64}$/.test(sha256)) {
    return { ok: false, status: 400, error: 'sha256 must be a 64-character hex digest' };
  }

  let cmdline: string | undefined;
  if (payload?.cmdline !== undefined) {
    if (typeof payload.cmdline !== 'string') {
      return { ok: false, status: 400, error: 'cmdline must be a string' };
    }
    if (/[\x00\r\n]/.test(payload.cmdline) || payload.cmdline.length > 4096) {
      return { ok: false, status: 400, error: 'cmdline must be <= 4096 bytes without control characters' };
    }
    const normalized = payload.cmdline.trim().replace(/\s+/g, ' ');
    if (normalized) cmdline = normalized;
  }

  let signatureBase64: string | undefined;
  if (payload?.signatureBase64 !== undefined) {
    if (typeof payload.signatureBase64 !== 'string' || payload.signatureBase64.length > 4096) {
      return { ok: false, status: 400, error: 'signatureBase64 must be a string <= 4096 chars' };
    }
    const trimmed = payload.signatureBase64.trim();
    if (trimmed) signatureBase64 = trimmed;
  }

  if (payload?.dryRun !== undefined && typeof payload.dryRun !== 'boolean') {
    return { ok: false, status: 400, error: 'dryRun must be a boolean' };
  }
  if (payload?.persistEsp !== undefined && typeof payload.persistEsp !== 'boolean') {
    return { ok: false, status: 400, error: 'persistEsp must be a boolean' };
  }
  let targetSlot: 'A' | 'B' | undefined;
  if (payload?.targetSlot !== undefined) {
    const slotUpper = typeof payload.targetSlot === 'string' ? payload.targetSlot.trim().toUpperCase() : '';
    if (slotUpper !== 'A' && slotUpper !== 'B') {
      return { ok: false, status: 400, error: 'targetSlot must be "A" or "B"' };
    }
    targetSlot = slotUpper;
  }

  return {
    ok: true,
    satelliteId,
    imageUrl: parsedUrl.toString(),
    sha256,
    ...(cmdline !== undefined ? { cmdline } : {}),
    ...(signatureBase64 !== undefined ? { signatureBase64 } : {}),
    dryRun: Boolean(payload?.dryRun),
    ...(payload?.persistEsp !== undefined ? { persistEsp: payload.persistEsp } : {}),
    ...(targetSlot !== undefined ? { targetSlot } : {}),
  };
}

export type FleetBlockTargetValidation =
  | { ok: true; target: string; isMac: boolean }
  | { ok: false; status: 400; error: string };

// B-H1 (round 3): strict validation of a fleet block/unblock
// target, shared by /fleet/block and /fleet/unblock so the two
// cannot drift apart. Extracted verbatim from the old inline
// /fleet/block validation: a MAC must match the MAC regex, an IP
// must be a valid IP/CIDR, so no nft syntax can be injected.
export function validateFleetBlockTarget(
  payload: any,
  opts?: { allowBroadPrefix?: boolean }
): FleetBlockTargetValidation {
  const rawTarget = typeof payload?.target === 'string' ? payload.target.trim() : '';
  const isMac = Boolean(payload?.isMac);

  if (!rawTarget) {
    return { ok: false, status: 400, error: 'Missing target' };
  }

  let target = rawTarget;
  if (isMac) {
    const macRegex = /^([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})$/;
    if (!macRegex.test(rawTarget)) {
      return { ok: false, status: 400, error: 'Invalid MAC address target' };
    }
    target = rawTarget.toLowerCase().replace(/-/g, ':');
  } else {
    const slashParts = rawTarget.split('/');
    if (slashParts.length > 2) {
      return { ok: false, status: 400, error: 'Invalid IP address or CIDR target' };
    }
    const ipPart = slashParts[0] || '';
    const prefixStr = slashParts[1];
    const ipFamily = net.isIP(ipPart);
    if (ipFamily !== 4 && ipFamily !== 6) {
      return { ok: false, status: 400, error: 'Invalid IP address or CIDR target' };
    }
    if (prefixStr !== undefined) {
      if (!/^\d{1,3}$/.test(prefixStr)) {
        return { ok: false, status: 400, error: 'Invalid CIDR prefix length' };
      }
      const prefixNum = Number(prefixStr);
      const maxPrefix = ipFamily === 4 ? 32 : 128;
      if (prefixNum < 0 || prefixNum > maxPrefix) {
        return { ok: false, status: 400, error: 'Invalid CIDR prefix length' };
      }
      // Hunt2 S2-13: a /0 fleet block blackholes the entire
      // internet on every satellite. Reject it for block (unblock
      // passes allowBroadPrefix so a pre-existing /0 can still be
      // removed). Protected gateway/appliance targets still rely
      // on fleet-admin auth — no protected-target registry exists
      // at this layer.
      if (prefixNum === 0 && !opts?.allowBroadPrefix) {
        return { ok: false, status: 400, error: 'Refusing fleet block of a /0 prefix (entire address space)' };
      }
    }
  }
  return { ok: true, target, isMac };
}

// B-H1 (round 3): TTL for a fleet block, in seconds. Absent or 0
// means no expiry (the historical permanent block — callers that
// want one must ask for it explicitly); otherwise clamped to the
// same 10–604800 s bounds the MCP blackhole schema enforces, so a
// fleet block can never outlive the longest hub lease by more than
// the caller's own choice.
export function parseFleetBlockTtl(payload: any): number {
  const raw = payload?.ttlSeconds;
  if (raw === undefined || raw === null || raw === '') return 0;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 0;
  // Hunt2 S2-13: enforce the stated 10 s floor (1-9 s used to
  // pass through unclamped). Negative/non-finite TTLs are
  // rejected at the route (a typo like -1 used to mean permanent).
  return Math.min(Math.max(Math.floor(n), 10), 604800);
}

// B-H2b residual: the last-promoted HA edge, persisted. The id
// used to live only in controller RAM, and the close handler
// cleared it whenever the active edge disconnected, so after a
// controller restart or an active-edge flap the controller had
// forgotten who was active while the old edge still held the LAN
// VIP and shared WAN MAC in its kernel — and the next promote
// demoted nobody. The record (edge id plus the VIP/MAC that
// promotion used, so a reconnect can re-assert the same promotion)
// is written to disk on every change and reloaded at startup.
// Only an explicit DEMOTE clears it; a disconnect deliberately
// does not, because the edge keeps its kernel HA state across a
// flap. AXONWALL_HA_STATE_PATH overrides the path (tests).
export interface PersistedHaState {
  activeHaEdgeId: string | null;
  sharedWanMac?: string;
  lanVip?: string;
}

export function loadPersistedHaState(): PersistedHaState | null {
  // Hunt2 S2-12: AXONWALL_HA_STATE_PATH is validated in dev-paths.
  const paths = resolveControllerDirs().haStatePaths;
  for (const p of paths) {
    try {
      if (fs.existsSync(p)) {
        const raw = JSON.parse(fs.readFileSync(p, 'utf8'));
        if (raw && typeof raw === 'object' && (typeof raw.activeHaEdgeId === 'string' || raw.activeHaEdgeId === null)) {
          const out: PersistedHaState = { activeHaEdgeId: raw.activeHaEdgeId ?? null };
          if (typeof raw.sharedWanMac === 'string') out.sharedWanMac = raw.sharedWanMac;
          if (typeof raw.lanVip === 'string') out.lanVip = raw.lanVip;
          return out;
        }
      }
    } catch (err: any) {
      // Audit B16: a corrupt/unreadable HA state file must be loud,
      // not silent — silently returning null forgets the active edge.
      // The controller still proceeds with no recorded active edge.
      console.error(`[Fleet Manager] WARNING: ignoring unreadable/corrupt HA state at ${p}: ${err?.message || err}; proceeding with no recorded active edge.`);
    }
  }
  return null;
}

export function persistHaState(state: PersistedHaState): void {
  // Audit B16: persist atomically via writeCanonicalConfig (temp file
  // + rename, same pattern as persistSyncedRoutes) instead of a direct
  // writeFileSync that a torn write could corrupt. A failed persist
  // is now loud; the in-memory record stays authoritative for this
  // process lifetime.
  // Hunt2 S2-12: AXONWALL_HA_STATE_PATH is validated in dev-paths.
  const paths = resolveControllerDirs().haStatePaths;
  const payload = JSON.stringify(state, null, 2);
  try {
    writeCanonicalConfig({
      canonicalPath: paths[0]!,
      mirrorPaths: paths.slice(1),
      serialized: payload,
      mode: 0o600,
      label: 'active-ha-edge.json',
    });
  } catch (err: any) {
    console.error(
      `[Fleet Manager] FAILED to persist HA state (${err?.message || err}). ` +
        `The in-memory record is authoritative only for this process lifetime; after a controller restart the active-edge record may be lost.`
    );
  }
}

// B-M2: disconnected satellites are retained (for reconnect identity)
// only for a grace period, then pruned. The mesh peer filter itself is
// stricter: only OPEN sockets are ever broadcast as live peers.
export const MESH_DISCONNECTED_GRACE_MS = 24 * 60 * 60 * 1000;

// B2-H2: satellite socket liveness. The controller pings every
// connected satellite on this interval and terminates sockets that
// miss two pongs; the lastSeen grace is the backstop for sockets
// that never answer at all. It is 5x the ping interval and 10x the
// satellite's 15 s telemetry cadence, so a live socket is never
// killed for one slow interval.
export const SATELLITE_HEARTBEAT_MS = 30 * 1000;
export const SATELLITE_LAST_SEEN_GRACE_MS = 150 * 1000;

export function shouldPruneDisconnectedSatellite(
  disconnectedAt: string | undefined,
  nowMs: number,
  graceMs: number = MESH_DISCONNECTED_GRACE_MS,
): boolean {
  if (!disconnectedAt) return false;
  const t = Date.parse(disconnectedAt);
  if (Number.isNaN(t)) return false;
  return nowMs - t >= graceMs;
}

// B2-M7: one pushed route, keyed the way the satellite
// identifies it (destination + gateway + device). SYNC_ROUTES
// used to send only additions, so a route removed from
// DesiredState lingered in the kernel forever; the controller now
// tracks what it last pushed per satellite and sends the
// difference as a delete list.
export interface SyncedRoute {
  destination: string;
  gateway: string;
  device?: string;
}

// B2-M7: routes that were pushed on an earlier sync but are no
// longer in the enabled set. A first sync with no previous record
// (no prior push, or a record that predates the persisted file
// below) has no deletions — the controller cannot know about kernel
// routes that predate its own pushes.
export function computeRoutesToDelete(previous: SyncedRoute[], current: SyncedRoute[]): SyncedRoute[] {
  const routeKey = (r: SyncedRoute): string => `${r.destination}|${r.gateway}|${r.device ?? ''}`;
  const currentKeys = new Set(current.map(routeKey));
  return previous.filter((r) => !currentKeys.has(routeKey(r)));
}

// B2-M7 follow-up: the synced-routes record, persisted. The record
// used to live only in controller RAM, so after a controller
// restart the first sync had no deletions and any route removed
// from DesiredState while the controller was down (or pushed before
// this code deployed) lingered in every edge kernel forever. The
// record is now written to disk on every successful sync and
// reloaded at startup, following the same pattern as the B-H2b
// persisted HA state (AXONWALL_SYNCED_ROUTES_PATH overrides the
// path for tests). Routes pushed before this code deployed are
// still unknown — only routes the controller itself pushed after
// this landed are recorded. Full replace semantics were NOT chosen
// instead: the satellite has no ownership marker distinguishing
// EluvixOS-pushed kernel routes from operator-added ones, so a
// reconcile-against-desired-set would delete hand-added routes;
// the explicit delete list only ever deletes routes the controller
// itself pushed. Records are retained after a satellite is pruned
// (disconnect grace), so a later reconnect still gets its
// deletions; the file is bounded by fleet size in practice.
export type PersistedSyncedRoutes = Record<string, SyncedRoute[]>;

export function loadPersistedSyncedRoutes(): PersistedSyncedRoutes | null {
  // R4-B-M1 / R4-B-L4: the synced-routes record used to load
  // first-existing-wins across the mirror paths, so a stale mirror
  // could resurrect routes that were already deleted. It now loads
  // from the canonical path only (first path: env override, else
  // <varDir>/synced-routes.json), adopting the newest mirror only
  // when the canonical file is missing entirely.
  // Hunt2 S2-12: AXONWALL_SYNCED_ROUTES_PATH is validated in dev-paths.
  const paths = resolveControllerDirs().syncedRoutesStatePaths;
  const canonicalPath = paths[0]!;
  return readCanonicalConfig({
    canonicalPath,
    mirrorPaths: paths.slice(1),
    parse: (raw) => {
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
        const out: PersistedSyncedRoutes = {};
        for (const [satId, routes] of Object.entries(parsed)) {
          if (!Array.isArray(routes)) continue;
          out[satId] = (routes as unknown[])
            .filter(
              (r): r is SyncedRoute =>
                !!r &&
                typeof r === 'object' &&
                typeof (r as SyncedRoute).destination === 'string' &&
                typeof (r as SyncedRoute).gateway === 'string' &&
                ((r as SyncedRoute).device === undefined || typeof (r as SyncedRoute).device === 'string'),
            )
            .map((r) => ({ destination: r.destination, gateway: r.gateway, ...(r.device ? { device: r.device } : {}) }));
        }
        return out;
      } catch {
        return null;
      }
    },
    label: 'synced-routes.json',
    mode: 0o600,
  });
}

export function persistSyncedRoutes(routes: PersistedSyncedRoutes): boolean {
  // R4-B-L4: every path write used to be try/catch with no log, no
  // return value, no flag — a failed persist was invisible, and
  // after a controller restart the route-deletion record was gone
  // and removed routes lingered in edge kernels forever. The
  // canonical write is now atomic and its failure is returned (and
  // logged loudly); mirrors are best-effort after it. Callers must
  // check the return value.
  // Hunt2 S2-12: AXONWALL_SYNCED_ROUTES_PATH is validated in dev-paths.
  const paths = resolveControllerDirs().syncedRoutesStatePaths;
  const payload = JSON.stringify(routes, null, 2);
  try {
    // Mirror failures are already logged loudly inside
    // writeCanonicalConfig; only the canonical result is returned.
    writeCanonicalConfig({
      canonicalPath: paths[0]!,
      mirrorPaths: paths.slice(1),
      serialized: payload,
      mode: 0o600,
      label: 'synced-routes.json',
    });
    return true;
  } catch (err: any) {
    console.error(
      `[Fleet Manager] FAILED to persist synced-routes record (${err?.message || err}). ` +
        `The in-memory record is authoritative only for this process lifetime; after a controller restart, routes removed while the record was unpersisted will NOT be deleted from edge kernels and will linger there.`
    );
    return false;
  }
}

// Audit B18: last-applied fleet-sync revision per satellite,
// persisted so a controller restart cannot let a replayed sync
// overwrite newer state. Same canonical/mirror layout and atomic
// write pattern as the synced-routes record. The env override
// AXONWALL_FLEET_SYNC_REVISIONS_PATH is new (no prior path existed).
export type PersistedSyncRevisions = Record<string, number>;

function syncRevisionPaths(): string[] {
  const dirs = resolveControllerDirs();
  const envOverride = validateEnvPath(
    'AXONWALL_FLEET_SYNC_REVISIONS_PATH',
    process.env.AXONWALL_FLEET_SYNC_REVISIONS_PATH,
    'file'
  );
  if (envOverride) {
    return [envOverride];
  }
  return [
    path.join(dirs.varDir, 'fleet-sync-revisions.json'),
    path.join(dirs.etcDir, 'fleet-sync-revisions.json'),
  ];
}

export function loadPersistedSyncRevisions(): PersistedSyncRevisions | null {
  const paths = syncRevisionPaths();
  return readCanonicalConfig({
    canonicalPath: paths[0]!,
    mirrorPaths: paths.slice(1),
    parse: (raw) => {
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
        const out: PersistedSyncRevisions = {};
        for (const [satId, rev] of Object.entries(parsed)) {
          if (typeof rev === 'number' && Number.isSafeInteger(rev) && rev >= 0) out[satId] = rev;
        }
        return out;
      } catch {
        return null;
      }
    },
    label: 'fleet-sync-revisions.json',
    mode: 0o600,
  });
}

export function persistSyncRevisions(revisions: PersistedSyncRevisions): boolean {
  const paths = syncRevisionPaths();
  const payload = JSON.stringify(revisions, null, 2);
  try {
    writeCanonicalConfig({
      canonicalPath: paths[0]!,
      mirrorPaths: paths.slice(1),
      serialized: payload,
      mode: 0o600,
      label: 'fleet-sync-revisions.json',
    });
    return true;
  } catch (err: any) {
    console.error(
      `[Fleet Manager] FAILED to persist fleet sync revisions (${err?.message || err}). ` +
        `The in-memory record is authoritative only for this process lifetime; after a controller restart a replayed sync at an already-applied revision could be accepted once.`
    );
    return false;
  }
}

// B2-M1: satellite command acknowledgements. The satellite acks
// every acted-on hub command (SYNC_*, PROMOTE, DEMOTE,
// BLOCK_TARGET, SYNC_HEADSCALE) with success or failure, echoing
// the commandId the hub stamped on the outbound envelope. The
// controller used to send without ids and never read the acks, so
// a ws.send counted as success while the satellite had failed the
// apply. These helpers are the testable core: the envelope format,
// the staleness rule for acks that never arrive, and the
// last-failure bookkeeping surfaced in /fleet/satellites.
export const PENDING_COMMAND_STALE_MS = 5 * 60 * 1000;

// R4-B-M3: HA-transition and block commands are safety-critical —
// a promotion or block that never lands must not sit unnoticed for
// five minutes. These expire after 60 s (still far above the
// satellite's 15 s telemetry cadence, so a slow-but-live apply is
// not misreported; a later successful ack clears the recorded
// error via recordCommandAck). All other commands keep the 5 min
// threshold.
export const PENDING_COMMAND_SHORT_STALE_MS = 60 * 1000;

const SHORT_STALE_COMMANDS = new Set([
  'PROMOTE',
  'DEMOTE',
  'SYNC_VRRP',
  'BLOCK_TARGET',
  'UNBLOCK_TARGET',
  'KEXEC_UPDATE',
  'DIAGNOSE_EDGE',
  'REPAIR_EDGE',
  'COMMIT_UKI_SLOT',
]);

export function pendingCommandStaleMsFor(command: string): number {
  return SHORT_STALE_COMMANDS.has(command) ? PENDING_COMMAND_SHORT_STALE_MS : PENDING_COMMAND_STALE_MS;
}

/**
 * The lastApplyError recorded when a satellite never acks a command
 * (pure, testable): command, what was sent, and that no ack arrived
 * within the threshold. Surfaced in /fleet/satellites via
 * recordCommandAck, so a "notified" HA transition or block that
 * silently never happened is visible instead of a healthy satellite.
 */
export function missingCommandAckError(
  command: string,
  commandId: string,
  sentAtMs: number,
  nowMs: number,
  staleMs: number = pendingCommandStaleMsFor(command)
): string {
  const waitedSec = Math.round((nowMs - sentAtMs) / 1000);
  return `${command}: no COMMAND_ACK received within ${Math.round(staleMs / 1000)}s of sending ${command} (${commandId}); sent ${waitedSec}s ago — the command may never have been applied`;
}

export interface SatelliteCommandAck {
  command: string;
  commandId?: string;
  success: boolean;
  error?: string;
  data?: unknown;
}

export function buildSatelliteCommandEnvelope(
  type: string,
  payload: unknown,
  commandId: string,
  seq?: number,
  revision?: number
): string {
  return JSON.stringify({
    type,
    commandId,
    ...(typeof seq === 'number' && Number.isSafeInteger(seq) && seq > 0 ? { seq } : {}),
    ...(typeof revision === 'number' && Number.isSafeInteger(revision) && revision >= 0 ? { revision } : {}),
    payload,
  });
}

export function isPendingCommandStale(sentAtMs: number, nowMs: number, staleMs: number = PENDING_COMMAND_STALE_MS): boolean {
  return nowMs - sentAtMs > staleMs;
}

export function recordCommandAck(state: { lastApplyError?: string }, ack: SatelliteCommandAck): void {
  if (ack.success) {
    if (ack.command && state.lastApplyError?.startsWith(`${ack.command}:`)) delete state.lastApplyError;
    return;
  }
  state.lastApplyError = `${ack.command}: ${ack.error || 'failed'}`;
}

// B-H4: Headscale provisioning retries on bounded backoff while the
// socket is open, instead of a single attempt per controller lifetime.
// Delays are the waits before each attempt (first attempt immediate).
export function headscaleRetryDelaysMs(): number[] {
  return [0, 5000, 15000, 30000, 60000];
}

// B-H4 residual: the slow re-check interval after the bounded
// backoff above exhausts (~110 s). Without it, nothing retried on
// a socket that stayed open after Headscale recovered. Five
// minutes is deliberately far above one backoff run so a
// recovering Headscale is not hammered.
export const HEADSCALE_RECHECK_MS = 5 * 60 * 1000;

export interface HeadscaleProvisionDeps {
  listUsers: () => Promise<any[]>;
  createUser: (name: string) => Promise<any>;
  createPreAuthKey: (user: string, reusable: boolean, ephemeral: boolean, expiration: string) => Promise<{ key: string }>;
  serverUrl: string;
  send: (msg: unknown) => void;
  isOpen: () => boolean;
  sleep?: (ms: number) => Promise<void>;
  delaysMs?: number[];
}

// Mints a 1-hour ephemeral pre-auth key and sends SYNC_HEADSCALE,
// retrying on failure while the socket stays open. Returns true only
// when the credentials were actually sent on an open socket.
export async function provisionHeadscaleWithRetry(deps: HeadscaleProvisionDeps): Promise<boolean> {
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const delays = deps.delaysMs ?? headscaleRetryDelaysMs();
  for (const delay of delays) {
    if (delay > 0) await sleep(delay);
    if (!deps.isOpen()) return false;
    try {
      const users = await deps.listUsers();
      let satelliteUser = users.find((u: any) => u.name === 'satellites');
      if (!satelliteUser) satelliteUser = await deps.createUser('satellites');
      void satelliteUser;
      const expiration = new Date(Date.now() + 60 * 60 * 1000).toISOString();
      const preAuthKey = await deps.createPreAuthKey('satellites', false, true, expiration);
      if (!deps.isOpen()) return false;
      deps.send({
        type: 'SYNC_HEADSCALE',
        payload: { serverUrl: deps.serverUrl, authKey: preAuthKey.key },
      });
      return true;
    } catch (err: any) {
      console.error(`[Fleet Manager] Headscale provisioning attempt failed: ${err?.message || err}`);
    }
  }
  return false;
}

function getSafeRedirectUrl(
  req: http.IncomingMessage,
  targetPort: number
): { targetUrl: string; escapedUrl: string; scriptSafeUrl: string } {
  const rawHostHeader = (req.headers.host || '').trim();
  let hostname = 'localhost';
  if (rawHostHeader) {
    const ipv6Match = rawHostHeader.match(/^(\[[0-9a-fA-F:]+\])(?::\d+)?$/);
    if (ipv6Match) {
      hostname = ipv6Match[1]!;
    } else {
      const hostMatch = rawHostHeader.match(/^([a-zA-Z0-9.-]+)(?::\d+)?$/);
      if (hostMatch) {
        hostname = hostMatch[1]!;
      }
    }
  }

  // Strip control characters, ensure leading single slash, prevent protocol-relative redirects
  let safePath = (req.url || '/').replace(/[\x00-\x1f\x7f]/g, '');
  if (!safePath.startsWith('/')) {
    safePath = '/' + safePath;
  }
  safePath = safePath.replace(/^\/+/, '/');

  const targetUrl = `https://${hostname}:${targetPort}${safePath}`;
  const escapedUrl = targetUrl
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
  const scriptSafeUrl = JSON.stringify(targetUrl)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026');

  return { targetUrl, escapedUrl, scriptSafeUrl };
}

// B-M5: derive a satellite's effective role. The fleet node's
// configured role always wins. For unconfigured nodes, telemetry
// (pid1Mode) and the id prefix are fallbacks only: a telemetry report
// with pid1Mode latches 'edge-ngfw', a later report without it clears
// a telemetry-latched edge role (but never an id-prefix edge role),
// and the sync path (pid1ModeReported undefined) keeps a latched edge
// role or the id-prefix fallback. Used by both the telemetry handler
// and syncSatelliteDesiredState so the two paths cannot drift apart.
export function deriveSatelliteRole(input: {
  configuredRole?: 'satellite' | 'edge-ngfw' | null;
  currentRole?: 'satellite' | 'edge-ngfw' | null;
  satelliteId: string;
  pid1ModeReported?: boolean;
}): 'satellite' | 'edge-ngfw' {
  if (input.configuredRole) {
    return input.configuredRole;
  }
  if (input.pid1ModeReported === true) {
    return 'edge-ngfw';
  }
  if (input.pid1ModeReported === false) {
    if (
      input.currentRole === 'edge-ngfw' &&
      !input.satelliteId.startsWith('edge-') &&
      input.satelliteId !== 'edge'
    ) {
      return 'satellite';
    }
    return input.currentRole || 'satellite';
  }
  if (
    input.currentRole === 'edge-ngfw' ||
    input.satelliteId.startsWith('edge-') ||
    input.satelliteId === 'edge'
  ) {
    return 'edge-ngfw';
  }
  return input.currentRole || 'satellite';
}

export function createHttpRedirectServer(targetPort: number): http.Server {
  const redirectServer = http.createServer((req, res) => {
    const { targetUrl, escapedUrl, scriptSafeUrl } = getSafeRedirectUrl(req, targetPort);

    res.writeHead(301, {
      Location: targetUrl,
      'Content-Type': 'text/html; charset=utf-8',
      Connection: 'close',
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      // Audit B35: same security headers as the main server.
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
    });
    res.end(`<!DOCTYPE html>
<html>
<head>
  <meta http-equiv="refresh" content="0;url=${escapedUrl}">
  <title>Redirecting to HTTPS</title>
</head>
<body style="font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #94a3b8; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0;">
  <div style="background: #1e293b; padding: 2rem; border-radius: 8px; border: 1px solid #334155; text-align: center; max-width: 480px; box-shadow: 0 10px 25px -5px rgba(0,0,0,0.5);">
    <h2 style="color: #38bdf8; margin: 0 0 1rem 0;">Upgrading to Secure HTTPS...</h2>
    <p style="margin: 0 0 1rem 0;">Redirecting you automatically to the secure management console.</p>
    <p style="margin: 0; font-size: 0.85rem;"><a href="${escapedUrl}" style="color: #38bdf8; text-decoration: underline;">Click here if you are not redirected</a></p>
  </div>
  <script>location.href = ${scriptSafeUrl};</script>
</body>
</html>`);
  });

  redirectServer.on('upgrade', (req, socket) => {
    const { targetUrl } = getSafeRedirectUrl(req, targetPort);
    const safeLocation = targetUrl.replace(/[\r\n]/g, '');
    socket.write(
      'HTTP/1.1 301 Moved Permanently\r\n' +
      `Location: ${safeLocation}\r\n` +
      'Connection: close\r\n' +
      'Content-Type: text/plain\r\n' +
      // Audit B35: same security headers as the main server.
      'Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n' +
      'X-Content-Type-Options: nosniff\r\n' +
      'X-Frame-Options: DENY\r\n\r\n' +
      'Redirecting to HTTPS\r\n'
    );
    socket.destroy();
  });

  redirectServer.on('clientError', (err, socket) => {
    socket.destroy(err);
  });

  return redirectServer;
}

export function createPortMultiplexer(
  httpsServer: https.Server,
  redirectServer: http.Server,
  opts?: { handshakeTimeoutMs?: number },
): net.Server {
  // B-L2: the pre-handshake timeout used to be cleared on the first
  // byte, so a client that sent one byte and stalled held a socket
  // forever before the TLS handshake. Keep a handshake deadline
  // after the first byte instead: it is cleared when the TLS
  // handshake completes (TLS branch) or the first HTTP request
  // arrives (redirect branch), and on socket close/error. A plain
  // JS timer is used rather than socket.setTimeout because the
  // socket timeout is unreliable once the TLS wrapper owns the
  // handle. The deadline is keyed by remote address+port for TLS
  // (the TLSSocket is a different object from the raw socket) and
  // by socket object for the redirect branch (req.socket is the
  // raw socket); both are unique among open connections on this
  // listener.
  const handshakeTimeoutMs = opts?.handshakeTimeoutMs ?? 10000;
  const pendingTls = new Map<string, NodeJS.Timeout>();
  const pendingRedirect = new Map<net.Socket, NodeJS.Timeout>();
  const tlsKey = (socket: net.Socket) => `${socket.remoteAddress}:${socket.remotePort}`;
  const clearTlsDeadlineByKey = (key: string) => {
    const timer = pendingTls.get(key);
    if (timer) {
      clearTimeout(timer);
      pendingTls.delete(key);
    }
  };
  const clearTlsDeadline = (socket: net.Socket) => {
    clearTlsDeadlineByKey(tlsKey(socket));
  };
  const clearRedirectDeadline = (socket: net.Socket) => {
    const timer = pendingRedirect.get(socket);
    if (timer) {
      clearTimeout(timer);
      pendingRedirect.delete(socket);
    }
  };
  httpsServer.on('secureConnection', (tlsSocket: net.Socket) => {
    clearTlsDeadline(tlsSocket);
  });
  redirectServer.on('request', (req: http.IncomingMessage) => {
    if (req.socket) clearRedirectDeadline(req.socket as net.Socket);
  });

  const tcpMultiplexer = net.createServer((socket) => {
    let handled = false;
    const connKey = tlsKey(socket);

    // Mitigate slowloris / connection exhaustion prior to TLS handshake:
    // destroy unauthenticated connections that send 0 bytes within 5 seconds.
    socket.setTimeout(5000, () => {
      if (!handled) {
        handled = true;
        socket.destroy();
      }
    });

    const onReadable = () => {
      if (handled) return;
      const buf = socket.read(1);
      if (!buf) return;
      handled = true;
      socket.setTimeout(0); // Clear pre-handshake timeout before handing socket over
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
      socket.unshift(buf);
      if (buf[0] === 0x16) {
        const timer = setTimeout(() => {
          pendingTls.delete(connKey);
          socket.destroy();
        }, handshakeTimeoutMs);
        pendingTls.set(connKey, timer);
        socket.once('close', () => clearTlsDeadlineByKey(connKey));
        socket.once('error', () => clearTlsDeadlineByKey(connKey));
        httpsServer.emit('connection', socket);
      } else {
        const timer = setTimeout(() => {
          pendingRedirect.delete(socket);
          socket.destroy();
        }, handshakeTimeoutMs);
        pendingRedirect.set(socket, timer);
        socket.once('close', () => clearRedirectDeadline(socket));
        socket.once('error', () => clearRedirectDeadline(socket));
        redirectServer.emit('connection', socket);
      }
    };

    const onError = (_err: Error) => {
      if (!handled) {
        handled = true;
        socket.destroy();
      }
    };

    const onClose = () => {
      handled = true;
    };

    socket.once('readable', onReadable);
    socket.once('error', onError);
    socket.once('close', onClose);
  });

  tcpMultiplexer.on('error', (err) => {
    console.error('[EluvixOS Controller] TCP Multiplexer error:', err);
  });

  tcpMultiplexer.on('close', () => {
    if (typeof (httpsServer as any).closeAllConnections === 'function') {
      (httpsServer as any).closeAllConnections();
    }
    if (typeof (redirectServer as any).closeAllConnections === 'function') {
      (redirectServer as any).closeAllConnections();
    }
    httpsServer.close();
    redirectServer.close();
  });

  return tcpMultiplexer;
}

export const VALID_SATELLITE_SKU_PROFILES = [
  'sku-vm-virtio',
  'sku-x86-intel-n100-i226',
  'sku-x86-mini-pc',
  'sku-x86-enterprise-10g-25g',
  'sku-arm64-router',
  'generic-edge',
] as const;

export type SatelliteSkuProfile = (typeof VALID_SATELLITE_SKU_PROFILES)[number];

const VALID_SKU_PROFILE_SET = new Set<string>(VALID_SATELLITE_SKU_PROFILES);

export function normalizeSatelliteSkuProfile(raw: unknown): SatelliteSkuProfile | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return VALID_SKU_PROFILE_SET.has(trimmed) ? (trimmed as SatelliteSkuProfile) : undefined;
}

export function toFiniteMetricNumber(val: unknown, nonNegative = false): number {
  if (val === null || val === undefined || typeof val === 'boolean') return 0;
  if (typeof val === 'string' && val.trim() === '') return 0;
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  return nonNegative ? Math.max(0, n) : n;
}

export interface SanitizedSatelliteMetrics {
  uptimeSeconds: number;
  cpuUsagePercent: number;
  memUsagePercent: number;
  activeConns: number;
  rxBytesTotal: number;
  txBytesTotal: number;
  pid1Mode?: boolean;
  kernelVersion?: string;
  skuProfile?: SatelliteSkuProfile;
  memTotalBytes?: number;
  memAvailBytes?: number;
  cpuTempC?: number;
  cpuCores?: number;
  cpuModel?: string;
  boardName?: string;
  cidataTotalBytes?: number;
  cidataFreeBytes?: number;
  disks?: Array<{ device: string; model?: string; sizeBytes: number; rotational?: boolean }>;
  nics?: Array<{ device: string; mac?: string; operState?: string; speedMbps?: number; driver?: string; rxBytes: number; txBytes: number; rxErrors?: number; txErrors?: number; rxDropped?: number; txDropped?: number }>;
}

export function sanitizeSatelliteMetrics(raw: unknown): SanitizedSatelliteMetrics | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const src = raw as Record<string, unknown>;
  const skuProfile = normalizeSatelliteSkuProfile(src.skuProfile);
  const kernelVersion =
    typeof src.kernelVersion === 'string' && src.kernelVersion.trim()
      ? src.kernelVersion.trim().replace(/[\x00-\x1f\x7f]/g, '').slice(0, 128)
      : undefined;
  const cleanStr = (v: unknown, maxLen: number): string | undefined =>
    typeof v === 'string' && v.trim()
      ? v.trim().replace(/[\x00-\x1f\x7f]/g, '').slice(0, maxLen)
      : undefined;
  const cpuModel = cleanStr(src.cpuModel, 128);
  const boardName = cleanStr(src.boardName, 128);
  const disks = Array.isArray(src.disks)
    ? src.disks
        .slice(0, 16)
        .filter((d): d is Record<string, unknown> => Boolean(d) && typeof d === 'object' && typeof (d as any).device === 'string')
        .map((d) => ({
          device: cleanStr(d.device, 32) || 'unknown',
          ...(cleanStr(d.model, 96) ? { model: cleanStr(d.model, 96) } : {}),
          sizeBytes: toFiniteMetricNumber(d.sizeBytes, true),
          ...(typeof d.rotational === 'boolean' ? { rotational: d.rotational } : {}),
        }))
    : undefined;
  const nics = Array.isArray(src.nics)
    ? src.nics
        .slice(0, 32)
        .filter((n): n is Record<string, unknown> => Boolean(n) && typeof n === 'object' && typeof (n as any).device === 'string')
        .map((n) => ({
          device: cleanStr(n.device, 32) || 'unknown',
          ...(cleanStr(n.mac, 32) ? { mac: cleanStr(n.mac, 32) } : {}),
          ...(cleanStr(n.operState, 24) ? { operState: cleanStr(n.operState, 24) } : {}),
          ...(n.speedMbps !== undefined ? { speedMbps: toFiniteMetricNumber(n.speedMbps, true) } : {}),
          ...(cleanStr(n.driver, 48) ? { driver: cleanStr(n.driver, 48) } : {}),
          rxBytes: toFiniteMetricNumber(n.rxBytes, true),
          txBytes: toFiniteMetricNumber(n.txBytes, true),
          ...(n.rxErrors !== undefined ? { rxErrors: toFiniteMetricNumber(n.rxErrors, true) } : {}),
          ...(n.txErrors !== undefined ? { txErrors: toFiniteMetricNumber(n.txErrors, true) } : {}),
          ...(n.rxDropped !== undefined ? { rxDropped: toFiniteMetricNumber(n.rxDropped, true) } : {}),
          ...(n.txDropped !== undefined ? { txDropped: toFiniteMetricNumber(n.txDropped, true) } : {}),
        }))
    : undefined;

  return {
    uptimeSeconds: toFiniteMetricNumber(src.uptimeSeconds, true),
    cpuUsagePercent: toFiniteMetricNumber(src.cpuUsagePercent, true),
    memUsagePercent: toFiniteMetricNumber(src.memUsagePercent, true),
    activeConns: toFiniteMetricNumber(src.activeConns, true),
    rxBytesTotal: toFiniteMetricNumber(src.rxBytesTotal, true),
    txBytesTotal: toFiniteMetricNumber(src.txBytesTotal, true),
    ...(typeof src.pid1Mode === 'boolean' ? { pid1Mode: src.pid1Mode } : {}),
    ...(kernelVersion ? { kernelVersion } : {}),
    ...(skuProfile ? { skuProfile } : {}),
    ...(src.memTotalBytes !== undefined ? { memTotalBytes: toFiniteMetricNumber(src.memTotalBytes, true) } : {}),
    ...(src.memAvailBytes !== undefined ? { memAvailBytes: toFiniteMetricNumber(src.memAvailBytes, true) } : {}),
    ...(typeof src.cpuTempC === 'number' && Number.isFinite(src.cpuTempC) ? { cpuTempC: src.cpuTempC } : {}),
    ...(src.cpuCores !== undefined ? { cpuCores: toFiniteMetricNumber(src.cpuCores, true) } : {}),
    ...(cpuModel ? { cpuModel } : {}),
    ...(boardName ? { boardName } : {}),
    ...(src.cidataTotalBytes !== undefined ? { cidataTotalBytes: toFiniteMetricNumber(src.cidataTotalBytes, true) } : {}),
    ...(src.cidataFreeBytes !== undefined ? { cidataFreeBytes: toFiniteMetricNumber(src.cidataFreeBytes, true) } : {}),
    ...(disks && disks.length > 0 ? { disks } : {}),
    ...(nics && nics.length > 0 ? { nics } : {}),
  };
}

export interface PeerCertificateLike {
  subject?: { CN?: string | string[] };
  subjectaltname?: string;
}

/**
 * Verifies strict case-insensitive exact binding between an authenticated mTLS
 * client certificate (SAN URI urn:axonwall:satellite:<satId>, SAN DNS, or fallback
 * single Subject CN when no identity SANs exist) and the claimed satId.
 */
export function verifySatellitePeerCertIdentity(
  peerCert: PeerCertificateLike | null | undefined,
  satId: string
): boolean {
  if (!isValidSatelliteId(satId)) return false;
  if (!peerCert || typeof peerCert !== 'object') return false;
  const normalizedSatId = satId.trim().toLowerCase();

  const sanRaw = typeof peerCert.subjectaltname === 'string' ? peerCert.subjectaltname : '';
  const dnsSans: string[] = [];
  const uriSatIds: string[] = [];
  let hasExplicitSatelliteUriSan = false;
  let hasAnyIdentitySan = false;

  if (sanRaw.trim()) {
    for (const part of sanRaw.split(',')) {
      const entry = part.trim();
      if (!entry) continue;
      const colonIdx = entry.indexOf(':');
      if (colonIdx <= 0) continue;
      const kind = entry.slice(0, colonIdx).trim().toUpperCase();
      const value = entry.slice(colonIdx + 1).trim();
      if (!value) continue;

      if (kind === 'DNS') {
        hasAnyIdentitySan = true;
        if (!value.includes('*') && isValidSatelliteId(value)) {
          dnsSans.push(value.toLowerCase());
        }
      } else if (kind === 'URI') {
        hasAnyIdentitySan = true;
        const prefix = 'urn:axonwall:satellite:';
        if (value.toLowerCase().startsWith(prefix)) {
          hasExplicitSatelliteUriSan = true;
          const idPart = value.slice(prefix.length);
          if (isValidSatelliteId(idPart)) {
            uriSatIds.push(idPart.toLowerCase());
          }
        }
      }
    }
  }

  if (hasExplicitSatelliteUriSan) {
    return uriSatIds.includes(normalizedSatId);
  }
  if (hasAnyIdentitySan) {
    return dnsSans.includes(normalizedSatId);
  }

  // Fallback to Subject CN only when no DNS/URI SANs exist; reject multi-CN arrays.
  const rawCn = peerCert.subject?.CN;
  if (typeof rawCn !== 'string') return false;
  const cn = rawCn.trim();
  if (!cn || cn.includes('*') || !isValidSatelliteId(cn)) return false;
  return cn.toLowerCase() === normalizedSatId;
}

export function isValidWireGuardPublicKey(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(trimmed)) return false;
  const buf = Buffer.from(trimmed, 'base64');
  if (buf.length !== 32) return false;
  return buf.some((b) => b !== 0);
}

export const HEADSCALE_REQUEST_COOLDOWN_MS = 60_000;

export function createHeadscaleRequestLimiter(
  cooldownMs = HEADSCALE_REQUEST_COOLDOWN_MS,
  maxEntries = 2048
) {
  const lastRequestBySat = new Map<string, number>();

  return {
    allow(satId: string, nowMs = Date.now()): boolean {
      const prev = lastRequestBySat.get(satId);
      if (prev !== undefined && nowMs - prev < cooldownMs) {
        return false;
      }
      if (lastRequestBySat.has(satId)) {
        lastRequestBySat.delete(satId);
      } else if (lastRequestBySat.size >= maxEntries) {
        for (const [k, ts] of lastRequestBySat.entries()) {
          if (nowMs - ts >= cooldownMs) lastRequestBySat.delete(k);
        }
        if (lastRequestBySat.size >= maxEntries) {
          const oldest = lastRequestBySat.keys().next().value;
          if (oldest !== undefined) lastRequestBySat.delete(oldest);
        }
      }
      lastRequestBySat.set(satId, nowMs);
      return true;
    },
    size(): number {
      return lastRequestBySat.size;
    },
  };
}

export interface McpAuthFailureLimiterOptions {
  maxFailuresPerWindow?: number;
  auditBurstPerWindow?: number;
  windowMs?: number;
  maxTrackedIps?: number;
}

export function createMcpAuthFailureLimiter(opts: McpAuthFailureLimiterOptions = {}) {
  const maxFailuresPerWindow = opts.maxFailuresPerWindow ?? 15;
  const auditBurstPerWindow = opts.auditBurstPerWindow ?? 3;
  const windowMs = opts.windowMs ?? 60_000;
  const maxTrackedIps = opts.maxTrackedIps ?? 4096;

  interface Bucket {
    windowStart: number;
    failures: number;
    audited: number;
    suppressedNoticeLogged: boolean;
  }

  const buckets = new Map<string, Bucket>();

  const evictIfNeeded = (nowMs: number) => {
    if (buckets.size < maxTrackedIps) return;
    for (const [ip, b] of buckets.entries()) {
      if (nowMs - b.windowStart >= windowMs) {
        buckets.delete(ip);
      }
    }
    while (buckets.size >= maxTrackedIps) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
  };

  return {
    isBlocked(clientIp: string, nowMs = Date.now()): boolean {
      const key = clientIp || 'unknown';
      const bucket = buckets.get(key);
      if (!bucket) return false;
      if (nowMs - bucket.windowStart >= windowMs) {
        buckets.delete(key);
        return false;
      }
      return bucket.failures >= maxFailuresPerWindow;
    },
    recordFailure(
      clientIp: string,
      errorStatus: number,
      nowMs = Date.now()
    ): { blocked: boolean; shouldAudit: boolean; coalescedNotice: boolean } {
      const key = clientIp || 'unknown';
      // Do not fold an authenticated key's own 429 budget into unauthenticated IP lockout.
      if (errorStatus !== 401 && errorStatus !== 403) {
        return { blocked: false, shouldAudit: true, coalescedNotice: false };
      }
      let bucket = buckets.get(key);
      if (!bucket || nowMs - bucket.windowStart >= windowMs) {
        if (!bucket) evictIfNeeded(nowMs);
        bucket = { windowStart: nowMs, failures: 0, audited: 0, suppressedNoticeLogged: false };
      } else {
        // Refresh insertion order for LRU eviction.
        buckets.delete(key);
      }
      bucket.failures += 1;
      const blocked = bucket.failures > maxFailuresPerWindow;
      let shouldAudit = false;
      let coalescedNotice = false;
      if (bucket.audited < auditBurstPerWindow) {
        bucket.audited += 1;
        shouldAudit = true;
      } else if (!bucket.suppressedNoticeLogged) {
        bucket.suppressedNoticeLogged = true;
        shouldAudit = true;
        coalescedNotice = true;
      }
      buckets.set(key, bucket);
      return { blocked, shouldAudit, coalescedNotice };
    },
    size(): number {
      return buckets.size;
    },
  };
}

function statSignature(filePath: string): string {
  try {
    const st = fs.statSync(filePath, { bigint: true });
    return `${st.ino}:${st.mtimeNs}:${st.size}`;
  } catch {
    return 'missing';
  }
}

export function computeTlsFilesSignature(certPath: string, keyPath: string, caPath: string): string {
  return `${statSignature(certPath)}|${statSignature(keyPath)}|${statSignature(caPath)}`;
}

function isValidPemCaBundle(caBuf: Buffer): boolean {
  const text = caBuf.toString('utf8');
  const matches = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
  if (!matches || matches.length === 0) return false;
  try {
    for (const block of matches) {
      new crypto.X509Certificate(block);
    }
    return true;
  } catch {
    return false;
  }
}

export function refreshControllerTlsContext(
  httpsServer: https.Server,
  certPath: string,
  keyPath: string,
  caPath: string,
  state: { lastSignature: string; hasFleetMtlsCa: boolean }
): { reloaded: boolean; hasFleetMtlsCa: boolean } {
  const nextSig = computeTlsFilesSignature(certPath, keyPath, caPath);
  if (nextSig === state.lastSignature) {
    return { reloaded: false, hasFleetMtlsCa: state.hasFleetMtlsCa };
  }
  try {
    if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
      return { reloaded: false, hasFleetMtlsCa: state.hasFleetMtlsCa };
    }
    const certBuf = fs.readFileSync(certPath);
    const keyBuf = fs.readFileSync(keyPath);
    if (certBuf.length === 0 || keyBuf.length === 0) {
      return { reloaded: false, hasFleetMtlsCa: state.hasFleetMtlsCa };
    }
    if (certKeyPairBuffersMatch(certBuf, keyBuf) !== true) {
      console.warn('[EluvixOS Controller] Skipping runtime TLS reload: cert and key on disk do not match');
      return { reloaded: false, hasFleetMtlsCa: state.hasFleetMtlsCa };
    }

    let caBuf: Buffer | undefined;
    // Hunt2 suspected: deleting ca.crt + reload used to silently
    // downgrade to ZTP-only enrollment / token-only fleet auth.
    // If a fleet CA was active, its disappearance is not a reload
    // we honour — keep the previous context and warn loudly.
    if (state.hasFleetMtlsCa && !fs.existsSync(caPath)) {
      console.warn('[EluvixOS Controller] Skipping runtime TLS reload: ca.crt disappeared while a fleet mTLS CA was active; keeping the previous TLS context (refusing silent downgrade to token-only auth)');
      return { reloaded: false, hasFleetMtlsCa: state.hasFleetMtlsCa };
    }
    if (fs.existsSync(caPath)) {
      const candidateCa = fs.readFileSync(caPath);
      if (candidateCa.length === 0 || !isValidPemCaBundle(candidateCa)) {
        console.warn('[EluvixOS Controller] Skipping runtime TLS reload: ca.crt on disk is empty or invalid PEM');
        return { reloaded: false, hasFleetMtlsCa: state.hasFleetMtlsCa };
      }
      caBuf = candidateCa;
    }

    // Hunt2 suspected: restate requestCert/rejectUnauthorized so
    // a reload cannot drop client-cert requesting on Node
    // versions where setSecureContext resets unspecified options.
    // (Not in the SecureContextOptions type, hence the cast.)
    httpsServer.setSecureContext({
      cert: certBuf,
      key: keyBuf,
      ca: caBuf,
      requestCert: true,
      rejectUnauthorized: false,
    } as Parameters<typeof httpsServer.setSecureContext>[0]);
    state.lastSignature = nextSig;
    state.hasFleetMtlsCa = Boolean(caBuf);
    console.log(`[EluvixOS Controller] Reloaded TLS SecureContext from disk (mTLS CA active: ${state.hasFleetMtlsCa})`);
    return { reloaded: true, hasFleetMtlsCa: state.hasFleetMtlsCa };
  } catch (err: any) {
    console.warn(`[EluvixOS Controller] Runtime TLS SecureContext reload failed: ${err?.message || err}`);
    return { reloaded: false, hasFleetMtlsCa: state.hasFleetMtlsCa };
  }
}

export interface ControllerServerHandle {
  port: number;
  server: net.Server | http.Server;
  mainServer: https.Server | http.Server;
  wss: WebSocketServer;
  getHasFleetMtlsCa: () => boolean;
  reloadTlsContext: () => boolean;
  close: () => Promise<void>;
}

export async function startControllerServer(opts?: {
  port?: number;
  host?: string;
  uiPort?: number;
}): Promise<ControllerServerHandle> {
  console.log('[EluvixOS Controller] Starting EluvixOS Control Plane Worker...');
  console.log('[EluvixOS Controller] Monitoring config changes and apply pipeline.');

  // In-memory fleet registry of active satellites
  interface SatelliteState {
    id: string;
    connectedAt: string;
    lastSeen: string;
    role?: 'satellite' | 'edge-ngfw';
    skuProfile?: string;
    wanInterface?: string;
    lanInterface?: string;
    fastpathOffload?: boolean;
    ip?: string;
    arch?: string;
    wgPrivateKey?: string;
    wgPublicKey?: string;
    mtlsVerified?: boolean;
    // Audit B1: SHA-256 fingerprint of the client certificate the
    // satellite enrolled with; a reconnect must present the same
    // cert identity to replace a live mTLS-verified connection.
    mtlsCertFingerprint?: string;
    tunnelIp?: string;
    wireguard?: { tunnelIp: string };
    ws?: WebSocket;
    headscaleEnrolled?: boolean;
    tailscaleUnsupported?: boolean;
    nextCommandSeq?: number;
    latestNftCommandId?: string;
    lastDiagnostics?: Record<string, unknown>;
    lastNftSyncError?: string;
    // B2-M1: the last hub-command failure this satellite reported,
    // via COMMAND_ACK or the telemetry lastApplyError fallback.
    // Surfaced in /fleet/satellites (the endpoint returns the rest
    // of this state) so a failed apply is visible instead of
    // counted as a successful sync.
    lastApplyError?: string;
    lastHardwareAlert?: Record<string, unknown>;
    // B-M2: set when the socket closes; the entry is pruned after the
    // grace period instead of being retained until the fleet cap.
    disconnectedAt?: string;
    capabilities?: string[];
    harvesterSupported?: boolean;
    harvesterActive?: boolean;
    harvesterError?: string;
    harvesterEventsShipped?: number;
    harvesterEventsDropped?: number;
    // B2-M7: routes last pushed to this satellite, so a route
    // removed from DesiredState can be deleted from the kernel
    // instead of lingering forever (SYNC_ROUTES used to send only
    // additions). Carried over from the previous entry on
    // reconnect, like headscaleEnrolled, and seeded from the
    // persisted synced-routes file after a controller restart.
    lastSyncedRoutes?: SyncedRoute[];
    metrics?: {
      uptimeSeconds: number;
      cpuUsagePercent: number;
      memUsagePercent: number;
      activeConns: number;
      rxBytesTotal: number;
      txBytesTotal: number;
      pid1Mode?: boolean;
      kernelVersion?: string;
      skuProfile?: string;
    };
    edgeFlows?: any[];
    edgeFirewallLogs?: any[];
  }

  const activeSatellites = new Map<string, SatelliteState>();

  // B2-M1: outbound hub commands awaiting their satellite
  // COMMAND_ACK, keyed by commandId. Acks correlate sends to
  // results; entries that never ack are swept by the heartbeat
  // timer instead of leaking forever.
  const pendingCommands = new Map<string, { satId: string; command: string; sentAt: number; revision?: number }>();
  const pendingCommandWaiters = new Map<
    string,
    {
      satId: string;
      resolve: (ack: SatelliteCommandAck) => void;
      timer: NodeJS.Timeout;
    }
  >();
  const sendToSatellite = (
    sat: SatelliteState,
    type: string,
    payload: unknown,
    opts?: { revision?: number }
  ): string | null => {
    if (!sat.ws || sat.ws.readyState !== WebSocket.OPEN) return null;
    const commandId = `cmd_${crypto.randomUUID()}`;
    const seq = sat.nextCommandSeq && sat.nextCommandSeq > 0 ? sat.nextCommandSeq : 1;
    sat.nextCommandSeq = seq + 1;
    if (type === 'SYNC_NFTABLES') {
      sat.latestNftCommandId = commandId;
    }
    pendingCommands.set(commandId, {
      satId: sat.id,
      command: type,
      sentAt: Date.now(),
      ...(opts?.revision !== undefined ? { revision: opts.revision } : {}),
    });
    sat.ws.send(buildSatelliteCommandEnvelope(type, payload, commandId, seq, opts?.revision));
    return commandId;
  };
  const sendAndAwaitSatelliteAck = (
    sat: SatelliteState,
    type: string,
    payload: unknown,
    timeoutMs = 8000,
  ): Promise<SatelliteCommandAck> =>
    new Promise((resolve) => {
      const commandId = sendToSatellite(sat, type, payload);
      if (!commandId) {
        resolve({ command: type, success: false, error: 'Satellite WebSocket is not connected' });
        return;
      }
      const timer = setTimeout(() => {
        pendingCommandWaiters.delete(commandId);
        resolve({
          command: type,
          commandId,
          success: false,
          error: `Timed out after ${timeoutMs}ms waiting for ${type} COMMAND_ACK from ${sat.id}`,
        });
      }, timeoutMs);
      timer.unref?.();
      pendingCommandWaiters.set(commandId, { satId: sat.id, resolve, timer });
    });

  // B-H2b residual: the edge last promoted to active via
  // /fleet/ha-transition, reloaded from disk (see
  // loadPersistedHaState). The record survives a controller
  // restart and an active-edge flap, so demote-before-promote keeps
  // working across both; only an explicit DEMOTE clears it.
  const persistedHa = loadPersistedHaState();
  let activeHaEdgeId: string | null = persistedHa?.activeHaEdgeId ?? null;
  let activeHaSharedWanMac: string | undefined = persistedHa?.sharedWanMac;
  let activeHaLanVip: string | undefined = persistedHa?.lanVip;
  const setActiveHaEdge = (id: string | null, sharedWanMac?: string, lanVip?: string): void => {
    activeHaEdgeId = id;
    activeHaSharedWanMac = sharedWanMac;
    activeHaLanVip = lanVip;
    persistHaState({ activeHaEdgeId: id, sharedWanMac, lanVip });
  };

  // B2-M7 follow-up: routes last pushed per satellite, reloaded
  // from disk (see loadPersistedSyncedRoutes). The record survives
  // a controller restart, so the first sync after a restart still
  // deletes routes removed from DesiredState while the controller
  // was down. Updated (and re-persisted) on every successful
  // SYNC_ROUTES send below; the in-memory map is authoritative
  // for this process lifetime.
  const persistedSyncedRoutes: PersistedSyncedRoutes = loadPersistedSyncedRoutes() ?? {};

  // Audit B18: last-applied fleet-sync revision per satellite,
  // seeded from disk (see loadPersistedSyncRevisions) so the
  // revision check survives a controller restart.
  const persistedSyncRevisions: PersistedSyncRevisions = loadPersistedSyncRevisions() ?? {};
  const lastAppliedSyncRevision = new Map<string, number>(Object.entries(persistedSyncRevisions));
  // Hunt2 S2-5(a): highest revision SENT per satellite, latched at
  // dispatch. The applied revision only latches on ack, so two
  // syncs before an ack (rev 10, then replayed rev 9) both used
  // to pass and apply in send order — stale won. In-memory only:
  // a failed apply must stay retryable at the same revision after
  // a controller restart (#218), so sent is never persisted.
  const highestSentSyncRevision = new Map<string, number>();
  // #218 vs S2-5(a): latching sent at dispatch must not make a
  // FAILED apply unretryable in-process. When the satellite
  // COMMAND_ACKs SYNC_NFTABLES success:false for the highest sent
  // revision (and it never latched as applied), that exact
  // revision — and only that revision — may be dispatched again.
  // Anything older stays rejected against highestSent, a duplicate
  // dispatch while an ack is still pending stays rejected, and a
  // re-dispatch clears the retryable mark until it too fails.
  const retryableFailedSyncRevision = new Map<string, number>();
  // Hunt2 S2-10: satIds with an upgrade in flight (reserved at
  // upgrade, released when the connection registers or closes).
  const pendingSatelliteUpgrades = new Map<string, symbol>();
  // Hunt2 S2-3: concurrent UKI/kexec image downloads cap.
  let inFlightImageDownloads = 0;
  const MAX_CONCURRENT_IMAGE_DOWNLOADS = 2;
  // Hunt2 S2-17: live MCP SSE connections per key.
  const mcpSseConnectionsByKey = new Map<string, number>();
  const MAX_MCP_SSE_PER_KEY = 4;

  // B-H2b residual: one send path for HA transitions, shared by
  // the /fleet/ha-transition endpoint and the reconnect re-assert
  // below so the two cannot drift apart. Returns false when the
  // socket is not OPEN (a half-open socket's readyState stays OPEN
  // only until the B2-H2 heartbeat terminates it, so a buffered
  // send into a dead socket no longer counts as notified).
  const sendHaTransition = (sat: SatelliteState, type: 'PROMOTE' | 'DEMOTE', role: 'active' | 'standby', sharedWanMac?: string, lanVip?: string): boolean => {
    const localState = loadLocalDesiredState();
    const fleetNode = localState?.fleet?.nodes?.find((n) => n.id === sat.id);
    const wanDevice = fleetNode?.wanInterface || sat.wanInterface || undefined;
    const lanDevice = fleetNode?.lanInterface || sat.lanInterface || undefined;
    const effectiveLanVip = lanVip || localState?.hostedEdge?.lan?.edgeAddress || undefined;
    // The satellite's EdgeHATransitionPayload reads lanVipV4
    // (lanVip is kept for backward compatibility with any
    // consumer that still reads the old field name).
    return sendToSatellite(sat, type, {
      role,
      ...(wanDevice ? { wanDevice } : {}),
      ...(lanDevice ? { lanDevice } : {}),
      sharedWanMac,
      ...(effectiveLanVip ? { lanVip: effectiveLanVip, lanVipV4: effectiveLanVip } : {}),
    }) !== null;
  };

  function loadLocalDesiredState(): DesiredState | null {
    // R4-B-M1: DesiredState used to load first-existing-wins across
    // [custom, etcDir/state.json, varDir/state.json], so a stale
    // mirror could defeat a state load (or resurrect a revoked
    // change). The canonical path is dirs.stateFile
    // (<varDir>/state.json, env override wins); mirrors are adopted
    // only when the canonical file is missing entirely, and a
    // corrupt canonical fails closed instead of falling back.
    const dirs = resolveControllerDirs();
    return readCanonicalConfig({
      canonicalPath: dirs.stateFile,
      mirrorPaths: [path.join(dirs.etcDir, 'state.json')],
      parse: (raw) => {
        try {
          const parsed = DesiredStateSchema.safeParse(JSON.parse(raw));
          return parsed.success ? parsed.data : null;
        } catch {
          return null;
        }
      },
      label: 'state.json',
      mode: 0o600,
      allowSharedGroup: 'axonwall-api',
    });
  }

  const isFleetPluginPermitted = (): boolean => isFleetPluginEnabledForController(loadLocalDesiredState());

  // B-H1: the fleet-sync body is validated by parseFleetSyncBody
  // (exported above, beside validateHaTransition) before any
  // means "re-sync from the on-disk state" (desired === undefined,
  // so syncSatelliteDesiredState loads /etc/eluvixos/state.json); a
  // non-empty body that fails validation is a 400, never a silent
  // sync of default/empty state. Passing null here used to mean
  // "sync with empty state", which pushed hardcoded default edge
  // config (WAN DHCP, LAN 10.0.0.1/24) to every connected edge.
  // B2-L2: null is treated like undefined (load from disk), so a
  // future caller passing null cannot reopen that trap.
  // B-M2 (round 3): returns true only when the SYNC_NFTABLES
  // command was actually dispatched through sendToSatellite (which
  // stamps a commandId and tracks the pending ack). /fleet/sync
  // used to count every OPEN socket as synced even when the send
  // never went out.
  const isHostedEdgeSubordinateForState = (satId: string, desired: DesiredState | null | undefined, pid1Mode?: boolean): boolean => {
    if (!desired?.hostedEdge?.enabled) return false;
    const plan = buildHostedEdgeSyncPlan(desired, { hostname: os.hostname() });
    if (plan && plan.edgeIds.includes(satId)) return true;
    return satId.startsWith('edge-') || satId === 'edge' || Boolean(pid1Mode);
  };

  const findSubordinateEdgeSatellite = (requestedId?: string): SatelliteState | undefined => {
    if (requestedId) {
      return activeSatellites.get(requestedId);
    }
    const localState = loadLocalDesiredState();
    const plan = localState ? buildHostedEdgeSyncPlan(localState, { hostname: os.hostname() }) : null;
    if (plan) {
      for (const candidateId of plan.edgeIds) {
        const s = activeSatellites.get(candidateId);
        if (s?.ws && s.ws.readyState === WebSocket.OPEN) return s;
      }
    }
    for (const s of activeSatellites.values()) {
      if (s.ws && s.ws.readyState === WebSocket.OPEN && (s.role === 'edge-ngfw' || s.metrics?.pid1Mode)) {
        return s;
      }
    }
    return undefined;
  };

  function syncSatelliteDesiredState(
    sat: SatelliteState,
    desiredState?: DesiredState | null,
    revision?: number
  ): boolean {
    if (!sat.ws || sat.ws.readyState !== WebSocket.OPEN) return false;

    const localState = desiredState !== undefined && desiredState !== null ? desiredState : loadLocalDesiredState();
    // Hunt2 S2-10: satIds are normalized to lowercase at
    // enrollment; fleet-node lookup must not be case-sensitive.
    const fleetNode = localState?.fleet?.nodes?.find((n) => n.id.toLowerCase() === sat.id);
    const hostedEdge = localState?.hostedEdge;
    const hostedEdgePlan = localState ? buildHostedEdgeSyncPlan(localState, { hostname: os.hostname() }) : null;
    const isHostedSubordinate = isHostedEdgeSubordinateForState(sat.id, localState, sat.metrics?.pid1Mode);
    // B-M5: role is derived from the fleet node's configured role on
    // every sync (see deriveSatelliteRole). A Hosted Edge UKI subordinate
    // (including custom hostnames such as "zeus" without an "edge-" prefix)
    // is always an 'edge-ngfw' unless explicitly overridden in fleet.nodes.
    sat.role = deriveSatelliteRole({
      configuredRole: fleetNode?.role ?? (isHostedSubordinate ? 'edge-ngfw' : undefined),
      currentRole: sat.role,
      satelliteId: sat.id,
      pid1ModeReported: sat.metrics?.pid1Mode,
    });
    const isEdge = sat.role === 'edge-ngfw';

    const resolvedWanInterface = fleetNode?.wanInterface || sat.wanInterface || 'eth0';
    const resolvedLanInterface = fleetNode?.lanInterface || sat.lanInterface || 'eth1';
    const wanIpv6Mode =
      hostedEdge?.wan?.ipv6Mode || fleetNode?.ipv6Mode || 'auto';
    const lanIpv6Mode =
      hostedEdge?.lan?.ipv6Mode || fleetNode?.ipv6Mode || 'delegated';

    const mergedNode = {
      ...fleetNode,
      ...sat,
      role: sat.role,
      skuProfile: fleetNode?.skuProfile || sat.skuProfile || hostedEdge?.skuProfile || 'sku-vm-virtio',
      wanInterface: resolvedWanInterface,
      lanInterface: resolvedLanInterface,
      portForwards: fleetNode?.portForwards || hostedEdge?.portForwards || [],
      ipv6Allow: fleetNode?.ipv6Allow || hostedEdge?.ipv6Allow || [],
      zones: fleetNode?.zones || [],
      disabledIpv6Interfaces:
        fleetNode?.disabledIpv6Interfaces ||
        [
          ...(wanIpv6Mode === 'disabled' ? [resolvedWanInterface] : []),
          ...(lanIpv6Mode === 'disabled' ? [resolvedLanInterface] : []),
        ],
    };

    const { nftScript } = compileSatelliteNftables(mergedNode);
    // B2-M1 / #218: every outbound command carries a monotonic seq + commandId
    // (and optional revision) so the satellite's COMMAND_ACK correlates to this send.
    // Bughunt 2026-12-21 DI-07: the revision latches only after EVERY
    // send succeeds. Previously the nftables send latched the revision
    // and cleared the retryable marker immediately, while the
    // interfaces/routes/VRRP sends were fire-and-forget -- a satellite
    // whose interface sync failed still counted as synced, and the
    // failed revision became un-retryable (stale rejection).
    const nftSent =
      sendToSatellite(sat, 'SYNC_NFTABLES', { script: nftScript }, { revision }) !== null;
    if (!nftSent) {
      console.error(
        `[fleet] SYNC_NFTABLES send to satellite ${sat.id} failed; skipping SYNC_INTERFACES/SYNC_ROUTES/SYNC_VRRP for revision ${revision ?? 'unversioned'} -- revision not latched, stays retryable`,
      );
      return false;
    }

    if (sat.harvesterSupported) {
      const harvesterDesired =
        (localState as any)?.threatHarvester?.enabled === true ||
        Boolean((hostedEdge as any)?.plugins?.includes?.('ebpf-threat-harvester'));
      sendToSatellite(sat, 'SYNC_HARVESTER_CONFIG', {
        enabled: harvesterDesired,
        maxBufferedEvents: 4096,
      });
    }

    if (isEdge && localState === null) {
      console.warn(`[fleet] No DesiredState on disk for satellite ${sat.id}; skipping SYNC_INTERFACES/SYNC_ROUTES (nftables sync still sent)`);
      // Only the nftables sync applies here; fall through to the latch below.
    } else if (isEdge) {
      let interfaces: Array<{
        name: string;
        device: string;
        address?: string;
        gateway?: string;
        ipv6Mode?: string;
        mtu: number;
        enabled: boolean;
      }>;
      let enabledRoutes: Array<{ destination: string; gateway: string; device?: string }>;

      if (isHostedSubordinate && hostedEdgePlan && !fleetNode) {
        interfaces = [...hostedEdgePlan.interfaces];
        enabledRoutes = [...hostedEdgePlan.routes];
      } else {
        const wanDev = resolvedWanInterface;
        const lanDev = resolvedLanInterface;
        const wanAddress =
          fleetNode?.wanAddress ||
          (hostedEdge?.wan?.ipv4Mode === 'static' && hostedEdge.wan.ipv4Address
            ? hostedEdge.wan.ipv4Address
            : 'dhcp');
        const wanGateway =
          fleetNode?.wanGateway ||
          (hostedEdge?.wan?.ipv4Mode === 'static' ? hostedEdge.wan.ipv4Gateway : undefined);
        const lanAddress =
          fleetNode?.lanAddress || hostedEdge?.lan?.edgeAddress || '10.0.0.1/24';

        interfaces = [
          {
            name: 'wan',
            device: wanDev,
            address: wanAddress,
            ...(wanGateway ? { gateway: wanGateway } : {}),
            ipv6Mode: wanIpv6Mode,
            mtu: 1500,
            enabled: true,
          },
          {
            name: 'lan',
            device: lanDev,
            address: lanAddress,
            ipv6Mode: lanIpv6Mode,
            mtu: 1500,
            enabled: true,
          },
        ];

        if (fleetNode?.syncInterface && fleetNode?.syncAddress) {
          interfaces.push({
            name: 'sync',
            device: fleetNode.syncInterface,
            address: fleetNode.syncAddress,
            ipv6Mode: 'disabled',
            mtu: 1500,
            enabled: true,
          });
        }

        enabledRoutes = (localState?.routes ?? [])
          .filter((r) => r.enabled)
          .map((r) => {
            const rawIf = r.interface?.trim();
            let mappedDev = rawIf;
            if (rawIf === 'lan') mappedDev = resolvedLanInterface;
            else if (rawIf === 'wan') mappedDev = resolvedWanInterface;
            else if (rawIf === 'keepalivenet' && fleetNode?.syncInterface) mappedDev = fleetNode.syncInterface;
            else if (rawIf) {
              const matchedIf = (localState?.interfaces ?? []).find(
                (i) => i.name === rawIf || i.role === rawIf
              );
              if (matchedIf?.role === 'lan' || matchedIf?.name === 'lan') mappedDev = resolvedLanInterface;
              else if (matchedIf?.role === 'wan' || matchedIf?.name === 'wan') mappedDev = resolvedWanInterface;
            }
            return {
              destination: r.network,
              gateway: r.gateway,
              ...(mappedDev ? { device: mappedDev } : {}),
            };
          });
        if (enabledRoutes.length === 0 && Array.isArray(hostedEdge?.routes) && hostedEdge.routes.length > 0) {
          enabledRoutes = hostedEdge.routes.map((r) => ({
            destination: r.destination,
            gateway: r.gateway,
            device: resolvedLanInterface,
          }));
          if (!enabledRoutes.some((r) => r.destination === '10.0.3.0/24')) {
            enabledRoutes.push({ destination: '10.0.3.0/24', gateway: '10.46.49.2', device: resolvedLanInterface });
          }
        }
      }

      if (Array.isArray(mergedNode.zones)) {
        for (const z of mergedNode.zones) {
          if (z && typeof z.vlanId === 'number' && z.ipv4Cidr) {
            interfaces.push({
              name: z.name,
              device: `${resolvedLanInterface}.${z.vlanId}`,
              address: z.ipv4Cidr,
              ipv6Mode: z.ipv6Mode || 'delegated',
              mtu: 1500,
              enabled: true,
            });
          }
        }
      }

      // Hunt2 S2-5(c): interfaces/routes carry the revision too,
      // so the satellite can reject a stale replay of either.
      // Bughunt 2026-12-21 DI-07: these sends are no longer
      // fire-and-forget -- any failure fails the whole sync.
      let allSendsOk = true;
      if (sendToSatellite(sat, 'SYNC_INTERFACES', { interfaces }, { revision }) === null) {
        console.error(
          `[fleet] SYNC_INTERFACES send to satellite ${sat.id} failed; revision ${revision ?? 'unversioned'} NOT latched -- it stays retryable`,
        );
        allSendsOk = false;
      }

      if (fleetNode?.vrrp) {
        if (
          sendToSatellite(
            sat,
            'SYNC_VRRP',
            {
              enabled: Boolean(fleetNode.vrrp.enabled),
              vrid: fleetNode.vrrp.vrid ?? 51,
              interface: fleetNode.vrrp.interface || resolvedWanInterface,
              priority: fleetNode.vrrp.priority ?? 100,
              nopreempt: Boolean(fleetNode.vrrp.nopreempt),
              advertIntSec: fleetNode.vrrp.advertIntSec ?? 1,
              ...(fleetNode.vrrp.authPassword ? { authPassword: fleetNode.vrrp.authPassword } : {}),
              virtualIps: fleetNode.vrrp.virtualIps ?? [],
            },
            { revision },
          ) === null
        ) {
          console.error(
            `[fleet] SYNC_VRRP send to satellite ${sat.id} failed; revision ${revision ?? 'unversioned'} NOT latched -- it stays retryable`,
          );
          allSendsOk = false;
        }
      }

      const routesToDelete = computeRoutesToDelete(sat.lastSyncedRoutes ?? [], enabledRoutes);
      if (sendToSatellite(sat, 'SYNC_ROUTES', { routes: enabledRoutes, routesToDelete }, { revision }) !== null) {
        sat.lastSyncedRoutes = enabledRoutes;
        persistedSyncedRoutes[sat.id] = enabledRoutes;
        if (!persistSyncedRoutes(persistedSyncedRoutes)) {
          console.error(`[Fleet Manager] Synced-routes record for satellite ${sat.id} was NOT persisted to disk; route deletions for this satellite will be lost on controller restart.`);
        }
      } else {
        console.error(
          `[fleet] SYNC_ROUTES send to satellite ${sat.id} failed; revision ${revision ?? 'unversioned'} NOT latched -- it stays retryable`,
        );
        allSendsOk = false;
      }
      if (!allSendsOk) return false;
    }

    // Bughunt 2026-12-21 DI-07: latch only now -- every send for this
    // revision succeeded. A failed revision being retried (or superseded
    // by a newer one) is no longer retryable only once this dispatch
    // itself is fully sent.
    if (revision !== undefined) {
      const prevSent = highestSentSyncRevision.get(sat.id);
      if (prevSent === undefined || revision > prevSent) {
        highestSentSyncRevision.set(sat.id, revision);
      }
      const retryable = retryableFailedSyncRevision.get(sat.id);
      if (retryable !== undefined && retryable <= revision) {
        retryableFailedSyncRevision.delete(sat.id);
      }
    }
    return true;
  }

// Prometheus Metrics Definition
const prometheusRegistry = new promClient.Registry();

const satUptimeGauge = new promClient.Gauge({
  name: 'axonwall_satellite_uptime_seconds',
  help: 'Uptime of the satellite node in seconds',
  labelNames: ['satellite_id'],
  registers: [prometheusRegistry]
});

const satCpuGauge = new promClient.Gauge({
  name: 'axonwall_satellite_cpu_usage_percent',
  help: 'CPU usage of the satellite node',
  labelNames: ['satellite_id'],
  registers: [prometheusRegistry]
});

const satMemGauge = new promClient.Gauge({
  name: 'axonwall_satellite_memory_usage_percent',
  help: 'Memory usage of the satellite node',
  labelNames: ['satellite_id'],
  registers: [prometheusRegistry]
});

const satConnsGauge = new promClient.Gauge({
  name: 'axonwall_satellite_active_connections',
  help: 'Number of active netfilter tracked connections',
  labelNames: ['satellite_id'],
  registers: [prometheusRegistry]
});

const satRxBytesGauge = new promClient.Counter({
  name: 'axonwall_satellite_rx_bytes_total',
  help: 'Total received bytes on the satellite',
  labelNames: ['satellite_id'],
  registers: [prometheusRegistry]
});

const satTxBytesGauge = new promClient.Counter({
  name: 'axonwall_satellite_tx_bytes_total',
  help: 'Total transmitted bytes on the satellite',
  labelNames: ['satellite_id'],
  registers: [prometheusRegistry]
});

const satFlowsCounter = new promClient.Counter({
  name: 'axonwall_satellite_flow_events_total',
  help: 'Total stateless conntrack flow and firewall log records streamed from Edge NGFWs',
  labelNames: ['satellite_id'],
  registers: [prometheusRegistry]
});

// A local tracker to help track monotonic counters without errors when re-setting
const lastRxTxBytes = new Map<string, {rx: number, tx: number}>();
const headscaleRequestLimiter = createHeadscaleRequestLimiter();
const harvesterIngestLimiter = createHeadscaleRequestLimiter(20, 60_000);

function forwardHarvesterEventsToDaemon(
  satelliteId: string,
  site: string,
  events: unknown[],
): Promise<boolean> {
  return new Promise((resolve) => {
    const dirs = resolveControllerDirs();
    const agentToken = readAgentTokenValidated(dirs);
    const sanitized = events
      .slice(0, 256)
      .filter((e): e is Record<string, unknown> => Boolean(e) && typeof e === 'object' && !Array.isArray(e));
    const body = JSON.stringify({ satelliteId, site, events: sanitized });
    if (Buffer.byteLength(body, 'utf8') > 262144) {
      resolve(false);
      return;
    }
    const agentReq = http.request(
      {
        socketPath: dirs.agentSock,
        path: '/v1/security/threat-harvester/ingest-satellite',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body, 'utf8'),
          ...(agentToken ? { 'X-Axonwall-Agent-Token': agentToken } : {}),
        },
      },
      (agentRes) => {
        agentRes.resume();
        resolve((agentRes.statusCode ?? 500) >= 200 && (agentRes.statusCode ?? 500) < 300);
      },
    );
    agentReq.setTimeout(5000, () => {
      try { agentReq.destroy(); } catch {}
      resolve(false);
    });
    agentReq.on('error', () => resolve(false));
    agentReq.write(body);
    agentReq.end();
  });
}
const mcpAuthFailureLimiter = createMcpAuthFailureLimiter();
// Audit B10: per-client-IP auth-failure limiter for fleet-admin HTTP
// auth and /ws/satellite enrollment — the same 15 failures / 60 s
// sliding-window limiter as MCP auth failures. Successes are never
// counted.
const fleetAuthFailureLimiter = createMcpAuthFailureLimiter();


  // Set up an HTTP server for WebSocket upgrades and REST queries
  
  
  const controllerDirs = resolveControllerDirs();
  const certPath = controllerDirs.certPath;
  const keyPath = controllerDirs.keyPath;
  const caPath = controllerDirs.caPath;
  const fleetTokenFilePaths = [
    path.join(controllerDirs.varDir, 'fleet-tokens.json'),
    path.join(controllerDirs.etcDir, 'fleet-tokens.json'),
  ];
  const fleetCentralStore = new FleetCentralStore(
    path.join(controllerDirs.varDir, 'fleet-central.json')
  );
  const immutableVaultRegistry = new ImmutableVaultRegistry(controllerDirs.varDir);
  const stagedRolloutEngine = new StagedRolloutEngine(fleetCentralStore, {
    dispatchRevision: async (dispatch) => {
      const sat = activeSatellites.get(dispatch.nodeId);
      if (sat && sat.ws && sat.ws.readyState === WebSocket.OPEN) {
        const cmdId = sendToSatellite(sat, 'SYNC_REVISION', {
          revision: dispatch.revision,
          configDigest: dispatch.configDigest,
          subsystemHashes: dispatch.subsystemHashes,
          isRollback: dispatch.isRollback,
          rolloutId: dispatch.rolloutId,
          ring: dispatch.ring,
        });
        return { ok: cmdId !== null, ...(cmdId === null ? { error: 'Satellite dispatch failed' } : {}) };
      }
      const scope = fleetCentralStore.getNodeScope(dispatch.nodeId);
      if (scope) {
        return { ok: true };
      }
      return { ok: false, error: `Node "${dispatch.nodeId}" is not connected or registered` };
    },
    checkNodeHealth: async (nodeId, targetDigest, targetRevision) => {
      const scope = fleetCentralStore.getNodeScope(nodeId);
      if (!scope) {
        return { converged: false, healthy: false, error: `Node "${nodeId}" not found` };
      }
      const healthy = scope.health !== 'unhealthy';
      const digestMatch = scope.activeConfigDigest === targetDigest;
      const revMatch = scope.activeRevision === undefined || scope.activeRevision === targetRevision;
      return {
        converged: healthy && digestMatch && revMatch,
        healthy,
        activeDigest: scope.activeConfigDigest,
        activeRevision: scope.activeRevision,
      };
    },
  });

  const uiPort = opts?.uiPort ?? parseInt(process.env.UI_PORT || '3000', 10);
  const port = opts?.port ?? parseInt(process.env.CONTROLLER_PORT || '2966', 10);
  const listenHost = opts?.host ?? '0.0.0.0';
  const tlsConfig = ensureControllerTls(certPath, keyPath, caPath);
  // Audit B2: fail closed when TLS provisioning fails. A null
  // tlsConfig used to fall through to a plaintext HTTP server on
  // 0.0.0.0:2966 serving ZTP tokens and the fleet API in cleartext.
  // Plaintext is allowed only as an explicit non-production dev
  // choice: BOTH NODE_ENV !== 'production' AND
  // AXONWALL_INSECURE_HTTP=1 must be set. Otherwise exit non-zero.
  if (!tlsConfig) {
    const insecureDev = process.env.NODE_ENV !== 'production' && process.env.AXONWALL_INSECURE_HTTP === '1';
    if (!insecureDev) {
      console.error('[EluvixOS Controller] FATAL: TLS provisioning failed and insecure HTTP is not explicitly enabled for non-production development (requires NODE_ENV !== "production" AND AXONWALL_INSECURE_HTTP=1); refusing to serve fleet/ZTP traffic in plaintext. Exiting.');
      process.exit(1);
    }
    console.error('[EluvixOS Controller] WARNING: running WITHOUT TLS in explicit insecure development mode (NODE_ENV !== "production" and AXONWALL_INSECURE_HTTP=1). Fleet/ZTP traffic is plaintext — DEV/TEST ONLY, never production.');
  }
  const tlsState = {
    lastSignature: computeTlsFilesSignature(certPath, keyPath, caPath),
    hasFleetMtlsCa: Boolean(tlsConfig?.ca),
  };
  let server: net.Server | http.Server;
  let mainServer: https.Server | http.Server;
  let reloadTlsContext = (): boolean => false;
  let tlsRefreshTimer: NodeJS.Timeout | null = null;
  const requestHandlerInner = async (req: any, res: any) => {
    let pathname: string;
    try {
      pathname = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`).pathname;
    } catch {
      res.writeHead(400);
      res.end('Bad Request');
      return;
    }

    // Audit B35: security headers on every controller-originated
    // HTTPS response from this handler (fleet/MCP/UI-proxy alike).
    // Explicit per-route writeHead headers still win on conflict.
    setControllerSecurityHeaders(res);

    
    
    const resolveFleetAuthPrincipal = (
      req: any,
      res: any,
      requiredRole: FleetRole = 'viewer',
      targetOrgId?: string,
      targetSiteId?: string
    ): FleetPrincipal | null => {
      const clientIp = (req.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/i, '');
      if (fleetAuthFailureLimiter.isBlocked(clientIp)) {
        console.warn(`[EluvixOS Controller] Fleet auth rate-limited for ${clientIp}: too many failed attempts`);
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
        res.end(JSON.stringify({ error: 'Too many failed fleet authentication attempts; rate limited' }));
        return null;
      }
      if (tlsState.hasFleetMtlsCa) {
        const tlsSocket = req.socket as any;
        if (!tlsSocket || tlsSocket.authorized !== true) {
          fleetAuthFailureLimiter.recordFailure(clientIp, 401);
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Unauthorized: valid fleet mTLS client certificate required' }));
          return null;
        }
      }
      const token = req.headers['authorization']?.replace(/^Bearer\s+/i, '') as string | undefined;
      const resolved = resolveFleetPrincipal(token, process.env, fleetTokenFilePaths);
      if (!resolved.authenticated || !resolved.principal) {
        const status = resolved.status ?? 401;
        if (status === 401) {
          const limitOutcome = fleetAuthFailureLimiter.recordFailure(clientIp, 401);
          if (limitOutcome.shouldAudit) {
            console.warn(`[EluvixOS Controller] Fleet auth failures from ${clientIp}${limitOutcome.coalescedNotice ? ' (further failures coalesced/rate-limited)' : ''}`);
          }
        } else {
          console.error('[EluvixOS Controller] Fleet admin authentication unconfigured: AXONWALL_FLEET_ADMIN_TOKEN is not set; refusing fleet-admin request (no fallback to the ZTP enrollment token).');
        }
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: resolved.error || 'Unauthorized: Valid fleet bearer token required' }));
        return null;
      }
      const principal = resolved.principal;
      const effOrg = targetOrgId ? normalizeOrgId(targetOrgId) : principal.orgId;
      const authz = authorizeFleetAccess(principal, requiredRole, effOrg, targetSiteId);
      if (!authz.ok) {
        res.writeHead(authz.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: authz.error }));
        return null;
      }
      return principal;
    };

    const verifyFleetAuth = (req: any, res: any, requiredRole: FleetRole = 'operator'): boolean => {
      return resolveFleetAuthPrincipal(req, res, requiredRole) !== null;
    };

    const requireFleetPluginEnabled = (res: any): boolean => {
      if (!isFleetPluginPermitted()) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: "Forbidden: Plugin 'fleet-controller' is not enabled. Enable it in System -> Plugins." }));
        return false;
      }
      return true;
    };

    // Hunt2 S2-9: fleet-admin HTTP actions wrote no audit entries
    // at all. Record a pre-action intent entry (same HMAC chain
    // as MCP) and fail closed (503) when it cannot be recorded.
    const auditFleetAdminAction = (
      req: any,
      res: any,
      action: string,
      paramsSummary: Record<string, unknown>
    ): boolean => {
      const clientIp = (req.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/i, '');
      let recorded = false;
      try {
        recorded = recordMcpAuditEntry({
          keyId: 'fleet-admin',
          keyName: 'fleet-admin',
          agentType: 'fleet-admin-http',
          clientIp,
          toolName: action,
          requiredScope: 'fleet:admin',
          decision: 'allowed',
          paramsSummary: { _intent: true, ...paramsSummary },
        }).recorded;
      } catch {
        recorded = false;
      }
      if (!recorded) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Audit recording failed: fleet-admin action denied because it could not be recorded' }));
        return false;
      }
      return true;
    };

    // Hunt2 S2-3: an mTLS client cert alone used to authorize
    // image downloads with no identity binding. A cert now counts
    // only when its identity matches a known satellite (enrolled
    // registry or configured fleet node).
    const resolveMtlsSatelliteId = (req: any): string | null => {
      const tlsSocket = req.socket as any;
      if (!tlsState.hasFleetMtlsCa || tlsSocket?.authorized !== true) return null;
      let peerCert: any = null;
      try {
        peerCert = tlsSocket.getPeerCertificate?.();
      } catch {
        return null;
      }
      if (!peerCert) return null;
      const knownIds = new Set<string>(Array.from(activeSatellites.keys()));
      for (const node of loadLocalDesiredState()?.fleet?.nodes ?? []) {
        if (node.id) knownIds.add(node.id.toLowerCase());
      }
      for (const satId of knownIds) {
        if (verifySatellitePeerCertIdentity(peerCert, satId)) return satId;
      }
      return null;
    };

    const certMatchesKnownSatellite = (req: any): boolean => resolveMtlsSatelliteId(req) !== null;

    // Hunt2 S2-12: AXONWALL_EDGE_IMAGES_DIR is validated (the
    // packaged default /usr/lib/eluvixos/edge stays allowed).
    const resolveEdgeImagesDir = (): string =>
      validateEnvPath('AXONWALL_EDGE_IMAGES_DIR', process.env.AXONWALL_EDGE_IMAGES_DIR, 'dir', [
        '/usr/lib/eluvixos',
      ]) ?? '/usr/lib/eluvixos/edge';

    const isMcpPluginPermitted = (): { enabled: boolean; reason?: string } => {
      const status = getMcpServerStatus();
      if (!status.enabled) {
        return { enabled: false, reason: status.disabledReason };
      }
      const envMcp = process.env.AXONWALL_MCP_ENABLED?.toLowerCase();
      if (envMcp === 'true' || envMcp === '1') {
        return { enabled: true };
      }
      const st = loadLocalDesiredState();
      if (st && !isPluginEnabled('mcp-ai-control', st)) {
        const explicitDisable =
          st.plugins?.some((p) => p.id === 'mcp-ai-control' && p.enabled === false) ||
          st.mcp?.enabled === false;
        if (explicitDisable || status.source !== 'settings_file') {
          return { enabled: false, reason: "Plugin 'mcp-ai-control' is not enabled." };
        }
      }
      return { enabled: true };
    };

    if (pathname === '/metrics' && req.method === 'GET') {
      // Metrics disclose fleet size, versions and traffic counters: they
      // require BOTH a client certificate verified against a configured
      // local fleet CA (never Node's default public root CA store) AND
      // the fleet-admin token (Audit B24: a cert alone is not enough).
      // With no fleet-admin token configured, verifyFleetAuth denies
      // (503), so /metrics is denied.
      const tlsSocket = req.socket as any;
      if (!isMetricsMtlsAuthorized(tlsSocket, tlsState.hasFleetMtlsCa)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized: Valid fleet mTLS client certificate required' }));
        return;
      }
      if (!verifyFleetAuth(req, res)) return;
      prometheusRegistry.metrics().then((metricsStr) => {
        res.writeHead(200, { 'Content-Type': prometheusRegistry.contentType });
        res.end(metricsStr);
      }).catch(() => {
        if (!res.headersSent) {
          res.writeHead(500);
          res.end('Internal Server Error');
        }
      });
      return;
    }

    // --- D26: Eluvixos Fleet Central GA Routes (/api/fleet/*) ---
    if (pathname.startsWith('/api/fleet/')) {
      const readJsonBody = (maxBytes = 131072): Promise<any> =>
        new Promise((resolve, reject) => {
          let body = '';
          let aborted = false;
          req.on('data', (chunk: any) => {
            if (aborted) return;
            body += chunk.toString();
            if (body.length > maxBytes) {
              aborted = true;
              res.writeHead(413, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'Payload too large' }));
              req.destroy();
              reject(new Error('payload_too_large'));
            }
          });
          req.on('end', () => {
            if (aborted) return;
            try {
              resolve(body.trim() ? JSON.parse(body) : {});
            } catch {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'Invalid JSON' }));
              reject(new Error('invalid_json'));
            }
          });
        });

      let reqUrl: URL;
      try {
        reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Bad Request' }));
        return;
      }
      const qOrg = reqUrl.searchParams.get('org') || reqUrl.searchParams.get('orgId') || undefined;
      const qSite = reqUrl.searchParams.get('site') || reqUrl.searchParams.get('siteId') || undefined;

      const syncLiveSatellitesIntoStore = () => {
        const localNodes = loadLocalDesiredState()?.fleet?.nodes ?? [];
        for (const [id, sat] of activeSatellites.entries()) {
          const cfgNode = localNodes.find((n: any) => n.id?.toLowerCase() === id.toLowerCase()) as any;
          if (!fleetCentralStore.getNodeScope(id)) {
            fleetCentralStore.registerNodeScope({
              nodeId: sat.id,
              orgId: normalizeOrgId(cfgNode?.orgId),
              siteId: normalizeSiteId(cfgNode?.siteId),
              clusterId: cfgNode?.clusterId,
              ring: cfgNode?.ring,
              lastHeartbeatAt: sat.lastSeen,
              health: sat.ws && sat.ws.readyState === WebSocket.OPEN ? 'healthy' : 'unknown',
            });
          } else {
            const existing = fleetCentralStore.getNodeScope(id)!;
            existing.lastHeartbeatAt = sat.lastSeen || existing.lastHeartbeatAt;
            if (sat.ws && sat.ws.readyState === WebSocket.OPEN && existing.health === 'unknown') {
              existing.health = 'healthy';
            }
          }
        }
      };

      if (pathname === '/api/fleet/orgs' && req.method === 'GET') {
        const principal = resolveFleetAuthPrincipal(req, res, 'viewer');
        if (!principal || !requireFleetPluginEnabled(res)) return;
        const orgs = Array.from(fleetCentralStore.organizations.values()).filter(
          (o) => principal.isGlobalAdmin || o.id === principal.orgId
        );
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ organizations: orgs }));
        return;
      }

      if (pathname === '/api/fleet/orgs' && req.method === 'POST') {
        const principal = resolveFleetAuthPrincipal(req, res, 'owner');
        if (!principal || !requireFleetPluginEnabled(res)) return;
        try {
          const payload = await readJsonBody();
          const orgId = normalizeOrgId(payload.id ?? payload.orgId);
          if (!isValidScopeId(orgId)) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Invalid org id' }));
            return;
          }
          if (!principal.isGlobalAdmin && orgId !== principal.orgId) {
            res.writeHead(403, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Forbidden: cross-organization access denied' }));
            return;
          }
          const org = fleetCentralStore.ensureOrg(orgId, payload.name);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ organization: org }));
        } catch {
          // Response already written
        }
        return;
      }

      if (pathname === '/api/fleet/sites' && req.method === 'GET') {
        const principal = resolveFleetAuthPrincipal(req, res, 'viewer', qOrg);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        const effOrg = qOrg ? normalizeOrgId(qOrg) : principal.orgId;
        const sites = Array.from(fleetCentralStore.sites.values()).filter((s) => {
          if (s.orgId !== effOrg && !(principal.isGlobalAdmin && !qOrg)) return false;
          if (!principal.isGlobalAdmin && principal.siteIds?.length && !principal.siteIds.includes(s.id)) return false;
          return true;
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ sites }));
        return;
      }

      if (pathname === '/api/fleet/sites' && req.method === 'POST') {
        let payload: any;
        try {
          payload = await readJsonBody();
        } catch {
          return;
        }
        const orgId = normalizeOrgId(payload.orgId ?? payload.org ?? qOrg);
        const siteId = normalizeSiteId(payload.id ?? payload.siteId ?? payload.site);
        const principal = resolveFleetAuthPrincipal(req, res, 'admin', orgId);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        if (!isValidScopeId(orgId) || !isValidScopeId(siteId)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid orgId or siteId' }));
          return;
        }
        const site = fleetCentralStore.ensureSite(orgId, siteId, payload.name);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ site }));
        return;
      }

      if (pathname === '/api/fleet/nodes' && req.method === 'GET') {
        const principal = resolveFleetAuthPrincipal(req, res, 'viewer', qOrg, qSite);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        syncLiveSatellitesIntoStore();
        const effOrg = qOrg ? normalizeOrgId(qOrg) : principal.orgId;
        const nodes = fleetCentralStore
          .listNodes({ orgId: principal.isGlobalAdmin && !qOrg ? undefined : effOrg, siteId: qSite })
          .filter((n) => principal.isGlobalAdmin || !principal.siteIds?.length || principal.siteIds.includes(n.siteId));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ nodes }));
        return;
      }

      if (pathname === '/api/fleet/nodes' && req.method === 'POST') {
        let payload: any;
        try {
          payload = await readJsonBody();
        } catch {
          return;
        }
        const orgId = normalizeOrgId(payload.orgId ?? payload.org ?? qOrg);
        const siteId = normalizeSiteId(payload.siteId ?? payload.site ?? qSite);
        const principal = resolveFleetAuthPrincipal(req, res, 'operator', orgId, siteId);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        if (!payload.nodeId || typeof payload.nodeId !== 'string') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'nodeId is required' }));
          return;
        }
        const existing = fleetCentralStore.getNodeScope(payload.nodeId);
        if (existing && !principal.isGlobalAdmin && existing.orgId !== principal.orgId) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Forbidden: node belongs to another organization' }));
          return;
        }
        const node = fleetCentralStore.registerNodeScope({
          nodeId: payload.nodeId.trim(),
          orgId,
          siteId,
          clusterId: payload.clusterId,
          ring: payload.ring,
          activeConfigDigest: payload.activeConfigDigest,
          subsystemHashes: payload.subsystemHashes,
          activeRevision: typeof payload.activeRevision === 'number' ? payload.activeRevision : undefined,
          lastHeartbeatAt: payload.lastHeartbeatAt || new Date().toISOString(),
          health: payload.health,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ node }));
        return;
      }

      if (pathname === '/api/fleet/pairings' && req.method === 'GET') {
        const principal = resolveFleetAuthPrincipal(req, res, 'viewer', qOrg, qSite);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        const effOrg = qOrg ? normalizeOrgId(qOrg) : principal.orgId;
        const pairings = fleetCentralStore
          .listPairingSessions({
            orgId: principal.isGlobalAdmin && !qOrg ? undefined : effOrg,
            siteId: qSite,
          })
          .filter((p) => principal.isGlobalAdmin || !principal.siteIds?.length || principal.siteIds.includes(p.siteId));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ pairings }));
        return;
      }

      if (pathname === '/api/fleet/pairings' && req.method === 'POST') {
        let payload: any;
        try {
          payload = await readJsonBody();
        } catch {
          return;
        }
        const orgId = normalizeOrgId(payload.orgId ?? payload.org ?? qOrg);
        const siteId = normalizeSiteId(payload.siteId ?? payload.site ?? qSite);
        const principal = resolveFleetAuthPrincipal(req, res, 'operator', orgId, siteId);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        const pairing = fleetCentralStore.createPairingSession({
          orgId,
          siteId,
          createdBy: principal.id,
          ttlSeconds: typeof payload.ttlSeconds === 'number' ? payload.ttlSeconds : undefined,
          label: typeof payload.label === 'string' ? payload.label : undefined,
        });
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ pairing }));
        return;
      }

      if (pathname === '/api/fleet/revisions' && req.method === 'GET') {
        const principal = resolveFleetAuthPrincipal(req, res, 'viewer', qOrg, qSite);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        const effOrg = qOrg ? normalizeOrgId(qOrg) : principal.orgId;
        const fallbackSite =
          !principal.isGlobalAdmin && principal.siteIds?.length
            ? normalizeSiteId(principal.siteIds[0])
            : DEFAULT_SITE_ID;
        const effSite = qSite ? normalizeSiteId(qSite) : fallbackSite;
        const nodeId = reqUrl.searchParams.get('nodeId') || undefined;
        const desired = fleetCentralStore.getEffectiveDesiredRevision(effOrg, effSite, nodeId) ?? null;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ desired }));
        return;
      }

      if (pathname === '/api/fleet/revisions' && req.method === 'POST') {
        let payload: any;
        try {
          payload = await readJsonBody();
        } catch {
          return;
        }
        const orgId = normalizeOrgId(payload.orgId ?? payload.org ?? qOrg);
        const siteId = normalizeSiteId(payload.siteId ?? payload.site ?? qSite);
        const principal = resolveFleetAuthPrincipal(req, res, 'admin', orgId, siteId);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        if (typeof payload.revision !== 'number' || !payload.configDigest) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'revision (number) and configDigest (string) are required' }));
          return;
        }
        const desired = fleetCentralStore.setDesiredRevision({
          orgId,
          siteId,
          nodeId: typeof payload.nodeId === 'string' ? payload.nodeId : undefined,
          revision: payload.revision,
          configDigest: String(payload.configDigest),
          subsystemHashes: payload.subsystemHashes,
          updatedBy: principal.id,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ desired }));
        return;
      }

      if (pathname === '/api/fleet/drift' && req.method === 'GET') {
        const principal = resolveFleetAuthPrincipal(req, res, 'viewer', qOrg, qSite);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        syncLiveSatellitesIntoStore();
        const effOrg = qOrg ? normalizeOrgId(qOrg) : principal.orgId;
        const staleParam = reqUrl.searchParams.get('staleThresholdMs');
        const staleThresholdMs = staleParam && Number.isFinite(Number(staleParam)) ? Number(staleParam) : undefined;
        const report = fleetCentralStore.computeFleetDrift({
          orgId: effOrg,
          siteId: qSite,
          allowedSiteIds:
            !principal.isGlobalAdmin && principal.siteIds?.length ? principal.siteIds : undefined,
          staleThresholdMs,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(report));
        return;
      }

      if (pathname === '/api/fleet/rollouts' && req.method === 'GET') {
        const principal = resolveFleetAuthPrincipal(req, res, 'viewer', qOrg, qSite);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        const effOrg = qOrg ? normalizeOrgId(qOrg) : principal.orgId;
        const rollouts = stagedRolloutEngine
          .listRollouts({
            orgId: principal.isGlobalAdmin && !qOrg ? undefined : effOrg,
            siteId: qSite,
          })
          .filter((r) => principal.isGlobalAdmin || !principal.siteIds?.length || principal.siteIds.includes(r.siteId));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ rollouts }));
        return;
      }

      if (pathname === '/api/fleet/rollouts' && req.method === 'POST') {
        let payload: any;
        try {
          payload = await readJsonBody();
        } catch {
          return;
        }
        const orgId = normalizeOrgId(payload.orgId ?? payload.org ?? qOrg);
        const siteId = normalizeSiteId(payload.siteId ?? payload.site ?? qSite);
        const principal = resolveFleetAuthPrincipal(req, res, 'operator', orgId, siteId);
        if (!principal || !requireFleetPluginEnabled(res)) return;
        if (typeof payload.targetRevision !== 'number' || !payload.targetDigest || !payload.rings) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'targetRevision, targetDigest, and rings are required' }));
          return;
        }
        const rollout = stagedRolloutEngine.createRollout({
          id: payload.id,
          orgId,
          siteId,
          targetRevision: payload.targetRevision,
          targetDigest: String(payload.targetDigest),
          targetSubsystemHashes: payload.targetSubsystemHashes,
          previousVerifiedRevision: payload.previousVerifiedRevision,
          previousConfigDigest: payload.previousConfigDigest,
          previousSubsystemHashes: payload.previousSubsystemHashes,
          rings: payload.rings,
          healthGateTimeoutMs: payload.healthGateTimeoutMs,
          pollIntervalMs: payload.pollIntervalMs,
          maxFailureCount: payload.maxFailureCount,
          maxFailureRatio: payload.maxFailureRatio,
          createdBy: principal.id,
        });
        if (payload.autoRun !== false) {
          const result = await stagedRolloutEngine.runRollout(rollout.id);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ rollout: result }));
          return;
        }
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ rollout }));
        return;
      }

      const rolloutMatch = pathname.match(/^\/api\/fleet\/rollouts\/([^/]+)(?:\/(pause|rollback))?$/);
      if (rolloutMatch) {
        const rolloutId = decodeURIComponent(rolloutMatch[1]);
        const action = rolloutMatch[2];
        const existing = stagedRolloutEngine.getRollout(rolloutId);
        const requiredRole: FleetRole = action ? 'operator' : 'viewer';
        const principal = resolveFleetAuthPrincipal(
          req,
          res,
          requiredRole,
          existing?.orgId ?? qOrg,
          existing?.siteId ?? qSite
        );
        if (!principal || !requireFleetPluginEnabled(res)) return;
        if (!existing) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: `Rollout "${rolloutId}" not found` }));
          return;
        }
        if (!action && req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ rollout: existing }));
          return;
        }
        if (action === 'pause' && req.method === 'POST') {
          let payload: any = {};
          try {
            payload = await readJsonBody();
          } catch {
            return;
          }
          const updated = stagedRolloutEngine.pauseRollout(rolloutId, payload.reason);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ rollout: updated }));
          return;
        }
        if (action === 'rollback' && req.method === 'POST') {
          let payload: any = {};
          try {
            payload = await readJsonBody();
          } catch {
            return;
          }
          const updated = await stagedRolloutEngine.abortAndRollbackRollout(rolloutId, payload.reason);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ rollout: updated }));
          return;
        }
      }

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not Found' }));
      return;
    }

    if (pathname === '/api/v1/fleet/flows' && req.method === 'GET') {
      if (!verifyFleetAuth(req, res, 'viewer') || !requireFleetPluginEnabled(res)) return;
      const nodesData: Record<string, { flows: any[]; firewallLogs: any[]; lastSeen: string }> = {};
      for (const [id, sat] of activeSatellites.entries()) {
        nodesData[id] = {
          flows: sat.edgeFlows || [],
          firewallLogs: sat.edgeFirewallLogs || [],
          lastSeen: sat.lastSeen,
        };
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ nodes: nodesData }));
      return;
    }

    if (pathname === '/api/v1/fleet/block' && req.method === 'POST') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (body.length > 65536) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
          return;
        }
      });
      req.on('end', () => {
        if (aborted) return;
        try {
          const payload = JSON.parse(body);
          const validation = validateFleetBlockTarget(payload);
          if (!validation.ok) {
            res.writeHead(validation.status, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: validation.error }));
          }
          const { target, isMac } = validation;
          // Hunt2 S2-13: a negative/non-finite ttlSeconds is a
          // client error, never a permanent block. Explicit 0 (or
          // absent) remains the only permanent form.
          if (
            payload?.ttlSeconds !== undefined &&
            payload?.ttlSeconds !== null &&
            payload?.ttlSeconds !== '' &&
            (!Number.isFinite(Number(payload.ttlSeconds)) || Number(payload.ttlSeconds) < 0)
          ) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: 'ttlSeconds must be a non-negative number (0 = permanent)' }));
          }
          if (!auditFleetAdminAction(req, res, 'fleet:block', { target, isMac, ttlSeconds: payload?.ttlSeconds ?? 0 })) return;
          // B-H1 (round 3): the TTL travels in the BLOCK_TARGET
          // envelope so the satellite expires its block on the same
          // boundary as the hub lease. 0 means no expiry (explicit
          // permanent block, as before).
          const ttlSeconds = parseFleetBlockTtl(payload);

          console.log(`[Fleet Manager] AI Copilot requested global block for: ${target} (isMac: ${isMac}, ttlSeconds: ${ttlSeconds})`);

          // B-M2 (round 3): route through sendToSatellite so the
          // BLOCK_TARGET carries a commandId and the satellite's
          // COMMAND_ACK correlates to this send (the pending-command
          // sweep flags a missing ack). The old raw ws.send counted
          // bytes buffered into the socket as "notified" with no
          // correlation at all. Counted only when dispatched.
          let count = 0;
          for (const sat of activeSatellites.values()) {
            if (sendToSatellite(sat, 'BLOCK_TARGET', { target, isMac, ttlSeconds }) !== null) {
              count++;
            }
          }

          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            success: true,
            notifiedSatellites: count,
            ttlSeconds,
            ...(ttlSeconds > 0 ? { expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString() } : {}),
          }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }

    // B-H1 (round 3): the unblock half of /fleet/block. Before this
    // endpoint there was no UNBLOCK_TARGET message, no fleet-unblock
    // call, and no TTL anywhere in the fleet-block path, so a
    // hub lease that expired (or was reverted/flushed) left every
    // satellite blocking the target forever. Same target
    // validation as /fleet/block; the satellite removes the set
    // element and cancels any pending expiry for it.
    if (pathname === '/api/v1/fleet/unblock' && req.method === 'POST') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (body.length > 65536) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
          return;
        }
      });
      req.on('end', () => {
        if (aborted) return;
        try {
          const payload = JSON.parse(body);
          const validation = validateFleetBlockTarget(payload, { allowBroadPrefix: true });
          if (!validation.ok) {
            res.writeHead(validation.status, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: validation.error }));
          }
          const { target, isMac } = validation;

          if (!auditFleetAdminAction(req, res, 'fleet:unblock', { target, isMac })) return;
          console.log(`[Fleet Manager] AI Copilot requested global unblock for: ${target} (isMac: ${isMac})`);

          let count = 0;
          for (const sat of activeSatellites.values()) {
            if (sendToSatellite(sat, 'UNBLOCK_TARGET', { target, isMac }) !== null) {
              count++;
            }
          }

          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: true, notifiedSatellites: count }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }

    if (pathname === '/api/v1/fleet/satellites' && req.method === 'GET') {
      if (!verifyFleetAuth(req, res, 'viewer') || !requireFleetPluginEnabled(res)) return;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      // Exclude ws and wgPrivateKey from JSON
      const satellitesData = Array.from(activeSatellites.values()).map(s => {
        const { ws, wgPrivateKey, ...rest } = s;
        return rest;
      });
      res.end(JSON.stringify({
        totalConnected: Array.from(activeSatellites.values()).filter(s => s.ws && s.ws.readyState === WebSocket.OPEN).length,
        totalEnrolled: activeSatellites.size,
        satellites: satellitesData,
      }));
      return;
    }

    if (pathname === '/api/v1/fleet/ha-transition' && req.method === 'POST') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (body.length > 65536) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
          return;
        }
      });
      req.on('end', () => {
        if (aborted) return;
        try {
          const payload = body ? JSON.parse(body) : {};
          // B-H2a/B-M6: validate role/MAC/VIP before any broadcast;
          // the fleet LAN address is the only non-explicit VIP source.
          const fleetLanVip = loadLocalDesiredState()?.hostedEdge?.lan?.edgeAddress;
          const validation = validateHaTransition(payload, fleetLanVip);
          if (!validation.ok) {
            res.writeHead(validation.status || 400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: validation.error }));
            return;
          }
          const msgType = validation.transition!;
          const normalizedRole = validation.role!;
          const sharedWanMac = validation.sharedWanMac;
          const lanVip = validation.lanVip;
          const targetId = validation.satelliteId || '';
          if (!auditFleetAdminAction(req, res, 'fleet:ha-transition', { transition: msgType, role: normalizedRole, satelliteId: targetId || null })) return;

          // B-M6: a named target that matches no connected satellite
          // must not report success with zero notified.
          if (targetId) {
            const target = activeSatellites.get(targetId);
            if (!target || !target.ws || target.ws.readyState !== WebSocket.OPEN) {
              res.writeHead(404, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ success: false, error: `No connected satellite matches satelliteId "${targetId}"`, notifiedEdges: 0 }));
              return;
            }
            let demoted = 0;
            // B-H2b: demote the previously active edge before
            // promoting the new one, so two edges never hold the
            // same VIP / shared WAN MAC at once. The previous edge
            // is the persisted record, so this works across a
            // controller restart and an active-edge flap.
            if (msgType === 'PROMOTE' && activeHaEdgeId && activeHaEdgeId !== targetId) {
              const previous = activeSatellites.get(activeHaEdgeId);
              if (previous && sendHaTransition(previous, 'DEMOTE', 'standby', sharedWanMac, lanVip)) demoted++;
            }
            const notified = sendHaTransition(target, msgType, normalizedRole, sharedWanMac, lanVip) ? 1 : 0;
            if (msgType === 'PROMOTE' && notified === 1) setActiveHaEdge(targetId, sharedWanMac, lanVip);
            if (msgType === 'DEMOTE' && activeHaEdgeId === targetId) setActiveHaEdge(null);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, transition: msgType, role: normalizedRole, notifiedEdges: notified, demotedEdges: demoted }));
            return;
          }

          // Untargeted DEMOTE is the safe direction (stand down all
          // edges); untargeted PROMOTE is unreachable here because
          // validation requires a satelliteId for PROMOTE.
          // B2-L1: match on the derived role only. The id prefix is
          // a fallback inside deriveSatelliteRole, not a role: a
          // node configured as 'satellite' but named 'edge-*' must
          // never receive DEMOTE (the satellite's Demote admin-downs
          // its WAN, which for a plain satellite is its uplink).
          let notified = 0;
          for (const sat of activeSatellites.values()) {
            const isTarget = sat.role === 'edge-ngfw';
            if (isTarget && sendHaTransition(sat, msgType, normalizedRole, sharedWanMac, lanVip)) notified++;
          }
          if (msgType === 'DEMOTE') setActiveHaEdge(null);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: true, transition: msgType, role: normalizedRole, notifiedEdges: notified }));
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }

    if (pathname === '/api/v1/fleet/kexec/image' && req.method === 'GET') {
      // Hunt2 S2-3: any authorized cert used to bypass fleet-admin
      // AND the fleet-plugin check. Now: plugin check always, and
      // either a cert bound to a known satellite or fleet-admin.
      if (!requireFleetPluginEnabled(res)) return;
      if (!certMatchesKnownSatellite(req) && !verifyFleetAuth(req, res)) return;
      if (inFlightImageDownloads >= MAX_CONCURRENT_IMAGE_DOWNLOADS) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '5' });
        res.end(JSON.stringify({ error: 'Too many concurrent image downloads' }));
        return;
      }
      const reqUrl = new URL(req.url || '/', 'https://localhost');
      const sha256 = (reqUrl.searchParams.get('sha256') || '').toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(sha256)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Valid 64-char hex sha256 query parameter is required' }));
        return;
      }
      const cachePath = path.join('/var/lib/eluvixos/kexec-cache', `${sha256}.efi`);
      let stat: fs.Stats;
      try {
        // Hunt2 S2-3: lstat + regular-file check — symlinks in the
        // cache dir used to be followed to arbitrary files.
        stat = fs.lstatSync(cachePath);
        if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('not a regular file');
      } catch {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Cached kexec image not found' }));
        return;
      }
      inFlightImageDownloads++;
      res.on('close', () => { inFlightImageDownloads--; });
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': stat.size,
      });
      fs.createReadStream(cachePath).pipe(res);
      return;
    }

    if (pathname === '/api/v1/fleet/kexec' && req.method === 'POST') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (body.length > 65536) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
          return;
        }
      });
      req.on('end', () => {
        if (aborted) return;
        try {
          const payload = body ? JSON.parse(body) : {};
          const validation = validateKexecUpdatePayload(payload);
          if (!validation.ok) {
            res.writeHead(validation.status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: validation.error }));
            return;
          }
          const target = activeSatellites.get(validation.satelliteId);
          if (!target || !target.ws || target.ws.readyState !== WebSocket.OPEN) {
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                success: false,
                error: `No connected satellite matches satelliteId "${validation.satelliteId}"`,
              })
            );
            return;
          }
          if (!auditFleetAdminAction(req, res, 'fleet:kexec', { satelliteId: validation.satelliteId, sha256: validation.sha256, dryRun: validation.dryRun })) return;
          const commandId = sendToSatellite(target, 'KEXEC_UPDATE', {
            imageUrl: validation.imageUrl,
            sha256: validation.sha256,
            ...(validation.cmdline !== undefined ? { cmdline: validation.cmdline } : {}),
            ...(validation.signatureBase64 !== undefined ? { signatureBase64: validation.signatureBase64 } : {}),
            dryRun: validation.dryRun,
            ...(validation.persistEsp !== undefined ? { persistEsp: validation.persistEsp } : {}),
            ...(validation.targetSlot !== undefined ? { targetSlot: validation.targetSlot } : {}),
          });
          if (!commandId) {
            res.writeHead(502, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: 'Failed to send KEXEC_UPDATE to satellite socket' }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              success: true,
              satelliteId: validation.satelliteId,
              commandId,
              dryRun: validation.dryRun,
            })
          );
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }

    if (pathname === '/api/v1/fleet/uki-images' && req.method === 'GET') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      const edgeBaseDir = resolveEdgeImagesDir();
      // Hunt2 S2-3: hashes are streamed + cached
      // (hashImageFileStreaming), never a synchronous whole-image
      // read+hash of every image per list request.
      void (async () => {
        const images: Array<{ relPath: string; slot?: string; filename: string; sizeBytes: number; sha256: string }> = [];
        for (const sub of ['', 'slot-A', 'slot-B']) {
          const dirPath = sub ? path.join(edgeBaseDir, sub) : edgeBaseDir;
          let entries: string[] = [];
          try {
            if (!fs.existsSync(dirPath)) continue;
            entries = fs.readdirSync(dirPath);
          } catch {
            continue;
          }
          for (const entry of entries) {
            if (!/^axonwall-edge-[a-zA-Z0-9._-]+\.efi$/.test(entry)) continue;
            const fullPath = path.join(dirPath, entry);
            try {
              const st = fs.lstatSync(fullPath);
              if (!st.isFile() || st.isSymbolicLink()) continue;
              const sha256 = await hashImageFileStreaming(fullPath);
              images.push({
                relPath: sub ? `${sub}/${entry}` : entry,
                ...(sub ? { slot: sub.replace('slot-', '') } : {}),
                filename: entry,
                sizeBytes: st.size,
                sha256,
              });
            } catch {}
          }
        }
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: true, images }));
        }
      })();
      return;
    }

    if (pathname.startsWith('/api/v1/fleet/uki-images/') && req.method === 'GET') {
      if (!requireFleetPluginEnabled(res)) return;
      // Hunt2 S2-3: a client cert counts only when bound to a
      // known satellite identity (not any fleet-CA cert). The
      // shared ZTP token path remains for pre-enrollment
      // provisioning (operator provisioning #173) but is now
      // concurrency-capped and streamed below.
      const hasBoundMtlsClient = certMatchesKnownSatellite(req);
      const presentedZtp = (req.headers['x-axonwall-ztp-token'] as string) || '';
      const expectedZtp = process.env.AXONWALL_ZTP_TOKEN || '';
      const hasValidZtp = Boolean(expectedZtp && presentedZtp && secureTokenEquals(presentedZtp, expectedZtp));
      if (!hasBoundMtlsClient && !hasValidZtp) {
        if (!verifyFleetAuth(req, res)) return;
      }
      if (inFlightImageDownloads >= MAX_CONCURRENT_IMAGE_DOWNLOADS) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '5' });
        res.end(JSON.stringify({ error: 'Too many concurrent image downloads' }));
        return;
      }
      // Hunt2 S2-4: malformed percent-encoding threw URIError
      // uncaught and crashed the controller.
      let relRaw: string;
      try {
        relRaw = decodeURIComponent(pathname.slice('/api/v1/fleet/uki-images/'.length));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid UKI image filename encoding' }));
        return;
      }
      if (!/^(?:slot-[AB]\/)?axonwall-edge-[a-zA-Z0-9._-]+\.efi$/.test(relRaw)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid UKI image filename' }));
        return;
      }
      const edgeBaseDir = path.resolve(resolveEdgeImagesDir());
      const targetFile = path.resolve(edgeBaseDir, relRaw);
      if (!targetFile.startsWith(edgeBaseDir + path.sep)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden path' }));
        return;
      }
      let st: fs.Stats;
      try {
        st = fs.lstatSync(targetFile);
        if (!st.isFile() || st.isSymbolicLink()) throw new Error('not a regular file');
      } catch {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'UKI image not found' }));
        return;
      }
      // Hunt2 S2-3: stream the image; hash via the streaming
      // cache. No synchronous whole-image buffer on the event loop.
      inFlightImageDownloads++;
      res.on('close', () => { inFlightImageDownloads--; });
      void hashImageFileStreaming(targetFile)
        .then((sha256) => {
          if (res.writableEnded) return;
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(st.size),
            'X-Axonwall-Sha256': sha256,
          });
          fs.createReadStream(targetFile).pipe(res);
        })
        .catch(() => {
          if (!res.headersSent && !res.writableEnded) {
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'UKI image not found' }));
          } else {
            res.destroy();
          }
        });
      return;
    }

    if (pathname === '/api/v1/fleet/harvester/ingest' && req.method === 'POST') {
      const certSatId = resolveMtlsSatelliteId(req);
      if (!certSatId) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized: valid fleet mTLS client certificate required' }));
        return;
      }
      if (!harvesterIngestLimiter.allow(certSatId)) {
        res.writeHead(429, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Rate limit exceeded' }));
        return;
      }
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (Buffer.byteLength(body, 'utf8') > 262144) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
        }
      });
      req.on('end', () => {
        if (aborted) return;
        let parsed: any = null;
        try {
          parsed = JSON.parse(body || '{}');
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
          return;
        }
        const events = Array.isArray(parsed?.events) ? parsed.events : [];
        const localState = readCachedDesiredStateBestEffort();
        const fleetNode = localState?.fleet?.nodes?.find((n) => n.id.toLowerCase() === certSatId);
        const site = (fleetNode as any)?.site || os.hostname();
        void forwardHarvesterEventsToDaemon(certSatId, site, events).then((ok) => {
          res.writeHead(ok ? 200 : 502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: ok, satelliteId: certSatId, accepted: Math.min(events.length, 256) }));
        });
      });
      return;
    }

    if (pathname.startsWith('/api/v1/fleet/edge-vault')) {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      const sendJSON = (status: number, payload: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      };
      const readBodyJSON = (): Promise<any> => new Promise((resolve, reject) => {
        let raw = '';
        req.on('data', (chunk: any) => {
          raw += chunk.toString();
          if (Buffer.byteLength(raw, 'utf8') > 8 * 1024 * 1024) {
            req.destroy();
            reject(new Error('Payload too large'));
          }
        });
        req.on('end', () => {
          try { resolve(JSON.parse(raw || '{}')); } catch { reject(new Error('Invalid JSON')); }
        });
        req.on('error', reject);
      });
      const makeTransport = (satelliteId: string): VaultTransportFn | null => {
        const target = findSubordinateEdgeSatellite(satelliteId);
        if (!target || !target.ws || target.ws.readyState !== WebSocket.OPEN) return null;
        return async (method, apiPath, body) => {
          const ack = await sendAndAwaitSatelliteAck(
            target,
            'UKI_API_REQUEST',
            { method, path: apiPath, ...(body !== undefined ? { body } : {}) },
            20000,
          );
          if (!ack.success || !ack.data || typeof ack.data !== 'object') {
            return { status: 502, body: { error: ack.error || 'UKI tunnel request failed' } };
          }
          const tResp = ack.data as { status?: number; body?: unknown };
          return { status: tResp.status ?? 200, body: tResp.body ?? null };
        };
      };
      const dirs = resolveControllerDirs();
      void (async () => {
        try {
          const keyring = ensureHubVaultKeyring(dirs.varDir);
          if (pathname === '/api/v1/fleet/edge-vault' && req.method === 'GET') {
            const satId = new URL(req.url || '/', 'http://localhost').searchParams.get('satelliteId') || '';
            if (!satId) return sendJSON(400, { success: false, error: 'satelliteId query param required' });
            const transport = makeTransport(satId);
            if (!transport) return sendJSON(404, { success: false, error: `Satellite "${satId}" is not connected` });
            const [st, objs] = await Promise.all([
              transport('GET', '/api/v1/vault/status'),
              transport('GET', '/api/v1/vault/objects'),
            ]);
            return sendJSON(200, {
              success: st.status >= 200 && st.status < 300,
              satelliteId: satId,
              hubVerifyPubKeyHex: keyring.verifyPubKeyHex,
              status: st.body,
              objects: objs.body?.objects ?? [],
            });
          }
          const body = await readBodyJSON();
          const satId = String(body?.satelliteId || '').trim();
          if (!satId) return sendJSON(400, { success: false, error: 'satelliteId is required' });
          const transport = makeTransport(satId);
          if (!transport) return sendJSON(404, { success: false, error: `Satellite "${satId}" is not connected` });

          if (pathname === '/api/v1/fleet/edge-vault/policy' && req.method === 'PUT') {
            if (!auditFleetAdminAction(req, res, 'fleet:edge-vault-policy', { satelliteId: satId })) return;
            const policy = normalizeVaultPolicyForNode(body?.policy || {}, keyring.verifyPubKeyHex);
            const r = await transport('PUT', '/api/v1/vault/policy', policy);
            return sendJSON(r.status >= 200 && r.status < 300 ? 200 : r.status, {
              success: r.status >= 200 && r.status < 300,
              satelliteId: satId,
              policy,
              result: r.body,
            });
          }
          if (pathname === '/api/v1/fleet/edge-vault/push' && req.method === 'POST') {
            if (!auditFleetAdminAction(req, res, 'fleet:edge-vault-push', { satelliteId: satId, tier: body?.tier, id: body?.id })) return;
            const tier = String(body?.tier || 'control-plane') as EdgeVaultTier;
            const id = String(body?.id || `${tier}-${Date.now()}`);
            let plaintext: Buffer;
            if (typeof body?.dataBase64 === 'string') {
              plaintext = Buffer.from(body.dataBase64, 'base64');
            } else if (body?.kind === 'control-plane-state' && fs.existsSync(dirs.stateFile)) {
              plaintext = fs.readFileSync(dirs.stateFile);
            } else {
              return sendJSON(400, { success: false, error: 'Provide dataBase64 or kind=control-plane-state' });
            }
            const pushed = await pushEncryptedBundleToVault(transport, keyring, {
              id,
              tier,
              streamKey: body?.streamKey ? String(body.streamKey) : 'eluvixos-hub',
              generation: body?.generation ? Number(body.generation) : undefined,
              plaintext,
              contentType: body?.contentType ? String(body.contentType) : 'application/json',
              pinned: Boolean(body?.pinned),
            });
            return sendJSON(200, { success: true, satelliteId: satId, manifest: pushed.manifest, result: pushed.committed });
          }
          if (pathname === '/api/v1/fleet/edge-vault/pull' && req.method === 'POST') {
            if (!auditFleetAdminAction(req, res, 'fleet:edge-vault-pull', { satelliteId: satId, id: body?.id })) return;
            const id = String(body?.id || '').trim();
            if (!id) return sendJSON(400, { success: false, error: 'id is required' });
            const pulled = await pullDecryptedBundleFromVault(transport, keyring, id);
            return sendJSON(200, {
              success: true,
              satelliteId: satId,
              manifest: pulled.manifest,
              dataBase64: pulled.plaintext.toString('base64'),
              sizeBytes: pulled.plaintext.length,
            });
          }
          if (pathname === '/api/v1/fleet/edge-vault/witness' && req.method === 'POST') {
            if (!auditFleetAdminAction(req, res, 'fleet:edge-vault-witness', { satelliteId: satId, holder: body?.holder })) return;
            const wr = await casWitnessOnVault(transport, keyring, {
              expectedEpoch: Number(body?.expectedEpoch ?? 0),
              epoch: Number(body?.epoch ?? 1),
              holder: String(body?.holder || 'eluvixos-hub'),
              termUnix: body?.termUnix ? Number(body.termUnix) : undefined,
              payload: body?.payload ? String(body.payload) : undefined,
            });
            return sendJSON(wr.status >= 200 && wr.status < 300 ? 200 : wr.status, {
              success: wr.status >= 200 && wr.status < 300,
              satelliteId: satId,
              result: wr.body,
            });
          }
          return sendJSON(404, { success: false, error: 'Unknown edge-vault endpoint' });
        } catch (err: any) {
          return sendJSON(500, { success: false, error: err?.message || String(err) });
        }
      })();
      return;
    }

    // Spec 007: Read-Only Eluvix Permafrost Immutable Vault Registry & Pinned-TLS Attestation
    if (
      pathname === '/api/v1/fleet/immutable-vaults' ||
      pathname === '/api/v1/fleet/immutable-vaults/poll'
    ) {
      const sendVaultJson = (code: number, obj: unknown) => {
        if (!res.headersSent) {
          res.writeHead(code, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(obj));
        }
      };
      let reqUrl: URL;
      try {
        reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      } catch {
        sendVaultJson(400, { error: 'Bad Request' });
        return;
      }
      const qOrg = reqUrl.searchParams.get('org') || reqUrl.searchParams.get('orgId') || undefined;
      const qSite = reqUrl.searchParams.get('site') || reqUrl.searchParams.get('siteId') || undefined;

      const readVaultBody = (maxBytes = 65536): Promise<any> =>
        new Promise((resolve, reject) => {
          let raw = '';
          let aborted = false;
          req.on('data', (chunk: any) => {
            if (aborted) return;
            raw += chunk.toString();
            if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
              aborted = true;
              sendVaultJson(413, { error: 'Payload too large' });
              req.destroy();
              reject(new Error('payload_too_large'));
            }
          });
          req.on('end', () => {
            if (aborted) return;
            try {
              resolve(raw.trim() ? JSON.parse(raw) : {});
            } catch {
              sendVaultJson(400, { error: 'Invalid JSON' });
              reject(new Error('invalid_json'));
            }
          });
        });

      void (async () => {
        try {
          if (pathname === '/api/v1/fleet/immutable-vaults' && req.method === 'GET') {
            const principal = resolveFleetAuthPrincipal(req, res, 'viewer', qOrg, qSite);
            if (!principal || !requireFleetPluginEnabled(res)) return;
            const effOrg = qOrg ? normalizeOrgId(qOrg) : principal.orgId;
            const vaults = immutableVaultRegistry.listTargets({
              orgId: principal.isGlobalAdmin && !qOrg ? undefined : effOrg,
              siteId: qSite,
              allowedSiteIds:
                !principal.isGlobalAdmin && principal.siteIds?.length ? principal.siteIds : undefined,
            });
            sendVaultJson(200, { vaults });
            return;
          }

          if (pathname === '/api/v1/fleet/immutable-vaults' && req.method === 'POST') {
            const body = await readVaultBody();
            const orgId = normalizeOrgId(body?.orgId ?? body?.org ?? qOrg);
            const siteId = normalizeSiteId(body?.siteId ?? body?.site ?? qSite);
            const principal = resolveFleetAuthPrincipal(req, res, 'admin', orgId, siteId);
            if (!principal || !requireFleetPluginEnabled(res)) return;
            if (
              !auditFleetAdminAction(req, res, 'fleet:immutable-vault-register', {
                name: body?.name,
                orgId,
                siteId,
                endpointUrl: body?.endpointUrl,
              })
            ) {
              return;
            }
            const vault = immutableVaultRegistry.registerTarget({
              id: typeof body?.id === 'string' ? body.id : undefined,
              name: String(body?.name || ''),
              orgId,
              siteId,
              endpointUrl: String(body?.endpointUrl || ''),
              tlsFingerprintSha256: String(body?.tlsFingerprintSha256 || ''),
              attestToken: String(body?.attestToken || ''),
              createdBy: principal.id,
            });
            sendVaultJson(201, { success: true, vault });
            return;
          }

          if (pathname === '/api/v1/fleet/immutable-vaults' && req.method === 'DELETE') {
            const targetId = String(reqUrl.searchParams.get('id') || '').trim();
            if (!targetId) {
              sendVaultJson(400, { error: 'id query parameter is required' });
              return;
            }
            const scope = immutableVaultRegistry.getTargetScope(targetId);
            if (!scope) {
              sendVaultJson(404, { error: `Immutable vault target "${targetId}" not found` });
              return;
            }
            const principal = resolveFleetAuthPrincipal(req, res, 'admin', scope.orgId, scope.siteId);
            if (!principal || !requireFleetPluginEnabled(res)) return;
            if (!auditFleetAdminAction(req, res, 'fleet:immutable-vault-delete', { id: targetId })) {
              return;
            }
            immutableVaultRegistry.removeTarget(targetId);
            sendVaultJson(200, { success: true, removedId: targetId });
            return;
          }

          if (pathname === '/api/v1/fleet/immutable-vaults/poll' && req.method === 'POST') {
            const body = await readVaultBody();
            const targetId = String(body?.id || '').trim();
            if (!targetId) {
              sendVaultJson(400, { error: 'id is required' });
              return;
            }
            const scope = immutableVaultRegistry.getTargetScope(targetId);
            if (!scope) {
              sendVaultJson(404, { error: `Immutable vault target "${targetId}" not found` });
              return;
            }
            const principal = resolveFleetAuthPrincipal(req, res, 'operator', scope.orgId, scope.siteId);
            if (!principal || !requireFleetPluginEnabled(res)) return;
            if (!auditFleetAdminAction(req, res, 'fleet:immutable-vault-poll', { id: targetId })) {
              return;
            }
            const vault = await immutableVaultRegistry.pollTarget(targetId);
            sendVaultJson(200, { success: true, vault });
            return;
          }

          sendVaultJson(405, { error: 'Method Not Allowed' });
        } catch (err: any) {
          if (err?.message === 'payload_too_large' || err?.message === 'invalid_json') return;
          sendVaultJson(400, { success: false, error: err?.message || String(err) });
        }
      })();
      return;
    }

    if (pathname === '/api/v1/fleet/uki-api' && req.method === 'POST') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (Buffer.byteLength(body, 'utf8') > 1024 * 1024) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'Payload too large' }));
          req.destroy();
        }
      });
      req.on('end', () => {
        if (aborted) return;
        let raw: any = null;
        try {
          raw = JSON.parse(body || '{}');
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'Invalid JSON' }));
          return;
        }
        const parsed = UkiTunnelRequestSchema.safeParse(raw);
        if (!parsed.success) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: parsed.error.issues[0]?.message || 'Invalid UKI API request' }));
          return;
        }
        const ukiReq = parsed.data;
        if (ukiReq.satelliteId) {
          const target = findSubordinateEdgeSatellite(ukiReq.satelliteId);
          if (!target || !target.ws || target.ws.readyState !== WebSocket.OPEN) {
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: `Satellite "${ukiReq.satelliteId}" is not connected` }));
            return;
          }
          void sendAndAwaitSatelliteAck(
            target,
            'UKI_API_REQUEST',
            {
              method: ukiReq.method,
              path: ukiReq.path,
              ...(ukiReq.body !== undefined ? { body: ukiReq.body } : {}),
            },
            15000,
          ).then((ack) => {
            if (!ack.success || !ack.data || typeof ack.data !== 'object') {
              res.writeHead(502, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ success: false, error: ack.error || 'UKI tunnel request failed' }));
              return;
            }
            const tResp = ack.data as { status?: number; body?: unknown };
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, mode: 'tunnel', satelliteId: target.id, status: tResp.status ?? 200, body: tResp.body ?? null }));
          });
          return;
        }
        if (ukiReq.targetUrl) {
          if (!auditFleetAdminAction(req, res, 'fleet:uki-api', { method: ukiReq.method, path: ukiReq.path, satelliteId: ukiReq.satelliteId ?? null, targetUrl: ukiReq.targetUrl ?? null })) return;
          const dirs = resolveControllerDirs();
          const caPath = dirs.caPath;
          if (!fs.existsSync(caPath)) {
            res.writeHead(503, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: 'Fleet CA certificate (ca.crt) missing; refusing direct UKI mTLS request' }));
            return;
          }
          const hubCert = path.join(dirs.etcDir, 'certs', 'hub.crt');
          const hubKey = path.join(dirs.etcDir, 'certs', 'hub.key');
          void requestDirectUkiApi({
            targetUrl: ukiReq.targetUrl,
            method: ukiReq.method,
            path: ukiReq.path,
            body: ukiReq.body,
            caCertPath: caPath,
            clientCertPath: fs.existsSync(hubCert) ? hubCert : undefined,
            clientKeyPath: fs.existsSync(hubKey) ? hubKey : undefined,
            bearerToken: ukiReq.bearerToken,
          })
            .then((result) => {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ success: true, mode: 'direct', targetUrl: ukiReq.targetUrl, status: result.status, body: result.body }));
            })
            .catch((err) => {
              res.writeHead(502, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ success: false, error: err?.message || 'Direct UKI API call failed' }));
            });
          return;
        }
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: 'Either satelliteId or targetUrl is required' }));
      });
      return;
    }

    if (pathname === '/api/v1/fleet/subordinate/diagnose' && req.method === 'GET') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      const reqUrl = new URL(req.url || '/', 'https://127.0.0.1');
      const requestedId = (reqUrl.searchParams.get('satelliteId') || '').trim();
      if (requestedId && !isValidSatelliteId(requestedId)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: 'Invalid satelliteId' }));
        return;
      }
      const target = findSubordinateEdgeSatellite(requestedId || undefined);
      if (!target || !target.ws || target.ws.readyState !== WebSocket.OPEN) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            success: false,
            connected: false,
            error: requestedId
              ? `Subordinate UKI "${requestedId}" is not connected`
              : 'No connected Edge NGFW UKI subordinate found',
          }),
        );
        return;
      }
      sendAndAwaitSatelliteAck(
        target,
        'DIAGNOSE_EDGE',
        { wanDevice: target.wanInterface || 'eth0', lanDevice: target.lanInterface || 'eth1' },
        8000,
      ).then((ack) => {
        const rawDiag = ack.data ?? target.lastDiagnostics ?? null;
        const diagnostics =
          rawDiag && typeof rawDiag === 'object' && target.lastNftSyncError
            ? { ...rawDiag, healthy: false }
            : rawDiag;
        res.writeHead(ack.success ? 200 : 502, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            success: ack.success,
            connected: true,
            satelliteId: target.id,
            mtlsVerified: Boolean(target.mtlsVerified),
            harvesterSupported: Boolean(target.harvesterSupported ?? target.lastDiagnostics?.harvesterSupported ?? false),
            harvesterActive: Boolean(target.harvesterActive ?? target.lastDiagnostics?.harvesterActive ?? false),
            lastNftSyncError: target.lastNftSyncError || null,
            diagnostics,
            ...(ack.error ? { error: ack.error } : {}),
          }),
        );
      });
      return;
    }

    if (pathname === '/api/v1/fleet/subordinate/repair' && req.method === 'POST') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (body.length > 65536) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
          return;
        }
      });
      req.on('end', () => {
        if (aborted) return;
        let payload: any = {};
        try {
          payload = body ? JSON.parse(body) : {};
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'Invalid JSON' }));
          return;
        }
        const requestedId = typeof payload?.satelliteId === 'string' ? payload.satelliteId.trim() : '';
        if (requestedId && !isValidSatelliteId(requestedId)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'Invalid satelliteId' }));
          return;
        }
        const target = findSubordinateEdgeSatellite(requestedId || undefined);
        if (!target || !target.ws || target.ws.readyState !== WebSocket.OPEN) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              success: false,
              connected: false,
              error: requestedId
                ? `Subordinate UKI "${requestedId}" is not connected`
                : 'No connected Edge NGFW UKI subordinate found',
            }),
          );
          return;
        }

        if (!auditFleetAdminAction(req, res, 'fleet:subordinate-repair', { satelliteId: target.id })) return;
        const localState = loadLocalDesiredState();
        const fleetNode = localState?.fleet?.nodes?.find((n) => n.id.toLowerCase() === target.id);
        const hostedEdge = localState?.hostedEdge;
        const plan = localState ? buildHostedEdgeSyncPlan(localState, { hostname: os.hostname() }) : null;
        const wanDev = fleetNode?.wanInterface || target.wanInterface || 'eth0';
        const lanDev = fleetNode?.lanInterface || target.lanInterface || 'eth1';
        const wanIpv6Mode = hostedEdge?.wan?.ipv6Mode || fleetNode?.ipv6Mode || 'auto';
        const lanIpv6Mode = hostedEdge?.lan?.ipv6Mode || fleetNode?.ipv6Mode || 'delegated';

        const mergedNode = {
          ...fleetNode,
          ...target,
          role: 'edge-ngfw' as const,
          skuProfile: fleetNode?.skuProfile || target.skuProfile || hostedEdge?.skuProfile || 'sku-vm-virtio',
          wanInterface: wanDev,
          lanInterface: lanDev,
          portForwards: fleetNode?.portForwards || hostedEdge?.portForwards || [],
          ipv6Allow: fleetNode?.ipv6Allow || hostedEdge?.ipv6Allow || [],
          zones: fleetNode?.zones || [],
          disabledIpv6Interfaces:
            fleetNode?.disabledIpv6Interfaces ||
            [
              ...(wanIpv6Mode === 'disabled' ? [wanDev] : []),
              ...(lanIpv6Mode === 'disabled' ? [lanDev] : []),
            ],
        };
        const { nftScript } = compileSatelliteNftables(mergedNode);
        const interfaces = plan && !fleetNode ? [...plan.interfaces] : [];
        const routes = plan && !fleetNode ? [...plan.routes] : [];
        const routesToDelete = computeRoutesToDelete(target.lastSyncedRoutes ?? [], routes);

        sendAndAwaitSatelliteAck(
          target,
          'REPAIR_EDGE',
          {
            nftScript,
            confirmNft: true,
            forceWanDhcp: Boolean(payload?.forceWanDhcp),
            wanDevice: wanDev,
            lanDevice: lanDev,
            ...(interfaces.length > 0 ? { interfaces } : {}),
            ...(routes.length > 0 ? { routes } : {}),
            ...(routesToDelete.length > 0 ? { routesToDelete } : {}),
          },
          15000,
        ).then((ack) => {
          if (ack.success && routes.length > 0) {
            target.lastSyncedRoutes = routes;
            persistedSyncedRoutes[target.id] = routes;
            persistSyncedRoutes(persistedSyncedRoutes);
          }
          res.writeHead(ack.success ? 200 : 502, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              success: ack.success,
              connected: true,
              satelliteId: target.id,
              diagnostics: ack.data ?? target.lastDiagnostics ?? null,
              ...(ack.error ? { error: ack.error } : {}),
            }),
          );
        });
      });
      return;
    }

    if (pathname === '/api/v1/fleet/sync' && req.method === 'POST') {
      if (!verifyFleetAuth(req, res) || !requireFleetPluginEnabled(res)) return;
      let body = '';
      let aborted = false;
      req.on('data', (chunk: any) => {
        if (aborted) return;
        body += chunk.toString();
        if (body.length > 524288) {
          aborted = true;
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
          req.destroy();
          return;
        }
      });
      req.on('end', () => {
        if (aborted) return;
        // B-H1: validate the body before syncing anything. A 400 here
        // means no satellite was synced.
        const validation = parseFleetSyncBody(body);
        if (!validation.ok) {
          res.writeHead(validation.status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: validation.error }));
          return;
        }
        const desired = validation.desired;
        // Audit B18: revision is enforced by parseFleetSyncBody for
        // non-empty bodies; an empty-body re-sync has revision
        // undefined and reloads from disk (idempotent, nothing to
        // replay), so it needs no revision. Sequence note: there is
        // no sequence field on the sync body in this file — hub ->
        // satellite commands are already sequenced per satellite by
        // the fixed send order in syncSatelliteDesiredState
        // (SYNC_NFTABLES, then SYNC_INTERFACES, then SYNC_ROUTES).
        const revision = validation.revision;
        // B2-M8: fail closed when there is no DesiredState
        // anywhere — neither in the request nor on disk. The old
        // code synced hardcoded defaults to every connected
        // satellite and reported success.
        if (shouldRefuseFleetSync(desired, loadLocalDesiredState())) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'No DesiredState on disk (/etc/eluvixos/state.json) and none was supplied in the request; refusing to sync defaults' }));
          return;
        }
        if (!auditFleetAdminAction(req, res, 'fleet:sync', { revision: revision ?? null })) return;
        let synced = 0;
        let rejectedStale = 0;
        for (const sat of activeSatellites.values()) {
          // Audit B18 (#218):
          // - Explicit-revision sync: reject when revision <= applied.
          // - Empty-body disk re-sync (revision === undefined): do NOT silently
          //   overwrite a satellite that already applied an explicit higher revision.
          const applied = lastAppliedSyncRevision.get(sat.id);
          const sent = highestSentSyncRevision.get(sat.id);
          const highestKnown = Math.max(applied ?? -1, sent ?? -1);
          if (revision !== undefined) {
            // Hunt2 S2-5(a): reject against the highest SENT
            // revision too, not only the acked/applied one —
            // except the exact revision whose SYNC_NFTABLES ack
            // came back failed (#218: a failed apply stays
            // retryable at the same revision; it never applied,
            // so re-sending it cannot resurrect stale state over
            // a newer applied revision).
            const isRetryOfFailed =
              sent !== undefined &&
              revision === sent &&
              retryableFailedSyncRevision.get(sat.id) === revision &&
              (applied === undefined || revision > applied);
            if (highestKnown >= 0 && revision <= highestKnown && !isRetryOfFailed) {
              rejectedStale++;
              continue;
            }
          } else if (applied !== undefined || sent !== undefined) {
            rejectedStale++;
            continue;
          }
          if (syncSatelliteDesiredState(sat, desired, revision)) {
            synced++;
          }
        }
        if (synced === 0 && rejectedStale > 0) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              success: false,
              error:
                revision !== undefined
                  ? `Stale fleet sync revision ${revision}: every connected satellite has already applied revision ${revision} or newer`
                  : 'Refusing unversioned disk re-sync over satellites that already applied a versioned DesiredState revision',
              rejectedStaleSatellites: rejectedStale,
            })
          );
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, syncedSatellites: synced, ...(revision !== undefined ? { revision, rejectedStaleSatellites: rejectedStale } : { rejectedStaleSatellites: rejectedStale }) }));
      });
      return;
    }

    // ========================================================================
    // Security AI / VigilSOC Model Context Protocol (MCP) Endpoint (/api/v1/mcp)
    // ========================================================================
    if (pathname === '/api/v1/mcp' || pathname === '/api/v1/mcp/sse') {
      const mcpPermitted = isMcpPluginPermitted();
      if (!mcpPermitted.enabled) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32000,
            message: mcpPermitted.reason || 'EluvixOS MCP server is disabled by administrator policy',
          },
        }));
        return;
      }

      const authHeader = (req.headers.authorization || '').trim();
      const rawToken = authHeader.toLowerCase().startsWith('bearer ')
        ? authHeader.slice(7).trim()
        : ((req.headers['x-axonwall-mcp-token'] as string) || '').trim();
      const clientIp = (req.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/i, '');

      if (mcpAuthFailureLimiter.isBlocked(clientIp)) {
        res.writeHead(429, {
          'Content-Type': 'application/json',
          'Retry-After': '60',
        });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32001, message: 'Too many failed MCP authentication attempts; rate limited' },
        }));
        return;
      }

      const authRes = authenticateMcpToken(rawToken, clientIp, req);
      if (!authRes.authenticated || !authRes.key) {
        const failureStatus = authRes.errorStatus || 401;
        const limitOutcome = mcpAuthFailureLimiter.recordFailure(clientIp, failureStatus);
        if (limitOutcome.shouldAudit) {
          try {
            recordMcpAuditEntry({
              keyId: authRes.key?.id ?? 'unauthenticated',
              keyName: authRes.key?.name ?? 'unauthenticated',
              agentType: authRes.key?.agentType ?? 'unknown',
              clientIp,
              toolName: `http:${req.method}:${pathname}`,
              requiredScope: 'mcp:auth',
              decision: 'denied',
              denialReason: limitOutcome.coalescedNotice
                ? `${authRes.errorMessage || 'Authentication failed'} (further unauthenticated failures from ${clientIp} coalesced/rate-limited)`
                : authRes.errorMessage || 'Authentication failed',
              paramsSummary: { pathname, method: req.method },
            });
          } catch (auditErr) {
            console.error('[MCP Auth] Failed to record auth failure audit entry:', auditErr);
          }
        }
        const statusToSend = limitOutcome.blocked ? 429 : failureStatus;
        res.writeHead(statusToSend, {
          'Content-Type': 'application/json',
          ...(limitOutcome.blocked ? { 'Retry-After': '60' } : {}),
        });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32001,
            message: limitOutcome.blocked
              ? 'Too many failed MCP authentication attempts; rate limited'
              : authRes.errorMessage || 'Unauthorized MCP request',
          },
        }));
        return;
      }

      const authenticatedKey = authRes.key;

      if (req.method === 'GET') {
        // Hunt2 S2-17: cap SSE connections per key, audit the
        // connect, and re-check the key still exists/is enabled/
        // unexpired on each ping (revocation used to never reach
        // an established SSE stream).
        const sseCount = mcpSseConnectionsByKey.get(authenticatedKey.id) ?? 0;
        if (sseCount >= MAX_MCP_SSE_PER_KEY) {
          res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Too many concurrent MCP SSE connections for this key' } }));
          return;
        }
        const sseAudit = recordMcpAuditEntry({
          keyId: authenticatedKey.id,
          keyName: authenticatedKey.name,
          agentType: authenticatedKey.agentType,
          clientIp,
          toolName: 'http:GET:/api/v1/mcp/sse',
          requiredScope: 'mcp:auth',
          decision: 'allowed',
          paramsSummary: { pathname },
        });
        if (!sseAudit.recorded) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Audit recording failed: SSE connection denied' } }));
          return;
        }
        mcpSseConnectionsByKey.set(authenticatedKey.id, sseCount + 1);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        res.write(`event: endpoint\ndata: /api/v1/mcp\n\n`);
        const keepAlive = setInterval(() => {
          if (res.writableEnded) return;
          let stillValid = false;
          try {
            const current = listMcpApiKeys().find((k) => k.id === authenticatedKey.id);
            stillValid = Boolean(
              current &&
                current.enabled &&
                (!current.expiresAt || Date.parse(current.expiresAt) > Date.now())
            );
          } catch {
            stillValid = false;
          }
          if (!stillValid) {
            clearInterval(keepAlive);
            res.end();
            return;
          }
          res.write(`: ping ${Date.now()}\n\n`);
        }, 15000);
        req.on('close', () => {
          clearInterval(keepAlive);
          const remaining = (mcpSseConnectionsByKey.get(authenticatedKey.id) ?? 1) - 1;
          if (remaining <= 0) mcpSseConnectionsByKey.delete(authenticatedKey.id);
          else mcpSseConnectionsByKey.set(authenticatedKey.id, remaining);
        });
        return;
      }

      if (req.method === 'POST') {
        let body = '';
        let aborted = false;
        req.on('data', (chunk: any) => {
          if (aborted) return;
          body += chunk.toString();
          if (body.length > 262144) {
            aborted = true;
            res.writeHead(413, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Payload too large' } }));
            req.destroy();
          }
        });
        req.on('end', async () => {
          if (aborted) return;
          try {
            const rpcPayload = JSON.parse(body) as JsonRpcRequest;
            const rpcResp = await processMcpJsonRpcMessage(rpcPayload, {
              key: authenticatedKey,
              clientIp,
              // B-H1 (round 3): carry the lease TTL (seconds) into
              // the BLOCK_TARGET envelope so the satellite expires
              // its block with the hub lease instead of forever.
              // The old callback dropped the third argument entirely.
              onFleetBroadcastBlock: (targetIp: string, _reason: string, ttlSeconds: number) => {
                let notified = 0;
                for (const sat of activeSatellites.values()) {
                  // B2-M1: stamp a commandId so the satellite's
                  // COMMAND_ACK correlates to this block send.
                  if (sendToSatellite(sat, 'BLOCK_TARGET', { target: targetIp, isMac: false, ttlSeconds }) !== null) {
                    notified++;
                  }
                }
                return notified;
              },
              // B-H1 (round 3): the unblock half — mcp_revert_lease
              // and mcp_emergency_clear_all call this so a reverted
              // or flushed hub lease is lifted from the fleet too.
              onFleetBroadcastUnblock: (targetIp: string) => {
                let notified = 0;
                for (const sat of activeSatellites.values()) {
                  if (sendToSatellite(sat, 'UNBLOCK_TARGET', { target: targetIp, isMac: false }) !== null) {
                    notified++;
                  }
                }
                return notified;
              },
            });
            if (!rpcResp) {
              res.writeHead(202);
              res.end();
              return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(rpcResp));
          } catch {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: 'Invalid JSON-RPC payload' },
            }));
          }
        });
        return;
      }

      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method Not Allowed' }));
      return;
    }

    // Audit #205 (B11): authoritative HMAC-SHA256 audit log query endpoint
    // so axonwall-ui (which runs as `axonwall`, not `axonwall-controller`,
    // and therefore cannot read 0600 `/etc/eluvixos/mcp-audit-hmac.key`)
    // displays controller-verified entries and rotation checkpoints.
    if (pathname === '/api/v1/mcp/audit' && req.method === 'GET') {
      if (!verifyFleetAuth(req, res)) return;
      if (!auditFleetAdminAction(req, res, 'fleet:audit-query', {})) return;
      const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
      const limitParam = Number(reqUrl.searchParams.get('limit') || '100');
      const limit = Number.isFinite(limitParam) ? Math.min(1000, Math.max(1, Math.floor(limitParam))) : 100;
      const result = queryMcpAuditEntries(limit);
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(result));
      return;
    }

    // Reverse proxy all other HTTP traffic to the EluvixOS Web Console on port 3000
    // Use the actual Host requested on this reverse proxy; never overwrite with client-supplied Origin
    const forwardedHost = req.headers.host || (req.headers['x-forwarded-host'] as string) || 'localhost';
    // Audit B17: cap proxied request bodies at 1 MiB. A declared
    // Content-Length above the cap is rejected before proxying; a
    // chunked/streaming body past the cap is aborted mid-stream
    // below. UI auth stays the second layer (the console
    // authenticates the proxied request itself).
    // Hunt2 S2-16: any fake Bearer/cookie used to raise the cap
    // to 12 MiB unauthenticated. The larger cap now requires a
    // session token that actually verifies against the controller
    // JWT secret (and is not revoked); anything else gets 1 MiB.
    let UI_PROXY_MAX_BODY_BYTES = 1_048_576;
    const presentedSessionToken = ((): string => {
      const auth = req.headers.authorization;
      if (typeof auth === 'string' && /^Bearer\s+\S+/i.test(auth)) {
        return auth.replace(/^Bearer\s+/i, '').trim();
      }
      const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : '';
      for (const part of cookie.split(';')) {
        const eq = part.indexOf('=');
        if (eq > 0 && part.slice(0, eq).trim() === 'axonwall_session') {
          try {
            return decodeURIComponent(part.slice(eq + 1).trim());
          } catch {
            return '';
          }
        }
      }
      return '';
    })();
    if (presentedSessionToken) {
      const jwtSecret = loadControllerJwtSecret(controllerDirs);
      if (jwtSecret) {
        let session: Awaited<ReturnType<typeof verifyToken>> = null;
        try {
          session = await verifyToken(presentedSessionToken, jwtSecret);
        } catch {
          session = null;
        }
        if (
          session &&
          !isControllerSessionRevoked(controllerDirs, session)
        ) {
          UI_PROXY_MAX_BODY_BYTES = 12 * 1024 * 1024;
        }
      }
    }
    let proxyBodyTooLarge = false;
    const declaredProxyBodyLength = Number(req.headers['content-length']);
    if (Number.isFinite(declaredProxyBodyLength) && declaredProxyBodyLength > UI_PROXY_MAX_BODY_BYTES) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Payload too large' }));
      return;
    }
    // B-L3: the proxied request used to have no timeout and only
    // propagated mid-request aborts, so a wedged UI accumulated
    // sockets forever and responses kept generating for dead clients.
    let upstreamRes: http.IncomingMessage | null = null;
    let proxyTimedOut = false;
    const destroyUpstream = () => {
      try { uiReq.destroy(); } catch {}
      try { upstreamRes?.destroy(); } catch {}
    };
    // Hunt2 S2-16: never forward fleet/MCP credentials to the UI
    // upstream (header-log exposure there).
    const proxiedHeaders: Record<string, string | string[] | undefined> = { ...req.headers };
    delete proxiedHeaders['x-axonwall-ztp-token'];
    delete proxiedHeaders['x-axonwall-mcp-token'];
    delete proxiedHeaders['x-axonwall-fleet-admin-token'];
    const uiReq = http.request({
      hostname: '127.0.0.1',
      port: uiPort,
      path: req.url,
      method: req.method,
      headers: {
        ...proxiedHeaders,
        'x-forwarded-proto': (req.socket as any)?.encrypted ? 'https' : ((req.headers['x-forwarded-proto'] as string) || 'http'),
        'x-forwarded-host': forwardedHost,
        'x-forwarded-for': req.socket?.remoteAddress || '127.0.0.1',
        'x-real-ip': req.socket?.remoteAddress || '127.0.0.1',
      },
    }, (uiRes) => {
      upstreamRes = uiRes;
      res.writeHead(uiRes.statusCode || 200, uiRes.headers);
      uiRes.pipe(res);
    });

    // 30s upstream timeout: destroy the upstream request and answer
    // 502 (or destroy the client response if headers already went).
    uiReq.setTimeout(30000, () => {
      proxyTimedOut = true;
      destroyUpstream();
      if (res.headersSent) {
        res.destroy();
        return;
      }
      try {
        res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Bad Gateway: web console upstream timed out');
      } catch {
        res.destroy();
      }
    });

    req.on('aborted', destroyUpstream);
    // A client disconnect after the response started must also kill
    // the upstream request/response, not just a mid-request abort.
    res.on('close', destroyUpstream);

    uiReq.on('error', () => {
      // The timeout path above already answered; do not double-send.
      // Audit B17: the body-cap path below also already answered.
      if (proxyTimedOut || proxyBodyTooLarge) return;
      // If the upstream died mid-response, headers are already sent: writeHead would throw
      // and crash the whole controller (and every satellite connection with it).
      if (res.headersSent) {
        res.destroy();
        return;
      }
      res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!DOCTYPE html>
<html>
<head><title>EluvixOS Appliance - Initializing</title>
<meta http-equiv="refresh" content="3">
<style>
body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
.card { background: #1e293b; padding: 2.5rem; border-radius: 12px; border: 1px solid #334155; text-align: center; max-width: 480px; box-shadow: 0 10px 25px -5px rgba(0,0,0,0.5); }
h1 { color: #38bdf8; margin: 0 0 1rem 0; font-size: 1.5rem; }
p { color: #94a3b8; font-size: 0.95rem; line-height: 1.5; margin: 0 0 1.5rem 0; }
.spinner { border: 3px solid #334155; border-top: 3px solid #38bdf8; border-radius: 50%; width: 28px; height: 28px; animation: spin 1s linear infinite; margin: 0 auto; }
@keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
</style>
</head>
<body>
<div class="card">
  <h1>EluvixOS Web Console</h1>
  <p>The web management console is initializing. This page will refresh automatically...</p>
  <div class="spinner"></div>
</div>
</body>
</html>`);
    });

    // Audit B17 (streaming cap): count bytes as they arrive and
    // abort past 1 MiB even when no Content-Length was declared.
    let proxiedBodyBytes = 0;
    req.on('data', (chunk: any) => {
      if (proxyBodyTooLarge) return;
      proxiedBodyBytes += Buffer.byteLength(chunk);
      if (proxiedBodyBytes > UI_PROXY_MAX_BODY_BYTES) {
        proxyBodyTooLarge = true;
        destroyUpstream();
        try { req.destroy(); } catch {}
        if (!res.headersSent) {
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Payload too large' }));
        }
      }
    });

    req.pipe(uiReq);
  };

  // Hunt2 S2-4: handler-level guard. An uncaught throw in any
  // route (e.g. the old decodeURIComponent URIError in the UKI
  // route) used to crash the whole controller, satellite sockets
  // included. Answer 500 and keep serving.
  const requestHandler = (req: any, res: any) => {
    try {
      // Async handler: a rejected promise must not crash the
      // controller either (Hunt2 S2-4).
      void requestHandlerInner(req, res).catch((err) => {
        console.error('[EluvixOS Controller] Unhandled request handler error:', err);
        try {
          if (!res.headersSent) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Internal Server Error' }));
          } else {
            res.destroy();
          }
        } catch {}
      });
    } catch (err) {
      console.error('[EluvixOS Controller] Unhandled request handler error:', err);
      try {
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Internal Server Error' }));
        } else {
          res.destroy();
        }
      } catch {}
    }
  };

  if (tlsConfig) {
    console.log(`[EluvixOS Controller] Starting in SECURE mTLS mode (HTTP auto-upgrade enabled on port ${port})`);
    const httpsServer = https.createServer({
      cert: tlsConfig.cert,
      key: tlsConfig.key,
      ca: tlsConfig.ca ? tlsConfig.ca : undefined,
      requestCert: true,
      // Client certificates are enforced per-path, not at the TLS layer:
      // this listener is shared by the web console (browsers have no
      // client cert) and by satellites that only receive their cert
      // during ZTP provisioning, as well as MCP clients using mTLS
      // fingerprint pinning. Fleet paths verify instead: /ws/satellite
      // requires socket.authorized + strict cert-to-satId binding when a CA
      // exists, and the fleet HTTP API rejects presented-but-invalid
      // certificates (verifyFleetAuth).
      rejectUnauthorized: false
    }, requestHandler);

    reloadTlsContext = () => refreshControllerTlsContext(httpsServer, certPath, keyPath, caPath, tlsState).reloaded;
    httpsServer.prependListener('connection', () => {
      reloadTlsContext();
    });
    tlsRefreshTimer = setInterval(() => {
      reloadTlsContext();
    }, 30_000);
    tlsRefreshTimer.unref?.();

    const redirectServer = createHttpRedirectServer(port);
    const tcpMultiplexer = createPortMultiplexer(httpsServer, redirectServer);

    mainServer = httpsServer;
    server = tcpMultiplexer;
  } else {
    console.warn('[EluvixOS Controller] WARNING: Starting in INSECURE HTTP mode (Plaintext HTTP enabled)');
    mainServer = http.createServer(requestHandler);
    server = mainServer;
  }

  // Audit B17: bound request/header time on the main server (30 s
  // request, 10 s headers) so a stalled client cannot hold a socket
  // forever. Applies to both the HTTPS server and the insecure-dev
  // HTTP server above.
  mainServer.requestTimeout = 30_000;
  mainServer.headersTimeout = 10_000;

  const wss = new WebSocketServer({ noServer: true, maxPayload: 1048576 });

  const loadControllerJwtSecret = (dirs: ReturnType<typeof resolveControllerDirs>): string | null => {
    if (process.env.JWT_SECRET?.trim()) {
      return process.env.JWT_SECRET.trim();
    }
    for (const envPath of Array.from(new Set([path.join(dirs.etcDir, 'axonwall.env'), '/etc/eluvixos/axonwall.env']))) {
      try {
        if (!fs.existsSync(envPath)) continue;
        for (const line of fs.readFileSync(envPath, 'utf8').split('\n')) {
          const trimmed = line.trim();
          if (trimmed.startsWith('JWT_SECRET=')) {
            const val = trimmed.slice('JWT_SECRET='.length).trim();
            if (val) return val;
          }
        }
      } catch {}
    }
    return null;
  };

  // Audit 2026-12-24 #6: use the shared @eluvixos/lib/session-revocation
  // decision. The old local copy compared the bare jti against
  // revoked-jtis lines stored as `jti:exp` (never matched) and ignored
  // per-user epochs, so revoked operators kept console access to JWT
  // expiry. This reads the same three state files the web console
  // writes (session-epoch, user-session-epochs.json, revoked-jtis).
  const isControllerSessionRevoked = (
    dirs: ReturnType<typeof resolveControllerDirs>,
    session: RevocableSessionClaims
  ): boolean => {
    let globalEpoch = 0;
    for (const p of Array.from(new Set([path.join(dirs.varDir, 'session-epoch'), path.join(dirs.etcDir, 'session-epoch')]))) {
      try {
        const v = Number(fs.readFileSync(p, 'utf8').trim());
        if (Number.isFinite(v) && v > globalEpoch) globalEpoch = v;
      } catch {}
    }
    const userEpochs = new Map<string, number>();
    for (const p of Array.from(new Set([path.join(dirs.varDir, 'user-session-epochs.json'), path.join(dirs.etcDir, 'user-session-epochs.json')]))) {
      try {
        for (const [k, v] of parseUserSessionEpochs(fs.readFileSync(p, 'utf8'))) {
          if (v > (userEpochs.get(k) ?? 0)) userEpochs.set(k, v);
        }
      } catch {}
    }
    const revokedJtis = new Map<string, number>();
    for (const p of Array.from(new Set([path.join(dirs.varDir, 'revoked-jtis'), path.join(dirs.etcDir, 'revoked-jtis')]))) {
      try {
        for (const [jti, exp] of parseRevokedJtis(fs.readFileSync(p, 'utf8'))) {
          if (exp > (revokedJtis.get(jti) ?? 0)) revokedJtis.set(jti, exp);
        }
      } catch {}
    }
    return isSessionRevokedAgainst(session, { globalEpoch, userEpochs, revokedJtis });
  };

  const isLocalPasswordChangeRequired = (dirs: ReturnType<typeof resolveControllerDirs>): boolean => {
    const markerCandidates = Array.from(
      new Set([path.join(dirs.varDir, '.password_changed'), path.join(dirs.etcDir, '.password_changed')])
    );
    return !markerCandidates.some((p) => {
      try { return fs.existsSync(p); } catch { return false; }
    });
  };

  const handleVirtConsoleWsUpgrade = (request: http.IncomingMessage, socket: net.Socket, head: Buffer) => {
    const rejectUpgrade = (statusLine: string) => {
      try {
        if (!socket.destroyed) socket.end(`${statusLine}\r\nConnection: close\r\n\r\n`);
      } catch {}
      try { socket.destroy(); } catch {}
    };

    const rawUrl = request.url || '';
    if (!rawUrl || /[\r\n]/.test(rawUrl) || !rawUrl.startsWith('/v1/virt/console/ws')) {
      return rejectUpgrade('HTTP/1.1 400 Bad Request');
    }

    const originHeader = Array.isArray(request.headers.origin) ? request.headers.origin[0] : request.headers.origin;
    const hostHeader = (Array.isArray(request.headers.host) ? request.headers.host[0] : request.headers.host) || '';
    if (!originHeader || !hostHeader) {
      return rejectUpgrade('HTTP/1.1 403 Forbidden');
    }
    try {
      const originUrl = new URL(originHeader);
      const expectedProto = (request.socket as any)?.encrypted ? 'https:' : 'http:';
      if (originUrl.host !== hostHeader || originUrl.protocol !== expectedProto) {
        return rejectUpgrade('HTTP/1.1 403 Forbidden');
      }
    } catch {
      return rejectUpgrade('HTTP/1.1 403 Forbidden');
    }

    let token = '';
    const rawCookie = Array.isArray(request.headers.cookie) ? request.headers.cookie.join('; ') : (request.headers.cookie || '');
    for (const part of rawCookie.split(';')) {
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      if (part.slice(0, eq).trim() === 'axonwall_session') {
        try {
          token = decodeURIComponent(part.slice(eq + 1).trim());
        } catch {
          return rejectUpgrade('HTTP/1.1 401 Unauthorized');
        }
        break;
      }
    }
    if (!token) {
      const authHdr = Array.isArray(request.headers.authorization) ? request.headers.authorization[0] : (request.headers.authorization || '');
      if (authHdr.startsWith('Bearer ')) {
        token = authHdr.slice(7).trim();
      }
    }
    if (!token) {
      return rejectUpgrade('HTTP/1.1 401 Unauthorized');
    }

    const dirs = resolveControllerDirs();
    const jwtSecret = loadControllerJwtSecret(dirs);
    if (!jwtSecret) {
      return rejectUpgrade('HTTP/1.1 503 Service Unavailable');
    }

    void (async () => {
      const session = await verifyToken(token, jwtSecret);
      if (socket.destroyed) return;
      if (!session || isControllerSessionRevoked(dirs, session)) {
        return rejectUpgrade('HTTP/1.1 401 Unauthorized');
      }
      if (session.passwordChangeRequired || (session.source === 'local_admin' && isLocalPasswordChangeRequired(dirs))) {
        return rejectUpgrade('HTTP/1.1 403 Forbidden');
      }
      const permitted =
        Boolean(session.privileges?.includes('*')) ||
        Boolean(session.roles?.some((r) => r === 'admin' || r === 'operator'));
      if (!permitted) {
        return rejectUpgrade('HTTP/1.1 403 Forbidden');
      }

      // Audit B31: only accept the agent token from a file owned
      // by root/the controller with mode 0600 or stricter.
      const agentToken = readAgentTokenValidated(dirs);
      if (!agentToken) {
        return rejectUpgrade('HTTP/1.1 503 Service Unavailable');
      }

      const upstreamHeaders: http.OutgoingHttpHeaders = {
        Host: 'localhost',
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'X-Axonwall-Agent-Token': agentToken,
      };
      for (const hName of ['sec-websocket-key', 'sec-websocket-version', 'sec-websocket-protocol', 'sec-websocket-extensions']) {
        const val = request.headers[hName];
        if (typeof val === 'string' && !/[\r\n]/.test(val)) {
          upstreamHeaders[hName] = val;
        }
      }

      const agentReq = http.request({
        socketPath: dirs.agentSock,
        path: rawUrl,
        method: 'GET',
        headers: upstreamHeaders,
      });

      let timedOut = false;
      const destroyUpstream = () => {
        try { agentReq.destroy(); } catch {}
      };
      agentReq.setTimeout(30000, () => {
        timedOut = true;
        destroyUpstream();
        try { socket.destroy(); } catch {}
      });
      socket.on('close', destroyUpstream);

      agentReq.on('upgrade', (agentRes, agentSocket, agentHead) => {
        agentReq.setTimeout(0);
        if (socket.destroyed) {
          agentSocket.destroy();
          return;
        }
        const headerLines: string[] = [];
        for (let i = 0; i < agentRes.rawHeaders.length; i += 2) {
          // Audit B36: strip/reject CR/LF in reflected upstream
          // header names/values before writing the 101 response.
          const reflected = sanitizeReflectedResponseHeader(agentRes.rawHeaders[i], agentRes.rawHeaders[i + 1]);
          if (reflected) headerLines.push(reflected);
        }
        socket.write(`HTTP/1.1 101 Switching Protocols\r\n${headerLines.join('\r\n')}\r\n\r\n`);
        if (agentHead && agentHead.length) socket.write(agentHead);
        if (head && head.length) agentSocket.write(head);
        agentSocket.on('error', () => socket.destroy());
        socket.on('error', () => agentSocket.destroy());
        agentSocket.pipe(socket);
        socket.pipe(agentSocket);
      });

      agentReq.on('response', (agentRes) => {
        agentReq.setTimeout(0);
        if (!socket.destroyed) {
          socket.end(`HTTP/1.1 ${agentRes.statusCode || 502} ${String(agentRes.statusMessage || 'Bad Gateway').replace(/[\r\n]/g, '')}\r\nConnection: close\r\n\r\n`);
        }
        agentRes.resume();
      });

      agentReq.on('error', () => {
        if (timedOut) return;
        rejectUpgrade('HTTP/1.1 502 Bad Gateway');
      });

      agentReq.end();
    })().catch(() => {
      rejectUpgrade('HTTP/1.1 500 Internal Server Error');
    });
  };

  mainServer.on('upgrade', (request, socket, head) => {
    let pathname: string;
    try {
      pathname = new URL(request.url || '/', `http://${request.headers.host || 'localhost'}`).pathname;
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }
    
    if (pathname === '/ws/satellite') {
      if (!isFleetPluginPermitted()) {
        console.log(`[Fleet Manager] Rejected /ws/satellite upgrade: plugin 'fleet-controller' is disabled`);
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        socket.destroy();
        return;
      }
      // Basic ZTP token validation (Audit B1: AXONWALL_ZTP_TOKEN
      // is the satellite-enrollment credential only; it no longer
      // gates any fleet-admin HTTP route).
      // Hunt2 S2-10: normalize satId case at enrollment. Cert
      // identity binding is case-insensitive but the registry was
      // case-sensitive, so Edge-1/edge-1 with one cert were two
      // distinct satellites.
      const satId = (request.headers['x-axonwall-satellite-id'] as string || '').trim().toLowerCase();
      const token = request.headers['x-axonwall-ztp-token'] as string;

      // Audit B10: per-client-IP auth-failure limiter for satellite
      // enrollment (same 15 failures / 60 s window as the MCP
      // limiter). Successes are never counted.
      const wsClientIp = (request.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/i, '');
      if (fleetAuthFailureLimiter.isBlocked(wsClientIp)) {
        console.warn(`[Fleet Manager] Rejected /ws/satellite upgrade from ${wsClientIp}: too many failed enrollment attempts`);
        socket.write('HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\n');
        socket.destroy();
        return;
      }

      if (!satId || !token) {
        fleetAuthFailureLimiter.recordFailure(wsClientIp, 401);
        console.log(`[Fleet Manager] Rejected connection: missing ZTP headers`);
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }

      // Validate satellite ID syntax to prevent Prometheus label cardinality explosion / injection
      if (!isValidSatelliteId(satId)) {
        console.log(`[Fleet Manager] Rejected connection: invalid satellite ID syntax: ${satId}`);
        socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        socket.destroy();
        return;
      }

      const expectedToken = process.env.AXONWALL_ZTP_TOKEN;
      if (!expectedToken) {
        // Fail closed in every environment (no hardcoded fallback token).
        console.log(`[Fleet Manager] Rejected connection: AXONWALL_ZTP_TOKEN not configured`);
        socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
        socket.destroy();
        return;
      }

      // B2-H1: compare byte lengths, never string lengths (see
      // secureTokenEquals): a multibyte token with the same UTF-16
      // length as the expected token must be a 401, never a throw.
      const isTokenValid = secureTokenEquals(token, expectedToken);

      if (!isTokenValid) {
        const limitOutcome = fleetAuthFailureLimiter.recordFailure(wsClientIp, 401);
        if (limitOutcome.shouldAudit) {
          console.warn(`[Fleet Manager] ZTP auth failures from ${wsClientIp}${limitOutcome.coalescedNotice ? ' (further failures coalesced/rate-limited)' : ''}`);
        }
        console.log(`[Fleet Manager] Rejected connection: invalid ZTP token for ${satId}`);
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }

      // If a CA certificate is active on the TLS context, enforce valid client certificate
      // AND strict certificate-to-satId identity binding BEFORE upgrade, socket takeover,
      // WireGuard key issuance, or HA PROMOTE.
      let mtlsVerified = false;
      // Audit B1: fingerprint of the claimant's client certificate,
      // stored on the satellite record so a later reconnect can be
      // checked for the same cert identity.
      let mtlsCertFingerprint: string | undefined;
      if (tlsState.hasFleetMtlsCa) {
        const tlsSocket = socket as any;
        let peerCert: any = null;
        try {
          peerCert = tlsSocket.getPeerCertificate?.();
        } catch {
          peerCert = null;
        }
        const hasPresentedCert = Boolean(peerCert && peerCert.raw && peerCert.raw.length > 0);
        const isPreEnrolledFleetNode = (loadLocalDesiredState()?.fleet?.nodes ?? []).some(
          (n) => String(n?.id || '').toLowerCase() === satId
        );
        if (!tlsSocket.authorized) {
          if (!hasPresentedCert && isPreEnrolledFleetNode && !activeSatellites.get(satId)?.mtlsVerified) {
            const existingNonMtls = activeSatellites.get(satId);
            if (existingNonMtls?.ws && existingNonMtls.ws.readyState === WebSocket.OPEN) {
              console.log(`[Fleet Manager] Rejected connection: satellite ID ${satId} already has an active open connection`);
              socket.write('HTTP/1.1 409 Conflict\r\n\r\n');
              socket.destroy();
              return;
            }
            console.log(`[Fleet Manager] Allowing ZTP-token enrollment without client cert for pre-enrolled fleet node ${satId}`);
          } else {
            console.log(`[Fleet Manager] Rejected connection: unauthorized client TLS certificate for ${satId}`);
            socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
            socket.destroy();
            return;
          }
        } else {
          if (!verifySatellitePeerCertIdentity(peerCert, satId)) {
            console.log(`[Fleet Manager] Rejected connection: client TLS certificate identity mismatch for ${satId}`);
            socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
            socket.destroy();
            return;
          }
          mtlsVerified = true;
          mtlsCertFingerprint = peerCertFingerprint(peerCert) ?? undefined;
          if (!mtlsCertFingerprint) {
            console.warn(`[Fleet Manager] Could not fingerprint the client certificate for ${satId}; the reconnect identity check cannot be enforced for this enrollment`);
          }
          // Audit B1: refuse a reconnect for a live mTLS-verified
          // satId unless the claimant presents the same cert identity.
          // The existing connection is kept; a self-asserted satId
          // alone never terminates it.
          const existingLive = activeSatellites.get(satId);
          if (existingLive?.mtlsVerified && existingLive.ws && existingLive.ws.readyState === WebSocket.OPEN && existingLive.mtlsCertFingerprint) {
            if (!mtlsCertFingerprint || mtlsCertFingerprint !== existingLive.mtlsCertFingerprint) {
              console.log(`[Fleet Manager] Rejected connection: reconnect for live mTLS-verified satellite ${satId} presented a different client certificate; keeping the existing connection`);
              socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
              socket.destroy();
              return;
            }
          }
        }
      } else if (activeSatellites.get(satId)?.mtlsVerified) {
        console.log(`[Fleet Manager] Rejected connection: unverified claimant cannot replace mTLS-enrolled satellite ${satId}`);
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        socket.destroy();
        return;
      } else {
        // Audit #173: even in non-mTLS bootstrap mode, never allow a new
        // ZTP claimant to terminate an already-OPEN satellite socket for the
        // same satId (live WS identity hijack). Only dead/stale sockets can
        // be replaced by a new connection.
        const existingNonMtls = activeSatellites.get(satId);
        if (existingNonMtls?.ws && existingNonMtls.ws.readyState === WebSocket.OPEN) {
          console.log(`[Fleet Manager] Rejected connection: satellite ID ${satId} already has an active open connection`);
          socket.write('HTTP/1.1 409 Conflict\r\n\r\n');
          socket.destroy();
          return;
        }
      }

      // B-M1: fleet-cap eviction runs ONLY for authenticated
      // connections. Previously it ran before the token/CA checks, so
      // unauthenticated probes could evict disconnected satellites'
      // state (WireGuard keys, tunnel IP, headscale flag) with no
      // valid credential at all.
      if (!activeSatellites.has(satId) && activeSatellites.size >= 500) {
        let oldestDisconnectedId: string | null = null;
        let oldestTime = Infinity;

        for (const [id, sat] of activeSatellites.entries()) {
          if (!sat.ws) {
            const seenTime = Date.parse(sat.lastSeen) || 0;
            if (seenTime < oldestTime) {
              oldestTime = seenTime;
              oldestDisconnectedId = id;
            }
          }
        }

        if (oldestDisconnectedId) {
          try {
            satUptimeGauge.remove({ satellite_id: oldestDisconnectedId });
            satCpuGauge.remove({ satellite_id: oldestDisconnectedId });
            satMemGauge.remove({ satellite_id: oldestDisconnectedId });
            satConnsGauge.remove({ satellite_id: oldestDisconnectedId });
            // B-M3: the rx/tx/flows counters were never removed here
            // (or on close), so evicted series leaked forever and a
            // reconnect restarted the delta from zero, double-counting
            // the satellite's lifetime bytes.
            satRxBytesGauge.remove({ satellite_id: oldestDisconnectedId });
            satTxBytesGauge.remove({ satellite_id: oldestDisconnectedId });
            satFlowsCounter.remove({ satellite_id: oldestDisconnectedId });
          } catch {
            // Metrics might already have been removed
          }
          lastRxTxBytes.delete(oldestDisconnectedId);
          activeSatellites.delete(oldestDisconnectedId);
          console.log(`[Fleet Manager] Evicted stale disconnected satellite ${oldestDisconnectedId} to make room for ${satId}`);
        } else {
          console.log(`[Fleet Manager] Rejected connection: fleet size limit reached (500 active satellites)`);
          socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
          socket.destroy();
          return;
        }
      }

      // Hunt2 S2-10: reserve the satId atomically at upgrade. The
      // live-socket hijack check above and registration in
      // wss.on('connection') used to be separated by the upgrade,
      // so two concurrent upgrades for one satId both passed and
      // the second terminated the first.
      if (pendingSatelliteUpgrades.has(satId)) {
        console.log(`[Fleet Manager] Rejected connection: satellite ID ${satId} already has an upgrade in flight`);
        socket.write('HTTP/1.1 409 Conflict\r\n\r\n');
        socket.destroy();
        return;
      }
      const upgradeReservation = Symbol(satId);
      pendingSatelliteUpgrades.set(satId, upgradeReservation);
      socket.once('close', () => {
        if (pendingSatelliteUpgrades.get(satId) === upgradeReservation) {
          pendingSatelliteUpgrades.delete(satId);
        }
      });

      console.log(`[Fleet Manager] Satellite authenticated successfully: ${satId}`);

      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request, satId, mtlsVerified, mtlsCertFingerprint);
      });
    } else if (pathname === '/v1/virt/console/ws') {
      // W-H5: Proxy authenticated operator/admin VM/LXC console WebSockets
      // directly over axonwalld's agent Unix socket instead of forwarding to
      // Next.js (which has no /v1/virt/console/ws handler and returns 404).
      handleVirtConsoleWsUpgrade(request, socket, head);
    } else {
      const rawWsHost = (request.headers.host || '127.0.0.1').replace(/[\r\n]/g, '');
      const uiWsReq = http.request({
        hostname: '127.0.0.1',
        port: uiPort,
        path: request.url,
        method: request.method,
        headers: {
          ...request.headers,
          'x-forwarded-proto': (request.socket as any)?.encrypted ? 'https' : 'http',
          'x-forwarded-host': rawWsHost,
          'x-forwarded-for': request.socket?.remoteAddress || '127.0.0.1',
        },
      });

      // B2-L7: same 30 s timeout + destroy discipline as the HTTP
      // proxy path. Without it a UI that accepts the upgrade TCP
      // connection but never answers 101 leaves a hung client socket
      // (and a hung upstream socket) on the controller indefinitely.
      let wsProxyTimedOut = false;
      const destroyWsUpstream = () => {
        try { uiWsReq.destroy(); } catch {}
      };
      uiWsReq.setTimeout(30000, () => {
        wsProxyTimedOut = true;
        destroyWsUpstream();
        try { socket.destroy(); } catch {}
      });
      socket.on('close', destroyWsUpstream);

      uiWsReq.on('upgrade', (uiRes, uiSocket, uiHead) => {
        uiWsReq.setTimeout(0);
        const headerLines: string[] = [];
        for (let i = 0; i < uiRes.rawHeaders.length; i += 2) {
          // Audit B36: strip/reject CR/LF in reflected upstream
          // header names/values before writing the 101 response.
          const reflected = sanitizeReflectedResponseHeader(uiRes.rawHeaders[i], uiRes.rawHeaders[i + 1]);
          if (reflected) headerLines.push(reflected);
        }
        socket.write(`HTTP/1.1 101 Switching Protocols\r\n${headerLines.join('\r\n')}\r\n\r\n`);
        if (uiHead && uiHead.length) socket.write(uiHead);
        if (head && head.length) uiSocket.write(head);
        uiSocket.on('error', () => socket.destroy());
        socket.on('error', () => uiSocket.destroy());
        uiSocket.pipe(socket);
        socket.pipe(uiSocket);
      });

      // Upstream refused the upgrade (e.g. 404): don't leave the client socket hanging
      uiWsReq.on('response', (uiRes) => {
        uiWsReq.setTimeout(0);
        socket.end(`HTTP/1.1 ${uiRes.statusCode || 502} ${String(uiRes.statusMessage || 'Bad Gateway').replace(/[\r\n]/g, '')}\r\n\r\n`);
        uiRes.resume();
      });

      uiWsReq.on('error', () => {
        // The timeout path above already destroyed the client socket;
        // do not double-handle it.
        if (wsProxyTimedOut) return;
        socket.destroy();
      });

      uiWsReq.end();
    }
  });

  let ipCounter = 2; // Start from 10.99.0.2

  function broadcastMeshTopology() {
    console.log('[Fleet Manager] Computing and broadcasting full-mesh SD-WAN topology...');
    const allSats = Array.from(activeSatellites.values());

    for (const sat of allSats) {
      if (!sat.ws || sat.ws.readyState !== WebSocket.OPEN) continue;

      // B-M2: only satellites with an OPEN socket are live peers.
      // Previously every registry entry — including satellites dead
      // for months — was broadcast forever, wasting handshakes and
      // risking traffic to a reassigned IP.
      const peers = allSats
        .filter(p => p.id !== sat.id && p.ws && p.ws.readyState === WebSocket.OPEN && p.wgPublicKey && p.tunnelIp)
        .map(p => {
          const formattedIp = p.ip && p.ip.includes(':') && !p.ip.startsWith('[') ? `[${p.ip}]` : p.ip;
          return {
            publicKey: p.wgPublicKey,
            endpoint: `${formattedIp}:51820`, // Assuming they are reachable on their public IP on 51820
            allowedIps: `${p.tunnelIp!.split('/')[0]}/32`, // Only route their tunnel IP for the mesh
            keepAliveSec: 25,
          };
        });

      // B-M2 (round 3): route through sendToSatellite so the
      // SYNC_WIREGUARD carries a commandId and the satellite's
      // COMMAND_ACK correlates to this send. The old raw ws.send
      // left the ack uncorrelatable and the pending-command sweep
      // unable to notice a missing ack.
      const wgPayload: Record<string, unknown> = {
        interfaceName: 'wg-axon0',
        tunnelIp: sat.tunnelIp,
        listenPort: 51820,
        peers: peers,
      };
      if (sat.wgPrivateKey) {
        wgPayload.privateKey = sat.wgPrivateKey;
      }
      sendToSatellite(sat, 'SYNC_WIREGUARD', wgPayload);
    }
  }

  // B-M2: one fleet-wide timer prunes disconnected entries after the
  // grace period instead of retaining them until the 500-entry cap.
  const meshPruneTimer = setInterval(() => {
    const now = Date.now();
    for (const [id, sat] of activeSatellites.entries()) {
      if (!sat.ws && shouldPruneDisconnectedSatellite(sat.disconnectedAt, now)) {
        activeSatellites.delete(id);
        console.log(`[Fleet Manager] Pruned disconnected satellite ${id} after the mesh grace period`);
      }
    }
  }, 60 * 1000);
  meshPruneTimer.unref?.();

  // B2-H2: WS ping/pong heartbeat plus a lastSeen sweep. The
  // controller used to never probe satellite sockets: no ping/pong,
  // no TCP keepalive, no lastSeen sweep, and the prune timer above
  // only deletes entries with no socket at all. A half-open socket
  // keeps `ws` set and `readyState === OPEN`, so a dead satellite
  // was broadcast as a live WireGuard peer forever and HA
  // transitions "sent" to it reported success. Every 30 s each
  // connected socket is pinged; a socket that misses two pongs, or
  // whose lastSeen is stale past the grace period, is terminated so
  // the close handler clears it. The grace period is deliberately
  // far above the satellite's 15 s telemetry cadence so a live
  // socket is never killed for one slow interval.
  const heartbeatTimer = setInterval(() => {
    const now = Date.now();
    // B2-M1: drop outbound commands whose COMMAND_ACK never
    // arrived (a satellite too old to ack, or an ack lost with a
    // dead socket) instead of leaking the entry forever.
    // R4-B-M3: the expiry used to be only a log line, so
    // /fleet/satellites showed the satellite as healthy while a
    // "notified" HA transition or block had silently never
    // happened. Record the missing ack as the satellite's
    // lastApplyError (with the command id, what was sent, and the
    // wait) so it surfaces in /fleet/satellites. HA-transition and
    // block commands expire on the shorter threshold.
    for (const [commandId, pending] of pendingCommands.entries()) {
      if (isPendingCommandStale(pending.sentAt, now, pendingCommandStaleMsFor(pending.command))) {
        pendingCommands.delete(commandId);
        const sat = activeSatellites.get(pending.satId);
        if (sat) {
          recordCommandAck(sat, {
            command: pending.command,
            commandId,
            success: false,
            error: missingCommandAckError(pending.command, commandId, pending.sentAt, now),
          });
        }
        console.warn(`[Fleet Manager] No COMMAND_ACK from ${pending.satId} for ${pending.command} (${commandId}) sent ${Math.round((now - pending.sentAt) / 1000)}s ago; recorded as lastApplyError for that satellite`);
      }
    }
    for (const [id, sat] of activeSatellites.entries()) {
      const socket = sat.ws;
      if (!socket) continue;
      const lastSeenMs = Date.parse(sat.lastSeen) || 0;
      if (now - lastSeenMs > SATELLITE_LAST_SEEN_GRACE_MS) {
        console.log(`[Fleet Manager] Terminating stale satellite socket ${id}: no message for ${Math.round((now - lastSeenMs) / 1000)}s`);
        try { socket.terminate(); } catch {}
        continue;
      }
      if ((socket as any).isAlive === false) {
        console.log(`[Fleet Manager] Terminating satellite socket ${id}: missed heartbeat pong`);
        try { socket.terminate(); } catch {}
        continue;
      }
      (socket as any).isAlive = false;
      try {
        socket.ping((err: any) => {
          if (err) {
            try { socket.terminate(); } catch {}
          }
        });
      } catch {
        try { socket.terminate(); } catch {}
      }
    }
  }, SATELLITE_HEARTBEAT_MS);
  heartbeatTimer.unref?.();

  wss.on('connection', async (ws: WebSocket, request: http.IncomingMessage, satId: string, mtlsVerified = false, mtlsCertFingerprint?: string) => {
    // Hunt2 S2-10: registration begins — release the upgrade
    // reservation (the registry entry below is now the guard).
    pendingSatelliteUpgrades.delete(satId);
    const remoteIp = request.socket.remoteAddress || '127.0.0.1';
    console.log(`[Fleet Manager] Satellite Enrolled & Connected: ${satId} from ${remoteIp}`);

    const existing = activeSatellites.get(satId);
    const hadOpenExisting = Boolean(existing?.ws && existing.ws !== ws && existing.ws.readyState === WebSocket.OPEN);
    if (existing?.ws && existing.ws !== ws) {
      try {
        existing.ws.terminate();
      } catch {
        // Ignore termination errors
      }
      lastRxTxBytes.delete(satId);
    }

    const headerWgPubKey = Array.isArray(request.headers['x-axonwall-wg-public-key'])
      ? request.headers['x-axonwall-wg-public-key'][0]
      : request.headers['x-axonwall-wg-public-key'];
    let wgPrivateKey: string | undefined;
    let wgPublicKey: string | undefined;
    if (isValidWireGuardPublicKey(headerWgPubKey)) {
      wgPublicKey = headerWgPubKey.trim();
      wgPrivateKey = undefined;
    } else if (mtlsVerified && existing?.wgPrivateKey && existing?.wgPublicKey) {
      wgPrivateKey = existing.wgPrivateKey;
      wgPublicKey = existing.wgPublicKey;
    } else {
      // Do not reuse/disclose an already-enrolled satellite's wgPrivateKey to unverified/bootstrap claimants.
      const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
      const rawPriv = privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32);
      const rawPub = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
      wgPrivateKey = rawPriv.toString('base64');
      wgPublicKey = rawPub.toString('base64');
    }

    let tunnelIp = existing?.tunnelIp;
    if (!tunnelIp) {
      const usedIps = new Set(Array.from(activeSatellites.values()).map(s => s.tunnelIp?.split('/')[0]).filter(Boolean));
      for (let thirdOctet = 0; thirdOctet <= 255 && !tunnelIp; thirdOctet++) {
        for (let fourthOctet = thirdOctet === 0 ? 2 : 1; fourthOctet <= 254; fourthOctet++) {
          const candidate = `10.99.${thirdOctet}.${fourthOctet}`;
          if (!usedIps.has(candidate)) {
            tunnelIp = `${candidate}/16`;
            break;
          }
        }
      }
      if (!tunnelIp) {
        const idx = ipCounter++;
        const thirdOctet = Math.floor(idx / 250) % 256;
        const fourthOctet = (idx % 250) + 2;
        tunnelIp = `10.99.${thirdOctet}.${fourthOctet}/16`;
      }
    }

    const state: SatelliteState = {
      id: satId,
      connectedAt: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      role: existing?.role || (satId.startsWith('edge-') || satId === 'edge' ? 'edge-ngfw' : 'satellite'),
      skuProfile: existing?.skuProfile,
      wanInterface: existing?.wanInterface,
      lanInterface: existing?.lanInterface,
      fastpathOffload: existing?.fastpathOffload,
      ip: remoteIp.replace(/^::ffff:/, ''),
      arch: (request.headers['user-agent']?.includes('arm') ? 'arm64' : 'amd64'),
      wgPrivateKey,
      wgPublicKey,
      mtlsVerified,
      // Audit B1: carry the enrolled cert identity forward so the
      // next reconnect can be checked against it.
      mtlsCertFingerprint: mtlsCertFingerprint ?? existing?.mtlsCertFingerprint,
      tunnelIp,
      wireguard: { tunnelIp },
      ws: ws,
      nextCommandSeq: 1,
      headscaleEnrolled: existing?.headscaleEnrolled || false,
      tailscaleUnsupported: existing?.tailscaleUnsupported || false,
      lastDiagnostics: existing?.lastDiagnostics,
      // B2-M7 follow-up: seed from the persisted synced-routes
      // file when there is no live previous entry — i.e. after a
      // controller restart — so the first sync still deletes routes
      // removed while the controller was down.
      lastSyncedRoutes: existing?.lastSyncedRoutes ?? (persistedSyncedRoutes[satId] ? [...persistedSyncedRoutes[satId]] : undefined),
    };
    activeSatellites.set(satId, state);

    // B-H4 residual: the slow re-check timer for this socket (see
    // the provisioning section below). Declared here so the close
    // handler can clear it.
    let headscaleRecheckTimer: NodeJS.Timeout | null = null;
    const isHeadscalePluginEnabled = (): boolean => {
      const st = loadLocalDesiredState();
      return Boolean(st && isPluginEnabled('headscale', st));
    };

    // B2-H2: liveness probes for this socket. TCP keepalive catches
    // a dead peer at the transport layer; the ws ping/pong pair (the
    // heartbeat timer above) catches a peer that holds the socket
    // open without answering. The error listener exists so a socket
    // error surfaces as a close, not an unhandled 'error' throw.
    try { (ws as any)._socket?.setKeepAlive?.(true, 30000); } catch {}
    (ws as any).isAlive = true;
    ws.on('pong', () => {
      (ws as any).isAlive = true;
      state.lastSeen = new Date().toISOString();
    });
    ws.on('error', () => {});

    // Register event listeners immediately before any async provisioning
    ws.on('message', (message) => {
      state.lastSeen = new Date().toISOString();
      try {
        const text = message.toString();
        const parsed = JSON.parse(text);
        if (parsed.type === 'REQUEST_HEADSCALE') {
          if (!headscaleRequestLimiter.allow(satId)) {
            console.warn(`[Fleet Manager] Rate-limited REQUEST_HEADSCALE from ${satId}`);
          } else {
            // B-H4: satellite-initiated re-provision (e.g. a satellite
            // wiped/reimaged under the same ID, whose latched
            // headscaleEnrolled flag would otherwise never re-send
            // credentials). Runs even when the flag is latched.
            void requestHeadscaleProvision();
          }
        } else if (parsed.type === 'REGISTER_WIREGUARD') {
          const pubKey = parsed.payload?.publicKey;
          if (isValidWireGuardPublicKey(pubKey)) {
            state.wgPublicKey = pubKey.trim();
            state.wgPrivateKey = undefined;
            broadcastMeshTopology();
          }
        } else if (parsed.type === 'COMMAND_ACK') {
          // B2-M1: the satellite acks every acted-on command
          // (success or failure). These used to fall through the
          // handler unexamined, so /fleet/sync, the HA endpoint
          // and /fleet/block counted a ws.send as success while
          // the satellite had failed the apply and said so.
          // Correlate by commandId, record the outcome, and
          // surface the last failure in /fleet/satellites.
          let ack: any = parsed.payload;
          if (typeof ack === 'string') {
            try { ack = JSON.parse(ack); } catch { ack = null; }
          }
          if (ack && typeof ack === 'object') {
            const commandId = typeof ack.commandId === 'string' ? ack.commandId : undefined;
            const command = typeof ack.command === 'string' ? ack.command : 'unknown';
            // Audit B37: bind the ack to the pending command it
            // claims. Ignore it unless the pending command belongs
            // to this satellite and names the same command — a
            // foreign ack must not clear (or poison) another
            // satellite's pending command, and an ack with no
            // matching pending command cannot be verified at all.
            const pending = commandId ? pendingCommands.get(commandId) : undefined;
            if (!pending || pending.satId !== satId || pending.command !== command) {
              console.warn(`[Fleet Manager] Ignoring COMMAND_ACK from ${satId} for ${command}${commandId ? ` (${commandId})` : ''}: no matching pending command for this satellite`);
            } else {
              pendingCommands.delete(commandId!);
              const success = ack.success === true;
              const error = typeof ack.error === 'string' ? ack.error : undefined;
              const ackData = ack.data !== undefined && typeof ack.data === 'object' && ack.data !== null ? (ack.data as Record<string, unknown>) : undefined;
              if (ackData && (command === 'DIAGNOSE_EDGE' || command === 'REPAIR_EDGE')) {
                state.lastDiagnostics = ackData;
                if (
                  state.mtlsVerified &&
                  ackData.healthy === true &&
                  typeof ackData.pendingEspSlot === 'string' &&
                  ackData.pendingEspSlot.trim() !== ''
                ) {
                  console.log(`[Fleet Manager] Verified UKI ${satId} reconnected over mTLS with healthy pending ESP slot ${ackData.pendingEspSlot}; dispatching COMMIT_UKI_SLOT`);
                  sendToSatellite(state, 'COMMIT_UKI_SLOT', {});
                }
              }
              if (
                command === 'SYNC_HEADSCALE' &&
                !success &&
                error &&
                (error.includes('executable file not found') || error.includes('not present in zero-shell'))
              ) {
                state.tailscaleUnsupported = true;
                if (headscaleRecheckTimer) {
                  clearTimeout(headscaleRecheckTimer);
                  headscaleRecheckTimer = null;
                }
                if (state.lastApplyError?.startsWith('SYNC_HEADSCALE:')) {
                  delete state.lastApplyError;
                }
                console.log(`[Fleet Manager] Satellite ${satId} is a zero-shell UKI without a tailscale binary; suppressing further SYNC_HEADSCALE retries`);
              } else {
                recordCommandAck(state, { command, commandId, success, error, data: ackData });
                if (!success) {
                  console.error(`[Fleet Manager] Satellite ${satId} failed ${command}${commandId ? ` (${commandId})` : ''}: ${error || 'failed'}`);
                }
              }
              if (command === 'SYNC_NFTABLES' && !success) {
                state.lastNftSyncError = error || 'SYNC_NFTABLES failed';
                // #218: the failed revision never latched as
                // applied, so mark that exact revision retryable
                // (see retryableFailedSyncRevision). A late failure
                // for a superseded revision must not unlock a
                // retry over the newer dispatch, hence the
                // highest-sent equality check.
                if (pending.revision !== undefined) {
                  const appliedRev = lastAppliedSyncRevision.get(satId);
                  if (
                    highestSentSyncRevision.get(satId) === pending.revision &&
                    (appliedRev === undefined || pending.revision > appliedRev)
                  ) {
                    retryableFailedSyncRevision.set(satId, pending.revision);
                  }
                }
              }
              if (command === 'SYNC_NFTABLES' && success) {
                delete state.lastNftSyncError;
                // Audit #218: only latch and persist the sync revision once the
                // satellite confirms apply success via COMMAND_ACK, so failed
                // applies remain retryable at the same revision. Also ensure
                // a delayed ack from an older superseded SYNC_NFTABLES never
                // confirms a newer unverified ruleset.
                if (pending.revision !== undefined) {
                  if (retryableFailedSyncRevision.get(satId) === pending.revision) {
                    retryableFailedSyncRevision.delete(satId);
                  }
                  const prevRev = lastAppliedSyncRevision.get(satId);
                  if (prevRev === undefined || pending.revision > prevRev) {
                    lastAppliedSyncRevision.set(satId, pending.revision);
                    if (!persistSyncRevisions(Object.fromEntries(lastAppliedSyncRevision))) {
                      console.error(
                        `[Fleet Manager] Sync revision ${pending.revision} acked by ${satId} in memory but NOT persisted to disk`
                      );
                    }
                  }
                }
                if (!state.latestNftCommandId || commandId === state.latestNftCommandId) {
                  sendToSatellite(state, 'CONFIRM_NFTABLES', {});
                  if (state.role === 'edge-ngfw') {
                    sendToSatellite(state, 'DIAGNOSE_EDGE', {
                      wanDevice: state.wanInterface || 'eth0',
                      lanDevice: state.lanInterface || 'eth1',
                    });
                  }
                }
              }
              const waiter = commandId ? pendingCommandWaiters.get(commandId) : undefined;
              if (waiter && waiter.satId === satId) {
                clearTimeout(waiter.timer);
                pendingCommandWaiters.delete(commandId!);
                waiter.resolve({ command, commandId, success, error, data: ackData });
              }
            }
          }
        } else if (parsed.type === 'HARDWARE_ALERT') {
          const alert = typeof parsed.payload === 'string' ? JSON.parse(parsed.payload) : parsed.payload;
          if (alert && typeof alert === 'object') {
            state.lastHardwareAlert = { ...alert, receivedAt: new Date().toISOString() };
            const ev = String((alert as any).event || 'unknown').replace(/[\r\n\x00-\x1f]/g, '');
            const msg = String((alert as any).message || ev).replace(/[\r\n\x00-\x1f]/g, '').slice(0, 256);
            console.warn(`[Fleet Manager] HARDWARE ALERT from ${satId} (${ev}): ${msg}`);
          }
        } else if (parsed.type === 'TELEMETRY_REPORT') {
          let report: any;
          if (typeof parsed.payload === 'string') {
              report = JSON.parse(parsed.payload);
          } else {
              report = parsed.payload;
          }
          // B-L1: a report without metrics used to throw on the log
          // line below (unguarded report.metrics access), which the
          // outer catch swallowed — dropping the whole report, wiping
          // the last-known metrics, and suppressing the PING reply.
          // Skip the metrics block with a warning instead, and always
          // send PING for a well-formed report.
          if (!report || typeof report !== 'object') {
            return;
          }
          // B2-M1: the telemetry fallback for the last hub-command
          // failure (A-M9): the satellite reports it every 15 s,
          // so a COMMAND_ACK lost with a dead socket still surfaces
          // here instead of the failure staying local to the edge.
          if (typeof report.lastApplyError === 'string') {
            if (report.lastApplyError) state.lastApplyError = report.lastApplyError;
            else if (state.lastApplyError) delete state.lastApplyError;
          }
          // B-H4 residual: do not trust the latched enrolled flag
          // alone. The satellite reports its live Headscale
          // enrollment in every telemetry report (absent on old
          // satellites, which is ignored): a reconnected satellite
          // that was wiped/reimaged reports false here, which
          // clears the latched true and re-provisions it, and a
          // true report is positive evidence the node is enrolled.
          // The in-flight/timer guards keep a 15 s telemetry
          // cadence from restarting the bounded backoff run on
          // every report while a retry is already scheduled.
          if (typeof report.headscaleEnrolled === 'boolean') {
            if (report.headscaleEnrolled === false && state.headscaleEnrolled) {
              state.headscaleEnrolled = false;
              if (isHeadscalePluginEnabled() && !headscaleProvisioning && !headscaleRecheckTimer) {
                console.log(`[Fleet Manager] Satellite ${satId} reports no Headscale identity; re-provisioning despite the latched enrolled flag`);
                void requestHeadscaleProvision();
              }
            } else if (report.headscaleEnrolled === true) {
              state.headscaleEnrolled = true;
            }
          }
          if (Array.isArray(report.capabilities)) {
            state.capabilities = report.capabilities
              .filter((c: unknown): c is string => typeof c === 'string' && c.length > 0 && c.length <= 64)
              .slice(0, 32);
          }
          if (typeof report.harvesterSupported === 'boolean' || state.capabilities?.includes('threat-harvester')) {
            state.harvesterSupported = Boolean(report.harvesterSupported || state.capabilities?.includes('threat-harvester'));
          }
          if (typeof report.harvesterActive === 'boolean') {
            state.harvesterActive = report.harvesterActive;
          }
          if (typeof report.harvesterError === 'string') {
            state.harvesterError = report.harvesterError || undefined;
          }
          if (typeof report.harvesterEventsShipped === 'number' && Number.isFinite(report.harvesterEventsShipped)) {
            state.harvesterEventsShipped = Math.max(0, Math.floor(report.harvesterEventsShipped));
          }
          if (typeof report.harvesterEventsDropped === 'number' && Number.isFinite(report.harvesterEventsDropped)) {
            state.harvesterEventsDropped = Math.max(0, Math.floor(report.harvesterEventsDropped));
          }
          if (report.metrics) {
            if (!isValidSatelliteId(satId)) {
              return;
            }
            const sanitizedMetrics = sanitizeSatelliteMetrics(report.metrics);
            if (!sanitizedMetrics) {
              console.warn(`[Fleet Manager] Ignoring malformed telemetry metrics from ${satId}`);
            } else {
              if (report.metrics?.skuProfile !== undefined && !sanitizedMetrics.skuProfile) {
                console.warn(`[Fleet Manager] Ignoring invalid skuProfile from ${satId}`);
              }
              state.metrics = sanitizedMetrics;
              // B-M5: telemetry is only a fallback signal for nodes with
              // no configured fleet role (see deriveSatelliteRole). A
              // configured role wins over telemetry, and when pid1Mode
              // stops being reported the latched edge role is cleared
              // instead of sticking forever.
              const localState = readCachedDesiredStateBestEffort();
              const fleetNode = localState?.fleet?.nodes?.find((n) => n.id === satId);
              state.role = deriveSatelliteRole({
                configuredRole: fleetNode?.role,
                currentRole: state.role,
                satelliteId: satId,
                pid1ModeReported: Boolean(sanitizedMetrics.pid1Mode),
              });
              if (sanitizedMetrics.skuProfile) {
                state.skuProfile = sanitizedMetrics.skuProfile;
              }
              console.log(
                `[Fleet Manager] Telemetry from ${satId}: CPU ${sanitizedMetrics.cpuUsagePercent.toFixed(1)}% | RAM ${sanitizedMetrics.memUsagePercent.toFixed(1)}% | Active Conns: ${sanitizedMetrics.activeConns}`
              );

              // Update Prometheus metrics with finite non-negative values
              satUptimeGauge.set({ satellite_id: satId }, sanitizedMetrics.uptimeSeconds);
              satCpuGauge.set({ satellite_id: satId }, sanitizedMetrics.cpuUsagePercent);
              satMemGauge.set({ satellite_id: satId }, sanitizedMetrics.memUsagePercent);
              satConnsGauge.set({ satellite_id: satId }, sanitizedMetrics.activeConns);

              // Handle counter increments safely (including counter reset across satellite reboot)
              const currentRx = sanitizedMetrics.rxBytesTotal;
              const currentTx = sanitizedMetrics.txBytesTotal;
              const last = lastRxTxBytes.get(satId) || { rx: 0, tx: 0 };

              const rxDelta = currentRx >= last.rx ? currentRx - last.rx : currentRx;
              const txDelta = currentTx >= last.tx ? currentTx - last.tx : currentTx;
              if (rxDelta > 0) satRxBytesGauge.inc({ satellite_id: satId }, rxDelta);
              if (txDelta > 0) satTxBytesGauge.inc({ satellite_id: satId }, txDelta);

              lastRxTxBytes.set(satId, { rx: currentRx, tx: currentTx });

              const satHost = fleetNode?.name || satId;
              void bridgeSatelliteMetricsToVM(satId, satHost, sanitizedMetrics, { stateOverride: localState });
            }
          } else {
            console.log(`[Fleet Manager] Telemetry from ${satId} without metrics; keeping last-known metrics.`);
          }

          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'PING', payload: {} }));
          }
        } else if (parsed.type === 'EDGE_FLOW_BATCH') {
          if (!isValidSatelliteId(satId)) {
            return;
          }
          const batch = typeof parsed.payload === 'string' ? JSON.parse(parsed.payload) : parsed.payload;
          const localState = readCachedDesiredStateBestEffort();
          const fleetNode = localState?.fleet?.nodes?.find((n) => n.id === satId);
          const satHost = fleetNode?.name || satId;
          const rawExporterIp = state.wireguard?.tunnelIp || state.tunnelIp || state.ip || '';
          const exporterIp = String(rawExporterIp).trim().split('/')[0] || '';
          const fallbackFlowEndMs =
            typeof batch?.timestamp === 'number' && Number.isFinite(batch.timestamp) && batch.timestamp > 0
              ? batch.timestamp > 1e12
                ? Math.floor(batch.timestamp)
                : Math.floor(batch.timestamp * 1000)
              : Date.now();
          let sanitizedFlows: Record<string, unknown>[] | undefined;
          let sanitizedLogs: Record<string, unknown>[] | undefined;

          if (Array.isArray(batch?.flows)) {
            const flows: Record<string, unknown>[] = (batch.flows as unknown[])
              .slice(0, 500)
              .filter((f): f is Record<string, unknown> => Boolean(f) && typeof f === 'object' && !Array.isArray(f))
              .map((f) => sanitizeSatelliteFlowRecord(f, exporterIp, satId, satHost, fallbackFlowEndMs));
            sanitizedFlows = flows;
            state.edgeFlows = flows.slice(0, 100);
            if (flows.length > 0) {
              satFlowsCounter.inc({ satellite_id: satId }, flows.length);
            }
          }
          if (Array.isArray(batch?.firewallLogs) && batch.firewallLogs.length > 0) {
            const logs: Record<string, unknown>[] = (batch.firewallLogs as unknown[])
              .slice(0, 500)
              .map((entry) => sanitizeSatelliteFirewallLog(entry, satId, satHost));
            sanitizedLogs = logs;
            const existingLogs = state.edgeFirewallLogs || [];
            state.edgeFirewallLogs = [...logs, ...existingLogs].slice(0, 100);
            if (logs.length > 0) {
              satFlowsCounter.inc({ satellite_id: satId }, logs.length);
            }
          }
          void bridgeSatelliteFlowsAndLogs(
            satId,
            satHost,
            exporterIp,
            { timestamp: batch?.timestamp, flows: sanitizedFlows, firewallLogs: sanitizedLogs },
            { stateOverride: localState }
          );
        } else if (parsed.type === 'HARVESTER_EVENTS') {
          if (!state.mtlsVerified || !isValidSatelliteId(satId)) {
            return;
          }
          if (!harvesterIngestLimiter.allow(satId)) {
            console.warn(`[Fleet Manager] Rate-limited HARVESTER_EVENTS from ${satId}`);
            return;
          }
          const rawPayload = typeof parsed.payload === 'string' ? parsed.payload : JSON.stringify(parsed.payload ?? {});
          if (Buffer.byteLength(rawPayload, 'utf8') > 262144) {
            console.warn(`[Fleet Manager] Dropping oversized HARVESTER_EVENTS batch from ${satId}`);
            return;
          }
          const batch = typeof parsed.payload === 'string' ? JSON.parse(parsed.payload) : parsed.payload;
          if (!batch || typeof batch !== 'object' || !Array.isArray(batch.events)) {
            return;
          }
          if (typeof batch.eventsShipped === 'number' && Number.isFinite(batch.eventsShipped)) {
            state.harvesterEventsShipped = Math.max(0, Math.floor(batch.eventsShipped));
          }
          if (typeof batch.eventsDropped === 'number' && Number.isFinite(batch.eventsDropped)) {
            state.harvesterEventsDropped = Math.max(0, Math.floor(batch.eventsDropped));
          }
          const localState = readCachedDesiredStateBestEffort();
          const fleetNode = localState?.fleet?.nodes?.find((n) => n.id.toLowerCase() === satId.toLowerCase());
          const site = (fleetNode as any)?.site || os.hostname();
          // Always attribute strictly to the mTLS-authenticated satId; ignore any payload satelliteId.
          void forwardHarvesterEventsToDaemon(satId, site, batch.events);
        }
      } catch {
        // Ping or non-JSON message
      }
    });

    ws.on('close', () => {
      console.log(`[Fleet Manager] Satellite Disconnected: ${satId}`);
      // B-H4 residual: a disconnect cancels the slow re-check for
      // this socket; the next connect starts a fresh provisioning
      // run instead.
      if (headscaleRecheckTimer) {
        clearTimeout(headscaleRecheckTimer);
        headscaleRecheckTimer = null;
      }
      for (const [cmdId, waiter] of pendingCommandWaiters.entries()) {
        if (waiter.satId === satId) {
          clearTimeout(waiter.timer);
          pendingCommandWaiters.delete(cmdId);
          waiter.resolve({ command: 'DISCONNECTED', commandId: cmdId, success: false, error: 'Satellite disconnected before COMMAND_ACK arrived' });
        }
      }
      const current = activeSatellites.get(satId);
      if (current?.ws === ws) {
        satUptimeGauge.remove({ satellite_id: satId });
        satCpuGauge.remove({ satellite_id: satId });
        satMemGauge.remove({ satellite_id: satId });
        satConnsGauge.remove({ satellite_id: satId });
        // B-M3: remove the counters like the gauges. Otherwise the
        // next telemetry report after a reconnect increments the
        // persistent counter by the satellite's entire lifetime total
        // again, because lastRxTxBytes restarts at zero.
        satRxBytesGauge.remove({ satellite_id: satId });
        satTxBytesGauge.remove({ satellite_id: satId });
        satFlowsCounter.remove({ satellite_id: satId });
        lastRxTxBytes.delete(satId);
        current.ws = undefined;
        // B-M2: timestamp the disconnect for grace-period pruning.
        current.disconnectedAt = new Date().toISOString();
        // B-H2b residual: a disconnect deliberately does NOT clear
        // the recorded active edge. The edge keeps its kernel HA
        // state (LAN VIP, shared WAN MAC) across a network flap, so
        // forgetting it here is what let the next promote skip the
        // demote and create a dual-active split-brain. Only an
        // explicit DEMOTE clears the record.
        broadcastMeshTopology();
      }
    });

    // 1. Headscale ZTP Identity Provisioning (only on initial enrollment / if not already enrolled)
    // B-H4: previously a single attempt per controller lifetime — any
    // failure was only logged, with no retry and no re-trigger, and a
    // reconnecting satellite kept its latched headscaleEnrolled flag
    // forever. Now provisioning retries on bounded backoff while the
    // socket is open, and it is NOT awaited: the initial ruleset sync
    // below must not wait out up to ~110s of backoff.
    const provisionHeadscale = () => provisionHeadscaleWithRetry({
      listUsers,
      createUser,
      createPreAuthKey,
      serverUrl: process.env.HEADSCALE_EXTERNAL_URL || 'https://hub.axonwall.local',
      send: (msg) => {
        // B2-M1: stamp a commandId so the satellite's COMMAND_ACK
        // for the SYNC_HEADSCALE correlates to this send.
        const m = msg as { type: string; payload: unknown };
        if (!sendToSatellite(state, m.type, m.payload)) {
          throw new Error('satellite socket closed before SYNC_HEADSCALE could be sent');
        }
      },
      isOpen: () => ws.readyState === WebSocket.OPEN,
    });
    let headscaleProvisioning: Promise<boolean> | null = null;
    const scheduleHeadscaleRecheck = (): void => {
      // B-H4 residual: the bounded backoff above exhausts after
      // ~110 s, and then nothing retried on this socket even after
      // Headscale recovered. Keep a slow re-check until the
      // satellite is enrolled or the socket closes.
      if (headscaleRecheckTimer || !isHeadscalePluginEnabled()) return;
      headscaleRecheckTimer = setTimeout(() => {
        headscaleRecheckTimer = null;
        if (ws.readyState === WebSocket.OPEN && !state.headscaleEnrolled && isHeadscalePluginEnabled()) {
          void requestHeadscaleProvision();
        }
      }, HEADSCALE_RECHECK_MS);
      headscaleRecheckTimer.unref?.();
    };
    const requestHeadscaleProvision = (): Promise<boolean> => {
      if (!isHeadscalePluginEnabled() || state.tailscaleUnsupported) {
        return Promise.resolve(false);
      }
      if (headscaleProvisioning) return headscaleProvisioning;
      headscaleProvisioning = provisionHeadscale().then((ok) => {
        // On failure the flag clears, so the next connect retries
        // automatically; on success the satellite is enrolled.
        state.headscaleEnrolled = ok;
        headscaleProvisioning = null;
        if (ok) console.log(`[Fleet Manager] Dispatched Headscale ZTP credentials to ${satId}`);
        else {
          console.error(`[Fleet Manager] Headscale provisioning for ${satId} exhausted its retries; it will retry on reconnect, on a REQUEST_HEADSCALE message, or on the slow re-check`);
          scheduleHeadscaleRecheck();
        }
        return ok;
      });
      return headscaleProvisioning;
    };
    if (!state.headscaleEnrolled && isHeadscalePluginEnabled()) {
      void requestHeadscaleProvision();
    }

    // 2. Push initial compiled nftables ruleset (and SYNC_INTERFACES / SYNC_ROUTES for edge-ngfw)
    // Hunt2 S2-5(b): the reconnect push used to send on-disk state
    // with no revision, overwriting a higher explicit-revision
    // sync the satellite had already applied. When an explicit
    // revision is known for this satellite, skip the unversioned
    // disk push (loudly) — the operator re-syncs with a higher
    // revision. First enrollment (no revision known) still gets
    // the disk state.
    if (ws.readyState === WebSocket.OPEN) {
      if (lastAppliedSyncRevision.has(satId) || highestSentSyncRevision.has(satId)) {
        console.warn(
          `[Fleet Manager] Skipping unversioned reconnect DesiredState push for ${satId}: an explicit sync revision ` +
            `(${Math.max(lastAppliedSyncRevision.get(satId) ?? -1, highestSentSyncRevision.get(satId) ?? -1)}) was already applied/sent; ` +
            `re-sync via /fleet/sync with a higher revision if the satellite needs state`
        );
      } else {
        syncSatelliteDesiredState(state);
      }
    }

    // 2b. B-H2b residual: re-assert HA state on (re)connect. The
    // recorded active edge keeps its kernel VIP/MAC across a flap
    // and the controller may have restarted since it was promoted,
    // so re-send the recorded promotion to it; demote any other
    // edge that reconnects while a different edge is recorded
    // active, since it may still hold a stale VIP from being
    // superseded while it was disconnected. A DEMOTE to an edge
    // that was never promoted is a harmless standby no-op.
    if (activeHaEdgeId === satId) {
      if (!mtlsVerified && hadOpenExisting) {
        console.warn(`[Fleet Manager] Refusing unverified HA PROMOTE takeover for ${satId} while another socket was already open`);
      } else {
        const vip = activeHaLanVip || loadLocalDesiredState()?.hostedEdge?.lan?.edgeAddress;
        if (vip) {
          sendHaTransition(state, 'PROMOTE', 'active', activeHaSharedWanMac, vip);
        } else {
          console.warn(`[Fleet Manager] Not re-asserting HA promotion for ${satId}: no LAN VIP recorded or configured`);
        }
      }
    } else if (activeHaEdgeId && state.role === 'edge-ngfw') {
      // B-H4 (round 3): match on the derived role only, exactly
      // like the untargeted DEMOTE in /fleet/ha-transition (B2-L1).
      // The id prefix is a fallback inside deriveSatelliteRole, not
      // a role: syncSatelliteDesiredState above already set
      // state.role from the fleet node's CONFIGURED role, so a node
      // configured as 'satellite' but named 'edge-*' has
      // state.role === 'satellite' here, and the old
      // `satId.startsWith('edge-')` clause demoted it anyway — and
      // the satellite's Demote admin-downs its WAN, which for a
      // plain satellite is its uplink (remotely bricked until local
      // intervention). Only a derived edge-ngfw is demoted.
      sendHaTransition(state, 'DEMOTE', 'standby');
    }

    // 3. Broadcast mesh update to all satellites (including the new one)
    broadcastMeshTopology();
  });

  await new Promise<void>((resolve, reject) => {
    const onErr = (err: Error) => {
      server.removeListener('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener('error', onErr);
      const addr = server.address();
      const boundPort = addr && typeof addr === 'object' ? addr.port : port;
      console.log(`[EluvixOS Controller] Fleet Manager listening on ${listenHost}:${boundPort}`);
      resolve();
    };
    server.once('error', onErr);
    server.once('listening', onListening);
    server.listen(port, listenHost);
  });

  const addr = server.address();
  const boundPort = addr && typeof addr === 'object' ? addr.port : port;

  return {
    port: boundPort,
    server,
    mainServer,
    wss,
    getHasFleetMtlsCa: () => tlsState.hasFleetMtlsCa,
    reloadTlsContext,
    close: async () => {
      clearInterval(meshPruneTimer);
      clearInterval(heartbeatTimer);
      if (tlsRefreshTimer) {
        clearInterval(tlsRefreshTimer);
        tlsRefreshTimer = null;
      }
      for (const client of wss.clients) {
        try { client.terminate(); } catch {}
      }
      await new Promise<void>((resolve) => {
        wss.close(() => resolve());
      });
      if (typeof (server as any).closeAllConnections === 'function') {
        (server as any).closeAllConnections();
      }
      if (typeof (mainServer as any).closeAllConnections === 'function') {
        (mainServer as any).closeAllConnections();
      }
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}

async function main() {
  await startControllerServer();
}

export function isFleetPluginEnabledForController(state: DesiredState | null | undefined): boolean {
  const envFleet = process.env.AXONWALL_FLEET_ENABLED?.toLowerCase();
  if (envFleet === 'true' || envFleet === '1') {
    return true;
  }
  return Boolean(state && (isPluginEnabled('fleet-controller', state) || state.hostedEdge?.enabled));
}

export function isMetricsMtlsAuthorized(
  tlsSocket: { authorized?: boolean } | null | undefined,
  hasConfiguredFleetCa: boolean
): boolean {
  return Boolean(hasConfiguredFleetCa && tlsSocket && tlsSocket.authorized === true);
}

export {
  bridgeSatelliteFlowsAndLogs,
  bridgeSatelliteMetricsToVM,
  formatSatellitePromMetrics,
  isDisallowedObservabilityIp,
  isValidSatelliteId,
  normalizeFlowProtocol,
  readCachedDesiredStateBestEffort,
  resolveControllerObservabilityTargets,
  sanitizeSatelliteFirewallLog,
  sanitizeSatelliteFlowRecord,
  validateObservabilityTargetUrl,
} from './telemetry-bridge.js';

const isDirectExecution = () => {
  if (process.env.NODE_ENV === 'test') return false;
  try {
    return !!process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
  } catch {
    return false;
  }
};

if (isDirectExecution()) {
  main().catch((err) => {
    console.error('[EluvixOS Controller] Fatal error:', err);
    process.exit(1);
  });
}
