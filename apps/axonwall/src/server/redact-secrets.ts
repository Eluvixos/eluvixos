// Shared secret redactor for DesiredState-shaped data.
//
// Moved out of agent.ts: that file starts with 'use server', so every
// export in it is a Server Action — and Server Actions must be async.
// This redactor is synchronous, so exporting it from agent.ts broke the
// Next.js production build ("Server Actions must be async functions").
// A plain module has no such constraint, and it is the shared home the
// Audit D1 follow-up TODO in backup.ts already pointed at: agent.ts,
// gitops-internal.ts, and (eventually) backup.ts all redact with the
// same key pattern, mask, and non-redact list.

export const REDACT_MASK = '********';

const RECURSIVE_SECRET_KEY_PATTERN =
  /(?:password|passphrase|secret|token|salt|community|apiKey|accessKey|accessKeyId|presharedKey|psk|privateKey|encryptionKey|hmacKey|secretKey|mtlsKey|serverKey|caKey|tlsAuthKey|authKey|authPass|privPass|cryptoPass|webhookUrl|customUpdateUrl|externalDatastoreEndpoint|geoipCityDownloadUrl|geoipAsnDownloadUrl)(?:Base64|Pem)?$/i;
// Audit 2026-12-24 #5: the pattern above missed schema fields whose
// names do not end in a known secret suffix — keyPem (imported TLS
// private key, schemas ImportedTlsCertificateSchema) and tlsCryptKey
// (OpenVPN static key, OpenVpnServerSchema) were readable by readonly
// sessions and landed in GitOps/backup snapshots. This registry is
// the schema-driven half of the fix: every DesiredState schema field
// that carries secret material, by exact name. When adding a secret
// field to @axonwall/lib/schemas, add it here too — the regression
// test in audit-batch-a.test.ts pins the known misses.
export const SECRET_FIELD_REGISTRY = new Set([
  'keyPem',
  'tlsCryptKey',
  'tlsAuthKey',
  'serverKey',
  'privateKey',
  'privateKeyBase64',
  'presharedKey',
  'mtlsKey',
  'eabHmacKey',
  'encryptionKey',
  'secretKey',
  'apiKey',
  'apiSecret',
  'accessKey',
  'litestreamAccessKeyId',
  'litestreamSecretAccessKey',
  'chapSecret',
  'clientSecret',
  'radiusSecret',
  'webhookSecret',
  'anonymizationSalt',
  'authPassword',
  'adminPassword',
  'monitorPassword',
  'superuserPassword',
  'privPassword',
  'v3AuthPass',
  'v3CryptoPass',
  'dnsApiToken',
  'bearerToken',
  'bpfToken',
  'ingestToken',
  'matrixAccessToken',
  'scrapeToken',
  'ztpToken',
  'authToken',
  'apiToken',
]);
// Value-level catch: a PEM private-key block (or OpenVPN static key)
// is secret material no matter what field it sits in — including
// free-form plugin config records the registry cannot enumerate.
// Public material (CERTIFICATE, PUBLIC KEY) is deliberately not
// matched: certPem/caPem stay readable.
const PEM_PRIVATE_KEY_VALUE_PATTERN =
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|-----BEGIN OpenVPN Static key V1-----/;

export function isPemPrivateKeyValue(value: string): boolean {
  return PEM_PRIVATE_KEY_VALUE_PATTERN.test(value);
}
const SENSITIVE_URI_PARAM_PATTERN =
  /^(?:token|secret|password|pass|apikey|api_key|access_key|secret_key|key|sig|signature|auth|license_key)$/i;
const NON_REDACT_KEY_NAMES = new Set([
  'keyPreview',
  'publicKey',
  'sshPublicKey',
  'peerPublicKey',
  'passwordPolicy',
  'tokenType',
  'saltLength',
  'keyType',
  'keySize',
]);
const STABLE_ARRAY_KEYS = ['id', 'name', 'hostname', 'iqn', 'username', 'vmid'] as const;

function isSecretKeyName(key: string): boolean {
  return (
    !NON_REDACT_KEY_NAMES.has(key) &&
    (SECRET_FIELD_REGISTRY.has(key) || RECURSIVE_SECRET_KEY_PATTERN.test(key))
  );
}

function redactCredentialUri(value: string): string {
  if (!value.includes('://')) {
    return value;
  }
  try {
    const parsed = new URL(value);
    if (parsed.username || parsed.password) {
      return REDACT_MASK;
    }
    let changed = false;
    for (const [k] of parsed.searchParams.entries()) {
      if (SENSITIVE_URI_PARAM_PATTERN.test(k)) {
        parsed.searchParams.set(k, REDACT_MASK);
        changed = true;
      }
    }
    return changed ? parsed.toString() : value;
  } catch {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/@\s]+@/.test(value)) {
      return REDACT_MASK;
    }
    return value;
  }
}

function restoreCredentialUri(candVal: string, liveVal: string): string {
  if (candVal === REDACT_MASK) {
    return redactCredentialUri(liveVal) === REDACT_MASK ? liveVal : candVal;
  }
  if (!candVal.includes(REDACT_MASK) || !candVal.includes('://') || !liveVal.includes('://')) {
    return candVal;
  }
  try {
    const candUrl = new URL(candVal);
    const liveUrl = new URL(liveVal);
    if (candUrl.origin === liveUrl.origin && candUrl.pathname === liveUrl.pathname) {
      let changed = false;
      for (const [k, v] of candUrl.searchParams.entries()) {
        if (v === REDACT_MASK && SENSITIVE_URI_PARAM_PATTERN.test(k)) {
          const liveParam = liveUrl.searchParams.get(k);
          if (liveParam && liveParam !== REDACT_MASK) {
            candUrl.searchParams.set(k, liveParam);
            changed = true;
          }
        }
      }
      if (changed) {
        return candUrl.toString();
      }
    }
  } catch {}
  return redactCredentialUri(liveVal) === candVal ? liveVal : candVal;
}

export function redactSecretsRecursively(node: unknown, visited = new Set<object>()): void {
  if (!node || typeof node !== 'object') {
    return;
  }
  if (visited.has(node)) {
    return;
  }
  visited.add(node);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      const item = node[i];
      if (typeof item === 'string' && item !== REDACT_MASK) {
        node[i] = isPemPrivateKeyValue(item) ? REDACT_MASK : redactCredentialUri(item);
      } else if (item && typeof item === 'object') {
        redactSecretsRecursively(item, visited);
      }
    }
    return;
  }

  const record = node as Record<string, unknown>;
  for (const [key, val] of Object.entries(record)) {
    if (typeof val === 'string') {
      if (val.length === 0 || val === REDACT_MASK) {
        continue;
      }
      if (isSecretKeyName(key) || isPemPrivateKeyValue(val)) {
        record[key] = REDACT_MASK;
      } else {
        record[key] = redactCredentialUri(val);
      }
    } else if (val && typeof val === 'object') {
      redactSecretsRecursively(val, visited);
    }
  }
}

export function redactDesiredStateSecrets<T>(state: T): T {
  const redacted = structuredClone(state);
  if (redacted && typeof redacted === 'object') {
    const portKnocking = (redacted as Record<string, any>)?.headscale?.wanInvite?.portKnocking;
    if (portKnocking && typeof portKnocking === 'object' && Array.isArray(portKnocking.sequence)) {
      portKnocking.sequence = [];
    }
    redactSecretsRecursively(redacted);
  }
  return redacted;
}

export function hasRedactedSecrets(node: unknown, visited = new Set<object>()): boolean {
  if (!node || typeof node !== 'object') {
    return typeof node === 'string' && node.includes(REDACT_MASK);
  }
  if (visited.has(node)) {
    return false;
  }
  visited.add(node);

  const knockSeq = (node as Record<string, any>)?.headscale?.wanInvite?.portKnocking?.sequence;
  if (Array.isArray(knockSeq) && knockSeq.length === 0) {
    return true;
  }

  if (Array.isArray(node)) {
    return node.some((item) => hasRedactedSecrets(item, visited));
  }

  for (const val of Object.values(node as Record<string, unknown>)) {
    if (hasRedactedSecrets(val, visited)) {
      return true;
    }
  }
  return false;
}

function findMatchingArrayElement(
  candItem: Record<string, unknown>,
  fallbackIndex: number,
  liveArr: unknown[]
): unknown {
  for (const k of STABLE_ARRAY_KEYS) {
    const cVal = candItem[k];
    if ((typeof cVal !== 'string' && typeof cVal !== 'number') || cVal === '') {
      continue;
    }
    const match = liveArr.find((entry) => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
      return (entry as Record<string, unknown>)[k] === cVal;
    });
    if (match !== undefined) {
      return match;
    }
  }

  const fallback = liveArr[fallbackIndex];
  if (!fallback || typeof fallback !== 'object' || Array.isArray(fallback)) {
    return undefined;
  }
  const fallbackRec = fallback as Record<string, unknown>;
  const hasConflictingKey = STABLE_ARRAY_KEYS.some((k) => {
    const cVal = candItem[k];
    const lVal = fallbackRec[k];
    return (
      (typeof cVal === 'string' || typeof cVal === 'number') &&
      cVal !== '' &&
      (typeof lVal === 'string' || typeof lVal === 'number') &&
      lVal !== '' &&
      cVal !== lVal
    );
  });
  return hasConflictingKey ? undefined : fallback;
}

function restoreSecretsNode(
  candNode: unknown,
  liveNode: unknown,
  visited = new Set<object>()
): void {
  if (!candNode || typeof candNode !== 'object') {
    return;
  }
  if (visited.has(candNode)) {
    return;
  }
  visited.add(candNode);

  if (Array.isArray(candNode)) {
    if (!Array.isArray(liveNode)) {
      return;
    }
    for (let i = 0; i < candNode.length; i += 1) {
      const candItem = candNode[i];
      if (typeof candItem === 'string') {
        const liveItem = liveNode[i];
        if (typeof liveItem === 'string' && liveItem !== REDACT_MASK) {
          candNode[i] =
            candItem === REDACT_MASK && isPemPrivateKeyValue(liveItem)
              ? liveItem
              : restoreCredentialUri(candItem, liveItem);
        }
      } else if (candItem && typeof candItem === 'object' && !Array.isArray(candItem)) {
        const liveMatch = findMatchingArrayElement(
          candItem as Record<string, unknown>,
          i,
          liveNode
        );
        if (liveMatch !== undefined) {
          restoreSecretsNode(candItem, liveMatch, visited);
        }
      } else if (Array.isArray(candItem)) {
        restoreSecretsNode(candItem, liveNode[i], visited);
      }
    }
    return;
  }

  if (!liveNode || typeof liveNode !== 'object' || Array.isArray(liveNode)) {
    return;
  }
  const candRec = candNode as Record<string, unknown>;
  const liveRec = liveNode as Record<string, unknown>;
  for (const [key, candVal] of Object.entries(candRec)) {
    const liveVal = liveRec[key];
    if (typeof candVal === 'string') {
      if (typeof liveVal !== 'string' || liveVal === REDACT_MASK) {
        continue;
      }
      if (candVal === REDACT_MASK) {
        if (isSecretKeyName(key) || isPemPrivateKeyValue(liveVal)) {
          candRec[key] = liveVal;
        } else {
          candRec[key] = restoreCredentialUri(candVal, liveVal);
        }
      } else if (candVal.includes(REDACT_MASK)) {
        candRec[key] = restoreCredentialUri(candVal, liveVal);
      }
    } else if (candVal && typeof candVal === 'object') {
      restoreSecretsNode(candVal, liveVal, visited);
    }
  }
}

export function restoreRedactedSecrets<T>(candidate: T, liveState: unknown): T {
  if (!candidate || typeof candidate !== 'object') {
    return candidate;
  }

  const candKnock = (candidate as Record<string, any>)?.headscale?.wanInvite?.portKnocking;
  if (
    candKnock &&
    typeof candKnock === 'object' &&
    Array.isArray(candKnock.sequence) &&
    candKnock.sequence.length === 0
  ) {
    const liveSeq = (liveState as Record<string, any> | null | undefined)?.headscale?.wanInvite
      ?.portKnocking?.sequence;
    if (Array.isArray(liveSeq) && liveSeq.length > 0) {
      candKnock.sequence = [...liveSeq];
    } else {
      delete candKnock.sequence;
    }
  }

  restoreSecretsNode(candidate, liveState);
  return candidate;
}
