// Shared session-revocation semantics (audit 2026-12-24 #6).
//
// The web console (apps/axonwall/src/server/session-revocation.ts) and
// the controller's virt-console WebSocket upgrade
// (apps/axonwall-controller/src/index.ts) must agree on what "revoked"
// means. They used to each hand-roll the check and diverged: the
// controller compared the bare jti against revoked-jtis lines that are
// stored as `jti:exp`, and it never consulted the per-user epochs, so a
// revoked operator/admin kept console access until JWT expiry (8h).
//
// This module is the single pure implementation both callers share.
// File I/O (where the epoch/denylist files live) stays with each
// caller; parsing and the decision live here.

export interface RevocableSessionClaims {
  username: string;
  source?: string;
  sessionEpoch?: number;
  userSessionEpoch?: number;
  jti?: string;
}

export interface SessionRevocationState {
  /** Appliance-wide epoch (session-epoch file); 0 when never bumped. */
  globalEpoch: number;
  /** Per-user epochs keyed by normalizeEpochUserKey (user-session-epochs.json). */
  userEpochs: ReadonlyMap<string, number>;
  /** Denylisted jtis mapped to their JWT expiry (unix seconds). */
  revokedJtis: ReadonlyMap<string, number>;
}

export const DEFAULT_REVOKED_TTL_SEC = 8 * 3600;

/** Canonical per-user epoch key: source-prefixed for ldap/oidc. */
export function normalizeEpochUserKey(username: string, source?: string): string {
  const cleanUser = username.trim().toLowerCase();
  if (!cleanUser) return '';
  if (source === 'oidc' && !cleanUser.startsWith('oidc:')) {
    return `oidc:${cleanUser}`;
  }
  if (source === 'ldap' && !cleanUser.startsWith('ldap:')) {
    return `ldap:${cleanUser}`;
  }
  return cleanUser;
}

/**
 * Parse revoked-jtis file content. Lines are `jti:exp` (exp = unix
 * seconds); a bare `jti` line (legacy) is kept for the default TTL.
 * Expired entries are dropped.
 */
export function parseRevokedJtis(
  content: string,
  nowSec = Math.floor(Date.now() / 1000)
): Map<string, number> {
  const out = new Map<string, number>();
  for (const rawLine of content.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    const lastColon = line.lastIndexOf(':');
    let jti = line;
    let exp = nowSec + DEFAULT_REVOKED_TTL_SEC;
    if (lastColon > 0) {
      const maybeExp = line.slice(lastColon + 1);
      if (/^\d+$/.test(maybeExp)) {
        jti = line.slice(0, lastColon);
        exp = Number(maybeExp);
      }
    }
    if (jti && exp > nowSec && exp > (out.get(jti) ?? 0)) {
      out.set(jti, exp);
    }
  }
  return out;
}

/** Parse user-session-epochs.json content into a key -> epoch map. */
export function parseUserSessionEpochs(content: string): Map<string, number> {
  const out = new Map<string, number>();
  try {
    const parsed = JSON.parse(content) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') return out;
    for (const [k, v] of Object.entries(parsed)) {
      const num = Number(v);
      if (Number.isFinite(num) && num > (out.get(k) ?? 0)) {
        out.set(k, num);
      }
    }
  } catch {}
  return out;
}

/**
 * True when a decoded session has been revoked or predates an epoch:
 * global epoch mismatch, per-user epoch bumped past the stamp (or the
 * stamped epoch's record vanished — fail closed), or denylisted jti.
 */
export function isSessionRevokedAgainst(
  session: RevocableSessionClaims,
  state: SessionRevocationState
): boolean {
  if ((session.sessionEpoch ?? 0) !== state.globalEpoch) return true;
  const stampedUserEpoch = session.userSessionEpoch ?? 0;
  const key = normalizeEpochUserKey(session.username, session.source);
  const currentUserEpoch = key ? (state.userEpochs.get(key) ?? 0) : 0;
  if (stampedUserEpoch < currentUserEpoch) return true;
  // Fail closed: a token stamped with a nonzero per-user epoch whose
  // key has since vanished (eviction, lost/corrupt epoch file) was
  // minted after a revocation bump we can no longer see.
  if (stampedUserEpoch > 0 && currentUserEpoch === 0) return true;
  if (session.jti && state.revokedJtis.has(session.jti)) return true;
  return false;
}
