'use server';

import { cookies, headers } from 'next/headers';
import { redirect } from 'next/navigation';
import * as fs from 'node:fs';
import * as path from 'node:path';

import {
  authenticateLocalAdmin,
  mintSupabaseToken,
  verifyToken,
} from '@eluvixos/lib/ldap';
import { DEFAULT_ROLES, type UserSession } from '@eluvixos/lib/rbac';
import {
  getEtcConfigDir,
  getPersistConfigDir,
  getStateDir,
} from './dev-paths';

import { SESSION_COOKIE, getJwtSecret } from './auth-constants';
import {
  assertActionPermitted,
  isPasswordChangeEnforced,
  isVpnPortalOnlyUser,
  passwordChangeRequiredNow,
} from './auth-guard';
import { callAgentApiResponse } from './agent-client';
import {
  checkPasswordChangeThrottle,
  checkPasswordHistory,
  extractClientIpFromHeaders,
  getMfaSecret,
  getUserMfaSecret,
  hashPasswordScrypt,
  isScryptPasswordHash,
  performAuthentication,
  SHARED_LOGIN_IP_BUCKET,
  recordPasswordHistoryHash,
  recordPasswordHistoryPassword,
  resolveSessionCookieSecurity,
  totpPlugins,
  userMfaLastStepKey,
  validateStrongPassword,
  verifyTotpCode,
  writeAuthFileSafe,
  writeMfaEnv,
  writeUserMfaSecret,
} from './auth-internal';
import { verifyServiceToken } from './service-tokens';
import {
  bumpSessionEpoch,
  bumpUserSessionEpoch,
  isSessionRevoked,
  revokeTokenJti,
  stampSessionEpoch,
} from './session-revocation';

export async function getSession(): Promise<UserSession | null> {
  const cookieStore = await cookies();
  const reqHeaders = await headers();
  let token = cookieStore.get(SESSION_COOKIE)?.value;

  if (!token) {
    const authHeader = reqHeaders.get('authorization');
    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.substring(7).trim();
    }
  }

  if (!token) return null;

  if (token.startsWith('axw_svc_')) {
    const rec = await verifyServiceToken(token);
    if (!rec) return null;
    const roleDef = DEFAULT_ROLES[rec.role];
    const scopes = Array.isArray(rec.scopes) ? rec.scopes : [];
    const rolePrivileges = roleDef ? Array.from(roleDef.privileges) : [];
    const privileges = scopes.includes('*')
      ? rolePrivileges
      : rolePrivileges.filter((p) => p !== '*');
    // Audit A2: the session exp must come from the token's real expiry.
    // verifyServiceToken already refuses expired (and legacy uncapped)
    // tokens; this only mirrors the enforced expiry into the session.
    // Legacy tokens without expiresAt fall back to createdAt + 90 days.
    const createdMs = Date.parse(rec.createdAt || '');
    const exp = rec.expiresAt
      ? Math.floor(Date.parse(rec.expiresAt) / 1000)
      : Number.isFinite(createdMs)
        ? Math.floor((createdMs + 90 * 24 * 60 * 60 * 1000) / 1000)
        : Math.floor(Date.now() / 1000) + 3600;
    return {
      userId: `svc:${rec.id}`,
      username: `svc:${rec.name}`,
      source: 'service_token',
      roles: [rec.role],
      privileges,
      exp,
      tokenId: rec.id,
      scopes,
    };
  }

  const session = await verifyToken(token, getJwtSecret());
  if (!session) return null;
  // Server-side revocation (audit B-09): logout denylists the token's
  // jti and a password change bumps the session epoch; either one ends
  // the session here instead of at JWT expiry.
  if (isSessionRevoked(session)) return null;
  return session;
}


export async function loginAction(arg1: any, arg2?: any) {
  const formData = (arg2 && typeof arg2.get === 'function')
    ? (arg2 as FormData)
    : (arg1 && typeof arg1.get === 'function')
      ? (arg1 as FormData)
      : null;

  if (!formData) {
    return { error: 'Invalid form submission' };
  }

  const username = formData.get('username') as string;
  const password = formData.get('password') as string;
  const totpCode = (formData.get('totpCode') as string) || undefined;

  let clientIp: string | undefined;
  let reqHeaders: Headers | null = null;
  try {
    reqHeaders = await headers();
    clientIp = extractClientIpFromHeaders(reqHeaders) ?? SHARED_LOGIN_IP_BUCKET;
  } catch {}

  const authRes = await performAuthentication(username, password, totpCode, clientIp);
  if (!authRes.success || !authRes.session) {
    return { error: authRes.error || 'Authentication failed' };
  }

  // Audit 2026-12-14 L-08: Secure whenever the request is HTTPS; fail
  // closed (no session cookie at all) over plain HTTP in production.
  const cookieSecurity = reqHeaders ? resolveSessionCookieSecurity(reqHeaders) : { secure: false, refuse: false };
  if (cookieSecurity.refuse) {
    console.error('[auth] Refusing to set a session cookie over plain HTTP in production');
    return { error: 'Sign-in is only available over HTTPS in production' };
  }

  // 3. Mint JWT and set secure session cookie
  const token = await mintSupabaseToken(authRes.session, getJwtSecret());
  const cookieStore = await cookies();
  cookieStore.set(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: cookieSecurity.secure,
    sameSite: 'lax',
    path: '/',
    maxAge: 8 * 3600, // 8 hours
  });

  redirect(isVpnPortalOnlyUser(authRes.session) ? '/vpn' : '/lobby');
}

export async function logoutAction() {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE)?.value;
  if (token) {
    const session = await verifyToken(token, getJwtSecret());
    if (session?.jti) revokeTokenJti(session.jti, session.exp);
  }
  cookieStore.delete(SESSION_COOKIE);
  redirect('/login');
}

// D17: pending MFA enrollments are keyed per user (Map<username, ...>),
// not a single process-global slot. A second admin's Setup must not
// overwrite the first admin's pending secret, and a restart between
// Setup and Verify must fail closed instead of silently falling back to
// trusting whatever secret the client supplies.
const pendingMfaEnrollments = new Map<string, { secret: string; expiresAt: number }>();

export async function generateMfaSetup() {
  const session = await getSession();
  assertActionPermitted(session);
  // Audit A3: MFA enrolment used to be local_admin-only, so local and
  // LDAP admins/operators could never enrol — and then could never be
  // required to present a code at login. Any console user with source
  // local_admin, local or ldap may enrol; readonly and service-token
  // sessions are exempt. The break-glass admin still needs the admin
  // role; local/LDAP users need admin or operator.
  if (session.source !== 'local_admin' && session.source !== 'local' && session.source !== 'ldap') {
    return { exempt: true as const, secret: '', qrDataUrl: '' };
  }
  assertActionPermitted(session, session.source === 'local_admin' ? 'admin' : 'operator');

  const { generateSecret, generateURI } = require('otplib');
  const plugins = totpPlugins();
  const secret = generateSecret(plugins);
  // D17: store this admin's pending secret under their own username so a
  // concurrent enrollment by another admin cannot overwrite it. Drop
  // expired entries opportunistically so the map cannot grow unboundedly.
  for (const [user, entry] of pendingMfaEnrollments) {
    if (entry.expiresAt <= Date.now()) pendingMfaEnrollments.delete(user);
  }
  // Audit A3: key pending enrolments by source+username — a local and
  // an LDAP user can share a username.
  const enrollmentKey = `${session.source}:${session.username}`;
  pendingMfaEnrollments.set(enrollmentKey, { secret, expiresAt: Date.now() + 10 * 60 * 1000 });
  const otpauth = generateURI({ issuer: 'Axonwall', label: enrollmentKey, secret, ...plugins });

  const QRCode = require('qrcode');
  const qrDataUrl = await QRCode.toDataURL(otpauth);

  return { secret, qrDataUrl };
}

export async function verifyMfaSetup(secret: string, token: string, currentTotpCode?: string) {
  const session = await getSession();
  // Audit A3: enrolment is open to local and LDAP console users too
  // (admin or operator), not just the break-glass admin.
  const source = session?.source;
  if (source !== 'local_admin' && source !== 'local' && source !== 'ldap') {
    throw new Error('Forbidden: Only console users can configure MFA');
  }
  assertActionPermitted(session, source === 'local_admin' ? 'admin' : 'operator');

  const existingSecret =
    source === 'local_admin'
      ? getMfaSecret()
      : getUserMfaSecret(session.username, source);
  if (existingSecret) {
    let clientIp = '127.0.0.1';
    try {
      clientIp = extractClientIpFromHeaders(await headers()) || '127.0.0.1';
    } catch {}
    const throttleErr = checkPasswordChangeThrottle(session.username, clientIp);
    if (throttleErr) {
      return { success: false, error: throttleErr };
    }
    const lastStepKey =
      source === 'local_admin'
        ? 'LOCAL_ADMIN_MFA_LAST_STEP'
        : userMfaLastStepKey(session.username, source);
    if (!currentTotpCode || !(await verifyTotpCode(existingSecret, currentTotpCode, lastStepKey))) {
      return { success: false, error: 'Current MFA code is required to replace an enrolled authenticator.' };
    }
  }

  // D17: fail closed when this user has no live pending enrollment for
  // the secret they present. There is no fallback to the client-supplied
  // secret: after a restart (or expiry) the server holds no proof that
  // the secret was ever displayed to this user as a QR code, so Verify
  // must refuse instead of accepting any self-chosen secret whose TOTP
  // happens to check out.
  const enrollmentKey = `${session.source}:${session.username}`;
  const pending = pendingMfaEnrollments.get(enrollmentKey);
  if (!pending || pending.expiresAt <= Date.now()) {
    if (pending) pendingMfaEnrollments.delete(enrollmentKey);
    return { success: false, error: 'MFA setup session expired or secret mismatch. Please generate a new QR code.' };
  }
  if (pending.secret !== secret) {
    return { success: false, error: 'MFA setup session expired or secret mismatch. Please generate a new QR code.' };
  }
  const enrolledSecret = pending.secret;

  const { verify } = require('otplib');
  const result = await verify({ secret: enrolledSecret, token, ...totpPlugins(), epochTolerance: 30 });

  if (!result.valid) {
    return { success: false, error: 'Invalid TOTP code.' };
  }

  pendingMfaEnrollments.delete(enrollmentKey);

  // Persist the enrollment (audit B-08): the secret is written to
  // /etc/eluvixos/mfa.env -- the same file the console's MFA reset
  // removes -- together with the accepted time step, so the enrollment
  // code cannot be replayed at login. Until this was written, setup
  // saved nothing anywhere and the advertised MFA was inert.
  try {
    if (session.source === 'local_admin') {
      writeMfaEnv({
        LOCAL_ADMIN_MFA_SECRET: enrolledSecret,
        LOCAL_ADMIN_MFA_LAST_STEP: String(result.timeStep ?? 0),
        LOCAL_ADMIN_MFA_DISABLED: undefined,
      });
    } else {
      // Audit A3: per-user secret (auth-internal.ts), plus the accepted
      // time step under the per-user last-step key.
      writeUserMfaSecret(session.username, session.source, enrolledSecret);
      writeMfaEnv({
        [userMfaLastStepKey(session.username, session.source)]: String(result.timeStep ?? 0),
      });
    }
  } catch {
    return { success: false, error: 'Could not save the MFA configuration on this appliance.' };
  }
  // Revoke sibling sessions after changing MFA factor, then re-mint only
  // the caller's own session cookie so they stay signed in.
  if (session.source === 'local_admin') {
    bumpSessionEpoch();
  } else {
    bumpUserSessionEpoch(session.username, session.source);
  }
  try {
    const freshSession = { ...session };
    stampSessionEpoch(freshSession);
    const freshToken = await mintSupabaseToken(freshSession, getJwtSecret());
    let cookieSecurity = { secure: false, refuse: false };
    try {
      cookieSecurity = resolveSessionCookieSecurity(await headers());
    } catch {}
    if (!cookieSecurity.refuse) {
      const cookieStore = await cookies();
      cookieStore.set(SESSION_COOKIE, freshToken, {
        httpOnly: true,
        secure: cookieSecurity.secure,
        sameSite: 'lax',
        maxAge: 8 * 3600,
        path: '/',
      });
    }
  } catch {}
  return { success: true };
}

/**
 * The single source of truth for "the local admin password has never
 * been changed": no .password_changed marker exists (the change
 * handler writes one and deletes /etc/eluvixos/initial-admin-password).
 * Used at login time to stamp the session, and by
 * isPasswordChangeRequired() for the console UI. The middleware
 * enforces the resulting JWT claim on /api/* server-side -- until
 * now the only enforcement was a client-side modal, and the API (and
 * the daemon behind it) happily served a session that had never
 * changed the default password.
 */
export async function isPasswordChangeRequired(): Promise<boolean> {
  const session = await getSession();
  return isPasswordChangeEnforced(session);
}

export async function changeAdminPasswordAction(formData: FormData) {
  const session = await getSession();
  if (!session) {
    return { error: 'Unauthorized: active session required to change password' };
  }

  const currentPassword = formData.get('currentPassword') as string;
  const newPassword = formData.get('newPassword') as string;
  const confirmPassword = formData.get('confirmPassword') as string;

  let clientIp = '127.0.0.1';
  try {
    clientIp = extractClientIpFromHeaders(await headers()) || '127.0.0.1';
  } catch {}
  const throttleError = checkPasswordChangeThrottle(session.username, clientIp);
  if (throttleError) {
    return { error: throttleError };
  }

  if (!currentPassword || !newPassword || !confirmPassword) {
    return { error: 'All fields are required' };
  }
  if (newPassword !== confirmPassword) {
    return { error: 'New password and confirmation do not match' };
  }
  const policyError = validateStrongPassword(newPassword, currentPassword);
  if (policyError) {
    return { error: policyError };
  }

  if (session.source !== 'local_admin') {
    if (session.source !== 'local' && session.source !== 'ldap') {
      return { error: 'Password changes for this account type are not permitted here' };
    }
    const authRes = await callAgentApiResponse<{ success?: boolean; error?: string; message?: string }>(
      '/v1/system/users/auth',
      'POST',
      { username: session.username, password: currentPassword }
    );
    if (!authRes || !authRes.success) {
      return { error: authRes?.error || authRes?.message || 'Current password is incorrect' };
    }
    const historyError = await checkPasswordHistory(newPassword, session.username, session.source);
    if (historyError) {
      return { error: historyError };
    }
    const res = await callAgentApiResponse<{ success?: boolean; error?: string; message?: string }>(
      '/v1/system/users/change-password',
      'POST',
      {
        username: session.username,
        currentPassword,
        newPassword,
      }
    );
    if (!res || !res.success) {
      return { error: res?.error || res?.message || 'Failed to update password' };
    }
    try {
      await recordPasswordHistoryPassword(session.username, session.source, currentPassword);
    } catch {}
    // Hunt S1A-1: a password change ends every outstanding session for
    // this user, matching the local_admin branch below. Without the
    // bump, a stolen local/LDAP session survived the password change
    // for up to the 8h JWT lifetime.
    bumpUserSessionEpoch(session.username, session.source);
    try {
      const freshSession = { ...session, passwordChangeRequired: false };
      stampSessionEpoch(freshSession);
      const freshToken = await mintSupabaseToken(freshSession, getJwtSecret());
      let cookieSecurity = { secure: false, refuse: false };
      try {
        cookieSecurity = resolveSessionCookieSecurity(await headers());
      } catch {}
      if (!cookieSecurity.refuse) {
        const cookieStore = await cookies();
        cookieStore.set(SESSION_COOKIE, freshToken, {
          httpOnly: true,
          secure: cookieSecurity.secure,
          sameSite: 'lax',
          maxAge: 8 * 3600,
          path: '/',
        });
      }
    } catch {}
    return { success: true };
  }

  // Verify current password
  let localAdminUser = process.env.LOCAL_ADMIN_USER || 'admin';
  let localAdminPass = process.env.LOCAL_ADMIN_PASSWORD || '';

  const adminEnvPaths = Array.from(
    new Set([path.join(getPersistConfigDir(), 'admin.env'), path.join(getEtcConfigDir(), 'admin.env')])
  );
  for (const adminEnvPath of adminEnvPaths) {
    try {
      if (fs.existsSync(adminEnvPath)) {
        const content = fs.readFileSync(adminEnvPath, 'utf-8');
        for (const line of content.split('\n')) {
          const trimmed = line.trim();
          if (trimmed.startsWith('LOCAL_ADMIN_USER=')) {
            localAdminUser = trimmed.substring('LOCAL_ADMIN_USER='.length);
          } else if (trimmed.startsWith('LOCAL_ADMIN_PASSWORD=')) {
            localAdminPass = trimmed.substring('LOCAL_ADMIN_PASSWORD='.length);
          }
        }
        if (localAdminPass) break;
      }
    } catch {}
  }

  if (!localAdminPass) {
    return { error: 'Local administrator account is not configured' };
  }

  const authRes = authenticateLocalAdmin(session.username, currentPassword, localAdminUser, localAdminPass);
  if (!authRes.success) {
    return { error: 'Current password is incorrect' };
  }

  // Audit A7 (history, #192): reject reuse of any of the last 5
  // passwords, not just the current one. Checked only now — after the
  // current password has verified — so history membership cannot be
  // probed without knowing the current password. The 12-char /
  // complexity / current-password checks above are unchanged.
  const historyError = await checkPasswordHistory(newPassword, session.username, 'local_admin');
  if (historyError) {
    return { error: historyError };
  }

  // Hash new password with the shared scrypt helper (N=16384, r=8, p=1,
  // keyLen=64, `scrypt$<salt hex>$<hash hex>`) — the same format the
  // password-history store uses, so history entries stay comparable.
  const hashedSecret = await hashPasswordScrypt(newPassword);

  try {
    const envContent = `LOCAL_ADMIN_USER=${localAdminUser}\nLOCAL_ADMIN_PASSWORD=${hashedSecret}\n`;
    let savedAdminEnv = false;
    for (const target of Array.from(
      new Set([path.join(getEtcConfigDir(), 'admin.env'), path.join(getPersistConfigDir(), 'admin.env')])
    )) {
      try {
        writeAuthFileSafe(target, envContent, 0o600);
        savedAdminEnv = true;
      } catch {}
    }

    if (!savedAdminEnv) {
      throw new Error('Unable to write admin.env to configured axonwall directory');
    }
    process.env.LOCAL_ADMIN_PASSWORD = hashedSecret;

    const now = new Date().toISOString();
    try { writeAuthFileSafe(path.join(getEtcConfigDir(), '.password_changed'), now, 0o600); } catch {}
    try { writeAuthFileSafe(path.join(getStateDir(), '.password_changed'), now, 0o600); } catch {}

    try {
      const initPw = path.join(getEtcConfigDir(), 'initial-admin-password');
      if (fs.existsSync(initPw)) {
        fs.unlinkSync(initPw);
      }
    } catch {}

    // A password change ends every outstanding session (audit B-09).
    bumpSessionEpoch();

    // Mint a fresh session cookie for the caller with updated epoch and passwordChangeRequired=false
    // Audit 2026-12-14 L-08: Secure whenever the request is HTTPS;
    // over plain HTTP in production no fresh cookie is minted (the
    // password change already succeeded and bumped the session epoch,
    // so the caller simply signs in again over HTTPS).
    try {
      const freshSession = { ...session, passwordChangeRequired: false };
      stampSessionEpoch(freshSession);
      const freshToken = await mintSupabaseToken(freshSession, getJwtSecret());
      let cookieSecurity = { secure: false, refuse: false };
      try {
        cookieSecurity = resolveSessionCookieSecurity(await headers());
      } catch {}
      if (!cookieSecurity.refuse) {
        const cookieStore = await cookies();
        cookieStore.set(SESSION_COOKIE, freshToken, {
          httpOnly: true,
          secure: cookieSecurity.secure,
          sameSite: 'lax',
          maxAge: 8 * 3600,
          path: '/',
        });
      }
    } catch {}

    process.env.LOCAL_ADMIN_PASSWORD = hashedSecret;

    // Audit A7 (history, #192): rotate the old password into the
    // history (last 5) now that the new one is persisted. Best-effort:
    // a history-write failure must not report the change itself as
    // failed. The stored hash is reused verbatim when it is a valid
    // scrypt hash; a legacy non-scrypt value is hashed from the
    // just-verified current password instead. localAdminPass still
    // holds the pre-change value here (only process.env was reassigned).
    try {
      if (isScryptPasswordHash(localAdminPass)) {
        await recordPasswordHistoryHash(session.username, 'local_admin', localAdminPass);
      } else {
        await recordPasswordHistoryPassword(session.username, 'local_admin', currentPassword);
      }
    } catch {}

    return { success: true };
  } catch (err: any) {
    // Hunt S1A-5: raw fs errors (paths, errno) stay server-side.
    console.error(`[auth] Failed to persist new credentials: ${err?.message || err}`);
    return { error: 'Failed to persist new credentials' };
  }
}

