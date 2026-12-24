'use server';

import { getSession } from './auth';
import { assertActionPermitted, assertInteractiveSession } from './auth-guard';
import { callAgentApi, callAgentApiResponse } from './agent-client';
import { clearPasswordHistory } from './auth-internal';
import { assertHaMasterForWrite } from './ha-guard';
import { assertPluginEnabled } from './plugin-guard';
import { bumpUserSessionEpoch } from './session-revocation';
import type {
  LocalUser,
  LocalGroup,
  CreateLocalUserRequest,
  UpdateLocalUserRequest,
} from '@eluvixos/lib/schemas';

const USERNAME_REGEX = /^[a-z_][a-z0-9_-]{0,31}$/i;

export async function getLocalUsers(): Promise<LocalUser[]> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');

  const res = await callAgentApi<{ users: LocalUser[] }>('/v1/system/users', 'GET');
  // C25: a daemon outage used to collapse to an empty user list, which
  // the page rendered as "no users". Throw a distinct daemon-unavailable
  // error so callers show an unknown/unavailable state instead.
  if (!res || !res.users) {
    throw new Error('Daemon unavailable: could not load local users from axonwalld');
  }
  return res.users;
}

export async function getLocalGroups(): Promise<LocalGroup[]> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');

  const res = await callAgentApi<{ groups: LocalGroup[] }>('/v1/system/groups', 'GET');
  // C25: see getLocalUsers — daemon-down must not render as "no groups".
  if (!res || !res.groups) {
    throw new Error('Daemon unavailable: could not load local groups from axonwalld');
  }
  return res.groups;
}

export async function createLocalUser(req: CreateLocalUserRequest): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');
  await assertHaMasterForWrite('users');
  if (!req?.username || !USERNAME_REGEX.test(req.username)) {
    throw new Error('Invalid username format');
  }

  const res = await callAgentApiResponse<{ success?: boolean; message?: string }>(
    '/v1/system/users',
    'POST',
    req
  );
  if (!res || !res.success) {
    throw new Error(res?.message || 'Failed to create directory user');
  }
  return { success: true, message: res.message || 'User created successfully' };
}

export async function updateLocalUser(
  username: string,
  req: UpdateLocalUserRequest
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');
  await assertHaMasterForWrite('users');
  if (!USERNAME_REGEX.test(username)) {
    throw new Error('Invalid username format');
  }

  const res = await callAgentApiResponse<{ success?: boolean; message?: string }>(
    `/v1/system/users/${encodeURIComponent(username)}`,
    'PUT',
    req
  );
  if (!res || !res.success) {
    throw new Error(res?.message || 'Failed to update directory user');
  }
  // Audit A1: revoke both local and LDAP sessions for this user.
  bumpUserSessionEpoch(username);
  return { success: true, message: res.message || 'User updated successfully' };
}

export async function deleteLocalUser(
  username: string,
  removeHome = false
): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');
  await assertHaMasterForWrite('users');
  if (!USERNAME_REGEX.test(username)) {
    throw new Error('Invalid username format');
  }

  const res = await callAgentApiResponse<{ success?: boolean; message?: string }>(
    `/v1/system/users/${encodeURIComponent(username)}?removeHome=${removeHome}`,
    'DELETE'
  );
  if (!res || !res.success) {
    throw new Error(res?.message || 'Failed to delete directory user');
  }
  // Audit A1: revoke both local and LDAP sessions for this user.
  bumpUserSessionEpoch(username);
  // Audit #192: purge stored password history on user deletion.
  await clearPasswordHistory(username, 'local');
  return { success: true, message: res.message || 'User deleted successfully' };
}

export async function createLocalGroup(name: string): Promise<{ success: boolean; message: string }> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');
  await assertHaMasterForWrite('groups');
  if (!name || !USERNAME_REGEX.test(name)) {
    throw new Error('Invalid group name format');
  }

  const res = await callAgentApiResponse<{ success?: boolean; message?: string }>(
    '/v1/system/groups',
    'POST',
    { name }
  );
  if (!res || !res.success) {
    throw new Error(res?.message || 'Failed to create directory group');
  }
  return { success: true, message: res.message || 'Group created successfully' };
}

export interface PasswordPolicyConfig {
  minLength: number;
  maxFailures: number;
  lockoutDurationSeconds: number;
  historyCount: number;
  maxAgeDays: number;
  minAgeHours?: number;
  requireUppercase?: boolean;
  requireLowercase?: boolean;
  requireDigit?: boolean;
  requireSymbol?: boolean;
  forceResetOnAdminChange?: boolean;
  resetLinkTtlMinutes?: number;
  decknexusResetLinksEnabled?: boolean;
  syncKeycloakPolicy?: boolean;
  syncAutheliaPolicy?: boolean;
  syncPamPwquality?: boolean;
  disableRootSshWhenAdminExists: boolean;
}

export interface DirectoryStatus {
  slapdRunning: boolean;
  sssdRunning: boolean;
  baseDn: string;
  serverId: number;
  haSyncEnabled: boolean;
  haRole: string;
  peerUri?: string;
  contextCsn?: string;
  peerContextCsn?: string;
  inSync: boolean;
  clockSkewMs: number;
  rootSshDisabled: boolean;
  totalDirectoryUsers: number;
  adminUsersCount: number;
  unmigratedLocalCount: number;
  passwordPolicy: PasswordPolicyConfig;
}

export async function getDirectoryStatus(): Promise<DirectoryStatus | null> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('directory-ldap');

  const res = await callAgentApi<DirectoryStatus>('/v1/system/directory/status', 'GET');
  return res || null;
}

export async function updateDirectoryPasswordPolicy(
  policy: PasswordPolicyConfig
): Promise<{ success: boolean; message: string; policy: PasswordPolicyConfig }> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');
  await assertHaMasterForWrite('directory password policy');
  await assertPluginEnabled('directory-ldap');

  const res = await callAgentApiResponse<{ success?: boolean; message?: string; policy?: PasswordPolicyConfig }>(
    '/v1/system/directory/policy',
    'PUT',
    policy
  );
  if (!res || !res.success) {
    throw new Error(res?.message || 'Failed to update OpenLDAP password policy');
  }
  return {
    success: true,
    message: res.message || 'Password policy updated successfully',
    policy: res.policy || policy,
  };
}

export async function migrateLocalUsersToLdap(): Promise<{
  success: boolean;
  migrated: string[];
  message: string;
}> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session, 'admin');
  await assertHaMasterForWrite('directory migration');
  await assertPluginEnabled('directory-ldap');

  const res = await callAgentApiResponse<{ success?: boolean; migrated?: string[]; message?: string }>(
    '/v1/system/directory/migrate',
    'POST',
    {},
    60_000
  );
  if (!res || !res.success) {
    throw new Error(res?.message || 'Failed to migrate local users into OpenLDAP');
  }
  return {
    success: true,
    migrated: res.migrated || [],
    message: res.message || 'Local users migrated successfully',
  };
}

