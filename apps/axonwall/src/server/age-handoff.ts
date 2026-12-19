'use server';

import { getSession } from './auth';
import { assertActionPermitted, assertInteractiveSession } from './auth-guard';
import { assertHaMasterForWrite } from './ha-guard';
import {
  getAgeRecipient,
  removeAgeRecipient,
  setAgeRecipient,
} from './age-handoff-internal';

/** The signed-in user's own age recipient status (public key only). */
export async function getMyAgeRecipient(): Promise<{
  username: string;
  recipient: string | null;
  fingerprint: string | null;
}> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session);
  const record = getAgeRecipient(session.username);
  return {
    username: session.username,
    recipient: record?.recipient ?? null,
    fingerprint: record?.fingerprint ?? null,
  };
}

/** Store the signed-in user's own age recipient (age1... public key). */
export async function setMyAgeRecipient(recipient: string): Promise<{
  success: boolean;
  fingerprint: string;
}> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session);
  await assertHaMasterForWrite('age recipient update');
  const record = setAgeRecipient(session.username, recipient, session.username);
  return { success: true, fingerprint: record.fingerprint };
}

export async function removeMyAgeRecipient(): Promise<{ success: boolean; removed: boolean }> {
  const session = await getSession();
  assertInteractiveSession(session);
  assertActionPermitted(session);
  await assertHaMasterForWrite('age recipient removal');
  return { success: true, removed: removeAgeRecipient(session.username, session.username) };
}
