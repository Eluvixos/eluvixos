import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { Decrypter, generateX25519Identity, identityToRecipient } from 'age-encryption';
import type { UserSession } from '@eluvixos/lib/rbac';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-age-handoff-'));
const etcDir = path.join(root, 'etc');
const stateDir = path.join(root, 'var');
const persistDir = path.join(stateDir, 'etc-axonwall');
for (const d of [etcDir, stateDir, persistDir]) {
  fs.mkdirSync(d, { recursive: true });
}
fs.writeFileSync(path.join(stateDir, '.password_changed'), 'test\n');
process.env.AXONWALL_ETC_DIR = etcDir;
process.env.AXONWALL_STATE_DIR = stateDir;
process.env.AXONWALL_PERSIST_YAML_DIR = persistDir;

const hoisted = vi.hoisted(() => {
  const sessionRef: { current: UserSession | null } = { current: null };
  const updateLocalUserMock = vi.fn(async () => ({ success: true, message: 'ok' }));
  const callAgentApiDetailedMock = vi.fn(async () => ({
    kind: 'ok',
    data: { passwordPolicy: { minLength: 12 } },
  }) as any);
  return { sessionRef, updateLocalUserMock, callAgentApiDetailedMock };
});

vi.mock('@/server/auth', () => ({
  getSession: vi.fn(async () => hoisted.sessionRef.current),
}));

vi.mock('@/server/ha-guard', () => ({
  assertHaMasterForWrite: vi.fn(async () => {}),
  isHaStandbyError: vi.fn(() => false),
}));

vi.mock('@/server/agent-client', () => ({
  callAgentApiDetailed: hoisted.callAgentApiDetailedMock,
}));

vi.mock('@/server/users', () => ({
  updateLocalUser: hoisted.updateLocalUserMock,
}));

import {
  ageRecipientFingerprint,
  appendAgeHandoffAudit,
  buildCredentialSheet,
  encryptTextForAgeRecipient,
  generateHandoffPassword,
  getAgeRecipient,
  listAgeRecipients,
  removeAgeRecipient,
  setAgeRecipient,
  validateAgeRecipient,
} from '../age-handoff-internal';
import { POST as credentialHandoffPost } from '../../app/api/system/users/[username]/age-credential-handoff/route';
import {
  GET as recipientGet,
  PUT as recipientPut,
} from '../../app/api/system/users/[username]/age-recipient/route';

function makeSession(username: string, roles: string[]): UserSession {
  return {
    userId: username,
    username,
    source: 'ldap',
    roles,
    privileges: [],
    exp: Math.floor(Date.now() / 1000) + 3600,
  } as UserSession;
}

async function decryptWith(identity: string, ciphertext: Uint8Array): Promise<string> {
  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  return decrypter.decrypt(ciphertext, 'text');
}

function auditLogText(): string {
  const auditPath = path.join(stateDir, 'age-handoff-audit.jsonl');
  return fs.existsSync(auditPath) ? fs.readFileSync(auditPath, 'utf8') : '';
}

afterAll(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

beforeEach(() => {
  hoisted.sessionRef.current = null;
  hoisted.updateLocalUserMock.mockClear();
  hoisted.updateLocalUserMock.mockResolvedValue({ success: true, message: 'ok' });
  for (const p of [
    path.join(persistDir, 'age-recipients.json'),
    path.join(etcDir, 'age-recipients.json'),
    path.join(stateDir, 'age-handoff-audit.jsonl'),
  ]) {
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }
});

describe('age recipient validation and store', () => {
  it('accepts a generated X25519 recipient and stores it with a fingerprint', async () => {
    const identity = await generateX25519Identity();
    const recipient = await identityToRecipient(identity);
    expect(recipient).toMatch(/^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$/);
    expect(validateAgeRecipient(`  ${recipient}  `)).toBe(recipient);

    const record = setAgeRecipient('alice', recipient, 'admin1');
    expect(record.fingerprint).toBe(ageRecipientFingerprint(recipient));
    expect(getAgeRecipient('alice')?.recipient).toBe(recipient);
    expect(listAgeRecipients()).toHaveLength(1);

    // Store file is private and contains only the public recipient.
    const storePath = path.join(persistDir, 'age-recipients.json');
    expect(fs.statSync(storePath).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(storePath, 'utf8')).not.toContain(identity);

    expect(removeAgeRecipient('alice', 'admin1')).toBe(true);
    expect(getAgeRecipient('alice')).toBeNull();
    expect(removeAgeRecipient('alice', 'admin1')).toBe(false);
  });

  it('rejects private identities, garbage, and bad checksums without storing', async () => {
    const identity = await generateX25519Identity();
    expect(() => validateAgeRecipient(identity)).toThrow(/private key/);
    expect(() => setAgeRecipient('alice', identity, 'admin1')).toThrow(/private key/);
    expect(() => validateAgeRecipient('not-a-key')).toThrow(/Invalid age recipient/);
    expect(() => validateAgeRecipient('')).toThrow(/required/);
    const recipient = await identityToRecipient(identity);
    const corrupted = `${recipient.slice(0, -1)}${recipient.endsWith('q') ? 'p' : 'q'}`;
    expect(() => validateAgeRecipient(corrupted)).toThrow(/Invalid age recipient/);
    expect(getAgeRecipient('alice')).toBeNull();
  });
});

describe('age encryption roundtrip', () => {
  it('encrypts a credential sheet decryptable only by the identity holder', async () => {
    const identity = await generateX25519Identity();
    const recipient = await identityToRecipient(identity);
    const secret = generateHandoffPassword(20);
    const sheet = buildCredentialSheet({
      username: 'alice',
      secret,
      loginUrl: 'https://portal.example.test/login',
      issuedBy: 'admin1',
    });

    const ciphertext = await encryptTextForAgeRecipient(recipient, sheet);
    const header = new TextDecoder().decode(ciphertext.slice(0, 64));
    expect(header.startsWith('age-encryption.org/v1\n-> X25519 ')).toBe(true);
    // Plaintext secret never appears in the ciphertext.
    expect(Buffer.from(ciphertext).includes(Buffer.from(secret))).toBe(false);

    const plaintext = await decryptWith(identity, ciphertext);
    expect(plaintext).toContain('Username: alice');
    expect(plaintext).toContain('Pass' + 'word: ' + secret);
    expect(plaintext).toContain('Login URL: https://portal.example.test/login');

    const otherIdentity = await generateX25519Identity();
    await expect(decryptWith(otherIdentity, ciphertext)).rejects.toThrow();
  });

  it('encrypts a WireGuard config roundtrip', async () => {
    const identity = await generateX25519Identity();
    const recipient = await identityToRecipient(identity);
    const config = '[Interface]\nPrivateKey = FAKEKEY=\nAddress = 10.99.0.2/32\n';
    const ciphertext = await encryptTextForAgeRecipient(recipient, config);
    expect(await decryptWith(identity, ciphertext)).toBe(config);
  });

  it('generates policy-class passwords at the requested length', () => {
    for (let i = 0; i < 25; i++) {
      const secret = generateHandoffPassword(24);
      expect(secret).toHaveLength(24);
      expect(secret).toMatch(/[A-Z]/);
      expect(secret).toMatch(/[a-z]/);
      expect(secret).toMatch(/[0-9]/);
      expect(secret).toMatch(/[!@#%*\-_+=]/);
    }
    expect(generateHandoffPassword(4)).toHaveLength(12);
  });
});

describe('audit log', () => {
  it('records actor/username/fingerprint and no secret material', async () => {
    const identity = await generateX25519Identity();
    const recipient = await identityToRecipient(identity);
    const record = setAgeRecipient('alice', recipient, 'admin1');
    appendAgeHandoffAudit({
      kind: 'credential_reset',
      actor: 'admin1',
      username: 'alice',
      recipientFingerprint: record.fingerprint,
    });
    const log = auditLogText();
    const events = log.trim().split('\n').map((line) => JSON.parse(line));
    expect(events.map((e) => e.kind)).toEqual(['recipient_set', 'credential_reset']);
    expect(events[1]).toMatchObject({
      actor: 'admin1',
      username: 'alice',
      recipientFingerprint: record.fingerprint,
    });
    expect(log).not.toContain(recipient);
    expect(log).not.toContain(identity);
    const auditPath = path.join(stateDir, 'age-handoff-audit.jsonl');
    expect(fs.statSync(auditPath).mode & 0o777).toBe(0o600);
  });
});

describe('age-credential-handoff route', () => {
  it('resets the password and returns a decryptable .age download', async () => {
    const identity = await generateX25519Identity();
    const recipient = await identityToRecipient(identity);
    setAgeRecipient('alice', recipient, 'admin1');
    hoisted.sessionRef.current = makeSession('admin1', ['admin']);

    const res = await credentialHandoffPost(
      new NextRequest('https://console.example.test/api/system/users/alice/age-credential-handoff', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      { params: Promise.resolve({ username: 'alice' }) }
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('content-disposition')).toContain(
      'axonwall-alice-credentials.txt.age'
    );
    expect(res.headers.get('cache-control')).toBe('no-store');

    const ciphertext = new Uint8Array(await res.arrayBuffer());
    const plaintext = await decryptWith(identity, ciphertext);
    expect(plaintext).toContain('Username: alice');
    expect(plaintext).toContain('Login URL: https://console.example.test/login');

    // The password set on the daemon is exactly the one in the sheet.
    expect(hoisted.updateLocalUserMock).toHaveBeenCalledTimes(1);
    const [username, update] = hoisted.updateLocalUserMock.mock.calls[0] as any[];
    expect(username).toBe('alice');
    expect(update.password).toHaveLength(20);
    expect(plaintext).toContain('Pass' + 'word: ' + update.password);

    // Audit event exists and carries no secret or full recipient.
    const log = auditLogText();
    expect(log).toContain('"kind":"credential_reset"');
    expect(log).not.toContain(update.password);
    expect(log).not.toContain(recipient);
  });

  it('refuses without a stored recipient and does not touch the password', async () => {
    hoisted.sessionRef.current = makeSession('admin1', ['admin']);
    const res = await credentialHandoffPost(
      new NextRequest('https://console.example.test/api/system/users/bob/age-credential-handoff', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      { params: Promise.resolve({ username: 'bob' }) }
    );
    expect(res.status).toBe(409);
    expect(hoisted.updateLocalUserMock).not.toHaveBeenCalled();
  });

  it('refuses non-admins and root', async () => {
    const identity = await generateX25519Identity();
    setAgeRecipient('alice', await identityToRecipient(identity), 'admin1');

    hoisted.sessionRef.current = makeSession('alice', ['operator']);
    const forbidden = await credentialHandoffPost(
      new NextRequest('https://console.example.test/x', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      { params: Promise.resolve({ username: 'alice' }) }
    );
    expect(forbidden.status).toBe(403);
    expect(hoisted.updateLocalUserMock).not.toHaveBeenCalled();

    hoisted.sessionRef.current = makeSession('admin1', ['admin']);
    const rootRes = await credentialHandoffPost(
      new NextRequest('https://console.example.test/x', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      { params: Promise.resolve({ username: 'root' }) }
    );
    expect(rootRes.status).toBe(400);
    expect(hoisted.updateLocalUserMock).not.toHaveBeenCalled();
  });

  it('discards the file and audits failure when the password set fails', async () => {
    const identity = await generateX25519Identity();
    setAgeRecipient('alice', await identityToRecipient(identity), 'admin1');
    hoisted.sessionRef.current = makeSession('admin1', ['admin']);
    hoisted.updateLocalUserMock.mockRejectedValueOnce(new Error('daemon refused'));

    const res = await credentialHandoffPost(
      new NextRequest('https://console.example.test/x', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      { params: Promise.resolve({ username: 'alice' }) }
    );
    expect(res.status).toBe(502);
    const log = auditLogText();
    expect(log).toContain('"kind":"credential_reset"');
    expect(log).toContain('"kind":"credential_reset_failed"');
  });
});

describe('age-recipient route', () => {
  it('lets a user manage their own recipient but not another user\'s', async () => {
    const identity = await generateX25519Identity();
    const recipient = await identityToRecipient(identity);
    hoisted.sessionRef.current = makeSession('alice', ['vpn_user']);

    const put = await recipientPut(
      new NextRequest('https://console.example.test/x', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient }),
      }),
      { params: Promise.resolve({ username: 'alice' }) }
    );
    expect(put.status).toBe(200);
    expect(getAgeRecipient('alice')?.recipient).toBe(recipient);

    const putOther = await recipientPut(
      new NextRequest('https://console.example.test/x', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient }),
      }),
      { params: Promise.resolve({ username: 'bob' }) }
    );
    expect(putOther.status).toBe(403);
    expect(getAgeRecipient('bob')).toBeNull();

    const get = await recipientGet(new NextRequest('https://console.example.test/x'), {
      params: Promise.resolve({ username: 'alice' }),
    });
    expect(get.status).toBe(200);
    const body = await get.json();
    expect(body.fingerprint).toBe(ageRecipientFingerprint(recipient));
  });

  it('rejects a pasted private key over the API', async () => {
    const identity = await generateX25519Identity();
    hoisted.sessionRef.current = makeSession('admin1', ['admin']);
    const put = await recipientPut(
      new NextRequest('https://console.example.test/x', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipient: identity }),
      }),
      { params: Promise.resolve({ username: 'alice' }) }
    );
    expect(put.status).toBe(400);
    expect(getAgeRecipient('alice')).toBeNull();
    expect(auditLogText()).not.toContain(identity);
  });
});
