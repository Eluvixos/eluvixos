import { describe, expect, it } from 'vitest';
import {
  isSessionRevokedAgainst,
  normalizeEpochUserKey,
  parseRevokedJtis,
  parseUserSessionEpochs,
  type SessionRevocationState,
} from './index.js';

const NOW = 1_800_000_000;

function state(overrides: Partial<SessionRevocationState> = {}): SessionRevocationState {
  return {
    globalEpoch: 0,
    userEpochs: new Map(),
    revokedJtis: new Map(),
    ...overrides,
  };
}

describe('shared session revocation (audit 2026-12-24 #6)', () => {
  it('parses jti:exp lines and drops expired entries', () => {
    const parsed = parseRevokedJtis(
      [`live-jti:${NOW + 3600}`, `dead-jti:${NOW - 1}`, 'bare-legacy-jti', '', '  '].join('\n'),
      NOW
    );
    expect(parsed.get('live-jti')).toBe(NOW + 3600);
    expect(parsed.has('dead-jti')).toBe(false);
    expect(parsed.has('bare-legacy-jti')).toBe(true);
  });

  it('revokes a denylisted jti stored as jti:exp (controller regression)', () => {
    const revokedJtis = parseRevokedJtis(`tok-123:${NOW + 3600}\n`, NOW);
    expect(
      isSessionRevokedAgainst({ username: 'op', source: 'local', jti: 'tok-123' }, state({ revokedJtis }))
    ).toBe(true);
    expect(
      isSessionRevokedAgainst({ username: 'op', source: 'local', jti: 'tok-other' }, state({ revokedJtis }))
    ).toBe(false);
  });

  it('revokes sessions predating a per-user epoch bump, per source namespace', () => {
    const userEpochs = parseUserSessionEpochs(JSON.stringify({ 'ldap:alice': 5000, bob: 6000 }));
    expect(
      isSessionRevokedAgainst(
        { username: 'alice', source: 'ldap', userSessionEpoch: 0 },
        state({ userEpochs })
      )
    ).toBe(true);
    expect(
      isSessionRevokedAgainst(
        { username: 'alice', source: 'ldap', userSessionEpoch: 5000 },
        state({ userEpochs })
      )
    ).toBe(false);
    // A local alice is a different epoch key than ldap:alice.
    expect(
      isSessionRevokedAgainst(
        { username: 'alice', source: 'local', userSessionEpoch: 0 },
        state({ userEpochs })
      )
    ).toBe(false);
    expect(
      isSessionRevokedAgainst({ username: 'bob', source: 'local' }, state({ userEpochs }))
    ).toBe(true);
  });

  it('fails closed when a stamped per-user epoch record has vanished', () => {
    expect(
      isSessionRevokedAgainst({ username: 'alice', source: 'local', userSessionEpoch: 42 }, state())
    ).toBe(true);
  });

  it('revokes on global epoch mismatch and accepts a clean session', () => {
    expect(
      isSessionRevokedAgainst({ username: 'op', sessionEpoch: 1 }, state({ globalEpoch: 2 }))
    ).toBe(true);
    expect(
      isSessionRevokedAgainst({ username: 'op', sessionEpoch: 2, jti: 'x' }, state({ globalEpoch: 2 }))
    ).toBe(false);
  });

  it('normalizes epoch user keys', () => {
    expect(normalizeEpochUserKey(' Alice ', 'oidc')).toBe('oidc:alice');
    expect(normalizeEpochUserKey('oidc:alice', 'oidc')).toBe('oidc:alice');
    expect(normalizeEpochUserKey('Bob', 'ldap')).toBe('ldap:bob');
    expect(normalizeEpochUserKey('Bob')).toBe('bob');
    expect(normalizeEpochUserKey('  ')).toBe('');
  });
});
