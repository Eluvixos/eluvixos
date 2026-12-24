import test from 'node:test';
import assert from 'node:assert/strict';

const {
  validateKexecUpdatePayload,
  pendingCommandStaleMsFor,
  PENDING_COMMAND_SHORT_STALE_MS,
} = await import('../dist/index.js');

const VALID_SHA = 'a'.repeat(64);

test('validateKexecUpdatePayload validates satelliteId, https URL, sha256, and cmdline safely', () => {
  assert.equal(validateKexecUpdatePayload({}).ok, false);
  assert.equal(
    validateKexecUpdatePayload({
      satelliteId: 'edge-01',
      imageUrl: 'http://example.com/axonwall-edge.efi',
      sha256: VALID_SHA,
    }).ok,
    false
  );
  assert.equal(
    validateKexecUpdatePayload({
      satelliteId: 'edge-01',
      imageUrl: 'https://user:pass@example.com/axonwall-edge.efi',
      sha256: VALID_SHA,
    }).ok,
    false
  );
  assert.equal(
    validateKexecUpdatePayload({
      satelliteId: 'edge-01',
      imageUrl: 'https://releases.axonwall.com/v0.16.5/axonwall-edge.efi',
      sha256: 'not-hex',
    }).ok,
    false
  );
  assert.equal(
    validateKexecUpdatePayload({
      satelliteId: 'edge-01',
      imageUrl: 'https://releases.axonwall.com/v0.16.5/axonwall-edge.efi',
      sha256: VALID_SHA,
      cmdline: 'quiet\nlockdown=none',
    }).ok,
    false
  );

  const okRes = validateKexecUpdatePayload({
    satelliteId: 'edge-01',
    imageUrl: 'https://releases.axonwall.com/v0.16.5/axonwall-edge.efi',
    sha256: VALID_SHA.toUpperCase(),
    cmdline: '  quiet   axonwall.slot=B  ',
    signatureBase64: 'AAAA',
    dryRun: true,
  });
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.equal(okRes.satelliteId, 'edge-01');
    assert.equal(okRes.sha256, VALID_SHA);
    assert.equal(okRes.cmdline, 'quiet axonwall.slot=B');
    assert.equal(okRes.dryRun, true);
  }
});

test('KEXEC_UPDATE uses short stale acknowledgement timeout', () => {
  assert.equal(pendingCommandStaleMsFor('KEXEC_UPDATE'), PENDING_COMMAND_SHORT_STALE_MS);
});
