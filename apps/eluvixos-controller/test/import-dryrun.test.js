import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const BIN = path.resolve(import.meta.dirname, '..', 'dist', 'eluvixctl.js');

const PFSENSE_SAMPLE = `<pfsense>
  <version>23.3</version>
  <system><hostname>pf-test</hostname><domain>example.com</domain></system>
  <installedpackages>
    <wireguard>
      <tunnels><item><name>tun_wg0</name><listenport>51820</listenport></item></tunnels>
    </wireguard>
    <postfix><enable/></postfix>
  </installedpackages>
</pfsense>`;

const OPNSENSE_SAMPLE = `<opnsense>
  <system><hostname>opn-test</hostname><domain>example.com</domain></system>
  <interfaces><lan><if>vtnet1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan></interfaces>
</opnsense>`;

test('eluvixctl import --from opnsense --dry-run exits 0 without writing state', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-d15-'));
  try {
    const cfg = path.join(dir, 'opnsense.xml');
    fs.writeFileSync(cfg, OPNSENSE_SAMPLE);
    const out = execFileSync(process.execPath, [BIN, 'import', cfg, '--from', 'opnsense', '--dry-run'], {
      encoding: 'utf8',
      env: { ...process.env, AXONWALL_VAR_DIR: dir, AXONWALL_STATE_DIR: dir },
    });
    assert.match(out, /OPNSENSE/);
    assert.equal(fs.existsSync(path.join(dir, 'state.json')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('eluvixctl import --from pfsense --dry-run --format json outputs valid JSON with D14 reviewItems', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-d15-'));
  try {
    const cfg = path.join(dir, 'pfsense.xml');
    fs.writeFileSync(cfg, PFSENSE_SAMPLE);
    const out = execFileSync(
      process.execPath,
      [BIN, 'import', cfg, '--from', 'pfsense', '--dry-run', '--format', 'json'],
      {
        encoding: 'utf8',
        env: { ...process.env, AXONWALL_VAR_DIR: dir, AXONWALL_STATE_DIR: dir },
      },
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.success, true);
    assert.equal(parsed.vendor, 'pfsense');
    assert.equal(parsed.dryRun, true);
    assert.ok(Array.isArray(parsed.reviewItems));
    assert.ok(parsed.reviewItems.some((r) => r.ruleId === 'pfsense-wg-0'));
    assert.ok(parsed.reviewItems.some((r) => r.ruleId === 'pfsense-mail-gateway'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('eluvixctl import --dry-run --apply exits non-zero with clear error', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-d15-'));
  try {
    const cfg = path.join(dir, 'opnsense.xml');
    fs.writeFileSync(cfg, OPNSENSE_SAMPLE);
    const res = spawnSync(process.execPath, [BIN, 'import', cfg, '--dry-run', '--apply'], {
      encoding: 'utf8',
      env: { ...process.env, AXONWALL_VAR_DIR: dir, AXONWALL_STATE_DIR: dir },
    });
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /--dry-run cannot be combined with --apply/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
