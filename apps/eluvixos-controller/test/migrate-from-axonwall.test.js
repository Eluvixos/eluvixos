import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';

test('eluvixctl migrate-from-axonwall migrates legacy dirs preserving permissions and symlinks', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvixos-migrate-'));
  try {
    const srcEtc = path.join(tmp, 'etc-axonwall');
    const dstEtc = path.join(tmp, 'etc-eluvixos');
    const srcVar = path.join(tmp, 'var-axonwall');
    const dstVar = path.join(tmp, 'var-eluvixos');

    fs.mkdirSync(path.join(srcEtc, 'pki'), { recursive: true });
    fs.mkdirSync(path.join(srcEtc, 'managed'), { recursive: true });
    fs.mkdirSync(srcVar, { recursive: true });

    const caKey = path.join(srcEtc, 'pki', 'fleet-ca.key');
    fs.writeFileSync(caKey, 'TEST-CA-KEY\n', { mode: 0o600 });
    fs.writeFileSync(
      path.join(srcEtc, 'axonwall.env'),
      'JWT_SECRET=test\nAGENT_SOCKET_PATH=/run/axonwall/agent.sock\nAGENT_API_SOCKET=/run/axonwall/agent-api.sock\n',
      { mode: 0o600 }
    );
    fs.writeFileSync(
      path.join(srcEtc, 'controller.env'),
      'AXONWALL_AGENT_API_SOCK=/run/eluvixosd/agent-api.sock\n',
      { mode: 0o640 }
    );
    fs.writeFileSync(
      path.join(srcEtc, 'managed', 'haproxy_config.json'),
      JSON.stringify({ certPath: '/etc/axonwall/certs/site.pem' }),
      { mode: 0o640 }
    );
    fs.writeFileSync(path.join(srcVar, 'state.json'), '{"ok":true}\n', { mode: 0o640 });

    const cli = path.resolve('dist/eluvixctl.js');

    // Dry-run leaves destination untouched
    const dryOut = execFileSync(
      process.execPath,
      [cli, 'migrate-from-axonwall', '--dry-run', `--src-etc=${srcEtc}`, `--dst-etc=${dstEtc}`, `--src-var=${srcVar}`, `--dst-var=${dstVar}`],
      { encoding: 'utf8' }
    );
    assert.match(dryOut, /dry-run/i);
    assert.equal(fs.existsSync(dstEtc), false);
    assert.equal(fs.existsSync(dstVar), false);

    // Real migration copies data, preserves fleet-ca.key mode, rewrites /etc/axonwall/ refs, and leaves symlinks
    const runOut = execFileSync(
      process.execPath,
      [cli, 'migrate-from-axonwall', `--src-etc=${srcEtc}`, `--dst-etc=${dstEtc}`, `--src-var=${srcVar}`, `--dst-var=${dstVar}`],
      { encoding: 'utf8' }
    );
    assert.match(runOut, /migrated/i);

    assert.equal(fs.lstatSync(srcEtc).isSymbolicLink(), true);
    assert.equal(fs.readlinkSync(srcEtc), dstEtc);
    assert.equal(fs.lstatSync(srcVar).isSymbolicLink(), true);
    assert.equal(fs.readlinkSync(srcVar), dstVar);

    const migratedKey = path.join(dstEtc, 'pki', 'fleet-ca.key');
    assert.equal(fs.readFileSync(migratedKey, 'utf8'), 'TEST-CA-KEY\n');
    assert.equal(fs.statSync(migratedKey).mode & 0o777, 0o600);

    const migratedManaged = fs.readFileSync(path.join(dstEtc, 'managed', 'haproxy_config.json'), 'utf8');
    assert.match(migratedManaged, /\/etc\/eluvixos\/certs\/site\.pem/);
    assert.doesNotMatch(migratedManaged, /\/etc\/axonwall\/certs\/site\.pem/);

    const migratedEnvPath = path.join(dstEtc, 'axonwall.env');
    const migratedEnv = fs.readFileSync(migratedEnvPath, 'utf8');
    assert.match(migratedEnv, /AGENT_API_SOCKET=\/run\/eluvixos\/agent-api\.sock/);
    assert.doesNotMatch(migratedEnv, /\/run\/axonwall\//);
    assert.equal(fs.statSync(migratedEnvPath).mode & 0o777, 0o600);

    const migratedCtrlEnvPath = path.join(dstEtc, 'controller.env');
    assert.match(
      fs.readFileSync(migratedCtrlEnvPath, 'utf8'),
      /AXONWALL_AGENT_API_SOCK=\/run\/eluvixos\/agent-api\.sock/
    );
    assert.equal(fs.statSync(migratedCtrlEnvPath).mode & 0o777, 0o640);

    assert.equal(fs.readFileSync(path.join(dstVar, 'state.json'), 'utf8'), '{"ok":true}\n');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('eluvixctl migrate-from-axonwall fails closed before mutating when source is a separate ZFS mountpoint', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvixos-migrate-zfs-'));
  try {
    const srcEtc = path.join(tmp, 'etc-axonwall');
    const dstEtc = path.join(tmp, 'etc-eluvixos');
    const srcVar = path.join(tmp, 'var-axonwall');
    const dstVar = path.join(tmp, 'var-eluvixos');
    const mountInfo = path.join(tmp, 'mountinfo');

    fs.mkdirSync(srcEtc, { recursive: true });
    fs.mkdirSync(srcVar, { recursive: true });
    fs.writeFileSync(path.join(srcEtc, 'firewall.yaml'), 'version: 1\n', { mode: 0o640 });
    fs.writeFileSync(path.join(srcVar, 'state.json'), '{"zfs":true}\n', { mode: 0o640 });

    const escapedSrcVar = srcVar.replaceAll(' ', '\\040');
    fs.writeFileSync(
      mountInfo,
      `42 29 0:38 / ${escapedSrcVar} rw,noatime,xattr,posixacl - zfs zroot/data/axonwall rw\n`,
      'utf8'
    );

    const cli = path.resolve('dist/eluvixctl.js');
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [
            cli,
            'migrate-from-axonwall',
            `--src-etc=${srcEtc}`,
            `--dst-etc=${dstEtc}`,
            `--src-var=${srcVar}`,
            `--dst-var=${dstVar}`,
            `--mountinfo-file=${mountInfo}`,
          ],
          { encoding: 'utf8', stdio: 'pipe' }
        ),
      /Refusing to migrate state.*zfs \(zroot\/data\/axonwall\).*migrate-axonwall-to-eluvixos\.sh/i
    );

    // Pre-flight failure must leave both config and state completely untouched
    assert.equal(fs.existsSync(dstEtc), false);
    assert.equal(fs.existsSync(dstVar), false);
    assert.equal(fs.lstatSync(srcEtc).isSymbolicLink(), false);
    assert.equal(fs.lstatSync(srcVar).isSymbolicLink(), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
