import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';

const BIN = path.resolve(import.meta.dirname, '..', 'dist', 'eluvixctl.js');

const PFSENSE_SAMPLE = `<pfsense>
  <version>23.3</version>
  <system><hostname>pf-test</hostname><domain>example.com</domain></system>
  <bridges>
    <bridged><bridgeif>bridge0</bridgeif><members>opt1,opt2</members><enablestp>1</enablestp><descr>LAN Bridge</descr></bridged>
  </bridges>
  <laggs>
    <lagg><laggif>lagg0</laggif><members>ix0,ix1</members><proto>lacp</proto><descr>Core LACP</descr></lagg>
  </laggs>
  <vip>
    <vip><interface>wan</interface><mode>carp</mode><subnet>203.0.113.10</subnet><subnet_bits>29</subnet_bits><vhid>7</vhid><password>CLI_CARP_SECRET_NO_LEAK</password></vip>
  </vip>
  <gateways>
    <gateway_group><name>WAN_GRP</name><item>GW1|1|1</item><trigger>downloss</trigger></gateway_group>
  </gateways>
  <openvpn>
    <openvpn-server><vpnid>1</vpnid><description>VPN1</description><protocol>UDP4</protocol><local_port>1194</local_port><tunnel_network>10.8.0.0/24</tunnel_network></openvpn-server>
  </openvpn>
  <dyndnses>
    <dyndns><type>cloudflare</type><host>fw</host><domainname>example.com</domainname><password>CLI_DDNS_SECRET_NO_LEAK</password></dyndns>
  </dyndnses>
  <snmpd><enable/><rocommunity>CLI_SNMP_SECRET_NO_LEAK</rocommunity></snmpd>
  <installedpackages>
    <wireguard>
      <tunnels><item><name>tun_wg0</name><listenport>51820</listenport><privatekey>CLI_WG_PRIV_SECRET_NO_LEAK_0000000000000=</privatekey></item></tunnels>
    </wireguard>
    <acme>
      <certificates><item><name>wc</name><a_domainlist><item><name>*.example.com</name><method>dns_cf</method></item></a_domainlist></item></certificates>
    </acme>
    <haproxy>
      <ha_backends><item><name>fe1</name><backend_serverpool>be1</backend_serverpool></item></ha_backends>
      <ha_pools><item><name>be1</name><ha_servers><item><name>s1</name><address>10.0.0.10</address><port>8080</port></item></ha_servers></item></ha_pools>
    </haproxy>
    <softflowd><config><interface>lan</interface><host>10.0.0.99</host><port>2055</port><version>9</version></config></softflowd>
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
    assert.ok(parsed.reviewItems.some((r) => r.ruleId === 'pfsense-vip-carp-0'));
    assert.ok(parsed.reviewItems.some((r) => r.ruleId === 'pfsense-mail-gateway'));
    assert.equal(parsed.desiredState.bridges.length, 1);
    assert.equal(parsed.desiredState.bonds.length, 1);
    assert.equal(parsed.desiredState.virtualIps.length, 1);
    assert.equal(parsed.desiredState.virtualIps[0].password, undefined);
    assert.equal(parsed.desiredState.gatewayGroups.length, 1);
    assert.equal(parsed.desiredState.gatewayGroups[0].trigger, 'loss');
    assert.equal(parsed.desiredState.wireguard.enabled, false);
    assert.equal(parsed.desiredState.openvpn.enabled, false);
    assert.equal(parsed.desiredState.ddns.enabled, false);
    assert.equal(parsed.desiredState.acme.enabled, false);
    assert.equal(parsed.desiredState.haproxy.enabled, false);
    assert.equal(parsed.desiredState.snmp.enabled, false);
    assert.equal(parsed.desiredState.snmp.community, '');
    assert.equal(parsed.desiredState.netflow.enabled, false);
    for (const secret of [
      'CLI_CARP_SECRET_NO_LEAK',
      'CLI_DDNS_SECRET_NO_LEAK',
      'CLI_SNMP_SECRET_NO_LEAK',
      'CLI_WG_PRIV_SECRET_NO_LEAK_0000000000000=',
    ]) {
      assert.equal(out.includes(secret), false, `Secret leaked in CLI JSON output: ${secret}`);
    }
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

test('eluvixctl import --from truenas --dry-run --format json handles JSON and SQLite fixtures with zero secret leakage [D25]', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'eluvix-d25-'));
  try {
    const jsonSecret = 'CLI_JSON_SECRET_DO_NOT_LEAK_1111';
    const jsonCfg = path.join(dir, 'truenas.json');
    fs.writeFileSync(
      jsonCfg,
      JSON.stringify({
        'pool.dataset': [
          { name: 'tank/plain', encryption: 'OFF' },
          { name: 'tank/vault', encryption: 'aes-256-gcm', keyformat: 'hex', key: jsonSecret },
        ],
        'sharing.smb': [{ name: 'Data', path: '/mnt/tank/data' }],
        'replication.query': [
          { name: 'repl-main', source_datasets: ['tank/plain'], target_dataset: 'backup/plain', transport: 'SSH' },
        ],
      }),
    );

    const jsonOut = execFileSync(
      process.execPath,
      [BIN, 'import', jsonCfg, '--from', 'truenas', '--dry-run', '--format', 'json'],
      {
        encoding: 'utf8',
        env: { ...process.env, AXONWALL_VAR_DIR: dir, AXONWALL_STATE_DIR: dir },
      },
    );
    assert.equal(jsonOut.includes(jsonSecret), false);
    const parsedJson = JSON.parse(jsonOut);
    assert.equal(parsedJson.success, true);
    assert.equal(parsedJson.vendor, 'truenas');
    assert.equal(parsedJson.dryRun, true);
    assert.equal(parsedJson.desiredState.nas.datasets[0].encryption.enabled, false);
    assert.equal(parsedJson.desiredState.nas.datasets[1].encryption.enabled, true);
    assert.equal(
      parsedJson.desiredState.nas.datasets[1].encryption.externalSecretRef,
      'openbao://kv/data/eluvixos/nas/zfs/tank_vault',
    );
    assert.equal(parsedJson.reviewItems.filter((r) => r.ruleId.startsWith('truenas-enc-')).length, 1);

    const sqliteSecret = 'CLI_SQLITE_SECRET_DO_NOT_LEAK_2222';
    const dbPath = path.join(dir, 'freenas-v1.db');
    const db = new DatabaseSync(dbPath);
    try {
      db.exec(`
        CREATE TABLE storage_volume (vol_name TEXT, vol_type TEXT, vol_comment TEXT, vol_encrypt INTEGER);
        INSERT INTO storage_volume VALUES ('tank', 'mirror', 'CLI pool', 0);
        CREATE TABLE storage_dataset (
          name TEXT, type TEXT, compression TEXT, deduplication TEXT,
          quota INTEGER, recordsize TEXT, aclmode TEXT, acltype TEXT,
          encrypted INTEGER, encryption TEXT, keyformat TEXT, key TEXT, comments TEXT
        );
        INSERT INTO storage_dataset VALUES ('tank/plain', 'FILESYSTEM', 'zstd', 'off', 0, '128K', 'passthrough', 'NFS4', 0, 'NONE', NULL, NULL, 'Plain');
        INSERT INTO storage_dataset VALUES ('tank/enc', 'FILESYSTEM', 'lz4', 'off', 0, '128K', 'restricted', 'NFS4', 1, 'aes-256-gcm', 'hex', '${sqliteSecret}', 'Enc');
        CREATE TABLE sharing_cifs_share (
          cifs_name TEXT, cifs_path TEXT, cifs_comment TEXT, cifs_ro INTEGER,
          cifs_guestok INTEGER, cifs_browsable INTEGER, cifs_timemachine INTEGER,
          cifs_shadowcopy INTEGER, cifs_recyclebin INTEGER, cifs_enabled INTEGER, cifs_hostsallow TEXT
        );
        INSERT INTO sharing_cifs_share VALUES ('Media', '/mnt/tank/media', '', 0, 0, 1, 0, 1, 0, 1, '[]');
      `);
    } finally {
      db.close();
    }

    const sqliteOut = execFileSync(
      process.execPath,
      [BIN, 'import', dbPath, '--from', 'truenas', '--dry-run', '--format', 'json'],
      {
        encoding: 'utf8',
        env: { ...process.env, AXONWALL_VAR_DIR: dir, AXONWALL_STATE_DIR: dir },
      },
    );
    assert.equal(sqliteOut.includes(sqliteSecret), false);
    const parsedSqlite = JSON.parse(sqliteOut);
    assert.equal(parsedSqlite.success, true);
    assert.equal(parsedSqlite.vendor, 'truenas');
    assert.equal(parsedSqlite.desiredState.nas.pools[0].name, 'tank');
    assert.equal(parsedSqlite.desiredState.nas.smbShares[0].path, '/mnt/tank/media');
    assert.equal(parsedSqlite.desiredState.nas.datasets.find((d) => d.name === 'plain').encryption.enabled, false);
    assert.equal(parsedSqlite.desiredState.nas.datasets.find((d) => d.name === 'enc').encryption.enabled, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
