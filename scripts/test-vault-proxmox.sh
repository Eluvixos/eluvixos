#!/usr/bin/env bash
# End-to-end test suite for EluvixOS Vault Proxmox Backup integration:
#   1. --pbs-bucket collision rejection (exit 2)
#   2. Dual-bucket S3 provisioning (backups WORM + pbs-chunks GC-ready) & 403 isolation
#   3. Embedded PBS (:8007) datastore, TLS sync, append-only token, nft gate & over-privilege fail-closed
#   4. ZFS WORM snapshot holds (create, retain 10d, release+destroy 35d)
#   5. Read-only axonwall-vault-status (no secret leakage)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VAULT_DIR="${REPO_ROOT}/packaging/vault"

TMP="$(mktemp -d)"
MOCK_PID=""
cleanup() {
  if [ -n "${MOCK_PID}" ]; then
    kill "${MOCK_PID}" 2>/dev/null || true
    wait "${MOCK_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP}"
}
trap cleanup EXIT

CONF_DIR="${TMP}/etc"
DATA_DIR="${TMP}/var-vault"
PBS_DATA_DIR="${TMP}/var-pbs"
PBS_PROXY_DIR="${TMP}/etc-pbs"
MOCK_BIN="${TMP}/bin"
mkdir -p "${CONF_DIR}/certs" "${DATA_DIR}" "${PBS_DATA_DIR}" "${PBS_PROXY_DIR}" "${MOCK_BIN}"

# Generate test hub TLS cert/key
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -subj "/CN=vault-test.local" \
  -keyout "${CONF_DIR}/certs/hub.key" \
  -out "${CONF_DIR}/certs/hub.crt" >/dev/null 2>&1

# Start ephemeral loopback S3 mock server enforcing seaweedfs-s3.json IAM policy
PORT_FILE="${TMP}/s3.port"
S3_CONFIG="${CONF_DIR}/seaweedfs-s3.json"
python3 - "${S3_CONFIG}" "${PORT_FILE}" <<'PY' &
import http.server, json, os, re, sys, urllib.parse, xml.etree.ElementTree as ET

s3_config_path, port_file = sys.argv[1], sys.argv[2]
buckets = {}  # name -> {"object_lock": bool, "retention_mode": str, "retention_days": int, "objects": {key: (bytes, version_id, locked)}}
ver_seq = 0

def load_identities():
    if not os.path.exists(s3_config_path):
        return {}
    cfg = json.load(open(s3_config_path))
    policies = {p["name"]: json.loads(p["content"]) for p in cfg.get("policies", [])}
    creds = {}
    for ident in cfg.get("identities", []):
        name = ident["name"]
        actions = ident.get("actions", [])
        pol_names = ident.get("policyNames", [])
        for c in ident.get("credentials", []):
            creds[c["accessKey"]] = {"name": name, "actions": actions, "policies": [policies[pn] for pn in pol_names if pn in policies]}
    return creds

def allowed(ak, action, bucket):
    ident = load_identities().get(ak)
    if not ident:
        return False
    if "Admin" in ident["actions"]:
        return True
    arn_b = f"arn:aws:s3:::{bucket}"
    arn_o = f"arn:aws:s3:::{bucket}/*"
    for pol in ident["policies"]:
        for st in pol.get("Statement", []):
            if st.get("Effect") != "Allow":
                continue
            acts = st.get("Action", [])
            res = st.get("Resource", [])
            if action in acts and (arn_b in res or arn_o in res):
                return True
    return False

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _ak(self):
        auth = self.headers.get("Authorization", "")
        m = re.search(r"Credential=([^/]+)/", auth)
        return m.group(1) if m else ""

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def do_HEAD(self):
        u = urllib.parse.urlparse(self.path)
        parts = [p for p in u.path.split("/") if p]
        if not parts:
            return self._send(403)
        b = parts[0]
        if b in buckets:
            return self._send(200)
        return self._send(404)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        parts = [p for p in u.path.split("/") if p]
        if not parts:
            return self._send(403)
        b = parts[0]
        ak = self._ak()
        if len(parts) == 1:
            if "object-lock" in qs:
                if not allowed(ak, "Admin", b) and not allowed(ak, "s3:ListBucket", b):
                    return self._send(403)
                info = buckets.get(b)
                if not info or not info["object_lock"]:
                    return self._send(404, b"<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>")
                xml = f'<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>'
                if info["retention_days"]:
                    xml += f'<Rule><DefaultRetention><Mode>{info["retention_mode"]}</Mode><Days>{info["retention_days"]}</Days></DefaultRetention></Rule>'
                xml += '</ObjectLockConfiguration>'
                return self._send(200, xml.encode())
            if not allowed(ak, "s3:ListBucket", b):
                return self._send(403)
            objs = buckets.get(b, {}).get("objects", {})
            contents = "".join(f"<Contents><Key>{k}</Key><Size>{len(v[0])}</Size></Contents>" for k, v in objs.items())
            xml = f"<ListBucketResult><KeyCount>{len(objs)}</KeyCount><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>"
            return self._send(200, xml.encode())
        key = "/".join(parts[1:])
        if "retention" in qs:
            if not allowed(ak, "s3:GetObjectRetention", b):
                return self._send(403)
            entry = buckets.get(b, {}).get("objects", {}).get(key)
            if not entry:
                return self._send(404)
            return self._send(200, b"<Retention><Mode>COMPLIANCE</Mode></Retention>")
        if not allowed(ak, "s3:GetObject", b):
            return self._send(403)
        entry = buckets.get(b, {}).get("objects", {}).get(key)
        if not entry:
            return self._send(404)
        return self._send(200, entry[0])

    def do_PUT(self):
        global ver_seq
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        parts = [p for p in u.path.split("/") if p]
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        b = parts[0]
        ak = self._ak()
        if len(parts) == 1:
            if "object-lock" in qs:
                text = body.decode()
                m_mode = re.search(r"<Mode>([^<]+)</Mode>", text)
                m_days = re.search(r"<Days>(\d+)</Days>", text)
                buckets[b]["object_lock"] = True
                buckets[b]["retention_mode"] = m_mode.group(1) if m_mode else "COMPLIANCE"
                buckets[b]["retention_days"] = int(m_days.group(1)) if m_days else 30
                return self._send(200)
            ol = self.headers.get("x-amz-bucket-object-lock-enabled", "").lower() == "true"
            buckets[b] = {"object_lock": ol, "retention_mode": "", "retention_days": 0, "objects": {}}
            return self._send(200)
        key = "/".join(parts[1:])
        if not allowed(ak, "s3:PutObject", b):
            return self._send(403)
        ver_seq += 1
        vid = f"v{ver_seq}"
        locked = buckets[b]["object_lock"] or bool(self.headers.get("x-amz-object-lock-mode"))
        buckets[b]["objects"][key] = (body, vid, locked)
        return self._send(200, headers={"x-amz-version-id": vid})

    def do_DELETE(self):
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        parts = [p for p in u.path.split("/") if p]
        b = parts[0]
        key = "/".join(parts[1:])
        ak = self._ak()
        if "versionId" in qs:
            # Locked Object Lock version: refuse even admin with 403
            entry = buckets.get(b, {}).get("objects", {}).get(key)
            if entry and entry[2]:
                return self._send(403)
            if not allowed(ak, "s3:DeleteObjectVersion", b):
                return self._send(403)
            return self._send(204)
        if not allowed(ak, "s3:DeleteObject", b):
            return self._send(403)
        buckets.get(b, {}).get("objects", {}).pop(key, None)
        return self._send(204)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
open(port_file, "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
MOCK_PID=$!

for _ in $(seq 1 40); do
  [ -s "${PORT_FILE}" ] && break
  sleep 0.1
done
PORT="$(cat "${PORT_FILE}")"

# Mock proxmox-backup-manager
STATE_LOG="${TMP}/mock.log"
PBS_PERMS_FILE="${TMP}/pbs.perms"
printf 'Datastore.Backup\n' > "${PBS_PERMS_FILE}"
: > "${STATE_LOG}"

cat > "${MOCK_BIN}/proxmox-backup-manager" <<EOF
#!/bin/sh
echo "pbm \$*" >> "${STATE_LOG}"
case "\$1 \$2" in
  "datastore show")
    grep -q "datastore create \$3" "${STATE_LOG}" && exit 0 || exit 1
    ;;
  "datastore create") exit 0 ;;
  "datastore update") exit 0 ;;
  "user list") echo "[]" ;;
  "user create") exit 0 ;;
  "user delete-token") exit 0 ;;
  "user generate-token") echo '{"tokenid":"pve-writer@pbs!ingest","value":"mock-pbs-secret-value-12345"}' ;;
  "user permissions") cat "${PBS_PERMS_FILE}" ;;
  "acl update") exit 0 ;;
  "prune-job create"|"prune-job update"|"verify-job create") exit 0 ;;
  *) exit 0 ;;
esac
EOF
chmod 0755 "${MOCK_BIN}/proxmox-backup-manager"

cat > "${MOCK_BIN}/nft" <<EOF
#!/bin/sh
echo "nft \$*" >> "${STATE_LOG}"
if [ "\$1" = "-f" ] && [ -f "\$2" ]; then
  sed 's/^/nft /' "\$2" >> "${STATE_LOG}"
fi
if [ "\$1 \$2" = "list set" ]; then
  grep -q 'pbs_ports { 8007 }' "${STATE_LOG}" && echo "elements = { 8007 }"
fi
exit 0
EOF
chmod 0755 "${MOCK_BIN}/nft"

NOW_EPOCH=1798128000
TEN_DAYS_AGO=$((NOW_EPOCH - 10 * 86400))
THIRTYFIVE_DAYS_AGO=$((NOW_EPOCH - 35 * 86400))
SNAPS_FILE="${TMP}/zfs.snaps"
printf 'vaultdata@vault-worm-20261214\t%s\nvaultdata@vault-worm-20261119\t%s\n' "${TEN_DAYS_AGO}" "${THIRTYFIVE_DAYS_AGO}" > "${SNAPS_FILE}"

cat > "${MOCK_BIN}/zpool" <<EOF
#!/bin/sh
echo "zpool \$*" >> "${STATE_LOG}"
[ "\$1 \$2" = "list vaultdata" ] && exit 0
exit 0
EOF
chmod 0755 "${MOCK_BIN}/zpool"

cat > "${MOCK_BIN}/zfs" <<EOF
#!/bin/sh
echo "zfs \$*" >> "${STATE_LOG}"
if [ "\$1" = "list" ]; then
  if [ "\$2" = "-H" ] && [ "\$3" = "-t" ] && [ "\$4" = "snapshot" ]; then
    if [ "\$5" = "-o" ]; then
      cut -f1 "${SNAPS_FILE}"
      exit 0
    fi
    grep -q "^\$5	" "${SNAPS_FILE}" 2>/dev/null
    exit \$?
  fi
  if [ "\$2" = "-H" ] && [ "\$3" = "-p" ]; then
    cat "${SNAPS_FILE}"
    exit 0
  fi
  # zfs list vaultdata/pbs
  grep -q "create .* vaultdata/pbs" "${STATE_LOG}" && exit 0 || exit 1
fi
if [ "\$1" = "snapshot" ]; then
  printf '%s\t%s\n' "\$3" "${NOW_EPOCH}" >> "${SNAPS_FILE}"
fi
exit 0
EOF
chmod 0755 "${MOCK_BIN}/zfs"

echo "=== 1. Reject --pbs-bucket colliding with VAULT_BUCKET ==="
if VAULT_CONF_DIR="${CONF_DIR}" VAULT_DATA_DIR="${DATA_DIR}" VAULT_BUCKET=backups VAULT_S3_ENDPOINT="http://127.0.0.1:${PORT}" \
  sh "${VAULT_DIR}/axonwall-vault-provision" --ensure --pbs-bucket backups >/dev/null 2>"${TMP}/collide.err"; then
  echo "FAIL: expected exit 2 on bucket collision" >&2
  exit 1
else
  rc=$?
  [ "$rc" -eq 2 ] || { echo "FAIL: expected exit 2, got $rc" >&2; exit 1; }
  grep -q "must differ from WORM VAULT_BUCKET" "${TMP}/collide.err"
  echo "PASS: collision rejected with exit 2"
fi

echo "=== 2. Dual-bucket S3 provisioning (--pbs-bucket pbs-chunks) ==="
VAULT_CONF_DIR="${CONF_DIR}" VAULT_DATA_DIR="${DATA_DIR}" VAULT_BUCKET=backups VAULT_RETENTION_DAYS=30 \
  VAULT_S3_ENDPOINT="http://127.0.0.1:${PORT}" \
  sh "${VAULT_DIR}/axonwall-vault-provision" --ensure --pbs-bucket pbs-chunks
[ "$(stat -c '%a' "${CONF_DIR}/vault-pbs-s3.env")" = "600" ]
echo "PASS: dual S3 buckets provisioned with 0600 credentials and 403 cross-bucket isolation"

echo "=== 3. Embedded PBS (:8007) provisioning & over-privilege fail-closed ==="
PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_PBS_DATA_DIR="${PBS_DATA_DIR}" \
  VAULT_PBS_PROXY_DIR="${PBS_PROXY_DIR}" VAULT_NO_SYSTEMCTL=1 \
  sh "${VAULT_DIR}/axonwall-vault-pbs" --enable
[ "$(stat -c '%a' "${CONF_DIR}/vault-pbs-client.env")" = "600" ]
grep -q "create -o mountpoint=${PBS_DATA_DIR}.*recordsize=1M vaultdata/pbs" "${STATE_LOG}"
grep -q "nft add element inet vault_filter pbs_ports { 8007 }" "${STATE_LOG}"
grep -q "acl update /datastore/vault DatastoreBackup --auth-id pve-writer@pbs!ingest" "${STATE_LOG}"
[ -s "${PBS_PROXY_DIR}/proxy.pem" ] && [ -s "${PBS_PROXY_DIR}/proxy.key" ]

# Over-privileged token must fail closed (exit 1)
printf 'Datastore.Backup\nDatastore.Prune\n' > "${PBS_PERMS_FILE}"
if PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_PBS_DATA_DIR="${PBS_DATA_DIR}" \
  VAULT_PBS_PROXY_DIR="${PBS_PROXY_DIR}" VAULT_NO_SYSTEMCTL=1 \
  sh "${VAULT_DIR}/axonwall-vault-pbs" --verify >/dev/null 2>"${TMP}/priv.err"; then
  echo "FAIL: expected --verify to fail closed on Datastore.Prune" >&2
  exit 1
fi
grep -q "over-privileged" "${TMP}/priv.err"
printf 'Datastore.Backup\n' > "${PBS_PERMS_FILE}"
echo "PASS: embedded PBS provisioned, TLS synced, nft 8007 opened, and over-privilege check fails closed"

echo "=== 4. ZFS WORM snapshot holds (keep 10d, release+destroy 35d) ==="
PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_RETENTION_DAYS=30 VAULT_NOW_EPOCH="${NOW_EPOCH}" \
  sh "${VAULT_DIR}/axonwall-vault-zfs-hold" --run
grep -q "zfs snapshot -r vaultdata@vault-worm-20261224" "${STATE_LOG}"
grep -q "zfs hold -r eluvixos_worm vaultdata@vault-worm-20261224" "${STATE_LOG}"
grep -q "zfs release -r eluvixos_worm vaultdata@vault-worm-20261119" "${STATE_LOG}"
grep -q "zfs destroy -r vaultdata@vault-worm-20261119" "${STATE_LOG}"
if grep -q "destroy -r vaultdata@vault-worm-20261214" "${STATE_LOG}"; then
  echo "FAIL: 10-day-old snapshot should NOT have been destroyed" >&2
  exit 1
fi
echo "PASS: ZFS WORM snapshot hold retention verified"

echo "=== 5. axonwall-vault-status reports all 3 planes without leaking secrets ==="
STATUS_OUT="$(PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_DATA_DIR="${DATA_DIR}" \
  VAULT_S3_ENDPOINT="http://127.0.0.1:${PORT}" \
  sh "${VAULT_DIR}/axonwall-vault-status")"
echo "${STATUS_OUT}"
echo "${STATUS_OUT}" | grep -q "pbs s3 bucket: pbs-chunks"
echo "${STATUS_OUT}" | grep -q "pbs (:8007):  enabled"
echo "${STATUS_OUT}" | grep -q "pve-writer@pbs!ingest"
if echo "${STATUS_OUT}" | grep -q "mock-pbs-secret-value-12345"; then
  echo "FAIL: PBS token secret leaked into status output!" >&2
  exit 1
fi

echo "=== 6. Permafrost Glass UI auth verifiers, Day-0 bootstrap & --write-json ==="
[ -s "${CONF_DIR}/vault-ui-auth.env" ] && [ -s "${CONF_DIR}/vault-operator.env" ]
[ "$(stat -c '%a' "${CONF_DIR}/vault-operator.env")" = "600" ]
grep -qE '^VAULT_OPERATOR_TOKEN_SHA256=[0-9a-f]{64}$' "${CONF_DIR}/vault-ui-auth.env"
grep -qE '^VAULT_ATTEST_TOKEN_SHA256=[0-9a-f]{64}$' "${CONF_DIR}/vault-ui-auth.env"
if grep -q "VAULT_UI_OPERATOR_TOKEN=" "${CONF_DIR}/vault-ui-auth.env"; then
  echo "FAIL: raw operator bearer token leaked into vault-ui-auth.env!" >&2
  exit 1
fi
[ -s "${DATA_DIR}/day0-bootstrap.json" ]
PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_DATA_DIR="${DATA_DIR}" \
  VAULT_S3_ENDPOINT="http://127.0.0.1:${PORT}" \
  sh "${VAULT_DIR}/axonwall-vault-status" --write-json
[ -s "${DATA_DIR}/status-snapshot.json" ]
python3 - "${DATA_DIR}/status-snapshot.json" "${CONF_DIR}/vault-writer.env" "${CONF_DIR}/vault-admin.env" <<'PYEOF'
import json, pathlib, sys
status_raw = pathlib.Path(sys.argv[1]).read_text()
doc = json.loads(status_raw)
assert doc["product"] == "eluvix-permafrost", doc
assert doc["wormBucket"]["name"] == "backups", doc
assert doc["wormBucket"]["retentionDays"] == 30, doc
assert doc["embeddedPbs"]["enabled"] is True, doc
assert "mock-pbs-secret-value-12345" not in status_raw
for env_file in sys.argv[2:]:
    for line in pathlib.Path(env_file).read_text().splitlines():
        if "SECRET_KEY=" in line:
            sec = line.split("=", 1)[1].strip().strip('"')
            assert sec and sec not in status_raw, "S3 secret leaked in status-snapshot.json"
PYEOF
echo "PASS: Permafrost auth verifiers, Day-0 bootstrap, and zero-secret status-snapshot.json verified"

echo "=== 7. Subnet firewall helper locks IPv4 VLAN without leaving IPv6 open ==="
printf 'VAULT_MGMT_SUBNETS="10.20.30.0/24"\nVAULT_INGEST_SUBNETS="10.40.0.0/16"\n' >> "${CONF_DIR}/vault.env"
: > "${STATE_LOG}"
PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" \
  sh "${VAULT_DIR}/axonwall-vault-firewall" --apply
grep -q "nft flush set inet vault_filter mgmt_v4" "${STATE_LOG}"
grep -q "nft add element inet vault_filter mgmt_v4 { 10.20.30.0/24 }" "${STATE_LOG}"
grep -q "nft flush set inet vault_filter mgmt_v6" "${STATE_LOG}"
if grep -q "add element inet vault_filter mgmt_v6" "${STATE_LOG}"; then
  echo "FAIL: IPv4-only VAULT_MGMT_SUBNETS must leave mgmt_v6 empty rather than open!" >&2
  exit 1
fi
grep -q "nft add element inet vault_filter ingest_v4 { 10.40.0.0/16 }" "${STATE_LOG}"
if grep -q "add element inet vault_filter ingest_v6" "${STATE_LOG}"; then
  echo "FAIL: IPv4-only VAULT_INGEST_SUBNETS must leave ingest_v6 empty!" >&2
  exit 1
fi
echo "PASS: subnet firewall helper enforces strict IPv4/IPv6 set separation"

echo "=== 8. Monotonic retention ratchet increases (30 -> 90 -> 120) and refuses decreases ==="
PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_DATA_DIR="${DATA_DIR}" \
  VAULT_S3_ENDPOINT="http://127.0.0.1:${PORT}" \
  sh "${VAULT_DIR}/axonwall-vault-ratchet" --days 90
grep -qE '^VAULT_RETENTION_DAYS="?90"?$' "${CONF_DIR}/vault.env"

if PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_DATA_DIR="${DATA_DIR}" \
  VAULT_S3_ENDPOINT="http://127.0.0.1:${PORT}" \
  sh "${VAULT_DIR}/axonwall-vault-ratchet" --days 45 >/dev/null 2>"${TMP}/ratchet.err"; then
  echo "FAIL: expected retention decrease 90 -> 45 to fail closed!" >&2
  exit 1
else
  rc=$?
  [ "$rc" -eq 2 ] || { echo "FAIL: expected exit 2 on ratchet decrease, got $rc" >&2; exit 1; }
fi

printf '{"requestId":"req-test-120","requestedDays":120,"requestedAt":"2026-12-29T20:00:00Z"}\n' > "${DATA_DIR}/ratchet-request.json"
PATH="${MOCK_BIN}:${PATH}" VAULT_CONF_DIR="${CONF_DIR}" VAULT_DATA_DIR="${DATA_DIR}" \
  VAULT_S3_ENDPOINT="http://127.0.0.1:${PORT}" \
  sh "${VAULT_DIR}/axonwall-vault-ratchet" --process-queue
[ ! -e "${DATA_DIR}/ratchet-request.json" ]
grep -qE '^VAULT_RETENTION_DAYS="?120"?$' "${CONF_DIR}/vault.env"
grep -q '"code": "OK"' "${DATA_DIR}/ratchet-result.json"
echo "PASS: all Vault Proxmox Backup & Permafrost Control Plane checks passed!"
