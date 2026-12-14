#!/usr/bin/env bash
set -Eeuo pipefail
LAB_STAGE=test-common
LAB_CONFIRM=axonwall-lab-proof
LAB_EVIDENCE_ROOT="$(mktemp -d)"
trap 'rm -rf "$LAB_EVIDENCE_ROOT"' EXIT
# shellcheck source=../lib/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/common.sh"
lab_require_safe_targets >/dev/null 2>&1
lab_evidence_init
lab_assert_eq "assert eq" yes yes
lab_assert_contains "assert contains" "alpha beta" beta
[[ "$(lab_json_get '{"fencing":{"fenced":true,"epoch":7}}' fencing.fenced)" == "true" ]]
[[ "$(lab_json_get '{"fencing":{"fenced":true,"epoch":7}}' fencing.epoch)" == "7" ]]
lab_is_rfc1918 192.168.250.11
if lab_is_rfc1918 8.8.8.8; then
  echo 'public IP incorrectly accepted' >&2
  exit 1
fi
lab_finish >/dev/null
echo 'test-common PASS'
