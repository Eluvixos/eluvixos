#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

for script in lib/*.sh scripts/*.sh tests/*.sh validate.sh; do
  bash -n "$script"
  printf 'bash -n PASS %s\n' "$script"
done

python3 - <<'PY'
from pathlib import Path
try:
    import yaml
except ImportError:
    print('YAML parse SKIP: PyYAML unavailable')
else:
    for path in sorted(Path('.').rglob('*.yaml')) + sorted(Path('.').rglob('*.yaml.example')):
        yaml.safe_load(path.read_text())
        print(f'YAML parse PASS {path}')
PY

if command -v shellcheck >/dev/null; then
  shellcheck lib/*.sh scripts/*.sh tests/*.sh validate.sh
  echo 'shellcheck PASS'
else
  echo 'shellcheck SKIP: unavailable in sandbox'
fi

if command -v helm >/dev/null && [[ -n "${LAB_CHART_DIR:-}" && -d "${LAB_CHART_DIR:-}" ]]; then
  helm lint "$LAB_CHART_DIR" -f values/freeipa-master.example.yaml
  helm template freeipa1 "$LAB_CHART_DIR" -f values/freeipa-master.example.yaml >/dev/null
  helm template freeipa2 "$LAB_CHART_DIR" -f values/freeipa-replica.example.yaml >/dev/null
  echo 'helm lint/template PASS'
else
  echo 'helm lint/template SKIP: helm or LAB_CHART_DIR unavailable'
fi

./tests/test-common.sh
