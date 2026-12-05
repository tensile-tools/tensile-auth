#!/usr/bin/env bash
# Runs the OpenID conformance suite's basic OP plan against
# examples/ghserver. Needs Docker, Go, and Python 3. Set SUITE_TAG to pin
# the suite's images, and SUITE_DIR to a checkout of the suite's
# repository at the same version, for scripts/run-test-plan.py.
set -euo pipefail
cd "$(dirname "$0")"
: "${SUITE_DIR:?set SUITE_DIR to a checkout of gitlab.com/openid/conformance-suite}"

mkdir -p bin results
CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go build -o bin/ghserver ../examples/ghserver

docker compose up -d
trap 'docker compose logs tensile > results/tensile.log 2>&1 || true; docker compose down -v' EXIT

echo "waiting for the suite to start"
for _ in $(seq 1 120); do
  if curl -fsk https://localhost.emobix.co.uk:8443/api/runner/available >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

export CONFORMANCE_SERVER=https://localhost.emobix.co.uk:8443/
export CONFORMANCE_DEV_MODE=1
export PYTHONUNBUFFERED=1
"${PYTHON:-python3}" "$SUITE_DIR/scripts/run-test-plan.py" \
  --export-dir results \
  --expected-failures-file expected-failures.json \
  --expected-skips-file expected-skips.json \
  "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" tensile.json \
  "oidcc-config-certification-test-plan" tensile.json
