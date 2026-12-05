#!/usr/bin/env bash
# Smoke-tests the server image: starts examples/server with Docker
# Compose, waits for the health check, and checks /livez, /readyz, a
# sign-in route, and an app key. It stops the services and deletes their
# volume on exit.
#
# Needs Docker with Compose v2.17 or later, curl, and openssl, and port
# 8080 free on 127.0.0.1. The ops port is published on 127.0.0.1 at
# SMOKE_OPS_PORT (default 59090) for the test only; the example itself
# never publishes it.
#
# Set SMOKE_IMAGE to test a built image instead of building one from
# this checkout, for example in the release workflow.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
dir="$root/examples/server"
project=tensile-auth-smoke
ops_port=${SMOKE_OPS_PORT:-59090}
api=http://127.0.0.1:8080
ops=http://127.0.0.1:$ops_port
origin=http://localhost:3000

tmp=$(mktemp -d)
created=()
failures=0

compose() {
  docker compose --project-name "$project" -f "$dir/compose.yaml" -f "$tmp/smoke.yaml" "$@"
}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] || [ "$failures" -ne 0 ]; then
    echo "--- server logs" >&2
    compose logs --no-color tensile-auth >&2 || true
  fi
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  # The expansion is safe for an empty array on bash 3.2, which macOS ships.
  for f in ${created[@]+"${created[@]}"}; do rm -f "$dir/$f"; done
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

pass() {
  echo "ok: $*"
}

# The secret files the example reads. Files that already exist are the
# operator's: use them and leave them in place.
if [ ! -e "$dir/master_key" ]; then
  openssl rand -base64 32 >"$dir/master_key"
  created+=(master_key)
fi
if [ ! -e "$dir/postgres_password" ]; then
  openssl rand -hex 16 >"$dir/postgres_password"
  created+=(postgres_password)
fi
if [ ! -e "$dir/database_url" ]; then
  printf 'postgres://auth:%s@postgres:5432/auth?sslmode=disable' "$(cat "$dir/postgres_password")" >"$dir/database_url"
  created+=(database_url)
fi

# An override that publishes the ops port for the test, and, with
# SMOKE_IMAGE, uses that image instead of a build.
{
  echo "services:"
  echo "  tensile-auth:"
  if [ -n "${SMOKE_IMAGE:-}" ]; then
    echo "    image: \"$SMOKE_IMAGE\""
    echo "    pull_policy: never"
  fi
  echo "    ports: [\"127.0.0.1:$ops_port:9090\"]"
} >"$tmp/smoke.yaml"

up=(up --detach --wait --wait-timeout 180)
if [ -n "${SMOKE_IMAGE:-}" ]; then
  # Without a build, Compose would build from the example's build key.
  up+=(--no-build)
else
  up+=(--build)
fi
echo "starting examples/server"
if ! compose "${up[@]}"; then
  fail "the services didn't become healthy within 180 seconds"
  exit 1
fi

# check NAME WANT_STATUS WANT_TEXT CURL_ARGS... runs curl and checks the
# status code and that the body contains WANT_TEXT.
check() {
  local name=$1 want=$2 text=$3
  shift 3
  local body code
  body="$tmp/body"
  code=$(curl --silent --show-error --max-time 10 --output "$body" --write-out '%{http_code}' "$@") || code=000
  if [ "$code" != "$want" ]; then
    fail "$name: status $code, want $want: $(head -c 500 "$body" 2>/dev/null)"
    return
  fi
  if [ -n "$text" ] && ! grep -qF -- "$text" "$body"; then
    fail "$name: the body doesn't contain $text: $(head -c 500 "$body")"
    return
  fi
  pass "$name"
}

check "GET /livez" 200 '"live":true' "$ops/livez"
check "GET /readyz" 200 '"ready":true' "$ops/readyz"
# The API port serves no health endpoints, and the ops port no API.
check "GET /livez on the API port" 404 "" "$api/livez"
check "GET /auth/me on the ops port" 404 "" "$ops/auth/me"
check "GET /auth/me without a session" 401 "" "$api/auth/me"
# A sign-in starts, as a browser on the app's origin sends it through the
# app's proxy, with the app's host as the relying party.
check "POST /auth/passkey/sign-in/begin" 200 '"rpId":"localhost"' \
  -X POST "$api/auth/passkey/sign-in/begin" \
  -H "Content-Type: application/json" -H "Origin: $origin" -H "Sec-Fetch-Site: same-origin" \
  --data '{}'
check "GET /v1/openapi.json" 200 '"openapi"' "$api/v1/openapi.json"

# The image's own health check, and a write through the read-only
# container as UID 65532.
if compose exec -T tensile-auth /tensile-auth-server health >/dev/null; then
  pass "tensile-auth-server health"
else
  fail "tensile-auth-server health"
fi
# The key is the last line of app-key create's output.
if out=$(compose exec -T tensile-auth /tensile-auth-server app-key create smoke 2>&1) && key=$(grep -o 'tsx_[A-Za-z0-9]*' <<<"$out" | tail -n 1) && [ -n "$key" ]; then
  pass "app-key create"
  check "GET /v1/meta without an app key" 401 "" "$api/v1/meta"
  check "GET /v1/meta with the app key" 200 '"api_versions"' -H "Tensile-App-Key: $key" "$api/v1/meta"
else
  fail "app-key create: $out"
fi
uid=$(docker inspect --format '{{.Config.User}}' "$(compose ps --quiet tensile-auth)")
if [ "$uid" = "65532:65532" ]; then
  pass "runs as 65532:65532"
else
  fail "runs as $uid, want 65532:65532"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures checks failed" >&2
  exit 1
fi
echo "every check passed"
