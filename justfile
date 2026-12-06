# Run `just` to list recipes. `just ci` runs everything CI runs.

set shell := ["bash", "-euo", "pipefail", "-c"]

zizmor_version := "1.16.0"

tools := "go tool -modfile=tools/go.mod"
fuzztime := env("FUZZTIME", "10s")

# List recipes
default:
    @just --list

# Format all Go code (gofumpt + goimports via golangci-lint)
fmt:
    golangci-lint fmt

# Fail if any file is not formatted
fmt-check:
    golangci-lint fmt --diff

# Run all linters
lint:
    golangci-lint run

# Run tests with the race detector and shuffled order
test:
    go test -race -shuffle=on -count=1 ./...

# Write a coverage profile and print the total
cover:
    go test -race -count=1 -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
    go tool cover -func=coverage.out | tail -1

# Run every fuzz target for FUZZTIME (default 10s)
fuzz:
    FUZZTIME={{fuzztime}} scripts/fuzz.sh

# Run shard SHARD of COUNT of the fuzz targets, counting from 0, for FUZZTIME each
fuzz-shard shard count:
    FUZZTIME={{fuzztime}} scripts/fuzz.sh {{shard}} {{count}}

# A target runs when its package, or any package it imports from this
# module, has a changed file. A change to go.mod or go.sum runs every
# target.
#
# Run the fuzz targets that changes since BASE can affect, for FUZZTIME each
fuzz-changed base="origin/main":
    #!/usr/bin/env bash
    set -euo pipefail
    module=$(go list -m)
    changed=$(git diff --name-only "{{base}}"...HEAD)
    if [ -z "$changed" ]; then echo "no changes since {{base}}"; exit 0; fi
    all=false
    if grep -qxE 'go\.(mod|sum)' <<<"$changed"; then all=true; fi
    # Changed packages, as import paths. A file under testdata/ belongs
    # to the package above it.
    pkgs=$({ grep -E '\.go$|(^|/)testdata/' <<<"$changed" || true; } | sed -E 's#(^|/)testdata/.*##; s#/[^/]*\.go$##; s#^[^/]*\.go$##' | sort -u |
      while read -r dir; do
        if [ -z "$dir" ]; then echo "$module"; elif [ -d "$dir" ]; then echo "$module/$dir"; fi
      done)
    if [ "$all" != true ] && [ -z "$pkgs" ]; then echo "no Go changes since {{base}}"; exit 0; fi
    ran=0
    for pkg in $(go list ./...); do
      targets=$(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true)
      [ -n "$targets" ] || continue
      if [ "$all" != true ] && ! go list -deps "$pkg" | grep -qxF -f <(printf '%s\n' $pkgs); then continue; fi
      for target in $targets; do
        scripts/fuzz-target.sh "$pkg" "$target" {{fuzztime}}
        ran=$((ran + 1))
      done
    done
    echo "ran $ran fuzz targets"

# Run the Postgres store tests against a throwaway Postgres 18 container
test-pg:
    #!/usr/bin/env bash
    set -euo pipefail
    name=tensile-auth-pg
    if ! docker ps --format '{{{{.Names}}' | grep -qx "$name"; then
      docker run --rm -d --name "$name" -p 55432:5432 \
        -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=auth postgres:18-alpine >/dev/null
    fi
    for _ in $(seq 1 30); do
      docker exec "$name" pg_isready -U postgres -q && break
      sleep 1
    done
    TENSILE_AUTH_PG_URL="postgres://postgres:postgres@localhost:55432/auth?sslmode=disable" \
      go test -race -shuffle=on -count=1 ./pgstore/... ./server/...

# Stop the container that test-pg started
test-pg-down:
    docker stop tensile-auth-pg

# Run the Redis limiter and replay cache tests against a throwaway Valkey 8 container (needs Docker)
test-redis:
    #!/usr/bin/env bash
    set -euo pipefail
    name=tensile-auth-valkey
    if ! docker ps --format '{{{{.Names}}' | grep -qx "$name"; then
      docker run --rm -d --name "$name" -p 56379:6379 valkey/valkey:8-alpine >/dev/null
    fi
    for _ in $(seq 1 30); do
      docker exec "$name" valkey-cli ping 2>/dev/null | grep -q PONG && break
      sleep 1
    done
    TENSILE_AUTH_REDIS_URL=redis://localhost:56379/0 go test -race -count=1 ./ratelimit/redislimit/ ./dpop/redisreplay/

# Stop the container that test-redis started
test-redis-down:
    docker stop tensile-auth-valkey

# Run the real gh CLI against examples/ghserver on port 443 (Linux; needs gh)
test-gh:
    TENSILE_AUTH_GH_E2E=1 go test -count=1 -v -run TestRealGH ./examples/ghserver/

# Check dependencies for known vulnerabilities
vuln:
    {{tools}} govulncheck ./...

# Fail if go.mod or go.sum are untidy
tidy-check:
    go mod tidy -diff
    cd tools && go mod tidy -diff

# Everything CI runs, in order
ci: actions-check fmt-check lint tidy-check test vuln

# Point git at the repo's hooks (pre-commit runs fmt-check and lint)
hooks:
    git config core.hooksPath .githooks

# Needs Docker and about 2 GB of free disk. Set SUITE_DIR to run the
# OpenID conformance suite here; otherwise it requires a successful
# conformance.yml run on the commit. See docs/RELEASING.md.
#
# Check a release before you tag it, for example `just release-check v0.4.1`
release-check version:
    scripts/release-check.sh {{version}}

# Check API compatibility against the latest release tag. Before the first
# tag there's nothing to compare, so it only reports that.
api-check:
    #!/usr/bin/env bash
    set -euo pipefail
    base=$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || true)
    if [[ -z "$base" ]]; then
      echo "api-check: no release tag yet, nothing to compare"
      exit 0
    fi
    # gorelease can't compare with a tag whose go.mod declares another
    # module path, such as one from before the move to tensile.tools/auth.
    if ! git show "$base:go.mod" | grep -qx 'module tensile.tools/auth'; then
      echo "api-check: $base isn't a version of tensile.tools/auth, nothing to compare"
      exit 0
    fi
    {{tools}} gorelease -base="$base"

# Type-check, test, and rebuild the browser client, and fail if the
# committed build in client/dist is stale (needs Node 22.18 or later)
client:
    cd client && npm ci --no-audit --no-fund --ignore-scripts && npm run check && npm test && npm run build
    git diff --exit-code -- client/dist || (echo "client/dist is stale: commit the rebuilt files" && exit 1)

# Type-check, test, and build the TypeScript SDK in sdk/ (needs Node
# 22.18 or later), and fail if src/gen/api.ts is stale: it is generated
# from server/openapi.json with `npm run gen`.
sdk:
    cd sdk && npm ci --no-audit --no-fund --ignore-scripts && npm run gen && npm run check && npm test && npm run build
    git diff --exit-code -- sdk/src/gen || (echo "sdk/src/gen is stale: commit the regenerated files" && exit 1)

# Build sdk/examples/next and run its Playwright tests against the mock
# server. Needs `just sdk` first, and Chromium for Playwright installed.
sdk-example:
    cd sdk/examples/next && PATH="$PWD/../../node_modules/.bin:$PATH" playwright test

# Check the SDK against the real server: build tensile-auth-server once,
# then run sdk/e2e, which starts it with SQLite and calls /v1/check and
# the proxy with a real app key. Needs `just sdk` first. It refuses to
# build with less than 1,500 MB of free disk or 20% of free memory.
sdk-e2e:
    #!/usr/bin/env bash
    set -euo pipefail
    free_mb=$(df -Pm . | awk 'NR == 2 { print $4 }')
    if [ "$free_mb" -lt 1500 ]; then
      echo "sdk-e2e: ${free_mb} MB of disk is free; free at least 1,500 MB before building the server" >&2
      exit 1
    fi
    if command -v memory_pressure >/dev/null; then
      free_mem=$(memory_pressure | awk -F': ' '/free percentage/ { print $2 + 0 }')
    else
      free_mem=$(awk '/MemTotal/ { t = $2 } /MemAvailable/ { a = $2 } END { print int(a * 100 / t) }' /proc/meminfo)
    fi
    if [ "$free_mem" -lt 20 ]; then
      echo "sdk-e2e: ${free_mem}% of memory is free; wait until at least 20% is free" >&2
      exit 1
    fi
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    go build -o "$dir/tensile-auth-server" ./cmd/tensile-auth-server
    cd sdk && TENSILE_AUTH_SERVER_BIN="$dir/tensile-auth-server" npm run e2e

# Needs Docker and port 8080 free. Set SMOKE_IMAGE to test a built image
# instead of building one.
#
# Smoke-test the server image with examples/server: health, sign-in, and an app key
smoke-server:
    scripts/smoke-server.sh

# Run the agent benchmark (needs the claude CLI; spends API credit)
bench-agents models="sonnet" trials="1":
    go run ./bench/agentbench -models {{models}} -trials {{trials}} -out bench/agentbench/results/latest.jsonl

# Check the GitHub Actions workflows: actionlint, when it's installed, and
# zizmor, which finds security problems such as unpinned actions,
# template injection, and pull_request_target misuse. zizmor runs
# through uvx, or pipx when uv isn't installed.
actions-check:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v actionlint >/dev/null; then actionlint; else echo "actionlint isn't installed; skipped it"; fi
    if command -v uvx >/dev/null; then uvx zizmor@{{zizmor_version}} --offline .github/workflows
    else pipx run zizmor=={{zizmor_version}} --offline .github/workflows; fi
