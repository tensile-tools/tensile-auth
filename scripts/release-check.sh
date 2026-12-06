#!/usr/bin/env bash
# Checks a release on your machine before you tag it, and stops at the
# first problem. Run it on an up-to-date main at the commit you will tag:
#
#   just release-check v0.4.1
#
# In order, it checks that:
#
#  1. VERSION looks like vX.Y.Z or vX.Y.Z-PRE, and no tag VERSION exists.
#  2. The worktree is clean and HEAD is on origin/main.
#  3. Both package.json files, both lockfiles, the SDK's peer dependency
#     on the client, and sdkVersion hold the version, and CHANGELOG.md
#     has a section for it.
#  4. just ci passes: actionlint and zizmor, the format check, lint, the
#     tidy check, the race tests, and govulncheck. Then just api-check.
#  5. scripts/npm-pack.sh packs both packages, and scripts/npm-publish.sh
#     --dry-run, the script the release workflow runs, accepts them.
#  6. The server image builds for this machine's platform and passes
#     scripts/smoke-server.sh, as the release workflow's smoke job does.
#  7. Every fuzz target passes for RELEASE_CHECK_FUZZTIME (default 30s),
#     with the retry rule in scripts/fuzz-target.sh.
#  8. The OpenID conformance suite passes. With SUITE_DIR set to a
#     checkout of the suite (see docs/security/oidc-conformance.md), it
#     runs conformance/run.sh here. Without it, the suite's Docker images
#     don't run here, so the script instead requires a successful
#     conformance.yml run on this commit, and needs the gh CLI.
#
# It ends with a summary and the commands that tag the release. It
# deletes the image, the tarballs, and the temporary files it makes. It
# leaves the base images that the build and the smoke test pull, and
# Docker's build cache.
#
# Needs Go, Node 22.18 or later, npm, Docker with Compose, just, and
# about 2 GB of free disk.
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "usage: scripts/release-check.sh VERSION, for example v0.4.1" >&2
  exit 2
fi
tag=$1
version=${tag#v}
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

passed=()
step() { printf '\n==> %s\n' "$1"; }
ok() {
  passed+=("$1")
  echo "ok: $1"
}
fail() {
  printf '\nrelease-check: FAILED: %s\n' "$1" >&2
  if [ ${#passed[@]} -gt 0 ]; then
    echo "Passed before the failure:" >&2
    printf '  - %s\n' "${passed[@]}" >&2
  fi
  exit 1
}

tmp=$(mktemp -d)
image="tensile-auth-release-check:$version"
built_image=false
cleanup() {
  rm -rf "$tmp"
  if [ "$built_image" = true ]; then docker image rm "$image" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

# 1. The version.
step "version $tag"
if ! [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  fail "$tag isn't vX.Y.Z or vX.Y.Z-PRE"
fi
git fetch --quiet --tags origin main
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  fail "the tag $tag already exists; a published version can't move"
fi
ok "$tag is a new version tag"

# 2. The commit.
step "commit"
if [ -n "$(git status --porcelain)" ]; then
  git status --short >&2
  fail "the worktree has changes; commit or stash them"
fi
sha=$(git rev-parse HEAD)
if ! git merge-base --is-ancestor "$sha" origin/main; then
  fail "HEAD ($sha) isn't on origin/main; run git switch main && git pull --ff-only"
fi
if [ "$sha" != "$(git rev-parse origin/main)" ]; then
  echo "note: HEAD is on origin/main but isn't its tip"
fi
ok "the worktree is clean and HEAD $(git rev-parse --short HEAD) is on origin/main"

# 3. The version in every file that holds it.
step "version consistency"
# shellcheck disable=SC2016 # JavaScript template literals, not shell.
problems=$(VERSION="$version" node -e '
  const fs = require("fs")
  const v = process.env.VERSION
  const read = (f) => JSON.parse(fs.readFileSync(f, "utf8"))
  const out = []
  const want = (what, have, exp) => { if (have !== exp) out.push(`${what} is ${have}, not ${exp}`) }
  for (const d of ["client", "sdk"]) {
    want(`${d}/package.json version`, read(`${d}/package.json`).version, v)
    const lock = read(`${d}/package-lock.json`)
    want(`${d}/package-lock.json version`, lock.version, v)
    want(`${d}/package-lock.json packages[""].version`, lock.packages[""].version, v)
  }
  const sdk = read("sdk/package.json")
  want("sdk/package.json peerDependencies @tensile-tools/auth-client", sdk.peerDependencies["@tensile-tools/auth-client"], `^${v}`)
  const lock = read("sdk/package-lock.json")
  want("sdk/package-lock.json peerDependencies @tensile-tools/auth-client", lock.packages[""].peerDependencies["@tensile-tools/auth-client"], `^${v}`)
  want("sdk/package-lock.json packages[\"../client\"].version", lock.packages["../client"].version, v)
  const m = fs.readFileSync("sdk/src/core.ts", "utf8").match(/export const sdkVersion = .([^"\x27]+)./)
  want("sdkVersion in sdk/src/core.ts", m && m[1], v)
  console.log(out.join("\n"))
')
if [ -n "$problems" ]; then
  echo "$problems" >&2
  fail "the version differs from $version in the files above"
fi
if ! grep -qE "^## ${version//./\\.} - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md; then
  fail "CHANGELOG.md has no '## $version - YYYY-MM-DD' section"
fi
ok "both package.json files, both lockfiles, the peer dependency, sdkVersion, and CHANGELOG.md hold $version"

# 4. Everything CI's Go jobs and the workflow audit run.
step "just ci (actionlint, zizmor, format, lint, tidy, race tests, govulncheck)"
just ci || fail "just ci"
ok "just ci: actionlint, zizmor, format, lint, tidy, race tests, and govulncheck"
step "just api-check"
just api-check || fail "just api-check"
ok "just api-check"

# 5. The npm packages, packed and published with --dry-run.
step "npm pack and publish --dry-run"
scripts/npm-pack.sh "$tag" "$tmp/npm" || fail "scripts/npm-pack.sh"
scripts/npm-publish.sh "$tmp/npm" "$tag" --dry-run || fail "scripts/npm-publish.sh --dry-run"
rm -rf "$tmp/npm"
ok "scripts/npm-pack.sh and scripts/npm-publish.sh --dry-run"

# 6. The server image and its smoke test.
step "server image and smoke test"
docker info >/dev/null 2>&1 || fail "Docker isn't running; start it and run the check again"
built_image=true
docker build --quiet --build-arg "VERSION=$tag" -t "$image" . >/dev/null || fail "docker build"
SMOKE_IMAGE=$image scripts/smoke-server.sh || fail "scripts/smoke-server.sh"
docker image rm "$image" >/dev/null 2>&1 || true
built_image=false
ok "the image builds and passes scripts/smoke-server.sh"

# 7. Every fuzz target.
fuzztime=${RELEASE_CHECK_FUZZTIME:-30s}
step "every fuzz target for $fuzztime"
FUZZTIME=$fuzztime FUZZ_COUNT_FILE="$tmp/fuzz-count" scripts/fuzz.sh || fail "scripts/fuzz.sh"
read -r ran total <"$tmp/fuzz-count"
[ "$ran" -eq "$total" ] || fail "ran $ran of $total fuzz targets"
ok "all $total fuzz targets for $fuzztime each"

# 8. The OpenID conformance suite.
step "OpenID conformance suite"
if [ -n "${SUITE_DIR:-}" ]; then
  conformance/run.sh || fail "conformance/run.sh"
  ok "the OpenID conformance suite, run here with conformance/run.sh"
else
  echo "SUITE_DIR isn't set, so the conformance suite doesn't run here."
  echo "Checking for a successful conformance.yml run on $sha instead."
  command -v gh >/dev/null || fail "the gh CLI isn't installed, so the conformance run on $sha can't be checked"
  runs=$(gh run list --workflow conformance.yml --commit "$sha" --status success --json databaseId --jq length)
  if [ "$runs" -eq 0 ]; then
    fail "no successful conformance.yml run on $sha. Start one, wait for it to pass, then run the check again:
  gh workflow run conformance.yml --ref main"
  fi
  ok "the OpenID conformance suite: a successful conformance.yml run on $sha (not run here)"
fi

printf '\nrelease-check: every check passed for %s at %s\n' "$tag" "$sha"
printf '  - %s\n' "${passed[@]}"
cat <<EOF

Tag and push the release:

  git tag -a $tag -m "$tag" $sha
  git push origin $tag
EOF
