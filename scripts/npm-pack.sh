#!/usr/bin/env bash
# Packs the npm packages at one version into a directory:
# @tensile-tools/auth-client from client/ and @tensile-tools/auth from sdk/. For each
# package it checks that package.json holds VERSION, installs from the
# lockfile, runs the tests, builds, runs npm pack, and deletes
# node_modules. It needs no npm credentials and publishes nothing.
#
# Usage: scripts/npm-pack.sh VERSION OUTDIR
#
# VERSION is the release, with or without the leading v, for example
# v0.3.0. OUTDIR receives tensile-tools-auth-client-VERSION.tgz and
# tensile-tools-auth-VERSION.tgz. Publish the client first: the SDK names it as
# a peer dependency.
#
# Publishing is a separate step that installs nothing and runs no
# package scripts, so no dependency's code runs where the npm token or
# the OIDC token is available:
#
#   npm publish OUTDIR/tensile-tools-auth-client-VERSION.tgz --access public --ignore-scripts
#   npm publish OUTDIR/tensile-tools-auth-VERSION.tgz --access public --ignore-scripts
#
# The release workflow adds --provenance. By hand, outside CI, add
# --provenance=false: both packages set provenance in publishConfig, and
# npm can make provenance only in a supported CI system. A pre-release,
# such as 0.4.0-rc.1, also needs --tag next. See docs/RELEASING.md.
#
# Needs Node 22.18 or later and about 500 MB of free disk while the
# SDK's dependencies are installed.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: scripts/npm-pack.sh VERSION OUTDIR" >&2
  exit 2
fi
version=${1#v}
mkdir -p "$2"
out=$(cd "$2" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)

for dir in client sdk; do
  cd "$root/$dir"
  have=$(node -p "require('./package.json').version")
  if [ "$have" != "$version" ]; then
    echo "npm-pack: $dir/package.json has version $have, not $version" >&2
    exit 1
  fi
  npm ci --no-audit --no-fund --ignore-scripts
  npm test
  npm run build
  npm pack --ignore-scripts --pack-destination "$out"
  rm -rf node_modules
done
ls -l "$out"
