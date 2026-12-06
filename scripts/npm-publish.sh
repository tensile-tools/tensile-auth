#!/usr/bin/env bash
# Publishes the tarballs that scripts/npm-pack.sh wrote to DIR:
# @tensile-tools/auth-client first, because @tensile-tools/auth names it
# as a peer dependency, then @tensile-tools/auth. It installs nothing and
# runs no package scripts, so no dependency's code runs next to the npm
# token or the OIDC token.
#
# Usage: scripts/npm-publish.sh DIR VERSION [--dry-run]
#
# VERSION is the release, with or without the leading v, for example
# v0.4.1. A pre-release, such as 0.4.1-rc.1, gets the npm dist-tag next;
# every other version gets latest. A version that is already on npm is
# skipped, so a re-run after a partial publish finishes the job.
#
# Each package is published with --provenance, which npm can make only
# in a supported CI system with an OIDC token. With --dry-run, the script
# publishes nothing and sets --provenance=false, so it runs anywhere and
# needs no credentials; ci.yml runs it this way on every change to the
# packages. To publish by hand outside CI, set NPM_PROVENANCE=false.
set -euo pipefail

usage() {
  echo "usage: scripts/npm-publish.sh DIR VERSION [--dry-run]" >&2
  exit 2
}

if [ $# -lt 2 ] || [ $# -gt 3 ]; then usage; fi
dir=${1%/}
version=${2#v}
dry_run=false
if [ $# -eq 3 ]; then
  [ "$3" = --dry-run ] || usage
  dry_run=true
fi

# npm reads a path such as npm/x.tgz as the GitHub repository npm/x.tgz.
# A path that starts with ./ or / is always a file.
case $dir in /* | ./* | ../*) ;; *) dir=./$dir ;; esac

dist_tag=latest
case $version in *-*) dist_tag=next ;; esac

flags=(--access public --ignore-scripts --tag "$dist_tag")
if [ "$dry_run" = true ]; then
  flags+=(--dry-run --provenance=false)
else
  flags+=("--provenance=${NPM_PROVENANCE:-true}")
fi

for name in auth-client auth; do
  tarball="$dir/tensile-tools-$name-$version.tgz"
  if [ ! -s "$tarball" ]; then
    echo "npm-publish: $tarball is missing or empty" >&2
    exit 1
  fi
  if npm view "@tensile-tools/$name@$version" version >/dev/null 2>&1; then
    echo "npm-publish: @tensile-tools/$name@$version is already on npm; skipping it"
    continue
  fi
  echo "npm-publish: @tensile-tools/$name@$version with dist-tag $dist_tag"
  npm publish "$tarball" "${flags[@]}"
done
