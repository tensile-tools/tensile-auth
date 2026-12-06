#!/usr/bin/env bash
# Runs every fuzz target for FUZZTIME each, or one shard of them.
#
# Usage: scripts/fuzz.sh [SHARD COUNT]
#
# With no arguments it runs every target. With SHARD and COUNT it runs
# shard SHARD of COUNT, counting from 0. A package's targets always run
# in the same shard. The script gives packages to shards by target
# count, largest first, each to the shard with the fewest targets so
# far, so every shard computes the same split and together they run
# every target once.
#
# It finds the targets by reading the test files that go list reports,
# then checks them against go test -list for the shard's packages. Each
# target runs through scripts/fuzz-target.sh. At the end it prints
# "ran N of TOTAL fuzz targets" and, when FUZZ_COUNT_FILE is set, writes
# "N TOTAL" to that file, so a workflow can check that the shards ran
# every target.
set -euo pipefail

if [ $# -eq 0 ]; then
  shard=0 count=1
elif [ $# -eq 2 ]; then
  shard=$1 count=$2
else
  echo "usage: scripts/fuzz.sh [SHARD COUNT]" >&2
  exit 2
fi
if ! [[ $shard =~ ^[0-9]+$ && $count =~ ^[1-9][0-9]*$ ]] || [ "$shard" -ge "$count" ]; then
  echo "fuzz: SHARD must be an integer from 0 to COUNT-1" >&2
  exit 2
fi
fuzztime=${FUZZTIME:-10s}
here=$(cd "$(dirname "$0")" && pwd)

# "PACKAGE TARGET" for every target, sorted.
targets=$(
  go list -f '{{.ImportPath}}{{range .TestGoFiles}} {{$.Dir}}/{{.}}{{end}}{{range .XTestGoFiles}} {{$.Dir}}/{{.}}{{end}}' ./... |
    while read -r pkg files; do
      [ -n "$files" ] || continue
      # shellcheck disable=SC2086
      sed -nE 's/^func (Fuzz[A-Za-z0-9_]*)\(.*/\1/p' $files | sed "s#^#$pkg #"
    done | sort -u
)
total=$(grep -c . <<<"$targets" || true)
if [ "$total" -eq 0 ]; then
  echo "fuzz: found no fuzz targets" >&2
  exit 1
fi

# Give each package to the shard with the fewest targets so far, the
# largest packages first; ties go to the lowest shard.
mine=$(
  cut -d' ' -f1 <<<"$targets" | uniq -c | sort -k1,1nr -k2,2 |
    awk -v n="$count" -v me="$shard" '
      { best = 0; for (i = 1; i < n; i++) if (load[i] < load[best]) best = i
        load[best] += $1; if (best == me) print $2 }'
)

ran=0
for pkg in $mine; do
  want=$(awk -v p="$pkg" '$1 == p { print $2 }' <<<"$targets")
  have=$(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' | sort)
  if [ "$want" != "$have" ]; then
    echo "fuzz: the targets in $pkg's test files differ from go test -list:" >&2
    diff <(echo "$want") <(echo "$have") >&2 || true
    exit 1
  fi
  for target in $want; do
    "$here/fuzz-target.sh" "$pkg" "$target" "$fuzztime"
    ran=$((ran + 1))
  done
done

echo "ran $ran of $total fuzz targets (shard $shard of $count)"
if [ -n "${FUZZ_COUNT_FILE:-}" ]; then echo "$ran $total" >"$FUZZ_COUNT_FILE"; fi
