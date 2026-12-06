#!/usr/bin/env bash
# Fuzzes one target for FUZZTIME.
#
# Usage: scripts/fuzz-target.sh PACKAGE TARGET FUZZTIME
#
# Go's fuzz coordinator can fail a target with "context deadline
# exceeded" at the end of its fuzz time without finding an input. When a
# run fails that way and writes no "Failing input written to" line, the
# script runs the target once more. Every other failure is real, and so
# is a second failure of any kind. A target that doesn't exist fails,
# because go test only warns that it found nothing to fuzz.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: scripts/fuzz-target.sh PACKAGE TARGET FUZZTIME" >&2
  exit 2
fi
pkg=$1 target=$2 fuzztime=$3
log=$(mktemp)
trap 'rm -f "$log"' EXIT

for attempt in 1 2; do
  echo "fuzz $pkg $target (attempt $attempt)"
  status=0
  go test -run='^$' -fuzz="^${target}\$" -fuzztime="$fuzztime" "$pkg" 2>&1 | tee "$log" || status=$?
  if grep -q 'no fuzz tests to fuzz' "$log"; then
    echo "fuzz-target: $pkg has no fuzz target $target" >&2
    exit 1
  fi
  if [ "$status" -eq 0 ]; then exit 0; fi
  if [ "$attempt" -eq 1 ] && grep -q 'context deadline exceeded' "$log" &&
    ! grep -q 'Failing input written to' "$log"; then
    echo "fuzz-target: $target hit the fuzz coordinator's deadline without a failing input; running it once more" >&2
    continue
  fi
  exit "$status"
done
