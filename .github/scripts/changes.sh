#!/usr/bin/env bash
# Decides which ci.yml jobs a change needs, from the files it touches.
# Prints go=, sdk=, client=, and release= as true or false to
# $GITHUB_OUTPUT.
#
# BASE is the commit to compare with: the pull request's base, or the
# previous tip of the pushed branch. Without a usable base (a new branch,
# a force push), every job runs.
set -euo pipefail

out() {
  printf 'go=%s\nsdk=%s\nclient=%s\nrelease=%s\n' "$1" "$2" "$3" "$4" | tee -a "${GITHUB_OUTPUT:-/dev/null}"
}

if [ -z "${BASE:-}" ] || [ "$BASE" = 0000000000000000000000000000000000000000 ] ||
  ! git cat-file -e "${BASE}^{commit}" 2>/dev/null; then
  echo "No usable base commit: running every job."
  out true true true true
  exit 0
fi

go=false sdk=false client=false release=false
while IFS= read -r f; do
  [ -n "$f" ] || continue
  case "$f" in
    # CI itself: run everything.
    .github/workflows/* | .github/scripts/* | justfile) go=true sdk=true client=true release=true ;;
    # Docs that Go tests read.
    docs/errors.md | docs/security/* | skills/*) go=true ;;
    # The client's build output is embedded in the Go binary.
    client/dist/*) go=true client=true release=true ;;
    # The scripts that pack and publish the npm packages.
    scripts/npm-*) release=true ;;
    # Docs no test reads.
    *.md | LICENSE | .gitignore | .github/ISSUE_TEMPLATE/* | .github/CODEOWNERS | .github/dependabot.yml) ;;
    sdk/*) sdk=true release=true ;;
    client/*) client=true release=true ;;
    *) go=true ;;
  esac
done < <(git diff --name-only "$BASE" "${HEAD:-HEAD}")

# The SDK's contract tests run against the server built from this commit.
if [ "$go" = true ]; then sdk=true; fi
out "$go" "$sdk" "$client" "$release"
