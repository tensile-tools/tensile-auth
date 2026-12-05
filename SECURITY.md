# Security policy

This library handles credentials, so security reports come before every other kind of work.

## Report a vulnerability

Don't open an issue or a pull request. Report it privately through GitHub's private vulnerability reporting: [open a report](https://github.com/tensile-tools/tensile-auth/security/advisories/new), or open the repository's **Security** tab and choose **Report a vulnerability**. Include steps to reproduce and the affected version or commit.

You get an acknowledgement within 72 hours, and a fix or a plan within 14 days. This project follows coordinated disclosure: the advisory is published when the fix is released, or after 90 days, whichever comes first. Each fix ships in its own release, with a `fix:` changelog entry under **Security** that describes the vulnerability. Credit goes to the reporter unless they ask otherwise.

## Supported versions

Before v1.0, only the latest release gets fixes.

## What this project commits to

- Every change runs the full test suite with the race detector, `golangci-lint`, `govulncheck`, and a zizmor audit of the workflows. The fuzz targets run weekly and on every release tag, and the OpenID conformance suite runs on every release tag.
- Secrets are compared in constant time and stored only as hashes.
- Error messages never reveal whether an account exists.
- Dependencies and workflow actions are pinned, actions by commit SHA, and Dependabot updates them weekly.
- Release images are signed, with an SBOM and build provenance attached.
