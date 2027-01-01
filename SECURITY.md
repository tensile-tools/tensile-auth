# Security policy

tensile-auth is archived. v0.5.2 is the last release, and no version gets security fixes.

## If you find a vulnerability

Nobody reads or answers reports for this repository. If you run tensile-auth, fix the problem in your own fork, or move to a maintained product: [the leaving guide](docs/export.md) exports your users.

## What the releases went through

- Every change ran the full test suite with the race detector, `golangci-lint`, `govulncheck`, and a zizmor audit of the workflows. The fuzz targets ran weekly and on every release tag, and the OpenID conformance suite ran on every release tag.
- Secrets are compared in constant time and stored only as hashes.
- Error messages never reveal whether an account exists.
- Dependencies and workflow actions are pinned, actions by commit SHA.
- Release images are signed, with an SBOM and build provenance attached.
