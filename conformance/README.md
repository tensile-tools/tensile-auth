# conformance

Runs the OpenID Foundation's conformance suite against `examples/ghserver`. `run.sh` builds the server into `bin/`, starts the suite with Docker Compose, runs the test plan, and writes the logs to `results/`. Git ignores `bin/` and `results/`. The `conformance` workflow runs it on every version tag.

## Contents

| Name | What it holds |
|---|---|
| [`run.sh`](run.sh) | Builds the server and runs the test plan; needs Docker, Go, Python 3, and `SUITE_DIR` |
| [`docker-compose.yml`](docker-compose.yml) | The suite, its database, and the server under test |
| [`tensile.json`](tensile.json) | The test plan's configuration: the server's discovery URL and its test clients |
| [`expected-failures.json`](expected-failures.json) | The failures the plan expects, each with its reason |
| [`expected-skips.json`](expected-skips.json) | The tests the plan expects to skip |

## See also

- [OpenID conformance](../docs/security/oidc-conformance.md)
