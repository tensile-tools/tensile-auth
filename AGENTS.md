# Guide for AI coding agents

Read this file before you change anything in this repository. People contributing by hand follow the same rules; see also [`CONTRIBUTING.md`](CONTRIBUTING.md).

## This repository

- tensile-auth is an authentication library for humans and the agents acting for them. The design and the security invariants are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
- **Reuse good libraries.** Add a dependency only when it beats what you could write in 5 to 10 minutes, is maintained, has a compatible licence, and has a security track record. Never write cryptography by hand.
- **Keep the root package dependency-free.** Dependencies belong in subpackages, such as `pgstore`.
- **Every security rule is a test.** When you add or change a rule, add or update the named test and the invariants table in `docs/ARCHITECTURE.md`.
- **Every `Store` passes `storetest.Run`.** Add a case to `storetest` before you rely on new store behaviour.
- **Run `just ci` before you push.** It runs the workflow audit (actionlint and zizmor), the format check, lint, the tidy check, tests with the race detector, and `govulncheck`. Run `just fuzz-changed` when you change parsing, tokens, or session logic; it fuzzes only the targets your changes can affect.

## Writing style

All prose follows the [Google developer documentation style guide](https://developers.google.com/style): docs, code comments, commit messages, PR descriptions, error messages, and UI text. The rules used most:

- **Voice and tense.** Use the active voice and the present tense: "The function returns an error", not "An error will be returned".
- **Second person.** Address the reader as "you". Don't use "we" in reference docs.
- **Plain words.** Don't use "simply", "just", "easy", "obviously", or "please". Use "for example", not "e.g.", and "that is", not "i.e.".
- **Headings and labels.** Use sentence case: "Run the tests", not "Run The Tests".
- **Serial comma.** Write "sessions, agents, and tokens".
- **Code.** Put code, commands, flags, file names, and identifiers in `code font`.
- **Lists.** Use numbered lists for steps and bulleted lists for everything else. Make list items parallel.
- **Conditions first.** Put the condition before the instruction: "To run the fuzzers, run `just fuzz`."
- **Be precise.** State numbers, units, and limits. Don't use vague words like "fast", "soon", or "various".
- **Timeless text.** Don't write "new", "now", "currently", or "milestone 1". History is read years later.

## Commits and pull requests

1. **Branch for every change.** Name branches `type/short-topic`, for example `feat/sqlite-store` or `ci/vuln-latest-go`.
2. **Keep each commit to one logical step** that builds and passes `just ci`.
3. **Use Conventional Commits.** Subjects look like `feat(scope): add X`, `fix: …`, `docs: …`, `ci: …`, or `chore: …`. Write the subject in the imperative mood, in 72 characters or fewer. Wrap the body at 72 columns and explain what changed and why.
4. **Title a pull request as a Conventional Commit subject.** The body has a summary (what and why) and a testing section (what was run).
5. **Keep security fixes separate.** Report a vulnerability as [`SECURITY.md`](SECURITY.md) describes, not in a public issue or pull request.
6. **Credit an AI agent that wrote the change** with a `Co-Authored-By` trailer in the commit message.
