# agentbench

Measures how fast coding agents add passkey sign-in to a Go app with this library, and whether what they build works. The goal is a working sign-in within one minute of the agent starting.

For each model and trial, `agentbench` creates a fresh Go app that says hello, gives a coding agent one baseline prompt through the `claude` CLI, and times the run. Then it builds the agent's app, starts it, and checks it like a browser: the client loads, a new account signs up with a virtual passkey, the session works, and sign-out ends it.

## Run it

To check the checker without running an agent, run:

```sh
go run ./bench/agentbench -reference -conditions docs
```

To compare models, run:

```sh
go run ./bench/agentbench -models haiku,sonnet,opus,fable -conditions docs,skill -trials 3 -out results.jsonl
```

Each agent run is capped by `-budget` dollars (default 2) and `-timeout` (default 10 minutes). Isolation:

- The agent works in a temporary app whose `replace` directive points at a temporary copy of the committed library (`git archive HEAD`), never at the checkout.
- It runs in the `dontAsk` permission mode, so anything outside its list is refused without a prompt to you. It may read and edit files and run only exact commands: `go build`, `go build .`, `go build ./...`, `go vet .`, `go vet ./...`, `go mod tidy`, `gofmt -l .`, and `gofmt -w .`. Flags such as `-toolexec` and `-vettool`, and `go run`, `go test`, and `go generate`, are out of reach, so neither its code nor another program runs during the session.
- The app it builds starts with only `ADDR`, `ORIGIN`, `PORT`, `HOME`, and `PATH` in its environment, so it can't read API keys or tokens from yours.
- The app still runs as your user with network access. For untrusted models or prompts, run the benchmark in a container or a separate user.

## Results

- [17 November 2026](results/2026-11-17.md): 24 of 24 runs work over three trials; Haiku and Sonnet medians are 35 to 54 seconds.
- [16 November 2026](results/2026-11-16.md): 8 of 8 runs work; Sonnet and Fable are under one minute.
