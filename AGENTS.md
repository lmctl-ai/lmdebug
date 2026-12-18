# AGENTS.md

Public repo for lmdebug: Linux network, system, process, packet-capture and detection introspection executable scripted from lmscript. This repo holds README, docs, MIT examples and the integration harness; implementation source is private (`lmworkforce/lmdebug`).

## Relationships

```repo-map
repo: lmctl-ai/lmdebug
docs_for: lmworkforce/lmdebug
```

## Start here

- Read `durable-memory/index.md` first (std REST/CLI interface notes).
- Examples in `examples/` (see `examples/README.md`), harness in `integration/` and `scripts/`, docs in `docs/`, `INTEGRATION.md`.

## Build and test

- `./test.sh` runs the offline integration-runner contract tests (Python 3); if `lmscript` is installed it also compiles the examples.
- Real released-host tests are separate (`scripts/integration-run.py`, workflow `integration.yml`).

## Rules for agents

- Examples must stay offline-safe and degrade gracefully without `CAP_NET_RAW` or `CAP_NET_ADMIN`.
- Do not add implementation source here; licensing split is in `LICENSE` and `LICENSE-examples`.
- Do not touch `.github/workflows` unless asked. Never commit secrets.
- Documentation: Markdown, no emoji, no transcripts.
