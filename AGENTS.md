# AGENTS.md — Subshelf

See [CLAUDE.md](CLAUDE.md) for project commands and maintenance rules.

## Entry points

- `subs/cli.py` implements `subshelf` and the existing `subs` alias.
- `subs/web/app.py` is the FastAPI dashboard. It serves templates and static resources packaged with the wheel.
- `subs/sync.py` reconciles the SQLite registry with 3x-ui and publishes group subscriptions.
- `subs/checks/` manages the check queue, client cores and worker.
- `examples/` contains sample inventories and deployment configurations.

## Changes

- Install test dependencies with `python -m pip install '.[test]'`.
- Run `python -m pytest -q` before committing changes.
- Use `python -m pytest tests/<file>.py -q` for a focused check.
- Keep live panel tests under the `integration` marker.
- Keep subscription tokens, databases, deployment inventories, and credentials out of Git.
- See [docs/deployment.md](docs/deployment.md) for paths and configuration shared by the CLI and dashboard.
