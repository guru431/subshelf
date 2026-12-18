# AGENTS.md — Subshelf

Subshelf manages VPN subscription groups, synchronizes VLESS clients with 3x-ui and checks published profiles for Happ and NekoBox.

## Entry points

- Preserve the [CLI](subs/cli.py) command `subshelf`, its `subs` alias, the `subs` package, `SUBS_*` variables and the [FastAPI dashboard](subs/web/app.py) entry point `subs.web.app:app`.
- [Sync](subs/sync.py) reconciles SQLite with 3x-ui and publishes groups. The [checks package](subs/checks/) manages the queue, client cores and worker. Use [`subs.config.from_env`](subs/config.py) for shared paths.
- [`pyproject.toml`](pyproject.toml) packages templates and static assets from `subs/web/` in the wheel. To regenerate screenshots and their manifest, follow the [gallery instructions](docs/screenshots/README.md#reproduce).

## Local development

1. From the repository root, activate a Python 3.11+ virtual environment. Recreate it after moving the checkout. Run `python -m pip install '.[test]'` and `subshelf --help`.
2. Set `SUBS_HOME` to a fresh directory with no production path overrides. See [Bash and PowerShell setup](README.md#run-the-dashboard-locally). Run `subshelf set-web-password` for `admin`, then `python -m uvicorn subs.web.app:app --host 127.0.0.1 --port 8000`.
3. Use `subshelf sync --dry-run` for an offline preview on Windows or Linux. Live sync and the worker require Linux, where saving a group can trigger sync even with the example subscription domain.

## Checks

| When | Command |
| --- | --- |
| Focused tests | `python -m pytest tests/<file>.py -q` |
| Before committing | `python -m pytest -q` (60 s budget, excludes `integration` and `manual`) |
| Build a wheel | `python -m pip wheel --no-deps . --wheel-dir dist` |
| Check both CLI names, pages and assets in a fresh install | `python tests/wheel_smoke.py` (builds a wheel and downloads dependencies) |
| Dashboard changes | `python -m pytest -q -m integration tests/test_browser_dashboard.py` |
| Full suite including Chromium and the optional panel test | `python -m pytest -q -m 'not manual' --timeout=300` |

- For browser coverage, run `python -m pip install '.[test,browser]'`, then `python -m playwright install chromium` or set `SUBS_TEST_CHROMIUM` to an existing Chromium executable.
- Keep [live panel tests](tests/test_panel_live.py) read-only and marked `integration`. The full suite skips the panel unless both `SUBS_LIVE_PANEL_URL` and `SUBS_LIVE_PANEL_TOKEN` are set.
- Use reserved domains, addresses and ASNs in fixtures. Real values are allowed only for the public-address classifier, fixed external endpoints or the configured Reality-name ASN rule (default AS13238 for `.ru`). Stub DNS and network calls in those tests.
- The fast suite and wheel smoke test must pass in [CI](.github/workflows/tests.yml) on pushes and pull requests. CI runs `python -m ruff check subs tests tools` and the browser suite. Use `git diff --check` for whitespace.

## Safety and publication

- Push, deploy, change live panels or distribute subscription links only when the user has authorized that action.
- Use verified HTTPS for panel traffic in new installations. Keep [the API guard](subs/panel.py) on client creation and deletion. Only managed `cl_g-` clients qualify. Report unknown clients without deleting them.
- Keep secrets in operator-managed configuration. Exclude credentials, tokens, databases and real inventories from Git. Subscription URLs and QR codes grant access. Keep them out of logs, screenshots and reports.
- Serve only the generated `pub/` directory over HTTPS at `SUBS_PUBLIC_BASE`. Keep the dashboard private. Store both SQLite databases, exports and `web-auth` in private storage (default `$SUBS_HOME/data/`).
- Before changing [subscription generation](subs/publish.py), check the [publication rules](docs/deployment.md#publication-results). Preserve [ownership checks](subs/ownership.py), backups and [rollback](subs/file_batch.py).
- For `subshelf sync`, see [service setup](docs/deployment.md#set-up-the-service) and [example inventories and units](examples/). For `subshelf check worker`, check [worker prerequisites](docs/deployment.md#run-checks). Before upgrades, read [backup and restore](docs/deployment.md#preserve-an-existing-installation).
