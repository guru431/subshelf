# CLAUDE.md — Subshelf

Subshelf manages VPN subscription groups, synchronizes managed 3x-ui clients and checks the resulting subscriptions. The previous source history and any site-specific deployment instructions remain with the parent infrastructure project. The standalone Git history starts at the extraction.

- `python -m pip install '.[test]'` installs dependencies and entry points.
- `python -m pytest tests/<file>.py -q` runs targeted tests. `python -m pytest -q` runs the fast suite.
- `python -m pytest -q -m 'not manual' --timeout=300` includes the local Chromium suite and the optional read-only panel test.
- `subshelf --help` lists CLI commands. `subs` is a compatibility alias. Keep the `subs` Python package and `SUBS_*` environment variables stable for existing installations.
- The app and CLI share the paths from `subs.config.from_env`. SQLite, exports and the dashboard password file belong in the service's private data directory. The web server serves only the generated subscription directory.
- The app only creates and deletes managed 3x-ui clients. Keep this check at the API boundary and keep backup and rollback behavior for published subscriptions.
- Use reserved domains, addresses and ASNs in fixtures. Encrypt panel traffic with verified HTTPS in new installations.
- Fixtures may use a real value when testing the public-address classifier, a fixed external endpoint, or the configured Reality-name ASN rule. Stub DNS and network calls in these tests.
- Run `python tests/wheel_smoke.py` for the isolated wheel smoke test (requires package downloads).
- Run the local Chromium suite with `python -m pytest -q -m integration tests/test_browser_dashboard.py` after installing the `browser` extra and running `python -m playwright install chromium`. Set `SUBS_TEST_CHROMIUM` to use an existing Chromium executable.
- Suggested deployment configuration lives in [docs/deployment.md](docs/deployment.md). Keep secrets in operator-managed configuration.
