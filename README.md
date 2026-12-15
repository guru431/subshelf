# Subshelf

Subshelf is a self-hosted subscription manager for VPN setups using 3x-ui. Share one URL per group, choose its servers and transports, and update client profiles as the panels change. The web dashboard is currently in Russian.

- Synchronize managed VLESS clients and revoke access by group.
- Serve subscriptions for Happ and other Base64 clients, with a NekoBox variant selected by User-Agent.
- Import external subscriptions into separate groups. Subshelf imports supported node links and discards provider routing directives.
- Preserve a complete previous publication during qualifying temporary failures and export active URLs and QR codes. The [publication rules](docs/deployment.md#publication-results) describe when old files are removed.
- Check subscriptions from direct, SOCKS or source-bound connections using Xray and sing-box.

## Quick start

Use Python 3.11 or newer. The dashboard and tests also run on Windows. On Windows the dashboard can save settings and preview synchronization from local data. Run synchronization and the check worker on Linux. The application reads settings from its environment.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install .

export SUBS_HOME="$PWD/.tmp/local"
subshelf set-web-password
python -m uvicorn subs.web.app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` and sign in as `admin`. For a 3x-ui panel you administer, add its URL, API token and public connection domain. Create a group in **Подписки** and select its servers and transports. The [deployment guide](docs/deployment.md) describes the required public endpoints, HTTPS subscription serving and periodic sync.

## CLI and tests

```bash
subshelf --help
subshelf check --help
python -m pip install '.[test]'
python -m pytest -q
```

`subs` is also available for existing deployments. The fast suite uses local fixtures and loopback sockets. The optional 3x-ui integration test makes a read-only API call using `SUBS_LIVE_PANEL_URL` and `SUBS_LIVE_PANEL_TOKEN` from the environment.
Use `SUBS_LIVE_PANEL_TRANSPORTS` to require an exact comma-separated transport profile on a specific installation.
