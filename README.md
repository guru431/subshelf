# Subshelf

Subshelf is a self-hosted subscription manager for VPN setups using 3x-ui. Share one URL per group, choose its servers and transports, and update client profiles as the panels change. The web dashboard is currently in Russian.

- Synchronize managed VLESS clients and revoke access by group.
- View [online clients and traffic](docs/deployment.md#clients-and-traffic) by subscription, server and transport, with daily totals for up to 30 days.
- Serve subscriptions for Happ and other Base64 clients, with a NekoBox variant selected by User-Agent.
- Import external subscriptions into separate groups. Subshelf imports supported node links and discards provider routing directives.
- Preserve a complete previous publication during qualifying temporary failures and export active URLs and QR codes. The [publication rules](docs/deployment.md#publication-results) describe when old files are removed.
- Check subscriptions from direct, SOCKS, HTTP(S) CONNECT or source-bound connections using Xray and sing-box.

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

Open `http://127.0.0.1:8000` and sign in as `admin`. This setup is for local preview. The example subscription origin disables sharing, QR downloads, URL exports and worker startup.

1. Add a panel you administer under **Серверы**. Provide its API token and public connection domain. Check the saved settings and review which inbounds can produce links.
2. Create a group from that server. Choose common transports or individual server and transport pairs. Review the projected publication count.
3. Set `SUBS_PUBLIC_BASE` to your own HTTPS subscription origin in the service environment. Apply it to the dashboard, synchronization and worker processes.
4. On Linux, run `subshelf sync`. Open **Поделиться** and check both client variants before distributing the URL.
5. Open **Трафик** to see client status and byte counters. **Опросить панели** and `subshelf traffic` refresh managed clients independently of publication.

The [deployment guide](docs/deployment.md) describes the required public endpoints, HTTPS subscription serving and periodic sync.

## CLI and tests

```bash
subshelf --help
subshelf check --help
python -m pip install '.[test]'
python -m pytest -q
```

`subs` is also available for existing deployments. The fast suite uses local fixtures and loopback sockets. The optional 3x-ui integration test reads inbounds and online clients using `SUBS_LIVE_PANEL_URL` and `SUBS_LIVE_PANEL_TOKEN` from the environment.
Use `SUBS_LIVE_PANEL_TRANSPORTS` to require an exact comma-separated transport profile on a specific installation.
