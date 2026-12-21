<p align="center">
  <img src="subs/web/static/icon.svg" alt="Subshelf" width="88" height="88">
</p>

<h1 align="center">Subshelf</h1>

<p align="center">
  <strong>Self-hosted VPN subscription management for 3x-ui.</strong><br>
  Share one URL per group, update VLESS profiles across servers and check what Happ and NekoBox receive.
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> · <a href="README.ru.md">Русский</a><br>
  <a href="#features">Features</a> · <a href="#screenshots">Screenshots</a> ·
  <a href="#getting-started">Getting started</a> · <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <img alt="3x-ui 3.6.x" src="https://img.shields.io/badge/3x--ui-3.6.x-3155ff">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776ab">
  <img alt="FastAPI" src="https://img.shields.io/badge/web-FastAPI-009688">
  <img alt="SQLite" src="https://img.shields.io/badge/DB-SQLite-455574">
</p>

[![Subshelf dashboard with six subscriptions, publication status, online counts and traffic](docs/screenshots/subscriptions.png)](docs/screenshots/subscriptions.png)

In the dashboard above, **Семья** (Family) and **Команда** (Team) both use the Warsaw server. Replace Vienna with Helsinki for Team and synchronize. The next time team members refresh their subscriptions, they see the new server at the same URL. Family keeps its original list.

Subshelf combines servers from multiple 3x-ui panels in one subscription. The dashboard shows which profiles are ready to share, how much traffic each group uses and which connections work on each network. The CLI uses the same registry, so you can schedule synchronization, polling and checks with cron.

> The dashboard is in Russian. This guide pairs the on-screen labels with their English meanings. All screenshots use the dark theme and fictional data.

## Features

### Groups and access

- Choose servers and publish a common set of transports or pick them per server. Options include TCP, XHTTP and gRPC with TLS or Reality, plus WebSocket with TLS or a fallback setup.
- Preview how many links the saved panel snapshots can produce. In the [Team editor](docs/screenshots/group.png), three servers and four transports give 12 links. Six use transports supported by the current NekoBox profile.
- Synchronize managed VLESS clients on recognized inbounds. Changing the published transport list keeps the other clients in place. Removing a server from a group queues removal of that group's clients there.
- Pause publication, rotate a group's URL or delete the group. For managed groups, rotation also replaces the client UUID. Track pending removals and replacement links under **Отзыв доступа** (Access revocation).

### Publication and external subscriptions

- Serve Base64 subscriptions to Happ and compatible apps. The supplied Apache configuration selects the NekoBox variant by User-Agent at the same URL.
- Verify both HTTP responses against the published files and profile headers. Share a link, download a QR code or export a batch of verified profiles.
- During a temporary failure, Subshelf can keep a previous complete publication if it still matches the group. The [publication rules](docs/deployment.md#publication-results) explain when a partial build replaces it and when files are withdrawn.
- Import an external HTTPS subscription into a separate group. Subshelf keeps supported node links and discards provider routing directives. Compare the last 20 imports, review rejected entries and see when the node count drops by more than half.

### Traffic and connection checks

- Open **Трафик** (Traffic) to see online clients, uploads and downloads by subscription, server and transport for today, 7 days or 30 days. An online client is a 3x-ui account that several devices can share.
- Refresh panel counters independently of publication. External groups show the provider's traffic totals when supplied.
- Choose a managed group for **Проверки** (Checks). The worker uses Xray and sing-box to test its published links over direct, SOCKS, HTTP(S) CONNECT or source-bound connections.
- Compare results by client and network, inspect a failed measurement and retry only the affected cells. Estimate mobile data use before starting a job and optionally receive failure and recovery emails.

## Screenshots

Select an image to open it at full size. The [bilingual gallery](docs/screenshots/README.md) explains each screen and how to reproduce the captures.

| Traffic by day and transport | Happ and NekoBox checks |
| :---: | :---: |
| [![Weekly traffic and online clients for Team](docs/screenshots/traffic.png)](docs/screenshots/traffic.png) | [![Connection results across home, office, LTE and 5G networks](docs/screenshots/checks.png)](docs/screenshots/checks.png) |
| **Group editor** | **Servers** |
| [![Server and transport selection with a compatibility estimate](docs/screenshots/group.png)](docs/screenshots/group.png) | [![Panel snapshots, groups and available VLESS transports](docs/screenshots/servers.png)](docs/screenshots/servers.png) |
| **External subscription** | **Import history** |
| [![Provider quota, usage and imported nodes](docs/screenshots/external.png)](docs/screenshots/external.png) | [![Node counts and changes since the previous import](docs/screenshots/imports.png)](docs/screenshots/imports.png) |
| **Sync preview** | **Check channels** |
| [![Links available now and clients needed for the next build](docs/screenshots/sync.png)](docs/screenshots/sync.png) | [![Wired and mobile channels with their latest results](docs/screenshots/channels.png)](docs/screenshots/channels.png) |

<p align="center">
  <a href="docs/screenshots/subscriptions-mobile.png"><img src="docs/screenshots/subscriptions-mobile.png" alt="Subscription cards on a phone" width="260"></a>
  &nbsp;
  <a href="docs/screenshots/traffic-mobile.png"><img src="docs/screenshots/traffic-mobile.png" alt="Weekly traffic on a phone" width="260"></a>
</p>

## Getting started

| Task | Requirements |
| --- | --- |
| Explore the dashboard | Python 3.11+ on Linux or Windows. You can start with an empty registry. |
| Manage VLESS clients | Linux for synchronization, 3x-ui 3.6.x panels with HTTPS API tokens and configured [public endpoints](docs/deployment.md#wire-the-public-proxy-endpoints) |
| Publish subscriptions | A dedicated HTTPS origin. The [deployment example](docs/deployment.md#set-up-the-service) uses Apache, systemd and local SQLite storage. |
| Run connection checks | A Linux worker, a published control group, at least one channel, curl, Xray and sing-box. Reality name checks also use dig and a local DNS resolver. |

### Run the dashboard locally

From the repository root on Linux, run these commands in Bash.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install .

export SUBS_HOME="$PWD/.tmp/local"
subshelf set-web-password
python -m uvicorn subs.web.app:app --host 127.0.0.1 --port 8000
```

<details>
<summary>Windows · PowerShell</summary>

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .

$env:SUBS_HOME = Join-Path $PWD '.tmp\local'
.\.venv\Scripts\subshelf.exe set-web-password
.\.venv\Scripts\python.exe -m uvicorn subs.web.app:app --host 127.0.0.1 --port 8000
```

Windows supports dashboard edits and sync previews using saved snapshots. Run synchronization and the check worker on Linux.

</details>

Open [the local dashboard](http://127.0.0.1:8000) and sign in as `admin` with the password you just set. The example subscription domain disables sharing, QR downloads, URL exports and worker startup. On Linux, saving a group can still trigger synchronization with configured panels. Use a test panel for a trial run.

### Publish your first group

1. Follow the [deployment guide](docs/deployment.md). Give the dashboard, CLI and worker the same `SUBS_HOME` and `SUBS_PUBLIC_BASE`. Serve only `pub/` at the public HTTPS address. Keep the dashboard and `data/` private.
2. In **Серверы** (Servers), add a panel you administer with its HTTPS URL, API token and public connection domain. Select **Проверить** (Check) to review its inbounds.
3. On the server card, choose **Создать группу** (Create group). Select servers and transports, review the projected link counts and save.
4. Review **Синхронизация** (Synchronization). Once the group is published, open **Поделиться** (Share) and verify delivery for Happ and NekoBox before distributing the URL or QR code.
5. Schedule `subshelf sync` to pick up panel changes and `subshelf traffic` for more frequent online readings. The [traffic guide](docs/deployment.md#clients-and-traffic) explains how polling affects the totals.

> Anyone with a subscription URL or QR code can use it. Keep both out of logs, screenshots and issue reports.

### CLI

| Command | Purpose |
| --- | --- |
| `subshelf sync --dry-run` | Preview the next publication from saved snapshots without contacting panels. |
| `subshelf sync` | Reconcile clients and publish the groups on Linux. |
| `subshelf traffic` | Poll online accounts and traffic counters without rebuilding subscriptions. |
| `subshelf export` | List delivery results for both client variants without printing subscription URLs. |
| `subshelf doctor --publication` | Check local files, headers, exports and QR codes offline. |
| `subshelf check --help` | Explore worker, channel and scheduling commands. |

Run `subshelf --help` for all commands. The `subs` alias remains available for existing installations.

### Development

```bash
python -m pip install '.[test]'
python -m pytest -q
```

The fast suite uses local fixtures and loopback sockets. The optional [read-only panel test](tests/test_panel_live.py) reads `SUBS_LIVE_PANEL_URL` and `SUBS_LIVE_PANEL_TOKEN` from the environment. Set `SUBS_LIVE_PANEL_TRANSPORTS` to check an exact comma-separated transport list. For the browser dependencies and capture command, see [Reproduce the screenshots](docs/screenshots/README.md#reproduce).

## Architecture

```mermaid
flowchart TD
    UI["FastAPI dashboard / CLI"] <--> DB[("Private SQLite registry")]
    DB <--> Sync["subshelf sync"]
    Sync <--> Panels["3x-ui panels"]
    Provider["External subscriptions"] --> Sync
    Sync --> Web["pub/ · Apache HTTPS"]
    Web --> Apps["Happ / NekoBox"]
    Web --> Worker["Check worker<br/>Xray / sing-box"]
    Worker --> Checks[("SQLite check results")]
    Checks --> UI
```

The dashboard reads the local registries. Opening a traffic report does not poll panels. The worker downloads the published profiles from the same HTTPS address that subscribers use.

## Documentation

| Guide | Contents |
| --- | --- |
| [Русское описание](README.ru.md) | Full overview and setup in Russian |
| [Screenshot gallery](docs/screenshots/README.md) | Desktop and mobile views with bilingual captions |
| [Deployment](docs/deployment.md) | DNS, HTTPS, panel setup, scheduling and service configuration |
| [Environment](.env.example) and [Apache](examples/apache.conf) | Example paths, origins and virtual hosts |
| [Server inventory](examples/servers.json) and [channel inventory](examples/channels.json) | Bulk import examples |
| [Connection checks](docs/deployment.md#run-checks) | Worker setup, client cores, schedules and alerts |
| [Backup and restore](docs/deployment.md#preserve-an-existing-installation) | Preserve the registry, publication files and access across upgrades |

## Contributors

[Codex](https://github.com/codex) and [Claude](https://github.com/claude) assist with this project.
