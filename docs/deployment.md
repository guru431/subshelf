# Deployment

These [examples](../examples/) use Linux, systemd and Apache. Use 3x-ui 3.6.x panels with HTTPS and API tokens.

The standalone Git history starts with the extraction of Subshelf. The parent infrastructure project retains the earlier source history and site-specific deployment instructions.

## Wire the public proxy endpoints

Subshelf reads the managed inbounds and client settings from 3x-ui. The connection domain in the server record is a base DNS name such as `node.example.org`. For each selected transport, route the matching DNS name on public port 443 to the corresponding inbound, either directly or through a compatible proxy. Configure the TLS certificate or Reality parameters for that endpoint.

| Transport | DNS prefix | Inbound |
| --- | --- | --- |
| TCP TLS | `vtt` | TCP with TLS and XTLS Vision |
| TCP Reality | `vtr` | TCP with Reality and XTLS Vision |
| XHTTP TLS | `vxt` | XHTTP with TLS |
| XHTTP Reality | `vxr` | XHTTP with Reality |
| gRPC TLS | `vgt` | gRPC with TLS |
| gRPC Reality | `vgr` | gRPC with Reality |
| WS TLS | `vwt` | WebSocket with TLS |
| WS fallback | `xr` | WebSocket behind a TLS frontend, and a 3x-ui inbound listening on an abstract Unix socket |

For example, TCP TLS links for `node.example.org` point to `vtt.node.example.org:443`. Enable only the transports your installation serves. Keep one managed inbound per transport and server so the registry can match each link to a single inbound.

Use neutral server identifiers or public aliases for client labels. A wildcard certificate for `*.<domain>` keeps individual endpoint names out of certificate listings. The configured prefixes must match DNS and the TLS frontend.

## Set up the service

1. Create a system user and group named `subshelf`. Install the package into a virtual environment at `/opt/subshelf/.venv` from a trusted checkout or wheel. For a pinned Python 3.14 install, run `python -m pip install --require-hashes -r requirements.lock` followed by `python -m pip install --no-deps .`.
2. Create `/var/lib/subshelf` with mode `0750`, `data` and `status` with `0700`, and `pub` with `0750`, all owned by `subshelf:subshelf`. Add the Apache service user to the `subshelf` group and restart Apache so its processes acquire that group. Keep the SQLite files and QR exports on local storage.
3. Copy [the environment example](../.env.example) to `/etc/subshelf/subshelf.env`. Set `SUBS_PUBLIC_BASE` to the HTTPS origin serving the subscription files. If publishing the dashboard under a path prefix, set `SUBS_ROOT_PATH` to that prefix and strip it before proxying requests to the application.
4. In a shell as the service user, load the same environment used by the systemd units. Run `subshelf set-web-password` and set the initial `admin` password (at least 12 characters). Use `subshelf set-web-password --user NAME` for additional operators.
5. Install [the dashboard service](../examples/subshelf-web.service) and [its socket](../examples/subshelf-web.socket). Run `systemctl daemon-reload` and `systemctl enable --now subshelf-web.socket`. The service reads FD 0 from systemd. Enable Apache's `ssl`, `headers`, `rewrite`, `proxy` and `proxy_http` modules. Install [the Apache virtual hosts](../examples/apache.conf) after replacing the sample domains, certificate paths and dashboard allowlist. Run `apachectl configtest` before enabling the new virtual hosts.

The HTTPS subscription origin serves only `pub/`. The generated `.htaccess` chooses the client variant and sets response headers. Subscription URLs grant access to anyone holding the link. Keep them out of access logs, screenshots and issue reports. Put the dashboard behind the private network or VPN allowlist and expose its Unix socket only to the proxy and service users.

Disable directory listings in the Apache virtual host with `Options -Indexes`. The generated rules need only [FileInfo overrides](https://httpd.apache.org/docs/2.4/mod/overrides.html). On upgrade, keep the previous override policy until a successful sync with the new version has regenerated `pub/.htaccess` without an `Options` line. Then apply `AllowOverride FileInfo`, run `apachectl configtest`, reload Apache and verify both client variants. Applying the new policy to the old file can cause HTTP 500 for every subscription.

Review [configuration and outbound endpoints](configuration.md) before enabling network checks or alerts. The Apache example discards access and error logs to avoid retaining tokens. Install a protected, redacted error log if needed. Run `subshelf doctor --live` after HTTPS setup to confirm that the three private files return 403 or 404.

For Nginx or Caddy, run `subshelf serve-pub --uds /run/subshelf-public/http.sock` behind a private proxy socket directory. Give only the service and proxy access to that directory. Forward the token path and User-Agent, disable proxy access logs and caching, and terminate TLS on the proxy. This process accepts GET and HEAD for published tokens only. Keep the dashboard on its own private origin.

## Add servers and groups

Add panel URLs, API tokens and public connection domains under **Серверы**. An optional bulk importer reads [a JSON inventory](../examples/servers.json) and one `NAME/proxy/_3x-ui.txt` file under the directory passed to `--creds-dir`. Each file contains `server: https://host:port/path`, `user:` and `pass:` lines. Use `credentials_dir` in an inventory entry if the directory name differs from the server name. File order determines server order. An existing API token is reused only for the same panel address. Use `--refresh-tokens` to replace it.

```bash
subshelf import-servers --inventory /path/to/servers.json --creds-dir /path/to/credentials --dry-run
subshelf import-servers --inventory /path/to/servers.json --creds-dir /path/to/credentials
```

Use `--only NAME [NAME ...]` with either command. The preview validates the input and shows which groups use each server, which panel addresses and positions change, and where a token request is needed. It works on an in-memory copy without contacting panels. Use a DNS name in `domain` and a port from 1 through 65535 in the panel URL. Reimport keeps the existing public domain, country and disabled state. After correcting a failed first import, review the server and enable it explicitly. The command `subshelf set-token NAME` preserves the enabled state even for the first token. Add `--enable` to activate the server.

Resolve outstanding deletions, revocations and Xray restarts before replacing a panel. A change to its URL suspends these actions. Restore the original address to finish them on the old panel. Only if the same panel moved to a new address, verify the move and run `subshelf confirm-panel-move NAME` followed by `subshelf sync`. A failed required restart is retried on the next sync.

Panel TLS certificate verification is enabled by default. Use the certificate's hostname or install your local CA. An existing installation can opt out explicitly with `SUBS_PANEL_VERIFY_TLS=false` when it connects to panels through a trusted private network.

A server's optional `title` is its private dashboard label. Under **Серверы**, expand a protocol to request direct VLESS links and QR codes for individual groups. These credentials confer access and may outlive withdrawal of the subscription URL. The NekoBox switch removes the explicit fingerprint.

Create a managed group in the dashboard and choose its servers and published transports. Synchronization maintains one managed client per recognized inbound on each selected server. Changing the list of published transports changes the links in the subscription. Removing a server also queues removal of the group's clients on that server. On a disabled server, choose the group-specific exclusion in the editor to leave its other groups intact. Pending removal counts include checks for absent clients.

**Приостановить раздачу** removes files. Existing clients continue to work and to count towards traffic. Under **Параметры доступа и трафика**, a separate option pauses clients in 3x-ui on the next sync and withdraws the files immediately. Check each panel result. Resume clients first and then resume publication. This uses the [3x-ui 3.6 client operations](https://github.com/MHSanaei/3x-ui/blob/v3.6.0/frontend/src/pages/api-docs/endpoints.ts#L699-L716) and preserves UUIDs and counters. Open connections may persist until Xray restarts. On **Отзыв доступа** an operator can request a restart for confirmed nodes. **Настройки** also offers automatic restart after deletion. Both interrupt all groups on those servers.

Strict selection deletes clients on deselected transports. Isolation replaces the shared UUID with separate keys for each server and transport. Enabling it invalidates existing keys and requires a fresh import. Keep a backup. A group's optional traffic header sums available managed counters or relays the provider's numeric `upload`, `download`, `total` and `expire` fields. The header reports usage and does not enforce a quota.

Detach a retired server first. After confirmation use `subshelf delete-server NAME`. If permanently lost, `subshelf decommission-server NAME --reason TEXT` closes local work with the reason and releases the domain. This cannot revoke credentials on the missing machine. Retire that machine and its keys independently.

The common transport list applies to every server by default. In individual mode, only selected pairs count towards the build threshold and check matrix. The threshold uses enabled servers. The card also shows requested pairs on disabled servers. A changed connection domain invalidates old links at the next build. If the editor reports a concurrent change, compare your draft with the current group before applying it.

To relay an external HTTPS subscription, choose **Внешняя подписка**. The upstream provider manages those nodes. Subshelf keeps its own subscription URL, imports supported links and uses its own profile settings for publication. In **Внешние подписки**, open a subscription to reveal and copy the saved source URL. The details show the provider's title, traffic, expiry, refresh interval, announcement and links when present in the latest successful import. Automatic link-change checks use a managed group. Preview a replacement source to see accepted formats and changes before saving. Saving a new address withdraws the old files and starts a new comparison series. The dashboard keeps the last 20 imports across series. A drop of more than half is flagged on the card.

Run `subshelf sync` on Linux as the service user with the service environment. Run `subshelf sync --dry-run` to compare links available in saved snapshots with the conditional forecast after client creation. Missing snapshots, unavailable inbounds and disabled clients remain visible. In the editor, Happ and NekoBox counts reflect known transport support. Actual connection parameters still need measurement. Set a scheduler to run synchronization periodically, for example every 15 minutes. Check the sync history and then open the group's URL in a compatible client. Exported URLs and QR codes are under `$SUBS_HOME/data/export` by default. Export aborts as a batch if a managed file was edited locally or a destination name is occupied.

## Clients and traffic

Open **Трафик** from the navigation or a subscription card. Filter by subscription, VLESS transport and calendar period (today, 7 or 30 days including today). **Только онлайн** shows the clients reported online in the latest poll. The dashboard reads the private registry. Loading a page makes no panel requests.

Each `subshelf sync` reuses the [3x-ui inbound counters](https://github.com/MHSanaei/3x-ui/blob/v3.6.0/frontend/src/pages/api-docs/endpoints.ts#L104-L107) and requests the [online client list](https://github.com/MHSanaei/3x-ui/blob/v3.6.0/frontend/src/pages/api-docs/endpoints.ts#L846-L851) once per responding panel. **Опросить панели** and `subshelf traffic` collect fresh readings without modifying clients, publishing files or running checks. The command exits with 1 for incomplete client data and 0 for a complete poll.

For regular online observations, schedule `subshelf traffic` every minute as the service account with the same environment as synchronization. The paired [sync](../examples/subshelf-sync.timer), [traffic](../examples/subshelf-traffic.timer) and [wired check](../examples/subshelf-schedule.timer) timers use their matching services. Install the pairs and enable only the timers you need. Adjust the schedule service for mobile data costs. Use just one scheduler per job. For cron, make the environment file readable by the service user and compatible with the POSIX shell.

```cron
*/15 * * * * set -a && . /etc/subshelf/subshelf.env && set +a && exec /opt/subshelf/.venv/bin/subshelf sync
* * * * * set -a && . /etc/subshelf/subshelf.env && set +a && exec /opt/subshelf/.venv/bin/subshelf traffic
```

An online client is one 3x-ui account for a selected subscription, server and transport. Multiple devices can share one account. Subshelf checks the managed name and UUID against the group, counts clients of paused publications and unlisted transports, skips disabled servers, and stores no client IPs or device identifiers in the statistics. Control-group probes also contribute to traffic. The dashboard treats online observations older than two minutes as unknown when loading the page. A failed poll preserves the last counters and marks the missing data. The daily activity count includes each client seen online at least once that day. Polling can miss short connections.

The first reading sets a baseline. Each later reading contributes the increase in upload and download bytes to the local service day of the per-panel reading. Timestamps are stored in UTC. Migrate with the old local timezone configured. A decreasing counter contributes its new value. The report cannot reconstruct traffic before a reset between polls or split a gap across days. Daily totals cover the last 30 days. Rotating a group starts new counters while retaining its daily history. Deleting a group removes its statistics.

External subscriptions contribute only the provider's upload and download counters from successful imports when both are available. The provider's `total` field is a quota. Changing the source starts a new history. External subscriptions have no per-transport or online data.

## Publication results

| Result | Files |
| --- | --- |
| Full build | All links and both client variants are published. |
| Managed group with at least half the expected links, including exactly 50% | The valid subset replaces the previous files. |
| External source with at least one eligible link | Malformed links and non-public node addresses are rejected and counted as a partial result. Accepted links replace the previous set unless the configured drop threshold triggers quarantine. |
| External source with no eligible links | Keep the previous set only if both variants are intact and all previous nodes still pass the address filter. |
| Below 50%, or a temporary source failure | The previous complete set can be retained when its servers, hostnames, transports, token and source are still eligible. |
| No eligible prior set | Files are removed. Turning off, rotating or deleting a group also removes the old URL. External HTTP 401, 403, 404 or 410 responses withdraw the publication after three consecutive failures by default. |
| Serving check failed | Files are already written. The sync reports a serving failure independently of the build. |

`sync` exits with 0 for a full successful run, 1 for an incomplete run with at least one usable publication, or 2 when no publication is available or startup fails. A failed serving check or pending revocation gives 1 when files exist. Each sync checks both client variants of the next available group in rotation. The sync page shows the latest results and changes to the published server and transport pairs. The share window can check the selected group directly without contacting the panels. The check compares both HTTP responses with the current files and profile headers. A confirmed failure blocks sharing until a successful recheck. Configure a real HTTPS `SUBS_PUBLIC_BASE` before starting the worker or sharing links. A missing, invalid or example origin skips URL export and leaves any existing exports untouched. The importer returns 0 when all selected servers are enabled with API tokens, 1 for partial import, and 2 for invalid input or when none are ready.

Run `subshelf export` to print a tab-separated readiness list with release IDs, check times and separate Happ and NekoBox outcomes. Unchecked, failed and unavailable groups are listed separately from ready groups. To prepare a private batch, run `subshelf export --verified-only batch01`. Choose a fresh name of 2–20 lowercase Latin letters, digits or hyphens. Only current local publications with two successful serving checks enter the new subdirectory under `SUBS_EXPORT_DIR`. These batches are snapshots. Keep them private and remove obsolete batches after use. Regular sync continues to update the standard export.

The share window uses the published title and update interval. Older releases need a rebuild to enable the memo. Rechecking both clients opens the verified materials in the same window. Under **Отзыв доступа**, use **Осталось выдать** and mark a replacement **Передано** after handing it over. This local record tracks the replacement link, without recipients or automatic delivery.

For external groups, select a reference import under **Сравнить импорты**. A drop of more than half from the preceding or reference count remains flagged until acknowledged. Changing the source resets the comparison. If a replacement URL is discarded after a form error, enter it again or explicitly retain the current source.

## Run checks

Egress checks ask ipinfo.io and api.ip.sb through the selected channel. If neither
returns a public IP address, the worker tries Yandex, checkip.amazonaws.com and
ifconfig.me through that same channel. A local ASN database skips the first two
services. Without a local database, an ASN lookup may use the direct connection
only for the public IP already observed. The reply must match that IP.
The entire egress check has a 35-second deadline.

The worker uses `curl`, and name checks use `dig` with a local DNS resolver at `127.0.0.1`. Install these tools and compatible Xray and sing-box binaries before starting checks. On Linux amd64 and arm64, run `subshelf check install-core xray VERSION` or `subshelf check install-core sing-box VERSION` to download and verify a release. The dashboard shows installed files, configured versions and the filenames reported by the running worker. Select an installed version with `subshelf check set check_core_xray VERSION` or `subshelf check set check_core_sing-box VERSION`. Let active checks finish, then restart `subshelf-checks.service`. Each cell records the core version used. Defaults reflect the Happ 4.12.0 and NekoBox 1.4.2 calibration from 2026-10-02. Repeat a local calibration with your deployed versions and routes.

The dashboard and `subshelf doctor` look up `dig` in the service account's `PATH`. If it is missing, DNS details remain unknown and the log reports the missing executable.

Add a direct wired, SOCKS, HTTP or HTTPS channel in the dashboard or copy [the example inventory](../examples/channels.json). Replace the sample documentation IP, host and ASN with the actual expected egress (`ip:ADDRESS` or `asn:ASNUMBER`). Run `subshelf check channels seed --inventory /path/to/channels.json`. Both examples start disabled so the sample egress cannot affect results. Enable the configured entry with `subshelf check channels set direct --enable`. Seed adds missing channels and preserves existing ones.

HTTP and HTTPS channels require a proxy that allows HTTP CONNECT to the check destinations. In **Каналы проверок → Прокси-канал**, select `http` or `https`, enter the proxy address, and fill in the login and password if it requires Basic authentication. HTTPS uses TLS to the proxy and verifies its certificate against the client's trust store. Use HTTPS to protect proxy credentials in transit. The proxy is used for egress detection, subscription downloads, address and Reality name probes, and full Xray and sing-box checks.

For a private inventory, set `kind` to `http` or `https` and use `address` such as `https://proxy.example.org:8443` or `https://user:password@proxy.example.org:8443`. Percent-encode reserved characters in credentials. Credentials are stored in the private checks database. Protect it, its backups and any inventory containing credentials with the same permissions as other secrets. Enter credentials in the dashboard or a private inventory to keep them out of shell history.

Select an enabled managed group with `subshelf check set check_group GROUP_SLUG`, install [the worker unit](../examples/subshelf-checks.service), and run `subshelf doctor`. A regular probe tests the hostname and port in each published link through the selected channel. The quick address check uses a selected transport's DNS name and a ClientHello. The Reality name test needs a direct wired channel to test the target through a tunnel, and tries the TCP Reality hostname first, followed by the base name and a selected transport, over IPv4 or IPv6 for the separate path test. The names form can add a direct channel after checking its expected egress, keeping the names and server selection. A completed test can repeat just the skipped cells when targets and routes match. Its summary combines the original measurements with the retry and identifies the original test.

Use the service account and its environment when scheduling. The following schedule uses UTC.

```cron
CRON_TZ=UTC
5 * * * * set -a && . /etc/subshelf/subshelf.env && set +a && exec /opt/subshelf/.venv/bin/subshelf check schedule wired
30 4,16 * * * set -a && . /etc/subshelf/subshelf.env && set +a && exec /opt/subshelf/.venv/bin/subshelf check schedule mobile
30 3 * * 0 set -a && . /etc/subshelf/subshelf.env && set +a && exec /opt/subshelf/.venv/bin/subshelf check schedule mobile --with-blocked
```

Use `subshelf check schedule wired --dry-run` or `subshelf check schedule mobile --with-blocked --dry-run` to see the new, queued and excluded cells and estimated payload per channel without changing the queue or purging history. The dashboard lists both the last scheduling attempt and the last created job. The weekly pass includes marked cells and uses additional mobile data. The dashboard offers removal when every supported cell under a block mark has three consecutive successes. A partially recovered mark can be narrowed to the remaining cells. `check channels set NAME --alerts on` lifts the mail ban. The grace period lasts seven days from the first check unless the operator finishes initial classification earlier.

Declare the maximum expected gap in hours for each enabled class so `subshelf doctor` can evaluate scheduler freshness. For the above example, `subshelf check set check_schedule_wired_hours 2` and `subshelf check set check_schedule_mobile_hours 13` allow for scheduling delays. These settings only affect diagnosis. Without them the interval is reported as unverified. Doctor also checks both control-group files and the selected Linux executables. A legacy checks database may need the worker's automatic migration before diagnosis succeeds.

Under **Настройки**, choose the channels allowed to run checks immediately after a link change. The existing default includes all enabled channels until the first explicit selection. Saving an empty selection leaves only scheduled and manual runs. Replaced routes require a fresh selection. The address check `subshelf check reach` rejects unknown channel names and ports outside 1–65535 with code 2 before probing. It exits with 3 if any verdict is unknown, 1 for an unavailable channel or empty scope, and 0 for successful measurements.

Queue entries and current measurements refer to a particular group, link version and channel route. A stale queued check is skipped. Historical results remain in the cell view. Job totals survive removal of detailed queue items after one day. The dashboard offers retries while those details are available. Cancelled cells stay cancelled. Changed routes and link versions have a separate estimate. Name checks retain the route and title at submission time. Repeating a test with a changed scope opens the estimate for review.

Open **Недельный расход и недостающее покрытие** in the control group settings to estimate scheduled payload and extra full checks on selected mobile channels. Carrier billing may include overhead and retries. The coverage plan excludes fresh measurements, pending work and missing links. Confirm the current group and volume before starting. **Только проблемы** includes failures, degraded results and provider blocks even when stale or muted. The separate retry selects fresh failures and degraded cells without provider blocks. A mute lasts through the selected UTC date.

Each queued cell has a payload limit. If a later configuration would exceed it, the worker skips the cell for a new estimate. Jobs from older versions without limits and name checks without server revisions need a new submission. The worker checks the group and pair before starting each measurement. The jobs view shows transfers to higher-priority checks. Only proxy channels can be deleted, once all channels of their jobs finish. Use `subshelf check channels add < channel.json` with a single private JSON object, `check channels set NAME --proxy-auth-stdin` with one username and password separated by a colon, or `check channels delete NAME`. The two registries retain 30 days of traffic and detailed check history respectively. Name checks keep the latest 50 tests.

Use `subshelf check run` with optional repeatable `--channel`, `--client`, `--server` and `--transport` filters. With no filters this queues the entire matrix. `check reach --json` writes JSON Lines, one summary per channel. `check cancel-name-test ID` cancels outstanding measurements. An in-flight network operation may finish before the worker observes cancellation. For calibration pass a link on stdin with `--link-stdin` or read a private file with `--link-file PATH`.

For a core upgrade, save a finished manual job under **Задания**. After restarting the worker, use **Сравнить контрольные измерения** in settings to run that selection again. The comparison distinguishes changed routes, links and measurement settings. It retains one saved selection. Sync history and individual jobs offer a local preview of a report with aliases, counts and diagnostic stages. Copying is manual.

The historical client defaults can be compared with a local capture using `python -m subs.checks.calibrate --help`. Compare one real measurement per supported transport and client before assuming the historical fingerprints apply to an upgraded installation.

To include confirmed recoveries for delivered failure alerts, enable the option under **Уведомления** or run `subshelf check set check_recoveries 1`. The default is off. A changed route or link starts a separate comparison.

Set `SUBS_CHECK_MAIL_TO` and optionally `SUBS_CHECK_MAIL_FROM` and `SUBS_CHECK_DASHBOARD_URL` to send alerts through a local sendmail-compatible MTA. Settings show delivery failures, the next retry and expired event counts. The worker retries delivery after five minutes and expires pending events after two days. `check_mail_to` and `check_dashboard_url` values set through the CLI take precedence over the corresponding environment defaults.

Include trusted directories for `curl`, `dig` and any local `sendmail` executable in the service account's `PATH`. Subshelf also checks `/usr/sbin/sendmail` when `sendmail` is absent from `PATH`. For remote notifications, configure the [transport and destination](configuration.md) before enabling alerts. An incomplete destination disables queuing. Run `subshelf doctor` under the service environment to check the configuration.

## Preserve an existing installation

For a stopped copy with the standard directory layout, run `subshelf doctor --restore /path/to/copy` with the intended service environment. It checks both SQLite registries, publication files, exports, ownership and the presence of dashboard users. It lists deviations from the standard service paths. A nonempty WAL or rollback journal requires a consistent backup first. The command uses read-only SQLite access and makes no network requests. Resolve reported path overrides before switching services.

Keep both `.subs-owner` files with the registry and their respective directories. Before the first write after a restore, run `subshelf doctor --publication` to compare local variants, headers, exports, QR codes, index and pending replacements without network access or displaying subscription URLs. A nonzero exit indicates a discrepancy. On the first upgrade, ownership of older files is checked against active and revoked tokens. If ownership differs, verify the configured paths and restore a matching backup. Sync stops before cleanup. An interrupted export can be resumed by running sync again. If a file differs from both recorded versions, preserve the edit separately and restore a known version before retrying.

Use `subshelf backup --out /private/new.zip` while the service is running. Choose a private directory on local disk because the command creates temporary SQLite files alongside the archive. It reserves both writers in a fixed order, copies committed SQLite data via the backup API and includes web-auth, publication, export and ownership files when present. The private archive includes a SHA-256 manifest. Protect the file separately against tampering. It is unencrypted. Take another backup immediately after credential rotation or deletion to prevent restoring revoked links.

Use `subshelf restore /private/new.zip --to /private/new-home` with a new destination. A failed hash or integrity check prevents installation. A diagnostic warning can leave an extracted copy for inspection with a nonzero exit. Do not switch to that copy until you have resolved the discrepancies. Reinstall the cores and check path overrides. The optional checks database may be absent on a system without monitoring.

For manual maintenance, stop the socket, dashboard, worker, timers and cron writers (`sync`, `traffic`, `check schedule` and administrative commands). Use `sqlite3 data/subs.sqlite ".backup '/private/subs.sqlite'"` and the equivalent for `checks.sqlite`. Copy the matching private and published files. Copying a live main SQLite file alone can miss WAL changes. Before switching versions, preserve the current tree. Restore the matching code and data together on rollback. Run `subshelf doctor --restore PATH`, `subshelf doctor --publication` and `subshelf sync --dry-run` before restarting writers.

### Retain release backups

Before a release, collect a rollback set with a separate archive for each installation. Include the databases, publication, exports and `web-auth` from the same point in time. Record each installation's current revision and keep its matching wheel or installed package, the private service environment, service and scheduler configuration, TLS configuration, and the versions or artifacts needed to reinstall dependencies and client cores. Preserve any queued work that the upgrade cannot carry forward and record how to recover it before rotating the set that contains it.

Copy the completed archives to private backup storage outside the application host and any served directory. Verify access permissions and compare SHA-256 digests at the source and destination. Test recovery from the stored archives into fresh directories on local disk for every installation. Verify the package revision, SQLite integrity, ownership markers, publication, exports and dashboard credentials. Keep the newest two verified release sets. Rotate the oldest set and clear temporary host copies only after verifying its replacement. Keep the previous set available if transfer or recovery fails.

If the registry is lost, import the server inventory into an isolated home. Run `subshelf recover-from-panels --index /private/export/groups-index.tsv --dry-run`. This contacts panels read-only. Repeat without `--dry-run` to recreate unambiguous groups with their existing URLs. The index is private plain text, unsuitable for spreadsheets. The panels cannot tell which transports were originally published. Recovered groups start disabled. Review their selection and any conflicting or missing UUIDs before enabling publication. Use `subshelf create-group SLUG --title TITLE --server NAME --transport KEY --token FILE --uuid FILE` for verified exceptions. Both optional key arguments take protected files. Never restore an old token that was revoked after the export.

Preserve `SUBS_HOME`, `SUBS_PUBLIC_BASE`, `SUBS_ROOT_PATH`, the existing token files and any custom path overrides when upgrading. That keeps group URLs, database records, checks and dashboard credentials available. The older `subs` CLI alias and `subs.web.app:app` entry point remain available.
