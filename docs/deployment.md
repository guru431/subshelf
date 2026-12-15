# Deployment

These examples use Linux, systemd and Apache. Use 3x-ui 3.6.x panels with HTTPS and API tokens.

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

## Set up the service

1. Create a system user and group named `subshelf`. Install the package into a virtual environment at `/opt/subshelf/.venv` from a trusted checkout or wheel.
2. Create `/var/lib/subshelf` with mode `0750`, `data` with `0700`, and `pub` with `0750`, all owned by `subshelf:subshelf`. Add the Apache service user to the `subshelf` group and restart Apache so its processes acquire that group. Keep the SQLite files and QR exports on local storage.
3. Copy [the environment example](../.env.example) to `/etc/subshelf/subshelf.env`. Set `SUBS_PUBLIC_BASE` to the HTTPS origin serving the subscription files. If publishing the dashboard under a path prefix, set `SUBS_ROOT_PATH` to that prefix and strip it before proxying requests to the application.
4. In a shell as the service user, load the same environment used by the systemd units. Run `subshelf set-web-password` and set the initial `admin` password.
5. Install and start [the dashboard unit](../examples/subshelf-web.service). Enable Apache's `ssl`, `headers`, `rewrite`, `proxy` and `proxy_http` modules. Install [the Apache virtual hosts](../examples/apache.conf) after replacing the sample domains, certificate paths and dashboard allowlist. Run `apachectl configtest` before enabling the new virtual hosts.

The HTTPS subscription origin serves only `pub/`. The generated `.htaccess` chooses the client variant and sets response headers. Subscription URLs grant access to anyone holding the link. Keep them out of access logs, screenshots and issue reports. Put the dashboard behind the private network or VPN allowlist and expose its Unix socket only to the proxy and service users.

## Add servers and groups

Add panel URLs, API tokens and public connection domains under **Серверы**. An optional bulk importer reads [a JSON inventory](../examples/servers.json) and one `NAME/proxy/_3x-ui.txt` file under the directory passed to `--creds-dir`. Each file contains `server: https://host:port/path`, `user:` and `pass:` lines. Use `credentials_dir` in an inventory entry if the directory name differs from the server name. File order determines server order. An existing API token is reused.

```bash
subshelf import-servers --inventory /path/to/servers.json --creds-dir /path/to/credentials --dry-run
subshelf import-servers --inventory /path/to/servers.json --creds-dir /path/to/credentials
```

Use `--only NAME [NAME ...]` with either command. The preview validates the input and shows which groups use each server, which panel addresses and positions change, and where a token request is needed. It works on an in-memory copy without contacting panels. Use a DNS name in `domain` and a port from 1 through 65535 in the panel URL. Reimport keeps the existing public domain, country and disabled state. After correcting a failed first import, review the server and enable it explicitly. The command `subshelf set-token NAME` preserves the enabled state even for the first token. Add `--enable` to activate the server.

Resolve outstanding deletions, revocations and Xray restarts before replacing a panel. A change to its URL suspends these actions. Restore the original address to finish them on the old panel. Only if the same panel moved to a new address, verify the move and run `subshelf confirm-panel-move NAME` followed by `subshelf sync`. A failed required restart is retried on the next sync.

Panel TLS certificate verification is enabled by default. Use the certificate's hostname or install your local CA. An existing installation can opt out explicitly with `SUBS_PANEL_VERIFY_TLS=false` when it connects to panels through a trusted private network.

Create a managed group in the dashboard and choose its servers and published transports. Synchronization maintains one managed client per recognized inbound on each selected server. Changing the list of published transports changes the links in the subscription. Removing a server also queues removal of the group's clients on that server. On a disabled server, choose the group-specific exclusion in the editor to leave its other groups intact. Pending removal counts include checks for absent clients.

The common transport list applies to every server by default. In individual mode, only selected pairs count towards the build threshold and check matrix. The threshold uses enabled servers. The card also shows requested pairs on disabled servers. A changed connection domain invalidates old links at the next build. If the editor reports a concurrent change, compare your draft with the current group before applying it.

To relay an external HTTPS subscription, choose **Внешняя подписка**. The upstream provider manages those nodes. Subshelf keeps its own subscription URL, imports supported links and omits the upstream profile instructions. Automatic link-change checks use a managed group. Preview a replacement source to see accepted formats and changes before saving. Saving a new address withdraws the old files and starts a new comparison series. The dashboard keeps the last 20 imports across series. A drop of more than half is flagged on the card.

Run `subshelf sync` on Linux as the service user with the service environment. Run `subshelf sync --dry-run` to see a forecast based on the saved snapshots. Set a scheduler to run synchronization periodically, for example every 15 minutes. Check the sync history and then open the group's URL in a compatible client. Exported URLs and QR codes are under `$SUBS_HOME/data/export` by default. Export aborts as a batch if a managed file was edited locally or a destination name is occupied.

## Publication results

| Result | Files |
| --- | --- |
| Full build | All links and both client variants are published. |
| Managed group with at least half the expected links, including exactly 50% | The valid subset replaces the previous files. |
| External source with at least one valid link | Accepted links replace the previous set. Rejected malformed links are counted and cause a partial result. A smaller valid list alone is a normal update. |
| Below 50%, or a temporary source failure | The previous complete set can be retained when its servers, hostnames, transports, token and source are still eligible. |
| No eligible prior set | Files are removed. Turning off, rotating or deleting a group also removes the old URL. External sources returning HTTP 401, 403, 404 or 410 withdraw the publication. |
| Serving check failed | Files are already written. The sync reports a serving failure independently of the build. |

`sync` exits with 0 for a full successful run, 1 for an incomplete run with at least one usable publication, or 2 when no publication is available or startup fails. A failed serving check or pending revocation gives 1 when files exist. Each sync checks both client variants of the next available group in rotation. The sync page shows the latest results and changes to the published server and transport pairs. The share window can check the selected group directly without contacting the panels. The check compares both HTTP responses with the current files and profile headers. A confirmed failure blocks sharing until a successful recheck. Configure a real HTTPS `SUBS_PUBLIC_BASE` before starting the worker or sharing links. A missing, invalid or example origin skips URL export and leaves any existing exports untouched. The importer returns 0 when all selected servers are enabled with API tokens, 1 for partial import, and 2 for invalid input or when none are ready.

## Run checks

The worker uses `curl`, and name checks use `dig` with a local DNS resolver at `127.0.0.1`. Install these tools and compatible Xray and sing-box binaries before starting checks. On Linux amd64, run `subshelf check install-core xray VERSION` or `subshelf check install-core sing-box VERSION` to download and verify a release. The dashboard shows installed files, configured versions and the filenames reported by the running worker. Select an installed version with `subshelf check set check_core_xray VERSION` or `subshelf check set check_core_sing-box VERSION`. Let active checks finish, then restart `subshelf-checks.service`. Each cell records the core version used. Defaults reflect the Happ 4.12.0 and NekoBox 1.4.2 calibration from 2026-10-02. Repeat a local calibration with your deployed versions and routes.

Add a SOCKS channel in the dashboard or copy [the example inventory](../examples/channels.json). Replace the sample documentation IP, host and ASN with the actual expected egress (`ip:ADDRESS` or `asn:ASNUMBER`). Run `subshelf check channels seed --inventory /path/to/channels.json`. Both examples start disabled so the sample egress cannot affect results. Enable the configured entry with `subshelf check channels set direct --enable`. Seed adds missing channels and preserves existing ones.

Select an enabled managed group with `subshelf check set check_group GROUP_SLUG`, install [the worker unit](../examples/subshelf-checks.service), and run `subshelf doctor`. A regular probe tests the hostname and port in each published link through the selected channel. The quick address check uses a selected transport's DNS name and a ClientHello. The Reality name test needs a direct wired channel to test the target through a tunnel, and uses the base domain's IPv4 or a configured transport's DNS as a fallback for the separate path test. A dashboard-only setup uses SOCKS and can cover the path test. Seed a direct wired channel to add the target test.

Use the service account and its environment when scheduling. An example in the scheduler's configured timezone (here UTC):

```cron
CRON_TZ=UTC
5 * * * * /opt/subshelf/.venv/bin/subshelf check schedule wired
30 4,16 * * * /opt/subshelf/.venv/bin/subshelf check schedule mobile
30 3 * * 0 /opt/subshelf/.venv/bin/subshelf check schedule mobile --with-blocked
```

Use `subshelf check schedule wired --dry-run` or `subshelf check schedule mobile --with-blocked --dry-run` to see the new, queued and excluded cells and estimated payload per channel without changing the queue or purging history. The dashboard lists both the last scheduling attempt and the last created job. The weekly pass includes marked cells and uses additional mobile data. The dashboard offers removal when every supported cell under a block mark has three consecutive successes. A partially recovered mark can be narrowed to the remaining cells. `check channels set NAME --alerts on` lifts the mail ban. The grace period lasts seven days from the first check unless the operator finishes initial classification earlier.

Declare the maximum expected gap in hours for each enabled class so `subshelf doctor` can evaluate scheduler freshness. For the above example, `subshelf check set check_schedule_wired_hours 2` and `subshelf check set check_schedule_mobile_hours 13` allow for scheduling delays. These settings only affect diagnosis. Without them the interval is reported as unverified. Doctor also checks both control-group files and the selected Linux executables. A legacy checks database may need the worker's automatic migration before diagnosis succeeds.

Under **Настройки**, choose the channels allowed to run checks immediately after a link change. The existing default includes all enabled channels until the first explicit selection. Saving an empty selection leaves only scheduled and manual runs. Replaced routes require a fresh selection. The address check `subshelf check reach` exits with 3 if any verdict is unknown, 1 for an unavailable channel or empty scope, and 0 for successful measurements.

Queue entries and current measurements refer to a particular group, link version and channel route. A stale queued check is skipped. Historical results remain in the cell view. Job totals survive removal of detailed queue items after one day. The dashboard offers retries while those details are available. Cancelled cells stay cancelled. Changed routes and link versions have a separate estimate. Name checks retain the route and title at submission time. Repeating a test with a changed scope opens the estimate for review.

The historical client defaults can be compared with a local capture using `python -m subs.checks.calibrate --help`. Compare one real measurement per supported transport and client before assuming the historical fingerprints apply to an upgraded installation.

Set `SUBS_CHECK_MAIL_TO` and optionally `SUBS_CHECK_MAIL_FROM` and `SUBS_CHECK_DASHBOARD_URL` to send alerts through a local sendmail-compatible MTA. Settings show delivery failures, the next retry and expired event counts. The worker retries delivery after five minutes and expires pending events after two days. `check_mail_to` and `check_dashboard_url` values set through the CLI take precedence over the corresponding environment defaults.

## Preserve an existing installation

Keep both `.subs-owner` files with the registry and their respective directories. Before the first write after a restore, run `subshelf doctor --publication` to compare local variants, headers, exports, QR codes, index and pending replacements without network access or displaying subscription URLs. A nonzero exit indicates a discrepancy. On the first upgrade, ownership of older files is checked against active and revoked tokens. If ownership differs, verify the configured paths and restore a matching backup. Sync stops before cleanup. An interrupted export can be resumed by running sync again. If a file differs from both recorded versions, preserve the edit separately and restore a known version before retrying.

Stop writers before taking a consistent backup of SQLite and the authentication file. Preserve `SUBS_HOME`, `SUBS_PUBLIC_BASE`, `SUBS_ROOT_PATH`, the existing token files and any custom path overrides when upgrading. That keeps group URLs, database records, checks and dashboard credentials available. The older `subs` CLI alias and `subs.web.app:app` entry point remain available.
