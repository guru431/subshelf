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
subshelf import-servers --inventory /path/to/servers.json --creds-dir /path/to/credentials
```

Panel TLS certificate verification is enabled by default. Use the certificate's hostname or install your local CA. An existing installation can opt out explicitly with `SUBS_PANEL_VERIFY_TLS=false` when it connects to panels through a trusted private network.

Create a group in the dashboard and choose the servers, transports and optional external HTTPS subscriptions. Run `subshelf sync` as the service user with the service environment. Set a scheduler to run it periodically, for example every 15 minutes. Check the displayed sync status, then open the group's URL in a compatible client. Exported group URLs and QR codes are under `$SUBS_HOME/data/export` by default.

## Run checks

The worker uses `curl`, and name checks use `dig` with a local DNS resolver at `127.0.0.1`. Install these tools and the compatible Xray and sing-box binaries before starting checks. `subshelf check install-core CORE VERSION` installs a supported GitHub release with checksum verification. Use `subshelf check set check_core_xray VERSION` or `subshelf check set check_core_sing-box VERSION` to select compatible installed versions for the worker.

Add channels in the dashboard or seed them from [an example inventory](../examples/channels.json). Seed adds missing channels and preserves existing ones. Choose the group to check with `subshelf check set check_group GROUP_SLUG` and install [the worker unit](../examples/subshelf-checks.service). `subshelf check run` queues a manual check. Schedule `subshelf check schedule wired` and `subshelf check schedule mobile` to queue routine checks.

Set `SUBS_CHECK_MAIL_TO` and optionally `SUBS_CHECK_MAIL_FROM` and `SUBS_CHECK_DASHBOARD_URL` to send alerts through a local sendmail-compatible MTA. `check_mail_to` and `check_dashboard_url` values set through the CLI take precedence over the corresponding environment defaults.

## Preserve an existing installation

Stop writers before taking a consistent backup of SQLite and the authentication file. Preserve `SUBS_HOME`, `SUBS_PUBLIC_BASE`, `SUBS_ROOT_PATH`, the existing token files and any custom path overrides when upgrading. That keeps group URLs, database records, checks and dashboard credentials available. The older `subs` CLI alias and `subs.web.app:app` entry point remain available.
