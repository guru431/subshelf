# Service configuration

Use one protected environment file for all units and cron jobs. Defaults below resolve relative to `SUBS_HOME`. Restart services after an environment change.

| Variable | Default and purpose |
| --- | --- |
| `SUBS_HOME` | `~/.subshelf` |
| `SUBS_DB` | `data/subs.sqlite`, registry and operator audit |
| `SUBS_CHECKS_DB` | `data/checks.sqlite`, queue, measurements and notification state |
| `SUBS_PUB_DIR` | `pub`, published variants and metadata |
| `SUBS_EXPORT_DIR` | `data/export`, private distribution files |
| `SUBS_WEB_AUTH` | `data/web-auth`, PBKDF2 hashes |
| `SUBS_LOCK`, `SUBS_LOG` | `data/sync.lock`, `data/sync.log` |
| `SUBS_STATUS_DIR`, `SUBS_CORES_DIR` | `status`, `data/cores` |
| `SUBS_PUBLIC_BASE` | `https://subscriptions.example.org`, replace before use |
| `SUBS_ROOT_PATH` | Empty. Set the private proxy prefix and strip it before forwarding. |
| `SUBS_PANEL_VERIFY_TLS` | `true`. Setting `false` disables verification for all panels and raises a warning. |
| `SUBS_WEB_SESSIONS` | `0` for Basic auth. Set `1` for form login, secure HttpOnly SameSite Strict cookies, logout and session CSRF tokens. Use one HTTPS worker. Sessions expire after 30 idle minutes, a password change or a restart. |
| `SUBS_FINGERPRINT` | `firefox`. Empty omits the explicit fingerprint. |
| `SUBS_SERVER_ALIASES` | Empty JSON object. Map private server identifiers to public display names. |
| `SUBS_DNS_PREFIXES` | Empty JSON object. Map transport keys to unique DNS labels, for example `{"tcp-tls":"edge"}`. |
| `SUBS_NB_UA` | Defaults to `neko`. Use case-insensitive literal alternatives such as `neko\|exclave\|matsuri`. The worker and serving checks use the configured User-Agent to select the expected file. |
| `SUBS_NB_KEEP_FP`, `SUBS_NB_FILTER_XHTTP` | Both `0`. Set to `1` to keep fingerprints or discard XHTTP when there is another managed link. Imported profiles preserve their parameters. |
| `SUBS_SOURCE_PORTS` | Empty allows all HTTPS ports. Otherwise a comma-separated list such as `443,8443`. |
| `SUBS_SOURCE_UA` | Default provider request User-Agent is v2rayN. |
| `SUBS_SOURCE_FAILURES` | `3`. Consecutive unavailable responses before withdrawal. Set `1` for immediate withdrawal. |
| `SUBS_SOURCE_DROP_PERCENT` | Preview and publication always filter non-public node addresses. `0` disables the drop threshold. Set `50` to quarantine a drop greater than half. Accept the candidate in the source details. A changed candidate needs fresh approval. |
| `SUBS_SOURCE_PROBE_HOSTS` | Empty disables probes. Enable only for authorised hostnames, comma-separated. A sync checks up to eight distinct public TLS endpoints on port 443. |
| `SUBS_RESOLVER`, `SUBS_CONTROL_NAME` | `127.0.0.1`, `www.example.com`. An empty control name skips the path control. |
| `SUBS_OPEN_CONTROLS`, `SUBS_CLOSED_CONTROLS` | `ya.ru` and `ipinfo.io,api.ip.sb`. Use independent controls. Mixed results are inconclusive. |
| `SUBS_NAME_ASNS`, `SUBS_NAME_TLDS` | `AS13238`, `.ru`. Comma-separated sets for the Russian name rule. Unknown ASN leaves the rule unverified. |
| `SUBS_ASN_DB` | Optional local UTF-8 file with one CIDR, ASN and optional provider name per line, for example `192.0.2.0/24 AS64496 Example`. Invalid lines are skipped and logged by line number. Name lookups use longest-prefix match and skip Cymru. |
| `SUBS_WHITELIST_URL` | HTTPS whitelist override. Default below. |
| `SUBS_ALLOW_PRIVATE_CHECKS` | `0`. Explicit `1` permits HTTP and private measurement endpoints. |
| `SUBS_CHECK_MAIL_TO`, `SUBS_CHECK_MAIL_FROM` | Empty recipient disables mail. Sender defaults to `subshelf@localhost`. |
| `SUBS_CHECK_DASHBOARD_URL` | Optional private dashboard link in mail. |
| `SUBS_NOTIFY_TRANSPORT` | Defaults to `sendmail`. Set `webhook`, `ntfy` or `telegram` to use a remote service. |
| `SUBS_NOTIFY_URL` | Required public HTTPS endpoint for webhook JSON or ntfy text. |
| `SUBS_TELEGRAM_TOKEN`, `SUBS_TELEGRAM_CHAT` | Private bot token and destination for Telegram. |

## Outbound endpoints

The panel and public subscription hosts come from the registry and service configuration. The HTTP clients ignore proxy environment variables. A channel can use its explicit proxy. A failed subscription download through a channel may retry directly. The dashboard records the fallback. Operators can review web actions in `audit_log` by timestamp, actor, action, object and HTTP status.

Egress checks use `ipinfo.io/json`, `api.ip.sb/geoip` and `yandex.ru/internet/api/v0/ip` over HTTPS. If necessary, the worker queries the first two providers directly for the egress IP's ASN. With a local ASN database, the worker requests only the IP address from the Yandex endpoint and resolves its ASN locally. Name tests use DNS via `dig` and TXT zones `origin.asn.cymru.com` and `asn.cymru.com`. The [mobile whitelist](https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt) is cached beside the checks database in `whitelist.txt` for 24 hours. An unsuccessful refresh keeps the old list. Without a local copy, retries wait five minutes. DPI measurements can temporarily disrupt traffic on a production address.

Use `subshelf check set KEY VALUE` for `check_group`, `check_core_xray`, `check_core_sing-box`, `check_ua_happ`, `check_ua_nekobox`, `check_schedule_wired_hours`, `check_schedule_mobile_hours`, `check_recoveries`, `check_calibration`, `check_mail_to` and `check_dashboard_url`. Registry values override environment defaults. `check_reply_url` defaults to `https://cp.cloudflare.com/generate_204` and `check_download_url` to `https://speed.cloudflare.com/__down?bytes={n}`. Keep exactly one `{n}` placeholder. Default `check_volume_bytes`, `check_parallel_bytes` and `check_parallel_n` are 131072, 32768 and 6.

Core installation uses GitHub API and release assets. Supply a trusted archive digest with `subshelf check install-core CORE VERSION --sha256 HEX` or use the release digest. Version strings may start with `v`. A configured `GITHUB_TOKEN` or `GH_TOKEN` is sent only to the API host.

The worker delivers queued notifications through the selected transport. HTTPS delivery contacts only the configured webhook or ntfy endpoint, or `api.telegram.org`. Test local mail submission under the service account and systemd sandbox. A setgid-only postdrop helper may require an MTA relay or an HTTPS transport. Keep the sandbox enabled.

For local tests only, `SUBS_TEST_CHROMIUM` selects a browser executable. The optional read-only live panel test uses `SUBS_LIVE_PANEL_URL`, `SUBS_LIVE_PANEL_TOKEN` and an optional comma-separated `SUBS_LIVE_PANEL_TRANSPORTS`. Keep these out of the service environment.
