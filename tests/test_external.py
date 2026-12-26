import base64
import http.client
import io
import socket
from contextlib import closing

import pytest

from subs import db, external
from subs.publish import NB_SUFFIX
from subs.sync import run_sync

NOW = "2026-12-10T12:00:00"
SOURCE = "https://provider.example/sub/private-token?format=v2ray"
NODE = "vless://11111111-1111-4111-8111-111111111111@node.example:443?security=tls&fp=chrome#Node"
BODY = f"#routing: on\nhapp://routing/onadd/example\n{NODE}\n{NODE}\nhttps://other.example/subscribe\n"


def test_fingerprints_ignore_cosmetic_changes_but_preserve_repeated_values():
    def encode(data):
        return base64.urlsafe_b64encode(data.encode()).decode().rstrip("=")

    prefix = f"node.example:443:origin:aes-256-cfb:plain:{encode('example')}/?remarks="
    ssr = ["ssr://" + encode(prefix + encode(label)) for label in ("title", "new")]
    assert len(external.node_fingerprints(ssr)) == 1
    assert len(external.node_fingerprints([NODE, NODE.replace("security=tls&fp=chrome", "fp=chrome&security=tls")])) == 1
    assert len(external.node_fingerprints([NODE.replace("fp=chrome", seq)
               for seq in ("fp=a&fp=b", "fp=b&fp=a")])) == 2


def test_partial_external_batch_is_visible_in_report(tmp_path, monkeypatch):
    rows = external.extract_links((NODE + "\n" + "vless://invalid\n" * 9).encode())
    monkeypatch.setattr(external, "fetch_links", lambda url: rows)
    with closing(db.connect(":memory:")) as c:
        group = db.create_group(c, "other", "Other", [], [], "", NOW, upstream=SOURCE)
        report = run_sync(c, None, tmp_path, lambda: NOW)
        assert report.groups[group.slug] == "published 1/10"
        assert "принято 1, отклонено 9" in report.problems[0]
        assert (tmp_path / group.token).is_file()


@pytest.mark.parametrize("encode", [lambda raw: raw, base64.b64encode,
                                   lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=")])
def test_extract_only_known_connection_links(encode):
    assert external.extract_links(encode(BODY.encode())) == [NODE]


@pytest.mark.parametrize("encode", [lambda raw: raw, base64.b64encode])
def test_provider_fields_in_subscription_body(encode):
    label = base64.b64encode("Имя провайдера".encode()).decode()
    body = (f"#profile-title: base64:{label}\n#profile-update-interval: 12\n"
            "#subscription-userinfo: upload=0; download=1073741824; total=0; expire=0; irrelevant=1\n"
            "#announce: base64:invalid.\n#support-url: javascript:alert(1)\n"
            "#profile-web-page-url: https://provider.example/account\n" + BODY)
    links = external.extract_links(encode(body.encode()))
    assert links == [NODE]
    assert links.provider == dict(title="Имя провайдера", interval_hours=12,
                                  traffic=dict(upload=0, download=1073741824, total=0, expire=0),
                                  profile_url="https://provider.example/account")


@pytest.mark.parametrize("body", [b'{"outbounds":[]}', b"happ://routing/onadd/example", b""])
def test_no_publishable_links(body):
    with pytest.raises(external.SourceError):
        external.extract_links(body)


@pytest.mark.parametrize("encode", [lambda raw: raw, base64.b64encode])
def test_extract_discards_truncated_link_and_reports_invalid_only_body(encode):
    with pytest.raises(external.SourceError):
        external.extract_links(encode(b"vless://oops"))
    links = external.extract_links(encode(f"vless://oops\n{NODE}".encode()))
    assert links == [NODE]
    assert links.rejected == 1


def test_redirect_fetches_links_and_drops_provider_headers(monkeypatch):
    requests = []

    class Response(io.BytesIO):
        def __init__(self, status, headers, body=b""):
            super().__init__(body)
            self.status = status
            self.headers = headers
            self.length = None

        def getheader(self, name):
            return self.headers.get(name)

    responses = iter([Response(302, {"Location": "https://cdn.example/links", "announce": "Redirect"}),
                      Response(200, {"routing": "happ://routing/onadd/header", "profile-title": "Provider name",
                                     "announce": "0", "set-cookie": "private"},
                               ("#profile-title: Fallback\n#announce: Old notice\n" + BODY).encode())])

    class Connection:
        def __init__(self, url, timeout):
            self.url = url

        def request(self, method, path, headers):
            requests.append((self.url.host, method, path, headers))

        def getresponse(self):
            return next(responses)

        def close(self):
            pass

    monkeypatch.setattr(external, "_PinnedHTTPSConnection", Connection)
    links = external.fetch_links(SOURCE)
    assert links == [NODE]
    assert links.provider == {"title": "Provider name"}
    assert requests == [
        ("provider.example", "GET", "/sub/private-token?format=v2ray", {"User-Agent": "v2rayN"}),
        ("cdn.example", "GET", "/links", {"User-Agent": "v2rayN"}),
    ]


@pytest.mark.parametrize("encode", [lambda raw: raw, base64.b64encode])
def test_short_response_does_not_replace_subscription(monkeypatch, encode):
    body = encode((NODE + "\n").encode())
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body) + 25).encode() + b"\r\n\r\n" + body

    class Socket:
        def makefile(self, mode):
            return io.BytesIO(raw)

    class Connection:
        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            response = http.client.HTTPResponse(Socket())
            response.begin()
            return response

        def close(self):
            pass

    monkeypatch.setattr(external, "_PinnedHTTPSConnection", lambda *_: Connection())
    with pytest.raises(external.SourceError, match="Соединение оборвалось") as error:
        external.fetch_links(SOURCE)
    assert error.value.keep_previous


def test_https_connection_uses_validated_address_and_original_tls_name(monkeypatch):
    calls = []

    class Socket:
        def settimeout(self, timeout):
            pass

    sock = Socket()

    def wrap_socket(context, raw_socket, *, server_hostname):
        assert raw_socket is sock
        calls.append(server_hostname)
        return sock

    def connect(address, timeout):
        calls.append(address)
        if address[0] == "2001:4860:4860::8888":
            raise OSError("IPv6 недоступен")
        return sock

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (0, 0, 0, "", ("2001:4860:4860::8888", 443)),
        (0, 0, 0, "", ("8.8.8.8", 443)),
    ])
    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(external.ssl.SSLContext, "wrap_socket", wrap_socket)
    conn = external._PinnedHTTPSConnection(external.source_url(SOURCE), 1)
    conn.connect()
    assert calls == [("2001:4860:4860::8888", 443), ("8.8.8.8", 443), "provider.example"]


def test_https_connection_rejects_nonpublic_addresses(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("10.0.0.1", 443))])
    with pytest.raises(external.SourceError, match="публичный адрес"):
        external.fetch_links(SOURCE)


def never_panel(server):
    pytest.fail("Запрос панели для внешней группы")


def test_default_import_filters_publication_and_keeps_only_an_eligible_previous_set(tmp_path, monkeypatch):
    monkeypatch.delenv("SUBS_SOURCE_DROP_PERCENT", raising=False)
    private = NODE.replace("node.example", "127.0.0.1")
    links = external.extract_links(f"{private}\n{NODE}\nvless://invalid".encode())
    monkeypatch.setattr(external, "fetch_links", lambda _: links)
    with closing(db.connect(":memory:")) as c:
        group = db.create_group(c, "other", "Other VPN", [], [], "", NOW, upstream=SOURCE)
        report = run_sync(c, never_panel, tmp_path, lambda: NOW)
        assert report.groups["other"] == "published 1/3"
        assert "принято 1, отклонено 2" in report.problems[0]
        [history] = db.external_import_history(c, "other")
        assert history["formats"] == {"vless": 1} and history["rejections"]["Непубличный адрес"] == 1
        assert db.external_import_nodes(c, "other") == [["node.example", 443, "vless"]]
        links = external.extract_links(private.encode())
        report = run_sync(c, never_panel, tmp_path, lambda: NOW)
        assert report.groups["other"].startswith("kept-previous") and "Нет публичных узлов" in report.problems[0]
        assert "Отклонено ссылок: 1" in report.problems[0]
        assert external.source_health(c, "other")["previous_count"] == 1
        assert len(db.external_import_history(c, "other")) == 1
        for suffix in ("", NB_SUFFIX):
            path = tmp_path / (group.token + suffix)
            assert base64.b64decode(path.read_bytes()).decode() == NODE
            path.write_bytes(base64.b64encode(private.encode()))
        assert run_sync(c, never_panel, tmp_path, lambda: NOW).groups["other"].startswith("not-published")
        assert not (tmp_path / group.token).exists()


def test_drop_threshold_ignores_non_public_nodes_in_legacy_baseline(monkeypatch):
    monkeypatch.setenv("SUBS_SOURCE_DROP_PERCENT", "50")
    old = [NODE, NODE.replace("node.example", "127.0.0.1"), NODE.replace("node.example", "192.0.2.2")]
    with closing(db.connect(":memory:")) as c:
        group = db.create_group(c, "other", "Other VPN", [], [], "", NOW, upstream=SOURCE)
        with c:
            db.record_external_import(c, group.slug, external.node_fingerprints(old), NOW, rows=old)
        assert external.check_import(c, group, [NODE]) == [NODE]


def test_sync_relays_latest_external_traffic_header_when_enabled(tmp_path, monkeypatch):
    monkeypatch.setenv("SUBS_SOURCE_DROP_PERCENT", "50")
    header = "upload=1; download=2; total=0; expire=1798761600"
    monkeypatch.setattr(external, "fetch_links", lambda _: external.extract_links(
        (f"#subscription-userinfo: {header}\n" + NODE).encode()))
    with closing(db.connect(":memory:")) as c:
        group = db.create_group(c, "other", "Other VPN", [], [], "", NOW, upstream=SOURCE)
        db.set_policy(c, group.slug, group.version, paused=False, strict=False, isolated=False,
                      userinfo=True, unpublish=None)
        run_sync(c, never_panel, tmp_path, lambda: NOW)
        assert f'Header set subscription-userinfo "{header}"' in (tmp_path / ".htaccess").read_text("utf-8")
        monkeypatch.setattr(external, "fetch_links", lambda _: external.extract_links(NODE.encode()))
        run_sync(c, never_panel, tmp_path, lambda: NOW)
        assert "subscription-userinfo" not in (tmp_path / ".htaccess").read_text("utf-8")


def test_sync_publishes_only_nodes_handles_stale_and_unavailable_source(tmp_path, monkeypatch):
    path = tmp_path / "pub"
    monkeypatch.setattr(external, "fetch_links", lambda url: external.extract_links(
        ("#profile-title: Provider name\n#announce: Provider maintenance\n" + BODY).encode()))
    with closing(db.connect(tmp_path / "subs.sqlite")) as c:
        g = db.create_group(c, "other", "Other VPN", [], [], "", NOW, upstream=SOURCE)
        checks = []
        report = run_sync(c, never_panel, path, lambda: NOW, on_published=checks.append)
        assert report.groups == {"other": "published 1/3"}
        assert checks == [{}]
        for suffix in ("", NB_SUFFIX):
            assert base64.b64decode((path / (g.token + suffix)).read_bytes()).decode() == NODE
        htaccess = (path / ".htaccess").read_text(encoding="utf-8")
        assert "profile-title" in htaccess
        assert all(secret not in htaccess for secret in ("routing", "provider.example", "private-token", "Header set announce"))
        first = db.get_group(c, "other")
        assert (first.imported_at, first.added, first.removed, first.retained) == (NOW, 1, 0, 0)
        assert db.external_import_nodes(c, g.slug) == [["node.example", 443, "vless"]]
        assert db.external_provider_info(c, first) == {"title": "Provider name", "announce": "Provider maintenance"}

        renamed = NODE.partition("#")[0] + "#Renamed"
        second_node = NODE.replace("node.example", "second.example")
        monkeypatch.setattr(external, "fetch_links", lambda _: [second_node, renamed])
        imported = "2026-12-10T12:30:00"
        run_sync(c, never_panel, path, lambda: imported)
        second = db.get_group(c, "other")
        assert (second.imported_at, second.added, second.removed, second.retained) == (imported, 1, 0, 1)
        assert db.external_provider_info(c, second) == {}
        assert "node.example" not in c.execute("SELECT fingerprints FROM external_imports").fetchone()[0]

        def fail(_):
            raise external.SourceError("Ошибка запроса")

        monkeypatch.setattr(external, "fetch_links", fail)
        report = run_sync(c, never_panel, path, lambda: NOW)
        assert report.groups["other"].startswith("kept-previous")
        assert (path / g.token).is_file()
        assert "private-token" not in repr(report)
        assert db.get_group(c, "other").imported_at == imported
        assert db.external_import_nodes(c, g.slug) == [["second.example", 443, "vless"], ["node.example", 443, "vless"]]

        def unavailable(_):
            raise external.SourceError("HTTP 403", keep_previous=False)

        monkeypatch.setattr(external, "fetch_links", unavailable)
        for count in (1, 2):
            assert run_sync(c, never_panel, path, lambda: NOW).groups["other"].startswith("kept-previous")
            assert external.source_health(c, "other")["consecutive_unavailable"] == count
        report = run_sync(c, never_panel, path, lambda: NOW)
        assert report.groups["other"].startswith("not-published")
        assert not (path / g.token).exists()
        assert not (path / (g.token + NB_SUFFIX)).exists()


def test_inflight_fetch_cannot_publish_replaced_source(tmp_path, monkeypatch):
    database = tmp_path / "subs.sqlite"
    path = tmp_path / "pub"
    replacement = "https://new.example/links"

    def change_source(url):
        assert url == SOURCE
        with closing(db.connect(database)) as c:
            db.update_group(c, "other", "Other", [], [], "", upstream=replacement)
        return [NODE]

    monkeypatch.setattr(external, "fetch_links", change_source)
    with closing(db.connect(database)) as c:
        g = db.create_group(c, "other", "Other", [], [], "", NOW, upstream=SOURCE)
        report = run_sync(c, never_panel, path, lambda: NOW)
        assert report.groups["other"].startswith("not-published")
        assert db.get_group(c, "other").source_url == replacement
        assert not (path / g.token).exists()


def test_vmess_rejects_non_integer_json_ports():
    import base64
    import json
    from subs.external import _share_links
    for port in (True, 1.9, 0, "65536", "443", 443):
        body = json.dumps(dict(add="host.example.org", id="test", port=port)).encode()
        batch = _share_links("vmess://" + base64.b64encode(body).decode())
        assert len(batch) == int(port in ("443", 443))
