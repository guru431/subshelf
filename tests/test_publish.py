import base64
from pathlib import Path

import pytest

from subs import file_batch
from subs.publish import GroupOutput, publish, render_body, served_problems, should_publish

TOKEN = "A" * 32


def out(links, expected=None, token=TOKEN, title="Семья", announce=""):
    return GroupOutput(token, title, announce, links, len(links) if expected is None else expected)


def body(path):
    return base64.b64decode(path.read_text()).decode()


def test_body_is_base64_of_lines():
    assert base64.b64decode(render_body(["a", "b"])).decode() == "a\nb"


@pytest.mark.parametrize("built,expected,ok",
                         [(0, 0, False), (0, 10, False), (4, 10, False), (5, 10, True), (3, 3, True)])
def test_should_publish(built, expected, ok):
    assert should_publish(built, expected) is ok


def test_publish_writes_file_and_htaccess(tmp_path):
    assert publish(tmp_path, [out(["x"])], 1, "") == {TOKEN: "published"}
    assert body(tmp_path / TOKEN) == "x"
    ht = (tmp_path / ".htaccess").read_text(encoding="utf-8")
    assert f'<FilesMatch "^{TOKEN}(\\.nb)?$">' in ht and 'profile-update-interval "1"' in ht
    assert "base64:" + base64.b64encode("Семья".encode()).decode() in ht
    assert "announce" not in ht and "RewriteRule ^$ - [R=404,L]" in ht


def test_publish_restores_all_files_when_variant_replacement_fails(tmp_path, monkeypatch):
    publish(tmp_path, [out(["before"])], 1, "")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    replace = file_batch.os.replace

    def fail_variant(src, dst):
        if src.parent.name == "incoming" and dst.suffix == ".nb":
            raise OSError("second replacement failed")
        replace(src, dst)

    monkeypatch.setattr(file_batch.os, "replace", fail_variant)
    with pytest.raises(OSError, match="second replacement"):
        publish(tmp_path, [out(["after"])], 1, "")
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before

    (tmp_path / (TOKEN + ".nb")).write_text(render_body(["another release"]), encoding="utf-8")
    assert publish(tmp_path, [out([], expected=5)], 1, "") == {TOKEN: "not-published"}
    assert not (tmp_path / TOKEN).exists()


FP_LINK = "vless://u@vtr.d:443/?type=tcp&security=reality&pbk=P&sni=target.example.org&sid=1&fp=firefox#n"


def test_nekobox_variant_has_no_fingerprint(tmp_path):
    # NekoBox (sing-box) — ссылки без fp: решение владельца 2026-10-02, остальным клиентам — fp=firefox
    publish(tmp_path, [out([FP_LINK, "vless://u@vtt.d:443/?type=tcp&security=tls&fp=firefox&path=%2Fp#m"])], 1, "")
    assert "fp=firefox" in body(tmp_path / TOKEN)
    assert body(tmp_path / f"{TOKEN}.nb") == ("vless://u@vtr.d:443/?type=tcp&security=reality&pbk=P&sni=target.example.org&sid=1#n\n"
                                              "vless://u@vtt.d:443/?type=tcp&security=tls&path=%2Fp#m")


def test_htaccess_serves_nekobox_variant_by_user_agent(tmp_path):
    publish(tmp_path, [out([FP_LINK])], 1, "")
    ht = (tmp_path / ".htaccess").read_text(encoding="utf-8")
    assert "RewriteEngine On" in ht and "RewriteCond %{HTTP_USER_AGENT} neko [NC]" in ht
    assert "RewriteRule ^([A-Za-z0-9_-]+)$ $1.nb [L]" in ht
    # Запрет листинга задаёт сервер. Правила публикации должны работать с AllowOverride FileInfo.
    apache = (Path(__file__).resolve().parents[1] / "examples/apache.conf").read_text(encoding="utf-8")
    assert " -Indexes" in apache and "AllowOverride FileInfo\n" in apache
    assert not any(line.lstrip().startswith("Options") for line in ht.splitlines())
    assert f'<FilesMatch "^{TOKEN}(\\.nb)?$">' in ht and 'Header set Vary "User-Agent"' in ht


BASE = "https://subscriptions.example.org"
UAS = {"happ": "Happ/4.12.0/Android", "nekobox": "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)"}


class Apache:
    """Раздача pub/ как на debian: neko в User-Agent — файл .nb, заголовки — из блока FilesMatch."""
    def __init__(self, pub, status=200, headers=True):
        self.pub, self.status, self.headers, self.calls = pub, status, headers, []

    def __call__(self, url, ua):
        self.calls.append((url, ua))
        name = url.rsplit("/", 1)[1] + (".nb" if "neko" in ua.lower() else "")
        return self.status, ({"profile-title": "base64:0KHQtdC80YzRjw=="} if self.headers else {}), \
            (self.pub / name).read_text()


def test_served_subscription_checked_with_each_client_user_agent(tmp_path):
    publish(tmp_path, [out([FP_LINK])], 1, "")
    apache = Apache(tmp_path)
    assert served_problems(tmp_path, BASE, TOKEN, UAS, apache) == []
    assert apache.calls == [(f"{BASE}/{TOKEN}", UAS["happ"]), (f"{BASE}/{TOKEN}", UAS["nekobox"])]


def test_served_problems_name_what_is_broken(tmp_path):
    # 2026-10-02: строка Options в .htaccess дала 500 на все подписки, а sync отчитался published
    publish(tmp_path, [out([FP_LINK])], 1, "")
    assert served_problems(tmp_path, BASE, TOKEN, UAS, Apache(tmp_path, status=500)) == [
        "раздача подписки (happ): HTTP 500", "раздача подписки (nekobox): HTTP 500"]
    assert served_problems(tmp_path, BASE, TOKEN, UAS, Apache(tmp_path, headers=False)) == [
        "раздача подписки (happ): нет заголовка profile-title (.htaccess)",
        "раздача подписки (nekobox): нет заголовка profile-title (.htaccess)"]

    def no_rewrite(url, ua):            # правило .nb не сработало: NekoBox получает ссылки с fp
        return 200, {"profile-title": "x"}, (tmp_path / TOKEN).read_text()
    assert served_problems(tmp_path, BASE, TOKEN, UAS, no_rewrite) == [
        "раздача подписки (nekobox): отдаётся не тот файл"]


def test_served_error_does_not_leak_token(tmp_path):
    publish(tmp_path, [out([FP_LINK])], 1, "")

    def down(url, ua):
        raise OSError(f"connect to {url} timed out")
    problems = served_problems(tmp_path, BASE, TOKEN, UAS, down)
    assert len(problems) == 2 and "timed out" in problems[0] and TOKEN not in " ".join(problems)
    (tmp_path / f"{TOKEN}.nb").unlink()           # путь к файлу в pub/ — тоже с токеном
    problems = served_problems(tmp_path, BASE, TOKEN, UAS, lambda url, ua: (200, {"profile-title": "x"}, "x"))[1:]
    assert problems[0].startswith("раздача подписки (nekobox): FileNotFoundError") and TOKEN not in problems[0]


def test_stale_nekobox_variant_is_removed(tmp_path):
    publish(tmp_path, [out([FP_LINK], token="B" * 32)], 1, "")
    publish(tmp_path, [out([FP_LINK])], 1, "")
    assert not (tmp_path / ("B" * 32)).exists() and not (tmp_path / ("B" * 32 + ".nb")).exists()
    assert (tmp_path / f"{TOKEN}.nb").exists()


def test_degraded_output_keeps_previous_file(tmp_path):
    publish(tmp_path, [out(["a", "b", "c", "d"])], 1, "")
    assert publish(tmp_path, [out(["a"], expected=4)], 1, "")[TOKEN] == "kept-previous"
    assert body(tmp_path / TOKEN) == "a\nb\nc\nd"


def test_shrunk_group_is_published(tmp_path):
    publish(tmp_path, [out(["a", "b", "c", "d"])], 1, "")
    assert publish(tmp_path, [out(["a"], expected=1)], 1, "")[TOKEN] == "published"


def test_never_published_group_reports_it(tmp_path):
    assert publish(tmp_path, [out([], expected=4)], 1, "") == {TOKEN: "not-published"}
    assert not (tmp_path / TOKEN).exists()
    assert TOKEN not in (tmp_path / ".htaccess").read_text(encoding="utf-8")


def test_removed_group_file_is_deleted(tmp_path):
    publish(tmp_path, [out(["a"])], 1, "")
    publish(tmp_path, [], 1, "")
    assert not (tmp_path / TOKEN).exists() and (tmp_path / ".htaccess").exists()


def test_header_values_survive_quotes_emoji_newlines(tmp_path):  # Review Focus 2
    publish(tmp_path, [out(["a"], title='"Семья" 🏠', announce='Жмите "обновить"\nсегодня')],
            1, "https://support.example.org/admin")
    ht = (tmp_path / ".htaccess").read_text(encoding="utf-8")
    headers = [link for link in ht.splitlines() if link.strip().startswith("Header set")]
    assert headers and all(link.count('"') == 2 for link in headers)  # одно значение в кавычках
    assert 'support-url "https://support.example.org/admin"' in ht


def test_bad_token_and_unsafe_support_url_rejected(tmp_path):
    with pytest.raises(ValueError):
        publish(tmp_path, [out(["a"], token="../x")], 1, "")
    with pytest.raises(ValueError):
        publish(tmp_path, [out(["a"])], 1, 'https://support.example.org/x"')


def test_support_url_with_trailing_newline_rejected(tmp_path):
    with pytest.raises(ValueError):
        publish(tmp_path, [out(["a"])], 1, "https://support.example.org/x\n")


def test_token_with_trailing_newline_rejected(tmp_path):
    with pytest.raises(ValueError):
        publish(tmp_path, [out(["a"], token="A" * 32 + "\n")], 1, "")


def test_foreign_file_survives_cleanup(tmp_path):
    publish(tmp_path, [out(["a"])], 1, "")
    (tmp_path / "robots.txt").write_text("User-agent: *\nDisallow: /")
    publish(tmp_path, [], 1, "")
    assert (tmp_path / "robots.txt").exists() and not (tmp_path / TOKEN).exists()


def test_percent_in_support_url_escaped(tmp_path):
    publish(tmp_path, [out(["a"])], 1, "https://support.example.org/a%20b")
    ht = (tmp_path / ".htaccess").read_text(encoding="utf-8")
    assert 'support-url "https://support.example.org/a%%20b"' in ht
