import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from subs.checks.install import install_core
from subs.config import from_env


def zip_with(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, data)
    return buf.getvalue()


def tar_with(name, data):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def fake_github(asset_name, blob, digest=None):
    if digest is None:
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    release = {"assets": [{"name": asset_name, "browser_download_url": "https://dl.example/x", "digest": digest}]}

    def get(url):
        return json.dumps(release).encode() if "api.github.com" in url else blob
    return get


def test_installs_xray_binary(tmp_path):
    blob = zip_with("xray", b"ELF-xray")
    path = install_core("xray", "26.3.27", tmp_path, get=fake_github("Xray-linux-64.zip", blob))
    assert path == tmp_path / "xray-26.3.27" and path.read_bytes() == b"ELF-xray"


def test_installs_singbox_from_tarball(tmp_path):
    blob = tar_with("sing-box-1.13.16-linux-amd64/sing-box", b"ELF-sb")
    path = install_core("sing-box", "1.13.16", tmp_path,
                        get=fake_github("sing-box-1.13.16-linux-amd64.tar.gz", blob))
    assert path == tmp_path / "sing-box-1.13.16" and path.read_bytes() == b"ELF-sb"


def test_digest_mismatch_refuses_and_writes_nothing(tmp_path):
    blob = zip_with("xray", b"ELF")
    with pytest.raises(ValueError, match="sha256"):
        install_core("xray", "26.3.27", tmp_path,
                     get=fake_github("Xray-linux-64.zip", blob, "sha256:" + "0" * 64))
    assert list(tmp_path.iterdir()) == []


def test_missing_digest_refuses(tmp_path):
    with pytest.raises(ValueError, match="sha256"):
        install_core("xray", "26.3.27", tmp_path, get=fake_github("Xray-linux-64.zip", zip_with("xray", b"x"), ""))


def test_config_paths_for_checks():
    cfg = from_env({"SUBS_HOME": "/srv/subs"})
    assert cfg.checks_db == Path("/srv/subs/data/checks.sqlite")
    assert cfg.status_dir == Path("/srv/subs/status")
    assert cfg.cores_dir == Path("/srv/subs/data/cores")


def test_install_command_digest_failure(tmp_path, monkeypatch, capsys):
    from subs import cli
    from subs.checks import install
    from subs.config import from_env
    monkeypatch.setattr(cli, "from_env", lambda: from_env({"SUBS_HOME": str(tmp_path)}))
    fake = fake_github("Xray-linux-64.zip", zip_with("xray", b"x"), "sha256:" + "0" * 64)
    monkeypatch.setattr(install, "install_core", lambda *args: install_core(*args, get=fake))
    assert cli.main(["check", "install-core", "xray", "1.0"]) == 2
    assert "sha256" in capsys.readouterr().err
