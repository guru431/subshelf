"""Клиентские ядра проверок: релиз с GitHub, сверка sha256 из API релиза, распаковка.

  python -m subs.checks.install xray 26.3.27
  python -m subs.checks.install sing-box 1.13.16
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import re
import sys
import tempfile
from urllib.parse import urlsplit, urljoin
import tarfile
import zipfile
from pathlib import Path
from typing import Callable

import httpx

from ..http import request

# ядро → (репозиторий, имя файла релиза, путь бинарника в архиве)
ASSETS: dict[str, tuple[str, Callable[[str], str], Callable[[str], str]]] = {
    "xray": ("XTLS/Xray-core", lambda v: "Xray-linux-64.zip", lambda v: "xray"),
    "sing-box": ("SagerNet/sing-box", lambda v: f"sing-box-{v}-linux-amd64.tar.gz",
                 lambda v: f"sing-box-{v}-linux-amd64/sing-box"),
}


MAX_BINARY = 128 << 20


def normalized_version(value):
    version = value.removeprefix("v")
    if not re.fullmatch(r"[0-9]{1,6}(?:[.][0-9]{1,6}){1,3}(?:-[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?", version):
        raise ValueError("Укажите номер версии ядра, например 1.13.16")
    return version


def _get(url: str) -> bytes:
    with httpx.Client(timeout=120, trust_env=False) as client:
        for _ in range(5):
            parts = urlsplit(url)
            if (parts.scheme != "https" or parts.username is not None or parts.port not in (443, None)
                    or parts.hostname not in {"github.com", "api.github.com", "release-assets.githubusercontent.com",
                                              "objects.githubusercontent.com"}):
                raise ValueError("Недопустимый адрес загрузки")
            api = parts.hostname == "api.github.com"
            headers = {"User-Agent": "subshelf-checks"}
            if api and (token := os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")):
                headers["Authorization"] = "Bearer " + token
            response = request(client, "GET", url, headers=headers, limit=4 << 20 if api else MAX_BINARY)
            if response.is_redirect:
                url = urljoin(url, response.headers["location"])
                continue
            response.raise_for_status()
            return response.content
    raise ValueError("Слишком много перенаправлений")


def _extract(blob: bytes, name: str, member: str) -> bytes:
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            if archive.getinfo(member).file_size > MAX_BINARY:
                raise ValueError("Слишком большой файл ядра")
            return archive.read(member)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r|gz") as archive:
        for entry in archive:
            if entry.offset_data + entry.size > MAX_BINARY * 2 or entry.size > MAX_BINARY:
                raise ValueError("Слишком большой архив ядра")
            if entry.name == member and entry.isfile():
                with archive.extractfile(entry) as stream:
                    return stream.read(MAX_BINARY)
    raise ValueError(f"в архиве нет {member}")


def install_core(core: str, version: str, cores_dir: Path, get: Callable[[str], bytes] = _get, *, sha256=None) -> Path:
    version = normalized_version(version)
    machine = platform.machine().lower()
    if get is _get and (sys.platform != "linux" or machine not in {"amd64", "x86_64", "aarch64", "arm64"}):
        raise ValueError("Поддерживается Linux amd64 или arm64")
    repo, asset_name, member = ASSETS[core]
    if machine in {"arm64", "aarch64"}:
        if core == "xray":
            def asset_name(v):
                return "Xray-linux-arm64-v8a.zip"
        else:
            def asset_name(v):
                return f"sing-box-{v}-linux-arm64.tar.gz"

            def member(v):
                return f"sing-box-{v}-linux-arm64/sing-box"
    release = json.loads(get(f"https://api.github.com/repos/{repo}/releases/tags/v{version}"))
    asset = next((a for a in release.get("assets", []) if a.get("name") == asset_name(version)), None)
    if asset is None:
        raise ValueError(f"в релизе v{version} нет {asset_name(version)}")
    digest = "sha256:" + sha256.lower() if sha256 else (asset.get("digest") or "")
    if not digest.startswith("sha256:"):
        raise ValueError("GitHub не отдал sha256 для файла релиза — ставить не буду")
    blob = get(asset["browser_download_url"])
    if hashlib.sha256(blob).hexdigest() != digest.removeprefix("sha256:"):
        raise ValueError("sha256 скачанного файла не совпал с релизом")
    data = _extract(blob, asset_name(version), member(version))
    cores_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = cores_dir / f"{core}-{version}"
    with tempfile.NamedTemporaryFile(dir=cores_dir, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.close()
            os.chmod(tmp.name, 0o755)
            os.replace(tmp.name, target)
        finally:
            tmp.close()
            Path(tmp.name).unlink(missing_ok=True)
    return target


def main(argv=None) -> int:
    from ..config import from_env
    ap = argparse.ArgumentParser(prog="python -m subs.checks.install")
    ap.add_argument("core", choices=sorted(ASSETS))
    ap.add_argument("version")
    a = ap.parse_args(argv)
    print(install_core(a.core, a.version, from_env().cores_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
