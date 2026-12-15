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
import tarfile
import zipfile
from pathlib import Path
from typing import Callable

import httpx

# ядро → (репозиторий, имя файла релиза, путь бинарника в архиве)
ASSETS: dict[str, tuple[str, Callable[[str], str], Callable[[str], str]]] = {
    "xray": ("XTLS/Xray-core", lambda v: "Xray-linux-64.zip", lambda v: "xray"),
    "sing-box": ("SagerNet/sing-box", lambda v: f"sing-box-{v}-linux-amd64.tar.gz",
                 lambda v: f"sing-box-{v}-linux-amd64/sing-box"),
}


def _get(url: str) -> bytes:
    r = httpx.get(url, follow_redirects=True, timeout=120,
                  headers={"Accept": "application/vnd.github+json", "User-Agent": "subs-checks"})
    r.raise_for_status()
    return r.content


def _extract(blob: bytes, name: str, member: str) -> bytes:
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            return z.read(member)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
        f = t.extractfile(member)
        if f is None:
            raise ValueError(f"в архиве нет {member}")
        return f.read()


def install_core(core: str, version: str, cores_dir: Path, get: Callable[[str], bytes] = _get) -> Path:
    repo, asset_name, member = ASSETS[core]
    release = json.loads(get(f"https://api.github.com/repos/{repo}/releases/tags/v{version}"))
    asset = next((a for a in release.get("assets", []) if a.get("name") == asset_name(version)), None)
    if asset is None:
        raise ValueError(f"в релизе v{version} нет {asset_name(version)}")
    digest = asset.get("digest") or ""
    if not digest.startswith("sha256:"):
        raise ValueError("GitHub не отдал sha256 для файла релиза — ставить не буду")
    blob = get(asset["browser_download_url"])
    if hashlib.sha256(blob).hexdigest() != digest.removeprefix("sha256:"):
        raise ValueError("sha256 скачанного файла не совпал с релизом")
    data = _extract(blob, asset_name(version), member(version))
    cores_dir.mkdir(parents=True, exist_ok=True)
    target = cores_dir / f"{core}-{version}"
    tmp = target.with_name(f".{target.name}.tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, target)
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
