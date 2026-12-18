"""Run from a clean virtual environment, outside the source tree."""
from pathlib import Path
import subprocess
import sys
import tempfile
import venv
import argparse
import tarfile
import zipfile


def smoke():
    from fastapi.testclient import TestClient
    from subs import webauth, model
    from subs.export import qr_png
    assert model.snapshot_from_json("{}") == {}
    assert qr_png("wheel").startswith(b"\x89PNG")
    from subs.config import from_env
    from subs.web import app

    assert Path(app.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    cfg = from_env({"SUBS_HOME": str(Path.cwd())})
    cfg.web_auth.parent.mkdir()
    webauth.set_password(cfg.web_auth, "test", "wheel-test", iterations=1000)
    with TestClient(app.create_app(cfg, now=lambda: "2026-12-16T12:00:00")) as client:
        auth = ("test", "wheel-test")
        assert client.post("/settings", auth=auth, headers={"Origin": "http://testserver"},
                           data={"interval_hours": "1"}, follow_redirects=False).status_code == 303
        for path in ("/servers", "/groups/new", "/external", "/revocations", "/checks/channels", "/checks/names", "/", "/settings", "/checks", "/sync", "/traffic", "/static/icon.svg", "/static/apple-touch-icon.png",
                     "/static/onest-latin.woff2", "/static/onest-cyrillic.woff2", "/static/shelves.svg"):
            response = client.get(path, auth=("test", "wheel-test"))
            assert response.status_code == 200 and response.content, path


def build_and_check(workdir=None):
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(dir=workdir) as work:
        directory = Path(work)
        venv.create(directory / "env", with_pip=True)
        windows = sys.platform == "win32"
        scripts = directory / "env" / ("Scripts" if windows else "bin")
        python = scripts / ("python.exe" if windows else "python")

        def run(*cmd):
            subprocess.run(cmd, check=True, cwd=work, timeout=120)

        run(sys.executable, "-m", "build", "--sdist", "--outdir", directory, root)
        archive, = directory.glob("subshelf-*.tar.gz")
        with tarfile.open(archive) as source:
            assert any(n.endswith("/subs/web/app.py") for n in source.getnames())
        run(sys.executable, "-m", "pip", "wheel", "--no-deps", archive)
        wheel, = directory.glob("subshelf-*.whl")
        with zipfile.ZipFile(wheel) as package:
            assert any(n.endswith(".dist-info/licenses/LICENSE") for n in package.namelist())
            for folder in ("subs/web/static", "subs/web/templates"):
                for file in (root / folder).rglob("*"):
                    if file.is_file():
                        assert file.relative_to(root).as_posix() in package.namelist(), file.name
        run(python, "-m", "pip", "install", "--quiet", wheel, "httpx2>=2.18")
        for alias in ("subshelf", "subs"):
            run(scripts / (alias + (".exe" if windows else "")), "--help")
        run(python, "-I", Path(__file__).resolve(), "--installed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--installed", action="store_true")
    parser.add_argument("--workdir", type=Path)
    args = parser.parse_args()
    smoke() if args.installed else build_and_check(args.workdir)
