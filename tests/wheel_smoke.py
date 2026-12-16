"""Run from a clean virtual environment, outside the source tree."""
from pathlib import Path
import subprocess
import sys
import tempfile
import venv


def smoke():
    from fastapi.testclient import TestClient
    from subs import webauth
    from subs.config import from_env
    from subs.web import app

    assert Path(app.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    cfg = from_env({"SUBS_HOME": str(Path.cwd())})
    cfg.web_auth.parent.mkdir()
    webauth.set_password(cfg.web_auth, "test", "wheel-test", iterations=1000)
    with TestClient(app.create_app(cfg, now=lambda: "2026-12-16T12:00:00")) as client:
        for path in ("/", "/settings", "/checks", "/sync", "/traffic", "/static/icon.svg", "/static/apple-touch-icon.png",
                     "/static/onest-latin.woff2", "/static/onest-cyrillic.woff2", "/static/shelves.svg"):
            response = client.get(path, auth=("test", "wheel-test"))
            assert response.status_code == 200 and response.content, path


def build_and_check():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        assert not directory.is_relative_to(root)
        venv.create(directory / "env", with_pip=True)
        windows = sys.platform == "win32"
        scripts = directory / "env" / ("Scripts" if windows else "bin")
        python = scripts / ("python.exe" if windows else "python")

        def run(*cmd):
            subprocess.run(cmd, check=True, cwd=work, timeout=120)

        run(sys.executable, "-m", "pip", "wheel", "--no-deps", root)
        wheel, = directory.glob("subshelf-*.whl")
        run(python, "-m", "pip", "install", "--quiet", wheel, "httpx2")
        for alias in ("subshelf", "subs"):
            run(scripts / (alias + (".exe" if windows else "")), "--help")
        run(python, "-I", Path(__file__).resolve(), "--installed")


if __name__ == "__main__":
    smoke() if "--installed" in sys.argv else build_and_check()
