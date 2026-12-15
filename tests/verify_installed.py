"""Exercise an installed wheel from outside the checkout's import path.

Usage: python tests/verify_installed.py .venv-install
"""

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


def installed_python(env_dir: Path, *, windows: bool) -> Path:
    scripts = env_dir / ("Scripts" if windows else "bin")
    python = scripts / ("python.exe" if windows else "python")
    # Hosted Windows Python installations put python.exe at their root.
    return env_dir / "python.exe" if windows and not python.is_file() else python


def main():
    env_dir = Path(sys.argv[1]).resolve()
    scripts = env_dir / ("Scripts" if os.name == "nt" else "bin")
    executable = scripts / ("pathdoc.exe" if os.name == "nt" else "pathdoc")
    compatibility_executable = scripts / ("pathdoctor.exe" if os.name == "nt" else "pathdoctor")
    python = installed_python(env_dir, windows=os.name == "nt")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)

    def call(*args):
        return subprocess.run(args, cwd=env_dir, env=env, capture_output=True, text=True, timeout=20, check=True)

    package_path = Path(call(str(python), "-c", "import pathdoctor; print(pathdoctor.__file__)").stdout.strip()).resolve()
    assert env_dir in package_path.parents, "Imported the checkout instead of the installed package"
    assert "check" in call(str(executable), "--help").stdout
    assert call(str(executable), "--version").stdout.strip() == "0.1.0.dev0"
    assert call(str(compatibility_executable), "--version").stdout.strip() == "0.1.0.dev0"
    assert call(str(python), "-c", "from importlib.metadata import metadata; print(metadata('pathdoc')['Name'])").stdout.strip() == "PathDoc"
    doctor = json.loads(call(str(executable), "doctor", "--json").stdout)
    assert doctor["checks"]["network"]["status"] == "not_checked"

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = call(str(executable), "check", f"http://127.0.0.1:{server.server_address[1]}/?secret=hidden", "--json")
        report = json.loads(result.stdout)
        assert report["overall_status"] == "PASS"
        assert [c["category"] for c in report["checks"]] == ["dns", "tcp", "http"]
        assert "hidden" not in result.stdout
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    print(f"Installed package loaded from: {package_path}")
    print("Installed CLI help, version, doctor, and local HTTP diagnostic passed.")


if __name__ == "__main__":
    main()
