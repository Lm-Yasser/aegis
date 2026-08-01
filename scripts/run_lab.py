"""Start the whole lab locally (no Docker required).

    python scripts/run_lab.py

Brings up the three protected upstreams plus the Zero Trust proxy, then waits.
Ctrl+C shuts everything down.

Caveat worth knowing: run this way, the upstreams listen on localhost, so they
are reachable directly (http://127.0.0.1:9001) and the "cannot bypass the
proxy" property is NOT enforced. That guarantee comes from the Docker network
segmentation in docker-compose.yml. This launcher is for developing and
demoing policy behaviour quickly.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROXY_DIR = REPO_ROOT / "proxy"
SERVICES_DIR = REPO_ROOT / "services"

VENV_PY = REPO_ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
PYTHON = str(VENV_PY) if VENV_PY.exists() else sys.executable

UPSTREAMS = [
    ("intranet", 9001),
    ("files", 9002),
    ("admin", 9003),
]
PROXY_PORT = int(os.getenv("ZTAP_PORT", "8080"))


def spawn(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.Popen:
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    return subprocess.Popen(cmd, cwd=str(cwd), env=env, creationflags=creationflags)


def main() -> int:
    if not (PROXY_DIR / "policies" / "identities.yaml").exists():
        print("Identities not seeded yet. Run:  python scripts/seed_identities.py")
        return 1

    procs: list[tuple[str, subprocess.Popen]] = []

    print("=" * 68)
    print("  Zero Trust Lab")
    print("=" * 68)

    for name, port in UPSTREAMS:
        env = {**os.environ, "SERVICE_NAME": name}
        proc = spawn(
            [
                PYTHON, "-m", "uvicorn", "upstream:app",
                "--host", "127.0.0.1", "--port", str(port),
                "--log-level", "warning",
            ],
            cwd=SERVICES_DIR,
            env=env,
        )
        procs.append((f"upstream:{name}", proc))
        print(f"  upstream {name:<9} -> http://127.0.0.1:{port}")

    time.sleep(1.5)

    env = {**os.environ, "PYTHONPATH": str(PROXY_DIR)}
    proxy = spawn(
        [
            PYTHON, "-m", "uvicorn", "app.main:app",
            "--host", "0.0.0.0", "--port", str(PROXY_PORT),
            "--log-level", "warning",
        ],
        cwd=PROXY_DIR,
        env=env,
    )
    procs.append(("proxy", proxy))

    print("-" * 68)
    print(f"  PROXY      -> http://127.0.0.1:{PROXY_PORT}")
    print(f"  Dashboard  -> http://127.0.0.1:{PROXY_PORT}/_ztap/dashboard")
    print("-" * 68)
    print("  Sign in with:  alice / Alice#Lab2026   (employees, platform-admins)")
    print("                 bob   / Bob#Lab2026     (employees, records-team)")
    print("                 carol / Carol#Lab2026   (contractors)")
    print("                 dave  / Dave#Lab2026    (employees, no MFA enrolled)")
    print("=" * 68)
    print("  Ctrl+C to stop.\n")

    try:
        while True:
            for name, proc in procs:
                if proc.poll() is not None:
                    print(f"[!] {name} exited with code {proc.returncode}")
                    raise KeyboardInterrupt
            time.sleep(0.7)
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        for name, proc in procs:
            if proc.poll() is None:
                try:
                    if os.name == "nt":
                        proc.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        proc.terminate()
                except OSError:
                    pass
        time.sleep(1.0)
        for name, proc in procs:
            if proc.poll() is None:
                proc.kill()
        print("Stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
