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

import functools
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
PROXY_PORT = int(os.getenv("AEGIS_PORT", "8080"))


# Children always write to the log file rather than inheriting our handles.
# Launched from the Start Menu shortcut there is no console at all, and an
# inherited invalid handle makes uvicorn die on startup with nothing to show
# for it. A log file works identically in both modes and leaves something to
# read afterwards.
LOG_PATH = REPO_ROOT / "aegis.log"

@functools.cache
def child_output():
    """Single append handle shared by every child, opened on first use."""
    return LOG_PATH.open("a", encoding="utf-8", buffering=1)


def emit(message: str) -> None:
    child_output().write(message + "\n")
    try:
        if sys.stdout is not None:
            print(message, flush=True)
    except (OSError, ValueError):
        pass  # no usable console; the log already has it


def spawn(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.Popen:
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    out = child_output()
    return subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        creationflags=creationflags,
        stdout=out,
        stderr=subprocess.STDOUT,
    )


def main() -> int:
    if not (PROXY_DIR / "policies" / "identities.yaml").exists():
        emit("Identities not seeded yet. Run:  python scripts/seed_identities.py")
        return 1

    procs: list[tuple[str, subprocess.Popen]] = []

    emit("=" * 68)
    emit("  AEGIS - Access Enforcement Gateway for Identity & Segmentation")
    emit("=" * 68)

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
        emit(f"  upstream {name:<9} -> http://127.0.0.1:{port}")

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

    emit("-" * 68)
    emit(f"  PROXY      -> http://127.0.0.1:{PROXY_PORT}")
    emit(f"  Dashboard  -> http://127.0.0.1:{PROXY_PORT}/_aegis/dashboard")
    emit("-" * 68)
    emit("  Sign in with:  alice / Alice#Lab2026   (employees, platform-admins)")
    emit("                 bob   / Bob#Lab2026     (employees, records-team)")
    emit("                 carol / Carol#Lab2026   (contractors)")
    emit("                 dave  / Dave#Lab2026    (employees, no MFA enrolled)")
    emit("=" * 68)
    emit(f"  Log: {LOG_PATH}")

    try:
        while True:
            for name, proc in procs:
                if proc.poll() is not None:
                    emit(f"[!] {name} exited with code {proc.returncode}")
                    raise KeyboardInterrupt
            time.sleep(0.7)
    except KeyboardInterrupt:
        emit("Shutting down...")
    finally:
        for _name, proc in procs:
            if proc.poll() is None:
                try:
                    if os.name == "nt":
                        proc.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        proc.terminate()
                except OSError:
                    pass
        time.sleep(1.0)
        for _name, proc in procs:
            if proc.poll() is None:
                proc.kill()
        emit("Stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
