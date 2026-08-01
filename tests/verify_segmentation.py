"""Prove the network segmentation actually holds.

The policy engine decides *whether* a request is allowed. This script checks the
independent control: whether a path exists at all. Run it against a live stack.

    docker compose up -d --build
    python tests/verify_segmentation.py

Every check is a claim the README makes, tested rather than asserted. Exit code
is non-zero if any of them fails.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

GREEN, RED, DIM, RESET = "\033[32m", "\033[31m", "\033[2m", "\033[0m"
if os.name == "nt":
    os.system("")

SEGMENTS = ["intranet", "files", "admin"]
UPSTREAM_PORT = 9000
PROBE_TIMEOUT = 4

results: list[tuple[bool, str, str]] = []


def compose(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,  # callers inspect returncode; a failed probe is a result
    )


def probe_from(container: str, host: str, port: int) -> tuple[bool, str]:
    """Attempt a TCP connect from inside `container`. True means it connected."""
    script = (
        "import socket,sys\n"
        f"try:\n"
        f"    socket.create_connection(({host!r}, {port}), {PROBE_TIMEOUT}).close()\n"
        "    print('CONNECTED')\n"
        "except Exception as exc:\n"
        "    print(f'BLOCKED:{type(exc).__name__}')\n"
    )
    proc = compose("exec", "-T", container, "python", "-c", script, timeout=PROBE_TIMEOUT + 25)
    out = (proc.stdout or "").strip() + (proc.stderr or "").strip()
    return out.startswith("CONNECTED"), out or "no output"


def check(passed: bool, title: str, detail: str) -> None:
    results.append((passed, title, detail))
    mark = f"{GREEN}PASS{RESET}" if passed else f"{RED}FAIL{RESET}"
    print(f"  {mark}  {title}")
    print(f"        {DIM}{detail}{RESET}")


def main() -> int:
    probe = compose("ps", "--format", "json", timeout=30)
    if probe.returncode != 0:
        print(f"{RED}docker compose is not available or the stack is not up.{RESET}")
        print(probe.stderr.strip())
        return 2

    # Compose changed this format: older versions emit one JSON object per
    # line, newer ones a single JSON array. Accept both.
    running: list[str] = []
    raw_output = (probe.stdout or "").strip()
    try:
        parsed = json.loads(raw_output)
        entries = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        entries = []
        for raw_line in raw_output.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    for entry in entries:
        if isinstance(entry, dict) and entry.get("State") == "running":
            running.append(entry.get("Service", ""))

    missing = [s for s in [*SEGMENTS, "proxy"] if s not in running]
    if missing:
        print(f"{RED}Not running: {', '.join(missing)}{RESET}")
        print("Start the stack first:  docker compose up -d --build")
        return 2

    print("=" * 78)
    print("  Network segmentation checks")
    print("=" * 78)
    print()

    # -- 1. Upstreams must not be reachable from the host --------------------
    print(f"{DIM}  -- No upstream is exposed to the host --{RESET}")
    for service in SEGMENTS:
        reachable = False
        detail = ""
        for port in (UPSTREAM_PORT, 9001, 9002, 9003):
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/__health", timeout=2
                ) as response:
                    body = response.read(200).decode("utf-8", "replace")
                if f'"{service}"' in body:
                    reachable, detail = True, f"answered on host port {port}"
                    break
            except (urllib.error.URLError, OSError, TimeoutError):
                continue
        check(
            not reachable,
            f"'{service}' publishes no host port",
            detail or "no host port answers for this service",
        )

    # -- 2. No lateral path between segments ---------------------------------
    print()
    print(f"{DIM}  -- No layer-3 path between segments (lateral movement) --{RESET}")
    for source in SEGMENTS:
        for target in SEGMENTS:
            if source == target:
                continue
            connected, raw = probe_from(source, target, UPSTREAM_PORT)
            check(
                not connected,
                f"'{source}' cannot reach '{target}'",
                f"probe result: {raw.splitlines()[-1] if raw else 'n/a'}",
            )

    # -- 3. Segments have no outbound internet -------------------------------
    print()
    print(f"{DIM}  -- Segments are `internal: true`: no egress for callbacks --{RESET}")
    for service in SEGMENTS:
        connected, raw = probe_from(service, "1.1.1.1", 443)
        check(
            not connected,
            f"'{service}' has no outbound internet route",
            f"probe result: {raw.splitlines()[-1] if raw else 'n/a'}",
        )

    # -- 4. The proxy is the one component that bridges everything -----------
    print()
    print(f"{DIM}  -- The proxy is the only bridge into every segment --{RESET}")
    for service in SEGMENTS:
        connected, raw = probe_from("proxy", service, UPSTREAM_PORT)
        check(
            connected,
            f"proxy reaches '{service}'",
            f"probe result: {raw.splitlines()[-1] if raw else 'n/a'}",
        )

    # -- 5. The proxy itself is published ------------------------------------
    print()
    print(f"{DIM}  -- The proxy is the only published entry point --{RESET}")
    try:
        with urllib.request.urlopen("http://127.0.0.1:8080/_aegis/health", timeout=4) as response:
            health = json.loads(response.read().decode())
        check(
            health.get("status") == "ok",
            "proxy answers on the host at :8080",
            f"resources={health.get('resources')} rules={health.get('rules')}",
        )
    except (urllib.error.URLError, OSError, ValueError) as exc:
        check(False, "proxy answers on the host at :8080", f"{type(exc).__name__}: {exc}")

    # -- 6. The control plane is not open to the world -----------------------
    print()
    print(f"{DIM}  -- Control-plane endpoints require authentication --{RESET}")
    for endpoint in ("/_aegis/audit", "/_aegis/policy", "/_aegis/zones", "/_aegis/sessions"):
        status = None
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:8080{endpoint}", timeout=4) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        except (urllib.error.URLError, OSError) as exc:
            status = f"{type(exc).__name__}"
        check(
            status in (401, 403),
            f"anonymous GET {endpoint} is refused",
            f"HTTP {status}" + ("" if status in (401, 403) else "  <-- exposed"),
        )

    # A real signing key is read from the container environment rather than
    # published on a health endpoint, which has no business advertising it.
    env_probe = compose("exec", "-T", "proxy", "printenv", "AEGIS_SECRET_KEY", timeout=25)
    secret = (env_probe.stdout or "").strip()
    check(
        bool(secret) and secret != "dev-only-insecure-change-me",
        "proxy is running with a real signing key",
        "AEGIS_SECRET_KEY came through from .env"
        if secret and secret != "dev-only-insecure-change-me"
        else "still on the built-in development key",
    )

    # -- Report ---------------------------------------------------------------
    print()
    print("-" * 78)
    passed = sum(1 for ok, _, _ in results if ok)
    total = len(results)
    colour = GREEN if passed == total else RED
    print(f"  {colour}{passed}/{total} segmentation checks held.{RESET}")
    if passed == total:
        print(f"  {DIM}Authorization and reachability are enforced independently.{RESET}")
    print("=" * 78)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
