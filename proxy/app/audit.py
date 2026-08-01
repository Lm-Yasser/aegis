"""Structured audit logging.

Zero Trust assumes breach, so every authorization decision has to be
reconstructable after the fact. Each entry is a single JSON object per line
(JSONL) which Promtail/Loki can ingest without any parsing rules.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque

from .config import settings

_lock = threading.Lock()

# In-memory ring buffer powering the live dashboard at /_aegis/audit. The file
# on disk remains the source of truth; this is only for the demo UI.
_recent: Deque[dict[str, Any]] = deque(maxlen=500)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def record(event: str, **fields: Any) -> dict[str, Any]:
    """Write one audit event and return it."""
    entry: dict[str, Any] = {
        "ts": _now_iso(),
        "epoch": round(time.time(), 3),
        "event": event,
        **fields,
    }

    line = json.dumps(entry, default=str, sort_keys=False)

    with _lock:
        _recent.append(entry)
        try:
            settings.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with settings.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:  # never let audit failure take down the proxy
            print(f"[aegis] audit write failed: {exc}", file=sys.stderr)

        if settings.audit_to_stdout:
            print(line, flush=True)

    return entry


def recent(limit: int = 100, event_prefix: str | None = None) -> list[dict[str, Any]]:
    with _lock:
        items = list(_recent)
    if event_prefix:
        items = [i for i in items if str(i.get("event", "")).startswith(event_prefix)]
    return items[-limit:][::-1]


def stats() -> dict[str, int]:
    """Aggregate counters for the dashboard tiles."""
    with _lock:
        items = list(_recent)
    allowed = sum(1 for i in items if i.get("event") == "access.allow")
    denied = sum(1 for i in items if i.get("event") == "access.deny")
    stepup = sum(1 for i in items if i.get("event") == "access.step_up_required")
    auth_fail = sum(1 for i in items if i.get("event") == "auth.login_failed")
    return {
        "total": len(items),
        "allowed": allowed,
        "denied": denied,
        "step_up": stepup,
        "auth_failures": auth_fail,
    }
