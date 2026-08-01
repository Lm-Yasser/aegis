"""Continuous risk scoring.

Recomputed on *every* request rather than once at login. A session that was
low risk five minutes ago can cross a threshold the moment its source IP jumps
or its device drops out of compliance, and policy reacts immediately.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .config import settings
from .devices import DevicePosture
from .session import Session


@dataclass
class RiskSignal:
    name: str
    weight: int
    detail: str


@dataclass
class RiskAssessment:
    score: int
    signals: list[RiskSignal] = field(default_factory=list)

    @property
    def band(self) -> str:
        if self.score >= 75:
            return "critical"
        if self.score >= 50:
            return "high"
        if self.score >= 25:
            return "medium"
        return "low"

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "band": self.band,
            "signals": [
                {"name": s.name, "weight": s.weight, "detail": s.detail} for s in self.signals
            ],
        }


def ip_in_vpn(ip: str) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in settings.vpn_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def assess(
    *,
    session: Session | None,
    posture: DevicePosture,
    client_ip: str,
    username: str | None = None,
    recent_auth_failures: int = 0,
    now: datetime | None = None,
) -> RiskAssessment:
    signals: list[RiskSignal] = []

    def add(name: str, weight: int, detail: str) -> None:
        if weight:
            signals.append(RiskSignal(name=name, weight=weight, detail=detail))

    # -- Device posture ----------------------------------------------------
    if not posture.known:
        add("device_unregistered", 35, f"Device '{posture.device_id}' is not in the inventory")
    else:
        if not posture.managed:
            add("device_unmanaged", 20, "Device is not enrolled in management")
        if not posture.disk_encryption:
            add("no_disk_encryption", 10, "Disk encryption is off")
        if not posture.patched:
            add("device_unpatched", 15, "Device is missing security patches")
        if not posture.edr:
            add("no_edr", 10, "No endpoint detection agent reporting")

    # A managed device used by someone other than its registered owner is a
    # strong theft / shared-credential indicator.
    subject = username or (session.username if session else None)
    if posture.known and posture.owner and subject and posture.owner != subject:
        add(
            "device_owner_mismatch",
            30,
            f"Device belongs to '{posture.owner}' but is used by '{subject}'",
        )

    # -- Network location --------------------------------------------------
    # Being off-VPN is a risk *signal*, never a hard gate on its own.
    if not ip_in_vpn(client_ip):
        add("off_trusted_network", 15, f"Client {client_ip} is outside the VPN ranges")

    # -- Session integrity -------------------------------------------------
    if session:
        if not session.mfa_satisfied:
            add("mfa_not_satisfied", 20, "Session has not completed a second factor")
        other_ips = [ip for ip in session.seen_ips if ip != client_ip]
        if other_ips:
            add(
                "session_ip_change",
                40,
                f"Session previously seen from {', '.join(other_ips[:3])}",
            )
        if session.age_seconds > settings.session_ttl_seconds * 0.75:
            add("session_near_expiry", 5, "Session is late in its lifetime")

    # -- Authentication history -------------------------------------------
    if recent_auth_failures:
        add(
            "recent_auth_failures",
            min(20, recent_auth_failures * 5),
            f"{recent_auth_failures} recent failed login(s) for this account",
        )

    # -- Temporal ----------------------------------------------------------
    moment = now or datetime.now()
    if moment.hour < 7 or moment.hour >= 20:
        add("off_hours", 10, f"Access at {moment.strftime('%H:%M')} is outside business hours")

    score = min(100, sum(s.weight for s in signals))
    return RiskAssessment(score=score, signals=signals)
