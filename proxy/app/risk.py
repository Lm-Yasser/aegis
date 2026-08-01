"""Continuous risk scoring.

Recomputed on *every* request rather than once at login. A session that was
low risk five minutes ago can cross a threshold the moment its source IP jumps
or its device drops out of compliance, and policy reacts immediately.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .config import settings
from .devices import DevicePosture
from .network import ZoneMatch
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


def assess(
    *,
    session: Session | None,
    posture: DevicePosture,
    zone: ZoneMatch,
    username: str | None = None,
    recent_auth_failures: int = 0,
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
    # Location is a risk *signal*, never a gate on its own. The weight comes
    # from the zone map, so guest wifi and a known Tor exit score differently.
    client_ip = zone.client_ip
    if zone.spoofed:
        add(
            "tunnel_attestation_missing",
            zone.effective_weight,
            f"{client_ip} claims the '{zone.zone.id}' tunnel range but presented "
            "no valid attestation",
        )
    elif zone.effective_weight:
        add(
            f"network_zone_{zone.zone.trust}_trust",
            zone.effective_weight,
            f"Source is in '{zone.zone.label}' ({zone.zone.trust} trust)",
        )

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
        # Moving to a less trusted zone mid-session is a stronger signal than
        # simply starting there, and stronger still the further trust falls.
        prior_zones = [z for z in session.seen_zones if z != zone.zone.id]
        if prior_zones:
            drop = session.peak_trust_level - zone.trust_level
            if drop > 0:
                add(
                    "trust_level_drop",
                    15 * drop,
                    f"Session began in a more trusted zone ({', '.join(prior_zones[:3])}) "
                    f"and moved to '{zone.zone.id}'",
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
    # Deliberately absent: there is no `off_hours` risk signal.
    #
    # An earlier version added +10 outside business hours. That put a 10-point
    # band of instability around *every* ceiling in the system: a rule with
    # `max_risk: 70` silently became `max_risk: 60` at night, and combinations
    # sitting inside that band flipped between allow and deny with the clock,
    # without any rule saying so. tests/check_time_stability.py found 68 such
    # combinations.
    #
    # Time-of-day is a policy dimension, not a property of the request's
    # security context. It is expressed as an explicit `hours:` requirement on
    # the rules that want it, where it is declared, auditable, and visible in
    # the decision trace. The risk score measures device, network and session
    # integrity -- things that are true regardless of what time it is.

    score = min(100, sum(s.weight for s in signals))
    return RiskAssessment(score=score, signals=signals)
