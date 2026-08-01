"""Session management.

Design note: the cookie carries only an opaque, HMAC-signed session id. All
mutable state lives server-side. That combination buys two things a plain
stateless JWT cannot:

  * instant revocation -- killing a session takes effect on the very next
    request, which matters when you assume breach;
  * continuous verification -- the proxy can stamp `last_verified_at` and
    re-run policy without minting a new token on every hop.
"""

from __future__ import annotations

import base64
import hmac
import hashlib
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .config import settings


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def sign_sid(sid: str) -> str:
    """Return `sid.signature`, so a tampered or guessed sid is rejected early."""
    mac = hmac.new(settings.secret_key.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256)
    return f"{sid}.{_b64u(mac.digest())}"


def unsign_sid(token: str) -> str | None:
    if not token or "." not in token:
        return None
    sid, _, sig = token.rpartition(".")
    if not sid or not sig:
        return None
    expected = hmac.new(
        settings.secret_key.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256
    )
    if not hmac.compare_digest(_b64u(expected.digest()), sig):
        return None
    return sid


@dataclass
class Session:
    sid: str
    username: str
    created_at: float
    expires_at: float
    device_id: str
    ip: str
    user_agent: str = ""
    # False until a TOTP code is accepted. A session can exist without MFA --
    # policy then decides whether that is enough for the resource requested.
    mfa_satisfied: bool = False
    mfa_at: float = 0.0
    # Authentication Methods References, mirroring the OIDC `amr` claim.
    amr: list[str] = field(default_factory=list)
    last_verified_at: float = 0.0
    revoked: bool = False
    revoked_reason: str = ""
    # Every IP this session has been seen from, used to spot session hijacking.
    seen_ips: list[str] = field(default_factory=list)
    # Zone history, so a mid-session move to less trusted ground is visible.
    seen_zones: list[str] = field(default_factory=list)
    peak_trust_level: int = 0

    @property
    def expired(self) -> bool:
        return time.time() >= self.expires_at

    @property
    def active(self) -> bool:
        return not self.revoked and not self.expired

    @property
    def age_seconds(self) -> float:
        return time.time() - self.created_at

    @property
    def needs_reverification(self) -> bool:
        return (time.time() - self.last_verified_at) >= settings.reverify_interval_seconds

    def public(self) -> dict[str, Any]:
        return {
            "sid": self.sid[:8] + "...",
            "username": self.username,
            "mfa_satisfied": self.mfa_satisfied,
            "amr": list(self.amr),
            "device_id": self.device_id,
            "ip": self.ip,
            "seen_ips": list(self.seen_ips),
            "seen_zones": list(self.seen_zones),
            "age_seconds": round(self.age_seconds, 1),
            "expires_in": round(max(0.0, self.expires_at - time.time()), 1),
            "revoked": self.revoked,
        }


class SessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(
        self,
        *,
        username: str,
        device_id: str,
        ip: str,
        user_agent: str = "",
        amr: list[str] | None = None,
        mfa_satisfied: bool = False,
        zone_id: str = "",
        trust_level: int = 0,
    ) -> Session:
        now = time.time()
        sid = secrets.token_urlsafe(32)
        session = Session(
            sid=sid,
            username=username,
            created_at=now,
            expires_at=now + settings.session_ttl_seconds,
            device_id=device_id,
            ip=ip,
            user_agent=user_agent,
            mfa_satisfied=mfa_satisfied,
            mfa_at=now if mfa_satisfied else 0.0,
            amr=list(amr or ["pwd"]),
            last_verified_at=now,
            seen_ips=[ip] if ip else [],
            seen_zones=[zone_id] if zone_id else [],
            peak_trust_level=trust_level,
        )
        with self._lock:
            self._sessions[sid] = session
        return session

    def get(self, sid: str | None) -> Session | None:
        if not sid:
            return None
        with self._lock:
            return self._sessions.get(sid)

    def get_by_cookie(self, cookie_value: str | None) -> Session | None:
        if not cookie_value:
            return None
        sid = unsign_sid(cookie_value)
        return self.get(sid)

    def touch(
        self, session: Session, ip: str, zone_id: str = "", trust_level: int | None = None
    ) -> None:
        """Record this request against the session (continuous verification)."""
        with self._lock:
            session.last_verified_at = time.time()
            if ip and ip not in session.seen_ips:
                session.seen_ips.append(ip)
            if zone_id and zone_id not in session.seen_zones:
                session.seen_zones.append(zone_id)
            # Peak trust only ever rises, so a drop stays visible for the rest
            # of the session rather than being erased by the new lower value.
            if trust_level is not None and trust_level > session.peak_trust_level:
                session.peak_trust_level = trust_level

    def satisfy_mfa(self, session: Session) -> None:
        with self._lock:
            session.mfa_satisfied = True
            session.mfa_at = time.time()
            if "totp" not in session.amr:
                session.amr.append("totp")

    def revoke(self, sid: str, reason: str = "manual") -> bool:
        with self._lock:
            session = self._sessions.get(sid)
            if not session or session.revoked:
                return False
            session.revoked = True
            session.revoked_reason = reason
            return True

    def revoke_user(self, username: str, reason: str = "manual") -> int:
        count = 0
        with self._lock:
            for session in self._sessions.values():
                if session.username == username and not session.revoked:
                    session.revoked = True
                    session.revoked_reason = reason
                    count += 1
        return count

    def active_sessions(self) -> list[Session]:
        with self._lock:
            return [s for s in self._sessions.values() if s.active]

    def purge_expired(self) -> int:
        now = time.time()
        with self._lock:
            dead = [sid for sid, s in self._sessions.items() if now >= s.expires_at]
            for sid in dead:
                del self._sessions[sid]
        return len(dead)


sessions = SessionStore()
