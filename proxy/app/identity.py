"""Identity store: users, password verification, TOTP enrolment, lockout.

Passwords use scrypt from the standard library (memory-hard, no third-party
crypto dependency). Verification is constant-time via hmac.compare_digest.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import pyotp
import yaml

from . import audit
from .config import settings

# scrypt cost parameters. n=2**14 keeps lab logins snappy while staying far
# above a plain single-round hash. Production would push n higher.
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_DKLEN = 32


# --------------------------------------------------------------------------
# Password hashing
# --------------------------------------------------------------------------
def hash_password(password: str, *, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_DKLEN
    )
    return "scrypt${}${}".format(
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, salt_b64, hash_b64 = encoded.split("$", 2)
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    try:
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
    except (ValueError, TypeError):
        return False
    candidate = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_DKLEN
    )
    return hmac.compare_digest(candidate, expected)


# --------------------------------------------------------------------------
# User model
# --------------------------------------------------------------------------
@dataclass
class User:
    username: str
    display_name: str
    email: str
    groups: list[str] = field(default_factory=list)
    password_hash: str = ""
    totp_secret: str | None = None
    enabled: bool = True

    @property
    def mfa_enrolled(self) -> bool:
        return bool(self.totp_secret)

    def public(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "groups": list(self.groups),
            "mfa_enrolled": self.mfa_enrolled,
        }


class IdentityStore:
    """Loads users from YAML and tracks failed-login state in memory."""

    def __init__(self) -> None:
        self._users: dict[str, User] = {}
        self._mtime: float = 0.0
        self._lock = threading.Lock()
        # username -> (failure_count, first_failure_epoch, locked_until_epoch)
        self._failures: dict[str, tuple[int, float, float]] = {}
        self.reload(force=True)

    # -- loading -----------------------------------------------------------
    def reload(self, *, force: bool = False) -> None:
        path = settings.identity_file
        if not path.exists():
            return
        mtime = path.stat().st_mtime
        if not force and mtime == self._mtime:
            return
        with path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        users: dict[str, User] = {}
        for entry in raw.get("users", []) or []:
            user = User(
                username=entry["username"],
                display_name=entry.get("display_name", entry["username"]),
                email=entry.get("email", ""),
                groups=list(entry.get("groups", []) or []),
                password_hash=entry.get("password", ""),
                totp_secret=entry.get("totp_secret"),
                enabled=bool(entry.get("enabled", True)),
            )
            users[user.username.lower()] = user
        with self._lock:
            self._users = users
            self._mtime = mtime

    def maybe_reload(self) -> None:
        if settings.policy_hot_reload:
            self.reload()

    # -- lookup ------------------------------------------------------------
    def get(self, username: str) -> User | None:
        self.maybe_reload()
        return self._users.get((username or "").strip().lower())

    def all_users(self) -> list[User]:
        self.maybe_reload()
        return list(self._users.values())

    # -- lockout -----------------------------------------------------------
    def is_locked(self, username: str) -> tuple[bool, float]:
        key = (username or "").strip().lower()
        with self._lock:
            record = self._failures.get(key)
        if not record:
            return False, 0.0
        _count, _first, locked_until = record
        remaining = locked_until - time.time()
        return (remaining > 0), max(0.0, remaining)

    def register_failure(self, username: str) -> None:
        key = (username or "").strip().lower()
        now = time.time()
        with self._lock:
            count, first, locked_until = self._failures.get(key, (0, now, 0.0))
            # Reset the window if the previous burst has aged out.
            if now - first > settings.lockout_seconds:
                count, first = 0, now
            count += 1
            if count >= settings.max_failed_logins:
                locked_until = now + settings.lockout_seconds
            self._failures[key] = (count, first, locked_until)
        if count >= settings.max_failed_logins:
            audit.record(
                "auth.account_locked",
                subject=key,
                failures=count,
                lockout_seconds=settings.lockout_seconds,
            )

    def clear_failures(self, username: str) -> None:
        key = (username or "").strip().lower()
        with self._lock:
            self._failures.pop(key, None)

    def recent_failure_count(self, username: str) -> int:
        key = (username or "").strip().lower()
        now = time.time()
        with self._lock:
            record = self._failures.get(key)
        if not record:
            return 0
        count, first, _ = record
        if now - first > settings.lockout_seconds:
            return 0
        return count

    # -- MFA ---------------------------------------------------------------
    @staticmethod
    def verify_totp(user: User, code: str) -> bool:
        if not user.totp_secret:
            return False
        code = (code or "").strip().replace(" ", "")
        if not code:
            return False
        # valid_window=1 tolerates one 30s step of clock drift either way.
        return pyotp.TOTP(user.totp_secret).verify(code, valid_window=1)

    @staticmethod
    def provisioning_uri(user: User, issuer: str = "AEGIS Lab") -> str | None:
        if not user.totp_secret:
            return None
        return pyotp.TOTP(user.totp_secret).provisioning_uri(
            name=user.email or user.username, issuer_name=issuer
        )

    @staticmethod
    def current_totp(user: User) -> str | None:
        """Lab convenience: show the expected code so the demo needs no phone."""
        if not user.totp_secret:
            return None
        if os.getenv("AEGIS_REVEAL_TOTP", "1").lower() in {"1", "true", "yes"}:
            return pyotp.TOTP(user.totp_secret).now()
        return None


identities = IdentityStore()
