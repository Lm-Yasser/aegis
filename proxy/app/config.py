"""Runtime configuration for the Zero Trust Access Proxy (AEGIS)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
POLICY_DIR = BASE_DIR / "policies"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    """All tunables live here so nothing is hard-coded deeper in the stack."""

    # --- Secrets -----------------------------------------------------------
    # Dev default exists only so the lab boots out of the box. Anything that
    # leaves a laptop must set AEGIS_SECRET_KEY explicitly.
    secret_key: str = os.getenv("AEGIS_SECRET_KEY", "dev-only-insecure-change-me")

    # --- Session lifetime --------------------------------------------------
    session_ttl_seconds: int = _env_int("AEGIS_SESSION_TTL", 3600)
    # Continuous verification: even a valid session is re-checked this often
    # against live policy, posture and risk. This is the "never trust" clock.
    reverify_interval_seconds: int = _env_int("AEGIS_REVERIFY_INTERVAL", 300)
    mfa_challenge_ttl_seconds: int = _env_int("AEGIS_MFA_TTL", 300)

    # --- Cookies -----------------------------------------------------------
    session_cookie: str = "aegis_session"
    device_cookie: str = "aegis_device"
    cookie_secure: bool = _env_bool("AEGIS_COOKIE_SECURE", False)

    # --- Policy sources ----------------------------------------------------
    policy_file: Path = POLICY_DIR / "policies.yaml"
    identity_file: Path = POLICY_DIR / "identities.yaml"
    device_file: Path = POLICY_DIR / "devices.yaml"
    network_file: Path = POLICY_DIR / "networks.yaml"
    # Hot-reload policy on every request. Great for demos, and it proves the
    # control plane is decoupled from the data plane.
    policy_hot_reload: bool = _env_bool("AEGIS_POLICY_HOT_RELOAD", True)

    # --- Brute force protection -------------------------------------------
    max_failed_logins: int = _env_int("AEGIS_MAX_FAILED_LOGINS", 5)
    lockout_seconds: int = _env_int("AEGIS_LOCKOUT_SECONDS", 300)

    # NOTE: trusted network ranges are no longer configured here. They live in
    # policies/networks.yaml as named zones with trust levels and risk weights,
    # because "on the VPN or not" was too coarse to express the difference
    # between guest wifi and a known-hostile range.

    # --- Audit -------------------------------------------------------------
    audit_log_path: Path = Path(os.getenv("AEGIS_AUDIT_LOG", str(BASE_DIR / "audit.log")))
    audit_to_stdout: bool = _env_bool("AEGIS_AUDIT_STDOUT", True)

    # --- Upstream ----------------------------------------------------------
    upstream_timeout_seconds: float = float(os.getenv("AEGIS_UPSTREAM_TIMEOUT", "15"))

    @property
    def is_dev_secret(self) -> bool:
        return self.secret_key == "dev-only-insecure-change-me"


settings = Settings()
