"""Device inventory and posture.

In a real deployment posture comes from an MDM/EDR agent (Intune, Jamf,
CrowdStrike...). The lab models the same contract with a signed registry: a
client presents a device id, the proxy looks up its attested posture, and an
unknown device is treated as unmanaged rather than being trusted by default.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field, replace
from typing import Any

import yaml

from .config import settings

# Posture attributes an operator can flip at runtime from the control centre.
OVERRIDABLE = ("managed", "disk_encryption", "patched", "edr", "quarantined")


@dataclass
class DevicePosture:
    device_id: str
    label: str = "Unknown device"
    owner: str | None = None
    os: str = "unknown"
    managed: bool = False
    disk_encryption: bool = False
    patched: bool = False
    edr: bool = False
    known: bool = False
    # Set by incident response. A quarantined device is refused everywhere,
    # regardless of who is holding it or how strong their authentication is.
    quarantined: bool = False

    @property
    def compliant(self) -> bool:
        """Fully compliant means every attested control is in place."""
        return (
            self.managed
            and self.disk_encryption
            and self.patched
            and self.edr
            and not self.quarantined
        )

    def failing_controls(self) -> list[str]:
        missing = []
        if self.quarantined:
            missing.append("quarantined")
        if not self.managed:
            missing.append("managed")
        if not self.disk_encryption:
            missing.append("disk_encryption")
        if not self.patched:
            missing.append("patched")
        if not self.edr:
            missing.append("edr")
        return missing

    def as_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "label": self.label,
            "owner": self.owner,
            "os": self.os,
            "known": self.known,
            "managed": self.managed,
            "disk_encryption": self.disk_encryption,
            "patched": self.patched,
            "edr": self.edr,
            "quarantined": self.quarantined,
            "compliant": self.compliant,
            "failing_controls": self.failing_controls(),
        }


UNKNOWN_DEVICE_PREFIX = "unregistered"


class DeviceRegistry:
    def __init__(self) -> None:
        self._devices: dict[str, DevicePosture] = {}
        # Runtime posture changes, as an MDM push would arrive. Held separately
        # from the inventory so the YAML stays the declared baseline and
        # overrides can be dropped in one call.
        self._overrides: dict[str, dict[str, bool]] = {}
        self._mtime: float = 0.0
        self._lock = threading.Lock()
        self.reload(force=True)

    # -- runtime overrides -------------------------------------------------
    def set_override(self, device_id: str, attribute: str, value: bool) -> bool:
        if attribute not in OVERRIDABLE:
            return False
        with self._lock:
            self._overrides.setdefault(device_id, {})[attribute] = bool(value)
        return True

    def clear_overrides(self, device_id: str | None = None) -> int:
        with self._lock:
            if device_id is None:
                count = len(self._overrides)
                self._overrides.clear()
                return count
            return 1 if self._overrides.pop(device_id, None) is not None else 0

    def overrides_for(self, device_id: str) -> dict[str, bool]:
        with self._lock:
            return dict(self._overrides.get(device_id, {}))

    def all_overrides(self) -> dict[str, dict[str, bool]]:
        with self._lock:
            return {k: dict(v) for k, v in self._overrides.items()}

    def _apply_overrides(self, posture: DevicePosture) -> DevicePosture:
        overrides = self.overrides_for(posture.device_id)
        if not overrides:
            return posture
        return replace(posture, **overrides)

    def reload(self, *, force: bool = False) -> None:
        path = settings.device_file
        if not path.exists():
            return
        mtime = path.stat().st_mtime
        if not force and mtime == self._mtime:
            return
        with path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        devices: dict[str, DevicePosture] = {}
        for entry in raw.get("devices", []) or []:
            posture = DevicePosture(
                device_id=str(entry["id"]),
                label=entry.get("label", entry["id"]),
                owner=entry.get("owner"),
                os=entry.get("os", "unknown"),
                managed=bool(entry.get("managed", False)),
                disk_encryption=bool(entry.get("disk_encryption", False)),
                patched=bool(entry.get("patched", False)),
                edr=bool(entry.get("edr", False)),
                quarantined=bool(entry.get("quarantined", False)),
                known=True,
            )
            devices[posture.device_id] = posture
        with self._lock:
            self._devices = devices
            self._mtime = mtime

    def maybe_reload(self) -> None:
        if settings.policy_hot_reload:
            self.reload()

    def lookup(self, device_id: str | None) -> DevicePosture:
        """Never fail open: an unrecognised device gets the weakest posture."""
        self.maybe_reload()
        if not device_id:
            return DevicePosture(device_id=f"{UNKNOWN_DEVICE_PREFIX}:none", label="No device id")
        with self._lock:
            found = self._devices.get(device_id)
        if found:
            return self._apply_overrides(found)
        return DevicePosture(device_id=device_id, label="Unregistered device")

    def all_devices(self) -> list[DevicePosture]:
        self.maybe_reload()
        with self._lock:
            devices = list(self._devices.values())
        return [self._apply_overrides(d) for d in devices]

    def owned_by(self, username: str) -> list[DevicePosture]:
        return [d for d in self.all_devices() if d.owner == username]


devices = DeviceRegistry()
