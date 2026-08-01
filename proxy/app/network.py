"""Network zone resolution.

A source address maps to a named zone with a trust level, rather than to a
boolean "is on the VPN". Three things fall out of that:

  * policy can require a specific zone or a minimum trust level;
  * each zone carries its own risk weight, so "guest wifi" and "known Tor exit"
    are not the same thing;
  * zones flagged `require_tunnel` need cryptographic attestation from the VPN
    terminator, not just a plausible source address. Claiming a tunnel address
    without that attestation scores worse than being on the open internet,
    because it is an active spoofing attempt rather than merely untrusted.
"""

from __future__ import annotations

import hmac
import ipaddress
import threading
from dataclasses import dataclass, field
from typing import Any

import yaml

from .config import settings

TRUST_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class NetworkZone:
    id: str
    label: str
    description: str = ""
    cidrs: list[str] = field(default_factory=list)
    vpn: bool = False
    trust: str = "low"
    risk_weight: int = 20
    require_tunnel: bool = False

    @property
    def trust_level(self) -> int:
        return TRUST_ORDER.get(self.trust, 1)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "description": self.description,
            "cidrs": list(self.cidrs),
            "vpn": self.vpn,
            "trust": self.trust,
            "risk_weight": self.risk_weight,
            "require_tunnel": self.require_tunnel,
        }


@dataclass
class ZoneMatch:
    zone: NetworkZone
    client_ip: str
    matched_cidr: str | None = None
    tunnel_verified: bool = False
    # True when the address claimed a tunnel zone but produced no attestation.
    spoofed: bool = False
    effective_weight: int = 0

    @property
    def is_vpn(self) -> bool:
        """A tunnel zone only counts as VPN when attestation actually held."""
        return self.zone.vpn and self.tunnel_verified

    @property
    def trust(self) -> str:
        return "none" if self.spoofed else self.zone.trust

    @property
    def trust_level(self) -> int:
        return 0 if self.spoofed else self.zone.trust_level

    def as_dict(self) -> dict[str, Any]:
        return {
            "zone": self.zone.id,
            "label": self.zone.label,
            "client_ip": self.client_ip,
            "matched_cidr": self.matched_cidr,
            "trust": self.trust,
            "is_vpn": self.is_vpn,
            "tunnel_verified": self.tunnel_verified,
            "spoofed": self.spoofed,
            "risk_weight": self.effective_weight,
        }


class NetworkMap:
    def __init__(self) -> None:
        self._zones: dict[str, NetworkZone] = {}
        self._default_zone: str = "internet"
        self._spoof_penalty: int = 60
        self._mtime: float = 0.0
        self._lock = threading.Lock()
        self.reload(force=True)

    def reload(self, *, force: bool = False) -> None:
        path = settings.network_file
        if not path.exists():
            return
        mtime = path.stat().st_mtime
        if not force and mtime == self._mtime:
            return
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

        zones: dict[str, NetworkZone] = {}
        for zid, entry in (raw.get("zones") or {}).items():
            zones[zid] = NetworkZone(
                id=zid,
                label=entry.get("label", zid),
                description=entry.get("description", ""),
                cidrs=list(entry.get("cidrs", []) or []),
                vpn=bool(entry.get("vpn", False)),
                trust=str(entry.get("trust", "low")).lower(),
                risk_weight=int(entry.get("risk_weight", 20)),
                require_tunnel=bool(entry.get("require_tunnel", False)),
            )

        with self._lock:
            self._zones = zones
            self._default_zone = raw.get("default_zone", "internet")
            self._spoof_penalty = int(raw.get("spoofed_zone_penalty", 60))
            self._mtime = mtime

    def maybe_reload(self) -> None:
        if settings.policy_hot_reload:
            self.reload()

    def all_zones(self) -> list[NetworkZone]:
        self.maybe_reload()
        with self._lock:
            return list(self._zones.values())

    def get(self, zone_id: str) -> NetworkZone | None:
        self.maybe_reload()
        with self._lock:
            return self._zones.get(zone_id)

    def _fallback_zone(self) -> NetworkZone:
        with self._lock:
            zone = self._zones.get(self._default_zone)
        return zone or NetworkZone(id="unknown", label="Unclassified", trust="low", risk_weight=25)

    def resolve(self, client_ip: str, *, tunnel_token: str | None = None) -> ZoneMatch:
        """Map an address to its zone, verifying tunnel attestation if required."""
        self.maybe_reload()
        fallback = self._fallback_zone()

        if not client_ip:
            match = ZoneMatch(zone=fallback, client_ip="")
            match.effective_weight = fallback.risk_weight
            return match

        try:
            address = ipaddress.ip_address(client_ip)
        except ValueError:
            match = ZoneMatch(zone=fallback, client_ip=client_ip)
            match.effective_weight = fallback.risk_weight
            return match

        with self._lock:
            zones = list(self._zones.values())
            spoof_penalty = self._spoof_penalty

        # Most specific prefix wins, so a /24 carve-out beats an enclosing /16.
        best: tuple[int, NetworkZone, str] | None = None
        for zone in zones:
            for cidr in zone.cidrs:
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                if address in network and (best is None or network.prefixlen > best[0]):
                    best = (network.prefixlen, zone, cidr)

        if best is None:
            match = ZoneMatch(zone=fallback, client_ip=client_ip)
            match.effective_weight = fallback.risk_weight
            return match

        _prefix, zone, cidr = best
        match = ZoneMatch(zone=zone, client_ip=client_ip, matched_cidr=cidr)

        if zone.require_tunnel:
            match.tunnel_verified = verify_tunnel_token(tunnel_token, client_ip)
            if not match.tunnel_verified:
                # Claiming a tunnel address with no attestation is an active
                # spoofing attempt, so it scores worse than plain internet.
                match.spoofed = True
                match.effective_weight = spoof_penalty
                return match

        match.effective_weight = zone.risk_weight
        return match


def issue_tunnel_token(client_ip: str) -> str:
    """Attestation the VPN terminator would attach to traffic it forwarded.

    Real deployments derive this from the terminator's own credentials. Here it
    is an HMAC over the peer address keyed by the proxy secret, which is enough
    to prove the token was not minted by the client.
    """
    import hashlib

    return hmac.new(
        settings.secret_key.encode("utf-8"),
        f"tunnel:{client_ip}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]


def verify_tunnel_token(token: str | None, client_ip: str) -> bool:
    if not token:
        return False
    return hmac.compare_digest(token, issue_tunnel_token(client_ip))


networks = NetworkMap()
