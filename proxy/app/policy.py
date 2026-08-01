"""Declarative policy engine.

Semantics, in order:

  1. Default deny. A request that matches no rule is refused.
  2. Explicit deny always wins over any allow, regardless of ordering.
  3. An allow rule only grants access if *every* requirement attached to it is
     satisfied (identity, MFA, risk ceiling, device posture, network, hours).
  4. If the sole unmet requirement is a second factor, the engine returns
     `step_up` instead of `deny` so the proxy can challenge rather than reject.

Every evaluation produces a full trace, so an audit entry can answer "why was
this allowed/denied?" without re-running anything.
"""

from __future__ import annotations

import fnmatch
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, time as dtime
from typing import Any, Iterable

import yaml

from .config import settings
from .devices import DevicePosture
from .network import TRUST_ORDER, ZoneMatch
from .risk import RiskAssessment

ALLOW = "allow"
DENY = "deny"
STEP_UP = "step_up"

# Shell-style ${VAR:-default} interpolation, so environment-specific values
# (upstream addresses, business-hours windows) stay out of the policy file.
_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def interpolate_env(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name, default = match.group(1), match.group(2)
        return os.getenv(name, default if default is not None else "")

    return _ENV_PATTERN.sub(replace, text)


# --------------------------------------------------------------------------
# Model
# --------------------------------------------------------------------------
@dataclass
class Resource:
    id: str
    upstream: str
    path_prefix: str = ""
    hosts: list[str] = field(default_factory=list)
    sensitivity: str = "medium"
    description: str = ""
    strip_prefix: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "upstream": self.upstream,
            "path_prefix": self.path_prefix,
            "hosts": list(self.hosts),
            "sensitivity": self.sensitivity,
            "description": self.description,
        }


@dataclass
class Rule:
    id: str
    effect: str
    resources: list[str] = field(default_factory=list)
    subjects: dict[str, Any] = field(default_factory=dict)
    methods: list[str] = field(default_factory=lambda: ["*"])
    paths: list[str] = field(default_factory=lambda: ["*"])
    # `when` gates whether the rule applies at all; `require` are the
    # conditions an applicable allow rule must satisfy to actually grant.
    # A deny rule uses `when` to express conditional denial.
    when: dict[str, Any] = field(default_factory=dict)
    require: dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass
class RequestContext:
    method: str
    path: str
    username: str | None
    groups: list[str]
    authenticated: bool
    mfa_satisfied: bool
    mfa_age_seconds: float
    risk: RiskAssessment
    posture: DevicePosture
    zone: ZoneMatch
    now: datetime = field(default_factory=datetime.now)

    @property
    def client_ip(self) -> str:
        return self.zone.client_ip

    @property
    def on_vpn(self) -> bool:
        return self.zone.is_vpn


@dataclass
class RuleTrace:
    rule_id: str
    effect: str
    matched: bool
    unmet: list[str] = field(default_factory=list)
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "effect": self.effect,
            "matched": self.matched,
            "unmet": list(self.unmet),
            "note": self.note,
        }


@dataclass
class Decision:
    effect: str
    reason: str
    resource_id: str | None = None
    rule_id: str | None = None
    unmet: list[str] = field(default_factory=list)
    trace: list[RuleTrace] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.effect == ALLOW

    def as_dict(self) -> dict[str, Any]:
        return {
            "effect": self.effect,
            "reason": self.reason,
            "resource": self.resource_id,
            "rule": self.rule_id,
            "unmet": list(self.unmet),
            "trace": [t.as_dict() for t in self.trace],
        }


# --------------------------------------------------------------------------
# Requirement checks
# --------------------------------------------------------------------------
def _parse_hours(window: str) -> tuple[dtime, dtime] | None:
    try:
        start_s, end_s = window.split("-", 1)
        sh, sm = (int(p) for p in start_s.strip().split(":", 1))
        eh, em = (int(p) for p in end_s.strip().split(":", 1))
        return dtime(sh, sm), dtime(eh, em)
    except (ValueError, AttributeError):
        return None


def _check_network(requirement: Any, ctx: RequestContext) -> list[str]:
    """Evaluate a `network:` requirement.

    Two accepted forms:

        network: [vpn]                    # shorthand: any attested VPN zone
        network:                          # explicit
          zones: [corporate-vpn]
          min_trust: high
          tunnel_verified: true
    """
    if not requirement:
        return []

    unmet: list[str] = []

    if isinstance(requirement, list):
        wanted = {str(n).lower() for n in requirement}
        if "any" in wanted:
            return []
        # `vpn` means an attested tunnel, not merely an address in its range.
        if "vpn" in wanted and not ctx.zone.is_vpn:
            unmet.append(
                "network=vpn (spoofed tunnel claim)" if ctx.zone.spoofed else "network=vpn"
            )
            wanted.discard("vpn")
        if wanted and ctx.zone.zone.id not in wanted:
            unmet.append(f"network in {sorted(wanted)} (actual '{ctx.zone.zone.id}')")
        return unmet

    if isinstance(requirement, dict):
        zones = requirement.get("zones")
        if zones and ctx.zone.zone.id not in {str(z) for z in zones}:
            unmet.append(f"network.zone in {sorted(zones)} (actual '{ctx.zone.zone.id}')")

        min_trust = requirement.get("min_trust")
        if min_trust is not None:
            required_level = TRUST_ORDER.get(str(min_trust).lower(), 3)
            if ctx.zone.trust_level < required_level:
                unmet.append(
                    f"network.min_trust={min_trust} (actual '{ctx.zone.trust}')"
                )

        if requirement.get("tunnel_verified") and not ctx.zone.tunnel_verified:
            unmet.append("network.tunnel_verified")

        if requirement.get("vpn") and not ctx.zone.is_vpn:
            unmet.append("network.vpn")

        # Lets a deny rule fire specifically on spoofed tunnel claims.
        if requirement.get("tunnel_spoofed") and not ctx.zone.spoofed:
            unmet.append("network.tunnel_spoofed")

    return unmet


def _check_requirements(
    require: dict[str, Any], ctx: RequestContext, *, default_authenticated: bool = True
) -> list[str]:
    """Return the list of unmet requirement labels (empty means satisfied)."""
    unmet: list[str] = []

    if require.get("authenticated", default_authenticated) and not ctx.authenticated:
        unmet.append("authenticated")

    if require.get("mfa", False) and not ctx.mfa_satisfied:
        unmet.append("mfa")

    mfa_max_age = require.get("mfa_max_age")
    if mfa_max_age is not None and ctx.mfa_satisfied and ctx.mfa_age_seconds > float(mfa_max_age):
        # A stale second factor is treated exactly like a missing one, which
        # lets the proxy re-challenge for high-value resources.
        unmet.append("mfa")

    max_risk = require.get("max_risk")
    if max_risk is not None and ctx.risk.score > int(max_risk):
        unmet.append(f"max_risk<={max_risk} (actual {ctx.risk.score})")

    device_req = require.get("device") or {}
    for attr in (
        "known",
        "managed",
        "disk_encryption",
        "patched",
        "edr",
        "quarantined",
        "compliant",
    ):
        if attr in device_req and bool(device_req[attr]) != bool(getattr(ctx.posture, attr)):
            unmet.append(f"device.{attr}={device_req[attr]}")

    unmet.extend(_check_network(require.get("network"), ctx))

    hours = require.get("hours")
    if hours:
        window = _parse_hours(str(hours))
        if window:
            start, end = window
            current = ctx.now.time()
            inside = start <= current <= end if start <= end else (current >= start or current <= end)
            if not inside:
                unmet.append(f"hours={hours}")

    return unmet


def _matches_subject(rule: Rule, ctx: RequestContext) -> bool:
    subjects = rule.subjects or {}
    if not subjects:
        return True
    if subjects.get("anonymous") and not ctx.authenticated:
        return True
    if not ctx.authenticated:
        return False
    if subjects.get("any"):
        return True
    users = {str(u).lower() for u in subjects.get("users", []) or []}
    if users and (ctx.username or "").lower() in users:
        return True
    groups = {str(g).lower() for g in subjects.get("groups", []) or []}
    if groups and groups.intersection({g.lower() for g in ctx.groups}):
        return True
    return False


def _matches_method(rule: Rule, method: str) -> bool:
    methods = {m.upper() for m in (rule.methods or ["*"])}
    return "*" in methods or method.upper() in methods


def _matches_path(rule: Rule, path: str) -> bool:
    patterns = rule.paths or ["*"]
    candidate = path if path.startswith("/") else "/" + path
    return any(fnmatch.fnmatch(candidate, p if p.startswith("/") else "/" + p) for p in patterns)


def _matches_resource(rule: Rule, resource_id: str) -> bool:
    targets = rule.resources or ["*"]
    return "*" in targets or resource_id in targets


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------
class PolicyEngine:
    def __init__(self) -> None:
        self._resources: dict[str, Resource] = {}
        self._rules: list[Rule] = []
        self._default_effect: str = DENY
        self._mtime: float = 0.0
        self._lock = threading.Lock()
        self.reload(force=True)

    # -- loading -----------------------------------------------------------
    def reload(self, *, force: bool = False) -> None:
        path = settings.policy_file
        if not path.exists():
            return
        mtime = path.stat().st_mtime
        if not force and mtime == self._mtime:
            return
        raw = yaml.safe_load(interpolate_env(path.read_text(encoding="utf-8"))) or {}

        resources: dict[str, Resource] = {}
        for rid, entry in (raw.get("resources") or {}).items():
            resources[rid] = Resource(
                id=rid,
                upstream=entry["upstream"].rstrip("/"),
                path_prefix="/" + str(entry.get("path_prefix", rid)).strip("/"),
                hosts=list(entry.get("hosts", []) or []),
                sensitivity=entry.get("sensitivity", "medium"),
                description=entry.get("description", ""),
                strip_prefix=bool(entry.get("strip_prefix", True)),
            )

        rules: list[Rule] = []
        for entry in raw.get("rules", []) or []:
            rules.append(
                Rule(
                    id=entry["id"],
                    effect=str(entry.get("effect", DENY)).lower(),
                    resources=list(entry.get("resources", ["*"]) or ["*"]),
                    subjects=dict(entry.get("subjects", {}) or {}),
                    methods=list(entry.get("methods", ["*"]) or ["*"]),
                    paths=list(entry.get("paths", ["*"]) or ["*"]),
                    when=dict(entry.get("when", {}) or {}),
                    require=dict(entry.get("require", {}) or {}),
                    description=entry.get("description", ""),
                )
            )

        with self._lock:
            self._resources = resources
            self._rules = rules
            self._default_effect = str(raw.get("default_effect", DENY)).lower()
            self._mtime = mtime

    def maybe_reload(self) -> None:
        if settings.policy_hot_reload:
            self.reload()

    # -- routing -----------------------------------------------------------
    def resolve_resource(self, *, host: str, path: str) -> tuple[Resource | None, str]:
        """Map an incoming request to a resource and its upstream-relative path.

        Host-based routing wins (that is how identity-aware proxies behave in
        production); path-prefix routing is the fallback so the lab works on
        plain localhost with no DNS setup.
        """
        self.maybe_reload()
        with self._lock:
            resources = list(self._resources.values())

        hostname = (host or "").split(":", 1)[0].lower()
        for resource in resources:
            if hostname and hostname in {h.lower() for h in resource.hosts}:
                return resource, path or "/"

        for resource in sorted(resources, key=lambda r: len(r.path_prefix), reverse=True):
            prefix = resource.path_prefix
            if prefix and prefix != "/" and (path == prefix or path.startswith(prefix + "/")):
                if resource.strip_prefix:
                    remainder = path[len(prefix) :] or "/"
                else:
                    remainder = path
                return resource, remainder

        return None, path

    def get_resource(self, resource_id: str) -> Resource | None:
        self.maybe_reload()
        with self._lock:
            return self._resources.get(resource_id)

    def all_resources(self) -> list[Resource]:
        self.maybe_reload()
        with self._lock:
            return list(self._resources.values())

    def all_rules(self) -> list[Rule]:
        self.maybe_reload()
        with self._lock:
            return list(self._rules)

    # -- evaluation --------------------------------------------------------
    def evaluate(self, resource: Resource | None, ctx: RequestContext) -> Decision:
        self.maybe_reload()

        if resource is None:
            return Decision(
                effect=DENY,
                reason="No resource is published at this address",
                unmet=["resource"],
            )

        with self._lock:
            rules = list(self._rules)
            default_effect = self._default_effect

        trace: list[RuleTrace] = []
        candidate_allows: list[tuple[Rule, list[str]]] = []

        for rule in rules:
            if not _matches_resource(rule, resource.id):
                continue
            if not _matches_method(rule, ctx.method):
                trace.append(RuleTrace(rule.id, rule.effect, False, note="method mismatch"))
                continue
            if not _matches_path(rule, ctx.path):
                trace.append(RuleTrace(rule.id, rule.effect, False, note="path mismatch"))
                continue
            if not _matches_subject(rule, ctx):
                trace.append(RuleTrace(rule.id, rule.effect, False, note="subject mismatch"))
                continue
            if rule.when:
                unsatisfied = _check_requirements(rule.when, ctx, default_authenticated=False)
                if unsatisfied:
                    trace.append(
                        RuleTrace(
                            rule.id,
                            rule.effect,
                            False,
                            note=f"when-conditions not met: {', '.join(unsatisfied)}",
                        )
                    )
                    continue

            # Rule 2: an explicit deny short-circuits everything else.
            if rule.effect == DENY:
                trace.append(RuleTrace(rule.id, DENY, True, note="explicit deny"))
                return Decision(
                    effect=DENY,
                    reason=rule.description or f"Denied by rule '{rule.id}'",
                    resource_id=resource.id,
                    rule_id=rule.id,
                    trace=trace,
                )

            unmet = _check_requirements(rule.require, ctx)
            trace.append(RuleTrace(rule.id, ALLOW, True, unmet=unmet))
            candidate_allows.append((rule, unmet))

        for rule, unmet in candidate_allows:
            if not unmet:
                return Decision(
                    effect=ALLOW,
                    reason=rule.description or f"Allowed by rule '{rule.id}'",
                    resource_id=resource.id,
                    rule_id=rule.id,
                    trace=trace,
                )

        # Rule 4: challenge instead of rejecting when only MFA is missing.
        for rule, unmet in candidate_allows:
            if unmet == ["mfa"]:
                return Decision(
                    effect=STEP_UP,
                    reason=f"Rule '{rule.id}' requires a second factor for this resource",
                    resource_id=resource.id,
                    rule_id=rule.id,
                    unmet=list(unmet),
                    trace=trace,
                )

        if candidate_allows:
            rule, unmet = min(candidate_allows, key=lambda pair: len(pair[1]))
            return Decision(
                effect=DENY,
                reason=f"Rule '{rule.id}' matched but its conditions were not met",
                resource_id=resource.id,
                rule_id=rule.id,
                unmet=list(unmet),
                trace=trace,
            )

        return Decision(
            effect=ALLOW if default_effect == ALLOW else DENY,
            reason="No rule grants access to this resource (default deny)",
            resource_id=resource.id,
            unmet=["no_matching_rule"],
            trace=trace,
        )

    def accessible_resources(self, ctx_builder) -> list[dict[str, Any]]:
        """Preview which resources a subject could reach right now."""
        out = []
        for resource in self.all_resources():
            ctx = ctx_builder(resource)
            decision = self.evaluate(resource, ctx)
            out.append(
                {
                    "resource": resource.as_dict(),
                    "effect": decision.effect,
                    "reason": decision.reason,
                    "unmet": decision.unmet,
                }
            )
        return out


policy = PolicyEngine()


def iter_group_names(rules: Iterable[Rule]) -> set[str]:
    names: set[str] = set()
    for rule in rules:
        for g in (rule.subjects or {}).get("groups", []) or []:
            names.add(str(g))
    return names
