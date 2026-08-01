"""Find authorization decisions that silently change with the clock.

A decision should vary with the time of day only when a rule says so, via an
`hours:` requirement. Anything else varying is an accident, and an invisible
one: nothing in the policy file hints that a rule behaves differently at 09:00
and at 22:00.

This walks every (subject x device x zone x MFA x resource) combination across
all 24 hours and reports any whose decision is not constant, separating rules
that intend to vary from those that do not.

It earned its place: an earlier design added +10 to the risk score outside
business hours, which put a 10-point band of instability around *every*
ceiling in the system. This found 68 combinations flipping inside that band.
The fix was to stop mixing the clock into the risk score at all -- see the
note in proxy/app/risk.py.

    python tests/check_time_stability.py

Exit code is non-zero if any unintended variation is found.
"""

from __future__ import annotations

import itertools
import os
import sys
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "proxy"))

from app.devices import devices  # noqa: E402
from app.identity import identities  # noqa: E402
from app.network import networks  # noqa: E402
from app.policy import RequestContext, policy  # noqa: E402
from app.risk import assess  # noqa: E402

GREEN, RED, YELLOW, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"
if os.name == "nt":
    os.system("")

# Rules whose whole purpose is to depend on the time of day.
INTENTIONALLY_TIME_BOUND = {"platform-admins-console"}


def sample_address(zone) -> str:
    """A usable address inside the zone, or empty for the catch-all zone."""
    if not zone.cidrs:
        return "203.0.113.9"
    base = zone.cidrs[0].split("/")[0]
    return base.rsplit(".", 1)[0] + ".7"


def main() -> int:
    users = identities.all_users()
    device_ids = [d.device_id for d in devices.all_devices()] + [""]
    zones = networks.all_zones()
    resources = policy.all_resources()

    accidental: list[str] = []
    intentional: list[str] = []

    combos = itertools.product(users, device_ids, zones, (False, True), resources)
    checked = 0

    for user, device_id, zone_def, mfa, resource in combos:
        address = sample_address(zone_def)
        # Give tunnel zones valid attestation, otherwise every such combination
        # collapses into the spoofing case and tells us nothing about timing.
        token = None
        if zone_def.require_tunnel:
            from app.network import issue_tunnel_token

            token = issue_tunnel_token(address)
        zone = networks.resolve(address, tunnel_token=token)
        posture = devices.lookup(device_id)

        outcomes: dict[str, list[int]] = {}
        rule_seen: set[str] = set()

        for hour in range(24):
            moment = datetime(2026, 8, 1, hour, 30)
            # Risk is time-independent by design; only the policy context
            # carries the clock, via `hours:` requirements.
            risk = assess(
                session=None,
                posture=posture,
                zone=zone,
                username=user.username,
            )
            ctx = RequestContext(
                method="GET",
                path="/",
                username=user.username,
                groups=list(user.groups),
                authenticated=True,
                mfa_satisfied=mfa,
                mfa_age_seconds=0.0 if mfa else 1e9,
                risk=risk,
                posture=posture,
                zone=zone,
                now=moment,
            )
            decision = policy.evaluate(resource, ctx)
            outcomes.setdefault(decision.effect, []).append(hour)
            if decision.rule_id:
                rule_seen.add(decision.rule_id)

        checked += 1
        if len(outcomes) == 1:
            continue

        label = (
            f"{user.username:<6} device={device_id or '(none)':<22} "
            f"zone={zone.zone.id:<18} mfa={mfa!s:<5} -> {resource.id}"
        )
        detail = "  ".join(
            f"{effect}@{hours[0]:02d}-{hours[-1]:02d}h" for effect, hours in outcomes.items()
        )
        entry = f"{label}\n        {DIM}{detail}  rules={','.join(sorted(rule_seen)) or '-'}{RESET}"

        if rule_seen & INTENTIONALLY_TIME_BOUND:
            intentional.append(entry)
        else:
            accidental.append(entry)

    print("=" * 78)
    print("  Time-of-day stability")
    print("=" * 78)
    print(f"{DIM}  {checked} combinations, each evaluated at all 24 hours.{RESET}\n")

    if intentional:
        print(f"{YELLOW}  Intentionally time-bound ({len(intentional)}):{RESET}")
        for entry in intentional[:6]:
            print(f"    {entry}")
        if len(intentional) > 6:
            print(f"    {DIM}... and {len(intentional) - 6} more, all via the admin hours rule{RESET}")
        print()

    if accidental:
        print(f"{RED}  Accidental threshold crossings ({len(accidental)}):{RESET}")
        for entry in accidental:
            print(f"    {entry}")
        print()
        print(f"  {RED}These vary with the clock without any rule declaring it.{RESET}")
        print(f"  {DIM}Something time-dependent is feeding the risk score again.{RESET}")
    else:
        print(f"  {GREEN}No accidental threshold crossings.{RESET}")
        print(f"  {DIM}Every decision that varies by hour does so because a rule says so.{RESET}")

    print("=" * 78)
    return 1 if accidental else 0


if __name__ == "__main__":
    sys.exit(main())
