"""End-to-end authorization scenarios.

Drives the running proxy over HTTP exactly as a browser would and checks that
each identity / device / network combination gets the decision the policy
promises.

    python scripts/run_lab.py          # terminal 1
    python tests/run_scenarios.py      # terminal 2

Exit code is non-zero if any scenario deviates, so it works in CI as-is.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from datetime import datetime
from datetime import time as dtime
from pathlib import Path

import httpx
import pyotp
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PROXY = os.getenv("AEGIS_URL", "http://127.0.0.1:8080")
IDENTITY_FILE = REPO_ROOT / "proxy" / "policies" / "identities.yaml"

VPN_IP = "10.13.13.7"        # corporate-vpn zone, requires tunnel attestation
INTERNET_IP = "41.92.14.3"   # residential-isp zone, low trust
GUEST_IP = "192.168.100.24"  # guest-wifi zone, low trust
BRANCH_IP = "192.168.50.11"  # branch-casablanca zone, medium trust
HOSTILE_IP = "185.220.101.44"  # hostile zone, no trust

GREEN, RED, YELLOW, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"
if os.name == "nt":
    os.system("")  # enable ANSI on legacy Windows terminals

ALLOW, DENY, STEP_UP, LOGIN = "ALLOW", "DENY", "STEP_UP", "LOGIN_REQUIRED"


def totp_secrets() -> dict[str, str]:
    raw = yaml.safe_load(IDENTITY_FILE.read_text(encoding="utf-8")) or {}
    return {
        u["username"]: u["totp_secret"]
        for u in raw.get("users", []) or []
        if u.get("totp_secret")
    }


SECRETS = totp_secrets()


class Actor:
    """One browser-equivalent session."""

    def __init__(
        self, username: str, password: str, device_id: str, ip: str, *, tunnel: bool = True
    ) -> None:
        self.username = username
        self.password = password
        self.device_id = device_id
        self.ip = ip
        # Whether the request carries VPN tunnel attestation. Only meaningful
        # for addresses inside a zone flagged `require_tunnel`.
        self.tunnel = tunnel
        self.client = httpx.Client(base_url=PROXY, follow_redirects=False, timeout=10.0)

    @property
    def _ctx_headers(self) -> dict[str, str]:
        headers = {"X-Lab-Client-IP": self.ip, "X-Lab-Tunnel": "1" if self.tunnel else "0"}
        if self.device_id:
            headers["X-Device-Id"] = self.device_id
        return headers

    def login(self) -> bool:
        response = self.client.post(
            "/login",
            data={
                "username": self.username,
                "password": self.password,
                "device_id": self.device_id,
                "lab_ip": self.ip,
                "lab_tunnel": "1" if self.tunnel else "0",
                "next": "/",
            },
            headers=self._ctx_headers,
        )
        location = response.headers.get("location", "")
        return response.status_code == 303 and "/login" not in location

    def satisfy_mfa(self) -> bool:
        secret = SECRETS.get(self.username)
        code = pyotp.TOTP(secret).now() if secret else "000000"
        response = self.client.post(
            "/mfa", data={"code": code, "next": "/"}, headers=self._ctx_headers
        )
        location = response.headers.get("location", "")
        return response.status_code == 303 and "/mfa" not in location

    def visit(self, path: str, method: str = "GET") -> str:
        response = self.client.request(method, path, headers=self._ctx_headers)
        if response.status_code == 200:
            return ALLOW
        if response.status_code == 403:
            return DENY
        if response.status_code == 303:
            location = response.headers.get("location", "")
            if "/mfa" in location:
                return STEP_UP
            if "/login" in location:
                return LOGIN
        if response.status_code == 404:
            return DENY
        return f"HTTP_{response.status_code}"

    def whoami(self) -> dict:
        return self.client.get("/_aegis/whoami", headers=self._ctx_headers).json()

    def control(self, endpoint: str, method: str = "GET", **data: str) -> int:
        """Hit a control-plane endpoint; return the HTTP status."""
        kwargs = {"headers": self._ctx_headers}
        if data:
            kwargs["data"] = data
        return self.client.request(method, endpoint, **kwargs).status_code

    def close(self) -> None:
        self.client.close()


@dataclass
class Scenario:
    name: str
    detail: str
    expected: str
    actual: str = ""

    @property
    def ok(self) -> bool:
        return self.actual == self.expected


def admin_hours_window(client: httpx.Client) -> tuple[dtime, dtime] | None:
    """Read the live policy so expectations track configuration, not guesses.

    Requires an authenticated admin client: the ruleset is not public, which is
    itself asserted by the control-plane scenarios below.
    """
    try:
        response = client.get("/_aegis/policy", timeout=10.0)
        if response.status_code != 200:
            print(f"{RED}  could not read policy: HTTP {response.status_code}{RESET}")
            return None
        data = response.json()
    except (httpx.RequestError, ValueError):
        return None
    for rule in data.get("rules", []):
        window = (rule.get("require") or {}).get("hours")
        if rule.get("id") == "platform-admins-console" and window:
            try:
                start_s, end_s = str(window).split("-", 1)
                sh, sm = (int(p) for p in start_s.split(":"))
                eh, em = (int(p) for p in end_s.split(":"))
                return dtime(sh, sm), dtime(eh, em)
            except ValueError:
                return None
    return None


def within_admin_hours(window: tuple[dtime, dtime] | None) -> bool:
    if not window:
        return True
    start, end = window
    now = datetime.now().time()
    return start <= now <= end if start <= end else (now >= start or now <= end)


def run() -> int:
    try:
        httpx.get(f"{PROXY}/_aegis/health", timeout=5.0).raise_for_status()
    except (httpx.RequestError, httpx.HTTPStatusError):
        print(f"{RED}Proxy is not reachable at {PROXY}.{RESET}")
        print("Start it first:  python scripts/run_lab.py")
        return 2

    # The ruleset is admin-only, so expectations are read through an
    # authenticated admin session rather than guessed.
    probe = Actor("alice", "Alice#Lab2026", "LAPTOP-ALICE-01", VPN_IP)
    if not (probe.login() and probe.satisfy_mfa()):
        print(f"{RED}Could not authenticate as alice to read the live policy.{RESET}")
        return 2
    window = admin_hours_window(probe.client)
    probe.close()

    admin_open = within_admin_hours(window)
    scenarios: list[Scenario] = []

    print("=" * 78)
    print("  Zero Trust authorization scenarios")
    print("=" * 78)
    if window:
        state = "inside" if admin_open else "OUTSIDE"
        print(
            f"{DIM}  Admin console business-hours window: "
            f"{window[0].strftime('%H:%M')}-{window[1].strftime('%H:%M')} "
            f"-- currently {state} it.{RESET}"
        )
        if not admin_open:
            print(
                f"{DIM}  Admin allow-path expectations adjust accordingly. To exercise it,\n"
                f"  restart with AEGIS_ADMIN_HOURS=00:00-23:59{RESET}"
            )
    print()

    def check(name: str, detail: str, expected: str, actual: str) -> None:
        scenarios.append(Scenario(name, detail, expected, actual))

    # -- 1. No identity at all --------------------------------------------
    anon = Actor("", "", "LAPTOP-ALICE-01", VPN_IP)
    check(
        "Anonymous on the VPN",
        "network position alone grants nothing",
        LOGIN,
        anon.visit("/intranet/"),
    )
    anon.close()

    # -- 2-5. Alice: full happy path --------------------------------------
    alice = Actor("alice", "Alice#Lab2026", "LAPTOP-ALICE-01", VPN_IP)
    assert alice.login(), "alice login failed"
    check(
        "Alice, password only -> intranet",
        "low-sensitivity read needs no second factor",
        ALLOW,
        alice.visit("/intranet/"),
    )
    check(
        "Alice, password only -> file store",
        "higher tier triggers a step-up challenge",
        STEP_UP,
        alice.visit("/files/"),
    )
    assert alice.satisfy_mfa(), "alice MFA failed"
    check(
        "Alice, after MFA -> file store",
        "compliant device + MFA satisfies the policy",
        ALLOW,
        alice.visit("/files/"),
    )
    check(
        "Alice, MFA + compliant + VPN -> admin console",
        "every admin condition met" if admin_open else "blocked by the business-hours window",
        ALLOW if admin_open else DENY,
        alice.visit("/admin/"),
    )

    # -- 6. Same session, moved off the VPN --------------------------------
    alice_roaming = Actor("alice", "Alice#Lab2026", "LAPTOP-ALICE-01", INTERNET_IP)
    assert alice_roaming.login() and alice_roaming.satisfy_mfa()
    check(
        "Alice off-VPN -> admin console",
        "admin requires VPN transport",
        DENY,
        alice_roaming.visit("/admin/"),
    )
    check(
        "Alice off-VPN -> intranet",
        "low tier tolerates the extra risk",
        ALLOW,
        alice_roaming.visit("/intranet/"),
    )
    alice_roaming.close()

    # -- 7. Alice on someone else's unmanaged laptop -----------------------
    alice_byod = Actor("alice", "Alice#Lab2026", "BYOD-CAROL-01", VPN_IP)
    assert alice_byod.login() and alice_byod.satisfy_mfa()
    check(
        "Alice on Carol's BYOD laptop -> file store",
        "unmanaged device + owner mismatch pushes risk over the ceiling",
        DENY,
        alice_byod.visit("/files/"),
    )
    risk = alice_byod.whoami()["risk"]
    print(
        f"{DIM}  [context] risk on the BYOD laptop = {risk['score']} ({risk['band']}): "
        f"{', '.join(s['name'] for s in risk['signals'])}{RESET}\n"
    )
    alice_byod.close()

    # -- 8-9. Carol the contractor -----------------------------------------
    carol = Actor("carol", "Carol#Lab2026", "BYOD-CAROL-01", VPN_IP)
    assert carol.login() and carol.satisfy_mfa()
    check(
        "Carol (contractor) -> admin console",
        "explicit deny beats any allow, regardless of posture",
        DENY,
        carol.visit("/admin/"),
    )
    check(
        "Carol (contractor) -> intranet",
        "contractors keep the access they are entitled to",
        ALLOW,
        carol.visit("/intranet/"),
    )
    carol.close()

    # -- 10-11. Bob on a device behind on patches --------------------------
    bob = Actor("bob", "Bob#Lab2026", "LAPTOP-BOB-01", VPN_IP)
    assert bob.login() and bob.satisfy_mfa()
    check(
        "Bob, unpatched but managed device -> file store",
        "read rule requires managed + encrypted, not full compliance",
        ALLOW,
        bob.visit("/files/"),
    )
    check(
        "Bob (records-team) -> admin console",
        "not a platform admin, so no rule grants it",
        DENY,
        bob.visit("/admin/"),
    )
    check(
        "Bob (records-team) writes to the file store",
        "writes demand a fully compliant device; his is behind on patches, "
        "so he can read but not modify",
        DENY,
        bob.visit("/files/report.md", method="POST"),
    )
    bob.close()

    # -- 12. Dave has no second factor enrolled ----------------------------
    dave = Actor("dave", "Dave#Lab2026", "LAPTOP-DAVE-01", VPN_IP)
    assert dave.login(), "dave login failed"
    check(
        "Dave, no MFA enrolled -> file store",
        "challenged, and the challenge cannot be satisfied",
        STEP_UP,
        dave.visit("/files/"),
    )
    check(
        "Dave attempts the MFA challenge",
        "no enrolled factor means it never succeeds",
        False,
        dave.satisfy_mfa(),
    )
    dave.close()

    # -- 13. Quarantined endpoint ------------------------------------------
    quarantined = Actor("dave", "Dave#Lab2026", "LAPTOP-COMPROMISED-99", VPN_IP)
    assert quarantined.login(), "login on quarantined device failed"
    check(
        "Dave on a quarantined endpoint -> intranet",
        "incident-response flag revokes access everywhere",
        DENY,
        quarantined.visit("/intranet/"),
    )
    quarantined.close()

    # -- 14. Unregistered device -------------------------------------------
    unknown_device = Actor("alice", "Alice#Lab2026", "", VPN_IP)
    assert unknown_device.login() and unknown_device.satisfy_mfa()
    check(
        "Alice from an unregistered device -> file store",
        "device inventory miss fails the posture requirement",
        DENY,
        unknown_device.visit("/files/"),
    )
    check(
        "Alice from an unregistered device -> intranet",
        "low tier still reachable within the risk ceiling",
        ALLOW,
        unknown_device.visit("/intranet/"),
    )
    unknown_device.close()

    # -- 15. Spoofed tunnel claim ------------------------------------------
    # Same VPN address, but no attestation: this is forging a network position,
    # which is scored and treated worse than simply being on the internet.
    spoofer = Actor("alice", "Alice#Lab2026", "LAPTOP-ALICE-01", VPN_IP, tunnel=False)
    assert spoofer.login(), "spoofer login failed"
    check(
        "VPN address with no tunnel attestation -> intranet",
        "forging a network position is denied outright, not merely distrusted",
        DENY,
        spoofer.visit("/intranet/"),
    )
    net = spoofer.whoami()["network"]
    check(
        "Spoofed claim is detected as such",
        "zone resolves but trust collapses to none",
        True,
        net["spoofed"] is True and net["trust"] == "none",
    )
    spoofer.close()

    # -- 16. Known-hostile source ------------------------------------------
    hostile = Actor("alice", "Alice#Lab2026", "LAPTOP-ALICE-01", HOSTILE_IP)
    assert hostile.login(), "hostile-network login failed"
    check(
        "Valid credentials from a known-hostile range",
        "authentication succeeds; every resource is still refused",
        DENY,
        hostile.visit("/intranet/"),
    )
    hostile.close()

    # -- 17. Zone trust tiers ----------------------------------------------
    branch = Actor("bob", "Bob#Lab2026", "LAPTOP-BOB-01", BRANCH_IP)
    assert branch.login() and branch.satisfy_mfa()
    check(
        "Bob from the Casablanca branch -> file store",
        "medium-trust office LAN stays inside the risk ceiling",
        ALLOW,
        branch.visit("/files/"),
    )
    branch.close()

    guest = Actor("bob", "Bob#Lab2026", "LAPTOP-BOB-01", GUEST_IP)
    assert guest.login() and guest.satisfy_mfa()
    check(
        "Bob from guest wifi -> file store",
        "same user and device, but the untrusted SSID pushes risk over the ceiling",
        DENY,
        guest.visit("/files/"),
    )
    guest.close()

    # -- 18. The control plane obeys the same rules -------------------------
    # The proxy's own endpoints expose the audit trail, the full ruleset and
    # the ability to rewrite device posture -- the input authorization
    # decisions are made from. They are not exempt from authorization just
    # because they belong to the proxy.
    anon_ctl = Actor("", "", "LAPTOP-ALICE-01", VPN_IP)
    check(
        "Anonymous reads the audit log",
        "the decision trail is not world-readable",
        401,
        anon_ctl.control("/_aegis/audit"),
    )
    check(
        "Anonymous rewrites device posture",
        "posture feeds every decision, so forging it would unlock resources",
        401,
        anon_ctl.control(
            "/_aegis/posture",
            method="POST",
            device_id="BYOD-CAROL-01",
            attribute="managed",
            value="1",
        ),
    )
    anon_ctl.close()

    # A valid, MFA-satisfied, low-risk non-admin still cannot reach admin
    # endpoints. Authentication is not authorization.
    non_admin = Actor("bob", "Bob#Lab2026", "LAPTOP-BOB-01", VPN_IP)
    assert non_admin.login() and non_admin.satisfy_mfa()
    check(
        "Authenticated non-admin reads the audit log",
        "authentication alone does not grant the control plane",
        403,
        non_admin.control("/_aegis/audit"),
    )
    check(
        "Authenticated non-admin quarantines a colleague's device",
        "denying colleagues access is an admin power",
        403,
        non_admin.control(
            "/_aegis/posture",
            method="POST",
            device_id="LAPTOP-ALICE-01",
            attribute="quarantined",
            value="1",
        ),
    )
    check(
        "Authenticated non-admin reads their own context",
        "your own session and risk are yours to see",
        200,
        non_admin.control("/_aegis/whoami"),
    )
    non_admin.close()

    admin_ctl = Actor("alice", "Alice#Lab2026", "LAPTOP-ALICE-01", VPN_IP)
    assert admin_ctl.login() and admin_ctl.satisfy_mfa()
    check(
        "Platform admin reads the audit log",
        "the same endpoint, granted by group membership",
        200,
        admin_ctl.control("/_aegis/audit"),
    )
    admin_ctl.close()

    # -- 19. Brute force lockout -------------------------------------------
    # Targets `frank`, an account no other scenario touches. Lockout state
    # lives in memory for 300s, so attacking a shared account would make the
    # suite fail on any re-run inside that window.
    attacker = Actor("frank", "wrong-password", "BYOD-CAROL-01", INTERNET_IP)
    for _ in range(6):
        attacker.login()
    locked = attacker.client.post(
        "/login",
        data={
            "username": "frank",
            "password": "Frank#Lab2026",
            "device_id": "",
            "lab_ip": INTERNET_IP,
        },
    )
    check(
        "Six wrong passwords, then the correct one",
        "account is locked out, so even valid credentials are refused",
        True,
        "locked" in attacker.client.get(
            locked.headers.get("location", "/login")
        ).text.lower(),
    )
    attacker.close()
    alice.close()

    # -- Report -------------------------------------------------------------
    print("-" * 78)
    passed = 0
    for index, scenario in enumerate(scenarios, 1):
        mark = f"{GREEN}PASS{RESET}" if scenario.ok else f"{RED}FAIL{RESET}"
        passed += scenario.ok
        print(f"  {mark}  {index:>2}. {scenario.name}")
        print(f"        {DIM}{scenario.detail}{RESET}")
        if not scenario.ok:
            print(f"        {RED}expected {scenario.expected}, got {scenario.actual}{RESET}")
    print("-" * 78)
    total = len(scenarios)
    colour = GREEN if passed == total else RED
    print(f"  {colour}{passed}/{total} scenarios behaved as the policy promises.{RESET}")
    print("=" * 78)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(run())
