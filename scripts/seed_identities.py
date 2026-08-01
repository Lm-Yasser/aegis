"""Generate the lab's identity and device inventory files.

Run once (or after changing the seed data below):

    python scripts/seed_identities.py

Passwords are hashed with scrypt; TOTP secrets are generated fresh on each run
unless the existing file is reused with --keep-secrets.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "proxy"))

import pyotp
import yaml
from app.identity import hash_password

POLICY_DIR = REPO_ROOT / "proxy" / "policies"

# (username, password, display_name, email, groups, enrol_mfa)
SEED_USERS = [
    (
        "alice",
        "Alice#Lab2026",
        "Alice Benali",
        "alice@lab.local",
        ["employees", "platform-admins"],
        True,
    ),
    (
        "bob",
        "Bob#Lab2026",
        "Bob Haddad",
        "bob@lab.local",
        ["employees", "records-team"],
        True,
    ),
    (
        "carol",
        "Carol#Lab2026",
        "Carol Nassiri",
        "carol@lab.local",
        ["contractors"],
        True,
    ),
    (
        # No second factor enrolled: proves that a step-up challenge cannot be
        # satisfied, so higher-tier resources stay closed.
        "dave",
        "Dave#Lab2026",
        "Dave Ouazzani",
        "dave@lab.local",
        ["employees"],
        False,
    ),
    (
        # Reserved for the brute-force scenario. Lockout state lives in memory
        # for 300s, so attacking an account another scenario depends on makes
        # the suite non-repeatable. This account is attacked and nothing else.
        "frank",
        "Frank#Lab2026",
        "Frank Squalli",
        "frank@lab.local",
        ["employees"],
        True,
    ),
]

SEED_DEVICES = [
    {
        "id": "LAPTOP-ALICE-01",
        "label": "Alice corporate laptop",
        "owner": "alice",
        "os": "Windows 11 26H1",
        "managed": True,
        "disk_encryption": True,
        "patched": True,
        "edr": True,
        "quarantined": False,
    },
    {
        # Managed and encrypted but behind on patches: enough for the file
        # store, not enough for the admin console.
        "id": "LAPTOP-BOB-01",
        "label": "Bob corporate laptop (patch overdue)",
        "owner": "bob",
        "os": "Ubuntu 24.04 LTS",
        "managed": True,
        "disk_encryption": True,
        "patched": False,
        "edr": True,
        "quarantined": False,
    },
    {
        "id": "BYOD-CAROL-01",
        "label": "Carol personal laptop (BYOD)",
        "owner": "carol",
        "os": "macOS 15",
        "managed": False,
        "disk_encryption": True,
        "patched": True,
        "edr": False,
        "quarantined": False,
    },
    {
        "id": "LAPTOP-DAVE-01",
        "label": "Dave corporate laptop",
        "owner": "dave",
        "os": "Windows 11 26H1",
        "managed": True,
        "disk_encryption": True,
        "patched": True,
        "edr": True,
        "quarantined": False,
    },
    {
        # Incident-response demo: fully compliant on paper but quarantined,
        # so the conditional deny rule cuts it off everywhere.
        "id": "LAPTOP-COMPROMISED-99",
        "label": "Endpoint flagged by IR after malware alert",
        "owner": "dave",
        "os": "Windows 11 26H1",
        "managed": True,
        "disk_encryption": True,
        "patched": True,
        "edr": True,
        "quarantined": True,
    },
]


def load_existing_secrets(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return {
        u["username"]: u["totp_secret"]
        for u in raw.get("users", []) or []
        if u.get("totp_secret")
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--keep-secrets",
        action="store_true",
        help="reuse existing TOTP secrets so enrolled authenticator apps keep working",
    )
    args = parser.parse_args()

    POLICY_DIR.mkdir(parents=True, exist_ok=True)
    identity_path = POLICY_DIR / "identities.yaml"
    device_path = POLICY_DIR / "devices.yaml"

    existing = load_existing_secrets(identity_path) if args.keep_secrets else {}

    users = []
    print("Seeding identities\n" + "-" * 60)
    for username, password, display_name, email, groups, enrol_mfa in SEED_USERS:
        entry = {
            "username": username,
            "display_name": display_name,
            "email": email,
            "groups": groups,
            "password": hash_password(password),
            "enabled": True,
        }
        if enrol_mfa:
            secret = existing.get(username) or pyotp.random_base32()
            entry["totp_secret"] = secret
        users.append(entry)
        mfa_note = "TOTP enrolled" if enrol_mfa else "NO second factor"
        print(f"  {username:<8} {password:<16} {','.join(groups):<32} {mfa_note}")

    with identity_path.open("w", encoding="utf-8") as fh:
        fh.write("# Generated by scripts/seed_identities.py - do not edit by hand.\n")
        fh.write("# Passwords are scrypt hashes; plaintext lives only in the seed script.\n")
        yaml.safe_dump({"users": users}, fh, sort_keys=False, allow_unicode=True)

    with device_path.open("w", encoding="utf-8") as fh:
        fh.write("# Device inventory with attested posture.\n")
        fh.write("# Flip `quarantined: true` to cut an endpoint off everywhere.\n")
        yaml.safe_dump({"devices": SEED_DEVICES}, fh, sort_keys=False, allow_unicode=True)

    print("-" * 60)
    print(f"Wrote {identity_path.relative_to(REPO_ROOT)}")
    print(f"Wrote {device_path.relative_to(REPO_ROOT)}")
    print("\nDevice inventory:")
    for device in SEED_DEVICES:
        flags = [k for k in ("managed", "disk_encryption", "patched", "edr") if device[k]]
        state = "QUARANTINED" if device["quarantined"] else ",".join(flags) or "none"
        print(f"  {device['id']:<24} owner={device['owner']:<6} {state}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
