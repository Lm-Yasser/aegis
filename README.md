# Zero Trust Access Proxy

An identity-aware proxy that authorizes **every single request** against
identity, device posture, network context and a continuously recomputed risk
score — plus the segmented network topology that makes bypassing it impossible.

Built to demonstrate that "VPN + Zero Trust" is not one control but two: an
encrypted transport, and an authorization layer that grants the VPN no trust
whatsoever.

```
                    ┌──────────────────────────────────────────┐
   WireGuard        │      Zero Trust Access Proxy (ZTAP)      │
   peer ───────────▶│                                          │
   10.13.13.7       │  identity → posture → risk → policy      │
                    │         ↓ allow    ↓ step-up    ↓ deny   │
                    └────┬──────────┬──────────┬──────────────-┘
                         │          │          │
                 seg-intranet   seg-files   seg-admin      ← internal networks,
                         │          │          │             no route between them
                    ┌────▼───┐ ┌────▼───┐ ┌────▼───┐
                    │intranet│ │ files  │ │ admin  │
                    │  low   │ │  high  │ │critical│
                    └────────┘ └────────┘ └────────┘
```

---

## Why this is not just a VPN

A classic VPN is a castle-and-moat: hard to enter, but once you are inside the
network you are implicitly trusted and can move laterally. This project
inverts that.

| | Perimeter VPN | This project |
|---|---|---|
| Trust from network position | Full access once connected | **None.** Being on the VPN only lowers a risk score |
| Authorization | Once, at connection time | **Per request**, re-evaluated continuously |
| Device health | Ignored | Attested posture gates every decision |
| Lateral movement | Free inside the perimeter | Blocked at layer 3 by network segmentation |
| Revocation | Effective at next reconnect | Effective on the **next request** |
| Audit | Connection logs | Every decision, with the full reasoning trace |

---

## Quick start

No Docker needed for the core lab.

```bash
python -m venv .venv && .venv/Scripts/activate      # Linux/macOS: source .venv/bin/activate
pip install -r proxy/requirements.txt
python scripts/seed_identities.py
python scripts/run_lab.py
```

Then open <http://127.0.0.1:8080> and sign in.

| User | Password | Groups | Second factor |
|---|---|---|---|
| `alice` | `Alice#Lab2026` | employees, platform-admins | enrolled |
| `bob` | `Bob#Lab2026` | employees, records-team | enrolled |
| `carol` | `Carol#Lab2026` | contractors | enrolled |
| `dave` | `Dave#Lab2026` | employees | **none enrolled** |

The MFA page shows the expected TOTP code so no phone is needed. Set
`ZTAP_REVEAL_TOTP=0` to hide it and enrol a real authenticator app instead.

### Verify it actually works

```bash
python tests/run_scenarios.py
```

19 end-to-end scenarios drive the proxy over HTTP and assert that each
identity / device / network combination gets the decision the policy promises.

```
  PASS   2. Alice, password only -> intranet
  PASS   3. Alice, password only -> file store          (step-up challenge)
  PASS   6. Alice off-VPN -> admin console              (denied: network)
  PASS   9. Carol (contractor) -> admin console         (denied: explicit deny)
  PASS  16. Dave on a quarantined endpoint -> intranet  (denied: everywhere)
  PASS  19. Six wrong passwords, then the correct one   (locked out)
  ...
  19/19 scenarios behaved as the policy promises.
```

---

## What is actually implemented

### Per-request authorization
Nothing is cached from login. Every request re-resolves identity, re-reads
device posture, re-scores risk and re-evaluates policy. Change a device's
compliance in `devices.yaml` and the very next request reacts — no restart,
no re-login.

### Policy engine ([`proxy/app/policy.py`](proxy/app/policy.py))
Declarative YAML with deliberately strict semantics:

1. **Default deny** — no matching rule means refused.
2. **Explicit deny wins** over any allow, regardless of ordering.
3. An allow grants only if **every** requirement holds: identity, MFA freshness,
   risk ceiling, device posture, network, time window.
4. If the *only* unmet requirement is MFA, the engine returns **step-up**
   instead of deny, and the proxy challenges rather than rejecting.

Every evaluation emits a full trace, so the audit log answers *why* a request
was allowed or denied without re-running anything.

### Continuous risk scoring ([`proxy/app/risk.py`](proxy/app/risk.py))
Weighted signals recomputed per request: unregistered device (+35), session IP
change mid-flight (+40, a hijack indicator), device/owner mismatch (+30),
unmanaged endpoint (+20), missing MFA (+20), off-VPN (+15), unpatched (+15),
recent auth failures, off-hours access. Rules set risk ceilings per resource
tier.

### Device posture ([`proxy/app/devices.py`](proxy/app/devices.py))
An inventory models what an MDM/EDR agent would attest: managed, disk
encryption, patch level, EDR presence, plus a `quarantined` flag for incident
response. An unknown device is treated as unmanaged — the lookup never fails
open. Flip `quarantined: true` and every session on that endpoint is cut off on
its next request.

### Session handling ([`proxy/app/session.py`](proxy/app/session.py))
The cookie carries only an opaque HMAC-signed session id; all mutable state is
server-side. That buys instant revocation and continuous re-verification, which
a stateless JWT cannot offer.

### Authentication ([`proxy/app/identity.py`](proxy/app/identity.py))
scrypt password hashing (stdlib, memory-hard), constant-time comparison, TOTP
second factor with drift tolerance, per-account lockout, and equal-cost
verification for unknown usernames to prevent account enumeration.

### Network segmentation ([`docker-compose.yml`](docker-compose.yml))
Each protected service sits alone on its own `internal: true` network. The
proxy is the only container attached to all of them. A compromised `intranet`
container has no layer-3 path to `files` or `admin`, and no outbound internet
route for callbacks or exfiltration.

**Authorization and reachability are independent controls — defeating one
still leaves the other standing.**

### Identity propagation ([`proxy/app/gateway.py`](proxy/app/gateway.py))
Upstreams implement no authentication of their own. The proxy injects verified
identity as `X-ZTAP-*` headers and **strips any client-supplied header of the
same name** before forwarding, so a client can never assert its own identity.
The session cookie is also stripped, so a compromised upstream cannot replay
the caller's session.

---

## Running the full topology (Docker)

Requires Docker Desktop.

```bash
cp .env.example .env      # then set ZTAP_SECRET_KEY
docker compose up -d --build
```

```bash
docker compose --profile observability up -d    # Grafana + Loki on :3000
```

```bash
docker compose --profile vpn up -d              # WireGuard on :51820/udp
```

Prove the segmentation holds:

```bash
docker compose exec intranet python -c "import socket;socket.create_connection(('admin',9000),3)"
```

That connection must fail — there is no route between segments.

---

## Layout

```
proxy/
  app/
    main.py       request lifecycle, auth endpoints, control plane
    policy.py     declarative engine: resources, rules, decisions, traces
    risk.py       continuous weighted risk scoring
    devices.py    device inventory and attested posture
    identity.py   scrypt hashing, TOTP, lockout
    session.py    signed session ids, server-side state, revocation
    gateway.py    reverse proxy, header hygiene, identity injection
    audit.py      JSONL structured audit log
  policies/
    policies.yaml   ← the whole security posture, in one readable file
    devices.yaml    ← device inventory
    identities.yaml ← generated, gitignored
services/         three protected upstream applications
tests/            19 end-to-end authorization scenarios
observability/    Loki, Promtail, Grafana provisioning
docs/             architecture and threat model
```

---

## Status

| Component | State |
|---|---|
| Policy engine, risk scoring, posture, sessions, auth | Implemented, 19/19 scenarios passing |
| Three protected upstreams + identity injection | Implemented and verified |
| Audit log (JSONL) + live dashboard | Implemented and verified |
| Docker Compose segmentation | Written, **not yet run** — needs Docker Desktop |
| Grafana + Loki provisioning | Written, **not yet run** |
| WireGuard transport | Written, **not yet run**. See [docs/architecture.md](docs/architecture.md) for the source-IP preservation caveat |

Everything in the first three rows was executed and verified locally. The
Docker rows are configuration that has not been started yet.

---

## Documentation

- [docs/architecture.md](docs/architecture.md) — request lifecycle, design decisions, trade-offs
- [docs/threat-model.md](docs/threat-model.md) — what this defends against, and what it does not

## Not production software

A lab. Notably: identities live in YAML rather than a real IdP, device posture
is a static inventory rather than a live MDM feed, TLS terminates outside this
scope, and lockout/session state is in-process memory that resets on restart.
[docs/threat-model.md](docs/threat-model.md) lists the gaps deliberately.
