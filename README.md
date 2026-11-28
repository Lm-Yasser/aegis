# AEGIS

**Access Enforcement Gateway for Identity & Segmentation**

An identity-aware proxy that authorizes **every single request** against identity,
device posture, network zone and a continuously recomputed risk score — plus the
segmented network topology that makes bypassing it impossible.

Built to demonstrate that "VPN + Zero Trust" is not one control but two: an
encrypted transport, and an authorization layer that grants the VPN no trust
whatsoever.

```
                        ┌──────────────────────────────────────────┐
   WireGuard peer       │                 AEGIS                    │
   10.13.13.7 ─────────▶│                                          │
   + tunnel attestation │ identity → posture → zone → risk → policy│
                        │      ↓ allow    ↓ step-up     ↓ deny     │
                        └────┬──────────┬──────────┬───────────────┘
                             │          │          │
                     seg-intranet   seg-files   seg-admin   ← internal networks,
                             │          │          │          no route between them
                        ┌────▼───┐ ┌────▼───┐ ┌────▼───┐
                        │intranet│ │ files  │ │ admin  │
                        │  low   │ │  high  │ │critical│
                        └────────┘ └────────┘ └────────┘
```

---

## Why this is not just a VPN

A classic VPN is a castle-and-moat: hard to enter, but once inside you are
implicitly trusted and can move laterally. AEGIS inverts that.

| | Perimeter VPN | AEGIS |
|---|---|---|
| Trust from network position | Full access once connected | **None.** A zone only contributes a risk weight |
| Authorization | Once, at connection time | **Per request**, re-evaluated continuously |
| Device health | Ignored | Attested posture gates every decision |
| Lateral movement | Free inside the perimeter | Blocked at layer 3 by network segmentation |
| Revocation | Effective at next reconnect | Effective on the **next request** |
| Audit | Connection logs | Every decision, with its full reasoning trace |

---

## Quick start

**Windows** — after the one-time setup below, press <kbd>Win</kbd>, type `aegis`,
press Enter. The lab starts in the background and the dashboard opens.

One-time setup (no Docker required):

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r proxy\requirements.txt
.venv\Scripts\python.exe scripts\seed_identities.py
powershell -ExecutionPolicy Bypass -File scripts\install-aegis.ps1 -Desktop
```

Or run it directly, on any platform:

```bash
python scripts/run_lab.py
```

Then open <http://127.0.0.1:8080>.

| User | Password | Groups | Second factor |
|---|---|---|---|
| `alice` | `Alice#Lab2026` | employees, platform-admins | enrolled |
| `bob` | `Bob#Lab2026` | employees, records-team | enrolled |
| `carol` | `Carol#Lab2026` | contractors | enrolled |
| `dave` | `Dave#Lab2026` | employees | **none enrolled** |
| `frank` | `Frank#Lab2026` | employees | enrolled (reserved for the lockout test) |

Sign in as `alice` for the admin view; as `bob` to see the same dashboard with
every admin control absent.

The MFA page shows the expected TOTP code, so no phone is needed. Set
`AEGIS_REVEAL_TOTP=0` to hide it and enrol a real authenticator app.

Stop it with `powershell -File scripts\aegis.ps1 -Stop`.

### Verify it actually works

Three checks, all runnable locally and all run in CI:

```bash
python tests/run_scenarios.py         # 30 end-to-end authorization scenarios
python tests/check_time_stability.py  # decisions must not drift with the clock
python tests/verify_segmentation.py   # network isolation (needs the stack up)
```

The scenarios drive the proxy over HTTP and assert that each identity / device /
network combination gets the decision the policy promises.

```
  PASS   3. Alice, password only -> file store          (step-up challenge)
  PASS   6. Alice off-VPN -> admin console              (denied: network)
  PASS   9. Carol (contractor) -> admin console         (denied: explicit deny)
  PASS  16. Dave on a quarantined endpoint              (denied: everywhere)
  PASS  19. VPN address with no tunnel attestation      (denied: spoofed claim)
  PASS  21. Valid credentials from a hostile range      (denied: zone)
  PASS  23. Bob from guest wifi -> file store           (denied: risk ceiling)
  PASS  25. Anonymous rewrites device posture           (denied: 401)
  PASS  27. Non-admin quarantines a colleague's device  (denied: 403)
  ...
  30/30 scenarios behaved as the policy promises.
```

The suite is deliberately re-runnable: lockout and session state live in memory,
so a second pass immediately after the first proves no scenario leaves state
that poisons the next. CI runs it twice for exactly that reason.

`check_time_stability.py` walks all 1440 (subject × device × zone × MFA ×
resource) combinations at every hour of the day and fails if any decision varies
without a rule saying it should. It earned its keep — see
[docs/architecture.md](docs/architecture.md#risk-scores-must-not-depend-on-the-clock).

---

## The interesting parts

### Per-request authorization
Nothing is cached from login. Every request re-resolves identity, re-reads device
posture, re-resolves the network zone, re-scores risk and re-evaluates policy.

### Policy engine ([`proxy/app/policy.py`](proxy/app/policy.py))
Declarative YAML with deliberately strict semantics:

1. **Default deny** — no matching rule means refused.
2. **Explicit deny wins** over any allow, regardless of ordering.
3. An allow grants only if **every** requirement holds: identity, MFA freshness,
   risk ceiling, device posture, network zone, time window.
4. If the *only* unmet requirement is MFA, the engine returns **step-up** instead
   of deny, and the proxy challenges rather than rejecting.

Rules also support `when:` conditions, which makes conditional denials possible —
that is how an incident-response quarantine flag cuts a device off everywhere.

### Network zones ([`proxy/app/network.py`](proxy/app/network.py))
Not a binary "on the VPN or not". Each source address resolves to a named zone
with its own trust level and risk weight — corporate tunnel, datacenter, branch
LAN, guest wifi, residential ISP, known-hostile ranges. Policy can require a
specific zone or a minimum trust level.

**Tunnel attestation** is the sharp edge: zones flagged `require_tunnel` need
cryptographic proof (an HMAC minted by the VPN terminator, never by the client)
that the request really came through the tunnel. An address inside the tunnel
range *without* that proof is an active spoofing attempt, so it collapses to
`none` trust, scores worse than plain internet, and is denied outright.

### Continuous risk scoring ([`proxy/app/risk.py`](proxy/app/risk.py))
Weighted signals recomputed per request: spoofed tunnel claim (+60), session IP
change mid-flight (+40, a hijack indicator), unregistered device (+35),
device/owner mismatch (+30), zone trust dropping mid-session (+15 per level),
unmanaged endpoint (+20), missing MFA (+20), unpatched (+15), plus the zone's own
weight. Rules set risk ceilings per resource tier.

### The control plane obeys its own rules
The proxy's own endpoints are authorized like everything else. `/_aegis/posture`
rewrites device attestations — an *input* to every decision — so it is
admin-only; so are the audit feed, the ruleset, the zone map and the what-if
simulator. Only the health probe is public, and it reports nothing but liveness.

An authenticated, MFA-satisfied, low-risk employee still gets 403 from the admin
endpoints. Authentication is not authorization.

### Live control centre
The dashboard is not a read-only view. You can change network zone, device,
tunnel attestation and individual posture flags **while signed in**, and watch
policy react on the next request — no re-authentication, no restart. There is
also a what-if simulator that evaluates a hypothetical subject / device / network
without touching your own session.

This is what makes the Zero Trust behaviour demonstrable rather than merely
described.

### Device posture ([`proxy/app/devices.py`](proxy/app/devices.py))
An inventory models what an MDM/EDR agent would attest: managed, disk encryption,
patch level, EDR presence, plus a `quarantined` flag. An unknown device is
treated as unmanaged — the lookup never fails open. Runtime overrides sit on top
of the YAML baseline, as an MDM push would.

### Sessions ([`proxy/app/session.py`](proxy/app/session.py))
The cookie carries only an opaque HMAC-signed session id; all mutable state is
server-side. That buys instant revocation and continuous re-verification, which a
stateless JWT cannot offer.

### Authentication ([`proxy/app/identity.py`](proxy/app/identity.py))
scrypt password hashing (stdlib, memory-hard), constant-time comparison, TOTP
with drift tolerance, per-account lockout, and equal-cost verification for
unknown usernames to prevent account enumeration.

### Network segmentation ([`docker-compose.yml`](docker-compose.yml))
Each protected service sits alone on its own `internal: true` network. The proxy
is the only container attached to all of them. A compromised `intranet` container
has no layer-3 path to `files` or `admin`, and no outbound internet route.

**Authorization and reachability are independent controls — defeating one still
leaves the other standing.**

### Identity propagation ([`proxy/app/gateway.py`](proxy/app/gateway.py))
Upstreams implement no authentication of their own. The proxy injects verified
identity as `X-AEGIS-*` headers and **strips any client-supplied header of the
same name** before forwarding. The session cookie is stripped too, so a
compromised upstream cannot replay the caller's session.

---

## Running the full topology (Docker)

```bash
cp .env.example .env      # then set AEGIS_SECRET_KEY
docker compose up -d --build
```

```bash
docker compose --profile observability up -d    # Grafana + Loki on :3000
```

```bash
docker compose --profile vpn up -d              # WireGuard on :51820/udp
```

Prove the segmentation holds — this must fail:

```bash
docker compose exec intranet python -c "import socket;socket.create_connection(('admin',9000),3)"
```

---

## Layout

```
proxy/
  app/
    main.py       request lifecycle, auth, control plane, live state API
    policy.py     declarative engine: resources, rules, decisions, traces
    network.py    zone resolution, trust levels, tunnel attestation
    risk.py       continuous weighted risk scoring
    devices.py    device inventory, attested posture, runtime overrides
    identity.py   scrypt hashing, TOTP, lockout
    session.py    signed session ids, server-side state, revocation
    gateway.py    reverse proxy, header hygiene, identity injection
    audit.py      JSONL structured audit log
  policies/
    policies.yaml   ← the whole security posture, in one readable file
    networks.yaml   ← network zones and trust levels
    devices.yaml    ← device inventory
    identities.yaml ← generated, gitignored
services/         three protected upstream applications
tests/
  run_scenarios.py        30 end-to-end authorization scenarios
  check_time_stability.py decisions must not drift with the clock
  verify_segmentation.py  network isolation, against a live stack
scripts/          launcher, Start Menu installer, identity seeder
observability/    Loki, Promtail, Grafana provisioning
docs/             architecture and threat model
.github/workflows/ci.yml  lint, scenarios, Docker topology, segmentation
```

---

## Status

| Component | State |
|---|---|
| Policy engine, zones, risk, posture, sessions, auth | Implemented, 30/30 scenarios passing |
| Live control centre and what-if simulator | Implemented and verified |
| Three protected upstreams + identity injection | Implemented and verified |
| Audit log (JSONL) + live dashboard | Implemented and verified |
| Windows launcher and Start Menu integration | Implemented and verified |
| Lint + time-stability checks | Clean, 1440 combinations stable |
| CI pipeline (lint, scenarios, Docker, segmentation) | Written, **not yet run** — needs a first push to GitHub |
| Docker Compose segmentation | Written, **not yet run** — needs Docker Desktop locally, or the CI job |
| Grafana + Loki provisioning | Written, **not yet run** |
| WireGuard transport | Written, **not yet run**. See [docs/architecture.md](docs/architecture.md) for the source-IP caveat |

Everything above the CI row was executed and verified locally. The rows below it
are configuration that has not been started yet — the CI pipeline exists partly
so the Docker half gets verified on a Linux runner rather than taken on trust.

---

## Documentation

- [docs/architecture.md](docs/architecture.md) — request lifecycle, design decisions, trade-offs
- [docs/threat-model.md](docs/threat-model.md) — what this defends against, and what it does not
- [docs/conformite/AEGIS-cartographie-ISO27001-NIST.pdf](docs/conformite/AEGIS-cartographie-ISO27001-NIST.pdf) — mapping of the controls to ISO/IEC 27001:2022 Annex A and NIST CSF 2.0, gap analysis and recommendations (French)

## Not production software

A lab. Identities live in YAML rather than a real IdP, device posture is a static
inventory rather than a live MDM feed, TLS terminates outside this scope, and
session state is in-process memory that resets on restart.
[docs/threat-model.md](docs/threat-model.md) lists the gaps deliberately.
