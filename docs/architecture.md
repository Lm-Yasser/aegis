# Architecture

## Request lifecycle

Every request that is not a proxy-owned path (`/login`, `/mfa`, `/_aegis/*`)
goes through the same seven steps. There is no fast path and no cache.

```
1. RESOLVE     Host header → resource, else longest matching path prefix.
               Unmatched → deny (default deny applies to routing too).

2. IDENTIFY    Session cookie → HMAC verify → server-side session lookup.
               Revoked or expired sessions resolve to anonymous.

3. POSTURE     Device id (header or cookie) → inventory lookup.
               Unknown device → weakest posture, never trusted by default.

4. SCORE       Weighted risk signals, recomputed now — not read from login.

5. DECIDE      Policy engine: default deny, explicit deny wins, allow requires
               every condition, MFA-only gap yields step-up.

6. AUDIT       One JSONL line with the decision and its full reasoning trace.

7. ACT         allow   → strip client X-AEGIS-*, inject verified identity, forward
               step_up → 303 to /mfa?next=…
               deny    → 403 with the trace rendered
```

## Component map

| Module | Responsibility | Key decision |
|---|---|---|
| `main.py` | Lifecycle orchestration, auth endpoints, control plane | Catch-all route registered last so reserved paths win |
| `policy.py` | Resources, rules, evaluation, traces | Deny-wins, default-deny, step-up as a first-class outcome |
| `risk.py` | Weighted signal scoring | Recomputed per request; nothing cached from login |
| `devices.py` | Inventory and attested posture | Unknown device fails closed |
| `identity.py` | Passwords, TOTP, lockout | scrypt from stdlib; equal cost for unknown users |
| `session.py` | Session state and revocation | Opaque signed id + server-side state |
| `gateway.py` | Reverse proxy | Strips client identity headers and the session cookie |
| `audit.py` | Structured logging | JSONL, so Promtail needs no parsing rules |

---

## Design decisions

### Server-side sessions, not stateless JWTs

A signed JWT is self-contained, which is exactly the problem: to revoke one you
need a blocklist, and to reflect a posture change you must wait for expiry. The
cookie here carries only an opaque HMAC-signed id; all mutable state lives
server-side.

The cost is real — the proxy becomes stateful, so horizontal scaling needs
shared session storage (Redis) rather than being free. For a security control
whose whole premise is "assume breach", instant revocation is worth that.

### Step-up as a decision outcome, not an error

When the only unmet requirement is a second factor, denying is the wrong answer
— the user may well be entitled to access, they just have not proven enough
yet. The engine returns `STEP_UP`, the proxy challenges, and the original
destination is preserved through `?next=`.

This mirrors how BeyondCorp and Cloudflare Access behave, and it is why
`_check_requirements` returns a *list* of unmet labels rather than a boolean:
the engine has to distinguish "only MFA missing" from "MFA and three other
things missing".

### The control plane is not exempt

An identity-aware proxy that authorizes every proxied request, then serves its
own audit log and posture-mutation endpoints to anyone who can reach the port,
has not implemented Zero Trust. It has implemented a perimeter with a hole in
the middle.

A single `guard(request, admin=..., path=...)` helper runs the same
identity resolution as the data plane and returns 401 or 403 with an audited
`control.deny` event. Applied consistently:

| Endpoint | Access | Why |
|---|---|---|
| `/_aegis/health` | public | Liveness probe; must answer pre-auth. Reports only status and how much policy loaded |
| `/_aegis/whoami`, `/access`, `/state`, `/simulate` | authenticated | Scoped to the caller's own session and context |
| `/_aegis/audit`, `/policy`, `/zones`, `/sessions`, `/diagnostics` | admin | Everyone's decisions, the full ruleset, network topology |
| `/_aegis/posture`, `/posture/reset` | admin | **Mutates an input to every authorization decision** |
| `/_aegis/simulate/whatif` | admin | Evaluates policy for other subjects |

The template hides controls a non-admin cannot use, but that is cosmetic — the
server enforces this independently, and the scenarios assert the server side
rather than the rendering.

### Risk scores must not depend on the clock

An early version of `risk.py` added +10 to the score outside business hours. It
seemed reasonable — access at 03:00 *is* more suspicious — and it was wrong.

A risk score is compared against per-rule ceilings. Adding a time-varying term
to the score therefore puts a 10-point band of instability around **every**
ceiling in the system at once: a rule written as `max_risk: 70` silently behaves
as `max_risk: 60` at night. Any subject whose score lands in that band flips
between allow and deny depending on when the request arrives, and nothing in the
policy file hints that it does.

`tests/check_time_stability.py` evaluates all 1440 (subject × device × zone ×
MFA × resource) combinations at each of the 24 hours and reports any whose
decision is not constant. It found **68** such combinations, several sitting
exactly on a ceiling.

The fix was not to retune the thresholds — that would have left the same trap
armed for the next policy edit. The signal was removed outright:

> Time of day is a policy dimension, not a property of the request's security
> context. It belongs in an explicit `hours:` requirement on the rules that want
> it, where it is declared, auditable, and visible in the decision trace. The
> risk score measures device, network and session integrity — things that are
> true regardless of what time it is.

The admin console still refuses overnight access, via `hours: "07:00-20:00"`.
The check now reports exactly four time-varying decisions, all of them that rule,
and fails CI if a fifth ever appears.

### Network zones, not a VPN boolean

An early version had a single `ip_in_vpn()` predicate. It was too coarse: it made
"guest wifi in the office lobby" and "a known Tor exit node" score identically,
and it could not express "the branch LAN is more trusted than home broadband but
less than the tunnel".

`network.py` resolves a source address to a named zone carrying a trust level
(`none`/`low`/`medium`/`high`) and its own risk weight. Most-specific prefix
wins, so a `/24` carve-out beats an enclosing `/16`. Policy can then require
`zones: [corporate-vpn]`, or `min_trust: high`, rather than a bare boolean.

The important addition is **tunnel attestation**. A zone flagged
`require_tunnel` is not satisfied by a plausible source address alone — the
request must also carry an HMAC minted by the VPN terminator over the peer
address, keyed by the proxy secret. A client cannot forge one.

An address inside a tunnel range *without* that attestation is therefore not
merely untrusted, it is an active spoofing attempt. It collapses to `none` trust,
takes a +60 risk weight (worse than plain internet at +20), and a dedicated deny
rule refuses it outright. Trusting a source IP without attestation is exactly the
mistake that makes perimeter models fail; making the spoofed case *worse* than
the honest one is the difference.

### Network position as a signal, never a gate

Zone membership feeds a risk signal weighted by that zone. It is deliberately
not a hard requirement anywhere except the admin console, where
`zones: [corporate-vpn, datacenter]` with `min_trust: high` is an explicit
defence-in-depth layer *on top of* identity, MFA freshness, full device
compliance and a risk ceiling of 25.

If VPN membership alone granted anything, this would be a perimeter model
wearing a Zero Trust label.

### Two independent controls: authorization and reachability

The policy engine decides *whether* a request is allowed. The Docker network
topology decides *whether a path exists at all*. These are enforced by
different mechanisms — application logic versus the kernel's routing — so a
bug in one does not void the other.

Concretely: a policy bug that wrongly allows `intranet → admin` still fails,
because those containers share no network. A container escape on `intranet`
still cannot reach `files`, and `internal: true` denies it an outbound route
for callbacks.

### Hot-reloading policy

`policy_hot_reload` re-reads the YAML whenever its mtime changes. Editing
`devices.yaml` to quarantine an endpoint takes effect on the next request. The
trade-off is a `stat()` per request, which is negligible next to the network
hop, and it makes the control plane visibly decoupled from the data plane.

### Environment interpolation in policy

`${VAR:-default}` is expanded when the YAML is read, so upstream addresses
differ between the local launcher and Docker Compose without forking the policy
file, and no environment-specific value is committed.

---

## Header hygiene

The trust boundary is precise:

| Direction | Handling |
|---|---|
| Client → proxy | Every inbound `X-AEGIS-*` header is **dropped**. A client cannot assert its own identity, groups or risk. |
| Client → upstream | The session cookie is **stripped**, so a compromised upstream cannot replay the caller's session. |
| Proxy → upstream | Verified identity injected: subject, groups, MFA state, risk score and band, device id and compliance, and the granting rule id. |
| Both directions | Hop-by-hop headers removed per RFC 7230. |

Upstreams trust these headers because the only route to them is the proxy —
which the network segmentation enforces, not merely asserts. Take away the
segmentation and header injection becomes trivially forgeable; the two controls
depend on each other and are documented as a pair for that reason.

---

## Lab mode and the control centre

The dashboard can change device, source address and tunnel attestation live, and
policy reacts on the next request. That is a demonstration affordance, and it is
deliberately fenced off.

`LAB_MODE` in `main.py` gates two headers: `X-Lab-Client-IP` (simulated source
address) and `X-Lab-Tunnel` (mint a valid tunnel attestation). Outside lab mode
only the real socket address counts and only a genuine terminator-issued token is
accepted, **because a client must never be able to describe its own network
position**. That is the same principle as dropping inbound `X-AEGIS-*` headers,
applied to the network layer.

Device posture overrides are different in kind: they model an MDM push, which is
a legitimate control-plane input rather than a client claim. They are held in a
separate map from the YAML inventory so the declared baseline stays intact and
`POST /_aegis/posture/reset` drops them in one call.

The reason this matters for the demo: flipping `patched` off and watching the
admin console close on the next request — with no re-login and no restart — is
what distinguishes continuous verification from a login-time check. Describing
it is cheap; showing it is the point.

---

## WireGuard: the source-IP caveat

The `vpn` profile runs `linuxserver/wireguard`, which by default masquerades
outbound traffic (`POSTROUTING -j MASQUERADE`). That rewrites the source
address, so the proxy would see the WireGuard container's Docker IP rather than
the peer's `10.13.13.x` address — and `ip_in_vpn()` would score every request
identically, VPN or not.

Two ways to resolve it, neither yet exercised in this repo:

1. **Exclude the proxy network from masquerading.** Add a `PostUp` rule to
   `wireguard/config/wg0.conf` that skips MASQUERADE for the `edge` subnet, so
   the peer's real address survives to the proxy:

   ```
   PostUp = iptables -t nat -I POSTROUTING 1 -s 10.13.13.0/24 -d 172.28.0.0/16 -j RETURN
   ```

   Requires the `edge` subnet to be routable from the WireGuard container,
   which the fixed `172.28.0.0/16` IPAM block in `docker-compose.yml` provides.

2. **Add the WireGuard container's Docker address as a zone in `networks.yaml`.** Simpler,
   but weaker: it proves traffic arrived through the tunnel without
   distinguishing individual peers.

Option 1 is correct and is the intended configuration. Until it is tested
against a real peer, the local launcher's simulated source address
(`X-Lab-Client-IP`) stands in — gated behind `LAB_MODE`, because outside the lab
a client must never be able to describe its own network position.

---

## Known limitations

| Limitation | Consequence | Path forward |
|---|---|---|
| Sessions and lockout counters live in process memory | A restart drops all sessions; multiple replicas do not share state | Redis-backed session and counter store |
| Identities in YAML | No self-service, no password rotation, no federation | Swap `IdentityStore` for OIDC against Keycloak/Authentik |
| Device posture is a static inventory | Compliance reflects the file, not the endpoint | Consume an MDM API (Intune Graph, Jamf) on a refresh interval |
| No TLS termination in the proxy | Cookies are `Secure`-flagged only when `AEGIS_COOKIE_SECURE=1` | Front with Caddy/nginx, or add TLS to uvicorn |
| Whole request body buffered before forwarding | Large uploads consume proxy memory | Stream with `httpx` `stream=True` and a streaming response |
| Audit log is append-only on local disk | Log tampering after host compromise is possible | Ship to Loki (already wired) and treat the local file as a buffer |
