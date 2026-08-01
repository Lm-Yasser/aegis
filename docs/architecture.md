# Architecture

## Request lifecycle

Every request that is not a proxy-owned path (`/login`, `/mfa`, `/_ztap/*`)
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

7. ACT         allow   → strip client X-ZTAP-*, inject verified identity, forward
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

### Network position as a signal, never a gate

`ip_in_vpn()` feeds a +15 risk signal when the client is outside the trusted
ranges. It is deliberately not a hard requirement anywhere except the admin
console, where `network: [vpn]` is an explicit defence-in-depth layer *on top
of* identity, MFA freshness, full device compliance and a risk ceiling of 25.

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
| Client → proxy | Every inbound `X-ZTAP-*` header is **dropped**. A client cannot assert its own identity, groups or risk. |
| Client → upstream | The session cookie is **stripped**, so a compromised upstream cannot replay the caller's session. |
| Proxy → upstream | Verified identity injected: subject, groups, MFA state, risk score and band, device id and compliance, and the granting rule id. |
| Both directions | Hop-by-hop headers removed per RFC 7230. |

Upstreams trust these headers because the only route to them is the proxy —
which the network segmentation enforces, not merely asserts. Take away the
segmentation and header injection becomes trivially forgeable; the two controls
depend on each other and are documented as a pair for that reason.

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

2. **Set `ZTAP_VPN_CIDRS` to the WireGuard container's Docker address.** Simpler,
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
| No TLS termination in the proxy | Cookies are `Secure`-flagged only when `ZTAP_COOKIE_SECURE=1` | Front with Caddy/nginx, or add TLS to uvicorn |
| Whole request body buffered before forwarding | Large uploads consume proxy memory | Stream with `httpx` `stream=True` and a streaming response |
| Audit log is append-only on local disk | Log tampering after host compromise is possible | Ship to Loki (already wired) and treat the local file as a buffer |
