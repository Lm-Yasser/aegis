# Threat model

Scope: an internal application estate reached by remote staff and contractors,
where the attacker is assumed to already have *something* — stolen credentials,
a foothold on an endpoint, or a position on the network.

The guiding assumption is breach. Controls are judged by what they contain
after something has already gone wrong, not by whether they keep everyone out.

---

## Defended

### Stolen password, attacker's own machine
The credential is valid, so authentication succeeds. It buys almost nothing:

- The device is not in the inventory → `device_unregistered` (+35).
- No second factor → step-up challenge that the attacker cannot satisfy.
- Every resource above the lowest tier requires `device.known` or
  `device.managed`, which an unregistered endpoint fails outright.

**Verified by scenario 17** — Alice's own valid credentials plus MFA, from an
unregistered device, are refused the file store.

### Credential stuffing / brute force
Five failures locks the account for 300 seconds. Unknown usernames cost the
same scrypt work as real ones, so response timing does not reveal which
accounts exist. Lockouts are audited as `auth.account_locked`.

**Verified by scenario 19.**

### Lateral movement after compromising one service
Two independent controls:

- **Layer 3** — each upstream is alone on an `internal: true` network. There is
  no route from `intranet` to `files` or `admin`, and no outbound internet
  route for callbacks or exfiltration.
- **Layer 7** — even with a route, requests carry no session and no identity;
  the policy engine's default deny refuses them.

### Session hijacking
Session cookies are `HttpOnly` and carry an opaque HMAC-signed id, so an XSS
payload cannot read a usable token and a forged id fails signature
verification. If a cookie is stolen wholesale, replaying it from a different
address raises `session_ip_change` (+40), which pushes the score past the
ceiling on every tier above the intranet.

### Compromised endpoint, valid user
Setting `quarantined: true` in the inventory triggers a conditional deny rule
that fires for **all** resources on the endpoint's next request. The user can
still authenticate; they simply reach nothing.

**Verified by scenario 16.**

### Forged network position (source-IP spoofing)
An attacker who learns the VPN range and sets a source address inside it gains
nothing. Zones flagged `require_tunnel` need an HMAC attestation minted by the
terminator over the peer address, keyed by the proxy secret; a client cannot
produce one. Without it the zone collapses to `none` trust, takes +60 risk —
worse than plain internet — and `block-spoofed-tunnel-claims` denies it outright.

The design choice worth stating: a spoofed claim is treated as **worse** than no
claim. Trusting a bare source IP is the failure mode that makes perimeter models
collapse, so forging one has to cost more than being honestly untrusted.

**Verified by scenarios 19 and 20.**

### Access from known-hostile infrastructure
Ranges seen in prior incidents (Tor exits, bulletproof hosting) sit in a zone
with `none` trust and a +55 weight, plus an explicit deny rule. Credentials still
authenticate — the account is valid — but every resource is refused.

**Verified by scenario 21.**

### Untrusted local networks
Zones are graded rather than binary, so the same user on the same compliant
device gets different answers from the branch LAN (medium trust, +8) and the
office guest SSID (low trust, +25). The second pushes past the file store's risk
ceiling while the first does not.

**Verified by scenarios 22 and 23.**

### Privilege escalation by a contractor
`contractors-never-admin` is an explicit deny, and deny beats any allow
regardless of ordering or how good the contractor's posture is. Adding an
overly generous allow rule later cannot accidentally grant it.

**Verified by scenario 9.**

### Insider on an out-of-compliance device
Tiered requirements degrade access gracefully rather than all-or-nothing. Bob's
laptop is managed and encrypted but behind on patches: he reads the file store
and cannot write to it, because writes demand full compliance.

**Verified by scenarios 11 and 13.**

### Tampering with the inputs to authorization
The control plane is subject to the same rules as everything else. This is not
housekeeping: `POST /_aegis/posture` rewrites device attestations, which are an
*input* to every decision. Left open, an anonymous caller could mark an
unmanaged laptop compliant and unlock the file store, or set `quarantined` on a
colleague's device and lock them out of everything.

The audit feed, the full ruleset, the zone map and the what-if simulator are
admin-only for a related reason: together they describe exactly which identity,
device and network combination is the cheapest way in.

Only `/_aegis/health` is public, and it reports nothing beyond liveness and how
many rules loaded — an orchestrator has to be able to probe it before anyone has
authenticated. Anything describing the deployment's security posture sits behind
`/_aegis/diagnostics`.

Authentication is not authorization here either: a fully authenticated,
MFA-satisfied, low-risk employee still gets 403 from the admin endpoints.

**Verified by scenarios 18-22.**

### Identity spoofing via headers
Every inbound `X-AEGIS-*` header is dropped before forwarding, so a client
cannot assert its own identity, groups or risk score to an upstream.

### Session replay by a compromised upstream
The session cookie is stripped before forwarding. An upstream that is fully
owned never sees a token it could replay against another service.

---

## Not defended

Stated plainly, because a threat model that claims everything is worthless.

| Gap | Why it matters | Mitigation outside this scope |
|---|---|---|
| **No TLS in the proxy** | Credentials and cookies are plaintext on the wire without a TLS front-end | Terminate at Caddy/nginx; set `AEGIS_COOKIE_SECURE=1` |
| **Falsifiable device identity** | The device id is a header/cookie, not a cryptographic attestation. Anyone can claim `LAPTOP-ALICE-01` | mTLS client certificates from an MDM-provisioned keystore, or TPM attestation |
| **Static posture** | Compliance reflects the YAML file, not the live endpoint state | Poll an MDM API and expire stale attestations |
| **No CSRF tokens** | Forms rely on `SameSite=Lax` alone, which is thin for state-changing requests | Per-session synchroniser tokens |
| **In-memory lockout counters** | Restarting the proxy clears them; an attacker who can trigger restarts resets their budget | Redis-backed counters |
| **Audit log is locally writable** | Host compromise permits tampering after the fact | Already shipped to Loki; treat local disk as a buffer only |
| **Host compromise of the proxy** | It holds the signing key and bridges every segment — it is the single highest-value target | Hardware key storage, strict host hardening, dedicated host |
| **Denial of service** | No rate limiting beyond per-account lockout | Edge rate limiting |
| **Lab-mode simulation headers** | With `LAB_MODE` on, `X-Lab-Client-IP` and `X-Lab-Tunnel` let a client choose its own network position and mint attestation. This is a demo affordance and would be a critical hole if shipped | Compile-time flag or build variant; the production path already ignores both |
| **Shared attestation key** | Tunnel tokens are HMACs under the same secret the proxy uses for sessions. A proxy compromise yields both | Separate key for terminator attestation, rotated independently |
| **Malicious insider with admin rights** | Alice can edit policy and grant herself anything | Policy in version control with signed commits and four-eyes review |

### The device identity gap is the important one

The whole posture layer rests on the client honestly presenting its device id.
In the lab that is a header, which any attacker can set — so an attacker who
knows a compliant device id can impersonate a compliant device and defeat every
`device.*` requirement at once.

Closing it properly means binding device identity to something unforgeable:
mTLS with a certificate whose private key is non-exportable and provisioned by
the MDM. That is the correct production design, and it is not implemented here.
The rest of the posture logic is built to accept that substitution without
changing — `DeviceRegistry.lookup()` is the only call site that would move from
a header to a client-certificate subject.
