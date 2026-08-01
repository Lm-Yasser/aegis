"""Zero Trust Access Proxy (AEGIS) - control plane + data plane.

Request lifecycle for anything that is not a proxy-owned path:

    resolve resource -> identify subject -> read device posture
      -> score risk -> evaluate policy -> audit -> forward | challenge | deny

Nothing is trusted implicitly: not the network the request arrives from, not a
previously issued session, not headers the client supplies about itself.
"""

from __future__ import annotations

import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any
from urllib.parse import quote, urlparse

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from . import audit, gateway
from .config import BASE_DIR, settings
from .devices import OVERRIDABLE, devices
from .identity import hash_password, identities, verify_password
from .network import ZoneMatch, issue_tunnel_token, networks
from .policy import ALLOW, STEP_UP, RequestContext, policy
from .risk import assess
from .session import Session, sessions, sign_sid

templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Paths the proxy serves itself; never forwarded to an upstream.
RESERVED_PREFIXES = ("/login", "/logout", "/mfa", "/_aegis", "/static", "/favicon.ico")

LAB_MODE = True  # enables the simulated-network and device pickers

# Hashed once at import so failed logins for unknown accounts cost the same
# scrypt work as real ones (username-enumeration defence).
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


@asynccontextmanager
async def lifespan(_: FastAPI):
    audit.record(
        "proxy.start",
        resources=[r.id for r in policy.all_resources()],
        rules=len(policy.all_rules()),
        zones=[z.id for z in networks.all_zones()],
    )
    if settings.is_dev_secret:
        print("[aegis] WARNING: using the built-in development secret key.")
        print("[aegis]          Set AEGIS_SECRET_KEY before exposing this anywhere.")
    yield
    await gateway.close_client()
    audit.record("proxy.stop")


app = FastAPI(
    title="Zero Trust Access Proxy",
    description="Identity-aware proxy enforcing per-request authorization",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/_aegis/docs",
    openapi_url="/_aegis/openapi.json",
)


# --------------------------------------------------------------------------
# Request-scoped helpers
# --------------------------------------------------------------------------
def client_ip(request: Request) -> str:
    """Resolve the caller's address.

    In lab mode a simulated address may be supplied so the zone model can be
    demonstrated without standing WireGuard up first. This is deliberately
    gated: outside lab mode only the real socket address counts, because a
    client must never be able to describe its own network position.
    """
    if LAB_MODE:
        simulated = request.headers.get("x-lab-client-ip") or request.cookies.get("aegis_lab_ip")
        if simulated:
            return simulated.strip()
    return request.client.host if request.client else ""


def tunnel_token_for(request: Request, ip: str) -> str | None:
    """Attestation proving the request really came through the VPN terminator.

    In production the WireGuard sidecar attaches this and the client never sees
    it. In lab mode a toggle mints a valid one, so the difference between "an
    address in the tunnel range" and "actually through the tunnel" can be
    demonstrated in both directions -- including the spoofing case.
    """
    supplied = request.headers.get("x-tunnel-token")
    if supplied:
        return supplied
    if LAB_MODE:
        toggled = request.headers.get("x-lab-tunnel") or request.cookies.get("aegis_lab_tunnel")
        if str(toggled).strip() in {"1", "true", "on", "yes"}:
            return issue_tunnel_token(ip)
    return None


def resolve_zone(request: Request) -> ZoneMatch:
    ip = client_ip(request)
    return networks.resolve(ip, tunnel_token=tunnel_token_for(request, ip))


def device_id_for(request: Request) -> str:
    return (
        request.headers.get("x-device-id")
        or request.cookies.get(settings.device_cookie)
        or ""
    )


def build_context(
    request: Request,
    *,
    session: Session | None,
    path: str,
    method: str | None = None,
) -> tuple[RequestContext, Any, Any]:
    zone = resolve_zone(request)
    posture = devices.lookup(device_id_for(request))
    user = identities.get(session.username) if session else None

    risk = assess(
        session=session,
        posture=posture,
        zone=zone,
        username=user.username if user else None,
        recent_auth_failures=identities.recent_failure_count(user.username) if user else 0,
    )

    ctx = RequestContext(
        method=(method or request.method).upper(),
        path=path,
        username=user.username if user else None,
        groups=list(user.groups) if user else [],
        authenticated=bool(session and session.active and user and user.enabled),
        mfa_satisfied=bool(session and session.mfa_satisfied),
        mfa_age_seconds=(time.time() - session.mfa_at) if (session and session.mfa_at) else 1e9,
        risk=risk,
        posture=posture,
        zone=zone,
    )
    return ctx, posture, risk


def _ctx_for(base: RequestContext, *, method: str, path: str) -> RequestContext:
    """Re-target a context at a different method/path, keeping the subject."""
    return replace(base, method=method.upper(), path=path)


def current_session(request: Request) -> Session | None:
    session = sessions.get_by_cookie(request.cookies.get(settings.session_cookie))
    if session and not session.active:
        return None
    return session


def safe_next(target: str | None) -> str:
    """Only allow same-site relative redirects (prevents open redirect)."""
    if not target:
        return "/"
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc:
        return "/"
    if not target.startswith("/"):
        return "/"
    return target


def set_session_cookie(response: Response, session: Session) -> None:
    response.set_cookie(
        settings.session_cookie,
        sign_sid(session.sid),
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_seconds,
        path="/",
    )


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, next: str = "/", error: str | None = None):
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "next": safe_next(next),
            "error": error,
            "devices": devices.all_devices(),
            "selected_device": device_id_for(request),
            "lab_ip": request.cookies.get("aegis_lab_ip", ""),
            "lab_tunnel": request.cookies.get("aegis_lab_tunnel", "") in {"1", "true", "on"},
            "zones": networks.all_zones(),
        },
    )


@app.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    device_id: str = Form(""),
    lab_ip: str = Form(""),
    lab_tunnel: str = Form(""),
    next: str = Form("/"),
):
    target = safe_next(next)
    ip = lab_ip.strip() or client_ip(request)
    tunnel_on = lab_tunnel.strip() in {"1", "true", "on", "yes"}
    zone = networks.resolve(ip, tunnel_token=issue_tunnel_token(ip) if tunnel_on else None)

    locked, remaining = identities.is_locked(username)
    if locked:
        audit.record(
            "auth.login_blocked",
            subject=username,
            client_ip=ip,
            reason="account_locked",
            retry_after_seconds=round(remaining),
        )
        return RedirectResponse(
            f"/login?next={quote(target)}&error=Account+temporarily+locked.+Try+again+in+"
            f"{int(remaining)}s",
            status_code=303,
        )

    user = identities.get(username)
    # Always run a hash verification, including for unknown accounts, so that
    # response timing does not reveal which usernames exist.
    password_ok = _verify(password, user)
    ok = bool(user) and user.enabled and password_ok

    if not ok:
        identities.register_failure(username)
        audit.record(
            "auth.login_failed",
            subject=username,
            client_ip=ip,
            device_id=device_id or None,
            reason="invalid_credentials",
        )
        return RedirectResponse(
            f"/login?next={quote(target)}&error=Invalid+username+or+password", status_code=303
        )

    identities.clear_failures(username)
    session = sessions.create(
        username=user.username,
        device_id=device_id or device_id_for(request),
        ip=ip,
        user_agent=request.headers.get("user-agent", ""),
        amr=["pwd"],
        mfa_satisfied=False,
        zone_id=zone.zone.id,
        trust_level=zone.trust_level,
    )
    posture = devices.lookup(session.device_id)
    audit.record(
        "auth.login_success",
        subject=user.username,
        session=session.sid[:8],
        client_ip=ip,
        zone=zone.zone.id,
        zone_trust=zone.trust,
        tunnel_verified=zone.tunnel_verified,
        device_id=session.device_id or None,
        device_known=posture.known,
        groups=user.groups,
        mfa_pending=user.mfa_enrolled,
    )

    response = RedirectResponse(target, status_code=303)
    set_session_cookie(response, session)
    if device_id:
        response.set_cookie(
            settings.device_cookie, device_id, httponly=False, samesite="lax", path="/"
        )
    if lab_ip.strip():
        response.set_cookie("aegis_lab_ip", lab_ip.strip(), httponly=False, samesite="lax", path="/")
    response.set_cookie(
        "aegis_lab_tunnel", "1" if tunnel_on else "0", httponly=False, samesite="lax", path="/"
    )
    return response


def _verify(password: str, user) -> bool:
    """Verify a password, burning equivalent work when the account is unknown."""
    if user is None or not user.password_hash:
        verify_password(password, _DUMMY_HASH)
        return False
    return verify_password(password, user.password_hash)


@app.get("/mfa", response_class=HTMLResponse)
async def mfa_form(request: Request, next: str = "/", error: str | None = None):
    session = current_session(request)
    if not session:
        return RedirectResponse(f"/login?next={quote(safe_next(next))}", status_code=303)
    user = identities.get(session.username)
    if not user:
        return RedirectResponse("/logout", status_code=303)
    return templates.TemplateResponse(
        "mfa.html",
        {
            "request": request,
            "next": safe_next(next),
            "error": error,
            "user": user,
            "enrolled": user.mfa_enrolled,
            "hint_code": identities.current_totp(user),
        },
    )


@app.post("/mfa")
async def mfa_submit(request: Request, code: str = Form(...), next: str = Form("/")):
    target = safe_next(next)
    session = current_session(request)
    if not session:
        return RedirectResponse(f"/login?next={quote(target)}", status_code=303)

    user = identities.get(session.username)
    ip = client_ip(request)

    if not user or not user.mfa_enrolled:
        audit.record(
            "auth.mfa_failed",
            subject=session.username,
            client_ip=ip,
            reason="not_enrolled",
        )
        return RedirectResponse(
            f"/mfa?next={quote(target)}&error=No+second+factor+is+enrolled+for+this+account",
            status_code=303,
        )

    if not identities.verify_totp(user, code):
        identities.register_failure(user.username)
        audit.record(
            "auth.mfa_failed",
            subject=user.username,
            session=session.sid[:8],
            client_ip=ip,
            reason="invalid_code",
        )
        return RedirectResponse(
            f"/mfa?next={quote(target)}&error=Invalid+or+expired+code", status_code=303
        )

    sessions.satisfy_mfa(session)
    identities.clear_failures(user.username)
    audit.record(
        "auth.mfa_success",
        subject=user.username,
        session=session.sid[:8],
        client_ip=ip,
        amr=session.amr,
    )
    return RedirectResponse(target, status_code=303)


@app.get("/logout")
async def logout(request: Request):
    session = current_session(request)
    if session:
        sessions.revoke(session.sid, reason="user_logout")
        audit.record("auth.logout", subject=session.username, session=session.sid[:8])
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(settings.session_cookie, path="/")
    return response


# --------------------------------------------------------------------------
# Control-plane guards
# --------------------------------------------------------------------------
# The control plane is subject to the same rule as everything else: nothing is
# readable or writable just because you can reach the port. These endpoints
# expose the audit trail, the full ruleset, the device inventory and -- in the
# case of /posture -- the ability to change the very attestations that
# authorization decisions are made from. Leaving them open would contradict
# the whole design.
ADMIN_GROUP = "platform-admins"


def guard(
    request: Request, *, admin: bool, path: str
) -> tuple[RequestContext | None, Response | None]:
    """Return (context, None) when allowed, or (None, response) when refused."""
    session = current_session(request)
    ctx, _, _ = build_context(request, session=session, path=path, method=request.method)

    if not ctx.authenticated:
        audit.record(
            "control.deny",
            subject="anonymous",
            endpoint=path,
            reason="authentication required",
            client_ip=ctx.client_ip,
            zone=ctx.zone.zone.id,
        )
        return None, JSONResponse({"error": "authentication required"}, status_code=401)

    if admin and ADMIN_GROUP not in ctx.groups:
        audit.record(
            "control.deny",
            subject=ctx.username,
            endpoint=path,
            reason=f"requires {ADMIN_GROUP}",
            groups=ctx.groups,
            client_ip=ctx.client_ip,
            zone=ctx.zone.zone.id,
        )
        return None, JSONResponse({"error": "forbidden"}, status_code=403)

    return ctx, None


# --------------------------------------------------------------------------
# Control-plane endpoints
# --------------------------------------------------------------------------
@app.get("/_aegis/health")
async def health():
    """Deliberately public: this is a liveness probe for Docker and uptime
    checks, so it must answer before anyone has authenticated. It reports only
    that the proxy is up and how much policy it loaded. Anything revealing the
    deployment's security posture lives behind /_aegis/diagnostics."""
    return {
        "status": "ok",
        "resources": len(policy.all_resources()),
        "rules": len(policy.all_rules()),
    }


@app.get("/_aegis/diagnostics")
async def diagnostics(request: Request):
    ctx, refused = guard(request, admin=True, path="/diagnostics")
    if refused:
        return refused
    return {
        "active_sessions": len(sessions.active_sessions()),
        "dev_secret_in_use": settings.is_dev_secret,
        "cookie_secure": settings.cookie_secure,
        "lab_mode": LAB_MODE,
        "policy_hot_reload": settings.policy_hot_reload,
        "session_ttl_seconds": settings.session_ttl_seconds,
        "reverify_interval_seconds": settings.reverify_interval_seconds,
        "zones": [z.id for z in networks.all_zones()],
        "requested_by": ctx.username,
    }


@app.get("/_aegis/whoami")
async def whoami(request: Request):
    _ctx, refused = guard(request, admin=False, path="/whoami")
    if refused:
        return refused
    session = current_session(request)
    ctx, posture, risk = build_context(request, session=session, path="/")
    user = identities.get(session.username) if session else None
    return {
        "authenticated": ctx.authenticated,
        "user": user.public() if user else None,
        "session": session.public() if session else None,
        "device": posture.as_dict(),
        "risk": risk.as_dict(),
        "network": ctx.zone.as_dict(),
    }


@app.get("/_aegis/access")
async def access_preview(request: Request):
    """What can the current subject reach right now, and why not otherwise."""
    _ctx, refused = guard(request, admin=False, path="/access")
    if refused:
        return refused
    session = current_session(request)
    results = []
    for resource in policy.all_resources():
        ctx, _, risk = build_context(request, session=session, path="/", method="GET")
        decision = policy.evaluate(resource, ctx)
        results.append(
            {
                "resource": resource.id,
                "sensitivity": resource.sensitivity,
                "effect": decision.effect,
                "reason": decision.reason,
                "unmet": decision.unmet,
                "risk_score": risk.score,
            }
        )
    return {"results": results}


@app.get("/_aegis/state")
async def live_state(request: Request):
    """Everything the dashboard needs, in one poll -- no page reload required."""
    _ctx, refused = guard(request, admin=False, path="/state")
    if refused:
        return refused
    session = current_session(request)
    ctx, posture, risk = build_context(request, session=session, path="/", method="GET")
    user = identities.get(session.username) if session else None

    resources = []
    for resource in policy.all_resources():
        decision = policy.evaluate(resource, _ctx_for(ctx, method="GET", path="/"))
        resources.append(
            {
                "id": resource.id,
                "description": resource.description,
                "sensitivity": resource.sensitivity,
                "path_prefix": resource.path_prefix,
                "effect": decision.effect,
                "reason": decision.reason,
                "unmet": decision.unmet,
                "rule": decision.rule_id,
            }
        )

    return {
        "authenticated": ctx.authenticated,
        "user": user.public() if user else None,
        "session": session.public() if session else None,
        "device": posture.as_dict(),
        "device_overrides": devices.overrides_for(posture.device_id),
        "network": ctx.zone.as_dict(),
        "risk": risk.as_dict(),
        "resources": resources,
        "stats": audit.stats(),
        "events": audit.recent(limit=30),
    }


@app.get("/_aegis/zones")
async def list_zones(request: Request):
    # The zone map is network topology: ranges, trust levels and which of them
    # demand tunnel attestation. That is reconnaissance material.
    _ctx, refused = guard(request, admin=True, path="/zones")
    if refused:
        return refused
    return {"zones": [z.as_dict() for z in networks.all_zones()]}


@app.post("/_aegis/posture")
async def set_posture(
    request: Request,
    device_id: str = Form(...),
    attribute: str = Form(...),
    value: str = Form(...),
):
    """Push a posture change, as an MDM signal would.

    Takes effect on the caller's very next request -- the point being that
    posture is re-read per request rather than cached at login.

    Admin-only, and not merely for tidiness: posture is an *input* to every
    authorization decision. An unauthenticated caller able to mark a device
    compliant could unlock the file store from an unmanaged laptop, and one
    able to set `quarantined` could lock any colleague out of everything.
    """
    ctx, refused = guard(request, admin=True, path="/posture")
    if refused:
        return refused
    if attribute not in OVERRIDABLE:
        return JSONResponse(
            {"error": f"attribute must be one of {list(OVERRIDABLE)}"}, status_code=400
        )
    enabled = value.strip().lower() in {"1", "true", "on", "yes"}
    devices.set_override(device_id, attribute, enabled)
    audit.record(
        "posture.changed",
        actor=ctx.username,
        device_id=device_id,
        attribute=attribute,
        value=enabled,
        source="control_centre",
    )
    return {"device_id": device_id, "overrides": devices.overrides_for(device_id)}


@app.post("/_aegis/posture/reset")
async def reset_posture(request: Request, device_id: str = Form("")):
    ctx, refused = guard(request, admin=True, path="/posture/reset")
    if refused:
        return refused
    cleared = devices.clear_overrides(device_id or None)
    audit.record(
        "posture.reset", actor=ctx.username, device_id=device_id or "*", cleared=cleared
    )
    return {"cleared": cleared}


@app.post("/_aegis/simulate/whatif")
async def what_if(
    request: Request,
    username: str = Form(...),
    device_id: str = Form(""),
    client_ip: str = Form(""),
    tunnel: str = Form(""),
    resource_id: str = Form(""),
    method: str = Form("GET"),
):
    """Evaluate a hypothetical context without touching the live session.

    Answers "what would happen if Carol tried this from guest wifi?" without
    logging anyone out or mutating any state.

    Admin-only: it evaluates policy for *other* subjects, so left open it would
    let anyone enumerate which identity, device and network combinations unlock
    each resource -- a map of the fastest way in.
    """
    ctx, refused = guard(request, admin=True, path="/simulate/whatif")
    if refused:
        return refused
    user = identities.get(username)
    if not user:
        return JSONResponse({"error": f"unknown user '{username}'"}, status_code=404)

    tunnel_on = tunnel.strip().lower() in {"1", "true", "on", "yes"}
    zone = networks.resolve(
        client_ip.strip(), tunnel_token=issue_tunnel_token(client_ip.strip()) if tunnel_on else None
    )
    posture = devices.lookup(device_id)

    results = []
    targets = [policy.get_resource(resource_id)] if resource_id else policy.all_resources()
    for resource in targets:
        if resource is None:
            continue
        # Evaluated twice: with and without a second factor, so the answer
        # shows whether MFA alone would unlock it.
        for mfa in (False, True):
            risk = assess(session=None, posture=posture, zone=zone, username=user.username)
            ctx = RequestContext(
                method=method.upper(),
                path="/",
                username=user.username,
                groups=list(user.groups),
                authenticated=True,
                mfa_satisfied=mfa,
                mfa_age_seconds=0.0 if mfa else 1e9,
                risk=risk,
                posture=posture,
                zone=zone,
            )
            decision = policy.evaluate(resource, ctx)
            results.append(
                {
                    "resource": resource.id,
                    "sensitivity": resource.sensitivity,
                    "mfa": mfa,
                    "effect": decision.effect,
                    "reason": decision.reason,
                    "unmet": decision.unmet,
                    "rule": decision.rule_id,
                    "risk_score": risk.score,
                    "risk_band": risk.band,
                }
            )

    audit.record(
        "simulation.run",
        actor=ctx.username,
        simulated_subject=user.username,
        simulated_device=device_id or None,
        simulated_zone=zone.zone.id,
    )
    return {
        "subject": user.public(),
        "device": posture.as_dict(),
        "network": zone.as_dict(),
        "results": results,
    }


@app.get("/_aegis/policy")
async def policy_dump(request: Request):
    # The complete ruleset, including every risk ceiling and posture
    # requirement: precisely the document an attacker would want in order to
    # work out the cheapest context that gets through.
    _ctx, refused = guard(request, admin=True, path="/policy")
    if refused:
        return refused
    return {
        "resources": [r.as_dict() for r in policy.all_resources()],
        "rules": [
            {
                "id": r.id,
                "effect": r.effect,
                "description": r.description,
                "resources": r.resources,
                "subjects": r.subjects,
                "methods": r.methods,
                "when": r.when,
                "require": r.require,
            }
            for r in policy.all_rules()
        ],
    }


@app.get("/_aegis/audit")
async def audit_feed(request: Request, limit: int = 100, event: str | None = None):
    # Everyone's decisions, not just the caller's: usernames, source addresses,
    # device ids and session prefixes.
    _ctx, refused = guard(request, admin=True, path="/audit")
    if refused:
        return refused
    return {"stats": audit.stats(), "events": audit.recent(limit=limit, event_prefix=event)}


@app.get("/_aegis/sessions")
async def list_sessions(request: Request):
    """Enumerate live sessions, including whose they are and where from."""
    _ctx, refused = guard(request, admin=True, path="/sessions")
    if refused:
        return refused
    return {"sessions": [s.public() for s in sessions.active_sessions()]}


@app.post("/_aegis/sessions/{sid_prefix}/revoke")
async def revoke_session(request: Request, sid_prefix: str):
    ctx, refused = guard(request, admin=True, path="/sessions/revoke")
    if refused:
        return refused
    revoked = 0
    for candidate in sessions.active_sessions():
        if candidate.sid.startswith(sid_prefix) and sessions.revoke(
            candidate.sid, reason=f"revoked_by:{ctx.username}"
        ):
            revoked += 1
    audit.record(
        "session.revoked", actor=ctx.username, target_prefix=sid_prefix, count=revoked
    )
    return {"revoked": revoked}


@app.get("/_aegis/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    session = current_session(request)
    if not session:
        return RedirectResponse("/login?next=/_aegis/dashboard", status_code=303)
    ctx, posture, risk = build_context(request, session=session, path="/")
    user = identities.get(session.username) if session else None

    access_rows = []
    for resource in policy.all_resources():
        decision = policy.evaluate(resource, _ctx_for(ctx, method="GET", path="/"))
        access_rows.append({"resource": resource, "decision": decision})

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "user": user,
            "session": session,
            "posture": posture,
            "risk": risk,
            "ctx": ctx,
            "zone": ctx.zone,
            "access_rows": access_rows,
            "stats": audit.stats(),
            "events": audit.recent(limit=40),
            "all_devices": devices.all_devices(),
            "all_zones": networks.all_zones(),
            "all_users": identities.all_users(),
            "overrides": devices.overrides_for(posture.device_id),
            "overridable": OVERRIDABLE,
            # Drives what the page offers. The server enforces this
            # independently -- the template only avoids showing controls that
            # would come back 403.
            "is_admin": ADMIN_GROUP in ctx.groups,
            "tunnel_on": request.cookies.get("aegis_lab_tunnel", "") in {"1", "true", "on"},
        },
    )


@app.post("/_aegis/simulate")
async def simulate(
    request: Request,
    device_id: str = Form(""),
    lab_ip: str = Form(""),
    lab_tunnel: str = Form(""),
    ajax: str = Form(""),
):
    """Lab control: switch the simulated device / source network / tunnel state.

    No re-authentication. The session is untouched; only the context it is
    evaluated in changes, which is exactly what continuous verification means.

    Authenticated but not admin-only: this alters nothing beyond the caller's
    own cookies, so it is theirs to change.
    """
    _ctx, refused = guard(request, admin=False, path="/simulate")
    if refused:
        return refused
    tunnel_on = lab_tunnel.strip().lower() in {"1", "true", "on", "yes"}
    ip = lab_ip.strip()
    zone = networks.resolve(ip, tunnel_token=issue_tunnel_token(ip) if tunnel_on else None)

    if ajax:
        response: Response = JSONResponse({"ok": True, "network": zone.as_dict()})
    else:
        response = RedirectResponse("/_aegis/dashboard", status_code=303)

    if device_id:
        response.set_cookie(settings.device_cookie, device_id, samesite="lax", path="/")
    else:
        response.delete_cookie(settings.device_cookie, path="/")
    if ip:
        response.set_cookie("aegis_lab_ip", ip, samesite="lax", path="/")
    else:
        response.delete_cookie("aegis_lab_ip", path="/")
    response.set_cookie("aegis_lab_tunnel", "1" if tunnel_on else "0", samesite="lax", path="/")

    audit.record(
        "lab.context_changed",
        device_id=device_id or None,
        client_ip=ip or None,
        zone=zone.zone.id,
        zone_trust=zone.trust,
        tunnel_verified=zone.tunnel_verified,
        spoofed=zone.spoofed,
    )
    return response


# --------------------------------------------------------------------------
# Portal
# --------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def portal(request: Request):
    session = current_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/_aegis/dashboard", status_code=303)


# --------------------------------------------------------------------------
# Data plane: everything else goes through policy before it goes anywhere
# --------------------------------------------------------------------------
@app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
async def proxy_request(request: Request, full_path: str):
    path = "/" + full_path.lstrip("/")

    if any(path == p or path.startswith(p + "/") for p in RESERVED_PREFIXES):
        return JSONResponse({"error": "not found"}, status_code=404)

    resource, upstream_path = policy.resolve_resource(
        host=request.headers.get("host", ""), path=path
    )

    session = current_session(request)
    ctx, posture, risk = build_context(request, session=session, path=upstream_path)

    if session:
        sessions.touch(session, ctx.client_ip, ctx.zone.zone.id, ctx.zone.trust_level)

    decision = policy.evaluate(resource, ctx)

    base_event = {
        "subject": ctx.username or "anonymous",
        "session": session.sid[:8] if session else None,
        "method": ctx.method,
        "path": path,
        "resource": decision.resource_id,
        "rule": decision.rule_id,
        "client_ip": ctx.client_ip,
        "zone": ctx.zone.zone.id,
        "zone_trust": ctx.zone.trust,
        "on_vpn": ctx.on_vpn,
        "tunnel_spoofed": ctx.zone.spoofed,
        "device_id": posture.device_id,
        "device_compliant": posture.compliant,
        "mfa": ctx.mfa_satisfied,
        "risk_score": risk.score,
        "risk_band": risk.band,
        "reason": decision.reason,
    }

    if resource is None:
        audit.record("access.deny", **base_event, unmet=["no_such_resource"])
        return templates.TemplateResponse(
            "denied.html",
            {
                "request": request,
                "decision": decision,
                "risk": risk,
                "posture": posture,
                "ctx": ctx,
                "resource": None,
            },
            status_code=404,
        )

    if decision.effect == STEP_UP:
        audit.record("access.step_up_required", **base_event, unmet=decision.unmet)
        if not ctx.authenticated:
            return RedirectResponse(f"/login?next={quote(path)}", status_code=303)
        return RedirectResponse(f"/mfa?next={quote(path)}", status_code=303)

    if decision.effect != ALLOW:
        audit.record("access.deny", **base_event, unmet=decision.unmet, trace=decision.as_dict()["trace"])
        if not ctx.authenticated:
            return RedirectResponse(f"/login?next={quote(path)}", status_code=303)
        return templates.TemplateResponse(
            "denied.html",
            {
                "request": request,
                "decision": decision,
                "risk": risk,
                "posture": posture,
                "ctx": ctx,
                "resource": resource,
            },
            status_code=403,
        )

    audit.record("access.allow", **base_event, unmet=[])

    identity_headers = gateway.build_identity_headers(
        username=ctx.username,
        groups=ctx.groups,
        risk_score=risk.score,
        risk_band=risk.band,
        device_id=posture.device_id,
        device_compliant=posture.compliant,
        mfa=ctx.mfa_satisfied,
        decision=decision,
    )
    return await gateway.forward(request, resource, upstream_path, identity_headers)
