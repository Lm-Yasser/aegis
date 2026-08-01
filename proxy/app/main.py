"""Zero Trust Access Proxy (ZTAP) - control plane + data plane.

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
from typing import Any
from urllib.parse import quote, urlparse

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from . import audit, gateway
from .config import BASE_DIR, settings
from .devices import devices
from .identity import hash_password, identities, verify_password
from .policy import ALLOW, DENY, STEP_UP, RequestContext, Resource, policy
from .risk import assess, ip_in_vpn
from .session import Session, sessions, sign_sid

templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Paths the proxy serves itself; never forwarded to an upstream.
RESERVED_PREFIXES = ("/login", "/logout", "/mfa", "/_ztap", "/static", "/favicon.ico")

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
        vpn_cidrs=list(settings.vpn_cidrs),
    )
    if settings.is_dev_secret:
        print("[ztap] WARNING: using the built-in development secret key.")
        print("[ztap]          Set ZTAP_SECRET_KEY before exposing this anywhere.")
    yield
    await gateway.close_client()
    audit.record("proxy.stop")


app = FastAPI(
    title="Zero Trust Access Proxy",
    description="Identity-aware proxy enforcing per-request authorization",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/_ztap/docs",
    openapi_url="/_ztap/openapi.json",
)


# --------------------------------------------------------------------------
# Request-scoped helpers
# --------------------------------------------------------------------------
def client_ip(request: Request) -> str:
    """Resolve the caller's address.

    In lab mode a simulated address may be supplied so the VPN-vs-internet
    difference can be demonstrated without standing WireGuard up first. This is
    deliberately gated: outside lab mode only the real socket address counts,
    because a client must never be able to describe its own network position.
    """
    if LAB_MODE:
        simulated = request.headers.get("x-lab-client-ip") or request.cookies.get("ztap_lab_ip")
        if simulated:
            return simulated.strip()
    return request.client.host if request.client else ""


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
    ip = client_ip(request)
    posture = devices.lookup(device_id_for(request))
    user = identities.get(session.username) if session else None

    risk = assess(
        session=session,
        posture=posture,
        client_ip=ip,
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
        client_ip=ip,
        on_vpn=ip_in_vpn(ip),
    )
    return ctx, posture, risk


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
            "lab_ip": request.cookies.get("ztap_lab_ip", ""),
            "vpn_cidrs": settings.vpn_cidrs,
        },
    )


@app.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    device_id: str = Form(""),
    lab_ip: str = Form(""),
    next: str = Form("/"),
):
    target = safe_next(next)
    ip = lab_ip.strip() or client_ip(request)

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
    )
    posture = devices.lookup(session.device_id)
    audit.record(
        "auth.login_success",
        subject=user.username,
        session=session.sid[:8],
        client_ip=ip,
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
        response.set_cookie("ztap_lab_ip", lab_ip.strip(), httponly=False, samesite="lax", path="/")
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
# Control-plane endpoints
# --------------------------------------------------------------------------
@app.get("/_ztap/health")
async def health():
    return {
        "status": "ok",
        "resources": len(policy.all_resources()),
        "rules": len(policy.all_rules()),
        "active_sessions": len(sessions.active_sessions()),
        "dev_secret_in_use": settings.is_dev_secret,
    }


@app.get("/_ztap/whoami")
async def whoami(request: Request):
    session = current_session(request)
    ctx, posture, risk = build_context(request, session=session, path="/")
    user = identities.get(session.username) if session else None
    return {
        "authenticated": ctx.authenticated,
        "user": user.public() if user else None,
        "session": session.public() if session else None,
        "device": posture.as_dict(),
        "risk": risk.as_dict(),
        "network": {"client_ip": ctx.client_ip, "on_vpn": ctx.on_vpn},
    }


@app.get("/_ztap/access")
async def access_preview(request: Request):
    """What can the current subject reach right now, and why not otherwise."""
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


@app.get("/_ztap/policy")
async def policy_dump():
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


@app.get("/_ztap/audit")
async def audit_feed(limit: int = 100, event: str | None = None):
    return {"stats": audit.stats(), "events": audit.recent(limit=limit, event_prefix=event)}


@app.get("/_ztap/sessions")
async def list_sessions(request: Request):
    """Admin-only: enumerate live sessions. Guarded by the policy engine."""
    session = current_session(request)
    ctx, _, _ = build_context(request, session=session, path="/sessions", method="GET")
    if not ctx.authenticated or "platform-admins" not in ctx.groups:
        audit.record(
            "access.deny",
            subject=ctx.username or "anonymous",
            resource="_ztap/sessions",
            reason="requires platform-admins",
            client_ip=ctx.client_ip,
        )
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return {"sessions": [s.public() for s in sessions.active_sessions()]}


@app.post("/_ztap/sessions/{sid_prefix}/revoke")
async def revoke_session(request: Request, sid_prefix: str):
    session = current_session(request)
    ctx, _, _ = build_context(request, session=session, path="/sessions", method="POST")
    if not ctx.authenticated or "platform-admins" not in ctx.groups:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    revoked = 0
    for candidate in sessions.active_sessions():
        if candidate.sid.startswith(sid_prefix):
            if sessions.revoke(candidate.sid, reason=f"revoked_by:{ctx.username}"):
                revoked += 1
    audit.record(
        "session.revoked", actor=ctx.username, target_prefix=sid_prefix, count=revoked
    )
    return {"revoked": revoked}


@app.get("/_ztap/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    session = current_session(request)
    ctx, posture, risk = build_context(request, session=session, path="/")
    user = identities.get(session.username) if session else None

    access_rows = []
    for resource in policy.all_resources():
        decision = policy.evaluate(
            resource,
            RequestContext(
                method="GET",
                path="/",
                username=ctx.username,
                groups=ctx.groups,
                authenticated=ctx.authenticated,
                mfa_satisfied=ctx.mfa_satisfied,
                mfa_age_seconds=ctx.mfa_age_seconds,
                risk=ctx.risk,
                posture=ctx.posture,
                client_ip=ctx.client_ip,
                on_vpn=ctx.on_vpn,
            ),
        )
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
            "access_rows": access_rows,
            "stats": audit.stats(),
            "events": audit.recent(limit=40),
            "all_devices": devices.all_devices(),
        },
    )


@app.post("/_ztap/simulate")
async def simulate(request: Request, device_id: str = Form(""), lab_ip: str = Form("")):
    """Lab control: switch the simulated device / source network on the fly."""
    response = RedirectResponse("/_ztap/dashboard", status_code=303)
    if device_id:
        response.set_cookie(settings.device_cookie, device_id, samesite="lax", path="/")
    else:
        response.delete_cookie(settings.device_cookie, path="/")
    if lab_ip.strip():
        response.set_cookie("ztap_lab_ip", lab_ip.strip(), samesite="lax", path="/")
    else:
        response.delete_cookie("ztap_lab_ip", path="/")
    audit.record("lab.context_changed", device_id=device_id or None, lab_ip=lab_ip or None)
    return response


# --------------------------------------------------------------------------
# Portal
# --------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def portal(request: Request):
    session = current_session(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/_ztap/dashboard", status_code=303)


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
        sessions.touch(session, ctx.client_ip)

    decision = policy.evaluate(resource, ctx)

    base_event = {
        "subject": ctx.username or "anonymous",
        "session": session.sid[:8] if session else None,
        "method": ctx.method,
        "path": path,
        "resource": decision.resource_id,
        "rule": decision.rule_id,
        "client_ip": ctx.client_ip,
        "on_vpn": ctx.on_vpn,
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
