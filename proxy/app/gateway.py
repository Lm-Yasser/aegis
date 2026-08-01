"""Reverse-proxy data plane.

Only reached once policy has returned ALLOW. Two details matter for security:

  * the proxy's own session cookie is stripped before forwarding, so a
    compromised upstream can never replay the caller's session;
  * verified identity is injected as signed-by-position headers, and any
    client-supplied header of the same name is dropped first to stop spoofing.
"""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import Request, Response

from .config import settings
from .policy import Decision, Resource

# Headers that describe a single transport hop and must not be relayed.
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}

# Anything the proxy asserts downstream. Stripped from the inbound request so a
# client cannot forge its own identity claims.
AEGIS_HEADER_PREFIX = "x-aegis-"

class _ClientHolder:
    """Lazily-built shared client, so connections are pooled across requests."""

    def __init__(self) -> None:
        self.client: httpx.AsyncClient | None = None

    def get(self) -> httpx.AsyncClient:
        if self.client is None:
            self.client = httpx.AsyncClient(
                timeout=settings.upstream_timeout_seconds,
                follow_redirects=False,
            )
        return self.client

    async def close(self) -> None:
        if self.client is not None:
            await self.client.aclose()
            self.client = None


_holder = _ClientHolder()


def get_client() -> httpx.AsyncClient:
    return _holder.get()


async def close_client() -> None:
    await _holder.close()


def _filter_request_headers(request: Request) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, raw_value in request.headers.items():
        lower = key.lower()
        if lower in HOP_BY_HOP:
            continue
        if lower.startswith(AEGIS_HEADER_PREFIX):
            continue  # never let a client assert its own identity
        value = raw_value
        if lower == "cookie":
            value = _strip_session_cookie(raw_value)
            if not value:
                continue
        headers[key] = value
    return headers


def _strip_session_cookie(cookie_header: str) -> str:
    keep = []
    for part in cookie_header.split(";"):
        name = part.strip().split("=", 1)[0].strip()
        if name in {settings.session_cookie, settings.device_cookie}:
            continue
        if part.strip():
            keep.append(part.strip())
    return "; ".join(keep)


def build_identity_headers(
    *,
    username: str | None,
    groups: list[str],
    risk_score: int,
    risk_band: str,
    device_id: str,
    device_compliant: bool,
    mfa: bool,
    decision: Decision,
) -> dict[str, str]:
    return {
        "X-AEGIS-User": username or "anonymous",
        "X-AEGIS-Groups": ",".join(groups),
        "X-AEGIS-Risk-Score": str(risk_score),
        "X-AEGIS-Risk-Band": risk_band,
        "X-AEGIS-Device-Id": device_id,
        "X-AEGIS-Device-Compliant": "true" if device_compliant else "false",
        "X-AEGIS-MFA": "true" if mfa else "false",
        "X-AEGIS-Rule": decision.rule_id or "none",
        "X-AEGIS-Resource": decision.resource_id or "none",
    }


async def forward(
    request: Request,
    resource: Resource,
    upstream_path: str,
    identity_headers: dict[str, str],
) -> Response:
    url = resource.upstream + (upstream_path if upstream_path.startswith("/") else "/" + upstream_path)
    if request.url.query:
        url = f"{url}?{request.url.query}"

    headers = _filter_request_headers(request)
    headers.update(identity_headers)
    headers["X-Forwarded-For"] = request.client.host if request.client else "unknown"
    headers["X-Forwarded-Proto"] = request.url.scheme
    headers["X-Forwarded-Host"] = request.headers.get("host", "")

    body = await request.body()

    try:
        upstream_response = await get_client().request(
            method=request.method,
            url=url,
            headers=headers,
            content=body if body else None,
        )
    except httpx.RequestError as exc:
        return Response(
            content=f"Upstream '{resource.id}' unreachable: {exc.__class__.__name__}",
            status_code=502,
            media_type="text/plain",
        )

    response_headers: dict[str, Any] = {
        key: value
        for key, value in upstream_response.headers.items()
        if key.lower() not in HOP_BY_HOP
    }
    response_headers["X-AEGIS-Proxied"] = resource.id

    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        headers=response_headers,
        media_type=upstream_response.headers.get("content-type"),
    )
