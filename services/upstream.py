"""Generic protected upstream service.

One module backs all three internal apps; the SERVICE_NAME env var selects the
persona. Each instance deliberately implements **no authentication of its own**
-- it consumes the verified identity the proxy injects as X-AEGIS-* headers.

That is the point of an identity-aware proxy: the application stops carrying
authorization logic, and it is never reachable except through the proxy (which
the Docker network segmentation enforces at layer 3).
"""

from __future__ import annotations

import os
from datetime import datetime

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE_NAME = os.getenv("SERVICE_NAME", "intranet")

PERSONAS = {
    "intranet": {
        "title": "Company Intranet",
        "sensitivity": "low",
        "accent": "#3fb950",
        "blurb": "Announcements, staff directory, internal news.",
        "items": [
            ("All-hands meeting", "Friday 14:00 in the main hall."),
            ("New VPN rollout", "WireGuard replaces the legacy concentrator this month."),
            ("Welcome", "Three new engineers joined the network team."),
        ],
    },
    "files": {
        "title": "Document Store",
        "sensitivity": "high",
        "accent": "#d29922",
        "blurb": "Internal documents, some containing customer data.",
        "items": [
            ("customers-2026-Q2.xlsx", "1.2 MB - restricted"),
            ("network-diagram-core.pdf", "840 KB - internal"),
            ("incident-report-0142.md", "12 KB - confidential"),
        ],
    },
    "admin": {
        "title": "Infrastructure Admin Console",
        "sensitivity": "critical",
        "accent": "#f85149",
        "blurb": "Router configuration, firewall rules, user administration.",
        "items": [
            ("core-rtr-01", "IOS-XE 17.12 - 4 interfaces up"),
            ("fw-edge-01", "142 rules - last change 3 days ago"),
            ("Identity store", "4 accounts - 3 with MFA enrolled"),
        ],
    },
}

persona = PERSONAS.get(SERVICE_NAME, PERSONAS["intranet"])

app = FastAPI(title=f"{persona['title']} (upstream)")

PAGE = """<!doctype html>
<html><head><meta charset="utf-8">
<title>{title}</title>
<style>
  body {{ margin:0; background:#0d1117; color:#e6edf3;
         font:14px/1.55 ui-sans-serif, system-ui, "Segoe UI", Roboto, sans-serif; }}
  .bar {{ padding:16px 24px; background:#161b22; border-bottom:3px solid {accent}; }}
  .bar h1 {{ margin:0; font-size:17px; }}
  .bar p {{ margin:4px 0 0; color:#8b949e; font-size:12.5px; }}
  .wrap {{ max-width:900px; margin:0 auto; padding:24px; display:grid; gap:16px; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:10px; padding:18px; }}
  .card h2 {{ margin:0 0 12px; font-size:14px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th,td {{ text-align:left; padding:7px 9px; border-bottom:1px solid #30363d; }}
  th {{ color:#8b949e; font-size:11px; text-transform:uppercase; letter-spacing:.6px; }}
  tr:last-child td {{ border-bottom:none; }}
  .mono {{ font-family:ui-monospace,"Cascadia Code",Consolas,monospace; }}
  .warn {{ background:rgba(210,153,34,.12); border:1px solid rgba(210,153,34,.4);
           color:#e3b341; padding:10px 13px; border-radius:7px; font-size:12.5px; }}
  .tag {{ display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px;
          font-weight:600; background:{accent}22; color:{accent}; border:1px solid {accent}55; }}
</style></head>
<body>
  <div class="bar">
    <h1>{title} <span class="tag">{sensitivity}</span></h1>
    <p>{blurb}</p>
  </div>
  <div class="wrap">
    {identity_block}
    <div class="card">
      <h2>Contents</h2>
      <table><tbody>{items}</tbody></table>
    </div>
    <div class="card">
      <h2>Headers received from the proxy</h2>
      <table>
        <thead><tr><th style="width:230px;">Header</th><th>Value</th></tr></thead>
        <tbody>{headers}</tbody>
      </table>
      <p style="color:#8b949e; font-size:12px; margin:12px 0 0;">
        This service performs no authentication. It trusts these headers because
        the only route to it is through the proxy &mdash; enforced by network
        segmentation, and the proxy strips any client-supplied X-AEGIS-* header
        before forwarding.
      </p>
    </div>
  </div>
</body></html>"""


def _identity_block(request: Request) -> str:
    user = request.headers.get("x-aegis-user")
    if not user:
        return (
            '<div class="warn"><strong>Reached without the proxy.</strong> '
            "No verified identity was supplied. In the Docker topology this "
            "service sits on an isolated network and this request could not "
            "have arrived at all.</div>"
        )
    groups = request.headers.get("x-aegis-groups", "")
    risk = request.headers.get("x-aegis-risk-score", "?")
    band = request.headers.get("x-aegis-risk-band", "?")
    rule = request.headers.get("x-aegis-rule", "?")
    mfa = request.headers.get("x-aegis-mfa", "false")
    return (
        f'<div class="card"><h2>Verified caller</h2>'
        f'<table><tbody>'
        f'<tr><th style="width:180px;">Subject</th><td class="mono">{user}</td></tr>'
        f'<tr><th>Groups</th><td class="mono">{groups or "-"}</td></tr>'
        f'<tr><th>MFA satisfied</th><td class="mono">{mfa}</td></tr>'
        f'<tr><th>Risk</th><td class="mono">{risk} ({band})</td></tr>'
        f'<tr><th>Granted by rule</th><td class="mono">{rule}</td></tr>'
        f'</tbody></table></div>'
    )


@app.get("/__health")
async def health():
    return {"service": SERVICE_NAME, "status": "ok"}


# Registered after /__health so the catch-all does not shadow it.
@app.get("/", response_class=HTMLResponse)
@app.get("/{path:path}", response_class=HTMLResponse)
async def index(request: Request, path: str = ""):
    items = "".join(
        f'<tr><td class="mono">{name}</td>'
        f'<td style="color:#8b949e;">{detail}</td></tr>'
        for name, detail in persona["items"]
    )
    headers = "".join(
        f'<tr><td class="mono">{k}</td><td class="mono" style="color:#8b949e;">{v}</td></tr>'
        for k, v in sorted(request.headers.items())
        if k.lower().startswith(("x-aegis-", "x-forwarded-"))
    ) or '<tr><td colspan="2" style="color:#8b949e;">none</td></tr>'

    return HTMLResponse(
        PAGE.format(
            title=persona["title"],
            sensitivity=persona["sensitivity"],
            accent=persona["accent"],
            blurb=persona["blurb"],
            identity_block=_identity_block(request),
            items=items,
            headers=headers,
        )
    )


@app.post("/{path:path}")
@app.put("/{path:path}")
@app.patch("/{path:path}")
@app.delete("/{path:path}")
async def mutate(request: Request, path: str = ""):
    """Write endpoints exist so policies can differentiate read from write."""
    return JSONResponse(
        {
            "service": SERVICE_NAME,
            "action": request.method,
            "path": "/" + path,
            "performed_by": request.headers.get("x-aegis-user", "anonymous"),
            "granted_by_rule": request.headers.get("x-aegis-rule", "none"),
            "at": datetime.now().isoformat(timespec="seconds"),
        }
    )
