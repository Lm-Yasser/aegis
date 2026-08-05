# AEGIS — working notes for Claude Code

**Access Enforcement Gateway for Identity & Segmentation.** An identity-aware
proxy that authorizes every request against identity, device posture, network
zone and a continuously recomputed risk score, plus the segmented Docker
topology that makes bypassing it impossible.

Portfolio project. Read [README.md](README.md) for what it does and
[docs/architecture.md](docs/architecture.md) for why it is built this way.

## Environment

- **Docker is not installed on this machine** and WSL2 has no distro. Check
  before assuming. The lab is built to run natively for this reason.
- Python venv at `.venv`. Use `.venv\Scripts\python.exe` explicitly.
- Ports: proxy `8080`, upstreams `9001`–`9003`.

## Running it

```bash
python scripts/run_lab.py
```

Or `powershell -File scripts\aegis.ps1` (starts detached, opens the dashboard,
no-ops if already up). Stop with `scripts\aegis.ps1 -Stop`. A Start Menu
shortcut exists, so typing "aegis" in the Windows search box launches it.

Logs go to `aegis.log` — children never inherit the console, because there
isn't one when launched from the shortcut.

## Verification — run these before claiming anything works

```bash
python tests/run_scenarios.py         # 30 end-to-end authorization scenarios
python tests/check_time_stability.py  # decisions must not drift with the clock
python tests/verify_segmentation.py   # network isolation (needs Docker + stack up)
.venv\Scripts\python.exe -m ruff check .
```

`run_scenarios.py` must stay **re-runnable**: run it twice in a row. Lockout and
session state live in memory, so a scenario that locks out an account other
scenarios depend on breaks the second pass. That is why the brute-force scenario
targets `frank` and nobody else.

## Things that will bite you

- **Policy YAML hot-reloads; Python code does not.** `proxy/policies/*.yaml`
  changes take effect on the next request. Code changes need a restart —
  uvicorn runs without `--reload`. Several confusing failures traced back to
  editing code and testing against a stale process.
- **Never reintroduce a time term into the risk score.** An earlier version
  added +10 outside business hours, which put a 10-point band of instability
  around *every* rule ceiling at once and made 68 combinations flip with the
  clock. Time of day belongs in explicit `hours:` requirements.
  `check_time_stability.py` guards this and fails CI.
- **The control plane is authorized too.** `/_aegis/*` endpoints go through
  `guard()` in `main.py`. Only `/health` is public. Anything mutating posture or
  reading the audit trail is admin-only — posture is an *input* to every
  authorization decision.
- **`Start-Process -ArgumentList` does not quote paths** and this project's path
  contains spaces.
- **Secrets are gitignored**: `.env` and `proxy/policies/identities.yaml`.
  Regenerate the latter with `python scripts/seed_identities.py`. Never COPY the
  policies directory into a Docker image — it is mounted read-only at runtime.

## Lab credentials

`alice` / `Alice#Lab2026` is the platform admin. `bob`, `carol`, `dave`,
`frank` all use `<Name>#Lab2026`. Sign in as bob to see the non-admin view.

## Status

Everything runs and is verified locally **except** the Docker half: the Compose
segmentation, the Grafana/Loki profile and WireGuard are written but have never
been started. The README's Status table tracks this — keep it honest rather than
optimistic. `.github/workflows/ci.yml` verifies the Docker half on a Linux
runner, so pushing to GitHub is an alternative to installing Docker locally.
