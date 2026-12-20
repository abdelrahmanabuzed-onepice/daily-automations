# Daily Personal Production Automations (`daily_automations`)

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776ab)](https://www.python.org/)
[![Tests: 224 passed](https://img.shields.io/badge/Tests-224_passed-34d399)](tests/test_core.py)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio-daily--automations-0ea5e9)](https://abdelrahmanabuzed-onepice.github.io/#daily-automations)

A Python 3.9+ stdlib-first suite providing two complementary daily automations (R1 & R2) designed for daily laptop and mobile use without disturbing the existing **17:00** Antigravity Career & Project Progress review.

---

## 1. Daily Schedule Overview

![Daily Automations Dark-Slate HTML Hub](docs/screenshots/daily_hub.png)

| Time | Automation | Purpose | Delivery Channel |
|------|------------|---------|------------------|
| **09:00** | **R1 — Opportunity Radar** (`DailyAuto_R1_OpportunityRadar`) | Scrapes Nafezly, Kafiil, Mostaql, Wuzzuf, RemoteOK & WeWorkRemotely, matches against workspace repos, drafts bilingual AR/EN pitches | Gmail Digest + `daily_hub.html` |
| **17:00** | **Existing Career & Project Review** (`daily-career-project-progress`) | **Untouched** Antigravity sidecar (`scan_projects.py`, `career_roadmap.md`, `daily_progress_log.md`) | Antigravity Sidecar (`Africa/Cairo`) |
| **20:30** | **R2 — Technical Mastery & Repo Pulse** (`DailyAuto_R2_SkillAndRepoPulse`) | Checks all 16 Git repos, runs `pytest` / E2E Tier 1, captures host posture, serves 15-min daily kata + CVE brief | Gmail Digest + `daily_hub.html` |

---

## 2. Architecture & Directory Layout

```text
daily_automations/
├── pyproject.toml                 # PEP 621 metadata & pytest configuration
├── README.md                      # Documentation
├── scripts/
│   ├── setup_schedules.ps1        # Registers 09:00 & 20:30 Windows Scheduled Tasks
│   └── uninstall_schedules.ps1    # Removes only DailyAuto_* tasks (17:00 untouched)
├── src/daily_automations/
│   ├── core/
│   │   ├── ip_redactor.py         # Centralized public IPv4/IPv6 -> [REDACTED-IP] & credential scrubber
│   │   ├── env_loader.py          # Pure-stdlib .env loader (never logs secrets)
│   │   ├── config.py              # Workspace paths, schedules, non-blocking Ollama probe
│   │   ├── storage.py             # SQLite WAL state store (leads, drills, runs, actions)
│   │   ├── delivery.py            # Gmail SMTP SSL digest, [DAILY-ACTION] IMAP, mobile HTML Hub, HTTP server
│   │   └── scheduler.py           # Windows schtasks manager & 17:00 sidecar integrity verifier
│   ├── r1_radar/                  # Listing readers, portfolio matcher, bilingual drafts, CLI
│   └── r2_mastery/                # Git/test health, host posture, practice rotation, NVD, CLI
├── data/                          # Local SQLite WAL DB (daily_automations.sqlite) & JSON snapshots
├── output/                        # Dark-slate mobile-responsive daily_hub.html
└── tests/                         # Unit tests (pytest)
```

---

## 3. Configuration (`.env`) & Setup

`daily_automations` automatically discovers `.env` from the workspace root (`..\.env`) using pure stdlib parsing (`core/env_loader.py`).

| Variable | Required | Purpose |
|----------|----------|---------|
| `GMAIL_USER` | For email/IMAP | Gmail sender & recipient address |
| `GMAIL_APP_PASS` | For email/IMAP | Gmail App Password (masked in `__repr__`, never logged) |
| `GMAIL_SMTP_PORT` | Optional | `465` (default TLS) or `587` (mandatory STARTTLS); certificate validation is always enabled |
| `USE_OLLAMA` | Optional | `true`/`false` — enables optional local LLM enrichment |
| `OLLAMA_HOST` | Optional | Default `http://127.0.0.1:11434` (graceful `0.8s` timeout fallback) |
| `OLLAMA_MODEL_1` / `OLLAMA_SYNTHESIZER` | Optional | Preferred local Ollama model |

Running directly from source without global install:

```powershell
cd daily-automations
$env:PYTHONPATH = "src"
```

---

## 4. CLI Usage & Tests

```powershell
# Run core & full unit test suite
python -m pytest -v

# Check 17:00 sidecar integrity
python -m daily_automations.core.scheduler --verify-sidecar

# R1 Morning Opportunity Radar (M2)
python -m daily_automations.r1_radar.runner --dry-run

# R2 Evening Technical Mastery (M3)
python -m daily_automations.r2_mastery.runner --dry-run

# Fully offline reports (no public requests or email)
python -m daily_automations.r1_radar.runner --dry-run --no-network --json
python -m daily_automations.r2_mastery.runner --dry-run --no-network --skip-tests --json

# Include isolated integration tests explicitly
python -m pytest tests/ e2e_tests/ -q

# Delivery Hub & Action Polling
python -m daily_automations.core.delivery --poll-actions --dry-run
python -m daily_automations.core.delivery --serve --host 127.0.0.1 --port 8787
```

Both runners write redacted `r1_latest.json` / `r2_latest.json`, Markdown briefs,
and the shared hub. Each run preserves the other automation's last snapshot.
`--dry-run` still writes local reports; it prevents email. `--no-network`
prevents web requests. For a fully offline run, combine both flags. Gmail delivery requires `--send-email`; the existing
schedule definitions already include it. No job applications are submitted.

Use `--workspace-root PATH` and `--output-dir PATH` for explicit locations.
`DAILY_AUTOMATIONS_WORKSPACE`, `DAILY_AUTOMATIONS_DATA_DIR`, and
`DAILY_AUTOMATIONS_OUTPUT_DIR` provide equivalent environment overrides.
`MOSTAQL_URL`, `WUZZUF_URL`, and `NVD_API_URL` allow alternate public feed URLs
or loopback test fixtures. Empty, blocked, or changed listing pages produce an
empty report with degraded status; current live site markup is not guaranteed.
The radar includes per-source status and HTTP codes; a blocked source degrades
the report while retaining leads from sources that succeeded. A live check on
2026-11-29 parsed 25 Mostaql projects, received HTTP 403 from Wuzzuf, and read the
NVD feed successfully. Source availability can change between runs.
The default readers cover Nafezly, Kafiil, Mostaql, Wuzzuf, RemoteOK, and WeWorkRemotely; LinkedIn collection is not included.

Practice comes from a built-in four-topic catalog and rotates away from completed
topics. The selected practice remains pending until its `DRILL_DONE` confirmation
is processed with a `StateStore`; repeated runs reuse the same row. The Git streak
uses local commit history for all authors, rather than GitHub contribution data.
Git checks never fetch, commit, or push. Repository tests run only when `tests/`
exists, with a 45-second limit per repository; `test_e2e_suite.py --tier 1` is run
when present in the workspace. Host posture uses bounded read-only Windows queries
and labels unavailable fields. Optional Ollama enrichment is not used by these runners.

---

## 5. Laptop & Mobile Usage (`daily_hub.html` & `[DAILY-ACTION]`)

1. **Gmail Mobile & Laptop Digest**:
   - R1 (09:00) and R2 (20:30) send multipart HTML + plain-text digests to `GMAIL_USER` via `smtp.gmail.com:465` (TLS) or `:587` (mandatory STARTTLS).
   - Every email includes clickable platform URLs, copyable AR/EN pitch drafts, and one-tap `mailto:` confirmation buttons.
2. **Dark-Slate Mobile HTML Hub (`output/daily_hub.html`)**:
   - Responsive single-column mobile / two-column laptop layout (`#0f172a` / `#1e293b` / `#e2e8f0`).
   - Bilingual `AR / EN` toggle persisted in `localStorage`, automatic `dir="auto"` for Arabic/English text, `dir="ltr"` for shell commands/IDs, and clipboard copy buttons with offline `file:///` fallback.
   - Serve locally on laptop (`127.0.0.1:8787`) or LAN (`--host 0.0.0.0 --port 8787` on trusted private Wi-Fi) with pre-flight TCP port probing.
3. **Mobile Confirmation via `[DAILY-ACTION]`**:
   - Tap **Applied**, **Skip**, or **Drill Done** (or reply to any digest with subject `[DAILY-ACTION] APPLIED <lead_id>`, `[DAILY-ACTION] SKIP <lead_id>`, or `[DAILY-ACTION] DRILL_DONE <drill_id>`).
   - `poll_daily_actions` opens `INBOX` in **read-only** mode (`readonly=True`), searches strictly `'(SUBJECT "[DAILY-ACTION]")'`, fetches `BODY.PEEK[]` (never marking messages `\Seen`), verifies self-sender by default, and deduplicates processed commands in `data/daily_automations.sqlite`.
   - Unrelated Gmail messages used by the 17:00 career review are never touched or modified.

---

## 6. Privacy & `[REDACTED-IP]` Guarantee

All outputs — logs, SQLite rows, JSON snapshots, `daily_hub.html`, HTTP server access logs, and Gmail digests — pass through `core/ip_redactor.py`:
- Public/global IPv4 and IPv6 addresses (including `ip:port`, `[ipv6]:port`, and IPv4-mapped `::ffff:<public_ipv4>`) are replaced with `[REDACTED-IP]`.
- RFC1918 private, loopback (`127.0.0.1`, `::1`), and link-local (`169.254.x.x`, `fe80::`) addresses as well as software versions (`Python 3.9.6`, `v1.2.3.4`) are preserved.
- URL userinfo (`scheme://user:pass@host`), Bearer tokens, and secret key-value pairs (`password=`, `GMAIL_APP_PASS=`, `api_key=`, `token=`) are scrubbed to `[REDACTED-CREDENTIAL]`.

---

## 7. Windows Task Scheduler Setup

### Preview (Dry Run)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\setup_schedules.ps1 -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall_schedules.ps1 -DryRun
```

### Live Registration & Verification
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\setup_schedules.ps1 -RunCheck
schtasks /Query /TN DailyAuto_R1_OpportunityRadar /FO LIST /V
schtasks /Query /TN DailyAuto_R2_SkillAndRepoPulse /FO LIST /V
```

### Clean Removal (Leaves 17:00 Sidecar Intact)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall_schedules.ps1
```

---

## 8. What Was Fixed (v1.0.1)

- **Clone-Safe Package Root (`core/config.py`)**: Anchored default `AppConfig.from_workspace()` to `Path(__file__).resolve().parents[3]` and added `daily-automations` fallback resolution so hyphenated clones never write to a rogue sibling `daily_automations/` directory.
- **Portable E2E Config & Redacted Paths (`e2e_tests/`, `core/scheduler.py`, `core/pipeline.py`)**: Removed hardcoded `C:\Users\<user>\...` paths from `e2e_tests/conftest.py` and `e2e_tests/self_test.py`; redacted user profile paths in sidecar verification & CLI summaries; escaped triple backticks in Markdown briefs; validated `cmd.exe` task-command arguments against shell metacharacters.
- **Python 3.9 Compatibility & Packaging (`r1_radar/scrapers.py`, `pyproject.toml`, `setup.py`)**: Added `from __future__ import annotations` for Python 3.9 compatibility, bumped `setuptools>=64.0`, and added `setup.py` + cross-OS CI matrix (`3.9`, `3.11`, `3.12`).

---

## Author & Bilingual Summary (نبذة عربية)

Maintained by **Abdelrahman Abouzed** — [GitHub `@abdelrahmanabuzed-onepice`](https://github.com/abdelrahmanabuzed-onepice) • [daily-automations Portfolio Overview](https://abdelrahmanabuzed-onepice.github.io/#daily-automations) • [100 Python Automation Arsenal](https://github.com/abdelrahmanabuzed-onepice/100-python-automation-arsenal).

**بالعربية:** حزمة أتمتة يومية بلغة بايثون تشمل رادار الفرص البرمجية (نفذلي وكفيل ومستقل ووظف)، تدريب البرمجة والأمن اليومي، وفحص أمان النظام مع تنقية تلقائية للتوكنات والعناوين العامة (`[REDACTED-IP]`).
