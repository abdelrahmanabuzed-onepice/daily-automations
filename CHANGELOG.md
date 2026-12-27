# Changelog

All notable changes to `daily-automations` are documented in this file.

## [1.0.2] - 2026-12-27

### Added & Fixed
- **R1 Radar Policy & Noise Hardening (`r1_radar/matcher.py`, `r1_radar/scrapers.py`)**: Zeroed out fake-review, multi-account IP-rotation, ticket-scalping, appointment-sniper, QR-bypass, and non-engineering legal gigs while targeting Nafezly's `specialize=development` feed directly.
- **Background Scheduled Task Console Suppression (`core/config.py`, `core/scheduler.py`, `r2_mastery/host_posture.py`, `r2_mastery/repo_pulse.py`)**: Added `win_no_window_kwargs()` so scheduled background checks on Windows do not flash transient console windows on the user's desktop, and raised host posture PowerShell timeout to `15s`.
- **Clone-Name Agnostic Root Test (`tests/test_remediation_fixes.py`)**: Verified `AppConfig.from_workspace()` package-root anchoring across both hyphenated (`daily-automations`) and underscored (`daily_automations`) checkout directory names (`226` passing Pytest tests across Python 3.9–3.12).

## [1.0.1] - 2026-12-20

### Fixed
- **Hyphenated Clone Root Resolution (`core/config.py`)**: Anchored default `AppConfig.from_workspace()` `package_root` to `Path(__file__).resolve().parents[3]` (with hyphenated clone fallback when explicit `workspace_root` is passed) so `daily-automations` clones never create or write to a sibling `daily_automations/` directory.
- **Portability & Path Redaction (`e2e_tests/conftest.py`, `e2e_tests/self_test.py`, `core/scheduler.py`, `core/pipeline.py`)**: Replaced hardcoded local Windows user paths with dynamic relative/`Path.home()` paths; redacted user profile paths in `--verify-sidecar` and CLI hub summaries; escaped triple backticks in Markdown JSON briefs; validated `build_task_run_command()` arguments against `cmd.exe` metacharacters.
- **Python 3.9 Compatibility & Editable Packaging (`scrapers.py`, `pyproject.toml`, `setup.py`)**: Added `from __future__ import annotations` in `r1_radar/scrapers.py`, bumped `setuptools>=64.0` with `setup.py` compatibility, and enabled `-W error` test gates across Python 3.9, 3.11, and 3.12 on Windows & Linux.
- **Visual Documentation (`docs/screenshots/daily_hub.png`)**: Added real Playwright screenshot of the rendered dark-slate bilingual HTML Hub.
