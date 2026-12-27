"""Windows Task Scheduler (schtasks) manager and 17:00 sidecar integrity verifier."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from daily_automations.core.config import (
    R1_SCHEDULE_TIME,
    R1_TASK_NAME,
    R2_SCHEDULE_TIME,
    R2_TASK_NAME,
    win_no_window_kwargs,
)
from daily_automations.core.ip_redactor import read_safe_text_file, redact_public_ips


@dataclass(frozen=True)
class ScheduledTaskSpec:
    """Definition for a daily Windows Scheduled Task."""

    task_name: str
    schedule_time: str
    module: str
    args: Tuple[str, ...]
    description: str


def _default_package_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _default_workspace_root() -> Path:
    return Path(__file__).resolve().parents[4]


def _default_sidecar_path() -> Path:
    return (
        Path.home()
        / ".gemini"
        / "config"
        / "sidecars"
        / "daily-career-project-progress"
        / "sidecar.json"
    )


def get_default_tasks(
    python_exe: Optional[str] = None,
    package_root: Optional[Path] = None,
) -> List[ScheduledTaskSpec]:
    """Return the default R1 (09:00) and R2 (20:30) scheduled task specs."""
    _ = (python_exe, package_root)
    return [
        ScheduledTaskSpec(
            task_name=R1_TASK_NAME,
            schedule_time=R1_SCHEDULE_TIME,
            module="daily_automations.r1_radar.runner",
            args=("--send-email",),
            description="R1 Morning Opportunity Radar (Mostaql & Wuzzuf + Gmail/Hub)",
        ),
        ScheduledTaskSpec(
            task_name=R2_TASK_NAME,
            schedule_time=R2_SCHEDULE_TIME,
            module="daily_automations.r2_mastery.runner",
            args=("--send-email",),
            description="R2 Evening Technical Mastery, Repo Pulse & Kata Engine",
        ),
    ]


def _validate_cmd_arg(value: str, label: str) -> str:
    """Reject cmd.exe metacharacters, quotes, and control chars before interpolating task commands."""
    if not value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value) or any(ch in value for ch in '&|^%<>!"\r\n'):
        raise ValueError(f"Unsafe characters in {label} for scheduled task command")
    return value


def build_task_run_command(
    spec: ScheduledTaskSpec,
    python_exe: Optional[str] = None,
    package_root: Optional[Path] = None,
) -> str:
    """Build cmd.exe /c command setting CWD and PYTHONPATH=src with safe quoting."""
    py_exe = _validate_cmd_arg(str(python_exe or sys.executable), "python_exe")
    pkg_root = _validate_cmd_arg(
        str(Path(package_root) if package_root is not None else _default_package_root()),
        "package_root",
    )
    extra_args = f" {' '.join(spec.args)}" if spec.args else ""
    return (
        f'cmd.exe /c "cd /d "{pkg_root}" && set PYTHONPATH=src&& '
        f'"{py_exe}" -m {spec.module}{extra_args}"'
    )


def build_create_command(
    spec: ScheduledTaskSpec,
    python_exe: Optional[str] = None,
    package_root: Optional[Path] = None,
) -> List[str]:
    """Build schtasks /Create argument list."""
    tr_cmd = build_task_run_command(spec, python_exe=python_exe, package_root=package_root)
    return [
        "schtasks",
        "/Create",
        "/SC",
        "DAILY",
        "/ST",
        spec.schedule_time,
        "/TN",
        spec.task_name,
        "/TR",
        tr_cmd,
        "/F",
    ]


def build_query_command(task_name: str) -> List[str]:
    """Build schtasks /Query argument list."""
    return ["schtasks", "/Query", "/TN", task_name, "/FO", "LIST", "/V"]


def build_delete_command(task_name: str) -> List[str]:
    """Build schtasks /Delete argument list."""
    return ["schtasks", "/Delete", "/TN", task_name, "/F"]


def query_task_status(
    task_name: str,
    runner: Callable[..., Any] = subprocess.run,
) -> Dict[str, Any]:
    """Query Windows Scheduled Task status without locale-fragile date parsing."""
    cmd = build_query_command(task_name)
    proc = runner(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        **(win_no_window_kwargs() if runner is subprocess.run else {}),
    )
    if proc.returncode != 0:
        err_msg = redact_public_ips((proc.stderr or proc.stdout or "").strip())
        return {
            "task_name": task_name,
            "exists": False,
            "returncode": proc.returncode,
            "error": err_msg or "Task not found",
        }

    fields: Dict[str, str] = {}
    for raw_line in (proc.stdout or "").splitlines():
        if ":" not in raw_line:
            continue
        key, val = raw_line.split(":", 1)
        clean_key = key.strip()
        clean_val = redact_public_ips(val.strip())
        if clean_key and clean_key not in fields:
            fields[clean_key] = clean_val

    return {
        "task_name": task_name,
        "exists": True,
        "returncode": 0,
        "status": fields.get("Status", ""),
        "state": fields.get("Scheduled Task State", ""),
        "next_run_time": fields.get("Next Run Time", ""),
        "last_run_time": fields.get("Last Run Time", ""),
        "last_result": fields.get("Last Result", ""),
        "task_to_run": fields.get("Task To Run", ""),
        "author": fields.get("Author", ""),
    }


def register_tasks(
    python_exe: Optional[str] = None,
    package_root: Optional[Path] = None,
    dry_run: bool = False,
    runner: Callable[..., Any] = subprocess.run,
) -> List[Dict[str, Any]]:
    """Register R1 and R2 scheduled tasks (or return dry-run commands)."""
    results: List[Dict[str, Any]] = []
    for spec in get_default_tasks(python_exe=python_exe, package_root=package_root):
        cmd = build_create_command(spec, python_exe=python_exe, package_root=package_root)
        if dry_run:
            results.append(
                {
                    "task_name": spec.task_name,
                    "schedule_time": spec.schedule_time,
                    "status": "dry_run",
                    "command": cmd,
                }
            )
            continue

        proc = runner(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            **(win_no_window_kwargs() if runner is subprocess.run else {}),
        )
        results.append(
            {
                "task_name": spec.task_name,
                "schedule_time": spec.schedule_time,
                "status": "registered" if proc.returncode == 0 else "error",
                "returncode": proc.returncode,
                "stdout": redact_public_ips((proc.stdout or "").strip()),
                "stderr": redact_public_ips((proc.stderr or "").strip()),
                "command": cmd,
            }
        )
    return results


def unregister_tasks(
    dry_run: bool = False,
    runner: Callable[..., Any] = subprocess.run,
) -> List[Dict[str, Any]]:
    """Remove only DailyAuto_R1_OpportunityRadar and DailyAuto_R2_SkillAndRepoPulse."""
    results: List[Dict[str, Any]] = []
    for spec in get_default_tasks():
        cmd = build_delete_command(spec.task_name)
        if dry_run:
            results.append(
                {
                    "task_name": spec.task_name,
                    "status": "dry_run",
                    "command": cmd,
                }
            )
            continue

        proc = runner(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            **(win_no_window_kwargs() if runner is subprocess.run else {}),
        )
        combined = f"{proc.stdout or ''} {proc.stderr or ''}".strip()
        results.append(
            {
                "task_name": spec.task_name,
                "status": "deleted" if proc.returncode == 0 else "not_found_or_error",
                "returncode": proc.returncode,
                "output": redact_public_ips(combined),
                "command": cmd,
            }
        )
    return results


def verify_1700_sidecar_intact(
    sidecar_path: Optional[Path] = None,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Read-only integrity check confirming the 17:00 career sidecar is untouched."""
    s_path = Path(sidecar_path) if sidecar_path is not None else _default_sidecar_path()
    ws_root = Path(workspace_root) if workspace_root is not None else _default_workspace_root()

    checks: Dict[str, bool] = {
        "sidecar_exists": False,
        "json_valid": False,
        "builtin_is_schedule": False,
        "cron_is_1700_cairo": False,
        "display_name_matches": False,
        "scan_projects_referenced": False,
        "scan_projects_exists": False,
    }
    errors: List[str] = []

    if not s_path.is_file():
        errors.append(f"Missing 17:00 sidecar file: {redact_public_ips(str(s_path))}")
        return {
            "intact": False,
            "sidecar_path": redact_public_ips(str(s_path)),
            "checks": checks,
            "errors": errors,
        }
    checks["sidecar_exists"] = True

    try:
        raw_sidecar = read_safe_text_file(
            s_path, max_bytes=512 * 1024, encoding="utf-8", label="sidecar.json"
        )
        data = json.loads(raw_sidecar)
        if not isinstance(data, dict):
            raise ValueError("sidecar.json root must be a JSON object")
        checks["json_valid"] = True
    except Exception as exc:
        errors.append(f"Invalid sidecar JSON: {redact_public_ips(str(exc))}")
        return {
            "intact": False,
            "sidecar_path": redact_public_ips(str(s_path)),
            "checks": checks,
            "errors": errors,
        }

    if data.get("builtin") == "schedule":
        checks["builtin_is_schedule"] = True
    else:
        errors.append("sidecar.json builtin is not 'schedule'")

    args = data.get("args")
    if isinstance(args, list) and args:
        cron_arg = str(args[0])
        if "0 17 * * *" in cron_arg and "Africa/Cairo" in cron_arg:
            checks["cron_is_1700_cairo"] = True
        else:
            errors.append("sidecar.json args[0] does not specify '0 17 * * *' in 'Africa/Cairo'")

        joined_args = " ".join(str(a) for a in args)
        if "scan_projects.py" in joined_args:
            checks["scan_projects_referenced"] = True
        else:
            errors.append("sidecar.json args do not reference scan_projects.py")
    else:
        errors.append("sidecar.json args missing or empty")

    if data.get("display_name") == "Daily Career & Project Progress":
        checks["display_name_matches"] = True
    else:
        errors.append("sidecar.json display_name mismatch")

    scan_script = ws_root / "scan_projects.py"
    if scan_script.is_file():
        checks["scan_projects_exists"] = True
    else:
        errors.append(f"Missing scan_projects.py at {redact_public_ips(str(scan_script))}")

    intact = all(checks.values())
    return {
        "intact": intact,
        "sidecar_path": redact_public_ips(str(s_path)),
        "checks": checks,
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Daily Automations Windows Scheduler CLI")
    parser.add_argument("--verify-sidecar", action="store_true", help="Verify 17:00 sidecar integrity")
    parser.add_argument("--status", action="store_true", help="Query status of R1/R2 scheduled tasks")
    parser.add_argument("--register", action="store_true", help="Register R1 (09:00) and R2 (20:30) tasks")
    parser.add_argument("--unregister", action="store_true", help="Remove R1 and R2 tasks")
    parser.add_argument("--dry-run", action="store_true", help="Preview schtasks commands without executing")
    parser.add_argument("--python-exe", default=None, help="Explicit Python executable path")
    parser.add_argument("--package-root", default=None, help="Explicit daily_automations root path")
    args = parser.parse_args(argv)

    pkg_root = Path(args.package_root) if args.package_root else None

    if args.verify_sidecar:
        report = verify_1700_sidecar_intact()
        print(json.dumps(report, indent=2, ensure_ascii=True))
        return 0 if report["intact"] else 1

    if args.status:
        statuses = [query_task_status(spec.task_name) for spec in get_default_tasks()]
        print(json.dumps(statuses, indent=2, ensure_ascii=True))
        return 0

    if args.register:
        res = register_tasks(
            python_exe=args.python_exe,
            package_root=pkg_root,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2, ensure_ascii=True))
        if not args.dry_run and any(item.get("status") == "error" for item in res):
            return 1
        return 0

    if args.unregister:
        res = unregister_tasks(dry_run=args.dry_run)
        print(json.dumps(res, indent=2, ensure_ascii=True))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
