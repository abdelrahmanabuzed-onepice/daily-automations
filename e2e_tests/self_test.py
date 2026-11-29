from __future__ import annotations

import argparse
import hashlib
import json
import py_compile
import re
import shutil
import smtplib
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

_THIS_DIR = Path(__file__).resolve().parent
_PACKAGE_ROOT = _THIS_DIR.parent
if str(_PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_ROOT))

from e2e_tests.harness_helpers import (
    assert_mobile_responsive_html,
    assert_no_public_ip_leak,
    build_dummy_package,
    cli_runner,
    inspect_sqlite_wal,
    sha256_file,
)
from e2e_tests.mock_servers import MockHTTPServer, MockIMAPServer, MockSMTPServer, MockSchtasksShim

REAL_SIDECAR_PATH = Path(
    r"C:\Users\nuns\.gemini\config\sidecars\daily-career-project-progress\sidecar.json"
)
REAL_SCAN_PROJECTS_PATH = Path(
    r"C:\Users\nuns\.gemini\antigravity\scratch\scan_projects.py"
)
EXPECTED_SIDECAR_SHA256 = (
    "C720AA4F0FC103D4FA176FB8C8777E84B5349F4763C061D7E5C5BFD9888C3547"
)
EXPECTED_SCAN_PROJECTS_SHA256 = (
    "DB12487350BD2999191A7D06D66FE79E3EDF74407057DC79D59A7146355D8757"
)


def _stage1_compile_and_collect(tmp_dir: Path) -> str:
    py_files = sorted(_THIS_DIR.glob("*.py"))
    if len(py_files) < 9:
        raise AssertionError(f"Expected >=9 Python files in {_THIS_DIR}, found {len(py_files)}")
    cfile_dir = tmp_dir / "pycache"
    cfile_dir.mkdir(parents=True, exist_ok=True)
    for idx, py_file in enumerate(py_files):
        py_compile.compile(str(py_file), cfile=str(cfile_dir / f"{idx}_{py_file.stem}.pyc"), doraise=True)

    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(_THIS_DIR), "--collect-only", "-q"],
        cwd=str(_PACKAGE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"pytest --collect-only failed (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    combined = f"{proc.stdout}\n{proc.stderr}"
    match = re.search(r"(\d+)\s+tests?\s+collected", combined)
    if not match:
        raise AssertionError(f"Could not parse collected test count from:\n{combined}")
    count = int(match.group(1))
    if count < 150:
        raise AssertionError(f"Expected >=150 collected tests, got {count}")
    return f"compiled {len(py_files)} files; pytest collected {count} tests (0 errors)"


def _stage2_ip_oracle(_tmp_dir: Path) -> str:
    positives = (
        "leak ipv4 8.8.8.8 here",
        "leak ipv4 port 1.1.1.1:443 here",
        "leak ipv6 [2606:4700:4700::1111]:80 here",
        "leak creds https://u:p@93.184.216.34/a here",
        "leak underscore boundary host_8.8.8.8 here",
    )
    for sample in positives:
        raised = False
        try:
            assert_no_public_ip_leak(sample)
        except AssertionError:
            raised = True
        if not raised:
            raise AssertionError(f"IP oracle failed to detect leak in: {sample!r}")

    negatives = (
        "safe placeholder [REDACTED-IP]",
        "private rfc1918 192.168.1.50 and 10.0.0.1",
        "loopback 127.0.0.1 and ::1",
        "python runtime v2.4.1.0 release",
        "ipv4 mapped loopback ::ffff:127.0.0.1",
    )
    for safe in negatives:
        assert_no_public_ip_leak(safe)
    return "5 positive leak cases caught; 5 safe negative cases allowed"


def _stage3_mock_servers(tmp_dir: Path) -> str:
    with MockHTTPServer() as http_srv:
        for route, marker in (
            ("/mostaql/projects", "project-row"),
            ("/wuzzuf/jobs", "job-card"),
            ("/nvd/cves/2.0", "CVE-2026-0001"),
            ("/ollama/api/tags", "qwen2.5:3b"),
        ):
            with urllib.request.urlopen(f"{http_srv.base_url}{route}", timeout=3) as resp:
                if resp.status != 200:
                    raise AssertionError(f"MockHTTPServer {route} returned {resp.status}")
                body = resp.read().decode("utf-8")
                if marker not in body:
                    raise AssertionError(f"MockHTTPServer {route} missing marker {marker!r}")

    slow_srv = MockHTTPServer().start()
    try:
        slow_srv.state.slow_seconds = 5.0
        timed_out = False
        try:
            with urllib.request.urlopen(f"{slow_srv.base_url}/slow", timeout=0.3) as resp:
                raise AssertionError(
                    f"MockHTTPServer /slow returned HTTP {resp.status} instead of timing out"
                )
        except (TimeoutError, socket.timeout):
            timed_out = True
        except urllib.error.URLError as exc:
            if not isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise AssertionError(
                    f"MockHTTPServer /slow raised unexpected URLError: {exc.reason!r}"
                ) from exc
            timed_out = True
        if not timed_out:
            raise AssertionError("MockHTTPServer /slow did not block past 0.3s timeout")
    finally:
        t0 = time.monotonic()
        slow_srv.stop()
        stop_elapsed = time.monotonic() - t0
    if stop_elapsed >= 1.5:
        raise AssertionError(f"MockHTTPServer /slow stop() hung too long: {stop_elapsed:.2f}s")

    with MockSMTPServer() as smtp_srv:
        msg = EmailMessage()
        msg["From"] = "e2e@example.com"
        msg["To"] = "e2e@example.com"
        msg["Subject"] = "SelfTest Digest"
        msg.set_content("Plaintext body [REDACTED-IP]")
        with smtplib.SMTP("127.0.0.1", smtp_srv.port, timeout=5) as client:
            client.ehlo()
            client.send_message(msg)
        if len(smtp_srv.sent_messages) != 1:
            raise AssertionError("MockSMTPServer did not capture sent message")

    imap_srv = MockIMAPServer()
    client = imap_srv.build_client()()
    client.login("e2e@example.com", "pass")
    client.select("INBOX")
    unscoped_blocked = False
    try:
        client.search(None, "ALL")
    except AssertionError:
        unscoped_blocked = True
    if not unscoped_blocked:
        raise AssertionError("MockIMAPServer allowed unscoped SEARCH ALL")
    status, data = client.search(None, 'SUBJECT "[DAILY-ACTION]"')
    if status != "OK" or b"1" not in data[0]:
        raise AssertionError(f"MockIMAPServer scoped search failed: {status}, {data}")

    mp = pytest.MonkeyPatch()
    try:
        shim = MockSchtasksShim(tmp_dir / "schtasks_shim")
        shim.patch_path(mp)
        c_proc = subprocess.run(
            [
                "schtasks",
                "/Create",
                "/SC",
                "DAILY",
                "/ST",
                "09:00",
                "/TN",
                "SelfTestTask",
                "/TR",
                "echo ok",
                "/F",
            ],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        q_proc = subprocess.run(
            ["schtasks", "/Query", "/TN", "SelfTestTask"],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        if c_proc.returncode != 0 or q_proc.returncode != 0 or "SelfTestTask" not in shim.get_tasks():
            raise AssertionError(
                f"MockSchtasksShim shell=False interception failed: "
                f"create={c_proc.returncode}, query={q_proc.returncode}, tasks={shim.get_tasks()}"
            )
    finally:
        mp.undo()

    return (
        f"MockHTTPServer (4 routes + /slow stop in {stop_elapsed:.2f}s), "
        "MockSMTPServer, MockIMAPServer (scoped), MockSchtasksShim (shell=False) verified"
    )


def _stage4_html_and_wal_oracles(tmp_dir: Path) -> str:
    good_html = tmp_dir / "good_hub.html"
    good_html.write_text(
        "<!doctype html><html><head><meta name='viewport' content='width=device-width, initial-scale=1.0'>"
        "<style>body{background:#0f172a;color:#e2e8f0;}@media screen and (max-width:768px){body{padding:8px;}}</style>"
        "</head><body><main>OK [REDACTED-IP]</main></body></html>",
        encoding="utf-8",
    )
    meta = assert_mobile_responsive_html(good_html)
    if not meta["has_viewport"] or not meta["has_dark_slate"] or not meta["has_media_query"]:
        raise AssertionError("assert_mobile_responsive_html returned unexpected metadata")

    bad_html = tmp_dir / "bad_hub.html"
    bad_html.write_text("<html><body><p>No viewport</p></body></html>", encoding="utf-8")
    bad_caught = False
    try:
        assert_mobile_responsive_html(bad_html)
    except AssertionError:
        bad_caught = True
    if not bad_caught:
        raise AssertionError("assert_mobile_responsive_html failed to reject HTML missing viewport")

    wide_html = tmp_dir / "wide_hub.html"
    wide_html.write_text(
        "<!doctype html><html><head><meta name='viewport' content='width=device-width, initial-scale=1.0'>"
        "<style>body{background:#0f172a;color:#e2e8f0;width:1600px;}"
        "@media screen and (max-width:768px){body{padding:8px;}}</style>"
        "</head><body><main>Too wide</main></body></html>",
        encoding="utf-8",
    )
    wide_caught = False
    try:
        assert_mobile_responsive_html(wide_html)
    except AssertionError:
        wide_caught = True
    if not wide_caught:
        raise AssertionError("assert_mobile_responsive_html failed to reject unguarded width: 1600px")

    clean_db = tmp_dir / "clean.sqlite"
    conn = sqlite3.connect(str(clean_db))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("CREATE TABLE leads (id TEXT PRIMARY KEY, title TEXT)")
    conn.execute("INSERT INTO leads VALUES ('l1', 'Clean title [REDACTED-IP]')")
    conn.commit()
    conn.close()
    wal_info = inspect_sqlite_wal(clean_db, expected_tables=["leads"])
    if wal_info["journal_mode"] != "wal":
        raise AssertionError("inspect_sqlite_wal did not confirm WAL mode")

    dirty_db = tmp_dir / "dirty.sqlite"
    conn2 = sqlite3.connect(str(dirty_db))
    conn2.execute("PRAGMA journal_mode=WAL;")
    conn2.execute("CREATE TABLE leads (id TEXT PRIMARY KEY, title TEXT)")
    conn2.execute("INSERT INTO leads VALUES ('l2', 'Leaked host 8.8.8.8')")
    conn2.commit()
    conn2.close()
    leak_caught = False
    try:
        inspect_sqlite_wal(dirty_db)
    except AssertionError:
        leak_caught = True
    if not leak_caught:
        raise AssertionError("inspect_sqlite_wal failed to catch public IP inside SQLite row")

    return "HTML responsive + SQLite WAL positive & negative checks verified"


def _stage5_dummy_cli_smoke_run(tmp_dir: Path) -> str:
    dummy_src = tmp_dir / "dummy_src"
    out_dir = tmp_dir / "dummy_out"
    data_dir = tmp_dir / "dummy_data"
    build_dummy_package(dummy_src)

    with MockHTTPServer() as http_srv:
        http_srv.state.inject_public_ip = True
        env_ov = {
            "DAILY_AUTOMATIONS_DATA_DIR": str(data_dir),
            "DAILY_AUTOMATIONS_OUTPUT_DIR": str(out_dir),
            "MOCK_MOSTAQL_URL": f"{http_srv.base_url}/mostaql/projects",
        }
        r1_proc = cli_runner(
            "daily_automations.r1_radar.runner",
            ["--dry-run", "--json", "--output-dir", str(out_dir)],
            env_overrides=env_ov,
            cwd=tmp_dir,
            pythonpath=dummy_src,
        )
        if r1_proc.returncode != 0:
            raise AssertionError(f"Dummy R1 CLI failed ({r1_proc.returncode}): {r1_proc.stderr}")
        r1_json = json.loads(r1_proc.stdout)
        if r1_json.get("status") != "success":
            raise AssertionError(f"Unexpected R1 JSON status: {r1_json}")

        r2_proc = cli_runner(
            "daily_automations.r2_mastery.runner",
            ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(out_dir)],
            env_overrides=env_ov,
            cwd=tmp_dir,
            pythonpath=dummy_src,
        )
        if r2_proc.returncode != 0:
            raise AssertionError(f"Dummy R2 CLI failed ({r2_proc.returncode}): {r2_proc.stderr}")
        r2_json = json.loads(r2_proc.stdout)
        if r2_json.get("status") != "success":
            raise AssertionError(f"Unexpected R2 JSON status: {r2_json}")

    hub_path = out_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub_path)
    inspect_sqlite_wal(data_dir / "daily_automations.sqlite", expected_tables=["leads", "run_history"])
    assert_no_public_ip_leak(out_dir)
    assert_no_public_ip_leak(data_dir)
    assert_no_public_ip_leak(r1_proc.stdout + r1_proc.stderr + r2_proc.stdout + r2_proc.stderr)
    return "Dummy R1 + R2 CLIs ran via subprocess, wrote scrubbed hub & WAL DB"


def _stage6_sidecar_non_regression(tmp_dir: Path) -> str:
    if not REAL_SIDECAR_PATH.exists():
        raise AssertionError(f"Real 17:00 sidecar missing: {REAL_SIDECAR_PATH}")
    if not REAL_SCAN_PROJECTS_PATH.exists():
        raise AssertionError(f"Real scan_projects.py missing: {REAL_SCAN_PROJECTS_PATH}")

    actual_sidecar = sha256_file(REAL_SIDECAR_PATH)
    actual_scan = sha256_file(REAL_SCAN_PROJECTS_PATH)
    if actual_sidecar != EXPECTED_SIDECAR_SHA256:
        raise AssertionError(f"sidecar.json hash mismatch: {actual_sidecar}")
    if actual_scan != EXPECTED_SCAN_PROJECTS_SHA256:
        raise AssertionError(f"scan_projects.py hash mismatch: {actual_scan}")

    sidecar_text = REAL_SIDECAR_PATH.read_text(encoding="utf-8")
    if "CRON_TZ=Africa/Cairo 0 17 * * *" not in sidecar_text:
        raise AssertionError("17:00 cron expression missing in sidecar.json")

    tamper_copy = tmp_dir / "sidecar_tampered.json"
    shutil.copy2(REAL_SIDECAR_PATH, tamper_copy)
    tamper_copy.write_text(sidecar_text + "\n// tampered", encoding="utf-8")
    tamper_hash = hashlib.sha256(tamper_copy.read_bytes()).hexdigest().upper()
    if tamper_hash == EXPECTED_SIDECAR_SHA256:
        raise AssertionError("Tamper simulation failed to alter SHA-256")
    return "17:00 sidecar.json + scan_projects.py SHA-256 verified; tamper detection verified"


def run_self_test(verbose: bool = False, json_output: Optional[Path] = None) -> Dict[str, Any]:
    stages: List[Tuple[str, Callable[[Path], str]]] = [
        ("Stage 1: py_compile & pytest --collect-only (>=150)", _stage1_compile_and_collect),
        ("Stage 2: Public IP leak oracle (positive & negative)", _stage2_ip_oracle),
        ("Stage 3: Loopback HTTP / SMTP / IMAP mock servers", _stage3_mock_servers),
        ("Stage 4: Responsive HTML & SQLite WAL inspectors", _stage4_html_and_wal_oracles),
        ("Stage 5: Synthetic dummy daily_automations CLI smoke run", _stage5_dummy_cli_smoke_run),
        ("Stage 6: 17:00 sidecar.json integrity & tamper check", _stage6_sidecar_non_regression),
    ]
    results: List[Dict[str, Any]] = []
    passed = 0
    failed = 0

    with tempfile.TemporaryDirectory(prefix="e2e_selftest_") as raw_tmp:
        tmp_dir = Path(raw_tmp)
        for idx, (label, fn) in enumerate(stages, start=1):
            stage_dir = tmp_dir / f"stage_{idx}"
            stage_dir.mkdir(parents=True, exist_ok=True)
            try:
                detail = fn(stage_dir)
                passed += 1
                results.append({"stage": label, "status": "PASS", "detail": detail})
                if verbose:
                    print(f"[PASS] {label} -> {detail}")
            except Exception as exc:
                failed += 1
                results.append({"stage": label, "status": "FAIL", "detail": str(exc)})
                print(f"[FAIL] {label} -> {exc}")

    summary = {
        "total": len(stages),
        "passed": passed,
        "failed": failed,
        "status": "PASS" if failed == 0 else "FAIL",
        "stages": results,
    }
    if json_output is not None:
        json_output.parent.mkdir(parents=True, exist_ok=True)
        json_output.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"E2E Harness Self-Test: {passed}/{len(stages)} passed, {failed} failed ({summary['status']})")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Standalone E2E harness self-test.")
    parser.add_argument("--self-test", action="store_true", help="Run all 6 harness self-test stages.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print detailed stage results.")
    parser.add_argument("--json-output", type=Path, default=None, help="Optional path to write JSON summary.")
    args = parser.parse_args()

    summary = run_self_test(verbose=args.verbose, json_output=args.json_output)
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
