from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, List

import pytest

_THIS_DIR = Path(__file__).resolve().parent
_PACKAGE_ROOT = _THIS_DIR.parent
if str(_PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_ROOT))

from e2e_tests.conftest import TargetLoader, WorkspaceFixture
from e2e_tests.harness_helpers import (
    assert_mobile_responsive_html,
    assert_no_public_ip_leak,
    find_sqlite_db,
    inspect_sqlite_wal,
)
from e2e_tests.mock_servers import MockHTTPServer, MockIMAPServer, MockSMTPServer, MockSchtasksShim


def _run_in_process(
    target_loader: TargetLoader,
    module_name: str,
    argv: List[str],
    monkeypatch: pytest.MonkeyPatch,
) -> int:
    mod = target_loader.import_module(module_name)
    monkeypatch.setattr(sys, "argv", [module_name] + argv)
    main_fn = getattr(mod, "main", None)
    if not callable(main_fn):
        pytest.fail(f"{module_name} missing callable main()")
    try:
        rc = main_fn()
        return int(rc) if rc is not None else 0
    except SystemExit as exc:
        if exc.code is None:
            return 0
        if isinstance(exc.code, int) and not isinstance(exc.code, bool):
            return int(exc.code)
        return 1 if (isinstance(exc.code, str) or exc.code) else 0


def test_t4_sc_01_full_daily_lifecycle_morning_action_evening(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    mock_smtp: MockSMTPServer,
    mock_imap: MockIMAPServer,
    verify_sidecar_integrity: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MOSTAQL_URL", f"{mock_http.base_url}/mostaql/projects")
    monkeypatch.setenv("WUZZUF_URL", f"{mock_http.base_url}/wuzzuf/jobs")
    monkeypatch.setenv("NVD_API_URL", f"{mock_http.base_url}/nvd/cves/2.0")
    monkeypatch.chdir(isolated_workspace.root)

    # 09:00 R1 Radar
    rc1 = _run_in_process(
        target_loader,
        "daily_automations.r1_radar.runner",
        ["--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    assert rc1 == 0
    assert len(mock_smtp.sent_messages) >= 1
    assert_mobile_responsive_html(isolated_workspace.output_dir / "daily_hub.html")

    # Midday mobile [DAILY-ACTION] reply via IMAP
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    actions = delivery_mod.poll_daily_actions(cfg, dry_run=False)
    assert isinstance(actions, list) and len(actions) >= 1
    assert "10" not in mock_imap.fetched_uids

    # 20:30 R2 Mastery
    rc2 = _run_in_process(
        target_loader,
        "daily_automations.r2_mastery.runner",
        ["--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    assert rc2 == 0
    assert len(mock_smtp.sent_messages) >= 2

    hub_path = isolated_workspace.output_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub_path)
    dbs = find_sqlite_db(isolated_workspace.data_dir)
    assert dbs
    inspect_sqlite_wal(dbs[0])
    assert_no_public_ip_leak(isolated_workspace.output_dir)
    assert_no_public_ip_leak(isolated_workspace.data_dir)
    assert_no_public_ip_leak(mock_smtp.sent_messages)
    verify_sidecar_integrity()


def test_t4_sc_02_three_day_streak_and_lead_dedup_progression(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        lead_day1 = {
            "id": "m_day1",
            "platform": "mostaql",
            "title": "Python Automation Day 1",
            "url": "https://mostaql.com/project/day1",
            "status": "new",
        }
        lead_day2 = {
            "id": "m_day2",
            "platform": "wuzzuf",
            "title": "Security Audit Day 2",
            "url": "https://wuzzuf.net/jobs/day2",
            "status": "new",
        }
        assert store.upsert_lead(lead_day1) is True
        assert store.upsert_lead(lead_day1) is False
        assert store.upsert_lead(lead_day2) is True

        today = datetime.now(timezone.utc).date()
        d1 = (today - timedelta(days=2)).isoformat()
        d2 = (today - timedelta(days=1)).isoformat()
        d3 = today.isoformat()
        store.record_drill({"id": "k1", "title": "Kata Day 1", "drill_date": d1, "completed_date": d1})
        store.record_drill({"id": "k2", "title": "Kata Day 2", "drill_date": d2, "completed_date": d2})
        store.record_drill({"id": "k3", "title": "Kata Day 3", "drill_date": d3, "completed_date": d3})
        stats = store.get_streak_stats()
        assert int(stats.get("current_streak", 0)) >= 3
        assert int(stats.get("longest_streak", 0)) >= 3
    finally:
        store.close()
    inspect_sqlite_wal(isolated_workspace.db_path)


def test_t4_sc_03_adversarial_ip_poisoning_all_channels(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    mock_smtp: MockSMTPServer,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mock_http.state.inject_public_ip = True
    mock_http.state.inject_xss = True
    monkeypatch.setenv("MOSTAQL_URL", f"{mock_http.base_url}/mostaql/projects")
    monkeypatch.setenv("WUZZUF_URL", f"{mock_http.base_url}/wuzzuf/jobs")
    monkeypatch.setenv("NVD_API_URL", f"{mock_http.base_url}/nvd/cves/2.0")
    monkeypatch.setenv("USE_OLLAMA", "true")
    monkeypatch.setenv("OLLAMA_HOST", f"{mock_http.base_url}/ollama")
    monkeypatch.chdir(isolated_workspace.root)

    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")
    real_run = subprocess.run

    def _poison_posture(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        cmd_s = " ".join(cmd) if isinstance(cmd, list) else str(cmd)
        if "git" in cmd_s.lower() or "pytest" in cmd_s.lower() or "test_e2e_suite" in cmd_s.lower():
            return real_run(cmd, *args, **kwargs)
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="Host 8.8.8.8 Peer 1.1.1.1:8443 V6 [2606:4700:4700::1111] Cred https://user:pass@93.184.216.34/x",
            stderr="",
        )

    if hasattr(hp_mod, "subprocess"):
        monkeypatch.setattr(hp_mod.subprocess, "run", _poison_posture)

    rc1 = _run_in_process(
        target_loader,
        "daily_automations.r1_radar.runner",
        ["--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    rc2 = _run_in_process(
        target_loader,
        "daily_automations.r2_mastery.runner",
        ["--skip-tests", "--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    assert rc1 == 0 and rc2 == 0
    captured = capsys.readouterr()
    secrets = ["abcd-efgh-ijkl-mnop", "sk-test-fake-0000", "SuperSecret99"]
    assert_no_public_ip_leak(captured.out + captured.err, extra_secrets=secrets)
    assert_no_public_ip_leak(isolated_workspace.output_dir, extra_secrets=secrets)
    assert_no_public_ip_leak(isolated_workspace.data_dir, extra_secrets=secrets)
    assert_no_public_ip_leak(mock_smtp.sent_messages, extra_secrets=secrets)
    assert_mobile_responsive_html(isolated_workspace.output_dir / "daily_hub.html")


def test_t4_sc_04_offline_airplane_mode_day(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    p1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    p2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert p1.returncode == 0 and p2.returncode == 0
    assert len(mock_http.state.request_log) == 0
    assert_mobile_responsive_html(isolated_workspace.output_dir / "daily_hub.html")
    assert_no_public_ip_leak(isolated_workspace.output_dir)


def test_t4_sc_05_degraded_upstream_recovery(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    # Day 1: Upstream Mostaql 500, NVD 500, dirty + failing repo
    mock_http.state.mostaql_status = 500
    mock_http.state.nvd_status = 500
    bad_test = isolated_workspace.repos_dir / "blue-team-defense-toolkit" / "tests" / "test_fail.py"
    bad_test.write_text("def test_fail():\n    assert False\n", encoding="utf-8")

    env_ov = {
        "MOSTAQL_URL": f"{mock_http.base_url}/mostaql/projects",
        "WUZZUF_URL": f"{mock_http.base_url}/wuzzuf/jobs",
        "NVD_API_URL": f"{mock_http.base_url}/nvd/cves/2.0",
    }
    p1_d1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    p2_d1 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    assert p1_d1.returncode == 0 and p2_d1.returncode == 0

    # Day 2: Upstream recovers
    mock_http.state.mostaql_status = 200
    mock_http.state.nvd_status = 200
    bad_test.unlink()
    p1_d2 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    p2_d2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    assert p1_d2.returncode == 0 and p2_d2.returncode == 0
    dbs = find_sqlite_db(isolated_workspace.data_dir)
    assert dbs
    inspect_sqlite_wal(dbs[0])


def test_t4_sc_06_laptop_and_mobile_dual_delivery_audit(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(isolated_workspace.root)
    rc1 = _run_in_process(
        target_loader,
        "daily_automations.r1_radar.runner",
        ["--no-network", "--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    rc2 = _run_in_process(
        target_loader,
        "daily_automations.r2_mastery.runner",
        ["--no-network", "--skip-tests", "--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    assert rc1 == 0 and rc2 == 0
    hub_path = isolated_workspace.output_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub_path)
    assert len(mock_smtp.sent_messages) >= 2
    for email_item in mock_smtp.sent_messages:
        assert email_item["html_part"].strip()
        assert email_item["text_part"].strip()
        assert_no_public_ip_leak(email_item)

    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    serve_fn = getattr(delivery_mod, "start_hub_server", None) or getattr(
        delivery_mod, "create_hub_server", None
    )
    if callable(serve_fn):
        srv = target_loader.call_with_supported_kwargs(
            serve_fn,
            isolated_workspace.output_dir,
            host="127.0.0.1",
            port=0,
            output_dir=isolated_workspace.output_dir,
        )
        srv_thread = None
        try:
            if (
                serve_fn.__name__ == "create_hub_server"
                and hasattr(srv, "serve_forever")
                and hasattr(srv, "server_address")
            ):
                srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                srv_thread.start()
            port = srv.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                assert resp.status == 200
        finally:
            if hasattr(srv, "shutdown"):
                srv.shutdown()
            if hasattr(srv, "server_close"):
                srv.server_close()
            if srv_thread is not None:
                srv_thread.join(timeout=2.0)


def test_t4_sc_07_schedule_setup_run_uninstall_non_regression(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_schtasks: MockSchtasksShim,
    verify_sidecar_integrity: Any,
) -> None:
    reg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("register_tasks", "register_schedules", "setup_schedules", "install_schedules", "register_daily_tasks"),
    )
    unreg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("unregister_tasks", "uninstall_schedules", "remove_schedules", "delete_schedules", "unregister_daily_tasks"),
    )
    target_loader.call_with_supported_kwargs(
        reg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    assert len(mock_schtasks.get_tasks()) >= 2

    p1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    p2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert p1.returncode == 0 and p2.returncode == 0

    target_loader.call_with_supported_kwargs(
        unreg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    assert mock_schtasks.get_tasks() == {}
    verify_sidecar_integrity()
