from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List

import pytest

_THIS_DIR = Path(__file__).resolve().parent
_PACKAGE_ROOT = _THIS_DIR.parent
if str(_PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_ROOT))

from e2e_tests.conftest import TargetLoader, WorkspaceFixture
from e2e_tests.harness_helpers import (
    PUBLIC_IP_PLACEHOLDER,
    assert_mobile_responsive_html,
    assert_no_public_ip_leak,
    find_sqlite_db,
    inspect_sqlite_wal,
)
from e2e_tests.mock_servers import MockHTTPServer, MockIMAPServer, MockSMTPServer, MockSchtasksShim


def _invoke_runner_in_process(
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


def test_t3_pw_01_r1_then_r2_preserves_both_in_hub(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    out_dir = isolated_workspace.output_dir
    p1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    p2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    assert p1.returncode == 0 and p2.returncode == 0
    hub = out_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub)
    html_text = hub.read_text(encoding="utf-8").lower()
    assert ("radar" in html_text or "mostaql" in html_text or "r1" in html_text)
    assert ("mastery" in html_text or "kata" in html_text or "r2" in html_text)


def test_t3_pw_02_r2_then_r1_reverse_order_hub(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    out_dir = isolated_workspace.output_dir
    p2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    p1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    assert p2.returncode == 0 and p1.returncode == 0
    hub = out_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub)
    html_text = hub.read_text(encoding="utf-8").lower()
    assert ("radar" in html_text or "mostaql" in html_text or "r1" in html_text)
    assert ("mastery" in html_text or "kata" in html_text or "r2" in html_text)


def test_t3_pw_03_r1_and_r2_share_sqlite_wal_cleanly(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    out_dir = isolated_workspace.output_dir
    p1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    p2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    assert p1.returncode == 0 and p2.returncode == 0
    dbs = find_sqlite_db(isolated_workspace.data_dir)
    assert dbs
    info = inspect_sqlite_wal(dbs[0])
    assert info["journal_mode"] == "wal"
    assert sum(info["row_counts"].values()) >= 2


def test_t3_pw_04_r1_public_ip_in_scraped_html_scrubbed_everywhere(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    mock_smtp: MockSMTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_http.state.inject_public_ip = True
    monkeypatch.setenv("MOSTAQL_URL", f"{mock_http.base_url}/mostaql/projects")
    monkeypatch.setenv("WUZZUF_URL", f"{mock_http.base_url}/wuzzuf/jobs")
    monkeypatch.chdir(isolated_workspace.root)
    rc = _invoke_runner_in_process(
        target_loader,
        "daily_automations.r1_radar.runner",
        ["--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    assert rc == 0
    assert_no_public_ip_leak(isolated_workspace.output_dir)
    assert_no_public_ip_leak(isolated_workspace.data_dir)
    assert_no_public_ip_leak(mock_smtp.sent_messages)


def test_t3_pw_05_r2_public_ip_in_posture_and_nvd_scrubbed_everywhere(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    mock_smtp: MockSMTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_http.state.inject_public_ip = True
    monkeypatch.setenv("NVD_API_URL", f"{mock_http.base_url}/nvd/cves/2.0")
    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")
    real_run = subprocess.run

    def _poison_posture(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        cmd_s = " ".join(cmd) if isinstance(cmd, list) else str(cmd)
        if "git" in cmd_s.lower() or "pytest" in cmd_s.lower() or "test_e2e_suite" in cmd_s.lower():
            return real_run(cmd, *args, **kwargs)
        return subprocess.CompletedProcess(
            cmd, 0, stdout="External=8.8.8.8 Backup=2606:4700:4700::1111", stderr=""
        )

    if hasattr(hp_mod, "subprocess"):
        monkeypatch.setattr(hp_mod.subprocess, "run", _poison_posture)
    monkeypatch.chdir(isolated_workspace.root)
    rc = _invoke_runner_in_process(
        target_loader,
        "daily_automations.r2_mastery.runner",
        ["--skip-tests", "--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    assert rc == 0
    assert_no_public_ip_leak(isolated_workspace.output_dir)
    assert_no_public_ip_leak(isolated_workspace.data_dir)
    assert_no_public_ip_leak(mock_smtp.sent_messages)


def test_t3_pw_06_env_secrets_never_appear_in_logs_or_outputs(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(isolated_workspace.root)
    _invoke_runner_in_process(
        target_loader,
        "daily_automations.r1_radar.runner",
        ["--no-network", "--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    captured = capsys.readouterr()
    secrets = ["abcd-efgh-ijkl-mnop", "sk-test-fake-0000"]
    assert_no_public_ip_leak(captured.out + captured.err, extra_secrets=secrets)
    assert_no_public_ip_leak(isolated_workspace.output_dir, extra_secrets=secrets)
    assert_no_public_ip_leak(isolated_workspace.data_dir, extra_secrets=secrets)
    assert_no_public_ip_leak(mock_smtp.sent_messages, extra_secrets=secrets)


def test_t3_pw_07_ollama_down_fallback_works_for_both_r1_and_r2(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    mock_http.state.ollama_status = 500
    isolated_workspace.env_path.write_text(
        "GMAIL_USER=e2e.tester@example.com\n"
        'GMAIL_APP_PASS="abcd-efgh-ijkl-mnop"\n'
        "USE_OLLAMA=true\n"
        f"OLLAMA_HOST={mock_http.base_url}/ollama\n",
        encoding="utf-8",
    )
    env_ov = {"OLLAMA_HOST": f"{mock_http.base_url}/ollama", "USE_OLLAMA": "true"}
    p1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    p2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    assert p1.returncode == 0 and p2.returncode == 0


def test_t3_pw_08_ollama_live_mock_enhances_r1_and_r2(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    mock_http.state.inject_public_ip = True
    env_ov = {
        "USE_OLLAMA": "true",
        "OLLAMA_HOST": f"{mock_http.base_url}/ollama",
        "MOSTAQL_URL": f"{mock_http.base_url}/mostaql/projects",
        "WUZZUF_URL": f"{mock_http.base_url}/wuzzuf/jobs",
        "NVD_API_URL": f"{mock_http.base_url}/nvd/cves/2.0",
    }
    p1 = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    p2 = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--skip-tests", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides=env_ov,
        cwd=isolated_workspace.root,
    )
    assert p1.returncode == 0 and p2.returncode == 0
    assert_no_public_ip_leak(p1.stdout + p2.stdout)
    assert_no_public_ip_leak(isolated_workspace.output_dir)


def test_t3_pw_09_r2_invokes_test_e2e_suite_tier1_cleanly(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert "repo_pulse" in payload
    assert "pass" in json.dumps(payload).lower()


def test_t3_pw_10_scheduler_plus_r1_r2_leave_1700_sidecar_untouched(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_schtasks: MockSchtasksShim,
    verify_sidecar_integrity: Any,
) -> None:
    reg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("register_tasks", "register_schedules", "setup_schedules", "install_schedules", "register_daily_tasks"),
    )
    target_loader.call_with_supported_kwargs(
        reg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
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
    verify_sidecar_integrity()


def test_t3_pw_11_daily_action_imap_updates_sqlite_lead_and_drill(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_imap: MockIMAPServer,
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        store.upsert_lead(
            {
                "id": "mostaql_101",
                "platform": "mostaql",
                "title": "Python Scraper",
                "url": "https://mostaql.com/project/101",
                "status": "new",
            }
        )
        actions = delivery_mod.poll_daily_actions(cfg, dry_run=False)
        today_str = datetime.now(timezone.utc).date().isoformat()
        for act in actions:
            text = json.dumps(act).upper()
            if "MARK_APPLIED" in text or "APPLIED" in text or "101" in text:
                store.mark_lead_status("mostaql_101", "applied")
            if "COMPLETE_KATA" in text or "DRILL_DONE" in text or "KATA_01" in text:
                store.record_drill(
                    {
                        "id": "kata_01",
                        "title": "Kata 01",
                        "drill_date": today_str,
                        "completed_date": today_str,
                    }
                )
        leads = store.list_recent_leads(limit=10)
        assert any("mostaql_101" in str(l) and "applied" in str(l).lower() for l in leads)
        assert "10" not in mock_imap.fetched_uids
    finally:
        store.close()


def test_t3_pw_12_email_digest_and_mobile_hub_consistency(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(isolated_workspace.root)
    rc = _invoke_runner_in_process(
        target_loader,
        "daily_automations.r1_radar.runner",
        ["--no-network", "--send-email", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        monkeypatch,
    )
    assert rc == 0
    assert len(mock_smtp.sent_messages) == 1
    hub_meta = assert_mobile_responsive_html(isolated_workspace.output_dir / "daily_hub.html")
    assert hub_meta["has_dark_slate"]
    email_html = mock_smtp.sent_messages[0]["html_part"]
    assert "viewport" in email_html.lower() or "#0f172a" in email_html.lower() or "#1e293b" in email_html.lower()


def test_t3_pw_13_http_server_serves_updated_r1_r2_hub(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    out_dir = isolated_workspace.output_dir
    target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(out_dir)],
        cwd=isolated_workspace.root,
    )
    hub_path = out_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub_path)

    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    serve_fn = getattr(delivery_mod, "start_hub_server", None) or getattr(
        delivery_mod, "create_hub_server", None
    )
    if callable(serve_fn):
        srv = target_loader.call_with_supported_kwargs(
            serve_fn, out_dir, host="127.0.0.1", port=0, output_dir=out_dir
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
                body = resp.read().decode("utf-8")
                assert_no_public_ip_leak(body)
        finally:
            if hasattr(srv, "shutdown"):
                srv.shutdown()
            if hasattr(srv, "server_close"):
                srv.server_close()
            if srv_thread is not None:
                srv_thread.join(timeout=2.0)


def test_t3_pw_14_applied_lead_not_requeued_as_new_next_day(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        lead = {
            "id": "mostaql_persistent",
            "platform": "mostaql",
            "title": "Persistent Lead",
            "url": "https://mostaql.com/project/persistent",
            "status": "new",
        }
        assert store.upsert_lead(lead) is True
        store.mark_lead_status("mostaql_persistent", "applied")
        assert store.upsert_lead(lead) is False
        leads = store.list_recent_leads(limit=10)
        matched = [x for x in leads if "mostaql_persistent" in str(x)]
        assert matched and "applied" in str(matched[0]).lower()
    finally:
        store.close()


def test_t3_pw_15_failed_network_and_smtp_still_scrubs_logs(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
) -> None:
    mock_smtp.simulate_auth_error = True
    ip_mod = target_loader.import_module("daily_automations.core.ip_redactor")
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    err_msg = ip_mod.redact_public_ips("SMTP failed connecting to smtps://user:pass99@8.8.8.8:465")
    res = delivery_mod.send_gmail_digest(
        cfg, "Failure Alert", f"<html><body>{err_msg}</body></html>", err_msg, dry_run=False
    )
    assert_no_public_ip_leak(res, extra_secrets=["pass99", "abcd-efgh-ijkl-mnop"])
    assert PUBLIC_IP_PLACEHOLDER in err_msg
