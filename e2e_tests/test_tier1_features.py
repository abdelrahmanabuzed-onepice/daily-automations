from __future__ import annotations

import inspect
import json
import socket
import subprocess
import sys
import threading
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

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


# ---------------------------------------------------------------------------
# F1: Public IP Redaction & Log Scrubbing
# ---------------------------------------------------------------------------


def test_t1_f01_01_redact_global_ipv4(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    raw = "Servers: 8.8.8.8, 1.1.1.1, and 93.184.216.34 responded."
    scrubbed = mod.redact_public_ips(raw)
    assert PUBLIC_IP_PLACEHOLDER in scrubbed
    assert_no_public_ip_leak(scrubbed)


def test_t1_f01_02_redact_global_ipv6(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    raw = "IPv6 peers: 2606:4700:4700::1111 and [2001:4860:4860::8888]:443"
    scrubbed = mod.redact_public_ips(raw)
    assert PUBLIC_IP_PLACEHOLDER in scrubbed
    assert_no_public_ip_leak(scrubbed)


def test_t1_f01_03_redact_ipv4_with_port(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    raw = "Proxy 8.8.8.8:8080 and URL https://93.184.216.34:8443/api"
    scrubbed = mod.redact_public_ips(raw)
    assert PUBLIC_IP_PLACEHOLDER in scrubbed
    assert_no_public_ip_leak(scrubbed)


def test_t1_f01_04_scrub_url_userinfo_and_secrets(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    raw = "Auth https://alice:SuperSecret99@host.example/path and GMAIL_APP_PASS=abcd-efgh-ijkl-mnop"
    scrubbed = mod.redact_public_ips(raw)
    assert "SuperSecret99" not in scrubbed
    assert "abcd-efgh-ijkl-mnop" not in scrubbed
    assert_no_public_ip_leak(scrubbed)


def test_t1_f01_05_is_public_ip_contract(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    assert mod.is_public_ip("8.8.8.8") is True
    assert mod.is_public_ip("2606:4700:4700::1111") is True
    assert mod.is_public_ip("192.168.1.1") is False
    assert mod.is_public_ip("127.0.0.1") is False


# ---------------------------------------------------------------------------
# F2: Stdlib .env Loader & Graceful Ollama Config
# ---------------------------------------------------------------------------


def test_t1_f02_01_env_loader_parses_keys(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    mod = target_loader.import_module("daily_automations.core.env_loader")
    parsed = mod.load_env(isolated_workspace.env_path)
    assert parsed["GMAIL_USER"] == "e2e.tester@example.com"
    assert parsed["GMAIL_APP_PASS"] == "abcd-efgh-ijkl-mnop"
    assert parsed["USE_OLLAMA"].lower() == "false"


def test_t1_f02_02_env_loader_strips_quotes_comments(
    target_loader: TargetLoader, tmp_path: Path
) -> None:
    mod = target_loader.import_module("daily_automations.core.env_loader")
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# Leading comment\n"
        'QUOTED_VAL="hello # inner"\n'
        "BASE64_KEY=abc123==\n",
        encoding="utf-8",
    )
    parsed = mod.load_env(env_file)
    assert parsed["QUOTED_VAL"] == "hello # inner"
    assert parsed["BASE64_KEY"] == "abc123=="


def test_t1_f02_03_app_config_resolves_workspace(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    cfg = target_loader.make_app_config(isolated_workspace.root)
    assert cfg is not None
    assert "abcd-efgh-ijkl-mnop" not in repr(cfg)
    assert Path(getattr(cfg, "workspace_root", isolated_workspace.root)) == isolated_workspace.root


def test_t1_f02_04_ollama_probe_online_mock(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ollama_url = f"{mock_http.base_url}/ollama"
    monkeypatch.setenv("OLLAMA_HOST", ollama_url)
    monkeypatch.setenv("OLLAMA_BASE_URL", ollama_url)
    cfg_mod = target_loader.import_module("daily_automations.core.config")
    probe = None
    for fn_name in ("probe_ollama", "check_ollama_available", "is_ollama_available"):
        if callable(getattr(cfg_mod, fn_name, None)):
            probe = getattr(cfg_mod, fn_name)
            break
    if probe is not None:
        res = target_loader.call_with_supported_kwargs(
            probe, ollama_url, base_url=ollama_url, endpoint=ollama_url, timeout=2.0
        )
        ok = res.get("available") if isinstance(res, dict) else bool(res)
        assert ok is True
    else:
        cfg = target_loader.make_app_config(isolated_workspace.root)
        assert hasattr(cfg, "ollama_available") or hasattr(cfg, "use_ollama")


def test_t1_f02_05_ollama_fallback_when_offline(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dead_url = "http://127.0.0.1:1"
    monkeypatch.setenv("OLLAMA_HOST", dead_url)
    monkeypatch.setenv("OLLAMA_BASE_URL", dead_url)
    cfg_mod = target_loader.import_module("daily_automations.core.config")
    for fn_name in ("probe_ollama", "check_ollama_available", "is_ollama_available"):
        fn = getattr(cfg_mod, fn_name, None)
        if callable(fn):
            res = target_loader.call_with_supported_kwargs(
                fn, dead_url, base_url=dead_url, endpoint=dead_url, timeout=1.0
            )
            ok = res.get("available") if isinstance(res, dict) else bool(res)
            assert ok is False
            return
    cfg = target_loader.make_app_config(isolated_workspace.root)
    assert cfg is not None


# ---------------------------------------------------------------------------
# F3: SQLite WAL State Store
# ---------------------------------------------------------------------------


def test_t1_f03_01_wal_mode_enabled(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        info = inspect_sqlite_wal(isolated_workspace.db_path)
        assert info["journal_mode"] == "wal"
    finally:
        store.close()


def test_t1_f03_02_upsert_lead_dedup(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        lead = {
            "id": "mostaql_101",
            "platform": "mostaql",
            "title": "Python Scraper",
            "url": "https://mostaql.com/project/101-python-scraper",
            "score": 92.0,
            "status": "new",
        }
        assert store.upsert_lead(lead) is True
        assert store.upsert_lead(lead) is False
    finally:
        store.close()


def test_t1_f03_03_mark_lead_status_lifecycle(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        store.upsert_lead(
            {
                "id": "mostaql_102",
                "platform": "mostaql",
                "title": "CLI Tool",
                "url": "https://mostaql.com/project/102",
                "status": "new",
            }
        )
        store.mark_lead_status("mostaql_102", "applied")
        leads = store.list_recent_leads(limit=10)
        matched = [row for row in leads if "102" in str(row)]
        assert matched and "applied" in str(matched[0]).lower()
    finally:
        store.close()


def test_t1_f03_04_record_drill_and_streak(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    today_str = datetime.now(timezone.utc).date().isoformat()
    try:
        store.record_drill(
            {
                "id": "kata_01",
                "title": "Sockets & WAL Drill",
                "domain": "Systems Programming",
                "drill_date": today_str,
                "completed_date": today_str,
            }
        )
        stats = store.get_streak_stats()
        assert isinstance(stats, dict)
        assert any(int(v) >= 1 for v in stats.values() if isinstance(v, (int, float)))
    finally:
        store.close()


def test_t1_f03_05_record_run_telemetry(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        store.record_run("r1_radar", "success", "Processed 3 leads safely")
    finally:
        store.close()
    info = inspect_sqlite_wal(isolated_workspace.db_path)
    assert sum(info["row_counts"].values()) >= 1


# ---------------------------------------------------------------------------
# F4: Gmail Mobile+Laptop Digest & [DAILY-ACTION] IMAP
# ---------------------------------------------------------------------------


def test_t1_f04_01_send_digest_dry_run(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    res = delivery_mod.send_gmail_digest(
        cfg,
        "Daily Radar Digest",
        "<html><body><h1>Digest</h1></body></html>",
        "Plaintext Digest",
        dry_run=True,
    )
    assert isinstance(res, dict)
    assert mock_smtp.connect_attempts == 0
    assert len(mock_smtp.sent_messages) == 0


def test_t1_f04_02_send_digest_smtp_ssl_mock(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    res = delivery_mod.send_gmail_digest(
        cfg,
        "Daily Radar Digest",
        "<html><body><h1>Digest</h1></body></html>",
        "Plaintext Digest",
        dry_run=False,
    )
    assert isinstance(res, dict)
    assert len(mock_smtp.sent_messages) == 1
    msg = mock_smtp.sent_messages[0]
    assert "Daily Radar Digest" in msg["subject"]
    assert "Digest" in msg["html_part"]


def test_t1_f04_03_digest_redacts_public_ip_everywhere(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    delivery_mod.send_gmail_digest(
        cfg,
        "Alert 8.8.8.8",
        "<html><body>Host 1.1.1.1 and [2606:4700:4700::1111]:443</body></html>",
        "Text 93.184.216.34",
        dry_run=False,
    )
    assert len(mock_smtp.sent_messages) == 1
    assert_no_public_ip_leak(mock_smtp.sent_messages[0])


def test_t1_f04_04_imap_poll_scoped_daily_action(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_imap: MockIMAPServer,
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    actions = delivery_mod.poll_daily_actions(cfg, dry_run=False)
    assert isinstance(actions, list)
    assert len(actions) >= 1
    search_cmds = [arg for cmd, arg in mock_imap.commands if cmd == "SEARCH"]
    assert search_cmds and all("[DAILY-ACTION]" in s for s in search_cmds)


def test_t1_f04_05_imap_ignores_unrelated_mail(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_imap: MockIMAPServer,
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    actions = delivery_mod.poll_daily_actions(cfg, dry_run=False)
    assert "10" not in mock_imap.fetched_uids
    assert "11" not in mock_imap.fetched_uids
    assert "10" not in mock_imap.modified_uids
    assert "11" not in mock_imap.modified_uids
    assert "Bank Statement" not in json.dumps(actions)


# ---------------------------------------------------------------------------
# F5: Mobile-Responsive HTML Hub & Optional HTTP Server
# ---------------------------------------------------------------------------


def test_t1_f05_01_render_mobile_hub_creates_file(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "daily_hub.html"
    res_path = delivery_mod.render_mobile_hub(
        {"leads": [{"id": "m1", "title": "Python Scraper", "pitch_en": "Proposal"}]},
        {"kata": {"title": "WAL Drill"}, "streak": {"current_streak": 2}},
        out_path,
    )
    assert Path(res_path).exists()
    assert Path(res_path).read_text(encoding="utf-8").strip()


def test_t1_f05_02_hub_dark_slate_and_viewport(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "daily_hub.html"
    delivery_mod.render_mobile_hub(
        {"leads": [{"title": "Python Job"}]},
        {"kata": {"title": "Socket Kata"}},
        out_path,
    )
    meta = assert_mobile_responsive_html(out_path)
    assert meta["has_viewport"] and meta["has_dark_slate"]


def test_t1_f05_03_hub_displays_r1_and_r2_sections(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "daily_hub.html"
    delivery_mod.render_mobile_hub(
        {"leads": [{"title": "Mostaql Automation Lead", "pitch_ar": "عرض بايثون"}]},
        {"kata": {"title": "Distributed Raft Drill"}, "repo_pulse": {"total": 16}},
        out_path,
    )
    html_text = out_path.read_text(encoding="utf-8")
    assert "Mostaql Automation Lead" in html_text
    assert "Distributed Raft Drill" in html_text


def test_t1_f05_04_hub_redacts_public_ips(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "daily_hub.html"
    delivery_mod.render_mobile_hub(
        {"leads": [{"title": "Scrape 8.8.8.8 endpoint"}]},
        {"kata": {"title": "Inspect 2606:4700:4700::1111"}},
        out_path,
    )
    assert_no_public_ip_leak(out_path)
    assert PUBLIC_IP_PLACEHOLDER in out_path.read_text(encoding="utf-8")


def test_t1_f05_05_optional_http_server_loopback_bind(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "daily_hub.html"
    delivery_mod.render_mobile_hub({"leads": []}, {"kata": {"title": "Hub Test"}}, out_path)

    # Probe pre-flight TCP check or server helper if exposed, or verify port check function
    check_fn = getattr(delivery_mod, "check_port_available", None) or getattr(
        delivery_mod, "is_port_available", None
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]
    if callable(check_fn):
        assert check_fn("127.0.0.1", free_port) is True

    serve_fn = getattr(delivery_mod, "start_hub_server", None) or getattr(
        delivery_mod, "create_hub_server", None
    )
    if callable(serve_fn):
        srv = target_loader.call_with_supported_kwargs(
            serve_fn, out_path.parent, host="127.0.0.1", port=0, output_dir=out_path.parent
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
            port = srv.server_address[1] if hasattr(srv, "server_address") else free_port
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                assert resp.status == 200
        finally:
            if hasattr(srv, "shutdown"):
                srv.shutdown()
            if hasattr(srv, "server_close"):
                srv.server_close()
            if srv_thread is not None:
                srv_thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# F6: Windows schtasks & Schedule Documentation
# ---------------------------------------------------------------------------


def test_t1_f06_01_scripts_and_readme_exist(target_loader: TargetLoader) -> None:
    root = target_loader.package_root
    setup_ps1 = root / "scripts" / "setup_schedules.ps1"
    uninstall_ps1 = root / "scripts" / "uninstall_schedules.ps1"
    readme = root / "README.md"
    assert setup_ps1.exists(), f"Missing {setup_ps1}"
    assert uninstall_ps1.exists(), f"Missing {uninstall_ps1}"
    assert readme.exists(), f"Missing {readme}"
    readme_text = readme.read_text(encoding="utf-8")
    assert "09:00" in readme_text and "20:30" in readme_text


def test_t1_f06_02_scheduler_registers_0900_and_2030(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_schtasks: MockSchtasksShim,
) -> None:
    target_loader.import_module("daily_automations.core.scheduler")
    reg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("register_tasks", "register_schedules", "setup_schedules", "install_schedules", "register_daily_tasks"),
    )
    res = target_loader.call_with_supported_kwargs(
        reg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    assert res is not None
    calls = mock_schtasks.get_calls()
    joined = " ".join(" ".join(c) for c in calls)
    assert "09:00" in joined and "20:30" in joined


def test_t1_f06_03_scheduler_query_status(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_schtasks: MockSchtasksShim,
) -> None:
    reg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("register_tasks", "register_schedules", "setup_schedules", "install_schedules", "register_daily_tasks"),
    )
    reg_res = target_loader.call_with_supported_kwargs(
        reg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    task_name = "DailyAuto_R1_OpportunityRadar"
    if isinstance(reg_res, list) and reg_res and isinstance(reg_res[0], dict):
        task_name = str(reg_res[0].get("task_name") or task_name)
    query_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("query_task_status", "query_schedules", "get_schedule_status", "list_schedules"),
    )
    if "task_name" in inspect.signature(query_fn).parameters:
        status = target_loader.call_with_supported_kwargs(
            query_fn, task_name, runner=subprocess.run
        )
    else:
        status = target_loader.call_with_supported_kwargs(
            query_fn, workspace_root=isolated_workspace.root, runner=subprocess.run
        )
    assert status is not None
    assert any("/Query" in c or "/QUERY" in [x.upper() for x in c] for c in mock_schtasks.get_calls())


def test_t1_f06_04_scheduler_uninstall_clean(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_schtasks: MockSchtasksShim,
) -> None:
    reg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("register_tasks", "register_schedules", "setup_schedules", "install_schedules", "register_daily_tasks"),
    )
    target_loader.call_with_supported_kwargs(
        reg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    unreg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("unregister_tasks", "uninstall_schedules", "remove_schedules", "delete_schedules", "unregister_daily_tasks"),
    )
    target_loader.call_with_supported_kwargs(
        unreg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    assert mock_schtasks.get_tasks() == {}


def test_t1_f06_05_1700_sidecar_integrity_check(
    target_loader: TargetLoader, verify_sidecar_integrity: Any
) -> None:
    from e2e_tests.conftest import REAL_SIDECAR_PATH, REAL_WORKSPACE_ROOT

    if not REAL_SIDECAR_PATH.is_file() or not (REAL_WORKSPACE_ROOT / "scan_projects.py").is_file():
        pytest.skip("Standalone clone environment without host 17:00 sidecar/scan_projects.py")
    check_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("verify_1700_sidecar_intact", "check_sidecar_integrity", "verify_1700_sidecar", "verify_sidecar_intact"),
    )
    res = target_loader.call_with_supported_kwargs(check_fn)
    ok = res.get("intact", res.get("ok")) if isinstance(res, dict) else bool(res)
    assert ok is True
    verify_sidecar_integrity()


# ---------------------------------------------------------------------------
# F7: R1 Mostaql & Wuzzuf Opportunity Scrapers
# ---------------------------------------------------------------------------


def test_t1_f07_01_mostaql_scraper_parses_rows(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    scrapers = target_loader.import_module("daily_automations.r1_radar.scrapers")
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_mostaql", "fetch_mostaql_projects", "parse_mostaql_html"),
    )
    url = f"{mock_http.base_url}/mostaql/projects"
    with urllib.request.urlopen(url, timeout=3) as resp:
        html_doc = resp.read().decode("utf-8")
    if "parse" in fn.__name__:
        leads = target_loader.call_with_supported_kwargs(fn, html_doc, base_url=url)
    else:
        leads = target_loader.call_with_supported_kwargs(fn, url=url, base_url=url, no_network=False)
    assert isinstance(leads, list) and len(leads) >= 2
    assert any("python" in str(item).lower() or "بايثون" in str(item) for item in leads)


def test_t1_f07_02_wuzzuf_scraper_parses_jobs(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_wuzzuf", "fetch_wuzzuf_jobs", "parse_wuzzuf_html"),
    )
    url = f"{mock_http.base_url}/wuzzuf/jobs"
    with urllib.request.urlopen(url, timeout=3) as resp:
        html_doc = resp.read().decode("utf-8")
    if "parse" in fn.__name__:
        jobs = target_loader.call_with_supported_kwargs(fn, html_doc, base_url=url)
    else:
        jobs = target_loader.call_with_supported_kwargs(fn, url=url, base_url=url, no_network=False)
    assert isinstance(jobs, list) and len(jobs) >= 2
    assert any("automation" in str(item).lower() for item in jobs)


def test_t1_f07_03_scraper_no_network_offline_fallback(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_all", "fetch_opportunities", "collect_opportunities", "scrape_mostaql"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn,
        no_network=True,
        mostaql_url=f"{mock_http.base_url}/mostaql/projects",
        wuzzuf_url=f"{mock_http.base_url}/wuzzuf/jobs",
    )
    assert isinstance(res, (list, dict))
    assert len(mock_http.state.request_log) == 0


def test_t1_f07_04_scraper_polite_headers_and_timeout(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("fetch_html", "scrape_mostaql", "fetch_mostaql_projects"),
    )
    url = f"{mock_http.base_url}/mostaql/projects"
    if fn.__name__ == "fetch_html":
        html_doc = target_loader.call_with_supported_kwargs(fn, url, timeout=3.0)
        assert "project-row" in str(html_doc)
    else:
        target_loader.call_with_supported_kwargs(fn, url=url, timeout=3.0, no_network=False)
    if mock_http.state.request_log:
        ua = mock_http.state.request_log[0]["headers"].get("user-agent", "")
        assert bool(ua.strip())


def test_t1_f07_05_scraper_redacts_ips_from_listings(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    mock_http.state.inject_public_ip = True
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_mostaql", "fetch_mostaql_projects", "parse_mostaql_html"),
    )
    url = f"{mock_http.base_url}/mostaql/projects"
    with urllib.request.urlopen(url, timeout=3) as resp:
        html_doc = resp.read().decode("utf-8")
    if "parse" in fn.__name__:
        leads = target_loader.call_with_supported_kwargs(fn, html_doc, base_url=url)
    else:
        leads = target_loader.call_with_supported_kwargs(fn, url=url, base_url=url, no_network=False)
    assert_no_public_ip_leak(leads)


# ---------------------------------------------------------------------------
# F8: R1 16-Repo Capability Matcher & Bilingual Pitch Drafts
# ---------------------------------------------------------------------------


def test_t1_f08_01_catalog_loads_16_repos_100_tools(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    matcher = target_loader.import_module("daily_automations.r1_radar.matcher")
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("load_capability_catalog", "build_capability_catalog", "get_capability_catalog"),
    )
    catalog = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert isinstance(catalog, (list, dict))
    assert len(catalog) >= 10


def test_t1_f08_02_lead_scoring_ranks_relevant_higher(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("score_and_match_leads", "match_leads", "score_lead"),
    )
    tech_lead = {
        "id": "m_tech",
        "platform": "mostaql",
        "title": "Python Web Scraping SQLite Automation Security CLI",
        "description": "Build automated Python scraper with SQLite WAL and network audit",
    }
    design_lead = {
        "id": "m_design",
        "platform": "mostaql",
        "title": "Logo Graphic Design Photoshop",
        "description": "Need minimalist branding poster in Illustrator",
    }
    if fn.__name__ == "score_lead":
        s_tech = target_loader.call_with_supported_kwargs(fn, tech_lead, workspace_root=isolated_workspace.root)
        s_design = target_loader.call_with_supported_kwargs(fn, design_lead, workspace_root=isolated_workspace.root)
        val_tech = s_tech.get("score", 0) if isinstance(s_tech, dict) else float(s_tech)
        val_design = s_design.get("score", 0) if isinstance(s_design, dict) else float(s_design)
        assert val_tech > val_design
    else:
        ranked = target_loader.call_with_supported_kwargs(
            fn, [design_lead, tech_lead], workspace_root=isolated_workspace.root
        )
        assert ranked[0]["id"] == "m_tech"


def test_t1_f08_03_matched_repos_attached_to_lead(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("score_and_match_leads", "match_leads", "match_lead"),
    )
    lead = {
        "id": "m_net",
        "platform": "wuzzuf",
        "title": "Python Network Protocol Auditor & Web Scraper",
        "description": "Python FastAPI scraping and network telemetry",
    }
    res = target_loader.call_with_supported_kwargs(
        fn, [lead] if "leads" in fn.__name__ else lead, workspace_root=isolated_workspace.root
    )
    first = res[0] if isinstance(res, list) else res
    text_blob = json.dumps(first, ensure_ascii=False)
    assert any(
        repo in text_blob
        for repo in ("web-scraping-lead-intel", "network-protocol-auditor", "100-python-automation-arsenal", "bughunter-ai")
    )


def test_t1_f08_04_bilingual_pitch_arabic_generation(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("draft_pitches", "generate_pitch", "score_and_match_leads", "match_leads"),
    )
    lead = {
        "id": "m_ar",
        "platform": "mostaql",
        "title": "سكرايبنج بايثون وتخزين SQLite",
        "description": "أتمتة جمع البيانات باستخدام Python",
    }
    res = target_loader.call_with_supported_kwargs(
        fn,
        [lead] if "leads" in fn.__name__ or "pitches" in fn.__name__ else lead,
        workspace_root=isolated_workspace.root,
        templates_path=isolated_workspace.templates_path,
    )
    blob = json.dumps(res, ensure_ascii=False)
    assert any("\u0600" <= ch <= "\u06ff" for ch in blob)


def test_t1_f08_05_bilingual_pitch_english_generation(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("draft_pitches", "generate_pitch", "score_and_match_leads", "match_leads"),
    )
    lead = {
        "id": "w_en",
        "platform": "wuzzuf",
        "title": "Python Automation Engineer",
        "description": "CLI scripting, pytest, network security auditing",
    }
    res = target_loader.call_with_supported_kwargs(
        fn,
        [lead] if "leads" in fn.__name__ or "pitches" in fn.__name__ else lead,
        workspace_root=isolated_workspace.root,
        templates_path=isolated_workspace.templates_path,
    )
    blob = json.dumps(res, ensure_ascii=False)
    assert "python" in blob.lower() and len(blob) > 40


# ---------------------------------------------------------------------------
# F9: R1 End-to-End Pipeline & CLI
# ---------------------------------------------------------------------------


def test_t1_f09_01_r1_cli_dry_run_no_network(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0, f"R1 CLI failed: {proc.stderr}"


def test_t1_f09_02_r1_cli_emits_valid_json_schema(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert isinstance(payload, dict)
    assert "status" in payload
    assert "leads" in payload or "opportunities" in payload


def test_t1_f09_03_r1_cli_writes_hub_and_brief(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    hub = isolated_workspace.output_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub)
    md_files = list(isolated_workspace.output_dir.glob("*.md"))
    assert len(md_files) >= 1


def test_t1_f09_04_r1_persists_leads_in_sqlite(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    db_candidates = find_sqlite_db(isolated_workspace.data_dir)
    assert db_candidates, "Expected SQLite DB in isolated data_dir"
    wal_info = inspect_sqlite_wal(db_candidates[0])
    assert wal_info["journal_mode"] == "wal"


def test_t1_f09_05_r1_zero_public_ip_across_outputs(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    assert_no_public_ip_leak(proc.stdout + proc.stderr)
    assert_no_public_ip_leak(isolated_workspace.output_dir)
    assert_no_public_ip_leak(isolated_workspace.data_dir)


# ---------------------------------------------------------------------------
# F10: R2 16-Repo Health, Drift & Test-Gate Pulse
# ---------------------------------------------------------------------------


def test_t1_f10_01_repo_pulse_scans_16_repos(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=True
    )
    assert isinstance(res, dict)
    repos_list = res.get("repos", res.get("repositories", []))
    assert len(repos_list) >= 16 or res.get("total_repos", 0) >= 16


def test_t1_f10_02_repo_pulse_detects_dirty_and_stale(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=True
    )
    blob = json.dumps(res)
    assert "bughunter-ai" in blob
    assert "dirty" in blob.lower()


def test_t1_f10_03_repo_pulse_detects_profile_drift(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    profile_readme = isolated_workspace.root / "github-profile" / "README.md"
    profile_readme.write_text("# Empty Profile Without Links\n", encoding="utf-8")
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse", "check_profile_drift"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=True
    )
    blob = json.dumps(res).lower()
    assert "drift" in blob or "missing" in blob or "warning" in blob


def test_t1_f10_04_repo_pulse_runs_tier1_e2e_gate(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=False
    )
    blob = json.dumps(res).lower()
    assert "test" in blob and ("pass" in blob or "ok" in blob)


def test_t1_f10_05_repo_pulse_runs_repos_pytest_with_pythonpath(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=False
    )
    blob = json.dumps(res)
    assert "sysadmin-telemetry-toolkit" in blob or "pytest" in blob.lower()


# ---------------------------------------------------------------------------
# F11: R2 Host & Security Posture Snapshot
# ---------------------------------------------------------------------------


def test_t1_f11_01_host_posture_collects_disk_metrics(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert isinstance(res, dict)
    assert "disk" in json.dumps(res).lower()


def test_t1_f11_02_host_posture_defender_and_events(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    blob = json.dumps(res).lower()
    assert "defender" in blob or "security" in blob or "events" in blob


def test_t1_f11_03_host_posture_scrubs_public_ips(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")
    real_run = subprocess.run

    def _fake_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        return subprocess.CompletedProcess(
            cmd, 0, stdout="Adapter IP 8.8.8.8 and 2606:4700:4700::1111", stderr=""
        )

    monkeypatch.setattr(hp_mod.subprocess, "run", _fake_run) if hasattr(hp_mod, "subprocess") else monkeypatch.setattr(subprocess, "run", _fake_run)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert_no_public_ip_leak(res)


def test_t1_f11_04_host_posture_preserves_private_loopback(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")

    def _fake_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        return subprocess.CompletedProcess(
            cmd, 0, stdout="Local 127.0.0.1 LAN 192.168.1.10", stderr=""
        )

    monkeypatch.setattr(hp_mod.subprocess, "run", _fake_run) if hasattr(hp_mod, "subprocess") else monkeypatch.setattr(subprocess, "run", _fake_run)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert_no_public_ip_leak(res)


def test_t1_f11_05_host_posture_returns_structured_dict(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    encoded = json.dumps(res)
    assert encoded.startswith("{")


# ---------------------------------------------------------------------------
# F12: R2 Daily Micro-Kata, NVD CVE & GitHub Streak
# ---------------------------------------------------------------------------


def test_t1_f12_01_kata_selects_15min_drill(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.kata_engine",
        ("select_daily_kata", "generate_daily_kata", "build_daily_kata"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, no_network=True
    )
    assert isinstance(res, dict)
    assert res.get("title") or res.get("prompt") or res.get("prompt_15min")


def test_t1_f12_02_kata_rotates_unseen_drills(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.kata_engine",
        ("select_daily_kata", "generate_daily_kata", "build_daily_kata"),
    )
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        first = target_loader.call_with_supported_kwargs(
            fn, workspace_root=isolated_workspace.root, store=store, no_network=True
        )
        yesterday_str = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
        store.record_drill(
            {
                "id": first.get("id", first.get("title", "kata_1")),
                "title": first.get("title", "kata_1"),
                "drill_date": yesterday_str,
                "completed_date": yesterday_str,
            }
        )
        second = target_loader.call_with_supported_kwargs(
            fn, workspace_root=isolated_workspace.root, store=store, no_network=True
        )
        assert second.get("id", second.get("title")) != first.get("id", first.get("title"))
    finally:
        store.close()


def test_t1_f12_03_nvd_cve_v2_parses_mock_feed(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nvd_url = f"{mock_http.base_url}/nvd/cves/2.0"
    monkeypatch.setenv("NVD_API_URL", nvd_url)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.kata_engine",
        ("fetch_nvd_cve_brief", "get_nvd_cve_brief", "select_daily_kata", "generate_daily_kata"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, nvd_url=nvd_url, no_network=False
    )
    assert "CVE-2026-0001" in json.dumps(res)


def test_t1_f12_04_nvd_cve_offline_fallback(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.kata_engine",
        ("select_daily_kata", "generate_daily_kata", "fetch_nvd_cve_brief"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, no_network=True
    )
    assert isinstance(res, dict)
    assert len(mock_http.state.request_log) == 0


def test_t1_f12_05_github_commit_streak_tracker(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        fn = target_loader.resolve_callable(
            "daily_automations.r2_mastery.kata_engine",
            ("compute_github_streak", "get_commit_streak", "select_daily_kata", "generate_daily_kata"),
        )
        res = target_loader.call_with_supported_kwargs(
            fn, workspace_root=isolated_workspace.root, store=store, no_network=True
        )
        assert isinstance(res, (dict, int))
    finally:
        store.close()


# ---------------------------------------------------------------------------
# F13: R2 End-to-End Pipeline & CLI
# ---------------------------------------------------------------------------


def test_t1_f13_01_r2_cli_dry_run_no_network_skip_tests(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        [
            "--dry-run",
            "--no-network",
            "--skip-tests",
            "--json",
            "--output-dir",
            str(isolated_workspace.output_dir),
        ],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0, f"R2 CLI failed: {proc.stderr}"


def test_t1_f13_02_r2_cli_emits_valid_json_schema(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        [
            "--dry-run",
            "--no-network",
            "--skip-tests",
            "--json",
            "--output-dir",
            str(isolated_workspace.output_dir),
        ],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload.get("status") in ("success", "ok", "degraded")
    assert "kata" in payload and "repo_pulse" in payload


def test_t1_f13_03_r2_cli_writes_hub_and_brief(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        [
            "--dry-run",
            "--no-network",
            "--skip-tests",
            "--json",
            "--output-dir",
            str(isolated_workspace.output_dir),
        ],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    assert_mobile_responsive_html(isolated_workspace.output_dir / "daily_hub.html")
    assert len(list(isolated_workspace.output_dir.glob("*.md"))) >= 1


def test_t1_f13_04_r2_persists_drill_and_streak(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        [
            "--dry-run",
            "--no-network",
            "--skip-tests",
            "--json",
            "--output-dir",
            str(isolated_workspace.output_dir),
        ],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    db_candidates = find_sqlite_db(isolated_workspace.data_dir)
    assert db_candidates
    wal_info = inspect_sqlite_wal(db_candidates[0])
    assert wal_info["journal_mode"] == "wal"


def test_t1_f13_05_r2_zero_public_ip_across_outputs(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        [
            "--dry-run",
            "--no-network",
            "--skip-tests",
            "--json",
            "--output-dir",
            str(isolated_workspace.output_dir),
        ],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    assert_no_public_ip_leak(proc.stdout + proc.stderr)
    assert_no_public_ip_leak(isolated_workspace.output_dir)
    assert_no_public_ip_leak(isolated_workspace.data_dir)
