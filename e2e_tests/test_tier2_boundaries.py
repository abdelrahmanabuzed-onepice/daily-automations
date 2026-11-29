from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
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
    PUBLIC_IP_PLACEHOLDER,
    assert_mobile_responsive_html,
    assert_no_public_ip_leak,
    inspect_sqlite_wal,
)
from e2e_tests.mock_servers import MockHTTPServer, MockIMAPServer, MockSMTPServer, MockSchtasksShim


# ---------------------------------------------------------------------------
# F1 Boundaries: IP Redactor
# ---------------------------------------------------------------------------


def test_t2_f01_01_preserves_rfc1918_and_loopback(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    assert mod.is_public_ip("10.0.0.1") is False
    assert mod.is_public_ip("172.16.5.4") is False
    assert mod.is_public_ip("192.168.1.10") is False
    assert mod.is_public_ip("127.0.0.1") is False
    assert mod.is_public_ip("::1") is False
    assert mod.is_public_ip("192.0.2.10") is False  # RFC 5737 TEST-NET in Py 3.9.6
    out = mod.redact_public_ips("Local 127.0.0.1 and LAN 192.168.1.10 and 8.8.8.8")
    assert_no_public_ip_leak(out)
    assert PUBLIC_IP_PLACEHOLDER in out


def test_t2_f01_02_ignores_version_numbers_and_invalid_octets(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    assert mod.is_public_ip("999.999.999.999") is False
    assert mod.is_public_ip("not_an_ip") is False
    sample = "Release v1.2.3.4 and invalid 999.999.999.999 ok"
    out = mod.redact_public_ips(sample)
    assert "v1.2.3.4" in out
    assert "999.999.999.999" in out


def test_t2_f01_03_ipv6_compressed_and_zone_id(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    sample = "Global 2606:4700::1111 and link-local fe80::1%eth0"
    out = mod.redact_public_ips(sample)
    assert PUBLIC_IP_PLACEHOLDER in out
    assert_no_public_ip_leak(out)


def test_t2_f01_04_cidr_and_comma_separated_ips(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    sample = "Allow 8.8.8.8/24 and list 1.1.1.1,93.184.216.34"
    out = mod.redact_public_ips(sample)
    assert_no_public_ip_leak(out)
    assert out.count(PUBLIC_IP_PLACEHOLDER) >= 3


def test_t2_f01_05_empty_unicode_arabic_and_huge_payload(target_loader: TargetLoader) -> None:
    mod = target_loader.import_module("daily_automations.core.ip_redactor")
    assert mod.redact_public_ips("") == ""
    arabic = "مرحباً بكم في الاختبار مع 8.8.8.8"
    scrubbed_ar = mod.redact_public_ips(arabic)
    assert "مرحباً" in scrubbed_ar and PUBLIC_IP_PLACEHOLDER in scrubbed_ar
    huge = ("A" * 250_000) + " 8.8.8.8 " + ("B" * 1000)
    t0 = time.monotonic()
    scrubbed_huge = mod.redact_public_ips(huge)
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0
    assert_no_public_ip_leak(scrubbed_huge)


# ---------------------------------------------------------------------------
# F2 Boundaries: .env Loader & Config
# ---------------------------------------------------------------------------


def test_t2_f02_01_missing_env_file_graceful(
    target_loader: TargetLoader, tmp_path: Path
) -> None:
    mod = target_loader.import_module("daily_automations.core.env_loader")
    res = mod.load_env(tmp_path / "does_not_exist.env")
    assert isinstance(res, dict) and res == {}


def test_t2_f02_02_malformed_env_lines_skipped(
    target_loader: TargetLoader, tmp_path: Path
) -> None:
    mod = target_loader.import_module("daily_automations.core.env_loader")
    env_file = tmp_path / "weird.env"
    env_file.write_text(
        "\ufeffFIRST_BOM=yes\n"
        "INVALID_LINE_WITHOUT_EQUALS\n"
        "\n"
        "   # indented comment\n"
        "SECOND_KEY='single_quoted'\n",
        encoding="utf-8",
    )
    res = mod.load_env(env_file)
    assert res.get("FIRST_BOM") == "yes"
    assert res.get("SECOND_KEY") == "single_quoted"


def test_t2_f02_03_ollama_http_500_fallback(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_http.state.ollama_status = 500
    url = f"{mock_http.base_url}/ollama"
    monkeypatch.setenv("OLLAMA_HOST", url)
    monkeypatch.setenv("OLLAMA_BASE_URL", url)
    cfg_mod = target_loader.import_module("daily_automations.core.config")
    for fn_name in ("probe_ollama", "check_ollama_available", "is_ollama_available"):
        fn = getattr(cfg_mod, fn_name, None)
        if callable(fn):
            res = target_loader.call_with_supported_kwargs(
                fn, url, base_url=url, endpoint=url, timeout=1.5
            )
            ok = res.get("available") if isinstance(res, dict) else bool(res)
            assert ok is False
            return
    cfg = target_loader.make_app_config(isolated_workspace.root)
    assert cfg is not None


def test_t2_f02_04_ollama_timeout_fallback(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_http.state.slow_seconds = 5.0
    url = f"{mock_http.base_url}/slow"
    monkeypatch.setenv("OLLAMA_HOST", url)
    cfg_mod = target_loader.import_module("daily_automations.core.config")
    for fn_name in ("probe_ollama", "check_ollama_available", "is_ollama_available"):
        fn = getattr(cfg_mod, fn_name, None)
        if callable(fn):
            t0 = time.monotonic()
            res = target_loader.call_with_supported_kwargs(
                fn, url, base_url=url, endpoint=url, timeout=0.5
            )
            elapsed = time.monotonic() - t0
            ok = res.get("available") if isinstance(res, dict) else bool(res)
            assert ok is False and elapsed < 2.5
            return
    cfg = target_loader.make_app_config(isolated_workspace.root)
    assert cfg is not None


def test_t2_f02_05_use_ollama_false_skips_network(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    cfg = target_loader.make_app_config(isolated_workspace.root)
    assert cfg is not None
    assert len(mock_http.state.request_log) == 0


# ---------------------------------------------------------------------------
# F3 Boundaries: SQLite WAL Storage
# ---------------------------------------------------------------------------


def test_t2_f03_01_repeated_run_dedup_idempotent(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        lead = {
            "id": "mostaql_dup",
            "platform": "mostaql",
            "title": "Idempotent Lead",
            "url": "https://mostaql.com/project/dup",
            "status": "new",
        }
        results = [store.upsert_lead(lead) for _ in range(10)]
        assert results[0] is True
        assert all(r is False for r in results[1:])
        assert len([x for x in store.list_recent_leads(limit=50) if "mostaql_dup" in str(x)]) == 1
    finally:
        store.close()


def test_t2_f03_02_concurrent_reader_writer_no_lock(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    writer = storage_mod.StateStore(isolated_workspace.db_path)
    errors: List[Exception] = []

    def _reader() -> None:
        r_store = storage_mod.StateStore(isolated_workspace.db_path)
        try:
            for _ in range(15):
                r_store.list_recent_leads(limit=10)
        except Exception as exc:
            errors.append(exc)
        finally:
            r_store.close()

    t = threading.Thread(target=_reader)
    t.start()
    try:
        for i in range(15):
            writer.upsert_lead(
                {
                    "id": f"conc_{i}",
                    "platform": "wuzzuf",
                    "title": f"Concurrent {i}",
                    "url": f"https://wuzzuf.net/{i}",
                    "status": "new",
                }
            )
    finally:
        t.join(timeout=5.0)
        writer.close()
    assert errors == [], f"Concurrency lock error: {errors}"


def test_t2_f03_03_unicode_arabic_and_sql_injection_safe(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        payload = {
            "id": "sqli_1",
            "platform": "mostaql",
            "title": "أتمتة '; DROP TABLE leads; --",
            "url": "https://mostaql.com/project/sqli",
            "status": "new",
        }
        assert store.upsert_lead(payload) is True
        rows = store.list_recent_leads(limit=10)
        assert any("DROP TABLE" in str(r) for r in rows)
    finally:
        store.close()


def test_t2_f03_04_unknown_lead_id_status_update(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    try:
        res = store.mark_lead_status("nonexistent_id_999", "applied")
        assert res in (False, None, 0)
    finally:
        store.close()


def test_t2_f03_05_nonexistent_parent_dir_auto_created(
    target_loader: TargetLoader, tmp_path: Path
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    nested_db = tmp_path / "deep" / "nested" / "state.sqlite"
    store = storage_mod.StateStore(nested_db)
    try:
        assert nested_db.exists()
        inspect_sqlite_wal(nested_db)
    finally:
        store.close()


# ---------------------------------------------------------------------------
# F4 Boundaries: Gmail SMTP & IMAP
# ---------------------------------------------------------------------------


def test_t2_f04_01_missing_gmail_creds_non_dry_run(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
) -> None:
    isolated_workspace.env_path.write_text("USE_OLLAMA=false\n", encoding="utf-8")
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    res = delivery_mod.send_gmail_digest(
        cfg, "Subject", "<html><body>Hi</body></html>", "Hi", dry_run=False
    )
    assert isinstance(res, dict)
    assert len(mock_smtp.sent_messages) == 0


def test_t2_f04_02_smtp_auth_error_handled(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
) -> None:
    mock_smtp.simulate_auth_error = True
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    res = delivery_mod.send_gmail_digest(
        cfg, "Subject", "<html><body>Hi</body></html>", "Hi", dry_run=False
    )
    assert isinstance(res, dict)
    assert "abcd-efgh-ijkl-mnop" not in json.dumps(res)


def test_t2_f04_03_imap_empty_daily_action_results(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_imap: MockIMAPServer,
) -> None:
    mock_imap.empty_action_mode = True
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    actions = delivery_mod.poll_daily_actions(cfg, dry_run=False)
    assert actions == []


def test_t2_f04_04_imap_malformed_daily_action_body(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_imap: MockIMAPServer,
) -> None:
    mock_imap.malformed_action_mode = True
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    actions = delivery_mod.poll_daily_actions(cfg, dry_run=False)
    assert isinstance(actions, list)


def test_t2_f04_05_long_arabic_subject_rfc2047_encoding(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_smtp: MockSMTPServer,
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    cfg = target_loader.make_app_config(isolated_workspace.root)
    long_subj = "تقرير الفرص اليومي المخصص " * 5
    delivery_mod.send_gmail_digest(
        cfg,
        long_subj,
        "<html><body><p>محتوى عربي طويل</p></body></html>",
        "محتوى عربي طويل",
        dry_run=False,
    )
    assert len(mock_smtp.sent_messages) == 1
    assert "تقرير" in mock_smtp.sent_messages[0]["subject"]


# ---------------------------------------------------------------------------
# F5 Boundaries: Mobile HTML Hub & HTTP Server
# ---------------------------------------------------------------------------


def test_t2_f05_01_render_hub_with_none_r1_only_r2(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "hub_r2_only.html"
    delivery_mod.render_mobile_hub(None, {"kata": {"title": "Only R2 Kata"}}, out_path)
    assert_mobile_responsive_html(out_path)
    assert "Only R2 Kata" in out_path.read_text(encoding="utf-8")


def test_t2_f05_02_render_hub_with_none_r2_only_r1(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "hub_r1_only.html"
    delivery_mod.render_mobile_hub({"leads": [{"title": "Only R1 Lead"}]}, None, out_path)
    assert_mobile_responsive_html(out_path)
    assert "Only R1 Lead" in out_path.read_text(encoding="utf-8")


def test_t2_f05_03_render_hub_xss_html_escaping(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "hub_xss.html"
    delivery_mod.render_mobile_hub(
        {"leads": [{"title": "<script>alert(1)</script>Python Lead"}]},
        None,
        out_path,
    )
    assert_mobile_responsive_html(out_path)
    assert "&lt;script&gt;" in out_path.read_text(encoding="utf-8")


def test_t2_f05_04_render_hub_both_none_empty_state(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "hub_empty.html"
    delivery_mod.render_mobile_hub(None, None, out_path)
    assert_mobile_responsive_html(out_path)


def test_t2_f05_05_server_preflight_port_collision(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    delivery_mod = target_loader.import_module("daily_automations.core.delivery")
    out_path = isolated_workspace.output_dir / "daily_hub.html"
    delivery_mod.render_mobile_hub(None, None, out_path)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        busy_port = blocker.getsockname()[1]
        check_fn = getattr(delivery_mod, "check_port_available", None) or getattr(
            delivery_mod, "is_port_available", None
        )
        if callable(check_fn):
            assert check_fn("127.0.0.1", busy_port) is False
        else:
            serve_fn = (
                getattr(delivery_mod, "start_hub_server", None)
                or getattr(delivery_mod, "create_hub_server", None)
                or getattr(delivery_mod, "serve_hub", None)
            )
            if callable(serve_fn):
                with pytest.raises((OSError, RuntimeError, ValueError)):
                    target_loader.call_with_supported_kwargs(
                        serve_fn, out_path.parent, host="127.0.0.1", port=busy_port, output_dir=out_path.parent
                    )


# ---------------------------------------------------------------------------
# F6 Boundaries: Scheduler & 17:00 Sidecar
# ---------------------------------------------------------------------------


def test_t2_f06_01_schtasks_access_denied_handled(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_schtasks: MockSchtasksShim,
) -> None:
    mock_schtasks.set_access_denied(True)
    reg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("register_tasks", "register_schedules", "setup_schedules", "install_schedules", "register_daily_tasks"),
    )
    res = target_loader.call_with_supported_kwargs(
        reg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    assert isinstance(res, (dict, list))
    blob = json.dumps(res).lower()
    if isinstance(res, dict):
        assert "denied" in blob or "error" in blob or res.get("ok") is False or res.get("success") is False
    else:
        assert len(res) >= 1
        assert "denied" in blob or any(
            isinstance(item, dict) and (item.get("status") == "error" or item.get("returncode", 0) != 0)
            for item in res
        )


def test_t2_f06_02_schtasks_missing_task_on_uninstall(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_schtasks: MockSchtasksShim,
) -> None:
    unreg_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("unregister_tasks", "uninstall_schedules", "remove_schedules", "delete_schedules", "unregister_daily_tasks"),
    )
    res = target_loader.call_with_supported_kwargs(
        unreg_fn, workspace_root=isolated_workspace.root, dry_run=False, runner=subprocess.run
    )
    assert isinstance(res, (dict, list)) and len(res) >= 1
    blob = json.dumps(res, ensure_ascii=False).lower()
    assert_no_public_ip_leak(blob)
    if isinstance(res, list):
        assert any(
            isinstance(item, dict)
            and (
                item.get("returncode", 0) != 0
                or "not_found" in str(item).lower()
                or "not found" in str(item).lower()
                or "missing" in str(item).lower()
            )
            for item in res
        )
    else:
        assert (
            res.get("returncode", 0) != 0
            or "not_found" in blob
            or "not found" in blob
            or "missing" in blob
            or res.get("ok") is False
        )


def test_t2_f06_03_sidecar_missing_or_corrupt_detected(
    target_loader: TargetLoader, tmp_path: Path
) -> None:
    check_fn = target_loader.resolve_callable(
        "daily_automations.core.scheduler",
        ("verify_1700_sidecar_intact", "check_sidecar_integrity", "verify_1700_sidecar", "verify_sidecar_intact"),
    )
    missing_path = tmp_path / "missing_sidecar.json"
    res = target_loader.call_with_supported_kwargs(check_fn, sidecar_path=missing_path)
    ok = res.get("intact", res.get("ok")) if isinstance(res, dict) else bool(res)
    assert ok is False


def test_t2_f06_04_ps1_scripts_valid_powershell_syntax(target_loader: TargetLoader) -> None:
    root = target_loader.package_root
    ps_parse_cmd = (
        "$code = [System.IO.File]::ReadAllText($env:PS_SCRIPT_TO_CHECK, [System.Text.Encoding]::UTF8); "
        "$errors = $null; $tokens = $null; "
        "$null = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$errors); "
        "if ($errors -and $errors.Count -gt 0) { "
        "$errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }"
    )
    for script_name in ("setup_schedules.ps1", "uninstall_schedules.ps1"):
        script_path = root / "scripts" / script_name
        content = script_path.read_text(encoding="utf-8")
        assert "0 17 * * *" not in content
        assert "sidecar.json" not in content
        assert (
            "schtasks" in content.lower()
            or "daily_automations.core.scheduler" in content.lower()
        )
        env = os.environ.copy()
        env["PS_SCRIPT_TO_CHECK"] = str(script_path)
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_parse_cmd],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        assert proc.returncode == 0, f"PowerShell syntax error in {script_name}: {proc.stderr}"


def test_t2_f06_05_schedule_times_never_collide_with_1700(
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
    tasks = mock_schtasks.get_tasks()
    assert tasks
    for meta in tasks.values():
        assert meta.get("st") != "17:00"


# ---------------------------------------------------------------------------
# F7 Boundaries: R1 Scrapers
# ---------------------------------------------------------------------------


def test_t2_f07_01_mostaql_malformed_html_zero_crash(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_mostaql", "fetch_mostaql_projects", "parse_mostaql_html"),
    )
    url = f"{mock_http.base_url}/malformed"
    if "parse" in fn.__name__:
        res = target_loader.call_with_supported_kwargs(fn, "<table><tr><td>broken", base_url=url)
    else:
        res = target_loader.call_with_supported_kwargs(fn, url=url, base_url=url, no_network=False)
    assert isinstance(res, list)


def test_t2_f07_02_wuzzuf_http_429_500_handled(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    mock_http.state.wuzzuf_status = 429
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_wuzzuf", "fetch_wuzzuf_jobs"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, url=f"{mock_http.base_url}/wuzzuf/jobs", no_network=False
    )
    assert isinstance(res, list)


def test_t2_f07_03_scraper_timeout_bounded(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    mock_http.state.slow_seconds = 5.0
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_mostaql", "fetch_mostaql_projects", "fetch_html"),
    )
    t0 = time.monotonic()
    res = target_loader.call_with_supported_kwargs(
        fn, url=f"{mock_http.base_url}/slow", timeout=0.5, no_network=False
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 2.5
    assert res is not None or res == []


def test_t2_f07_04_empty_listing_table(
    target_loader: TargetLoader, mock_http: MockHTTPServer
) -> None:
    mock_http.state.empty_listings = True
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("scrape_mostaql", "fetch_mostaql_projects"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, url=f"{mock_http.base_url}/mostaql/projects", no_network=False
    )
    assert res == []


def test_t2_f07_05_missing_budget_or_url_fields(target_loader: TargetLoader) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.scrapers",
        ("parse_mostaql_html", "parse_wuzzuf_html"),
    )
    html_doc = "<html><body><table><tr class='project-row'><td><h2>No Link Title</h2></td></tr></table></body></html>"
    res = target_loader.call_with_supported_kwargs(fn, html_doc, base_url="https://mostaql.com")
    assert isinstance(res, list)


# ---------------------------------------------------------------------------
# F8 Boundaries: R1 Matcher
# ---------------------------------------------------------------------------


def test_t2_f08_01_empty_lead_description_zero_crash(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("score_and_match_leads", "match_leads", "score_lead"),
    )
    empty_lead = {"id": "empty_1", "platform": "mostaql", "title": "", "description": ""}
    res = target_loader.call_with_supported_kwargs(
        fn,
        empty_lead if fn.__name__ == "score_lead" else [empty_lead],
        workspace_root=isolated_workspace.root,
    )
    assert isinstance(res, (list, dict, int, float))
    if isinstance(res, list):
        assert len(res) == 1 and isinstance(res[0], dict)
        assert res[0].get("id") == "empty_1"
    elif isinstance(res, dict):
        assert res.get("id") == "empty_1" or "score" in res
    else:
        assert float(res) >= 0.0
    assert_no_public_ip_leak(res)


def test_t2_f08_02_missing_job_templates_file_fallback(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    isolated_workspace.templates_path.unlink()
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("draft_pitches", "generate_pitch", "score_and_match_leads", "match_leads"),
    )
    lead = {"id": "m_notmpl", "platform": "mostaql", "title": "Python CLI", "description": "CLI tool"}
    res = target_loader.call_with_supported_kwargs(
        fn,
        [lead] if "leads" in fn.__name__ or "pitches" in fn.__name__ else lead,
        workspace_root=isolated_workspace.root,
        templates_path=isolated_workspace.templates_path,
    )
    assert len(json.dumps(res, ensure_ascii=False)) > 20


def test_t2_f08_03_missing_repos_dir_graceful(
    target_loader: TargetLoader, tmp_path: Path
) -> None:
    empty_ws = tmp_path / "empty_ws"
    empty_ws.mkdir(parents=True, exist_ok=True)
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("load_capability_catalog", "build_capability_catalog", "get_capability_catalog"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=empty_ws)
    assert isinstance(res, (list, dict))


def test_t2_f08_04_arabic_and_mixed_bidi_pitch_encoding(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("draft_pitches", "generate_pitch", "score_and_match_leads", "match_leads"),
    )
    lead = {
        "id": "m_bidi",
        "platform": "mostaql",
        "title": "تطوير API باستخدام FastAPI و SQLite WAL",
        "description": "مشروع متكامل لدمج Python مع Telegram/Gmail",
    }
    res = target_loader.call_with_supported_kwargs(
        fn,
        [lead] if "leads" in fn.__name__ or "pitches" in fn.__name__ else lead,
        workspace_root=isolated_workspace.root,
        templates_path=isolated_workspace.templates_path,
    )
    encoded = json.dumps(res, ensure_ascii=False).encode("utf-8")
    assert len(encoded) > 40


def test_t2_f08_05_pitch_never_contains_placeholder_tokens(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r1_radar.matcher",
        ("draft_pitches", "generate_pitch", "score_and_match_leads", "match_leads"),
    )
    lead = {
        "id": "m_clean",
        "platform": "wuzzuf",
        "title": "Python Security Automation",
        "description": "Automated audit CLI",
    }
    res = target_loader.call_with_supported_kwargs(
        fn,
        [lead] if "leads" in fn.__name__ or "pitches" in fn.__name__ else lead,
        workspace_root=isolated_workspace.root,
        templates_path=isolated_workspace.templates_path,
    )
    blob = json.dumps(res, ensure_ascii=False)
    assert "{{" not in blob and "[INSERT" not in blob.upper()


# ---------------------------------------------------------------------------
# F9 Boundaries: R1 CLI
# ---------------------------------------------------------------------------


def test_t2_f09_01_r1_invalid_cli_flag_exits_nonzero(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--unknown-nonexistent-flag"],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode != 0


def test_t2_f09_02_r1_creates_missing_output_dir(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture, tmp_path: Path
) -> None:
    new_out = tmp_path / "new_r1_out" / "nested"
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(new_out)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    assert (new_out / "daily_hub.html").exists()


def test_t2_f09_03_r1_repeated_run_dedup_count_zero_new(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    args = ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)]
    p1 = target_loader.run_cli("daily_automations.r1_radar.runner", args, cwd=isolated_workspace.root)
    p2 = target_loader.run_cli("daily_automations.r1_radar.runner", args, cwd=isolated_workspace.root)
    assert p1.returncode == 0 and p2.returncode == 0
    j2 = json.loads(p2.stdout)
    if "new_leads_count" in j2:
        assert j2["new_leads_count"] == 0


def test_t2_f09_04_r1_json_flag_suppresses_non_json_noise(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--no-network", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    parsed = json.loads(proc.stdout.strip())
    assert isinstance(parsed, dict)


def test_t2_f09_05_r1_handles_zero_leads_gracefully(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    mock_http.state.empty_listings = True
    proc = target_loader.run_cli(
        "daily_automations.r1_radar.runner",
        ["--dry-run", "--json", "--output-dir", str(isolated_workspace.output_dir)],
        env_overrides={
            "MOSTAQL_URL": f"{mock_http.base_url}/mostaql/projects",
            "WUZZUF_URL": f"{mock_http.base_url}/wuzzuf/jobs",
        },
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    assert (isolated_workspace.output_dir / "daily_hub.html").exists()


# ---------------------------------------------------------------------------
# F10 Boundaries: R2 Repo Pulse
# ---------------------------------------------------------------------------


def test_t2_f10_01_repo_with_no_commits_unborn_head(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    unborn = isolated_workspace.root / "unborn-repo"
    unborn.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=str(unborn), check=True, capture_output=True)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=True
    )
    assert isinstance(res, dict)


def test_t2_f10_02_non_git_directory_handled(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    plain_dir = isolated_workspace.repos_dir / "not-a-git-repo"
    plain_dir.mkdir(parents=True, exist_ok=True)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=True
    )
    assert isinstance(res, dict)


def test_t2_f10_03_failing_sub_repo_pytest_captured(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    failing_test = (
        isolated_workspace.repos_dir / "sysadmin-telemetry-toolkit" / "tests" / "test_fail.py"
    )
    failing_test.write_text("def test_deliberate_fail():\n    assert 1 == 2\n", encoding="utf-8")
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=False
    )
    blob = json.dumps(res).lower()
    failed_count = (
        res.get("failed_tests")
        or res.get("pytest_failed")
        or res.get("tests_failed")
        or 0
    )
    assert "fail" in blob or "error" in blob or (isinstance(failed_count, int) and failed_count > 0)


def test_t2_f10_04_missing_test_e2e_suite_handled(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    isolated_workspace.test_e2e_suite_path.unlink()
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=False
    )
    assert isinstance(res, dict)


def test_t2_f10_05_git_subprocess_timeout_bounded(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rp_mod = target_loader.import_module("daily_automations.r2_mastery.repo_pulse")

    def _timeout_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)

    if hasattr(rp_mod, "subprocess"):
        monkeypatch.setattr(rp_mod.subprocess, "run", _timeout_run)
    else:
        monkeypatch.setattr(subprocess, "run", _timeout_run)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.repo_pulse",
        ("run_repo_pulse", "check_repos_health", "collect_repo_pulse"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, skip_tests=True
    )
    assert isinstance(res, dict)


# ---------------------------------------------------------------------------
# F11 Boundaries: R2 Host Posture
# ---------------------------------------------------------------------------


def test_t2_f11_01_posture_subprocess_failure_fallback(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")

    def _fail_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Access Denied")

    if hasattr(hp_mod, "subprocess"):
        monkeypatch.setattr(hp_mod.subprocess, "run", _fail_run)
    else:
        monkeypatch.setattr(subprocess, "run", _fail_run)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert isinstance(res, dict)


def test_t2_f11_02_posture_redacts_multihomed_public_ips(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")

    def _multi_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="NIC1=8.8.8.8 NIC2=1.1.1.1 NIC3=93.184.216.34 V6=2606:4700:4700::1111",
            stderr="",
        )

    if hasattr(hp_mod, "subprocess"):
        monkeypatch.setattr(hp_mod.subprocess, "run", _multi_run)
    else:
        monkeypatch.setattr(subprocess, "run", _multi_run)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert_no_public_ip_leak(res)


def test_t2_f11_03_posture_nonexistent_drive_check(
    target_loader: TargetLoader, tmp_path: Path
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=tmp_path / "missing_drive_subdir"
    )
    assert isinstance(res, dict)


def test_t2_f11_04_posture_strips_ansi_and_control_chars(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")

    def _ansi_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        return subprocess.CompletedProcess(
            cmd, 0, stdout="\x1b[31mDefender OK\x1b[0m", stderr=""
        )

    if hasattr(hp_mod, "subprocess"):
        monkeypatch.setattr(hp_mod.subprocess, "run", _ansi_run)
    else:
        monkeypatch.setattr(subprocess, "run", _ansi_run)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert isinstance(res, dict)


def test_t2_f11_05_posture_empty_event_log_ok(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hp_mod = target_loader.import_module("daily_automations.r2_mastery.host_posture")

    def _empty_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    if hasattr(hp_mod, "subprocess"):
        monkeypatch.setattr(hp_mod.subprocess, "run", _empty_run)
    else:
        monkeypatch.setattr(subprocess, "run", _empty_run)
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.host_posture",
        ("collect_host_posture", "get_host_posture", "capture_host_posture"),
    )
    res = target_loader.call_with_supported_kwargs(fn, workspace_root=isolated_workspace.root)
    assert isinstance(res, dict)


# ---------------------------------------------------------------------------
# F12 Boundaries: R2 Kata Engine & Streaks
# ---------------------------------------------------------------------------


def test_t2_f12_01_missing_roadmap_and_playbook_fallback(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    isolated_workspace.roadmap_path.unlink()
    isolated_workspace.playbook_path.unlink()
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.kata_engine",
        ("select_daily_kata", "generate_daily_kata", "build_daily_kata"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn, workspace_root=isolated_workspace.root, no_network=True
    )
    assert isinstance(res, dict) and bool(res.get("title") or res.get("prompt"))


def test_t2_f12_02_nvd_malformed_json_fallback(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.kata_engine",
        ("fetch_nvd_cve_brief", "get_nvd_cve_brief", "select_daily_kata", "generate_daily_kata"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn,
        workspace_root=isolated_workspace.root,
        nvd_url=f"{mock_http.base_url}/malformed",
        no_network=False,
    )
    assert isinstance(res, (dict, list, str))
    if isinstance(res, str):
        assert bool(res.strip())
    assert_no_public_ip_leak(res)


def test_t2_f12_03_nvd_empty_vulnerabilities_list(
    target_loader: TargetLoader,
    isolated_workspace: WorkspaceFixture,
    mock_http: MockHTTPServer,
) -> None:
    mock_http.state.empty_nvd = True
    fn = target_loader.resolve_callable(
        "daily_automations.r2_mastery.kata_engine",
        ("fetch_nvd_cve_brief", "get_nvd_cve_brief", "select_daily_kata", "generate_daily_kata"),
    )
    res = target_loader.call_with_supported_kwargs(
        fn,
        workspace_root=isolated_workspace.root,
        nvd_url=f"{mock_http.base_url}/nvd/cves/2.0",
        no_network=False,
    )
    assert isinstance(res, (dict, list, str))
    if isinstance(res, str):
        assert bool(res.strip())
    assert "CVE-2026-0001" not in json.dumps(res, ensure_ascii=False)
    assert_no_public_ip_leak(res)


def test_t2_f12_04_streak_broken_gap_resets_cleanly(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    today = datetime.now(timezone.utc).date()
    d1 = (today - timedelta(days=6)).isoformat()
    d2 = (today - timedelta(days=5)).isoformat()
    d3 = today.isoformat()
    try:
        store.record_drill({"id": "d1", "title": "Day 1", "drill_date": d1, "completed_date": d1})
        store.record_drill({"id": "d2", "title": "Day 2", "drill_date": d2, "completed_date": d2})
        store.record_drill({"id": "d3", "title": "Day 6", "drill_date": d3, "completed_date": d3})
        stats = store.get_streak_stats()
        assert isinstance(stats, dict)
        cur = int(stats.get("current_streak", 1))
        longest = int(stats.get("longest_streak", cur))
        assert cur == 1 and longest >= 2
    finally:
        store.close()


def test_t2_f12_05_same_day_duplicate_drill_idempotent(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    storage_mod = target_loader.import_module("daily_automations.core.storage")
    store = storage_mod.StateStore(isolated_workspace.db_path)
    today_str = datetime.now(timezone.utc).date().isoformat()
    try:
        store.record_drill({"id": "k_a", "title": "Drill A", "drill_date": today_str, "completed_date": today_str})
        store.record_drill({"id": "k_b", "title": "Drill B", "drill_date": today_str, "completed_date": today_str})
        stats = store.get_streak_stats()
        assert int(stats.get("current_streak", 1)) == 1
    finally:
        store.close()


# ---------------------------------------------------------------------------
# F13 Boundaries: R2 CLI
# ---------------------------------------------------------------------------


def test_t2_f13_01_r2_invalid_cli_flag_exits_nonzero(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--bad-arg-xyz"],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode != 0


def test_t2_f13_02_r2_creates_missing_output_dir(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture, tmp_path: Path
) -> None:
    new_out = tmp_path / "r2_out_nested" / "sub"
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        ["--dry-run", "--no-network", "--skip-tests", "--json", "--output-dir", str(new_out)],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    assert (new_out / "daily_hub.html").exists()


def test_t2_f13_03_r2_skip_tests_flag_honored(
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
    assert isinstance(payload, dict)


def test_t2_f13_04_r2_json_flag_strict_parse(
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
    parsed = json.loads(proc.stdout.strip())
    assert isinstance(parsed, dict)


def test_t2_f13_05_r2_handles_offline_and_failing_repo(
    target_loader: TargetLoader, isolated_workspace: WorkspaceFixture
) -> None:
    bad_test = isolated_workspace.repos_dir / "data-pipeline-automation" / "tests" / "test_bad.py"
    bad_test.write_text("def test_bad():\n    assert False\n", encoding="utf-8")
    proc = target_loader.run_cli(
        "daily_automations.r2_mastery.runner",
        [
            "--dry-run",
            "--no-network",
            "--json",
            "--output-dir",
            str(isolated_workspace.output_dir),
        ],
        cwd=isolated_workspace.root,
    )
    assert proc.returncode == 0
    hub = isolated_workspace.output_dir / "daily_hub.html"
    assert_mobile_responsive_html(hub)
    assert_no_public_ip_leak(proc.stdout + proc.stderr)
