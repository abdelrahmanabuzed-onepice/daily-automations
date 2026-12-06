"""Comprehensive unit tests for daily_automations.core modules."""

from __future__ import annotations

import email
import io
import ipaddress
import json
import logging
import socket
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from unittest.mock import MagicMock, patch

import pytest

from daily_automations.core.config import AppConfig, probe_ollama
from daily_automations.core.delivery import (
    _build_mailto_href,
    _preflight_tcp_probe,
    create_hub_server,
    main as delivery_main,
    poll_daily_actions,
    render_mobile_hub,
    send_gmail_digest,
    serve_hub,
)
from daily_automations.core.env_loader import (
    _discover_env_path,
    _parse_env_value,
    load_env,
    mask_env_summary,
)
from daily_automations.core.ip_redactor import (
    CREDENTIAL_TOKEN,
    REDACTION_TOKEN,
    RedactingLogFilter,
    is_public_ip,
    redact_data,
    redact_public_ips,
)
from daily_automations.core.scheduler import (
    build_create_command,
    build_delete_command,
    build_query_command,
    get_default_tasks,
    query_task_status,
    register_tasks,
    unregister_tasks,
    verify_1700_sidecar_intact,
)
from daily_automations.core.storage import StateStore


# ---------------------------------------------------------------------------
# 1. ip_redactor tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ip_str",
    [
        "8.8.8.8",
        " 1.1.1.1\n",
        "9.9.9.9",
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888%eth0",
        "::ffff:8.8.8.8",
        "::ffff:8.8.8.8%eth0",
    ],
)
def test_is_public_ip_true_cases(ip_str: str) -> None:
    assert is_public_ip(ip_str) is True


@pytest.mark.parametrize(
    "ip_str",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fe80::1%eth0",
        "fc00::1",
        "fd12:3456:789a::1",
        "::ffff:127.0.0.1",
        "::ffff:192.168.1.1",
        "",
        "   ",
        "not-an-ip",
        "999.999.999.999",
        "3.9.6",
        "v1.2.3.4",
        "8.8.8.8:443",
        None,
    ],
)
def test_is_public_ip_false_cases(ip_str) -> None:
    assert is_public_ip(ip_str) is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("8.8.8.8", REDACTION_TOKEN),
        ("1.1.1.1:443", f"{REDACTION_TOKEN}:443"),
        ("8.8.8.8/24", f"{REDACTION_TOKEN}/24"),
        ("IP 8.8.8.8.", f"IP {REDACTION_TOKEN}."),
        ("[2001:4860:4860::8888]:443", f"{REDACTION_TOKEN}:443"),
        ("[2001:4860:4860::8888]", REDACTION_TOKEN),
        ("2001:4860:4860:0000:0000:0000:0000:8888.", f"{REDACTION_TOKEN}."),
        ("2001:4860::", REDACTION_TOKEN),
        ("port:2001:4860:4860::8888", f"port:{REDACTION_TOKEN}"),
        ("::ffff:8.8.8.8", REDACTION_TOKEN),
        ("[::ffff:8.8.8.8]:8443", f"{REDACTION_TOKEN}:8443"),
        ("::ffff:127.0.0.1", "::ffff:127.0.0.1"),
        ("127.0.0.1:8080", "127.0.0.1:8080"),
        ("10.1.2.3", "10.1.2.3"),
        ("172.20.0.5", "172.20.0.5"),
        ("192.168.0.1", "192.168.0.1"),
        ("169.254.10.20", "169.254.10.20"),
        ("[::1]:8080", "[::1]:8080"),
        ("fe80::1%eth0", "fe80::1%eth0"),
        ("Python 3.9.6", "Python 3.9.6"),
        ("v1.2.3.4", "v1.2.3.4"),
        ("V2.0.0.1", "V2.0.0.1"),
        ("OID 1.2.3.4.5", "OID 1.2.3.4.5"),
        ("3.14159", "3.14159"),
        ("2026-11-26T01:50:19Z", "2026-11-26T01:50:19Z"),
        ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"),
        ("mailto:user@example.com", "mailto:user@example.com"),
        (
            "socks5://admin:superpass@8.8.8.8:1080/x",
            f"socks5://{CREDENTIAL_TOKEN}@{REDACTION_TOKEN}:1080/x",
        ),
        (
            "https://u:p@[2001:4860:4860::8888]:8443/y",
            f"https://{CREDENTIAL_TOKEN}@{REDACTION_TOKEN}:8443/y",
        ),
        ("GMAIL_APP_PASS=abcd1234", f"GMAIL_APP_PASS={CREDENTIAL_TOKEN}"),
        ('password="my secret"', f"password={CREDENTIAL_TOKEN}"),
        ("token: xyz999", f"token: {CREDENTIAL_TOKEN}"),
        ("Authorization: Bearer abc.def==", f"Authorization: Bearer {CREDENTIAL_TOKEN}"),
        ("eth0:2001:4860:4860::8888", f"eth0:{REDACTION_TOKEN}"),
        ("ip6:2001:4860:4860::8888", f"ip6:{REDACTION_TOKEN}"),
        ("IPv6:2001:4860:4860::8888", f"IPv6:{REDACTION_TOKEN}"),
        ("via:2001:4860:4860::8888", f"via:{REDACTION_TOKEN}"),
        ("id:2001:4860:4860::8888", f"id:{REDACTION_TOKEN}"),
        (
            "src:2001:4860:4860:0000:0000:0000:0000:8888",
            f"src:{REDACTION_TOKEN}",
        ),
        ("123:2001:4860:4860:1:2:3:4:5", f"123:{REDACTION_TOKEN}"),
        ("user1:2001:4860:4860::8888", f"user1:{REDACTION_TOKEN}"),
        ("2001:4860:4860::8888:tag", f"{REDACTION_TOKEN}:tag"),
        ("fe80:2001:4860:4860::8888", "fe80:2001:4860:4860::8888"),
        ("2001:4860:4860:1:2:3:4:5:443", f"{REDACTION_TOKEN}:443"),
        ("2001:4860:4860:1:2:3:4:5:8080", f"{REDACTION_TOKEN}:8080"),
        ("2001:4860:4860:1:2:3:4:5:80", f"{REDACTION_TOKEN}:80"),
        ("eth0:2001:4860:4860:1:2:3:4:5:443", f"eth0:{REDACTION_TOKEN}:443"),
        ("2606:4700:4700:1:2:3:4:5:8080", f"{REDACTION_TOKEN}:8080"),
        ("2001:2001:4860:1:2:3:4:5:443", f"{REDACTION_TOKEN}:443"),
        ("2001:fe80:4860:1:2:3:4:5:8080", f"{REDACTION_TOKEN}:8080"),
        ("2001:fc00:1:2:3:4:5:6:8080", f"{REDACTION_TOKEN}:8080"),
        ("fe80:1:2:3:4:5:6:7:8080", "fe80:1:2:3:4:5:6:7:8080"),
        ("fc00:1:2:3:4:5:6:7:8080", "fc00:1:2:3:4:5:6:7:8080"),
        ("2001:4860:4860:1:2:3:4:5:0", f"{REDACTION_TOKEN}:0"),
        ("eth0:2001:4860:4860:1:2:3:4:5:0", f"eth0:{REDACTION_TOKEN}:0"),
        ("2001:2001:4860:1:2:3:4:5:0", f"{REDACTION_TOKEN}:0"),
        ("fe80:1:2:3:4:5:6:7:0", "fe80:1:2:3:4:5:6:7:0"),
        ("fc00:1:2:3:4:5:6:7:0", "fc00:1:2:3:4:5:6:7:0"),
        ("2001:4860:4860:1:2:3:4:5_foo:443", f"{REDACTION_TOKEN}_foo:443"),
        ("2001:4860:4860:1:2:3:4:5:foo:443", f"{REDACTION_TOKEN}:foo:443"),
        ("2001:4860:4860:1:2:3:4:5_foo:0", f"{REDACTION_TOKEN}_foo:0"),
        ("eth0:2001:4860:4860:1:2:3:4:5_foo:443", f"eth0:{REDACTION_TOKEN}_foo:443"),
        ("2001:4860:4860::8888_foo:443", f"{REDACTION_TOKEN}_foo:443"),
        ("2001:4860:4860::8888_foo", f"{REDACTION_TOKEN}_foo"),
        ("2001:4860:4860:1:2:3:4:5_foo:bar:443", f"{REDACTION_TOKEN}_foo:bar:443"),
        ("fe80:1:2:3:4:5:6:7_foo:443", "fe80:1:2:3:4:5:6:7_foo:443"),
        ("fe80:2001:4860:4860::8888_foo:443", "fe80:2001:4860:4860::8888_foo:443"),
        ("2001:4860:4860::8888%eth_0", REDACTION_TOKEN),
        ("fe80::1%eth_0", "fe80::1%eth_0"),
        ("ip_2001:4860:4860::8888", f"ip_{REDACTION_TOKEN}"),
        ("user_1:2001:4860:4860::8888", f"user_1:{REDACTION_TOKEN}"),
        ("host_1:2001:4860:4860::8888", f"host_1:{REDACTION_TOKEN}"),
        ("ip_fe80::1", "ip_fe80::1"),
        (
            "https://user:pass@8.8.8.8:8443/path?token=abc&page=2",
            f"https://{CREDENTIAL_TOKEN}@{REDACTION_TOKEN}:8443/path?token={CREDENTIAL_TOKEN}&page=2",
        ),
        (
            "http://admin:s3cr3t@1.1.1.1/api?api_key=k123&Bearer=ok",
            f"http://{CREDENTIAL_TOKEN}@{REDACTION_TOKEN}/api?api_key={CREDENTIAL_TOKEN}&Bearer=ok",
        ),
        (
            "https://user:p@ss@8.8.8.8/x",
            f"https://{CREDENTIAL_TOKEN}@{REDACTION_TOKEN}/x",
        ),
        (
            '<a href="https://user:pass@8.8.8.8">admin@example.com</a>',
            f'<a href="https://{CREDENTIAL_TOKEN}@{REDACTION_TOKEN}">admin@example.com</a>',
        ),
        ('password="sec\\"ret"', f"password={CREDENTIAL_TOKEN}"),
        ('password="abc\\\\" keep', f"password={CREDENTIAL_TOKEN} keep"),
        ("2001:4860:4860::8888: failed", f"{REDACTION_TOKEN}: failed"),
        ("2001:4860:4860:1:2:3:4:5: failed", f"{REDACTION_TOKEN}: failed"),
        ("2001:4860:4860:1:2:3:4:5:", f"{REDACTION_TOKEN}:"),
        ("2001:4860:4860:1:2:3:4:5:foo:", f"{REDACTION_TOKEN}:foo:"),
        ("2001:4860:4860:1:2:3:4::", REDACTION_TOKEN),
        ("2001:4860:4860:1:2:3:4::: failed", f"{REDACTION_TOKEN}: failed"),
        ("2001:4860:4860:1:2:3:4:5:80:443", f"{REDACTION_TOKEN}:80:443"),
        ("2001:4860:4860:1:2:3:4:5:443:80", f"{REDACTION_TOKEN}:443:80"),
        ("2001:4860:4860:1:2:3:4:5:0:443", f"{REDACTION_TOKEN}:0:443"),
        ("2001:4860:4860:1:2:3:4:5:8080:443", f"{REDACTION_TOKEN}:8080:443"),
        ("2001:4860:4860:1:2:3:4:5:1234:443", f"{REDACTION_TOKEN}:1234:443"),
        ("2001:4860:4860:1:2:3:4:5_foo:80:443", f"{REDACTION_TOKEN}_foo:80:443"),
        ("2001:4860:4860:1:2:3:4:5:foo:80:443", f"{REDACTION_TOKEN}:foo:80:443"),
        (
            "2001:4860:4860:1:2:3:4:5:fe80:1:2:3:4:5:6:7",
            f"{REDACTION_TOKEN}:fe80:1:2:3:4:5:6:7",
        ),
        (
            "fe80:1:2:3:4:5:6:7:2001:4860:4860:1:2:3:4:5",
            f"fe80:1:2:3:4:5:6:7:{REDACTION_TOKEN}",
        ),
        ("host.2001:4860:4860::8888", f"host.{REDACTION_TOKEN}"),
        ("host.2001:4860:4860:1:2:3:4:5", f"host.{REDACTION_TOKEN}"),
        ("Sentence.2001:4860:4860::8888", f"Sentence.{REDACTION_TOKEN}"),
        (
            "2001:4860:4860::8888.2001:4860:4860::8888",
            f"{REDACTION_TOKEN}.{REDACTION_TOKEN}",
        ),
        ("1.2.3.4:2001:4860:4860::8888", f"{REDACTION_TOKEN}:{REDACTION_TOKEN}"),
        ("v1.2.3.4:2001:4860:4860::8888", f"v1.2.3.4:{REDACTION_TOKEN}"),
        ("2001:db8::1", "2001:db8::1"),
        ("مرحباً بكم في الاختبار مع 8.8.8.8", f"مرحباً بكم في الاختبار مع {REDACTION_TOKEN}"),
        ("مرحبا:2001:4860:4860::8888", f"مرحبا:{REDACTION_TOKEN}"),
        ("192.0.2.10", "192.0.2.10"),
    ],
)
def test_redact_public_ips_cases_and_idempotency(raw: str, expected: str) -> None:
    first = redact_public_ips(raw)
    assert first == expected
    assert redact_public_ips(first) == first


_REDOS_250KB_CASES = [
    ("A250k", "A" * 250_000, None, None),
    ("a1b2_250k", "a1b2" * 62_500, None, None),
    (
        "e2e_huge_with_ip",
        ("A" * 250_000) + " 8.8.8.8 " + ("B" * 1000),
        REDACTION_TOKEN,
        "8.8.8.8",
    ),
    ("http_colon_250k", "http://" + ("a:" * 125_000), None, None),
    ("x_colon_slash_250k", "x://" * 50_000, None, None),
    ("v6_colon_250k", "2001:" * 50_000, None, None),
    ("v6_colon_dot1_250k", ("2001:" * 50_000) + ".1", None, None),
    ("colons_250k", ":" * 250_000, None, None),
    (
        "pw_pct0_250k",
        "password=%" + ("0" * 250_000) + "!",
        CREDENTIAL_TOKEN,
        "000000",
    ),
    (
        "pw_unclosed_quote_250k",
        'password="' + ("1" * 250_000),
        CREDENTIAL_TOKEN,
        "111111",
    ),
    (
        "pw_escaped_250k",
        'password="' + ("\\a" * 125_000),
        CREDENTIAL_TOKEN,
        "\\a",
    ),
    ("bearer_sp_250k", "Bearer" + (" " * 250_000) + CREDENTIAL_TOKEN, CREDENTIAL_TOKEN, None),
    ("bearer_x_250k", "Bearer " + ("x" * 250_000), CREDENTIAL_TOKEN, "xxxxxx"),
    (
        "arabic_250k",
        ("مرحباً بكم في الاختبار " * 11_500) + " 8.8.8.8",
        REDACTION_TOKEN,
        "8.8.8.8",
    ),
    (
        "html_250k",
        ('<div class="card"><p>Lead 12345</p></div>' * 6_000) + " 8.8.8.8",
        REDACTION_TOKEN,
        "8.8.8.8",
    ),
    ("bracket_250k", "[" + ("a1" * 125_000) + "%eth0", None, None),
]


@pytest.mark.parametrize(
    ("name", "payload", "expected_present", "expected_absent"),
    _REDOS_250KB_CASES,
    ids=[case[0] for case in _REDOS_250KB_CASES],
)
def test_redact_public_ips_redos_linear_time_250kb(
    name: str,
    payload: str,
    expected_present: Optional[str],
    expected_absent: Optional[str],
) -> None:
    t0 = time.perf_counter()
    out = redact_public_ips(payload)
    dt = time.perf_counter() - t0
    assert dt < 0.5, f"{name} took {dt:.4f}s (>= 0.5s)"
    if expected_present is not None:
        assert expected_present in out
    if expected_absent is not None:
        assert expected_absent not in out


def test_redact_data_recursive_and_log_filter() -> None:
    nested = {
        "ip": "8.8.8.8",
        "items": ["127.0.0.1", ("2001:4860:4860::8888", 42)],
        "secret": "api_key=my_secret_value",
    }
    scrubbed = redact_data(nested)
    assert scrubbed["ip"] == REDACTION_TOKEN
    assert scrubbed["items"][0] == "127.0.0.1"
    assert scrubbed["items"][1] == (REDACTION_TOKEN, 42)
    assert CREDENTIAL_TOKEN in scrubbed["secret"]

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingLogFilter())
    handler.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))
    test_logger = logging.getLogger("test_redactor_logger")
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False
    test_logger.handlers = [handler]

    test_logger.info("Host %s failed with password=secret_pw", "8.8.8.8")
    test_logger.error(Exception("8.8.8.8"))
    test_logger.error(RuntimeError("eth0:2001:4860:4860::8888"))
    test_logger.error("Arg exc: %s", RuntimeError("8.8.8.8"))
    test_logger.error("Secret: %s", ValueError("token=mysecret"))
    test_logger.error(
        "IP obj: %s count=%d ratio=%.2f",
        ipaddress.ip_address("1.1.1.1"),
        7,
        2.5,
    )

    class _NonStrMsg:
        def __str__(self) -> str:
            return "Msg 8.8.8.8 arg=%s"

    test_logger.error(_NonStrMsg(), RuntimeError("1.1.1.1"))
    output = stream.getvalue()
    assert "8.8.8.8" not in output
    assert "1.1.1.1" not in output
    assert "2001:4860:4860::8888" not in output
    assert "secret_pw" not in output
    assert "mysecret" not in output
    assert "count=7 ratio=2.50" in output
    assert REDACTION_TOKEN in output
    assert CREDENTIAL_TOKEN in output


# ---------------------------------------------------------------------------
# 2. env_loader & config tests
# ---------------------------------------------------------------------------


def test_load_env_parsing_and_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_bytes(
        b"\xef\xbb\xbf# Comment line\r\n"
        b"\r\n"
        b"GMAIL_USER=test.user@example.com\r\n"
        b"export GMAIL_APP_PASS=\"quoted\\\"pass\"\r\n"
        b"SINGLE_QUOTED='hello # not comment'\r\n"
        b'TRAIL_CMT="val # keep" # outer comment\r\n'
        b"SINGLE_TRAIL='val # keep' # outer comment\r\n"
        b'ESC_TRAIL="val \\"#\\" keep" # outer comment\r\n'
        b'EMPTY_TRAIL="" # comment\r\n'
        b"UNQUOTED_WITH_COMMENT=value123 # trailing comment\r\n"
    )
    for k in (
        "GMAIL_USER",
        "GMAIL_APP_PASS",
        "SINGLE_QUOTED",
        "TRAIL_CMT",
        "SINGLE_TRAIL",
        "ESC_TRAIL",
        "EMPTY_TRAIL",
        "UNQUOTED_WITH_COMMENT",
    ):
        monkeypatch.delenv(k, raising=False)

    monkeypatch.setenv("GMAIL_USER", "existing@example.com")
    loaded = load_env(env_file, override=False)
    assert loaded["GMAIL_USER"] == "test.user@example.com"
    assert loaded["GMAIL_APP_PASS"] == 'quoted"pass'
    assert loaded["SINGLE_QUOTED"] == "hello # not comment"
    assert loaded["TRAIL_CMT"] == "val # keep"
    assert loaded["SINGLE_TRAIL"] == "val # keep"
    assert loaded["ESC_TRAIL"] == 'val "#" keep'
    assert loaded["EMPTY_TRAIL"] == ""
    assert loaded["UNQUOTED_WITH_COMMENT"] == "value123"
    assert _parse_env_value('"val # keep" # outer comment') == "val # keep"
    assert _parse_env_value("'val # keep' # outer comment") == "val # keep"
    assert mask_env_summary(["GMAIL_APP_PASS", "MISSING_KEY"]) == {
        "GMAIL_APP_PASS": "set(len=11)",
        "MISSING_KEY": "unset",
    }

    # override=False preserves pre-existing os.environ
    import os

    assert os.environ["GMAIL_USER"] == "existing@example.com"
    load_env(env_file, override=True)
    assert os.environ["GMAIL_USER"] == "test.user@example.com"


def test_load_env_missing_file(tmp_path: Path) -> None:
    assert load_env(tmp_path / "nonexistent.env") == {}


def test_env_loader_parse_value_linear_time_250kb() -> None:
    payload = "a" + (" " * 250_000) + "b"
    t0 = time.perf_counter()
    parsed = _parse_env_value(payload)
    dt = time.perf_counter() - t0
    assert parsed == payload
    assert dt < 0.5, f"_parse_env_value took {dt:.4f}s (>= 0.5s)"


def test_discover_env_path_from_package_root_and_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_env = tmp_path / ".env"
    tmp_env.write_text("GMAIL_USER=test@example.com\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    discovered = _discover_env_path()
    assert discovered == tmp_env
    assert discovered is not None and discovered.is_file()


def test_app_config_from_workspace_default_resolution() -> None:
    cfg = AppConfig.from_workspace(load_dotenv=False)
    assert cfg.package_root.name in ("daily_automations", "daily-automations")
    assert cfg.package_root.parent.name != "daily_automations"
    assert cfg.workspace_root == cfg.package_root.parent
    assert cfg.db_path == cfg.package_root / "data" / "daily_automations.sqlite"
    assert cfg.hub_html_path == cfg.package_root / "output" / "daily_hub.html"
    assert cfg.env_path == cfg.workspace_root / ".env"
    assert not (cfg.package_root / "daily_automations").exists()


def test_app_config_and_ollama_probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for k in ("GMAIL_USER", "GMAIL_APP_PASS", "USE_OLLAMA", "OLLAMA_HOST"):
        monkeypatch.delenv(k, raising=False)

    (tmp_path / ".env").write_text(
        "GMAIL_USER=dev@example.com\nGMAIL_APP_PASS=super_secret_app_pass\nUSE_OLLAMA=true\n",
        encoding="utf-8",
    )
    cfg = AppConfig.from_workspace(tmp_path)
    assert cfg.db_path == tmp_path / "daily_automations" / "data" / "daily_automations.sqlite"
    assert cfg.hub_html_path == tmp_path / "daily_automations" / "output" / "daily_hub.html"
    assert cfg.r1_schedule_time == "09:00"
    assert cfg.r2_schedule_time == "20:30"
    assert cfg.gmail_user == "dev@example.com"
    assert cfg.gmail_app_pass == "super_secret_app_pass"
    assert "super_secret_app_pass" not in repr(cfg)
    assert "***" in repr(cfg)

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("timed out")):
        assert probe_ollama("http://127.0.0.1:11434", timeout=0.1) is False
        assert cfg.is_ollama_available(timeout=0.1) is False

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False
    with patch("urllib.request.urlopen", return_value=mock_resp):
        assert probe_ollama("http://127.0.0.1:11434", timeout=0.1) is True


# ---------------------------------------------------------------------------
# 3. storage.StateStore tests
# ---------------------------------------------------------------------------


def test_state_store_wal_and_context_manager(tmp_path: Path) -> None:
    db_file = tmp_path / "daily_automations.sqlite"
    with StateStore(db_file) as store:
        mode = store._conn.execute("PRAGMA journal_mode;").fetchone()[0]
        timeout_ms = store._conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        assert str(mode).lower() == "wal"
        assert int(timeout_ms) == 5000
    # Idempotent double close
    store.close()


def test_state_store_leads_dedup_status_and_redaction(tmp_path: Path) -> None:
    db_file = tmp_path / "state.sqlite"
    with StateStore(db_file) as store:
        lead = {
            "lead_id": "mostaql_101",
            "platform": "mostaql",
            "title": "Python Scraper from 8.8.8.8",
            "url": "https://mostaql.com/project/101",
            "company_or_client": "Acme",
            "location_or_budget": "$500",
            "summary": "Connect to 2001:4860:4860::8888",
            "skills": ["python", "sqlite"],
            "matched_repos": ["100-python-automation-arsenal"],
            "score": 88.5,
            "pitch_ar": "مرحبا من 1.1.1.1",
            "pitch_en": "Hello, token=secret123",
        }
        assert store.upsert_lead(lead) is True
        first_rows = store.list_recent_leads(limit=10)
        assert REDACTION_TOKEN in first_rows[0]["title"]
        assert store.mark_lead_status("mostaql_101", "applied") is True
        assert store.mark_lead_status("missing_id", "applied") is False

        # Re-scraping duplicate lead returns False and preserves 'applied' status
        lead["title"] = "Updated Python Scraper from 8.8.8.8"
        lead["status"] = "new"
        assert store.upsert_lead(lead) is False

        rows = store.list_recent_leads(limit=10, status="applied", platform="mostaql")
        assert len(rows) == 1
        row = rows[0]
        assert row["status"] == "applied"
        assert row["skills"] == ["python", "sqlite"]
        assert "8.8.8.8" not in row["title"]
        assert REDACTION_TOKEN in row["title"]
        assert REDACTION_TOKEN in row["summary"]
        assert REDACTION_TOKEN in row["pitch_ar"]
        assert CREDENTIAL_TOKEN in row["pitch_en"]


def test_state_store_drills_and_streaks(tmp_path: Path) -> None:
    with StateStore(tmp_path / "drills.sqlite") as store:
        empty_stats = store.get_streak_stats(reference_date="2026-11-26")
        assert empty_stats["current_streak"] == 0
        assert empty_stats["longest_streak"] == 0

        # Streak: Nov 20-22 (3 days), gap Nov 23, Nov 24-25 (2 days) -> ref Nov 26 (grace period active)
        for d in ("2026-11-20", "2026-11-21", "2026-11-22", "2026-11-24", "2026-11-25", "2026-11-25"):
            store.record_drill({"drill_date": d, "topic": f"Kata {d}", "pillar": "Security"})

        stats = store.get_streak_stats(reference_date="2026-11-26")
        assert stats["total_drills"] == 6
        assert stats["completed_days"] == 5
        assert stats["longest_streak"] == 3
        assert stats["current_streak"] == 2
        assert stats["last_drill_date"] == "2026-11-25"


def test_state_store_runs_actions_and_sqli_resilience(tmp_path: Path) -> None:
    with StateStore(tmp_path / "ops.sqlite") as store:
        run_id = store.record_run("r1_radar", "success", "Scraped 3 leads from 8.8.8.8", duration_ms=120)
        assert run_id >= 1
        runs = store.list_recent_runs("r1_radar")
        assert len(runs) == 1
        assert "8.8.8.8" not in runs[0]["summary"]
        assert REDACTION_TOKEN in runs[0]["summary"]

        assert store.record_action("cmd_1", "APPLIED", {"note": "from 8.8.8.8"}, target_id="lead_1") is True
        assert store.record_action("cmd_1", "APPLIED", {"note": "dup"}, target_id="lead_1") is False
        assert store.has_action("cmd_1") is True
        assert len(store.list_recent_actions()) == 1

        # SQL injection payload safely stored as literal text
        malicious_id = "'; DROP TABLE leads; --"
        assert store.upsert_lead({"lead_id": malicious_id, "platform": "wuzzuf", "title": malicious_id, "url": "https://example.com/1"}) is True
        fetched = store.list_recent_leads(limit=5)
        assert any(r["lead_id"] == malicious_id for r in fetched)


# ---------------------------------------------------------------------------
# 4. delivery tests
# ---------------------------------------------------------------------------


def test_send_gmail_digest_dry_run_and_mocked_smtp(tmp_path: Path) -> None:
    cfg = AppConfig.from_workspace(tmp_path, load_dotenv=False)
    cfg.gmail_user = "me@example.com"
    cfg.gmail_app_pass = "app_secret_9999"
    cfg.gmail_smtp_port = 465

    dry = send_gmail_digest(
        cfg,
        subject="Digest from 8.8.8.8",
        html_body="<p>IP 2001:4860:4860::8888</p>",
        text_body="URL https://u:p@1.1.1.1/api",
        dry_run=True,
    )
    assert dry["status"] == "dry_run"
    assert dry["sent"] is False
    assert "8.8.8.8" not in dry["subject"]
    assert REDACTION_TOKEN in dry["subject"]
    assert "1.1.1.1" not in dry["text_preview"]
    assert CREDENTIAL_TOKEN in dry["text_preview"]

    mock_smtp = MagicMock()
    mock_smtp.__enter__.return_value = mock_smtp
    mock_smtp.__exit__.return_value = False
    with patch("smtplib.SMTP_SSL", return_value=mock_smtp) as smtp_cls:
        res = send_gmail_digest(
            cfg,
            subject="Daily Digest 8.8.8.8",
            html_body="<p>Server 8.8.8.8</p>",
            text_body="Server 8.8.8.8",
            dry_run=False,
        )
    smtp_cls.assert_called_once()
    assert smtp_cls.call_args[0][0] == "smtp.gmail.com"
    assert smtp_cls.call_args[0][1] == 465
    mock_smtp.login.assert_called_once_with("me@example.com", "app_secret_9999")
    mock_smtp.send_message.assert_called_once()
    sent_msg = mock_smtp.send_message.call_args[0][0]
    assert sent_msg.is_multipart()
    assert "8.8.8.8" not in sent_msg.as_string()
    assert "app_secret_9999" not in json.dumps(res)
    assert res["status"] == "sent"
    assert res["sent"] is True


def test_send_gmail_digest_missing_creds_and_error(tmp_path: Path) -> None:
    cfg = AppConfig.from_workspace(tmp_path, load_dotenv=False)
    cfg.gmail_user = ""
    cfg.gmail_app_pass = ""
    res = send_gmail_digest(cfg, "Subj", "<p>Hi</p>", "Hi", dry_run=False)
    assert res["status"] == "error"
    assert res["sent"] is False


def test_poll_daily_actions_readonly_scoped_imap_and_dedup(tmp_path: Path) -> None:
    cfg = AppConfig.from_workspace(tmp_path, load_dotenv=False)
    cfg.gmail_user = "me@example.com"
    cfg.gmail_app_pass = "app_secret_9999"
    cfg.gmail_smtp_port = 465

    assert poll_daily_actions(cfg, dry_run=True) == []

    msg1 = EmailMessage()
    msg1["Subject"] = "Re: [DAILY-ACTION] APPLIED lead_42"
    msg1["From"] = "Me <me@example.com>"
    msg1["Message-ID"] = "<msg-1@example.com>"
    msg1["Date"] = "Thu, 26 Nov 2026 09:30:00 +0200"
    msg1.set_content("Confirmed from 8.8.8.8\n> SKIP lead_99\nOn Thu wrote:\n> DRILL_DONE old")

    msg2 = EmailMessage()
    msg2["Subject"] = "[DAILY-ACTION]"
    msg2["From"] = "me@example.com"
    msg2["Message-ID"] = "<msg-2@example.com>"
    msg2.set_content("DRILL_DONE kata_20261126\n> APPLIED quoted_lead")

    msg3 = EmailMessage()
    msg3["Subject"] = "[DAILY-ACTION] SKIP lead_spam"
    msg3["From"] = "stranger@evil.example"
    msg3["Message-ID"] = "<msg-3@evil.example>"
    msg3.set_content("SKIP lead_spam")

    msg4 = EmailMessage()
    msg4["Subject"] = "[DAILY-ACTION] APPLIED lead_multi_from"
    msg4["From"] = "me@example.com, attacker@evil.example"
    msg4["Message-ID"] = "<msg-4@evil.example>"
    msg4.set_content("APPLIED lead_multi_from")

    raw_dup_from = (
        b"Subject: [DAILY-ACTION] APPLIED lead_dup_from\r\n"
        b"From: me@example.com\r\n"
        b"From: attacker@evil.example\r\n"
        b"Message-ID: <msg-5@evil.example>\r\n"
        b"\r\n"
        b"APPLIED lead_dup_from\r\n"
    )

    raw_map = {
        b"1": msg1.as_bytes(),
        b"2": msg2.as_bytes(),
        b"3": msg3.as_bytes(),
        b"4": msg4.as_bytes(),
        b"5": raw_dup_from,
    }

    mock_imap = MagicMock()
    mock_imap.select.return_value = ("OK", [b"5"])
    mock_imap.search.return_value = ("OK", [b"1 2 3 4 5"])
    mock_imap.fetch.side_effect = lambda num, spec: ("OK", [(b"1 (BODY[] {100})", raw_map[num])])

    with StateStore(tmp_path / "actions.sqlite") as store:
        store.upsert_lead({"lead_id": "lead_42", "platform": "mostaql", "title": "T", "url": "https://x.test/42"})
        with patch("imaplib.IMAP4_SSL", return_value=mock_imap):
            found = poll_daily_actions(cfg, dry_run=False, state_store=store)
            # Second poll of identical messages must deduplicate to []
            second = poll_daily_actions(cfg, dry_run=False, state_store=store)

        mock_imap.select.assert_called_with("INBOX", readonly=True)
        mock_imap.search.assert_called_with(None, '(SUBJECT "[DAILY-ACTION]")')
        for call_args in mock_imap.fetch.call_args_list:
            assert call_args[0][1] == "(BODY.PEEK[])"

        assert [a["action_type"] for a in found] == ["APPLIED", "DRILL_DONE"]
        assert [a["target_id"] for a in found] == ["lead_42", "kata_20261126"]
        assert second == []
        leads = store.list_recent_leads()
        assert leads[0]["status"] == "applied"


def test_render_mobile_hub_bilingual_xss_ip_scrub_and_empty(tmp_path: Path) -> None:
    hub_path = tmp_path / "output" / "daily_hub.html"
    render_mobile_hub(None, None, hub_path, gmail_user="me@example.com")
    empty_html = hub_path.read_text(encoding="utf-8")
    assert "#0f172a" in empty_html
    assert "#1e293b" in empty_html
    assert "#e2e8f0" in empty_html
    assert "No R1 Opportunity Radar data" in empty_html

    r1 = {
        "leads": [
            {
                "lead_id": "lead_xss",
                "platform": "mostaql",
                "title": "<script>alert(1)</script> Python Bot 8.8.8.8",
                "url": "javascript:alert(1)",
                "summary": "Host [2001:4860:4860::8888]",
                "pitch_ar": "مرحبا من 1.1.1.1",
                "pitch_en": "Hi from 8.8.8.8",
                "score": 95,
            }
        ]
    }
    r2 = {
        "kata": {"drill_id": "d1", "topic": "Audit 8.8.8.8", "command": "python -m pytest"},
        "streak": {"current_streak": 4, "longest_streak": 7},
        "cve": {"id": "CVE-2026-0001", "summary": "Test CVE from 9.9.9.9"},
    }
    render_mobile_hub(r1, r2, hub_path, gmail_user="me@example.com")
    content = hub_path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
    assert "javascript:alert(1)" not in content
    assert "8.8.8.8" not in content
    assert "2001:4860:4860::8888" not in content
    assert "1.1.1.1" not in content
    assert "9.9.9.9" not in content
    assert REDACTION_TOKEN in content
    assert 'dir="auto"' in content
    assert "mailto:me@example.com?" in content
    assert "me%40example.com" not in content
    assert _build_mailto_href("me@example.com", "APPLIED", "lead_xss").startswith("mailto:me@example.com?")
    assert "%5BDAILY-ACTION%5D%20APPLIED%20lead_xss" in content


def test_render_mobile_hub_large_arabic_html_latency_and_css(tmp_path: Path) -> None:
    hub_path = tmp_path / "output" / "large_hub.html"
    chunk = '<div class="card"><p>مشروع أتمتة بايثون متكامل 12345</p></div>'
    big_summary = (chunk * 1_600) + " 8.8.8.8 and 2001:4860:4860::8888"
    r1 = {
        "leads": [
            {
                "lead_id": "lead_large",
                "platform": "mostaql",
                "title": "مشروع أتمتة كبير",
                "url": "https://mostaql.com/project/999",
                "summary": big_summary,
                "pitch_ar": "مرحبا من 8.8.8.8",
                "pitch_en": "Proposal ready",
                "score": 92,
            }
        ]
    }
    t0 = time.perf_counter()
    render_mobile_hub(r1, None, hub_path, gmail_user="me@example.com")
    dt = time.perf_counter() - t0
    assert dt < 0.5, f"render_mobile_hub took {dt:.4f}s (>= 0.5s)"
    html_out = hub_path.read_text(encoding="utf-8")
    assert "#0f172a" in html_out
    assert "#1e293b" in html_out
    assert "#e2e8f0" in html_out
    assert "مشروع أتمتة بايثون متكامل" in html_out
    assert "8.8.8.8" not in html_out
    assert "2001:4860:4860::8888" not in html_out
    assert REDACTION_TOKEN in html_out


def test_serve_hub_preflight_bind_and_http_get(tmp_path: Path) -> None:
    out_dir = tmp_path / "output"
    render_mobile_hub(None, None, out_dir / "daily_hub.html")

    # Pre-bind a socket to force port conflict
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    occupied_port = blocker.getsockname()[1]
    try:
        with pytest.raises(RuntimeError):
            create_hub_server(out_dir, host="127.0.0.1", port=occupied_port)
    finally:
        blocker.close()

    # Ephemeral port=0 server check
    server = create_hub_server(out_dir, host="127.0.0.1", port=0)
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{actual_port}/", timeout=3) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "Daily Automations Hub" in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    # stop_event path in serve_hub
    stop_evt = threading.Event()
    stop_evt.set()
    serve_hub(out_dir, host="127.0.0.1", port=0, stop_event=stop_evt)


def test_preflight_tcp_probe_ipv6_and_delivery_cli_dry_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        blocker = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        blocker.bind(("::1", 0))
        blocker.listen(1)
        occupied_v6_port = blocker.getsockname()[1]
    except OSError:
        pytest.skip("IPv6 loopback unavailable in environment")
    try:
        with pytest.raises(RuntimeError):
            _preflight_tcp_probe("::1", occupied_v6_port)
    finally:
        blocker.close()

    orig_from_ws = AppConfig.from_workspace
    captured = {}

    def _spy_from_workspace(*args, **kwargs):
        cfg = orig_from_ws(load_dotenv=False)
        captured["package_root"] = cfg.package_root
        captured["env_path"] = cfg.env_path
        cfg.db_path = tmp_path / "cli_dry_run.sqlite"
        return cfg

    monkeypatch.setattr(AppConfig, "from_workspace", classmethod(lambda cls, *a, **kw: _spy_from_workspace(*a, **kw)))
    assert delivery_main(["--poll-actions", "--dry-run"]) == 0
    assert captured["package_root"].name in ("daily_automations", "daily-automations")
    assert captured["package_root"].parent.name != "daily_automations"
    assert captured["env_path"].name == ".env"


# ---------------------------------------------------------------------------
# 5. scheduler tests
# ---------------------------------------------------------------------------


def test_scheduler_command_builders_and_dry_run(tmp_path: Path) -> None:
    specs = get_default_tasks()
    assert [(s.task_name, s.schedule_time) for s in specs] == [
        ("DailyAuto_R1_OpportunityRadar", "09:00"),
        ("DailyAuto_R2_SkillAndRepoPulse", "20:30"),
    ]
    py_exe = r"C:\Program Files\Python311\python.exe"
    cmd = build_create_command(specs[0], python_exe=py_exe, package_root=tmp_path)
    assert cmd[:4] == ["schtasks", "/Create", "/SC", "DAILY"]
    assert "09:00" in cmd
    tr_val = cmd[cmd.index("/TR") + 1]
    assert f'"{py_exe}"' in tr_val
    assert "PYTHONPATH=src" in tr_val
    assert "cd /d" in tr_val

    assert build_query_command("DailyAuto_R1_OpportunityRadar")[:3] == [
        "schtasks",
        "/Query",
        "/TN",
    ]
    assert build_delete_command("DailyAuto_R1_OpportunityRadar") == [
        "schtasks",
        "/Delete",
        "/TN",
        "DailyAuto_R1_OpportunityRadar",
        "/F",
    ]

    reg_dry = register_tasks(python_exe=py_exe, package_root=tmp_path, dry_run=True)
    unreg_dry = unregister_tasks(dry_run=True)
    assert all(r["status"] == "dry_run" for r in reg_dry)
    assert all(r["status"] == "dry_run" for r in unreg_dry)


def test_query_task_status_arabic_locale_and_missing() -> None:
    sample_out = (
        "Folder: \\\n"
        "HostName:                             DESKTOP-TEST\n"
        "TaskName:                             \\DailyAuto_R1_OpportunityRadar\n"
        "Next Run Time:                        26/11/2026 09:00:00 ص\n"
        "Status:                               Ready\n"
        "Last Run Time:                        25/11/2026 09:00:00 ص\n"
        "Last Result:                          0\n"
        "Scheduled Task State:                 Enabled\n"
    )
    ok_runner = lambda *a, **kw: SimpleNamespace(returncode=0, stdout=sample_out, stderr="")
    res = query_task_status("DailyAuto_R1_OpportunityRadar", runner=ok_runner)
    assert res["exists"] is True
    assert res["status"] == "Ready"
    assert "ص" in res["next_run_time"]

    missing_runner = lambda *a, **kw: SimpleNamespace(
        returncode=1, stdout="", stderr="ERROR: The system cannot find the file specified."
    )
    missing = query_task_status("DailyAuto_Missing", runner=missing_runner)
    assert missing["exists"] is False


def test_verify_1700_sidecar_intact_cases(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "scan_projects.py").write_text("print('ok')\n", encoding="utf-8")
    sidecar = tmp_path / "sidecar.json"

    # Valid sidecar
    sidecar.write_text(
        json.dumps(
            {
                "builtin": "schedule",
                "args": [
                    "CRON_TZ=Africa/Cairo 0 17 * * *",
                    "agentapi",
                    "new-conversation",
                    "--",
                    "Run scan_projects.py",
                ],
                "display_name": "Daily Career & Project Progress",
            }
        ),
        encoding="utf-8",
    )
    ok = verify_1700_sidecar_intact(sidecar_path=sidecar, workspace_root=ws)
    assert ok["intact"] is True
    assert ok["errors"] == []

    # Altered cron
    sidecar.write_text(
        json.dumps(
            {
                "builtin": "schedule",
                "args": ["CRON_TZ=Africa/Cairo 0 18 * * *", "scan_projects.py"],
                "display_name": "Daily Career & Project Progress",
            }
        ),
        encoding="utf-8",
    )
    bad_cron = verify_1700_sidecar_intact(sidecar_path=sidecar, workspace_root=ws)
    assert bad_cron["intact"] is False
    assert bad_cron["checks"]["cron_is_1700_cairo"] is False

    # Missing file
    missing = verify_1700_sidecar_intact(sidecar_path=tmp_path / "none.json", workspace_root=ws)
    assert missing["intact"] is False
    assert missing["checks"]["sidecar_exists"] is False


def test_ip_redactor_modern_tokens_and_host_posture_recommendations() -> None:
    """Verify modern standalone token prefix scrubbing and actionable posture recommendations."""
    from daily_automations.r2_mastery.host_posture import evaluate_host_posture_score

    raw = (
        f"groq=gsk_{'a'*20} pplx-{'b'*20} sk-ant-{'c'*20} "
        f"nvapi-{'d'*20} csk-{'e'*20} AQ.{'f'*22} SG.{'g'*20} "
        f"host=8.8.8.8 local=127.0.0.1"
    )
    scrubbed = redact_public_ips(raw)
    for prefix in ("gsk_", "pplx-", "sk-ant-", "nvapi-", "csk-", "AQ.", "SG.", "8.8.8.8"):
        assert prefix not in scrubbed
    assert CREDENTIAL_TOKEN in scrubbed
    assert REDACTION_TOKEN in scrubbed
    assert "127.0.0.1" in scrubbed

    posture = evaluate_host_posture_score(
        {"free_pct": 4.2},
        {
            "defender": {"enabled": True, "realtime": False},
            "firewall_all_active": False,
            "uac_enabled": False,
            "smbv1_disabled": False,
            "events": [1, 2, 3, 4, 5],
        },
    )
    assert posture["grade"] == "F"
    assert len(posture["warnings"]) == 6
    assert len(posture["recommendations"]) == 6


def test_ip_redactor_win_user_paths_and_hub_security_headers(tmp_path: Path) -> None:
    sample = (
        r"github_pat_1234567890abcdef1234 xoxb-1234567890-abcdef "
        r"C:\Users\abdelrahman\Desktop\secret.txt "
        r"C:\Users\Public\tools.txt C:\Users\Default\AppData"
    )
    cleaned = redact_public_ips(sample)
    assert "github_pat_1234567890abcdef1234" not in cleaned
    assert "xoxb-1234567890-abcdef" not in cleaned
    assert cleaned.count(CREDENTIAL_TOKEN) >= 2
    assert r"C:\Users\[REDACTED-USER]\Desktop\secret.txt" in cleaned
    assert r"C:\Users\Public\tools.txt" in cleaned
    assert r"C:\Users\Default\AppData" in cleaned
    assert redact_public_ips(cleaned) == cleaned

    import urllib.request

    out_dir = tmp_path / "hub_out"
    render_mobile_hub(None, None, out_dir / "daily_hub.html")
    srv = create_hub_server(out_dir, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/daily_hub.html", timeout=5.0) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            assert headers.get("x-content-type-options") == "nosniff"
            assert headers.get("x-frame-options") == "DENY"
            assert headers.get("referrer-policy") == "no-referrer"
            assert headers.get("cross-origin-opener-policy") == "same-origin"
            assert "frame-ancestors 'none'" in headers.get("content-security-policy", "")
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)

