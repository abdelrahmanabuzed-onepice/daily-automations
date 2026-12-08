"""Unit tests for R1 resilient scraping, Wuzzuf 403 fallback, RemoteOK, and RSS feeds."""

import json

from daily_automations.r1_radar import scrapers


def test_parse_remoteok_json_skips_metadata_and_redacts_ips():
    payload = json.dumps([
        {"legal": "RemoteOK API notice"},
        {
            "position": "Python Automation Engineer",
            "company": "Acme Corp",
            "location": "Worldwide",
            "tags": ["python", "automation", "pytest"],
            "url": "https://remoteok.com/remote-jobs/python-automation-123",
            "description": "<p>Build ETL pipelines. Contact server 8.8.8.8</p>",
        },
        {"position": "", "url": "https://remoteok.com/invalid"},
    ])
    leads = scrapers.parse_remoteok_json(payload)
    assert len(leads) == 1
    assert leads[0]["platform"] == "remoteok"
    assert leads[0]["title"] == "Python Automation Engineer"
    assert leads[0]["company_or_client"] == "Acme Corp"
    assert "[REDACTED-IP]" in leads[0]["description"]
    assert "8.8.8.8" not in leads[0]["description"]


def test_parse_remoteok_json_handles_malformed_input():
    assert scrapers.parse_remoteok_json("not json") == []
    assert scrapers.parse_remoteok_json("{}") == []
    assert scrapers.parse_remoteok_json("") == []


def test_parse_rss_xml_extracts_items_and_rejects_malformed_xml():
    rss = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel>
      <item>
        <title>Acme: Remote QA Automation Engineer</title>
        <link>https://weworkremotely.com/remote-jobs/acme-qa</link>
        <description>&lt;p&gt;Playwright and pytest suite from 1.1.1.1&lt;/p&gt;</description>
      </item>
    </channel></rss>"""
    leads = scrapers.parse_rss_xml(rss, platform="weworkremotely", base_url="https://weworkremotely.com")
    assert len(leads) == 1
    assert leads[0]["platform"] == "weworkremotely"
    assert leads[0]["title"] == "Acme: Remote QA Automation Engineer"
    assert "[REDACTED-IP]" in leads[0]["description"]
    assert scrapers.parse_rss_xml("<rss><broken>") == []


def test_wuzzuf_403_falls_back_to_json_api_when_available(monkeypatch):
    def fake_fetch(url, **kwargs):
        if "mostaql" in url:
            return {"status": "ok", "http_status": 200, "html": '<h2><a href="/project/42">Python bot</a></h2>'}
        if "wuzzuf.net/search" in url:
            return {"status": "blocked", "http_status": 403, "html": ""}
        if "wuzzuf.net/api/job" in url:
            return {
                "status": "ok",
                "http_status": 200,
                "html": json.dumps({
                    "data": [{
                        "attributes": {
                            "title": "Junior Python Developer",
                            "uri": "jobs/p/xyz-junior-python-cairo",
                            "description": "<p>Python and SQLite</p>",
                        }
                    }]
                }),
            }
        if "remoteok" in url:
            return {
                "status": "ok",
                "http_status": 200,
                "html": json.dumps([
                    {"legal": "meta"},
                    {"position": "Support Engineer", "url": "https://remoteok.com/remote-jobs/support-1", "tags": ["support"]},
                ]),
            }
        return {
            "status": "ok",
            "http_status": 200,
            "html": "<rss><channel><item><title>Python Dev</title><link>https://weworkremotely.com/remote-jobs/p1</link></item></channel></rss>",
        }

    monkeypatch.setattr(scrapers, "fetch_page", fake_fetch)
    report = scrapers.collect_opportunities_report()
    platforms = {lead["platform"] for lead in report["leads"]}
    assert platforms == {"mostaql", "wuzzuf", "remoteok", "weworkremotely"}
    assert report["sources"]["wuzzuf"]["status"] == "ok"
    assert report["sources"]["wuzzuf"]["fallback"] == "wuzzuf_api"
    assert report["sources"]["remoteok"]["listing_count"] == 1
    assert report["sources"]["weworkremotely"]["listing_count"] == 1


def test_wuzzuf_empty_challenge_html_also_falls_back_to_json_api(monkeypatch):
    def fake_fetch(url, *args, **kwargs):
        if "wuzzuf.net/search" in url:
            return {"status": "ok", "http_status": 200, "html": "<html><body>Just a moment...</body></html>"}
        if "wuzzuf.net/api/job" in url:
            return {
                "status": "ok",
                "http_status": 200,
                "html": json.dumps({
                    "data": [{
                        "attributes": {
                            "title": "IT Support Engineer",
                            "uri": "jobs/p/abc-it-support-cairo",
                            "description": "<p>Windows and TCP/IP</p>",
                        }
                    }]
                }),
            }
        return {"status": "ok", "http_status": 200, "html": ""}

    monkeypatch.setattr(scrapers, "fetch_page", fake_fetch)
    wuzzuf_leads = scrapers.scrape_wuzzuf()
    assert len(wuzzuf_leads) == 1
    assert wuzzuf_leads[0]["title"] == "IT Support Engineer"
    report = scrapers.collect_opportunities_report()
    assert report["sources"]["wuzzuf"]["status"] == "ok"
    assert report["sources"]["wuzzuf"]["fallback"] == "wuzzuf_api"


def test_rss_xxe_ssrf_forward_slash_redaction_and_anti_forensics_posture():
    from daily_automations.core.ip_redactor import redact_public_ips
    from daily_automations.r2_mastery.host_posture import evaluate_host_posture_score

    xxe_rss = """<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <rss><channel><item><title>&xxe;</title><link>https://weworkremotely.com/jobs/1</link></item></channel></rss>"""
    assert scrapers.parse_rss_xml(xxe_rss) == []

    for bad_url in (
        "https://example.com\r\nX-Inject: 1",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
    ):
        blocked = scrapers.fetch_page(bad_url)
        assert blocked["status"] == "error"
        assert blocked["error"] in ("invalid_control_chars", "ssrf_blocked")

    scrubbed = redact_public_ips(
        "Token tokSecret99 x-api-key=secret42 C:/Users/abdelrahman/leads.json C:/Users/Public/ok.json"
    )
    assert redact_public_ips(scrubbed) == scrubbed
    assert "tokSecret99" not in scrubbed
    assert "secret42" not in scrubbed
    assert "abdelrahman" not in scrubbed
    assert "C:/Users/[REDACTED-USER]/leads.json" in scrubbed
    assert "C:/Users/Public/ok.json" in scrubbed

    scored = evaluate_host_posture_score(
        {"free_pct": 40.0},
        {
            "defender": {"enabled": True, "realtime": True},
            "firewall_all_active": True,
            "uac_enabled": True,
            "smbv1_disabled": True,
            "anti_forensics_events": [{"Id": 1102}],
        },
    )
    assert scored["score"] == 80
    assert any("anti-forensics" in w.lower() for w in scored["warnings"])


def test_parse_nafezly_and_kafiil_html_filters_closed_and_redacts_ips(monkeypatch):
    nafezly_html = """
    <div class="projects-wrapper">
      <div class="col-12 p-0 row d-flex">
        <div><a href="https://nafezly.com/project/create-guest">إنشاء مشروع</a></div>
        <div><a href="https://nafezly.com/project/60001-python-api">مطلوب مبرمج Python و FastAPI لربط API</a></div>
        <div><h3 class="naskh">مطلوب بناء خدمة API وفحص سيرفر 45.33.32.156 الميزانية: من 25 إلى 50 دولار</h3></div>
      </div>
      <div class="col-12 p-0 row d-flex">
        <div><a href="https://nafezly.com/project/60002-logo">تصميم شعار وهوية</a></div>
        <div><h3 class="naskh">مصمم شعارات محترف الميزانية: من 10 إلى 20 دولار</h3></div>
      </div>
    </div>
    """
    naf_leads = scrapers.parse_nafezly_html(nafezly_html)
    assert len(naf_leads) == 2
    assert naf_leads[0]["platform"] == "nafezly"
    assert naf_leads[0]["title"] == "مطلوب مبرمج Python و FastAPI لربط API"
    assert "[REDACTED-IP]" in naf_leads[0]["description"]
    assert "45.33.32.156" not in naf_leads[0]["description"]
    assert "من 25 إلى 50 دولار" in naf_leads[0]["location_or_budget"]

    kafiil_html = """
    <div id="projects">
      <div class="project-box active">
        <div class="project-head">
          <div class="info">
            <a href="https://kafiil.com/project/26714-cybersecurity" class="name bold-text">
              <span class="tag">مفتوح</span> مطلوب مهندس Cybersecurity لفحص 93.184.216.34
            </a>
          </div>
          <div class="left"><p class="price"> $100 - $250 </p></div>
        </div>
        <p class="info-content">مراجعة أمان تطبيق ويب وفحص TLS وCSP على 93.184.216.34</p>
      </div>
      <div class="project-box">
        <div class="project-head">
          <div class="info">
            <a href="https://kafiil.com/project/26665-done" class="name bold-text">
              <span class="tag">مكتمل</span> مشروع منتهي React
            </a>
          </div>
        </div>
        <p class="info-content">مشروع تم تسليمه</p>
      </div>
    </div>
    """
    kaf_leads = scrapers.parse_kafiil_html(kafiil_html)
    assert len(kaf_leads) == 1
    assert kaf_leads[0]["platform"] == "kafiil"
    assert kaf_leads[0]["title"] == "مطلوب مهندس Cybersecurity لفحص [REDACTED-IP]"
    assert kaf_leads[0]["location_or_budget"] == "$100 - $250"
    assert "93.184.216.34" not in kaf_leads[0]["description"]

    def fake_fetch(url, **kwargs):
        if "nafezly.com" in url:
            return {"status": "ok", "http_status": 200, "html": nafezly_html}
        if "kafiil.com" in url:
            return {"status": "ok", "http_status": 200, "html": kafiil_html}
        return {"status": "ok", "http_status": 200, "html": ""}

    monkeypatch.setattr(scrapers, "fetch_page", fake_fetch)
    rep = scrapers.collect_opportunities_report()
    assert rep["sources"]["nafezly"]["listing_count"] == 2
    assert rep["sources"]["kafiil"]["listing_count"] == 1


def test_scraper_dns_rebinding_redirect_ssrf_prose_redaction_and_lsass_wdigest_posture(monkeypatch):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import socket
    import threading
    from daily_automations.core.ip_redactor import redact_public_ips
    from daily_automations.r2_mastery.host_posture import evaluate_host_posture_score

    raw = (
        'Proxy-Authorization: Basic dXNlcjpwYXNz '
        'Authorization: rawtok444 '
        '--password=flagSecret "client_secret": "sec_12345" '
        'x-goog-api-key: goog_9988 ghs_serviceToken1234 github_pat_1234567890abcd '
        'Basic docs explain Token bucket limits'
    )
    scrubbed = redact_public_ips(raw)
    assert redact_public_ips(scrubbed) == scrubbed
    assert "Proxy-Authorization: Basic [REDACTED-CREDENTIAL]" in scrubbed
    assert "dXNlcjpwYXNz" not in scrubbed
    assert "Authorization: [REDACTED-CREDENTIAL]" in scrubbed
    assert "rawtok444" not in scrubbed
    assert "flagSecret" not in scrubbed
    assert "sec_12345" not in scrubbed
    assert "goog_9988" not in scrubbed
    assert "ghs_serviceToken1234" not in scrubbed
    assert "github_pat_1234567890abcd" not in scrubbed
    assert "Basic docs explain Token bucket limits" in scrubbed

    for bad in (
        "https://example.com/%00x",
        "http://0.0.0.0/",
        "http://[::]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://svc.internal/secret",
    ):
        res = scrapers.fetch_page(bad)
        assert res["status"] == "error"
        assert res["error"] in ("invalid_control_chars", "ssrf_blocked")

    monkeypatch.setattr(
        scrapers.socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))],
    )
    rebind = scrapers.fetch_page("https://rebind.example.org/jobs")
    assert rebind["status"] == "error"
    assert rebind["error"] == "ssrf_blocked"
    monkeypatch.undo()

    class _RedirHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _RedirHandler)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        redir = scrapers.fetch_page(f"http://127.0.0.1:{srv.server_address[1]}/feed", timeout=2.0)
        assert redir["status"] == "error"
        assert redir["error"] == "ssrf_blocked"
    finally:
        t.join(timeout=2.0)
        srv.server_close()

    weak_lsa = evaluate_host_posture_score(
        {"free_pct": 50.0},
        {
            "defender": {"enabled": True, "realtime": True},
            "firewall_all_active": True,
            "uac_enabled": True,
            "smbv1_disabled": True,
            "lsa_ppl_enabled": False,
            "wdigest_cleartext_enabled": True,
        },
    )
    assert weak_lsa["score"] == 80
    assert any("RunAsPPL" in r for r in weak_lsa["recommendations"])
    assert any("UseLogonCredential=0" in r for r in weak_lsa["recommendations"])


def test_parse_nafezly_usd_circle_budget_and_kafiil_arabic_closed_variants():
    nafezly_html = """
    <div class="col-12 p-0 row d-flex">
      <div class="col-12 col-lg-9 p-0">
        <div><a href="https://nafezly.com/project/77001-bi-dash">Power BI Dashboard for HR</a></div>
        <div><h3>تحليل بيانات 1470 موظف وإنشاء داشبورد تفاعلي</h3></div>
      </div>
      <div class="col-12 col-lg-3 p-0">
        <div><span class="d-inline-block kufi"><span class="fal fa-usd-circle"></span> 25 - 50 $</span></div>
      </div>
    </div>
    """
    naf = scrapers.parse_nafezly_html(nafezly_html)
    assert len(naf) == 1
    assert naf[0]["location_or_budget"] == "25 - 50 $"

    kafiil_html = """
    <div id="projects">
      <div class="project-box"><div class="info"><a href="/project/91001"><span class="tag">ملغى</span> تطوير موقع</a></div></div>
      <div class="project-box"><div class="info"><a href="/project/91002"><span class="tag">منتهي</span> برمجة API</a></div></div>
      <div class="project-box active"><div class="info"><a href="/project/91003"><span class="tag">مفتوح</span> تطوير نظام Python</a></div><p class="price">$50 - $100</p><p class="info-content">لوحة تحكم</p></div>
    </div>
    """
    kaf = scrapers.parse_kafiil_html(kafiil_html)
    assert len(kaf) == 1
    assert kaf[0]["url"].endswith("/project/91003")


def test_cycle223_linux_home_secret_key_ssrf_multicast_tamper_headers_and_safe_url(tmp_path):
    import threading
    import urllib.request
    from daily_automations.core import delivery
    from daily_automations.core.ip_redactor import CREDENTIAL_TOKEN, REDACTION_TOKEN, redact_public_ips
    from daily_automations.r1_radar import scrapers
    from daily_automations.r2_mastery.host_posture import evaluate_host_posture_score

    # 1. ip_redactor: /home/<USER>, secret_key, 12+ sk-/AQ./SG., and ; path delimiter + idempotency
    raw = (
        r"nix=/home/abdelrahman/.ssh/key;next=1 win=C:\Users\abdelrahman;next=1 "
        "secret_key=skey_secret_99 sk-live-AbCdEf123456 AQ.AbCdEf123456 SG.AbCdEf123456 "
        "bind=0.0.0.0 bind6=:: peer=93.184.216.34"
    )
    once = redact_public_ips(raw)
    assert redact_public_ips(once) == once
    assert "/home/[REDACTED-USER]/.ssh/key;next=1" in once
    assert r"C:\Users\[REDACTED-USER];next=1" in once
    assert f"secret_key={CREDENTIAL_TOKEN}" in once
    assert REDACTION_TOKEN in once
    assert "0.0.0.0" in once and "::" in once
    for leaked in ("abdelrahman", "skey_secret_99", "sk-live-AbCdEf123456", "AQ.AbCdEf123456", "SG.AbCdEf123456", "93.184.216.34"):
        assert leaked not in once

    # 2. scrapers: blocks .onion, .localdomain, .home.arpa, multicast, malformed [bad IPv6, and NaN timeout
    for bad in ("http://hidden.onion/", "https://host.localdomain/x", "http://nas.home.arpa/", "http://224.0.0.1/", "http://[bad"):
        r = scrapers.fetch_page(bad, timeout=float("nan"))
        assert r["status"] == "error"
        assert r["error"] in ("ssrf_blocked", "unsupported_scheme")

    # 3. host_posture: Tamper Protection & PowerShell Script Block Logging checks
    weak = evaluate_host_posture_score(
        {"free_pct": 50.0},
        {
            "defender": {"enabled": True, "realtime": True},
            "firewall_all_active": True,
            "uac_enabled": True,
            "smbv1_disabled": True,
            "tamper_protection_enabled": False,
            "script_block_logging_enabled": False,
        },
    )
    assert weak["score"] == 85
    assert any("Tamper Protection" in rec for rec in weak["recommendations"])
    assert any("Script Block Logging" in rec for rec in weak["recommendations"])

    # 4. delivery: _safe_url handles raw/redacted public IP URLs without ValueError & rejects CRLF; Hub headers include CORP/X-Permitted
    assert delivery._safe_url("https://93.184.216.34/lead?id=1") == f"https://{REDACTION_TOKEN}/lead?id=1"
    assert delivery._safe_url("https://example.org/%0d%0aSet-Cookie:a=1") == "#"

    (tmp_path / "daily_hub.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
    with delivery.create_hub_server(tmp_path, port=0) as srv:
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/", timeout=3.0) as resp:
                assert resp.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
                assert resp.headers.get("X-Permitted-Cross-Domain-Policies") == "none"
        finally:
            t.join(timeout=2.0)


def test_cycle378_imds_local_xsrf_zone_dns_rebinding_and_hub_ancestor_guards(
    tmp_path,
    monkeypatch,
) -> None:
    """Verify Azure/Oracle IMDS + .local SSRF blocking, csrftoken/xsrf redaction, IPv6 zone/brackets, ancestor hub dir check, and DNS-rebinding 403."""
    import os
    from pathlib import Path
    import socket
    import threading
    from types import SimpleNamespace
    import pytest
    from daily_automations.core import delivery, ip_redactor
    from daily_automations.r1_radar import scrapers

    # 1. Expanded Cloud IMDS & .local SSRF blocking
    for blocked in (
        "http://168.63.129.16/metadata/instance",
        "http://192.0.0.192/opc/v2/instance/",
        "https://metadata.azure.internal/",
        "https://metadata.tencentyun.com/",
        "http://nas.local/feed.xml",
    ):
        res = scrapers.fetch_page(blocked, timeout=1.0)
        assert res["status"] == "error"
        assert res["error"] == "ssrf_blocked"

    # 2. XSRF/csrftoken scrubbing & bracketed/zone IP classification
    scrubbed = ip_redactor.redact_public_ips("csrftoken=djSec11 X-XSRF-Token: axSec22 wan=93.184.216.34")
    assert "djSec11" not in scrubbed
    assert "axSec22" not in scrubbed
    assert "93.184.216.34" not in scrubbed
    assert ip_redactor.CREDENTIAL_TOKEN in scrubbed
    assert ip_redactor.REDACTION_TOKEN in scrubbed
    assert ip_redactor.is_public_ip("[8.8.8.8]") is True
    assert ip_redactor.is_public_ip("[2001:4860:4860::8888%eth0]") is True
    assert ip_redactor.is_public_ip("[::1%lo]") is False

    # 3. Ancestor symlink/junction guard in create_hub_server
    parent = tmp_path / "junc_parent"
    parent.mkdir()
    nested_hub = parent / "hub_sub"
    orig_lstat = os.lstat

    def _fake_lstat(p, *args, **kwargs):
        if Path(p) == parent:
            return SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return orig_lstat(p, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", _fake_lstat)
        with pytest.raises(ValueError, match="Unsafe symlink/reparse"):
            delivery.create_hub_server(nested_hub, host="127.0.0.1", port=0)

    # 4. Hub HTTP server loopback Host header DNS-rebinding rejection (403) vs trusted loopback (200)
    hub_dir = tmp_path / "live_hub"
    hub_dir.mkdir()
    (hub_dir / "daily_hub.html").write_text("<html><body>safe-hub</body></html>", encoding="utf-8")
    with delivery.create_hub_server(hub_dir, host="127.0.0.1", port=0) as srv:
        port = int(srv.server_address[1])

        def _send_raw(req_bytes: bytes) -> str:
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
                sock.sendall(req_bytes)
                chunks = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            return b"".join(chunks).decode("latin-1")

        t1 = threading.Thread(target=srv.handle_request, daemon=True)
        t1.start()
        bad_resp = _send_raw(b"GET / HTTP/1.1\r\nHost: evil.example:8787\r\nConnection: close\r\n\r\n")
        t1.join(timeout=2.0)
        assert "403 Untrusted Host header" in bad_resp

        t2 = threading.Thread(target=srv.handle_request, daemon=True)
        t2.start()
        dup_resp = _send_raw(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        t2.join(timeout=2.0)
        assert "403 Untrusted Host header" in dup_resp

        t3 = threading.Thread(target=srv.handle_request, daemon=True)
        t3.start()
        ok_resp = _send_raw(b"GET / HTTP/1.1\r\nHost: localhost:8787\r\nConnection: close\r\n\r\n")
        t3.join(timeout=2.0)
        assert "200 OK" in ok_resp
        assert "safe-hub" in ok_resp



