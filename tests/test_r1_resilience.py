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
