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
