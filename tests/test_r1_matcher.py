"""Unit tests for R1 Opportunity Radar relevance scoring, noise filtering, and top-tech export."""

import json
from types import SimpleNamespace

from daily_automations.core.config import AppConfig
from daily_automations.core.pipeline import write_reports
from daily_automations.r1_radar.matcher import (
    export_top_tech_markdown,
    filter_strictly_technical_leads,
    format_top_tech_markdown,
    score_and_match_leads,
)


def _create_dummy_repo(workspace_root, name, readme_text):
    repo_dir = workspace_root / "repos" / name
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / ".git").mkdir(exist_ok=True)
    (repo_dir / "README.md").write_text(readme_text, encoding="utf-8")


def test_python_automation_lead_outranks_non_tech_noise(tmp_path):
    leads = [
        {
            "lead_id": "noise_1",
            "platform": "mostaql",
            "title": "مطلوب مختص في استقطاب المطاعم في الرياض",
            "description": "استقطاب مطاعم ومقاهي بدون استخدام بيانات من جهات أخرى",
        },
        {
            "lead_id": "noise_2",
            "platform": "mostaql",
            "title": "مطلوب مونتير ومصمم جرافيك افتر افكت",
            "description": "تصميم فيديو احترافي لقناة سوشيال ميديا",
        },
        {
            "lead_id": "tech_1",
            "platform": "mostaql",
            "title": "برمجة سكريبت بايثون لأتمتة سحب وتنظيف البيانات",
            "description": "Python automation scraping CSV SQLite pipeline",
        },
    ]
    ranked = score_and_match_leads(leads, workspace_root=tmp_path)
    assert ranked[0]["lead_id"] == "tech_1"
    assert ranked[0]["score"] >= 60
    assert ranked[0]["is_technical"] is True
    assert ranked[-1]["score"] == 0
    for item in ranked:
        if item["lead_id"].startswith("noise_"):
            assert item["score"] <= 2
            assert item["matched_repos"] == []
            assert item["is_technical"] is False


def test_stricter_noise_filter_zeros_marketing_copywriting_arch_video_and_arabic_grammar(tmp_path):
    _create_dummy_repo(tmp_path, "web-scraping-lead-intel", "Python Playwright scraper automation SQLite")
    noise_leads = [
        {
            "lead_id": "mkt_1",
            "platform": "mostaql",
            "title": "مطلوب مختص تسويق وجلب عملاء (Leads) لمكتب تصميم معماري بالرياض",
            "description": "مسوق رقمي وميديا باير لإدارة حملات إعلانية وجلب بيانات العملاء",
        },
        {
            "lead_id": "copy_1",
            "platform": "mostaql",
            "title": "كتابة مقالات تسويقية ومحتوى إعلاني SEO",
            "description": "Copywriting and content writer needed, deliver final draft as PDF",
        },
        {
            "lead_id": "arch_1",
            "platform": "mostaql",
            "title": "تصميم داخلي وخارجي لفيلا وتعديل مخطط مبنى تحت الانشاء",
            "description": "مخطط معماري مرحلة صب الأعمدة وتصميم ديكور فيلا",
        },
        {
            "lead_id": "video_1",
            "platform": "mostaql",
            "title": "عمل فيديو إعلان تيك توك UGC ومصمم بوستات إعلانية",
            "description": "مونتاج فيديو إعلان تسويقي ريلز تيكتوك مع تسليم كراسة PDF",
        },
        {
            "lead_id": "grammar_1",
            "platform": "mostaql",
            "title": "مختص لغة عربية وصياغة نظامية: تعليم 50 حالة من الاشتراطات البلدية",
            "description": "مختص في النحو العربي وأدوات النفي والاستثناء والشرط في استمارة Excel",
        },
    ]
    tech_lead = {
        "lead_id": "tech_mkt",
        "platform": "remoteok",
        "title": "Python Scraping Engineer for Marketing Analytics",
        "description": "Build Playwright scraping pipeline and SQLite ETL for marketing data",
        "url": "https://remoteok.com/remote-jobs/python-scraper",
    }

    ranked = score_and_match_leads(noise_leads + [tech_lead], workspace_root=tmp_path)
    by_id = {item["lead_id"]: item for item in ranked}

    for noise in noise_leads:
        item = by_id[noise["lead_id"]]
        assert item["score"] == 0, f"Expected 0 for {noise['lead_id']}, got {item['score']}"
        assert item["matched_repos"] == []
        assert item["skills"] == []
        assert item["is_technical"] is False

    tech = by_id["tech_mkt"]
    assert tech["score"] >= 60
    assert tech["is_technical"] is True
    assert "web-scraping-lead-intel" in tech["matched_repos"]


def test_top_tech_markdown_limits_to_10_excludes_noise_and_redacts_ips(tmp_path):
    _create_dummy_repo(tmp_path, "network-protocol-auditor", "Python network security API pytest CLI")
    leads = []
    for idx in range(1, 14):
        leads.append({
            "lead_id": f"tech_{idx:02d}",
            "platform": "remoteok",
            "title": f"Python Security Automation Engineer #{idx}",
            "description": (
                f"Build Python API security CLI with pytest and SQLite (node 8.8.8.8)"
                + (" fastapi docker" if idx <= 10 else "")
            ),
            "url": f"https://remoteok.com/jobs/{idx}",
        })
    leads.append({
        "lead_id": "secondary_only",
        "platform": "mostaql",
        "title": "إدخال بيانات في جداول Excel",
        "description": "تنظيم بيانات فقط بدون برمجة",
        "url": "https://mostaql.com/project/999",
    })
    leads.append({
        "lead_id": "noise_video",
        "platform": "mostaql",
        "title": "عمل فيديو إعلان تيك توك",
        "description": "تصميم فيديو إعلاني",
        "url": "https://mostaql.com/project/998",
    })

    scored = score_and_match_leads(leads, workspace_root=tmp_path)
    top_10 = filter_strictly_technical_leads(scored, limit=10)
    assert len(top_10) == 10
    assert all(item["is_technical"] for item in top_10)
    assert all(item["lead_id"].startswith("tech_") for item in top_10)

    out_md = export_top_tech_markdown(scored, tmp_path / "output" / "r1_top_tech.md")
    text = out_md.read_text(encoding="utf-8")

    assert "# Top 10 Strictly Technical Opportunities" in text
    assert "## 10. " in text
    assert "## 11. " not in text
    assert "إدخال بيانات في جداول Excel" not in text
    assert "عمل فيديو إعلان تيك توك" not in text
    assert "Match Score:" in text
    assert "Matched Repos:" in text
    assert "network-protocol-auditor" in text
    assert "https://remoteok.com/jobs/" in text
    assert "Ready-to-Edit Pitch (EN):" in text
    assert "Ready-to-Edit Pitch (AR):" in text
    assert "8.8.8.8" not in text


def test_top_tech_markdown_empty_when_only_noise(tmp_path):
    scored = score_and_match_leads([
        {
            "lead_id": "n1",
            "platform": "mostaql",
            "title": "تصميم إعلان ومقالات تسويقية",
            "description": "نحو عربي ومونتاج فيديو",
        }
    ], workspace_root=tmp_path)
    md = format_top_tech_markdown(scored)
    assert "No strictly technical opportunities matched in this run." in md


def test_write_reports_r1_exports_r1_top_tech_md(tmp_path):
    _create_dummy_repo(tmp_path, "daily_automations", "Python automation SQLite FastAPI")
    config = AppConfig.from_workspace(tmp_path)
    config.ensure_dirs()
    leads = score_and_match_leads([
        {
            "lead_id": "t1",
            "platform": "wuzzuf",
            "title": "Python FastAPI Automation Developer",
            "description": "SQLite pytest automation API at 1.1.1.1",
            "url": "https://wuzzuf.net/jobs/p/t1",
        },
        {
            "lead_id": "n1",
            "platform": "mostaql",
            "title": "تصميم داخلي لفيلا",
            "description": "تصميم معماري وديكور",
            "url": "https://mostaql.com/project/n1",
        },
    ], workspace_root=tmp_path)

    args = SimpleNamespace(send_email=False, dry_run=True, json=False)
    payload = write_reports(
        "r1",
        {"status": "ok", "leads": leads, "new_leads_count": 1, "sources": {}},
        config,
        args,
    )
    assert payload["status"] == "ok"
    top_tech_path = config.output_dir / "r1_top_tech.md"
    assert top_tech_path.is_file()
    content = top_tech_path.read_text(encoding="utf-8")
    assert "Python FastAPI Automation Developer" in content
    assert "تصميم داخلي لفيلا" not in content
    assert "1.1.1.1" not in content
    assert json.loads((config.output_dir / "r1_latest.json").read_text(encoding="utf-8"))["leads"][0]["is_technical"] is True
