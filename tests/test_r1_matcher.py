"""Unit tests for R1 Opportunity Radar relevance scoring and noise filtering."""

from daily_automations.r1_radar.matcher import score_and_match_leads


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
    assert ranked[-1]["score"] == 0
    for item in ranked:
        if item["lead_id"].startswith("noise_"):
            assert item["score"] <= 2
            assert item["matched_repos"] == []
