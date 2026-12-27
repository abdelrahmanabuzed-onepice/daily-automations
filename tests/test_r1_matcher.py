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


def test_non_tech_corporate_roles_with_tech_boilerplate_are_zeroed(tmp_path):
    _create_dummy_repo(tmp_path, "daily_automations", "Python AI security software cloud AWS Azure")
    leads = [
        {
            "lead_id": "sales_ae",
            "platform": "remoteok",
            "title": "Commercial Account Executive, Named - East",
            "description": "sales GitLab DevSecOps platform for developer productivity, security, AI, and software.",
        },
        {
            "lead_id": "mkt_mgr",
            "platform": "remoteok",
            "title": "Marketing Manager, Startup and Ecosystem",
            "description": "marketing partner with AWS and Azure startup teams to grow data program.",
        },
        {
            "lead_id": "chg_consult",
            "platform": "remoteok",
            "title": "Transformation and Change Management Consultant",
            "description": "devops consulting helping investors deploy AI, data, and software.",
        },
        {
            "lead_id": "story_writer",
            "platform": "weworkremotely",
            "title": "Crazy Maple Studio: AI-Assisted Story Writer (1099 Contract)",
            "description": "Write serialized romance stories with AI assistance.",
        },
        {
            "lead_id": "fin_ctrl",
            "platform": "weworkremotely",
            "title": "WeVote: Financial Controller 1",
            "description": "Accounting and finance operations. For your security apply via portal.",
        },
        {
            "lead_id": "civil_eng",
            "platform": "remoteok",
            "title": "Senior Civil/Structural Forensic Engineer",
            "description": "Forensic architecture and structural data analysis.",
        },
        {
            "lead_id": "real_arch",
            "platform": "weworkremotely",
            "title": "ProArch: Data Platform Architect",
            "description": "Design enterprise ETL, data platforms, AI, and security standards.",
        },
        {
            "lead_id": "ar_bot",
            "platform": "mostaql",
            "title": "إنشاء مساعد ذكي بأدوات بايثون",
            "description": "أبحث عن مطور لإنشاء أدوات بايثون وربط API وذكاء اصطناعي AI.",
        },
    ]

    ranked = score_and_match_leads(leads, workspace_root=tmp_path)
    by_id = {item["lead_id"]: item for item in ranked}

    for noise_id in ("sales_ae", "mkt_mgr", "chg_consult", "story_writer", "fin_ctrl", "civil_eng"):
        assert by_id[noise_id]["score"] == 0, f"Expected 0 for {noise_id}, got {by_id[noise_id]}"
        assert by_id[noise_id]["is_technical"] is False
        assert by_id[noise_id]["matched_repos"] == []
        assert by_id[noise_id]["skills"] == []

    assert by_id["real_arch"]["is_technical"] is True
    assert by_id["real_arch"]["score"] >= 60
    assert by_id["ar_bot"]["is_technical"] is True
    assert by_id["ar_bot"]["score"] >= 60


def test_format_top_tech_markdown_collapses_multiline_titles():
    md = format_top_tech_markdown([
        {
            "lead_id": "t_ml",
            "platform": "remoteok",
            "title": "Senior Python\nAutomation\tEngineer",
            "score": 90,
            "matched_repos": ["daily_automations"],
            "skills": ["python", "automation"],
            "url": "https://remoteok.com/jobs/1",
            "pitch_en": "Pitch EN",
            "pitch_ar": "Pitch AR",
            "is_technical": True,
        }
    ])
    assert "## 1. Senior Python Automation Engineer" in md


def test_write_reports_json_handles_arabic_under_cp1252_stdout(tmp_path, monkeypatch):
    import io

    config = AppConfig.from_workspace(tmp_path)
    config.ensure_dirs()
    raw_buf = io.BytesIO()
    cp1252_stream = io.TextIOWrapper(raw_buf, encoding="cp1252", errors="strict")
    monkeypatch.setattr("sys.stdout", cp1252_stream)

    args = SimpleNamespace(send_email=False, dry_run=True, json=True)
    payload = write_reports(
        "r1",
        {"status": "ok", "leads": [{"title": "مطور بايثون", "pitch_ar": "مرحبا"}]},
        config,
        args,
    )
    cp1252_stream.flush()
    out = raw_buf.getvalue().decode("utf-8", errors="replace")
def test_arabic_dev_web_dashboard_phrases_scored_while_uiux_and_domain_noise_zeroed(tmp_path):
    _create_dummy_repo(tmp_path, 'qa-playwright-api-starter', 'Python FastAPI Playwright dashboard web')
    leads = [
        {
            'lead_id': 'kaf_web',
            'platform': 'kafiil',
            'title': 'تصميم وتطوير موقع إلكتروني احترافي متكامل',
            'description': 'مطلوب تطوير موقع متكامل مع لوحة تحكم',
        },
        {
            'lead_id': 'naf_bi',
            'platform': 'nafezly',
            'title': 'Power BI Dashboard for HR',
            'description': 'Analyze 1470 rows Excel dataset and build interactive dashboard',
        },
        {
            'lead_id': 'naf_ar_bi',
            'platform': 'nafezly',
            'title': 'مطلوب تحليل بيانات شركة الغد للأراضي الزراعية وإنشاء داشبورد تفاعلي',
            'description': 'تحليل بيانات الموظفين والمبيعات وإنشاء داشبورد',
        },
        {
            'lead_id': 'kaf_app',
            'platform': 'kafiil',
            'title': 'تطبيق وضائف وحرف',
            'description': 'تطوير تطبيق ويب وموبايل لخدمات الحرفيين',
        },
        {
            'lead_id': 'kaf_figma_uiux',
            'platform': 'kafiil',
            'title': 'تصميم UI/UX للشاشة الرئيسية لتطبيق «إدراك» على Figma',
            'description': 'تصميم واجهات مستخدم فقط بدون برمجة',
        },
        {
            'lead_id': 'naf_domain_buy',
            'platform': 'nafezly',
            'title': 'مطلوب شراء دومين من hostinger',
            'description': 'الميزانية من 10 إلى 25 دولار',
        },
        {
            'lead_id': 'kaf_topup',
            'platform': 'kafiil',
            'title': 'مطلوب شحن 2 دولار في موقع deepseek platform بفيزا دولاريه',
            'description': 'دفع بفيزا دولاريه',
        },
    ]
    ranked = score_and_match_leads(leads, workspace_root=tmp_path)
    by_id = {x['lead_id']: x for x in ranked}

    for tech_id in ('kaf_web', 'naf_bi', 'naf_ar_bi', 'kaf_app'):
        assert by_id[tech_id]['is_technical'] is True, f"Expected technical for {tech_id}: {by_id[tech_id]}"
        assert by_id[tech_id]['score'] >= 20
        assert by_id[tech_id]['matched_repos']

    for noise_id in ('kaf_figma_uiux', 'naf_domain_buy', 'kaf_topup'):
        assert by_id[noise_id]['is_technical'] is False, f"Expected non-tech for {noise_id}: {by_id[noise_id]}"
        assert by_id[noise_id]['score'] == 0


def test_pure_uiux_figma_gigs_and_video_scriptwriters_rejected_while_dev_security_kept(tmp_path):
    _create_dummy_repo(tmp_path, 'bughunter-ai', 'Python cybersecurity web application security audit')
    _create_dummy_repo(tmp_path, 'qa-playwright-api-starter', 'React Next.js Flutter Playwright API HTML CSS')
    leads = [
        {
            'lead_id': 'uxui_real_estate_figma',
            'platform': 'mostaql',
            'title': 'تصميم UX/UI كامل (Figma) لمنصة جوال وويب لإدارة العقارات المشتركة',
            'description': (
                'نبحث عن مصمم UX/UI لتصميم منتج متكامل (تطبيق جوال بوابة ويب) لإدارة العمارات. '
                'الهدف: حزمة تصميم جاهزة لفرق البرمجة. القنوات: جوال (iOS وAndroid) وبوابة ويب.'
            ),
        },
        {
            'lead_id': 'uxui_en_figma_handoff',
            'platform': 'weworkremotely',
            'title': 'UI/UX Designer (Figma & Adobe XD) for SaaS Web & Mobile App',
            'description': 'Deliverables: Figma wireframes and prototype ready for developers (iOS and Android, no coding).',
        },
        {
            'lead_id': 'uxui_future_flutter',
            'platform': 'mostaql',
            'title': 'مصمم واجهات UX/UI لتطبيق جوال باستخدام Figma',
            'description': 'تصميم الشاشات في فيجما فقط وسيتم تسليم التصميم لمطوري Flutter لاحقاً.',
        },
        {
            'lead_id': 'video_script_writer',
            'platform': 'mostaql',
            'title': 'كاتب محتوى سكريبتات لفيديوهات يفهم السوق السعودي تمامًا',
            'description': 'مطلوب كاتب محتوى إبداعي متخصص في الفيديوهات الفيروسية ولدينا 25 سكريبت مكتوباً.',
        },
        {
            'lead_id': 'sec_review_uiux',
            'platform': 'kafiil',
            'title': 'مطلوب مهندس Cybersecurity',
            'description': (
                'مطلوب مهندس Cybersecurity لمراجعة تصميم UI/UX لتطبيق ويب أبحث عن مهندس أمن سيبراني '
                'لديه خبرة في Web Application Security لمراجعة تصميم واجهات وتجربة المستخدم (UI/UX) قبل البدء في تنفيذها برمجيًا.'
            ),
        },
        {
            'lead_id': 'figma_to_react',
            'platform': 'mostaql',
            'title': 'تحويل تصميم Figma UX/UI إلى واجهات React و Next.js',
            'description': 'لدينا ملف Figma جاهز والمطلوب برمجة الواجهات الأمامية بـ React و Tailwind CSS وربط API.',
        },
        {
            'lead_id': 'flutter_from_figma',
            'platform': 'kafiil',
            'title': 'تطوير وبرمجة تطبيق Flutter حسب تصميم Figma الجاهز',
            'description': 'بناء التطبيق على Android وiOS باستخدام Flutter مع ربط Back-End API.',
        },
    ]

    ranked = score_and_match_leads(leads, workspace_root=tmp_path)
    by_id = {x['lead_id']: x for x in ranked}

    for reject_id in ('uxui_real_estate_figma', 'uxui_en_figma_handoff', 'uxui_future_flutter', 'video_script_writer'):
        assert by_id[reject_id]['is_technical'] is False, f"Expected rejected for {reject_id}: {by_id[reject_id]}"
        assert by_id[reject_id]['score'] == 0
        assert by_id[reject_id]['matched_repos'] == []

    for keep_id in ('sec_review_uiux', 'figma_to_react', 'flutter_from_figma'):
        assert by_id[keep_id]['is_technical'] is True, f"Expected kept for {keep_id}: {by_id[keep_id]}"
        assert by_id[keep_id]['score'] >= 20
        assert by_id[keep_id]['matched_repos']


def test_non_tech_pm_vp_devrel_and_gmail_kyc_spam_rejected(tmp_path):
    _create_dummy_repo(tmp_path, '100-python-automation-arsenal', 'Python AI automation CSV Excel')
    _create_dummy_repo(tmp_path, 'bughunter-ai', 'Python cybersecurity web application security')
    leads = [
        {
            'lead_id': 'pm_role',
            'platform': 'remoteok',
            'title': 'Product Manager',
            'description': 'Partnerships and AI workflow CRMs with email chains.',
        },
        {
            'lead_id': 'vp_role',
            'platform': 'remoteok',
            'title': 'Regional Vice President, Spanish-Speaking Latin America',
            'description': 'Lead enterprise AEs and developer cloud sales strategy.',
        },
        {
            'lead_id': 'devrel_role',
            'platform': 'remoteok',
            'title': 'Developer Relations',
            'description': 'Create content for X and LinkedIn and community programs around AI.',
        },
        {
            'lead_id': 'gmail_farm',
            'platform': 'nafezly',
            'title': 'مطلوب إنشاء حسابات Gmail كمية كبيرة',
            'description': 'إنشاء 100 ايميل جيميل بسعر 50 جنيه للايميل.',
        },
        {
            'lead_id': 'kyc_id_farm',
            'platform': 'nafezly',
            'title': 'مطلوب توثيق 10 حسابات تطبيق ببطاقة شخصية لعمر أكبر من 18 سنة',
            'description': 'توثيق حسابات بالبطاقة الشخصية.',
        },
        {
            'lead_id': 'real_appsec',
            'platform': 'nafezly',
            'title': 'مطلوب Application Security Engineer لإجراء Secure Source Code Review',
            'description': 'فحص الكود المصدري واكتشاف الثغرات لتطبيق ويب باستخدام cybersecurity tools.',
        },
    ]

    ranked = score_and_match_leads(leads, workspace_root=tmp_path)
    by_id = {x['lead_id']: x for x in ranked}
    for noise_id in ('pm_role', 'vp_role', 'devrel_role', 'gmail_farm', 'kyc_id_farm'):
        assert by_id[noise_id]['is_technical'] is False, f"Expected rejected for {noise_id}: {by_id[noise_id]}"
        assert by_id[noise_id]['score'] == 0
        assert by_id[noise_id]['matched_repos'] == []

    assert by_id['real_appsec']['is_technical'] is True
    assert by_id['real_appsec']['score'] >= 40
    assert 'bughunter-ai' in by_id['real_appsec']['matched_repos']


def test_excludes_github_profile_from_catalog_and_rejects_director_country_mgr_coordinator(tmp_path):
    profile_dir = tmp_path / 'github-profile'
    profile_dir.mkdir(parents=True)
    (profile_dir / '.git').mkdir()
    (profile_dir / 'README.md').write_text(
        'Python FastAPI Cybersecurity Playwright SQLite Automation DevSecOps QA Engineer',
        encoding='utf-8',
    )
    _create_dummy_repo(tmp_path, 'bughunter-ai', 'Python cybersecurity TLS CSP audit')

    leads = [
        {
            'lead_id': 'dir_sol_eng',
            'platform': 'weworkremotely',
            'title': 'RHONDOS Inc: Director, Solutions Engineering',
            'description': 'SAP security observability threat detection and compliance automation.',
        },
        {
            'lead_id': 'mgr_sol_eng',
            'platform': 'remoteok',
            'title': 'Manager, Solution Engineering (Acquisition)',
            'description': 'AI and devops sales engineering leadership.',
        },
        {
            'lead_id': 'country_mgr',
            'platform': 'remoteok',
            'title': 'Country Manager, Brazil',
            'description': 'Enterprise cloud data and developer go-to-market.',
        },
        {
            'lead_id': 'onboard_coord',
            'platform': 'remoteok',
            'title': 'SaaS Onboarding Coordinator, North America',
            'description': 'Coordinate software data onboarding workflows.',
        },
        {
            'lead_id': 'head_sol_arch',
            'platform': 'remoteok',
            'title': 'Head of Solutions Architecture - APJ',
            'description': 'Lead cloud architecture partner teams.',
        },
        {
            'lead_id': 'sales_dev_6oct',
            'platform': 'nafezly',
            'title': 'مطلوب مطور مبيعات صناعية للعدد والقطع والخامات بمدينة 6 أكتوبر',
            'description': 'تطوير مبيعات خامات الصلب وخدمات فحص المعادن لورش التشغيل والمصانع.',
        },
        {
            'lead_id': 'real_sec',
            'platform': 'kafiil',
            'title': 'مطلوب مهندس Cybersecurity',
            'description': 'فحص أمان تطبيق ويب Python و TLS و CSP.',
        },
    ]

    ranked = score_and_match_leads(leads, workspace_root=tmp_path)
    by_id = {x['lead_id']: x for x in ranked}
    for noise_id in ('dir_sol_eng', 'mgr_sol_eng', 'country_mgr', 'onboard_coord', 'head_sol_arch', 'sales_dev_6oct'):
        assert by_id[noise_id]['is_technical'] is False, f"Expected rejected for {noise_id}: {by_id[noise_id]}"
        assert by_id[noise_id]['score'] == 0
        assert by_id[noise_id]['matched_repos'] == []

    assert by_id['real_sec']['is_technical'] is True
    assert 'github-profile' not in by_id['real_sec']['matched_repos']
    assert 'bughunter-ai' in by_id['real_sec']['matched_repos']


def test_unsafe_policy_and_evasion_gigs_are_zeroed(tmp_path):
    leads = [
        {
            'lead_id': 'fake_reviews',
            'platform': 'nafezly',
            'title': 'مطلوب رفع تقييم تطبيق على ابل ستور وجوجل',
            'description': 'رفع تقييمات التطبيق وتزويد المراجعات.',
        },
        {
            'lead_id': 'ip_bot',
            'platform': 'nafezly',
            'title': 'مطلوب بوت API بروتوكول لإدارة حسابات بتبديل IP وتوكن',
            'description': 'بوت تدوير IP وإدارة حسابات متعددة عبر بروتوكول غير رسمي.',
        },
        {
            'lead_id': 'voice_farm',
            'platform': 'kafiil',
            'title': 'نظام إدارة حسابات ومتابعة غرف صوتية عبر API',
            'description': 'تشغيل حسابات لمتابعة غرف صوتية بشكل آلي.',
        },
        {
            'lead_id': 'ticket_bot',
            'platform': 'nafezly',
            'title': 'مطلوب بوت حجز تذاكر webook تلقائي',
            'description': 'سكريبت أتمتة حجز تذاكر الفعاليات بسرعة.',
        },
        {
            'lead_id': 'law_spec',
            'platform': 'remoteok',
            'title': 'Real Estate & Property Law Specialist',
            'description': 'Contract law compliance only.',
        },
        {
            'lead_id': 'nusuk_bot',
            'platform': 'nafezly',
            'title': 'مطلوب تطوير أتمتة لحجز الروضة الشريفة عبر تطبيق نسك',
            'description': 'أتمتة حجز نسك واستخراج الباركود تلقائياً.',
        },
        {
            'lead_id': 'qr_bypass',
            'platform': 'nafezly',
            'title': 'مطلوب بوت لمسح أو تخطي QR تلقائياً',
            'description': 'بوت تخطي QR وتنفيذ مهام.',
        },
        {
            'lead_id': 'rev_eng_bot',
            'platform': 'nafezly',
            'title': 'مطلوب مهندس هندسة عكسية لبناء بوت API',
            'description': 'هندسة عكسية لبناء بوت API للتطبيق.',
        },
        {
            'lead_id': 'sqlite_ok',
            'platform': 'nafezly',
            'title': 'بناء قاعدة بيانات محلية SQLite لجدولي المنتجات والمبيعات',
            'description': 'ملف SQL و SQLite و README.',
        },
    ]
    ranked = score_and_match_leads(leads, workspace_root=tmp_path)
    by_id = {x['lead_id']: x for x in ranked}
    for blocked in ('fake_reviews', 'ip_bot', 'voice_farm', 'ticket_bot', 'law_spec', 'nusuk_bot', 'qr_bypass', 'rev_eng_bot'):
        assert by_id[blocked]['is_technical'] is False
        assert by_id[blocked]['score'] == 0
    assert by_id['sqlite_ok']['is_technical'] is True
    assert by_id['sqlite_ok']['score'] >= 20


