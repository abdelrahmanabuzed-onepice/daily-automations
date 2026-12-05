"""Rank opportunities against repository evidence and create editable pitches."""
import re
from pathlib import Path

from daily_automations.core.config import AppConfig
from daily_automations.core.ip_redactor import redact_data, redact_public_ips

CORE_TECH_KEYWORDS = {
    'python', 'automation', 'scraping', 'scraper', 'playwright', 'selenium',
    'sqlite', 'sql', 'postgres', 'postgresql', 'mysql', 'mongodb', 'redis',
    'security', 'cybersecurity', 'network', 'cli', 'fastapi', 'django', 'flask',
    'windows', 'linux', 'smtp', 'imap', 'pdf', 'csv', 'etl', 'bot', 'qa',
    'pytest', 'api', 'webhook', 'webhooks', 'json', 'xml', 'regex',
    'dotnet', 'csharp', 'sysadmin', 'devops', 'docker', 'kubernetes', 'git',
    'github', 'bash', 'powershell', 'cloud', 'aws', 'azure',
    'backend', 'frontend', 'fullstack', 'software', 'developer', 'engineer',
    'typescript', 'javascript', 'react', 'node', 'nodejs', 'llm', 'rag', 'ai',
    'بايثون', 'أتمتة', 'اتمتة', 'شبكات', 'سكرايبنج', 'سكريبت', 'بوت', 'أمن',
    'برمجة', 'برمجية', 'برمجي', 'مبرمج', 'مطور',
}
PASSIVE_TECH_KEYWORDS = {'pdf', 'csv'}
SECONDARY_KEYWORDS = {'support', 'data', 'excel', 'بيانات', 'دعم'}
KEYWORDS = CORE_TECH_KEYWORDS | SECONDARY_KEYWORDS
OFF_DOMAIN_KEYWORDS = {
    # Video ads / editing / graphic design / branding
    'مونتير', 'مونتاج', 'افتر', 'افكت', 'جرافيك', 'سوشيال', 'فيديو', 'تصميم',
    'تصميمات', 'مصمم', 'شعار', 'لوجو', 'بوستات', 'منشورات', 'بوستر', 'برومو',
    'موشن', 'خطاط', 'كراسة', 'إعلان', 'اعلان', 'إعلانية', 'اعلانية', 'تيك',
    'تيكتوك', 'ugc', 'tiktok', 'video', 'editing', 'editor', 'graphic', 'graphics',
    'photoshop', 'illustrator', 'logo', 'branding', 'poster', 'reel', 'reels',
    'designer',
    # Marketing / media buying / lead gen / e-commerce store ops
    'تسويق', 'تسويقية', 'تسويقي', 'مسوق', 'ميديا', 'باير', 'حملة', 'حملات',
    'زوار', 'مبيعات', 'استقطاب', 'عملاء', 'متاجر', 'إنستغرام', 'انستغرام', 'سناب',
    'مطاعم', 'مقاهي', 'بقالة', 'ووردبريس', 'marketing', 'marketer', 'media',
    'buyer', 'seo', 'ads', 'ad', 'campaign', 'leads',
    # Copywriting / content / academic writing / translation / voiceover
    'كتابة', 'مقال', 'مقالات', 'محتوى', 'صياغة', 'بحثية', 'أكاديمي', 'اكاديمي',
    'ترجمة', 'معلق', 'معلقين', 'معلقات', 'صوتي', 'صوتيات', 'تعليق',
    'copywriting', 'copywriter', 'content', 'writer', 'article', 'articles',
    'proofreading', 'translation', 'voiceover',
    # Architecture / interior design / construction
    'معماري', 'معمارية', 'معمار', 'داخلي', 'خارجي', 'فيلا', 'مبنى', 'مخطط',
    'مخططات', 'انشاء', 'إنشاء', 'اعمدة', 'أعمدة', 'ديكور', 'مقاولات', 'مسطحات',
    'كونتينرات', 'architecture', 'architectural', 'architect', 'interior',
    'exterior', 'autocad', 'revit', '3dmax', 'sketchup', 'villa', 'building',
    # Arabic-grammar-only / linguistic review
    'نحو', 'النحو', 'نحوي', 'إعراب', 'اعراب', 'صرف', 'لغة', 'عربية',
    'الاشتراطات', 'بلدية', 'أدوات', 'النفي', 'الاستثناء', 'الشرط',
    'محكم', 'محكّم', 'لغوي', 'لغوية', 'إملائي', 'املائي',
    'grammar', 'arabic', 'linguistics',
    # Non-tech accounting / hospitality / investment
    'محاسب', 'محاسبة', 'فندق', 'استثمارية',
}
_REPO_MATCH_STOPWORDS = {
    'the', 'and', 'for', 'with', 'from', 'that', 'this', 'your', 'into',
    'من', 'في', 'على', 'إلى', 'عن', 'مع', 'أو', 'ما', 'لا', 'أن', 'هذا', 'هذه', 'بيانات',
}


def _tokens(text):
    return set(re.findall(r'[\w]+', text.lower()))


def load_capability_catalog(workspace_root=None):
    root = Path(workspace_root) if workspace_root else AppConfig.from_workspace().workspace_root
    catalog = []
    for parent in (root, root / 'repos'):
        if not parent.is_dir():
            continue
        for repo in sorted(parent.iterdir()):
            if not repo.is_dir() or not (repo / '.git').exists():
                continue
            readme = repo / 'README.md'
            try:
                evidence = readme.read_text(encoding='utf-8', errors='replace')[:50000] if readme.is_file() else ''
            except OSError:
                evidence = ''
            catalog.append({'name': repo.name, 'keywords': sorted(_tokens(repo.name.replace('-', ' ') + ' ' + evidence))})
    return redact_data(catalog)


def score_and_match_leads(leads, workspace_root=None, templates_path=None):
    catalog = load_capability_catalog(workspace_root)
    ranked = []
    for original in leads:
        lead = dict(original)
        words = _tokens(str(lead.get('title', '')) + ' ' + str(lead.get('description', lead.get('summary', ''))))
        meaningful_words = words - _REPO_MATCH_STOPWORDS
        core_hits = words & CORE_TECH_KEYWORDS
        secondary_hits = words & SECONDARY_KEYWORDS
        off_domain_hits = words & OFF_DOMAIN_KEYWORDS
        # Passive format tokens (e.g. pdf/csv) surrounded by strong off-domain noise are not engineering gigs.
        only_passive_core = bool(core_hits) and core_hits <= PASSIVE_TECH_KEYWORDS
        suppressed_noise = (not core_hits and bool(off_domain_hits)) or (
            only_passive_core and len(off_domain_hits) >= 2
        )
        effective_core_hits = set() if suppressed_noise else core_hits
        matches = sorted(
            ((len(meaningful_words.intersection(repo['keywords'])), repo['name']) for repo in catalog),
            reverse=True,
        )
        lead['matched_repos'] = [name for score, name in matches[:3] if score > 0] if effective_core_hits else []
        if suppressed_noise:
            raw_score = 0
        elif effective_core_hits:
            raw_score = len(effective_core_hits) * 20 + len(secondary_hits) * 10
        else:
            raw_score = len(secondary_hits) * 2
        lead['score'] = min(100, raw_score)
        lead['skills'] = sorted(effective_core_hits | (secondary_hits if effective_core_hits else set()))
        lead['is_technical'] = bool(effective_core_hits)
        title = lead.get('title') or 'Python automation project'
        evidence = ', '.join(lead['matched_repos'])
        reference_en = f' Relevant portfolio projects: {evidence}.' if evidence else ''
        reference_ar = f' نماذج مناسبة من أعمالي: {evidence}.' if evidence else ''
        lead['pitch_en'] = f'Hello, I would like to discuss {title}. I can help plan the implementation, validation, and handover.{reference_en} Could you share the inputs, expected output, and deadline?'
        lead['pitch_ar'] = f'مرحباً، يسعدني مناقشة مشروع {title} وتحديد خطوات التنفيذ والاختبار والتسليم.{reference_ar} هل يمكنك توضيح المدخلات والنتائج المطلوبة والموعد المناسب؟'
        lead['pitch_draft'] = lead['pitch_en']
        ranked.append(lead)
    return redact_data(sorted(ranked, key=lambda x: x['score'], reverse=True))


def draft_pitches(leads, workspace_root=None, templates_path=None):
    return score_and_match_leads(leads, workspace_root, templates_path)


def filter_strictly_technical_leads(leads, limit=10):
    """Return up to `limit` strictly technical leads sorted descending by score."""
    tech = []
    for item in leads or []:
        if not isinstance(item, dict):
            continue
        is_tech = item.get('is_technical')
        if is_tech is None:
            is_tech = float(item.get('score') or 0) >= 20 and bool(item.get('skills'))
        if is_tech and float(item.get('score') or 0) > 0:
            tech.append(item)
    tech.sort(key=lambda x: float(x.get('score') or 0), reverse=True)
    return redact_data(tech[: max(0, int(limit))])


def _blockquote(text):
    clean = redact_public_ips(str(text or '').strip())
    if not clean:
        return '> (none)'
    return '\n'.join(f'> {line}' if line else '>' for line in clean.splitlines())


def format_top_tech_markdown(leads, limit=10):
    """Render cleanly formatted Markdown for Top 10 strictly technical opportunities."""
    top_leads = filter_strictly_technical_leads(leads, limit=limit)
    lines = ['# Top 10 Strictly Technical Opportunities', '']
    if not top_leads:
        lines.append('No strictly technical opportunities matched in this run.')
        return redact_public_ips('\n'.join(lines).rstrip() + '\n')

    for idx, lead in enumerate(top_leads, start=1):
        title = redact_public_ips(str(lead.get('title') or 'Untitled Technical Opportunity')).strip()
        platform = redact_public_ips(str(lead.get('platform') or 'unknown')).strip().upper()
        score = int(round(float(lead.get('score') or 0)))
        repos = ', '.join(redact_public_ips(str(r)) for r in (lead.get('matched_repos') or [])) or 'None'
        skills = ', '.join(redact_public_ips(str(s)) for s in (lead.get('skills') or [])) or 'None'
        url = redact_public_ips(str(lead.get('url') or '').strip()) or 'N/A'
        pitch_en = str(lead.get('pitch_en') or lead.get('pitch_draft') or '').strip()
        pitch_ar = str(lead.get('pitch_ar') or '').strip()

        lines.extend([
            f'## {idx}. {title}',
            '',
            f'- **Platform:** {platform}',
            f'- **Match Score:** {score}/100',
            f'- **Matched Repos:** {repos}',
            f'- **Matched Skills:** {skills}',
            f'- **URL:** {url}',
            '',
            '**Ready-to-Edit Pitch (EN):**',
            _blockquote(pitch_en),
            '',
        ])
        if pitch_ar and pitch_ar != pitch_en:
            lines.extend([
                '**Ready-to-Edit Pitch (AR):**',
                _blockquote(pitch_ar),
                '',
            ])

    return redact_public_ips('\n'.join(lines).rstrip() + '\n')


def export_top_tech_markdown(leads, output_path, limit=10):
    """Write IP-redacted Top 10 strictly technical opportunities Markdown to output_path."""
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    content = format_top_tech_markdown(leads, limit=limit)
    out_path.write_text(content, encoding='utf-8')
    return out_path
