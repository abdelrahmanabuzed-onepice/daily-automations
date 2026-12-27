"""Rank opportunities against repository evidence and create editable pitches."""
import re
from pathlib import Path

from daily_automations.core.config import AppConfig
from daily_automations.core.ip_redactor import read_safe_text_file, redact_data, redact_public_ips

CORE_TECH_KEYWORDS = {
    'python', 'automation', 'scraping', 'scraper', 'playwright', 'selenium',
    'sqlite', 'sql', 'postgres', 'postgresql', 'mysql', 'mongodb', 'redis',
    'security', 'cybersecurity', 'infosec', 'appsec', 'pentest', 'cryptography',
    'network', 'cli', 'fastapi', 'django', 'flask', 'microservices',
    'windows', 'linux', 'smtp', 'imap', 'pdf', 'csv', 'etl', 'bot', 'qa',
    'pytest', 'api', 'webhook', 'webhooks', 'json', 'xml', 'regex',
    'dotnet', 'csharp', 'sysadmin', 'devops', 'sre', 'docker', 'kubernetes', 'git',
    'github', 'bash', 'powershell', 'cloud', 'aws', 'azure', 'golang', 'rust',
    'backend', 'frontend', 'fullstack', 'software', 'developer', 'engineer',
    'typescript', 'javascript', 'react', 'node', 'nodejs', 'flutter', 'android', 'ios',
    'databricks', 'mlops', 'llm', 'rag', 'ai',
    'بايثون', 'أتمتة', 'اتمتة', 'شبكات', 'سكرايبنج', 'سكريبت', 'بوت', 'أمن', 'سيبراني',
    'برمجة', 'برمجية', 'برمجي', 'برمجيات', 'مبرمج', 'مطور',
}
PASSIVE_TECH_KEYWORDS = {'pdf', 'csv'}
SECONDARY_KEYWORDS = {'support', 'data', 'excel', 'بيانات', 'دعم'}
KEYWORDS = CORE_TECH_KEYWORDS | SECONDARY_KEYWORDS
STRICT_ENGINEERING_TITLE_WORDS = {
    'python', 'developer', 'engineer', 'programmer', 'devops', 'sre', 'sysadmin',
    'administrator', 'qa', 'automation', 'backend', 'frontend', 'fullstack',
    'scraping', 'scraper', 'security', 'cybersecurity', 'infosec', 'appsec',
    'pentest', 'cryptography', 'mlops', 'databricks', 'fastapi', 'django', 'flask',
    'react', 'typescript', 'nodejs', 'flutter', 'android', 'ios', 'magento', 'cad',
    'golang', 'rust', 'dotnet', 'csharp',
    'بايثون', 'مطور', 'مبرمج', 'برمجة', 'برمجية', 'برمجي', 'برمجيات',
    'سكرايبنج', 'سكريبت', 'بوت', 'أتمتة', 'اتمتة', 'شبكات', 'أمن', 'سيبراني',
}
TECH_ARCHITECT_CONTEXT_WORDS = {
    'data', 'cloud', 'software', 'platform', 'solutions', 'systems', 'system',
    'security', 'network', 'ai', 'enterprise',
}
PHYSICAL_ENGINEERING_TITLE_WORDS = {
    'civil', 'structural', 'transmission', 'mechanical', 'electrical',
    'geotechnical', 'hvac', 'معماري', 'معمارية', 'إنشائي', 'انشائي', 'مدني',
    'ميكانيكا', 'ميكانيكي',
}
PHYSICAL_OVERRIDE_TECH_WORDS = {
    'python', 'software', 'cloud', 'network', 'security', 'automation',
    'backend', 'frontend', 'fullstack', 'api', 'برمجة', 'بايثون', 'أتمتة', 'مطور', 'مبرمج',
}
NON_TECH_TITLE_PHRASES = (
    'account executive', 'sales development', 'sales representative',
    'business development', 'capture manager', 'partnerships operations',
    'engagement manager', 'events manager', 'strategic events',
    'marketing manager', 'change management', 'business consultant',
    'management consultant', 'financial controller', 'total rewards',
    'story writer', 'language coach', 'care specialist', 'data strategy',
    'talent acquisition', 'human resources', 'customer success',
    'account manager', 'project manager', 'program manager', 'senior manager',
    'product manager', 'vice president', 'regional vice president', 'developer relations',
    'collaborative physician', 'hr business partner',
    'property law specialist', 'law specialist', 'legal counsel',
    'مطور مبيعات', 'تطوير مبيعات', 'مندوب مبيعات',
    'كاتب محتوى', 'كاتب سكريبت', 'كاتب سكربت',
)
NON_TECH_TITLE_WORDS = {
    'sales', 'marketer', 'marketing', 'accountant', 'accounting', 'controller',
    'recruiter', 'recruiting', 'writer', 'copywriter', 'translator',
    'coach', 'teacher', 'tutor', 'consultant', 'consulting', 'compensation',
    'events', 'physician', 'كاتب',
}
OFF_DOMAIN_KEYWORDS = {
    # Video ads / editing / graphic design / branding
    'مونتير', 'مونتاج', 'افتر', 'افكت', 'جرافيك', 'سوشيال', 'فيديو', 'تصميم',
    'تصميمات', 'مصمم', 'شعار', 'لوجو', 'بوستات', 'منشورات', 'بوستر', 'برومو',
    'موشن', 'خطاط', 'كراسة', 'إعلان', 'اعلان', 'إعلانية', 'اعلانية', 'تيك',
    'تيكتوك', 'ugc', 'tiktok', 'video', 'editing', 'editor', 'graphic', 'graphics',
    'photoshop', 'illustrator', 'logo', 'branding', 'poster', 'reel', 'reels',
    'designer',
    # Marketing / media buying / lead gen / sales / e-commerce store ops
    'تسويق', 'تسويقية', 'تسويقي', 'مسوق', 'ميديا', 'باير', 'حملة', 'حملات',
    'زوار', 'مبيعات', 'استقطاب', 'عملاء', 'متاجر', 'إنستغرام', 'انستغرام', 'سناب',
    'مطاعم', 'مقاهي', 'بقالة', 'ووردبريس', 'marketing', 'marketer', 'media',
    'buyer', 'seo', 'ads', 'ad', 'campaign', 'leads', 'sales', 'sdr', 'bdr',
    'recruiter', 'recruiting',
    # Copywriting / content / academic writing / translation / voiceover / coaching
    'كتابة', 'مقال', 'مقالات', 'محتوى', 'صياغة', 'بحثية', 'أكاديمي', 'اكاديمي',
    'ترجمة', 'معلق', 'معلقين', 'معلقات', 'صوتي', 'صوتيات', 'تعليق',
    'copywriting', 'copywriter', 'content', 'writer', 'story', 'article', 'articles',
    'proofreading', 'translation', 'voiceover', 'coach', 'teacher', 'tutor',
    # Architecture / interior design / construction / physical engineering
    'معماري', 'معمارية', 'معمار', 'داخلي', 'خارجي', 'فيلا', 'مبنى', 'مخطط',
    'مخططات', 'إنشائي', 'انشائي', 'الإنشاء', 'الانشاء', 'اعمدة', 'أعمدة', 'ديكور',
    'مقاولات', 'مسطحات', 'كونتينرات', 'عقارات', 'architecture', 'architectural',
    'architect', 'interior', 'exterior', 'autocad', 'revit', '3dmax', 'sketchup',
    'villa', 'building',
    # Arabic-grammar-only / linguistic / religious / math education review
    'نحو', 'النحو', 'نحوي', 'إعراب', 'اعراب', 'صرف', 'لغة', 'عربية',
    'الاشتراطات', 'بلدية', 'النفي', 'الاستثناء', 'الشرط',
    'محكم', 'محكّم', 'لغوي', 'لغوية', 'إملائي', 'املائي',
    'grammar', 'arabic', 'linguistics', 'رياضيات', 'تفسير', 'حديث', 'فقه', 'شرعي',
    # Non-tech accounting / hospitality / investment
    'محاسب', 'محاسبة', 'فندق', 'استثمارية', 'accountant', 'accounting',
}
_REPO_MATCH_STOPWORDS = {
    'the', 'and', 'for', 'with', 'from', 'that', 'this', 'your', 'into',
    'من', 'في', 'على', 'إلى', 'عن', 'مع', 'أو', 'ما', 'لا', 'أن', 'هذا', 'هذه', 'بيانات',
}


_ARABIC_AND_BI_TECH_PHRASES = re.compile(
    r"(?:"
    r"\bpower\s+bi\b|"
    r"\bdashboard\b|"
    r"داشبورد|"
    r"لوحة\s+تحكم|"
    r"تحليل\s+(?:ال)?بيانات|"
    r"تطوير\s+(?:موقع|مواقع|تطبيق|تطبيقات|نظام|أنظمة|منصة|برمج|ويب|متجر|لوحة|بايثون|api)|"
    r"برمجة\s+(?:موقع|مواقع|تطبيق|تطبيقات|نظام|بوت)|"
    r"إنشاء\s+(?:موقع|مواقع|تطبيق|تطبيقات|منصة|داشبورد|لوحة)|"
    r"بناء\s+(?:موقع|تطبيق|منصة|نظام|لوحة)|"
    r"تطبيق\s+(?:موبايل|جوال|أندرويد|اندرويد|ايفون|عقارات|وظائف|وضائف|تدريب|توصيل|متجر)|"
    r"ويب\s+سايت|كويب\s+سايت"
    r")",
    re.IGNORECASE,
)
_EXPLICIT_NON_TECH_NOISE_RE = re.compile(
    r"(?:"
    r"شراء\s+دومين|حجز\s+دومين|شحن\s+\d+\s+دولار|فيزا\s+دولاريه|لايكات\s+انستجرام|تقييمات\s+خريطة|تفعيل\s+chatgpt\s+plus|"
    r"فيديوهات\s+فيروسية|كتابة\s+سكريبت(?:ات)?\s+(?:ل)?فيديو|(?:ال)?دردشة\s+(?:ال)?صوتية|ملفات\s+svga|موشن\s+جرافيك|"
    r"(?:إنشاء|انشاء|عمل|توفير|مطلوب)\s+(?:\d+\s+)?(?:حساب(?:ات)?|إ?ايميل(?:ات)?)\s+(?:gmail|جيميل)|"
    r"(?:^|\s)\d+\s+(?:إ?ايميل(?:ات)?|حساب(?:ات)?)\s+(?:gmail|جيميل)|توثيق\s+\d*\s*حساب(?:ات)?.*(?:بطاقة|هوية)|"
    r"رفع\s+تقييم(?:\s+تطبيق)?|تقييمات\s+(?:تطبيق|تطبيقات|متجر|جوجل|ابل|وهمية|إيجابية)|"
    r"زيادة\s+(?:تقييم|تقييمات|تحميلات|متابعين|مشاهدات|لايكات)|رشق\s+متابعين|"
    r"\b(?:fake|buy|paid)\s+(?:app\s+|store\s+)?reviews?\b|"
    r"(?:بوت|سكريبت|سكربت|أتمتة)\s+(?:لـ?)?حجز\s+(?:تذاكر|التذاكر)|\bwebook\b[^\n]{0,40}(?:تذاكر|حجز)|"
    r"أتمتة\s+[^\n]{0,30}حجز\s+[^\n]{0,25}(?:نسك|الروضة\s+الشريفة)|(?:نسك|الروضة\s+الشريفة)[^\n]{0,40}حجز|"
    r"حجز\s+تذاكر\s+(?:حفلات|مباريات|ويبوك|webook)|\bticket\s*(?:bot|scalp(?:er|ing)?|sniper)\b|"
    r"(?:تبديل|تغيير|تدوير)\s+(?:الـ?\s*)?(?:ip|آي\s*بي|عناوين\s*ip|بروكسي)\s*(?:و(?:توكن|توكين|حسابات))?|"
    r"(?:بوت|نظام|برنامج|سكريبت|سكربت)\s+[^\n]{0,40}بروتوكول\s+(?:لـ?)?إدارة\s+حسابات|"
    r"(?:إدارة|انشاء|إنشاء|متابعة)\s+(?:حسابات\s+[^\n]{0,25})?غرف\s+صوتية|"
    r"(?:بوت|أداة)[^\n]{0,35}(?:تخطي|كسر)\s*(?:qr|كود|حماية)|"
    r"(?:هندسة\s+عكسية|reverse\s+engineering)[^\n]{0,80}(?:بوت|api)|(?:بوت|سكريبت|سكربت)[^\n]{0,40}حجز\s+(?:ال)?مواعيد|"
    r"\banti-?detect\b|\bcaptcha\s*(?:bypass|solver?)\b|(?:تخطي|كسر)\s+(?:الكابتشا|كابتشا|الحماية)|"
    r"\b(?:property\s+law\s+specialist|law\s+specialist|legal\s+counsel|attorney|paralegal)\b"
    r")",
    re.IGNORECASE,
)

_UIUX_DESIGN_SIGNAL_RE = re.compile(
    r"(?:"
    r"\b(?:ui\s*/?\s*ux|ux\s*/?\s*ui)\b|"
    r"\b(?:figma|adobe\s+xd|sketch|wireframes?|mockups?|invision|zeplin)\b|"
    r"(?:فيجما|فيقما|أدوبي\s*إكس\s*دي|وايرفريم|بروتوتايب)|"
    r"(?:مصمم|تصميم)\s+(?:واجهات(?:\s+(?:المستخدم|تطبيق|تطبيقات|موقع|مواقع|ويب))?|تجربة\s+المستخدم)"
    r")",
    re.IGNORECASE,
)
_DESIGN_HANDOFF_STRIP_RE = re.compile(
    r"(?:"
    r"(?:جاهز(?:ة|ين)?|مجهز(?:ة)?|تسليم|معد(?:ة)?)\s+ل(?:فرق|فريق|مرحلة)?\s*(?:البرمجة|التطوير|المطورين|المبرمجين)|"
    r"قبل\s+(?:البدء\s+في\s+)?(?:تنفيذها|التنفيذ|البرمجة|التطوير)|"
    r"(?:بدون|دون)\s+(?:برمجة|كود|تطوير)|"
    r"(?:تصميم|واجهات)\s+فقط|"
    r"(?:ready\s+for|hand\s*-?\s*off\s+to)\s+(?:dev(?:elopment|elopers?)|engineering|programmers?)|"
    r"(?:no|without)\s+(?:coding|programming|development)|"
    r"(?:design|ui\s*/?\s*ux|figma)\s+only"
    r")",
    re.IGNORECASE,
)
_CODING_IMPLEMENTATION_RE = re.compile(
    r"(?:"
    r"\b(?:python|fastapi|django|flask|react|next\.?js|vue|nuxt|angular|svelte|typescript|javascript|node\.?js|"
    r"flutter|dart|swift|kotlin|react\s+native|laravel|php|asp\.?net|dotnet|c#|golang|rust|java|"
    r"html|css|scss|sass|tailwind|bootstrap|sql|sqlite|postgres|postgresql|mysql|mongodb|"
    r"api|rest\s+api|graphql|backend|back-end|back\s+end|frontend|front-end|front\s+end|"
    r"full-stack|fullstack|devops|cybersecurity|appsec|pentest|security\s+engineer|"
    r"qa\s+engineer|playwright|selenium|pytest|automation\s+engineer|software\s+engineer|"
    r"software\s+developer|web\s+developer|mobile\s+developer)\b|"
    r"تحويل\s+(?:التصميم|تصميم|ملف|ملفات|واجهات|figma|فيجما|xd).*?(?:إلى|الى|لـ?)\s*(?:كود|برمجة|موقع|تطبيق|صفحة|html|css|react|flutter)|"
    r"(?:تطوير\s+وبرمجة|برمجة\s+وتطوير|تنفيذ\s+برمجي|تطوير\s+الواجهات\s+الأمامية|برمجة\s+تطبيق|برمجة\s+موقع|تطوير\s+موقع|تطوير\s+تطبيق|تطوير\s+نظام|بناء\s+النظام\s+الخلفي|ربط\s+api)|"
    r"(?:^|[\s،.(])(?:مبرمج|مطور\s+(?:ويب|مواقع|تطبيقات|واجهات|فرونت|باك)|مهندس\s+(?:أمن|cybersecurity|برمجيات|جودة)|أمن\s+سيبراني|أمن\s+تطبيقات|فحص\s+(?:أمن|ثغرات|اختراق))"
    r")",
    re.IGNORECASE,
)
_EXPLICIT_DEV_HIRE_RE = re.compile(
    r"(?:مطلوب\s+(?:مبرمج|مطور)|نبحث\s+عن\s+(?:مبرمج|مطور)|hiring\s+(?:a\s+)?(?:developer|programmer|engineer))",
    re.IGNORECASE,
)


def is_pure_uiux_design_gig(title: str, description: str = '') -> bool:
    """Return True for pure UI/UX / Figma design gigs that lack coding/implementation terms."""
    title_text = str(title or '')
    desc_text = str(description or '')
    combined = f'{title_text} {desc_text}'
    if not _UIUX_DESIGN_SIGNAL_RE.search(combined):
        return False

    cleaned_title = _DESIGN_HANDOFF_STRIP_RE.sub(' ', title_text)
    cleaned_combined = _DESIGN_HANDOFF_STRIP_RE.sub(' ', combined)

    if _UIUX_DESIGN_SIGNAL_RE.search(title_text) and not _CODING_IMPLEMENTATION_RE.search(cleaned_title):
        if _EXPLICIT_DEV_HIRE_RE.search(cleaned_combined):
            return False
        return True

    return not bool(_CODING_IMPLEMENTATION_RE.search(cleaned_combined))


def _tokens(text):
    return set(re.findall(r'[\w]+', text.lower()))


_EXCLUDED_CATALOG_REPOS = {
    'github-profile',
    'revenue_launchpad',
    'smtp_sender_suite',
    'cses_mailer',
    'cses_mailer_source',
    'yahoo_imap_test',
    'domain_collector',
    'email_validator',
    'email-form-checker',
    'valid_mail',
}


def load_capability_catalog(workspace_root=None):
    root = Path(workspace_root) if workspace_root else AppConfig.from_workspace().workspace_root
    catalog = []
    for parent in (root, root / 'repos'):
        if not parent.is_dir():
            continue
        for repo in sorted(parent.iterdir()):
            if not repo.is_dir() or repo.name.lower() in _EXCLUDED_CATALOG_REPOS or not (repo / '.git').exists():
                continue
            readme = repo / 'README.md'
            try:
                evidence = (
                    read_safe_text_file(
                        readme,
                        max_bytes=256 * 1024,
                        encoding='utf-8',
                        errors='replace',
                        truncate=True,
                        label='README',
                    )[:50000]
                    if readme.is_file()
                    else ''
                )
            except (OSError, ValueError):
                evidence = ''
            catalog.append({'name': repo.name, 'keywords': sorted(_tokens(repo.name.replace('-', ' ') + ' ' + evidence))})
    return redact_data(catalog)


_LEADERSHIP_NON_TECH_PHRASES = (
    'developer relations',
    'regional vice president',
    'vice president',
    'product manager',
    'country manager',
    'onboarding coordinator',
    'solution engineering',
    'solutions engineering',
    'solutions architecture',
    'head of ',
    'director,',
    'director of ',
    'مطور مبيعات',
    'تطوير مبيعات',
    'مندوب مبيعات',
)


def _is_non_tech_title_role(title_lower, title_words):
    """Detect non-technical corporate/creative/civil titles whose company bio may mention tech."""
    if any(phrase in title_lower for phrase in _LEADERSHIP_NON_TECH_PHRASES):
        return True

    if title_words & PHYSICAL_ENGINEERING_TITLE_WORDS:
        if not (title_words & PHYSICAL_OVERRIDE_TECH_WORDS):
            return True

    has_strict_tech_title = bool(title_words & STRICT_ENGINEERING_TITLE_WORDS)
    if not has_strict_tech_title and 'architect' in title_words:
        if (title_words & TECH_ARCHITECT_CONTEXT_WORDS) and not (title_words & PHYSICAL_ENGINEERING_TITLE_WORDS):
            has_strict_tech_title = True

    if has_strict_tech_title:
        return False

    if any(phrase in title_lower for phrase in NON_TECH_TITLE_PHRASES):
        return True
    if title_words & NON_TECH_TITLE_WORDS:
        return True
    return False


def score_and_match_leads(leads, workspace_root=None, templates_path=None):
    catalog = load_capability_catalog(workspace_root)
    ranked = []
    for original in leads:
        lead = dict(original)
        title_text = str(lead.get('title', '') or '')
        desc_text = str(lead.get('description', lead.get('summary', '')) or '')
        title_lower = title_text.lower()
        combined_text = f"{title_text} {desc_text}"
        title_words = _tokens(title_lower)
        desc_words = _tokens(desc_text)
        words = title_words | desc_words
        meaningful_words = words - _REPO_MATCH_STOPWORDS
        core_hits = words & CORE_TECH_KEYWORDS
        title_core_hits = title_words & CORE_TECH_KEYWORDS
        pure_uiux_design = is_pure_uiux_design_gig(title_text, desc_text)
        if _ARABIC_AND_BI_TECH_PHRASES.search(combined_text) and not _EXPLICIT_NON_TECH_NOISE_RE.search(combined_text) and not pure_uiux_design:
            for m in _ARABIC_AND_BI_TECH_PHRASES.finditer(combined_text):
                phrase_tok = m.group(0).strip().lower()
                core_hits.add(phrase_tok)
                if _ARABIC_AND_BI_TECH_PHRASES.search(title_text):
                    title_core_hits.add(phrase_tok)
            # Enrich repo matching tokens for web/dashboard/automation projects
            meaningful_words = meaningful_words | {'python', 'fastapi', 'api', 'dashboard', 'web', 'data'}
        secondary_hits = words & SECONDARY_KEYWORDS
        off_domain_hits = words & OFF_DOMAIN_KEYWORDS
        # Passive format tokens (e.g. pdf/csv) surrounded by strong off-domain noise are not engineering gigs.
        only_passive_core = bool(core_hits) and core_hits <= PASSIVE_TECH_KEYWORDS
        non_tech_title_role = _is_non_tech_title_role(title_lower, title_words)
        if _EXPLICIT_NON_TECH_NOISE_RE.search(combined_text) or pure_uiux_design:
            non_tech_title_role = True
        suppressed_noise = (
            non_tech_title_role
            or (not core_hits and bool(off_domain_hits))
            or (only_passive_core and len(off_domain_hits) >= 2)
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
            raw_score = (
                len(effective_core_hits) * 20
                + len(secondary_hits) * 10
                + (10 if title_core_hits else 0)
            )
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
        raw_title = redact_public_ips(str(lead.get('title') or 'Untitled Technical Opportunity'))
        title = re.sub(r'\s+', ' ', raw_title).strip() or 'Untitled Technical Opportunity'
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
    from daily_automations.core.ip_redactor import atomic_write_text

    content = format_top_tech_markdown(leads, limit=limit)
    return atomic_write_text(output_path, content, encoding='utf-8')
