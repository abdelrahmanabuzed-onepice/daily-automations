"""Rank opportunities against repository evidence and create editable pitches."""
import re
from pathlib import Path

from daily_automations.core.config import AppConfig
from daily_automations.core.ip_redactor import redact_data

KEYWORDS = {'python', 'automation', 'scraping', 'scraper', 'sqlite', 'security', 'network', 'cli', 'fastapi', 'windows', 'support', 'بايثون', 'أتمتة', 'شبكات', 'سكرايبنج', 'بيانات'}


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
        matches = sorted(((len(words.intersection(repo['keywords'])), repo['name']) for repo in catalog), reverse=True)
        lead['matched_repos'] = [name for score, name in matches[:3] if score > 0]
        lead['score'] = min(100, len(words & KEYWORDS) * 10)
        lead['skills'] = sorted(words & KEYWORDS)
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
