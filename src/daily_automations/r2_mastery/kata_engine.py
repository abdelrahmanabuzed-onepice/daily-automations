"""Daily practice rotation, public NVD brief, and local Git commit streak."""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daily_automations.core.ip_redactor import redact_data
from daily_automations.r1_radar.scrapers import fetch_html
from daily_automations.r2_mastery.repo_pulse import _run, repository_paths

DRILLS = (
    ('sqlite-dedup', 'Performance Engineering', 'SQLite WAL deduplication', 'Build a parameterized SQLite upsert; prove that retrying the same input preserves one row.'),
    ('socket-timeout', 'Advanced Networking', 'Bounded socket client', 'Write a TCP client with a connection timeout and classify refused versus timed-out connections.'),
    ('resilient-worker', 'Systems Programming', 'Resilient queue worker', 'Build a queue worker that shuts down cleanly and retries a failed job at most three times.'),
    ('replication-log', 'Distributed Systems', 'Replayable event log', 'Append events to a local log and rebuild state; test replay after an interrupted write.'),
)


def select_daily_kata(workspace_root=None, store=None, no_network=False):
    seen = set()
    if store is not None:
        rows = store.list_drills()
        seen = {row['topic'] for row in rows if row['completed']}
        today = datetime.now(timezone.utc).date().isoformat()
        planned = next((r for r in rows if r['drill_date'] == today and r['source'] == 'built-in practice catalog'), None)
        if planned:
            seen.discard(planned['topic'])
            chosen = next((d for d in DRILLS if d[2] == planned['topic']), None)
            if chosen:
                return {'id': chosen[0], 'title': chosen[2], 'topic': chosen[2], 'pillar': chosen[1], 'prompt': chosen[3],
                        'command': 'python -m pytest -q', 'duration_minutes': 15, 'completed': bool(planned['completed']),
                        'status': planned['status'], 'source': 'built-in practice catalog'}
    available = [d for d in DRILLS if d[2] not in seen]
    chosen = available[0] if available else DRILLS[datetime.now(timezone.utc).date().toordinal() % len(DRILLS)]
    drill_id, pillar, title, prompt = chosen
    return {'id': drill_id, 'title': title, 'topic': title, 'pillar': pillar, 'prompt': prompt,
            'command': 'python -m pytest -q', 'duration_minutes': 15, 'completed': False, 'status': 'pending', 'source': 'built-in practice catalog'}


def fetch_nvd_cve_brief(workspace_root=None, nvd_url=None, no_network=False, timeout=5.0):
    fallback = {'status': 'unavailable', 'summary': 'CVE brief unavailable offline or when NVD cannot be read.'}
    if no_network:
        return fallback
    url = nvd_url or os.environ.get('NVD_API_URL', 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=python&resultsPerPage=5')
    try:
        data = json.loads(fetch_html(url, timeout=timeout))
        for entry in data.get('vulnerabilities', []):
            cve = entry.get('cve', {})
            summary = next((d.get('value', '') for d in cve.get('descriptions', []) if d.get('lang') == 'en'), '')
            if cve.get('id'):
                return redact_data({'id': cve['id'], 'summary': summary, 'status': 'ok', 'url': 'https://nvd.nist.gov/vuln/detail/' + cve['id']})
    except (ValueError, TypeError, AttributeError):
        pass
    return fallback


def compute_github_streak(workspace_root=None, store=None, no_network=False):
    days = set()
    for repo in repository_paths(Path(workspace_root or Path.cwd())):
        data = _run(['git', 'log', '--since=90 days ago', '--format=%cI'], repo)
        for line in data.get('stdout', '').splitlines():
            try:
                days.add(datetime.fromisoformat(line).astimezone(timezone.utc).date())
            except ValueError:
                pass
    today = datetime.now(timezone.utc).date()
    cursor = today if today in days else today - timedelta(days=1)
    streak = 0
    while cursor in days:
        streak += 1
        cursor -= timedelta(days=1)
    return {'current_streak': streak, 'commit_days': len(days), 'source': 'local Git history (all authors, UTC; not GitHub contribution activity)'}
