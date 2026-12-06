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
    ('ip-redaction-audit', 'Defensive Security', 'Public IP redaction gate', 'Audit logs and API responses with explicit RFC1918/loopback/link-local allowlists and replace public IPs with [REDACTED-IP].'),
    ('mail-auth-audit', 'Email & DNS Security', 'SPF, DKIM and DMARC verifier', 'Parse TXT records for SPF +all traps, DKIM revoked p= keys, and DMARC p=none weaknesses without leaking IPs.'),
    ('tls-posture-check', 'Transport Security', 'TLS certificate & HSTS auditor', 'Inspect expiry, SAN mismatch, weak ciphers, and HTTP Strict-Transport-Security headers over loopback test servers.'),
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


def _extract_cve_cvss(cve):
    metrics = cve.get('metrics') or {}
    for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        entries = metrics.get(key) or []
        if entries and isinstance(entries[0], dict):
            cvss_data = entries[0].get('cvssData') or {}
            score = cvss_data.get('baseScore')
            severity = cvss_data.get('baseSeverity') or entries[0].get('baseSeverity') or 'UNKNOWN'
            try:
                numeric_score = float(score) if score is not None else 0.0
            except (TypeError, ValueError):
                numeric_score = 0.0
            return numeric_score, str(severity).upper()
    return 0.0, 'UNKNOWN'


def fetch_nvd_cve_brief(workspace_root=None, nvd_url=None, no_network=False, timeout=5.0):
    fallback = {'status': 'unavailable', 'summary': 'CVE brief unavailable offline or when NVD cannot be read.'}
    if no_network:
        return fallback
    url = nvd_url or os.environ.get('NVD_API_URL', 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=python&resultsPerPage=5')
    try:
        data = json.loads(fetch_html(url, timeout=timeout))
        candidates = []
        for entry in data.get('vulnerabilities', []):
            cve = entry.get('cve', {})
            cve_id = cve.get('id')
            if not cve_id:
                continue
            summary = next((d.get('value', '') for d in cve.get('descriptions', []) if d.get('lang') == 'en'), '')
            cvss_score, severity = _extract_cve_cvss(cve)
            is_kev = bool(cve.get('cisaExploitAdd'))
            candidates.append((is_kev, cvss_score, severity, cve_id, summary))
        if candidates:
            # Prioritize CISA KEV known-exploited entries, then highest CVSS score
            candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
            is_kev, cvss_score, severity, cve_id, summary = candidates[0]
            return redact_data({
                'id': cve_id,
                'summary': summary,
                'cvss_score': cvss_score,
                'severity': severity,
                'kev': is_kev,
                'status': 'ok',
                'url': 'https://nvd.nist.gov/vuln/detail/' + cve_id,
            })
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
