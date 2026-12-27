"""Read-only Git health and bounded local test gates; never fetches or pushes."""
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from daily_automations.core.config import AppConfig, win_no_window_kwargs
from daily_automations.core.ip_redactor import read_safe_text_file, redact_data


def _run(cmd, cwd, timeout=10, env=None):
    try:
        p = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
            **win_no_window_kwargs(),
        )
        return redact_data({'status': 'passed' if p.returncode == 0 else 'failed', 'returncode': p.returncode, 'stdout': p.stdout[-8000:], 'stderr': p.stderr[-2000:]})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'status': 'error', 'error': type(exc).__name__}


def repository_paths(root):
    paths = []
    for parent in (Path(root), Path(root) / 'repos'):
        if parent.is_dir():
            paths.extend(p for p in sorted(parent.iterdir()) if p.is_dir() and (p / '.git').exists())
    return paths


def run_repo_pulse(workspace_root=None, skip_tests=False):
    root = Path(workspace_root) if workspace_root else AppConfig.from_workspace().workspace_root
    repos = []
    for path in repository_paths(root):
        state = _run(['git', 'status', '--porcelain'], path)
        branch = _run(['git', 'branch', '--show-current'], path)
        commit = _run(['git', 'log', '-1', '--format=%cI'], path)
        stale = None
        try:
            stale = (datetime.now(timezone.utc) - datetime.fromisoformat(commit.get('stdout', '').strip())).days > 14
        except (ValueError, TypeError):
            pass
        repo = {'name': path.name, 'status': state['status'], 'dirty': bool(state.get('stdout', '').strip()) if state['status'] == 'passed' else None,
                'branch': branch.get('stdout', '').strip(), 'stale': stale,
                'last_commit': commit.get('stdout', '').strip(), 'tests': {'status': 'skipped'}}
        if not skip_tests and (path / 'tests').is_dir():
            env = dict(os.environ)
            env['PYTHONPATH'] = os.pathsep.join([str(path / 'src'), str(path), env.get('PYTHONPATH', '')])
            repo['tests'] = _run([sys.executable, '-m', 'pytest', 'tests', '-q', '--tb=short'], path, timeout=45, env=env)
        repos.append(repo)
    gate = root / 'test_e2e_suite.py'
    e2e = {'status': 'skipped' if skip_tests else 'missing'}
    if not skip_tests and gate.is_file():
        e2e = _run([sys.executable, str(gate), '--tier', '1'], root, timeout=45)
    profile = root / 'github-profile' / 'README.md'
    try:
        content = read_safe_text_file(
            profile, max_bytes=512 * 1024, encoding='utf-8', errors='replace', label='profile README'
        )
    except (OSError, ValueError):
        content = ''
    missing = [name for name in ('bughunter-ai', 'network-protocol-auditor') if name not in content]
    return redact_data({'repos': repos, 'total_repos': len(repos), 'profile_drift': {'missing': missing}, 'test_gate': e2e,
                        'failed_tests': sum(r['tests']['status'] in {'failed', 'error'} for r in repos) + int(e2e['status'] in {'failed', 'error'})})
