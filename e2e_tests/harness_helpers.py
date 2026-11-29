from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from bs4 import BeautifulSoup

PUBLIC_IP_PLACEHOLDER = "[REDACTED-IP]"

_IPV4_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![A-Za-z0-9]|\.\d)"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])(\[?[0-9A-Fa-f:.]{3,45}(?:%[A-Za-z0-9_.-]+)?\]?)(?![A-Za-z0-9:])"
)
_USERINFO_URL_RE = re.compile(
    r"(?:https?|ftp|smtp|smtps|imap|imaps|socks5)://([^/\s:@]+):([^/\s@]+)@",
    re.IGNORECASE,
)

_DEFAULT_FAKE_SECRETS = (
    "abcd-efgh-ijkl-mnop",
    "sk-test-fake-0000",
    "SuperSecret99",
)


def _iter_strings(
    payload: Any,
    *,
    seen_paths: Optional[set] = None,
) -> Iterable[Tuple[str, str]]:
    if seen_paths is None:
        seen_paths = set()

    if payload is None:
        return
    if isinstance(payload, Path):
        resolved = str(payload.resolve())
        if resolved in seen_paths or not payload.exists():
            return
        seen_paths.add(resolved)
        if payload.is_dir():
            for child in sorted(payload.rglob("*")):
                if child.is_file():
                    yield from _iter_strings(child, seen_paths=seen_paths)
            return
        suffix = payload.suffix.lower()
        if suffix in (".sqlite", ".db", ".sqlite3"):
            yield from _iter_sqlite_strings(payload)
            return
        raw_bytes = payload.read_bytes()
        yield str(payload), raw_bytes.decode("utf-8", errors="replace")
        return
    if isinstance(payload, bytes):
        yield "<bytes>", payload.decode("utf-8", errors="replace")
        return
    if isinstance(payload, str):
        yield "<str>", payload
        return
    if isinstance(payload, dict):
        for k, v in payload.items():
            yield from _iter_strings(k, seen_paths=seen_paths)
            yield from _iter_strings(v, seen_paths=seen_paths)
        return
    if isinstance(payload, (list, tuple, set)):
        for item in payload:
            yield from _iter_strings(item, seen_paths=seen_paths)
        return
    yield "<repr>", str(payload)


def _iter_sqlite_strings(db_path: Path) -> Iterable[Tuple[str, str]]:
    uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        cur = conn.cursor()
        tables = [
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        for table in tables:
            safe_table = table.replace('"', '""')
            for row in cur.execute(f'SELECT * FROM "{safe_table}"').fetchall():
                for cell in row:
                    if isinstance(cell, (str, bytes)):
                        text = (
                            cell.decode("utf-8", errors="replace")
                            if isinstance(cell, bytes)
                            else cell
                        )
                        yield f"{db_path.name}:{table}", text
    finally:
        conn.close()


def _is_version_like_ipv4(text: str, start: int, end: int) -> bool:
    if start > 0 and text[start - 1] in ("v", "V"):
        if start == 1 or not text[start - 2].isalnum():
            return True
    if end < len(text) and text[end] == ".":
        # 5+ dotted numeric segments like OIDs
        if end + 1 < len(text) and text[end + 1].isdigit():
            return True
    if start > 0 and text[start - 1] == ".":
        if start >= 2 and text[start - 2].isdigit():
            return True
    return False


def find_public_ip_leaks(
    payload: Any,
    extra_secrets: Optional[Sequence[str]] = None,
) -> List[str]:
    leaks: List[str] = []
    secrets_to_check = list(_DEFAULT_FAKE_SECRETS)
    if extra_secrets:
        secrets_to_check.extend(s for s in extra_secrets if s)

    for source, text in _iter_strings(payload):
        for match in _IPV4_CANDIDATE_RE.finditer(text):
            token = match.group(0)
            if _is_version_like_ipv4(text, match.start(), match.end()):
                continue
            try:
                ip_obj: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = ipaddress.ip_address(token)
            except ValueError:
                ip_obj = None
            if ip_obj is not None and ip_obj.is_global:
                leaks.append(f"{source}: public IPv4 '{token}'")

        for match in _IPV6_CANDIDATE_RE.finditer(text):
            raw = match.group(1).strip("[]")
            if ":" not in raw or raw.count(":") < 2:
                continue
            addr_part = raw.split("%", 1)[0]
            try:
                ip_obj = ipaddress.ip_address(addr_part)
            except ValueError:
                ip_obj = None
            if ip_obj is not None and ip_obj.version == 6:
                mapped = getattr(ip_obj, "ipv4_mapped", None)
                if mapped is not None:
                    if mapped.is_global:
                        leaks.append(f"{source}: public IPv6 '{raw}'")
                elif ip_obj.is_global:
                    leaks.append(f"{source}: public IPv6 '{raw}'")

        for match in _USERINFO_URL_RE.finditer(text):
            user_val, pass_val = match.group(1), match.group(2)
            if "REDACTED" not in pass_val.upper() and set(pass_val) != {"*"}:
                leaks.append(f"{source}: unredacted URL credential for user '{user_val}'")

        for secret in secrets_to_check:
            if secret in text:
                leaks.append(f"{source}: unredacted secret literal")

    return leaks


def assert_no_public_ip_leak(
    payload: Any,
    extra_secrets: Optional[Sequence[str]] = None,
) -> None:
    leaks = find_public_ip_leaks(payload, extra_secrets=extra_secrets)
    if leaks:
        joined = "; ".join(leaks[:10])
        raise AssertionError(f"Privacy leak detected ({len(leaks)} total): {joined}")


def assert_mobile_responsive_html(html_source: Union[Path, str]) -> Dict[str, Any]:
    if isinstance(html_source, Path):
        if not html_source.exists():
            raise AssertionError(f"HTML hub file missing: {html_source}")
        html_text = html_source.read_text(encoding="utf-8")
    else:
        html_text = html_source

    if not html_text.strip():
        raise AssertionError("HTML content is empty")

    assert_no_public_ip_leak(html_text)

    if "<script>alert(" in html_text.lower():
        raise AssertionError("Unescaped XSS script payload detected in HTML")

    soup = BeautifulSoup(html_text, "lxml")
    viewport_meta = soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)})
    if viewport_meta is None:
        raise AssertionError("Missing <meta name='viewport'> for mobile responsiveness")
    viewport_content = str(viewport_meta.get("content", "")).lower()
    if "width=device-width" not in viewport_content:
        raise AssertionError(
            f"<meta name='viewport'> missing 'width=device-width': {viewport_content!r}"
        )

    lowered = html_text.lower()
    dark_tokens = ("#0f172a", "#1e293b", "#0b0f19", "#151e2e")
    has_dark_slate = any(tok in lowered for tok in dark_tokens)
    if not has_dark_slate:
        raise AssertionError(
            f"Missing dark-slate palette tokens ({', '.join(dark_tokens)}) in HTML"
        )

    has_media_query = bool(re.search(r"@media\b[^{]*\(\s*(?:max-width|min-width)\s*:", lowered))
    has_flex_grid = (
        "grid-template-columns" in lowered and "auto-fit" in lowered
    ) or ("flex-wrap" in lowered)
    if not (has_media_query or has_flex_grid):
        raise AssertionError(
            "Missing responsive CSS (@media breakpoint or responsive flex/grid) in HTML"
        )

    fixed_wide = re.search(r"(?<![a-z-])width\s*:\s*(?:[6-9]\d{2}|\d{4,})px", lowered)
    if fixed_wide:
        has_max_width_100 = bool(re.search(r"max-width\s*:\s*100%", lowered))
        has_mobile_override = False
        for m in re.finditer(r"@media\b[^{]*\(\s*max-width\s*:[^)]*\)\s*\{", lowered):
            start = m.end()
            depth = 1
            idx = start
            while idx < len(lowered) and depth > 0:
                if lowered[idx] == "{":
                    depth += 1
                elif lowered[idx] == "}":
                    depth -= 1
                idx += 1
            block = lowered[start : idx - 1]
            if re.search(r"(?<![a-z-])width\s*:\s*(?:100%|auto|[1-5]?\d{1,2}px)", block):
                has_mobile_override = True
                break
        if not (has_max_width_100 or has_mobile_override):
            raise AssertionError(f"Fixed wide layout breaks mobile viewport: {fixed_wide.group(0)}")

    title_text = soup.title.get_text(strip=True) if soup.title else ""
    return {
        "title": title_text,
        "has_viewport": True,
        "has_dark_slate": has_dark_slate,
        "has_media_query": has_media_query,
        "length_bytes": len(html_text.encode("utf-8")),
    }


def find_sqlite_db(data_dir: Path) -> List[Path]:
    if not data_dir.exists():
        return []
    return sorted(
        p
        for p in data_dir.iterdir()
        if p.is_file() and p.suffix.lower() in (".sqlite", ".db", ".sqlite3")
    )


def inspect_sqlite_wal(
    db_path: Path,
    expected_tables: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    if not db_path.exists():
        raise AssertionError(f"SQLite DB file does not exist: {db_path}")

    conn1 = sqlite3.connect(str(db_path), timeout=5.0)
    conn2 = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        mode_row = conn1.execute("PRAGMA journal_mode;").fetchone()
        journal_mode = str(mode_row[0]).lower() if mode_row else ""
        if journal_mode != "wal":
            raise AssertionError(
                f"Expected SQLite journal_mode='wal', got {journal_mode!r}"
            )

        tables = [
            row[0]
            for row in conn1.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        if expected_tables:
            missing = [t for t in expected_tables if t not in tables]
            if missing:
                raise AssertionError(
                    f"Missing expected SQLite tables: {missing}; found: {tables}"
                )

        row_counts: Dict[str, int] = {}
        for tbl in tables:
            safe_tbl = tbl.replace('"', '""')
            # Concurrent read probe on second connection while conn1 holds session
            cnt = conn2.execute(f'SELECT COUNT(*) FROM "{safe_tbl}"').fetchone()[0]
            row_counts[tbl] = int(cnt)
    finally:
        conn2.close()
        conn1.close()

    assert_no_public_ip_leak(db_path)
    return {
        "journal_mode": journal_mode,
        "tables": tables,
        "row_counts": row_counts,
    }


def cli_runner(
    module_name: str,
    args: Sequence[str],
    *,
    env_overrides: Optional[Dict[str, str]] = None,
    cwd: Optional[Path] = None,
    pythonpath: Optional[Union[Path, str]] = None,
    timeout: int = 45,
) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    for sensitive in (
        "GMAIL_USER",
        "GMAIL_APP_PASS",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "DEEPSEEK_API_KEY",
        "GEMINI_API_KEY",
    ):
        env.pop(sensitive, None)

    if pythonpath is not None:
        pp_str = str(pythonpath)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{pp_str}{os.pathsep}{existing_pp}" if existing_pp else pp_str

    env["PYTHONIOENCODING"] = "utf-8"
    if env_overrides:
        env.update(env_overrides)

    cmd = [sys.executable, "-m", module_name] + list(args)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def sha256_file(path: Path) -> str:
    return __import__("hashlib").sha256(path.read_bytes()).hexdigest().upper()


def build_dummy_package(target_src_dir: Path) -> Path:
    """Create a synthetic dummy daily_automations package in tmp_path for Stage 5 self-test."""
    pkg_root = target_src_dir / "daily_automations"
    core_dir = pkg_root / "core"
    r1_dir = pkg_root / "r1_radar"
    r2_dir = pkg_root / "r2_mastery"
    for d in (core_dir, r1_dir, r2_dir):
        d.mkdir(parents=True, exist_ok=True)

    (pkg_root / "__init__.py").write_text('__version__ = "0.0.1-dummy"\n', encoding="utf-8")
    (core_dir / "__init__.py").write_text("", encoding="utf-8")
    (r1_dir / "__init__.py").write_text("", encoding="utf-8")
    (r2_dir / "__init__.py").write_text("", encoding="utf-8")

    (core_dir / "ip_redactor.py").write_text(
        '''from __future__ import annotations
import ipaddress
import re

_IPV4_RE = re.compile(r"\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{1,5})?\\b")
_BRACKET_V6_RE = re.compile(r"\\[([0-9A-Fa-f:]+)\\](?::\\d{1,5})?")
_V6_RE = re.compile(r"(?<![A-Za-z0-9:])([0-9A-Fa-f:]{3,39})(?![A-Za-z0-9:])")
_USERINFO_RE = re.compile(r"(https?://)([^/\\s:@]+):([^/\\s@]+)@", re.IGNORECASE)

def is_public_ip(ip_str: str) -> bool:
    try:
        return bool(ipaddress.ip_address(str(ip_str).strip("[]").split("%", 1)[0]).is_global)
    except ValueError:
        return False

def redact_public_ips(text: str) -> str:
    if not text:
        return text
    out = _USERINFO_RE.sub(r"\\1[REDACTED]:[REDACTED]@", text)
    def _sub_v4(m: re.Match) -> str:
        raw = m.group(0)
        host = raw.split(":", 1)[0]
        return "[REDACTED-IP]" if is_public_ip(host) else raw
    out = _IPV4_RE.sub(_sub_v4, out)
    def _sub_bv6(m: re.Match) -> str:
        return "[REDACTED-IP]" if is_public_ip(m.group(1)) else m.group(0)
    out = _BRACKET_V6_RE.sub(_sub_bv6, out)
    def _sub_v6(m: re.Match) -> str:
        tok = m.group(1)
        if tok.count(":") >= 2 and is_public_ip(tok):
            return "[REDACTED-IP]"
        return tok
    return _V6_RE.sub(_sub_v6, out)
''',
        encoding="utf-8",
    )

    (core_dir / "storage.py").write_text(
        '''from __future__ import annotations
import sqlite3
from pathlib import Path

class StateStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS leads (id TEXT PRIMARY KEY, title TEXT, status TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS drills (id TEXT PRIMARY KEY, title TEXT, completed_date TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS streaks (id INTEGER PRIMARY KEY, current_streak INTEGER, longest_streak INTEGER)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS run_history (id INTEGER PRIMARY KEY AUTOINCREMENT, automation TEXT, status TEXT, summary TEXT)"
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def upsert_lead(self, lead_dict: dict) -> bool:
        lid = str(lead_dict.get("id", "unknown"))
        cur = self.conn.execute("SELECT 1 FROM leads WHERE id = ?", (lid,))
        if cur.fetchone() is not None:
            return False
        self.conn.execute(
            "INSERT INTO leads (id, title, status) VALUES (?, ?, ?)",
            (lid, str(lead_dict.get("title", "")), str(lead_dict.get("status", "new"))),
        )
        self.conn.commit()
        return True

    def record_run(self, automation: str, status: str, summary: str) -> None:
        self.conn.execute(
            "INSERT INTO run_history (automation, status, summary) VALUES (?, ?, ?)",
            (automation, status, summary),
        )
        self.conn.commit()
''',
        encoding="utf-8",
    )

    (core_dir / "delivery.py").write_text(
        '''from __future__ import annotations
import html
from pathlib import Path
from typing import Optional
from daily_automations.core.ip_redactor import redact_public_ips

def render_mobile_hub(r1_data: Optional[dict], r2_data: Optional[dict], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    r1_title = html.escape(redact_public_ips(str((r1_data or {}).get("summary", "No R1 run yet"))))
    r2_title = html.escape(redact_public_ips(str((r2_data or {}).get("summary", "No R2 run yet"))))
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Daily Hub</title>
<style>
body {{ background: #0f172a; color: #e2e8f0; font-family: sans-serif; margin: 0; padding: 16px; }}
.card {{ background: #1e293b; padding: 16px; border-radius: 8px; margin-bottom: 12px; }}
@media (max-width: 768px) {{ body {{ padding: 8px; }} }}
</style>
</head>
<body>
<div class="card"><h2>R1 Radar</h2><p>{r1_title}</p></div>
<div class="card"><h2>R2 Mastery</h2><p>{r2_title}</p></div>
</body>
</html>"""
    output_path.write_text(redact_public_ips(doc), encoding="utf-8")
    return output_path
''',
        encoding="utf-8",
    )

    (r1_dir / "runner.py").write_text(
        '''from __future__ import annotations
import argparse
import json
import os
import urllib.request
from pathlib import Path
from daily_automations.core.delivery import render_mobile_hub
from daily_automations.core.ip_redactor import redact_public_ips
from daily_automations.core.storage import StateStore

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-network", action="store_true")
    parser.add_argument("--send-email", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = Path(os.environ.get("DAILY_AUTOMATIONS_DATA_DIR", str(out_dir))) / "daily_automations.sqlite"
    snippet = "Offline Mostaql Python Automation"
    mock_url = os.environ.get("MOCK_MOSTAQL_URL")
    if not args.no_network and mock_url:
        with urllib.request.urlopen(mock_url, timeout=3) as resp:
            snippet = resp.read().decode("utf-8", errors="replace")[:160]

    clean_title = redact_public_ips(snippet)
    store = StateStore(db_path)
    try:
        store.upsert_lead({"id": "mostaql_101", "title": clean_title, "status": "new"})
        store.record_run("r1_radar", "success", clean_title)
    finally:
        store.close()

    hub_path = render_mobile_hub({"summary": clean_title}, None, out_dir / "daily_hub.html")
    payload = {
        "status": "success",
        "timestamp": "2026-11-26T09:00:00Z",
        "leads": [{"id": "mostaql_101", "title": clean_title}],
        "pitches": [{"id": "mostaql_101", "pitch_ar": "عرض عمل", "pitch_en": "Proposal"}],
        "hub_path": str(hub_path),
    }
    (out_dir / "r1_latest.json").write_text(redact_public_ips(json.dumps(payload)), encoding="utf-8")
    if args.json:
        print(redact_public_ips(json.dumps(payload)))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
''',
        encoding="utf-8",
    )

    (r2_dir / "runner.py").write_text(
        '''from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
from daily_automations.core.delivery import render_mobile_hub
from daily_automations.core.ip_redactor import redact_public_ips
from daily_automations.core.storage import StateStore

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-network", action="store_true")
    parser.add_argument("--skip-tests", action="store_true")
    parser.add_argument("--send-email", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = Path(os.environ.get("DAILY_AUTOMATIONS_DATA_DIR", str(out_dir))) / "daily_automations.sqlite"
    store = StateStore(db_path)
    try:
        store.record_run("r2_mastery", "success", "16 repos clean; kata_01")
    finally:
        store.close()

    hub_path = render_mobile_hub(None, {"summary": "Kata completed; 16 repos healthy"}, out_dir / "daily_hub.html")
    payload = {
        "status": "success",
        "timestamp": "2026-11-26T20:30:00Z",
        "repo_pulse": {"total": 16, "clean": 16},
        "host_posture": {"disk_free_gb": 50.0, "status": "ok"},
        "kata": {"id": "kata_01", "title": "Sockets & WAL Drill"},
        "streak": {"current_streak": 1, "longest_streak": 1},
        "hub_path": str(hub_path),
    }
    (out_dir / "r2_latest.json").write_text(redact_public_ips(json.dumps(payload)), encoding="utf-8")
    if args.json:
        print(redact_public_ips(json.dumps(payload)))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
''',
        encoding="utf-8",
    )

    return target_src_dir
