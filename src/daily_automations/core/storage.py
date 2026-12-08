"""Thread-safe SQLite WAL state store with automatic IP/credential redaction."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from daily_automations.core.ip_redactor import (
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    redact_data,
    redact_public_ips,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS leads (
    lead_id TEXT PRIMARY KEY,
    url_hash TEXT UNIQUE NOT NULL,
    platform TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    company_or_client TEXT NOT NULL DEFAULT '',
    location_or_budget TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    skills_json TEXT NOT NULL DEFAULT '[]',
    matched_repos_json TEXT NOT NULL DEFAULT '[]',
    score REAL NOT NULL DEFAULT 0.0,
    pitch_draft TEXT NOT NULL DEFAULT '',
    pitch_ar TEXT NOT NULL DEFAULT '',
    pitch_en TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    raw_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_leads_status_seen ON leads(status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_leads_platform_seen ON leads(platform, last_seen DESC);

CREATE TABLE IF NOT EXISTS drills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    drill_date TEXT NOT NULL,
    pillar TEXT NOT NULL DEFAULT '',
    topic TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed',
    completed INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT '',
    difficulty TEXT NOT NULL DEFAULT 'medium',
    duration_minutes INTEGER NOT NULL DEFAULT 15,
    notes TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_drills_date ON drills(drill_date DESC);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    automation_name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    status TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}',
    duration_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_runs_auto_finished ON runs(automation_name, finished_at DESC);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    command_id TEXT UNIQUE NOT NULL,
    action_type TEXT NOT NULL,
    target_id TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'imap',
    status TEXT NOT NULL DEFAULT 'applied',
    processed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_type_processed ON actions(action_type, processed_at DESC);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_today_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _scrub_str(value: Any) -> str:
    if value is None:
        return ""
    return redact_public_ips(str(value))


def _to_json_str(value: Any, default_json: str) -> str:
    if value is None:
        return default_json
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return default_json
        try:
            parsed = json.loads(stripped)
            return json.dumps(redact_data(parsed), ensure_ascii=False)
        except ValueError:
            return json.dumps(redact_public_ips(stripped), ensure_ascii=False)
    return json.dumps(redact_data(value), ensure_ascii=False)


def _from_json_str(raw: str, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except ValueError:
        return fallback


class StateStore:
    """SQLite WAL state persistence for leads, drills, runs, and mobile actions."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path_str = str(db_path)
        self._is_memory = self.db_path_str == ":memory:"
        if not self._is_memory:
            if not self.db_path_str.strip() or has_control_chars(self.db_path_str):
                raise ValueError("Invalid SQLite database path (empty or contains control characters)")
            db_p = Path(self.db_path_str)
            if (
                is_symlink_or_reparse(db_p)
                or is_symlink_or_reparse(db_p.parent)
                or has_symlink_or_reparse_ancestor(db_p)
            ):
                raise ValueError(f"Unsafe symlink/reparse SQLite database path refused: {db_p}")
            db_p.parent.mkdir(parents=True, exist_ok=True)
            if (
                is_symlink_or_reparse(db_p)
                or is_symlink_or_reparse(db_p.parent)
                or has_symlink_or_reparse_ancestor(db_p)
            ):
                raise ValueError(f"Unsafe symlink/reparse SQLite database path refused: {db_p}")

        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(
            self.db_path_str,
            timeout=30.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def __enter__(self) -> StateStore:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            if not self._closed:
                if exc_type is None:
                    self.commit()
                else:
                    with self._lock:
                        self._conn.rollback()
        finally:
            self.close()

    def commit(self) -> None:
        with self._lock:
            if not self._closed:
                self._conn.commit()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                try:
                    self._conn.close()
                finally:
                    self._closed = True

    def _require_open(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("StateStore connection is already closed.")
        return self._conn

    def upsert_lead(self, lead_dict: Dict[str, Any]) -> bool:
        """Insert or update a lead. Returns True if newly inserted, False if updated."""
        now = _utc_now_iso()
        platform = _scrub_str(lead_dict.get("platform") or "unknown").strip().lower()
        title = _scrub_str(lead_dict.get("title") or "").strip()
        url = _scrub_str(lead_dict.get("url") or "").strip()

        raw_hash_seed = url.lower() if url else f"{platform}|{title}|{lead_dict.get('lead_id', '')}"
        url_hash = _scrub_str(
            lead_dict.get("url_hash")
            or hashlib.sha256(raw_hash_seed.encode("utf-8")).hexdigest()[:32]
        )
        lead_id = _scrub_str(
            lead_dict.get("lead_id") or lead_dict.get("id") or url_hash[:24]
        ).strip()

        company_or_client = _scrub_str(lead_dict.get("company_or_client") or "").strip()
        location_or_budget = _scrub_str(lead_dict.get("location_or_budget") or "").strip()
        summary = _scrub_str(lead_dict.get("summary") or "").strip()
        skills_json = _to_json_str(
            lead_dict.get("skills") if "skills" in lead_dict else lead_dict.get("skills_json"),
            "[]",
        )
        matched_repos_json = _to_json_str(
            lead_dict.get("matched_repos")
            if "matched_repos" in lead_dict
            else lead_dict.get("matched_repos_json"),
            "[]",
        )
        raw_score = lead_dict.get("score")
        score = 0.0
        if raw_score is not None and not isinstance(raw_score, bool):
            try:
                cand_score = float(raw_score)
                if math.isfinite(cand_score):
                    score = cand_score
            except (TypeError, ValueError):
                score = 0.0
        pitch_ar = _scrub_str(lead_dict.get("pitch_ar") or "")
        pitch_en = _scrub_str(lead_dict.get("pitch_en") or "")
        pitch_draft = _scrub_str(
            lead_dict.get("pitch_draft") or pitch_en or pitch_ar or ""
        )
        requested_status = _scrub_str(lead_dict.get("status") or "new").strip().lower() or "new"
        raw_payload = lead_dict.get("raw") if "raw" in lead_dict else lead_dict.get("raw_json")
        if raw_payload is None:
            raw_payload = {
                k: v
                for k, v in lead_dict.items()
                if k not in {"raw", "raw_json", "skills_json", "matched_repos_json"}
            }
        raw_json = _to_json_str(raw_payload, "{}")

        with self._lock:
            conn = self._require_open()
            existing = conn.execute(
                "SELECT lead_id, status FROM leads WHERE lead_id = ? OR url_hash = ? LIMIT 1",
                (lead_id, url_hash),
            ).fetchone()

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO leads (
                        lead_id, url_hash, platform, title, url,
                        company_or_client, location_or_budget, summary,
                        skills_json, matched_repos_json, score,
                        pitch_draft, pitch_ar, pitch_en, status, raw_json,
                        first_seen, last_seen, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        lead_id,
                        url_hash,
                        platform,
                        title,
                        url,
                        company_or_client,
                        location_or_budget,
                        summary,
                        skills_json,
                        matched_repos_json,
                        score,
                        pitch_draft,
                        pitch_ar,
                        pitch_en,
                        requested_status,
                        raw_json,
                        now,
                        now,
                        now,
                    ),
                )
                conn.commit()
                return True

            existing_lead_id = str(existing["lead_id"])
            conn.execute(
                """
                UPDATE leads SET
                    platform = ?,
                    title = ?,
                    url = ?,
                    company_or_client = ?,
                    location_or_budget = ?,
                    summary = ?,
                    skills_json = ?,
                    matched_repos_json = ?,
                    score = ?,
                    pitch_draft = ?,
                    pitch_ar = ?,
                    pitch_en = ?,
                    raw_json = ?,
                    last_seen = ?,
                    updated_at = ?
                WHERE lead_id = ?
                """,
                (
                    platform,
                    title,
                    url,
                    company_or_client,
                    location_or_budget,
                    summary,
                    skills_json,
                    matched_repos_json,
                    score,
                    pitch_draft,
                    pitch_ar,
                    pitch_en,
                    raw_json,
                    now,
                    now,
                    existing_lead_id,
                ),
            )
            conn.commit()
            return False

    def list_recent_leads(
        self,
        limit: int = 20,
        status: Optional[str] = None,
        platform: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List recent leads ordered by last_seen DESC, score DESC."""
        safe_limit = max(1, int(limit))
        norm_status = _scrub_str(status).strip().lower() if status is not None else None
        norm_platform = _scrub_str(platform).strip().lower() if platform is not None else None

        with self._lock:
            conn = self._require_open()
            if norm_status is not None and norm_platform is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM leads
                    WHERE status = ? AND platform = ?
                    ORDER BY last_seen DESC, score DESC
                    LIMIT ?
                    """,
                    (norm_status, norm_platform, safe_limit),
                ).fetchall()
            elif norm_status is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM leads
                    WHERE status = ?
                    ORDER BY last_seen DESC, score DESC
                    LIMIT ?
                    """,
                    (norm_status, safe_limit),
                ).fetchall()
            elif norm_platform is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM leads
                    WHERE platform = ?
                    ORDER BY last_seen DESC, score DESC
                    LIMIT ?
                    """,
                    (norm_platform, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM leads
                    ORDER BY last_seen DESC, score DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["skills"] = _from_json_str(item.get("skills_json", "[]"), [])
            item["matched_repos"] = _from_json_str(item.get("matched_repos_json", "[]"), [])
            item["raw"] = _from_json_str(item.get("raw_json", "{}"), {})
            results.append(item)
        return results

    def mark_lead_status(self, lead_id: str, status: str) -> bool:
        """Update status of a lead by lead_id. Returns True if row updated."""
        clean_id = _scrub_str(lead_id).strip()
        clean_status = _scrub_str(status).strip().lower()
        if not clean_id or not clean_status:
            return False
        now = _utc_now_iso()
        with self._lock:
            conn = self._require_open()
            cur = conn.execute(
                "UPDATE leads SET status = ?, updated_at = ? WHERE lead_id = ?",
                (clean_status, now, clean_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def record_drill(self, drill_dict: Dict[str, Any]) -> int:
        """Persist a technical mastery drill and return its row id."""
        now = _utc_now_iso()
        drill_date = _scrub_str(
            drill_dict.get("drill_date") or drill_dict.get("date") or _utc_today_iso()
        ).strip()
        pillar = _scrub_str(drill_dict.get("pillar") or "").strip()
        topic = _scrub_str(
            drill_dict.get("topic") or drill_dict.get("title") or drill_dict.get("kata") or "daily_kata"
        ).strip()
        command = _scrub_str(drill_dict.get("command") or "").strip()

        raw_status = drill_dict.get("status")
        if "completed" in drill_dict:
            completed = 1 if bool(drill_dict["completed"]) else 0
        elif isinstance(raw_status, str) and raw_status.strip().lower() in {"pending", "skipped"}:
            completed = 0
        else:
            completed = 1

        status = _scrub_str(raw_status or ("completed" if completed else "pending")).strip().lower()
        source = _scrub_str(drill_dict.get("source") or "").strip()
        difficulty = _scrub_str(drill_dict.get("difficulty") or "medium").strip().lower()
        duration_minutes = int(drill_dict.get("duration_minutes") or 15)
        notes = _scrub_str(drill_dict.get("notes") or "")
        metadata_json = _to_json_str(
            drill_dict.get("metadata") if "metadata" in drill_dict else drill_dict.get("metadata_json"),
            "{}",
        )

        with self._lock:
            conn = self._require_open()
            cur = conn.execute(
                """
                INSERT INTO drills (
                    drill_date, pillar, topic, command, status, completed,
                    source, difficulty, duration_minutes, notes, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    drill_date,
                    pillar,
                    topic,
                    command,
                    status,
                    completed,
                    source,
                    difficulty,
                    duration_minutes,
                    notes,
                    metadata_json,
                    now,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_drills(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """Return practice history for rotation without exposing the connection."""
        with self._lock:
            rows = self._require_open().execute(
                "SELECT * FROM drills ORDER BY id DESC LIMIT ?", (max(1, int(limit)),)
            ).fetchall()
        return [dict(row) for row in rows]

    def ensure_daily_drill(self, drill: Dict[str, Any]) -> int:
        """Reuse today's planned topic; retries cannot add duplicate pending rows."""
        day = _scrub_str(drill.get("drill_date") or _utc_today_iso())
        topic = _scrub_str(drill.get("topic") or drill.get("title") or "daily_kata")
        with self._lock:
            conn = self._require_open()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT id FROM drills WHERE drill_date = ? AND topic = ? LIMIT 1",
                    (day, topic),
                ).fetchone()
                if row:
                    conn.commit()
                    return int(row["id"])
                return self.record_drill({**drill, "drill_date": day, "completed": False, "status": "pending"})
            except Exception:
                conn.rollback()
                raise

    def mark_drill_completed(self, drill_id: str) -> bool:
        """Complete only an existing planned drill identified by its row ID."""
        try:
            row_id = int(drill_id)
        except (ValueError, TypeError):
            return False
        with self._lock:
            conn = self._require_open()
            cur = conn.execute(
                "UPDATE drills SET completed = 1, status = ? WHERE id = ? AND completed = 0",
                ("completed", row_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def get_streak_stats(self, reference_date: Optional[str] = None) -> Dict[str, Any]:
        """Compute completed drill counts, current streak, and longest streak."""
        ref_str = reference_date or _utc_today_iso()
        ref_date = date.fromisoformat(ref_str)

        with self._lock:
            conn = self._require_open()
            total_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM drills WHERE completed = 1"
            ).fetchone()
            total_drills = int(total_row["cnt"]) if total_row else 0

            day_rows = conn.execute(
                """
                SELECT DISTINCT drill_date
                FROM drills
                WHERE completed = 1
                ORDER BY drill_date ASC
                """
            ).fetchall()

            window_start = (ref_date - timedelta(days=6)).isoformat()
            recent_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM drills
                WHERE completed = 1 AND drill_date >= ? AND drill_date <= ?
                """,
                (window_start, ref_date.isoformat()),
            ).fetchone()
            drills_last_7_days = int(recent_row["cnt"]) if recent_row else 0

        parsed_days: List[date] = []
        for row in day_rows:
            try:
                parsed_days.append(date.fromisoformat(str(row["drill_date"])))
            except ValueError:
                continue

        if not parsed_days:
            return {
                "total_drills": total_drills,
                "completed_days": 0,
                "current_streak": 0,
                "longest_streak": 0,
                "last_drill_date": None,
                "drills_last_7_days": drills_last_7_days,
            }

        day_set = set(parsed_days)
        longest_streak = 0
        running = 0
        prev_day: Optional[date] = None
        for d in parsed_days:
            if prev_day is not None and d == prev_day + timedelta(days=1):
                running += 1
            else:
                running = 1
            if running > longest_streak:
                longest_streak = running
            prev_day = d

        current_streak = 0
        cursor: Optional[date] = None
        if ref_date in day_set:
            cursor = ref_date
        elif (ref_date - timedelta(days=1)) in day_set:
            cursor = ref_date - timedelta(days=1)

        while cursor is not None and cursor in day_set:
            current_streak += 1
            cursor -= timedelta(days=1)

        return {
            "total_drills": total_drills,
            "completed_days": len(parsed_days),
            "current_streak": current_streak,
            "longest_streak": longest_streak,
            "last_drill_date": parsed_days[-1].isoformat(),
            "drills_last_7_days": drills_last_7_days,
        }

    def record_run(
        self,
        automation_name: str,
        status: str,
        summary: Union[str, Dict[str, Any]] = "",
        *,
        duration_ms: int = 0,
    ) -> int:
        """Record an automation execution run and return its row id."""
        now = _utc_now_iso()
        clean_name = _scrub_str(automation_name).strip()
        clean_status = _scrub_str(status).strip().lower()
        if isinstance(summary, dict):
            summary_json = json.dumps(redact_data(summary), ensure_ascii=False)
        else:
            summary_json = json.dumps(
                {"message": _scrub_str(summary)},
                ensure_ascii=False,
            )

        with self._lock:
            conn = self._require_open()
            cur = conn.execute(
                """
                INSERT INTO runs (
                    automation_name, started_at, finished_at, status, summary_json, duration_ms
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (clean_name, now, now, clean_status, summary_json, int(duration_ms)),
            )
            conn.commit()
            return int(cur.lastrowid)

    def list_recent_runs(
        self,
        automation_name: Optional[str] = None,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """List recent automation runs ordered by id DESC."""
        safe_limit = max(1, int(limit))
        with self._lock:
            conn = self._require_open()
            if automation_name is not None:
                clean_name = _scrub_str(automation_name).strip()
                rows = conn.execute(
                    """
                    SELECT * FROM runs
                    WHERE automation_name = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (clean_name, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM runs
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            parsed = _from_json_str(item.get("summary_json", "{}"), {})
            item["summary"] = (
                parsed.get("message", "")
                if isinstance(parsed, dict) and set(parsed.keys()) == {"message"}
                else parsed
            )
            results.append(item)
        return results

    def record_action(
        self,
        command_id: str,
        action_type: str,
        payload: Union[str, Dict[str, Any]] = "",
        *,
        target_id: str = "",
        source: str = "imap",
        status: str = "applied",
    ) -> bool:
        """Persist an idempotent [DAILY-ACTION] command. Returns True if newly inserted."""
        clean_cmd_id = _scrub_str(command_id).strip()
        clean_type = _scrub_str(action_type).strip().upper()
        clean_target = _scrub_str(target_id).strip()
        clean_source = _scrub_str(source).strip().lower()
        clean_status = _scrub_str(status).strip().lower()
        if isinstance(payload, dict):
            clean_payload = json.dumps(redact_data(payload), ensure_ascii=False)
        else:
            clean_payload = _scrub_str(payload)
        now = _utc_now_iso()

        with self._lock:
            conn = self._require_open()
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO actions (
                    command_id, action_type, target_id, payload, source, status, processed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_cmd_id,
                    clean_type,
                    clean_target,
                    clean_payload,
                    clean_source,
                    clean_status,
                    now,
                ),
            )
            conn.commit()
            return cur.rowcount > 0

    def has_action(self, command_id: str) -> bool:
        """Return True if command_id has already been recorded."""
        clean_cmd_id = _scrub_str(command_id).strip()
        with self._lock:
            conn = self._require_open()
            row = conn.execute(
                "SELECT 1 FROM actions WHERE command_id = ? LIMIT 1",
                (clean_cmd_id,),
            ).fetchone()
            return row is not None

    def list_recent_actions(self, limit: int = 20) -> List[Dict[str, Any]]:
        """List recent processed actions ordered by id DESC."""
        safe_limit = max(1, int(limit))
        with self._lock:
            conn = self._require_open()
            rows = conn.execute(
                "SELECT * FROM actions ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [dict(row) for row in rows]
