"""Pure-stdlib .env loader that never logs or exposes secret values."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, Iterable, Optional

from daily_automations.core.ip_redactor import (
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    read_safe_text_file,
)

_EXPORT_PREFIX_RE = re.compile(r"^\s*export\s+")
_INLINE_COMMENT_RE = re.compile(r"(?<!\s)\s+#.*$")
_MAX_ENV_BYTES = 1_048_576


def _discover_env_path() -> Optional[Path]:
    """Locate .env in CWD, workspace root, or package root without reading secrets."""
    resolved_file = Path(__file__).resolve()
    candidates = [Path.cwd() / ".env"]
    if len(resolved_file.parents) > 4:
        candidates.append(resolved_file.parents[4] / ".env")
    if len(resolved_file.parents) > 3:
        candidates.append(resolved_file.parents[3] / ".env")
    for candidate in candidates:
        if (
            not is_symlink_or_reparse(candidate)
            and not has_symlink_or_reparse_ancestor(candidate)
            and candidate.is_file()
        ):
            return candidate
    return None


def _parse_env_value(raw_value: str) -> str:
    """Parse quoted or unquoted .env value cleanly."""
    stripped = raw_value.strip()
    if stripped.startswith('"'):
        chars = []
        i = 1
        escaped = False
        closing_idx = -1
        while i < len(stripped):
            ch = stripped[i]
            if escaped:
                if ch == "\\":
                    chars.append("\\")
                elif ch == '"':
                    chars.append('"')
                elif ch == "n":
                    chars.append("\n")
                elif ch == "r":
                    chars.append("\r")
                elif ch == "t":
                    chars.append("\t")
                else:
                    chars.append("\\" + ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                closing_idx = i
                break
            else:
                chars.append(ch)
            i += 1
        if closing_idx != -1:
            trailing = stripped[closing_idx + 1 :].strip()
            if not trailing or trailing.startswith("#"):
                return "".join(chars)
    if stripped.startswith("'"):
        closing_idx = stripped.find("'", 1)
        if closing_idx != -1:
            trailing = stripped[closing_idx + 1 :].strip()
            if not trailing or trailing.startswith("#"):
                return stripped[1:closing_idx]
    if not stripped or stripped.startswith("#"):
        return ""
    return _INLINE_COMMENT_RE.sub("", stripped).strip()


def load_env(env_path: Optional[Path] = None, *, override: bool = False) -> Dict[str, str]:
    """Parse a .env file using pure stdlib and populate os.environ safely.

    Never logs, prints, or includes secret values in exception messages.
    """
    if env_path is not None:
        raw_env = str(env_path)
        if not raw_env.strip() or has_control_chars(raw_env):
            raise ValueError("Invalid .env path (empty or contains control characters)")
        resolved_path = Path(env_path)
    else:
        resolved_path = _discover_env_path()
    if resolved_path is None:
        return {}
    if is_symlink_or_reparse(resolved_path) or has_symlink_or_reparse_ancestor(resolved_path):
        raise ValueError(f"Unsafe symlink/reparse .env path refused: {resolved_path}")
    if not resolved_path.is_file():
        return {}
    raw_text = read_safe_text_file(
        resolved_path,
        max_bytes=_MAX_ENV_BYTES,
        encoding="utf-8-sig",
        label=".env file",
    )
    parsed: Dict[str, str] = {}
    for raw_line in raw_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            line = _EXPORT_PREFIX_RE.sub("", line, count=1)
            if "=" not in line:
                continue
            raw_key, raw_value = line.split("=", 1)
            key = raw_key.strip()
            if not key or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
                continue
            value = _parse_env_value(raw_value)
            parsed[key] = value
            if override or key not in os.environ:
                os.environ[key] = value

    return parsed


def mask_env_summary(keys: Iterable[str]) -> Dict[str, str]:
    """Return a masked presence summary for requested environment keys."""
    summary: Dict[str, str] = {}
    for key in keys:
        val = os.environ.get(key, "")
        summary[key] = f"set(len={len(val)})" if val else "unset"
    return summary
