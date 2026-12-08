"""Public IPv4/IPv6 redaction and URL/credential log scrubbing."""

from __future__ import annotations

from functools import lru_cache
import ipaddress
import logging
import os
from pathlib import Path
import re
import stat
import tempfile
import traceback
from typing import Any, List, Tuple, Union

REDACTION_TOKEN = "[REDACTED-IP]"
CREDENTIAL_TOKEN = "[REDACTED-CREDENTIAL]"

_URL_SCHEME_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-"
)
_URL_AUTH_STOP_CHARS = frozenset("/?#\"'<> \t\r\n\v\f,;)]}")

_SECRET_KV_KEYS = (
    r"password|passwd|pwd|pass|app_pass(?:word)?|gmail_app_pass|proxy[_-]?pass(?:word)?|smtp[_-]?pass(?:word)?"
    r"|x[_-](?:goog[_-])?api[_-]key|x[_-]auth[_-]token|x[_-]csrf[_-]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token"
    r"|db[_-]?pass(?:word)?|api[_-]?key|apikey|access_token|refresh_token|auth_token|session_token|id_token"
    r"|csrf_token|client_secret|secret_key|private_key|token|secret"
)
_SECRET_KV_RE = re.compile(
    r"""(?i)((?:^|(?<=[\s(\[{,;\"'=]))--?(?:"""
    + _SECRET_KV_KEYS
    + r""")\b['"]?\s*(?:[:=]\s*|\s+(?!["']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?\[REDACTED-CREDENTIAL\]))|['"]?(?<![A-Za-z0-9_-])(?:"""
    + _SECRET_KV_KEYS
    + r""")\b['"]?\s*[:=]\s*|(?<=-)(?<!\bnon-)\b(?:"""
    + _SECRET_KV_KEYS
    + r""")\b['"]?\s*[:=]\s*(?=(?-i:["']?[^\s"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|["']?[A-Za-z0-9]{12,})))(?!["']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?\[REDACTED-CREDENTIAL\]["']?|%(?:\([^)\s]{1,64}\))?[#0\- +]{0,5}(?:\*|\d{1,4})?(?:\.(?:\*|\d{1,4}))?[hlL]?[diouxXeEfFgGcrsa](?![A-Za-z0-9_]))(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^\s,;}\]&)]+)"""
)
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(?i)(nonnumeric port:\s*['\"]?)((?!\[REDACTED(?:-CREDENTIAL)?\b)[^/'\"@\s]+@)"
)
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|(?<!-)\bBearer\s+"
    r"|(?<=-)\bbearer\s+(?=(?-i:[A-Za-z0-9._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED-CREDENTIAL\]|\[REDACTED-CREDENTIAL\])"
    r"[A-Za-z0-9._\-~+/=]+"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r"|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/\]}\"',;)\s]|$))([^\\/:*?\"<>|\r\n';\]\}),]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|[\]}\",;')\s]))([^/\r\n\s\"';<>\]\}),]+)"
)
_BRACKETED_IPV6_RE = re.compile(
    r"\[([0-9a-fA-F:.]{2,45}(?:%[A-Za-z0-9._-]+)?)\](?::(\d{1,5}))?"
)
_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9.])((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?![0-9A-Za-z]|\.\d)"
)
_IPV6_START_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:[23][0-9a-fA-F]{3}|[fF][cCdD][0-9a-fA-F]{2}|[fF][eE][0-9a-fA-F]{2}|[fF]{2}[0-9a-fA-F]{2}|0{1,4}):|::)"
)
_IPV6_8HEX_RE = re.compile(
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![A-Za-z0-9])"
)
_ZONE_RE = re.compile(r"%[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
_HEX_RE = re.compile(r"[0-9a-fA-F]{1,4}")
_IPV4_TAIL_RE = re.compile(
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![0-9A-Za-z]|\.\d)"
)


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid globally-routable public IPv4 or IPv6 address."""
    if not isinstance(ip_str, str):
        return False
    candidate = ip_str.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    if not candidate:
        return False
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _scrub_url_userinfo(text: str) -> str:
    """Single-pass O(N) URL user:pass@host scrubber using str.find('://')."""
    if "://" not in text or "@" not in text:
        return text
    n = len(text)
    out: List[str] = []
    pos = 0
    scheme_chars = _URL_SCHEME_CHARS
    stop_chars = _URL_AUTH_STOP_CHARS
    find = text.find

    while pos < n:
        idx = find("://", pos)
        if idx == -1:
            out.append(text[pos:])
            break

        s = idx
        while s > pos and text[s - 1] in scheme_chars:
            s -= 1
        while s < idx and not ("A" <= text[s] <= "Z" or "a" <= text[s] <= "z"):
            s += 1

        if s < idx:
            auth_start = idx + 3
            j = auth_start
            last_at = -1
            while j < n and text[j] not in stop_chars:
                if text[j] == "@":
                    last_at = j
                j += 1
            if last_at != -1 and ":" in text[auth_start:last_at]:
                out.append(text[pos:auth_start])
                out.append(f"{CREDENTIAL_TOKEN}@")
                pos = last_at + 1
                continue
            out.append(text[pos:j])
            pos = j
            continue

        out.append(text[pos : idx + 3])
        pos = idx + 3

    return "".join(out)


@lru_cache(maxsize=4096)
def _classify_ipv6(cand: str) -> int:
    """Return 2 if public IPv6, 1 if private/link-local/loopback/multicast/unspecified, 0 otherwise."""
    try:
        addr = ipaddress.ip_address(cand)
    except ValueError:
        return 0
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        mapped = addr.ipv4_mapped
        is_pub = bool(
            mapped.is_global
            and not mapped.is_private
            and not mapped.is_loopback
            and not mapped.is_link_local
            and not mapped.is_multicast
            and not mapped.is_reserved
            and not mapped.is_unspecified
        )
        return 2 if is_pub else 1
    is_pub = bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )
    if is_pub:
        return 2
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    ):
        return 1
    return 0


def _parse_ipv6_at(text: str, start: int, n: int) -> List[Tuple[int, int]]:
    """Parse bounded IPv6 candidates starting at `start`; returns (addr_end, full_end) pairs."""
    j = start
    groups = 0
    has_dc = False
    ends: List[int] = []

    if j + 1 < n and text[j : j + 2] == "::":
        has_dc = True
        j += 2
        ends.append(j)
        if j < n and text[j] == ":":
            if j + 1 >= n or not (text[j + 1].isascii() and text[j + 1].isalnum()):
                return [(j, j)]
            return []

    while groups < 8 and j < n:
        if (groups > 0 or has_dc) and (
            (groups <= 5 and has_dc) or (groups == 6 and not has_dc)
        ):
            m4 = _IPV4_TAIL_RE.match(text, j)
            if m4 is not None:
                ends.append(m4.end())
                break
        mh = _HEX_RE.match(text, j)
        if mh is None:
            break
        j = mh.end()
        if j < n and text[j].isascii() and text[j].isalnum():
            break
        groups += 1
        if has_dc:
            if groups <= 7:
                ends.append(j)
            if groups >= 7:
                break
        else:
            if groups == 8:
                ends.append(j)
                break
        if j >= n or text[j] != ":":
            break
        if j + 1 < n and text[j + 1] == ":":
            if has_dc:
                break
            has_dc = True
            j += 2
            if groups <= 7:
                ends.append(j)
            if j < n and text[j] == ":":
                break
        else:
            j += 1

    out: List[Tuple[int, int]] = []
    for e in ends:
        full_e = e
        if e < n and text[e] == "%":
            mz = _ZONE_RE.match(text, e)
            if mz is not None:
                full_e = mz.end()
        if full_e < n:
            ch = text[full_e]
            if ch.isascii() and ch.isalnum():
                continue
            if ch == "." and full_e + 1 < n and "0" <= text[full_e + 1] <= "9":
                if "." in text[start:e]:
                    continue
        out.append((e, full_e))
    return out


def _redact_bare_ipv6(text: str) -> str:
    """Linear-time O(N) bare public IPv6 scanner and redactor."""
    if ":" not in text:
        return text
    n = len(text)
    out: List[str] = []
    pos = 0
    search = _IPV6_START_RE.search
    match8 = _IPV6_8HEX_RE.match
    match_zone = _ZONE_RE.match

    while pos < n:
        m = search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start = m.start()
        if text[start : start + 3] == ":::":
            k = start + 3
            while k < n and text[k] == ":":
                k += 1
            out.append(text[pos:k])
            pos = k
            continue

        m8 = match8(text, start)
        if m8 is not None:
            addr_end = m8.end()
            full_end = addr_end
            if addr_end < n and text[addr_end] == "%":
                mz = match_zone(text, addr_end)
                if mz is not None:
                    full_end = mz.end()
            if full_end >= n or not (text[full_end].isascii() and text[full_end].isalnum()):
                cls = _classify_ipv6(text[start:addr_end])
                if cls == 2:
                    out.append(text[pos:start])
                    out.append(REDACTION_TOKEN)
                    pos = full_end
                    continue
                if cls == 1:
                    out.append(text[pos:full_end])
                    pos = full_end
                    continue
            out.append(text[pos : m.end()])
            pos = m.end()
            continue

        cands = _parse_ipv6_at(text, start, n)
        matched = False
        for addr_end, full_end in reversed(cands):
            cls = _classify_ipv6(text[start:addr_end])
            if cls == 2:
                out.append(text[pos:start])
                out.append(REDACTION_TOKEN)
                pos = full_end
                matched = True
                break
            if cls == 1:
                out.append(text[pos:full_end])
                pos = full_end
                matched = True
                break
        if not matched:
            out.append(text[pos : m.end()])
            pos = m.end()

    return "".join(out)


def redact_public_ips(text: str) -> str:
    """Scrub URL userinfo, secret key-values, and public IPv4/IPv6 literals from text."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""

    text = _scrub_url_userinfo(text)
    lowered = text.lower()
    if "nonnumeric port" in lowered:
        text = _NONNUMERIC_PORT_USERINFO_RE.sub(rf"\1{CREDENTIAL_TOKEN}@", text)
    if (
        "=" in text
        or ":" in text
        or "bearer" in lowered
        or "basic" in lowered
        or "token" in lowered
        or "apikey" in lowered
        or "api-key" in lowered
        or "authorization" in lowered
    ):
        if (
            "bearer" in lowered
            or "basic" in lowered
            or "token" in lowered
            or "apikey" in lowered
            or "api-key" in lowered
            or "authorization" in lowered
        ):
            text = _BEARER_RE.sub(rf"\1{CREDENTIAL_TOKEN}", text)
        if ("=" in text or ":" in text) and (
            "pass" in lowered or "pwd" in lowered or "token" in lowered or "secret" in lowered or "key" in lowered
        ):
            text = _SECRET_KV_RE.sub(rf"\1{CREDENTIAL_TOKEN}", text)
    if any(tok in text for tok in ("sk-", "gsk_", "pplx-", "nvapi-", "csk-", "AQ.", "SG.", "hf_", "github_pat_", "gh", "xox", "AIza", "AKIA")):
        text = _TOKEN_PREFIX_RE.sub(CREDENTIAL_TOKEN, text)
    if ":\\" in text or ":/" in text:
        text = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", text)
    if "/home/" in text:
        text = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", text)

    if "[" in text:
        text = _BRACKETED_IPV6_RE.sub(
            lambda m: (f"{REDACTION_TOKEN}:{m.group(2)}" if m.group(2) else REDACTION_TOKEN)
            if is_public_ip(m.group(1))
            else m.group(0),
            text,
        )
    text = _redact_bare_ipv6(text)
    if "." in text:
        text = _IPV4_RE.sub(
            lambda m: (f"{REDACTION_TOKEN}:{m.group(2)}" if m.group(2) else REDACTION_TOKEN)
            if is_public_ip(m.group(1))
            else m.group(0),
            text,
        )
    return text


def redact_data(obj: Any) -> Any:
    """Recursively scrub public IPs and credentials from strings, dicts, lists, and tuples."""
    if isinstance(obj, str):
        return redact_public_ips(obj)
    if isinstance(obj, dict):
        return {
            (redact_public_ips(k) if isinstance(k, str) else k): redact_data(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_data(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_data(item) for item in obj)
    return obj


def _scrub_log_arg(arg: Any) -> Any:
    """Scrub public IPs and credentials from logging args while preserving numeric/None primitives."""
    if arg is None or isinstance(arg, (bool, int, float)):
        return arg
    if isinstance(arg, str):
        return redact_public_ips(arg)
    if isinstance(arg, dict):
        return {
            (redact_public_ips(k) if isinstance(k, str) else _scrub_log_arg(k)): _scrub_log_arg(v)
            for k, v in arg.items()
        }
    if isinstance(arg, list):
        return [_scrub_log_arg(item) for item in arg]
    if isinstance(arg, tuple):
        return tuple(_scrub_log_arg(item) for item in arg)
    return redact_public_ips(str(arg))


class RedactingLogFilter(logging.Filter):
    """Logging filter that scrubs public IPs and credentials from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_public_ips(record.msg)
        else:
            record.msg = redact_public_ips(str(record.msg))
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    (redact_public_ips(k) if isinstance(k, str) else _scrub_log_arg(k)): _scrub_log_arg(v)
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(_scrub_log_arg(arg) for arg in record.args)
            else:
                record.args = _scrub_log_arg(record.args)
        if record.exc_text and isinstance(record.exc_text, str):
            record.exc_text = redact_public_ips(record.exc_text)
        elif (
            isinstance(record.exc_info, tuple)
            and len(record.exc_info) == 3
            and record.exc_info[0] is not None
        ):
            formatted_exc = "".join(traceback.format_exception(*record.exc_info)).rstrip("\r\n")
            record.exc_text = redact_public_ips(formatted_exc)
        return True


_DANGEROUS_REPARSE_TAGS = {0xA000000C, 0xA0000003}


def has_control_chars(value: str) -> bool:
    """Return True if value contains ASCII control characters (0x00-0x1f or 0x7f)."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def is_symlink_or_reparse(path: Union[str, Path]) -> bool:
    """Return True if path is invalid, unreadable, or a symlink/NTFS junction/mount."""
    if not isinstance(path, (str, Path, os.PathLike)):
        return True
    try:
        raw = os.fspath(path)
    except (TypeError, ValueError):
        return True
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        return True
    try:
        if os.path.islink(raw):
            return True
        st = os.lstat(raw)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag == 0 or tag in _DANGEROUS_REPARSE_TAGS
    return False


def has_symlink_or_reparse_ancestor(path: Union[str, Path]) -> bool:
    """Return True if *path* or any non-root ancestor directory is a symlink or NTFS junction."""
    if not isinstance(path, (str, Path)):
        return True
    raw = str(path)
    if not raw.strip() or has_control_chars(raw):
        return True
    try:
        candidate = Path(os.path.abspath(raw))
    except (OSError, ValueError):
        return True
    for check_path in (candidate, *candidate.parents):
        if check_path.parent == check_path:
            continue
        if is_symlink_or_reparse(check_path):
            return True
    return False


def atomic_write_text(path: Union[str, Path], content: str, encoding: str = "utf-8") -> Path:
    """Write text atomically while rejecting control chars and symlink/reparse targets."""
    raw = str(path)
    if not raw.strip() or has_control_chars(raw):
        raise ValueError("Invalid output path (empty or contains control characters)")
    target = Path(path)
    if is_symlink_or_reparse(target.parent) or has_symlink_or_reparse_ancestor(target):
        raise ValueError(f"Unsafe symlink/reparse parent directory refused: {target.parent}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse(target.parent) or has_symlink_or_reparse_ancestor(target.parent):
        raise ValueError(f"Unsafe symlink/reparse parent directory refused: {target.parent}")
    if is_symlink_or_reparse(target):
        raise ValueError(f"Unsafe symlink/reparse target refused: {target}")

    fd, tmp_name = tempfile.mkstemp(prefix=".da_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if is_symlink_or_reparse(target) or has_symlink_or_reparse_ancestor(target):
            raise ValueError(f"Unsafe symlink/reparse target refused: {target}")
        os.replace(tmp_path, target)
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    return target


def read_safe_text_file(
    path: Union[str, Path],
    *,
    max_bytes: int = 2 * 1024 * 1024,
    encoding: str = "utf-8",
    errors: str = "strict",
    truncate: bool = False,
    label: str = "input file",
) -> str:
    """Safely read a regular local text file with symlink/reparse, S_ISREG, and TOCTOU-free size bounds."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if not isinstance(path, (str, Path)):
        raise ValueError(f"Invalid {label} path")
    raw = str(path)
    if not raw.strip() or has_control_chars(raw):
        raise ValueError(f"Invalid {label} path (empty or contains control characters)")
    target = Path(raw)
    if is_symlink_or_reparse(target) or has_symlink_or_reparse_ancestor(target):
        raise ValueError(f"Unsafe symlink/reparse {label} refused: {target}")
    st_pre = os.lstat(target)
    st_pre_mode = getattr(st_pre, "st_mode", None)
    if st_pre_mode is not None and not stat.S_ISREG(st_pre_mode):
        raise ValueError(f"{label} is not a regular file: {target}")
    st_effective = target.stat()
    st_eff_mode = getattr(st_effective, "st_mode", None)
    if st_eff_mode is not None and not stat.S_ISREG(st_eff_mode):
        raise ValueError(f"{label} is not a regular file: {target}")
    if not truncate and (st_pre.st_size > max_bytes or st_effective.st_size > max_bytes):
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
    if is_symlink_or_reparse(target) or has_symlink_or_reparse_ancestor(target):
        raise ValueError(f"Unsafe symlink/reparse {label} refused: {target}")
    with open(target, "rb") as fh:
        st_fd = os.fstat(fh.fileno())
        if not stat.S_ISREG(st_fd.st_mode):
            raise ValueError(f"{label} is not a regular file: {target}")
        pre_ino = getattr(st_pre, "st_ino", 0)
        fd_ino = getattr(st_fd, "st_ino", 0)
        pre_dev = getattr(st_pre, "st_dev", 0)
        fd_dev = getattr(st_fd, "st_dev", 0)
        if pre_ino and fd_ino and (pre_ino != fd_ino or pre_dev != fd_dev):
            raise ValueError(f"{label} modified concurrently during open: {target}")
        fd_size = getattr(st_fd, "st_size", 0)
        if not truncate and isinstance(fd_size, int) and not isinstance(fd_size, bool) and fd_size > max_bytes:
            raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
        data = fh.read(max_bytes if truncate else max_bytes + 1)
    if not truncate and len(data) > max_bytes:
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
    if truncate:
        data = data[:max_bytes]
    return data.decode(encoding, errors=errors)
