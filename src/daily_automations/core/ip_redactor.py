"""Public IPv4/IPv6 redaction and URL/credential log scrubbing."""

from __future__ import annotations

from functools import lru_cache
import ipaddress
import logging
import re
import traceback
from typing import Any, List, Tuple

REDACTION_TOKEN = "[REDACTED-IP]"
CREDENTIAL_TOKEN = "[REDACTED-CREDENTIAL]"

_URL_SCHEME_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-"
)
_URL_AUTH_STOP_CHARS = frozenset("/?#\"'<> \t\r\n\v\f,;)]}")

_SECRET_KV_RE = re.compile(
    r"""(?i)(['"]?(?:--|\b)(?:password|passwd|pass|app_pass(?:word)?|gmail_app_pass|x-goog-api-key|x-api-key|api[_-]?key|apikey|access_token|refresh_token|auth_token|client_secret|secret_key|token|secret)\b['"]?\s*[:=]\s*)(?!["']?\[REDACTED-CREDENTIAL\]["']?|%(?:\([^)\s]{1,64}\))?[#0\- +]{0,5}(?:\*|\d{1,4})?(?:\.(?:\*|\d{1,4}))?[hlL]?[diouxXeEfFgGcrsa](?![A-Za-z0-9_]))(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^\s,;}\]&]+)"""
)
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|\bBearer\s+"
    r"|\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token)\s+\[REDACTED-CREDENTIAL\]|\[REDACTED-CREDENTIAL\])"
    r"[A-Za-z0-9._\-+/=]+"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r"|SG\.[A-Za-z0-9._-]{12,}"
    r"|hf_[A-Za-z0-9]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n';]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$))([^/\r\n\s\"';<>]+)"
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
    if "=" in text or ":" in text or "bearer" in text.lower() or "basic" in text.lower() or "token" in text.lower() or "authorization" in text.lower():
        lowered = text.lower()
        if ("=" in text or ":" in text) and (
            "pass" in lowered or "token" in lowered or "secret" in lowered or "key" in lowered
        ):
            text = _SECRET_KV_RE.sub(rf"\1{CREDENTIAL_TOKEN}", text)
        if "bearer" in lowered or "basic" in lowered or "token" in lowered or "authorization" in lowered:
            text = _BEARER_RE.sub(rf"\1{CREDENTIAL_TOKEN}", text)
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
