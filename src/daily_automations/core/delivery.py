"""Gmail SMTP/IMAP delivery, dark-slate mobile HTML hub, and pre-flight HTTP server."""

from __future__ import annotations

import argparse
import email
import hashlib
import html
import imaplib
import ipaddress
import logging
import re
import smtplib
import socket
import ssl
import threading
from datetime import datetime, timezone
from email.header import decode_header
from email.message import EmailMessage, Message
from email.utils import getaddresses
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse, urlsplit

from daily_automations.core.config import AppConfig
from daily_automations.core.ip_redactor import (
    CREDENTIAL_TOKEN,
    atomic_write_text,
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    redact_data,
    redact_public_ips,
)
from daily_automations.core.storage import StateStore

logger = logging.getLogger(__name__)

_ACTION_RE = re.compile(
    r"\b(APPLIED|SKIP|DRILL_DONE)\s+([A-Za-z0-9_.:-]+)\b",
    re.IGNORECASE,
)
_QUOTED_BREAK_RE = re.compile(
    r"^(?:On .+ wrote:|-----Original Message-----|From:\s+.+|Sent:\s+.+)$",
    re.IGNORECASE,
)


def _scrub_secret_and_ips(text: str, secret: str = "") -> str:
    cleaned = redact_public_ips(text or "")
    if secret and secret in cleaned:
        cleaned = cleaned.replace(secret, CREDENTIAL_TOKEN)
    return cleaned


def _esc(value: Any) -> str:
    return html.escape(redact_public_ips("" if value is None else str(value)), quote=True)


def _safe_url(url: Any) -> str:
    raw_orig = str(url or "").strip()
    low = raw_orig.lower()
    if (
        not raw_orig
        or any(c in raw_orig for c in ("\r", "\n", "\x00", "\t"))
        or any(tok in low for tok in ("%0d", "%0a", "%00", "%09"))
    ):
        return "#"
    parse_in = raw_orig.replace("[REDACTED-IP]", "redacted-ip.invalid")
    try:
        parsed = urlparse(parse_in)
        port_val = parsed.port
    except ValueError:
        return "#"
    if port_val is not None and not (1 <= port_val <= 65535):
        return "#"
    if parsed.scheme.lower() in {"http", "https", "mailto"}:
        return html.escape(redact_public_ips(raw_orig), quote=True)
    return "#"


def _decode_mime_header(value: Optional[str]) -> str:
    if not value:
        return ""
    parts: List[str] = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                parts.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts).strip()


def _extract_plain_text(msg: Message) -> str:
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            disp = str(part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    charset = part.get_content_charset() or "utf-8"
                    try:
                        return payload.decode(charset, errors="replace")
                    except LookupError:
                        return payload.decode("utf-8", errors="replace")
        return ""
    payload = msg.get_payload(decode=True)
    if isinstance(payload, bytes):
        charset = msg.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")
    raw = msg.get_payload()
    return str(raw) if raw is not None else ""


def _strip_quoted_reply_lines(body: str) -> str:
    kept: List[str] = []
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith(">"):
            continue
        if _QUOTED_BREAK_RE.match(stripped):
            break
        kept.append(line)
    return "\n".join(kept)


def send_gmail_digest(
    config: AppConfig,
    subject: str,
    html_body: str,
    text_body: str,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Send an IP-scrubbed multipart Gmail digest via SMTP_SSL(465)."""
    secret = config.gmail_app_pass or ""
    safe_subject = re.sub(r"[\r\n]+", " ", _scrub_secret_and_ips(subject, secret)).strip()
    safe_html = _scrub_secret_and_ips(html_body, secret)
    safe_text = _scrub_secret_and_ips(text_body, secret)
    safe_user = re.sub(r"[\r\n]+", " ", _scrub_secret_and_ips(config.gmail_user or "", secret)).strip()

    msg = EmailMessage()
    msg["Subject"] = safe_subject
    msg["From"] = safe_user or "daily-automations@localhost"
    msg["To"] = safe_user or "daily-automations@localhost"
    if safe_user:
        msg["Reply-To"] = safe_user
    msg.set_content(safe_text, subtype="plain", charset="utf-8")
    msg.add_alternative(safe_html, subtype="html", charset="utf-8")

    if dry_run:
        return {
            "status": "dry_run",
            "sent": False,
            "to": safe_user,
            "subject": safe_subject,
            "text_preview": safe_text[:500],
            "html_length": len(safe_html),
            "text_length": len(safe_text),
        }

    if not config.gmail_user or not config.gmail_app_pass:
        return {
            "status": "error",
            "sent": False,
            "error": "Missing GMAIL_USER or GMAIL_APP_PASS",
        }

    try:
        ctx = ssl.create_default_context()
        if config.gmail_smtp_port == 587:
            with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ctx)
                smtp.ehlo()
                smtp.login(config.gmail_user, config.gmail_app_pass)
                smtp.send_message(msg)
        elif config.gmail_smtp_port == 465:
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=30, context=ctx) as smtp:
                smtp.login(config.gmail_user, config.gmail_app_pass)
                smtp.send_message(msg)
        else:
            raise ValueError("GMAIL_SMTP_PORT must be 465 (TLS) or 587 (STARTTLS)")
        return {
            "status": "sent",
            "sent": True,
            "to": safe_user,
            "subject": safe_subject,
            "html_length": len(safe_html),
            "text_length": len(safe_text),
        }
    except Exception as exc:
        safe_err = _scrub_secret_and_ips(str(exc), secret)
        return {
            "status": "error",
            "sent": False,
            "error": safe_err,
        }


def poll_daily_actions(
    config: AppConfig,
    dry_run: bool = False,
    state_store: Optional[StateStore] = None,
    self_only: bool = True,
) -> List[Dict[str, Any]]:
    """Read-only IMAP poll strictly scoped to SUBJECT '[DAILY-ACTION]' messages."""
    if dry_run or not config.gmail_user or not config.gmail_app_pass:
        return []

    actions: List[Dict[str, Any]] = []
    seen_ids = set()
    imap: Optional[imaplib.IMAP4_SSL] = None
    try:
        ctx = ssl.create_default_context()
        imap = imaplib.IMAP4_SSL("imap.gmail.com", 993, ssl_context=ctx, timeout=30)
        imap.login(config.gmail_user, config.gmail_app_pass)
        typ, _ = imap.select("INBOX", readonly=True)
        if typ != "OK":
            return []

        typ, data = imap.search(None, '(SUBJECT "[DAILY-ACTION]")')
        if typ != "OK" or not data or not data[0]:
            return []

        msg_ids = data[0].split()
        expected_sender = config.gmail_user.strip().lower()

        for msg_num in msg_ids:
            ftyp, msg_data = imap.fetch(msg_num, "(BODY.PEEK[])")
            if ftyp != "OK" or not msg_data:
                continue

            raw_bytes: Optional[bytes] = None
            for item in msg_data:
                if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
                    raw_bytes = item[1]
                    break
            if raw_bytes is None:
                continue

            parsed_msg = email.message_from_bytes(raw_bytes)
            subject = _decode_mime_header(parsed_msg.get("Subject"))
            if "[daily-action]" not in subject.lower():
                continue

            from_headers = [_decode_mime_header(h) for h in parsed_msg.get_all("From", [])]
            addrs = getaddresses(from_headers) if from_headers else []
            if self_only and expected_sender:
                if len(addrs) != 1 or addrs[0][1].strip().lower() != expected_sender:
                    continue
            sender_addr = addrs[0][1].strip().lower() if len(addrs) == 1 else ""

            date_hdr = _decode_mime_header(parsed_msg.get("Date"))
            msg_id_hdr = _decode_mime_header(parsed_msg.get("Message-ID"))
            clean_body = _strip_quoted_reply_lines(_extract_plain_text(parsed_msg))

            match = _ACTION_RE.search(subject) or _ACTION_RE.search(clean_body)
            if not match:
                continue

            action_type = match.group(1).upper()
            target_id = match.group(2).strip()
            seed = f"{msg_id_hdr or date_hdr}|{action_type}|{target_id}"
            command_id = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]

            if command_id in seen_ids:
                continue
            seen_ids.add(command_id)

            safe_subject = redact_public_ips(subject)
            safe_sender = redact_public_ips(sender_addr or " ".join(h for h in from_headers if h))
            safe_date = redact_public_ips(date_hdr)

            if state_store is not None:
                if state_store.has_action(command_id):
                    continue
                inserted = state_store.record_action(
                    command_id=command_id,
                    action_type=action_type,
                    payload={"subject": safe_subject, "received_at": safe_date},
                    target_id=target_id,
                    source="imap",
                    status="applied",
                )
                if not inserted:
                    continue
                if action_type == "APPLIED":
                    state_store.mark_lead_status(target_id, "applied")
                elif action_type == "SKIP":
                    state_store.mark_lead_status(target_id, "skipped")
                elif action_type == "DRILL_DONE":
                    state_store.mark_drill_completed(target_id)

            actions.append(
                {
                    "command_id": command_id,
                    "action_type": action_type,
                    "target_id": redact_public_ips(target_id),
                    "raw_subject": safe_subject,
                    "sender": safe_sender,
                    "received_at": safe_date,
                }
            )
    except Exception as exc:
        logger.warning(
            "IMAP poll_daily_actions failed: %s",
            _scrub_secret_and_ips(str(exc), config.gmail_app_pass or ""),
        )
        return []
    finally:
        if imap is not None:
            try:
                imap.logout()
            except Exception:
                pass

    return actions


def _build_mailto_href(gmail_user: str, action: str, target_id: str) -> str:
    scrubbed_target = redact_public_ips(str(target_id or "item"))
    clean_target = re.sub(r"[^A-Za-z0-9_.:-]", "", scrubbed_target) or "item"
    subj = quote(f"[DAILY-ACTION] {action} {clean_target}")
    body = quote(f"Automated mobile confirmation: {action} {clean_target}")
    recipient = quote(redact_public_ips(gmail_user.strip()), safe="@") if gmail_user else ""
    return f"mailto:{recipient}?subject={subj}&body={body}"


def _render_lead_cards(r1_data: Optional[Dict[str, Any]], gmail_user: str) -> str:
    if not r1_data or not r1_data.get("leads"):
        return (
            '<div class="empty-state" data-en="No R1 Opportunity Radar data generated yet. Run r1-radar to populate today\'s leads." '
            'data-ar="لا توجد بيانات لرادار الفرص الصباحي بعد. قم بتشغيل r1-radar لعرض الفرص.">'
            "No R1 Opportunity Radar data generated yet. Run <code>r1-radar</code> to populate today's leads."
            "</div>"
        )

    cards: List[str] = []
    for idx, lead in enumerate(r1_data.get("leads", [])):
        lead_id = str(lead.get("lead_id") or f"lead_{idx + 1}")
        title = _esc(lead.get("title") or "Untitled Opportunity")
        platform = _esc(str(lead.get("platform") or "platform").upper())
        company = _esc(lead.get("company_or_client") or "")
        budget = _esc(lead.get("location_or_budget") or "")
        score = _esc(lead.get("score") if lead.get("score") is not None else "0")
        url_href = _safe_url(lead.get("url") or "#")
        summary = _esc(lead.get("summary") or "")
        matched = ", ".join(_esc(r) for r in (lead.get("matched_repos") or [])) or "workspace-toolkit"
        pitch_ar = _esc(lead.get("pitch_ar") or "")
        pitch_en = _esc(lead.get("pitch_en") or lead.get("pitch_draft") or "")
        snippet_id = f"pitch-snippet-{idx}"
        combined_pitch = pitch_ar if pitch_ar else pitch_en
        if pitch_ar and pitch_en and pitch_ar != pitch_en:
            combined_pitch = f"{pitch_en}\n\n---\n\n{pitch_ar}"

        applied_href = _safe_url(_build_mailto_href(gmail_user, "APPLIED", lead_id))
        skip_href = _safe_url(_build_mailto_href(gmail_user, "SKIP", lead_id))

        meta_parts = [p for p in [company, budget, f"Score: {score}"] if p]
        meta_line = " • ".join(meta_parts)

        cards.append(
            f"""
            <article class="subcard">
              <div class="subcard-head">
                <span class="badge badge-blue">{platform}</span>
                <span class="badge badge-muted" dir="ltr">{_esc(lead_id)}</span>
              </div>
              <h3 class="item-title" dir="auto">
                <a href="{url_href}" target="_blank" rel="noopener noreferrer">{title}</a>
              </h3>
              <p class="meta" dir="auto">{meta_line}</p>
              <p class="summary" dir="auto">{summary}</p>
              <p class="matched" dir="ltr"><strong>Repos:</strong> {matched}</p>
              <pre id="{_esc(snippet_id)}" class="snippet" dir="auto">{combined_pitch}</pre>
              <div class="actions-row">
                <button type="button" class="btn btn-copy" onclick="copyText('{_esc(snippet_id)}')"
                        data-en="Copy Pitch" data-ar="نسخ العرض">Copy Pitch</button>
                <a class="btn btn-open" href="{url_href}" target="_blank" rel="noopener noreferrer"
                   data-en="Open Lead" data-ar="فتح الفرصة">Open Lead</a>
                <a class="btn btn-success" href="{applied_href}"
                   data-en="✅ Applied" data-ar="✅ تم التقديم">✅ Applied</a>
                <a class="btn btn-warn" href="{skip_href}"
                   data-en="⏭️ Skip" data-ar="⏭️ تخطي">⏭️ Skip</a>
              </div>
            </article>
            """
        )
    return "\n".join(cards)


def _render_r2_panel(r2_data: Optional[Dict[str, Any]], gmail_user: str) -> str:
    if not r2_data:
        return (
            '<div class="empty-state" data-en="No R2 Technical Mastery data generated yet. Run r2-mastery to populate repo pulse &amp; daily kata." '
            'data-ar="لا توجد بيانات للإتقان التقني المسائي بعد. قم بتشغيل r2-mastery لعرض التحدي اليومي.">'
            "No R2 Technical Mastery data generated yet. Run <code>r2-mastery</code> to populate repo pulse &amp; daily kata."
            "</div>"
        )

    kata = r2_data.get("kata") or {}
    drill_id = str(kata.get("drill_id") or kata.get("id") or datetime.now(timezone.utc).strftime("%Y%m%d"))
    kata_topic = _esc(kata.get("topic") or kata.get("title") or "Daily 15-Min Mastery Drill")
    kata_pillar = _esc(kata.get("pillar") or "Automation & Security")
    kata_cmd = _esc(kata.get("command") or "")
    streak = r2_data.get("streak") or {}
    current_streak = _esc(streak.get("current_streak", 0))
    longest_streak = _esc(streak.get("longest_streak", 0))

    repos_summary = _esc(r2_data.get("repo_summary") or "")
    host_summary = _esc(r2_data.get("host_summary") or "")
    cve = r2_data.get("cve") or {}
    cve_id = _esc(cve.get("id") or "")
    cve_desc = _esc(cve.get("summary") or "")

    drill_done_href = _safe_url(_build_mailto_href(gmail_user, "DRILL_DONE", drill_id))

    cmd_block = (
        f'<pre id="kata-cmd-snippet" class="snippet" dir="ltr">{kata_cmd}</pre>'
        if kata_cmd
        else ""
    )
    copy_btn = (
        '<button type="button" class="btn btn-copy" onclick="copyText(\'kata-cmd-snippet\')" '
        'data-en="Copy Command" data-ar="نسخ الأمر">Copy Command</button>'
        if kata_cmd
        else ""
    )
    cve_block = (
        f'<div class="cve-box"><strong dir="ltr">{cve_id}</strong>: <span dir="auto">{cve_desc}</span></div>'
        if cve_id or cve_desc
        else ""
    )

    return f"""
    <article class="subcard">
      <div class="subcard-head">
        <span class="badge badge-green">{kata_pillar}</span>
        <span class="badge badge-gold" dir="ltr">Streak: {current_streak}d (Best: {longest_streak}d)</span>
      </div>
      <h3 class="item-title" dir="auto">{kata_topic}</h3>
      {f'<p class="summary" dir="auto">{repos_summary}</p>' if repos_summary else ''}
      {f'<p class="meta" dir="auto">{host_summary}</p>' if host_summary else ''}
      {cve_block}
      {cmd_block}
      <div class="actions-row">
        {copy_btn}
        <a class="btn btn-success" href="{drill_done_href}"
           data-en="✅ Drill Done" data-ar="✅ تم التمرين">✅ Drill Done</a>
      </div>
    </article>
    """


def render_mobile_hub(
    r1_data: Optional[Dict[str, Any]],
    r2_data: Optional[Dict[str, Any]],
    output_path: Path,
    gmail_user: str = "",
) -> Path:
    """Render a dark-slate, responsive, bilingual mobile+laptop HTML hub."""
    out_path = Path(output_path)
    if has_symlink_or_reparse_ancestor(out_path):
        raise ValueError(f"Unsafe symlink/reparse parent directory refused: {out_path.parent}")

    safe_r1 = redact_data(r1_data) if r1_data is not None else None
    safe_r2 = redact_data(r2_data) if r2_data is not None else None
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    r1_html = _render_lead_cards(safe_r1, gmail_user)
    r2_html = _render_r2_panel(safe_r2, gmail_user)

    full_html = f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Daily Automations Hub</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card: #1e293b;
      --subcard: #0f1624;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --blue: #38bdf8;
      --green: #34d399;
      --gold: #fbbf24;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Tahoma, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      padding: 16px;
      -webkit-font-smoothing: antialiased;
      text-rendering: optimizeLegibility;
    }}
    .container {{
      max-width: 1200px;
      margin: 0 auto;
    }}
    .topbar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px 20px;
      margin-bottom: 18px;
      box-shadow: 0 6px 20px rgba(2, 6, 23, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.04);
    }}
    .topbar h1 {{
      margin: 0;
      font-size: 1.35rem;
      color: var(--blue);
      text-wrap: balance;
    }}
    .topbar .subtitle {{
      margin: 4px 0 0;
      font-size: 0.88rem;
      color: var(--muted);
      font-variant-numeric: tabular-nums;
      text-wrap: pretty;
    }}
    .grid {{
      display: grid;
      grid-template-columns: 1fr;
      gap: 18px;
    }}
    @media (min-width: 900px) {{
      .grid {{
        grid-template-columns: 1fr 1fr;
        align-items: start;
      }}
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px;
      box-shadow: 0 6px 20px rgba(2, 6, 23, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.04);
    }}
    .card h2 {{
      margin: 0 0 14px;
      font-size: 1.15rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 10px;
      text-wrap: balance;
    }}
    .subcard {{
      background: var(--subcard);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px;
      margin-bottom: 14px;
    }}
    .subcard:last-child {{ margin-bottom: 0; }}
    .subcard-head {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 8px;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      border: 1px solid var(--border);
      font-variant-numeric: tabular-nums;
    }}
    .badge-blue {{ color: var(--blue); }}
    .badge-green {{ color: var(--green); }}
    .badge-gold {{ color: var(--gold); }}
    .badge-muted {{ color: var(--muted); }}
    .item-title {{
      margin: 6px 0;
      font-size: 1.05rem;
      text-wrap: balance;
    }}
    .item-title a {{
      color: var(--text);
      text-decoration: none;
    }}
    .meta {{
      color: var(--muted);
      font-size: 0.85rem;
      margin: 4px 0 8px;
      font-variant-numeric: tabular-nums;
      text-wrap: pretty;
    }}
    .summary {{
      font-size: 0.93rem;
      margin: 6px 0 10px;
      text-wrap: pretty;
    }}
    .matched {{
      font-size: 0.85rem;
      color: var(--green);
      margin: 6px 0;
    }}
    .cve-box {{
      background: rgba(251, 191, 36, 0.08);
      border: 1px solid rgba(251, 191, 36, 0.35);
      border-radius: 8px;
      padding: 10px;
      margin: 10px 0;
      font-size: 0.88rem;
    }}
    .snippet {{
      background: #090e1a;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-size: 0.84rem;
      white-space: pre-wrap;
      word-break: break-word;
      overflow-x: auto;
      margin: 10px 0;
    }}
    .actions-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 10px;
    }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--card);
      color: var(--text);
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      transition-property: border-color, color, background-color, transform;
      transition-duration: 140ms;
      transition-timing-function: cubic-bezier(0.2, 0, 0, 1);
    }}
    .btn:active {{ transform: scale(0.96); }}
    .btn:focus-visible, .item-title a:focus-visible {{
      outline: 2px solid var(--blue);
      outline-offset: 2px;
    }}
    @media (hover: hover) and (pointer: fine) {{
      .item-title a:hover {{ color: var(--blue); text-decoration: underline; }}
      .btn:hover {{ border-color: var(--blue); }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .btn {{ transition: none; }}
      .btn:active {{ transform: none; }}
    }}
    .btn-success {{ border-color: var(--green); color: var(--green); }}
    .btn-warn {{ border-color: var(--gold); color: var(--gold); }}
    .btn-open {{ border-color: var(--blue); color: var(--blue); }}
    .empty-state {{
      color: var(--muted);
      padding: 16px;
      border: 1px dashed var(--border);
      border-radius: 8px;
      font-size: 0.92rem;
    }}
    #toast {{
      position: fixed;
      bottom: 20px;
      right: 20px;
      background: var(--green);
      color: #090e1a;
      padding: 10px 16px;
      border-radius: 8px;
      font-weight: 700;
      display: none;
      z-index: 9999;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div>
        <h1 data-en="Daily Automations Hub" data-ar="مركز الأتمتة اليومي">Daily Automations Hub</h1>
        <p class="subtitle">Updated: {_esc(generated_at)} • 09:00 R1 | 17:00 Career Review | 20:30 R2</p>
      </div>
      <button type="button" id="lang-toggle" class="btn" onclick="toggleLang()">AR / EN</button>
    </header>

    <main class="grid">
      <section class="card">
        <h2 data-en="R1 — Morning Opportunity Radar (09:00)" data-ar="R1 — رادار الفرص الصباحي (09:00)">
          R1 — Morning Opportunity Radar (09:00)
        </h2>
        {r1_html}
      </section>

      <section class="card">
        <h2 data-en="R2 — Evening Technical Mastery &amp; Repo Pulse (20:30)" data-ar="R2 — الإتقان التقني ونبض المشاريع (20:30)">
          R2 — Evening Technical Mastery &amp; Repo Pulse (20:30)
        </h2>
        {r2_html}
      </section>
    </main>
  </div>

  <div id="toast">Copied!</div>

  <script>
    function showToast(msg) {{
      var t = document.getElementById("toast");
      t.textContent = msg || "Copied!";
      t.style.display = "block";
      setTimeout(function() {{ t.style.display = "none"; }}, 1800);
    }}
    function fallbackCopy(text) {{
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {{
        document.execCommand("copy");
        showToast("Copied!");
      }} catch (e) {{
        showToast("Copy unavailable");
      }}
      document.body.removeChild(ta);
    }}
    function copyText(elId) {{
      var el = document.getElementById(elId);
      if (!el) return;
      var txt = el.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(txt).then(function() {{
          showToast("Copied!");
        }}).catch(function() {{
          fallbackCopy(txt);
        }});
      }} else {{
        fallbackCopy(txt);
      }}
    }}
    function applyLang(lang) {{
      var nodes = document.querySelectorAll("[data-en][data-ar]");
      for (var i = 0; i < nodes.length; i++) {{
        nodes[i].textContent = nodes[i].getAttribute("data-" + lang);
      }}
      document.documentElement.lang = lang;
      try {{ localStorage.setItem("daily_hub_lang", lang); }} catch (e) {{}}
    }}
    function toggleLang() {{
      var current = "en";
      try {{ current = localStorage.getItem("daily_hub_lang") || "en"; }} catch (e) {{}}
      applyLang(current === "ar" ? "en" : "ar");
    }}
    (function() {{
      try {{
        var saved = localStorage.getItem("daily_hub_lang");
        if (saved === "ar" || saved === "en") applyLang(saved);
      }} catch (e) {{}}
    }})();
  </script>
</body>
</html>
"""
    scrubbed_html = redact_public_ips(full_html)
    atomic_write_text(out_path, scrubbed_html, encoding="utf-8")
    return out_path


class _HubHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


def _is_loopback_bind(host: str) -> bool:
    clean = host.strip().strip("[]").split("%", 1)[0].lower().rstrip(".")
    if clean == "localhost":
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _is_trusted_loopback_host_header(raw_host: str) -> bool:
    if not raw_host or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_host):
        return False
    try:
        parsed = urlsplit(f"http://{raw_host}")
    except ValueError:
        return False
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return False
    return _is_loopback_bind(hostname)


class _HubHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


class _HubHTTPServerV6(_HubHTTPServer):
    address_family = socket.AF_INET6


class _ScrubbedHubHandler(SimpleHTTPRequestHandler):
    def _is_host_allowed(self) -> bool:
        if not getattr(self.server, "loopback_only", False):
            return True
        host_headers = [val.strip() for val in self.headers.get_all("Host", [])]
        if len(host_headers) > 1:
            return False
        if not host_headers:
            return True
        return _is_trusted_loopback_host_header(host_headers[0])

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
        )
        super().end_headers()

    def do_HEAD(self) -> None:
        if not self._is_host_allowed():
            self.send_error(403, "Untrusted Host header")
            return
        super().do_HEAD()

    def do_GET(self) -> None:
        if not self._is_host_allowed():
            self.send_error(403, "Untrusted Host header")
            return
        if self.path in {"", "/"}:
            hub_file = Path(self.directory) / "daily_hub.html"
            if (
                not is_symlink_or_reparse(hub_file)
                and not has_symlink_or_reparse_ancestor(hub_file)
                and hub_file.is_file()
            ):
                self.path = "/daily_hub.html"
        local_target = Path(self.translate_path(self.path))
        if is_symlink_or_reparse(local_target) or has_symlink_or_reparse_ancestor(local_target):
            self.send_error(403, "Forbidden")
            return
        super().do_GET()

    def log_message(self, format: str, *args: Any) -> None:
        msg = format % args if args else format
        safe_addr = redact_public_ips(str(self.address_string()))
        safe_msg = redact_public_ips(msg)
        logger.info("%s - %s", safe_addr, safe_msg)


def _preflight_tcp_probe(host: str, port: int) -> None:
    if port == 0:
        return
    bind_host = host.strip().strip("[]").split("%", 1)[0]
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_STREAM)
    try:
        probe.bind((bind_host, port))
    except OSError as exc:
        raise RuntimeError(
            f"Port {host}:{port} unavailable: {redact_public_ips(str(exc))}"
        ) from exc
    finally:
        probe.close()


def create_hub_server(
    output_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8787,
) -> ThreadingHTTPServer:
    """Create a pre-flight verified ThreadingHTTPServer serving output_dir."""
    if not isinstance(host, str) or not host.strip() or has_control_chars(host):
        raise ValueError("Invalid hub bind host")
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        raise ValueError(f"Invalid hub port (expected int 0..65535): {port!r}")
    raw_dir = Path(output_dir)
    if is_symlink_or_reparse(raw_dir) or has_symlink_or_reparse_ancestor(raw_dir):
        raise ValueError(f"Unsafe symlink/reparse hub directory refused: {raw_dir}")
    resolved_dir = raw_dir.resolve()
    resolved_dir.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse(resolved_dir) or has_symlink_or_reparse_ancestor(resolved_dir):
        raise ValueError(f"Unsafe symlink/reparse hub directory refused: {resolved_dir}")
    clean_host = host.strip()
    _preflight_tcp_probe(clean_host, port)
    handler_cls = partial(_ScrubbedHubHandler, directory=str(resolved_dir))
    server_cls = _HubHTTPServerV6 if ":" in clean_host else _HubHTTPServer
    try:
        server = server_cls((clean_host, port), handler_cls)
    except OSError as exc:
        raise RuntimeError(
            f"Unable to bind hub server on {clean_host}:{port}: {redact_public_ips(str(exc))}"
        ) from exc
    server.loopback_only = _is_loopback_bind(clean_host)  # type: ignore[attr-defined]
    server.timeout = 0.25
    return server


def serve_hub(
    output_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8787,
    stop_event: Optional[threading.Event] = None,
) -> None:
    """Run the local mobile/laptop HTML Hub HTTP server until interrupted or stopped."""
    server = create_hub_server(output_dir=output_dir, host=host, port=port)
    try:
        if stop_event is not None:
            while not stop_event.is_set():
                server.handle_request()
        else:
            server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Daily Automations Delivery & Hub CLI")
    parser.add_argument("--serve", action="store_true", help="Serve output/daily_hub.html locally")
    parser.add_argument("--poll-actions", action="store_true", help="Poll Gmail INBOX for [DAILY-ACTION]")
    parser.add_argument("--dry-run", action="store_true", help="Run without live network side effects")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP server bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="HTTP server port (default: 8787)")
    args = parser.parse_args(argv)
    if not str(args.host).strip() or has_control_chars(str(args.host)):
        parser.error("--host cannot be empty or contain control characters")
    if isinstance(args.port, bool) or not (0 <= int(args.port) <= 65535):
        parser.error("--port must be between 0 and 65535")

    cfg = AppConfig.from_workspace()
    if args.poll_actions:
        with StateStore(cfg.db_path) as store:
            found = poll_daily_actions(cfg, dry_run=args.dry_run, state_store=store)
        print(f"Processed {len(found)} [DAILY-ACTION] item(s).")
        return 0

    if args.serve:
        if not cfg.hub_html_path.is_file():
            render_mobile_hub(None, None, cfg.hub_html_path, gmail_user=cfg.gmail_user)
        print(f"Serving Daily Hub at http://{args.host}:{args.port}/daily_hub.html")
        serve_hub(cfg.output_dir, host=args.host, port=args.port)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
