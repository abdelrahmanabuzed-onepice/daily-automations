"""Shared CLI configuration and redacted local report delivery."""
import argparse
import json
import os
import sys
from pathlib import Path

from daily_automations.core.config import AppConfig
from daily_automations.core.delivery import render_mobile_hub, send_gmail_digest
from daily_automations.core.ip_redactor import (
    atomic_write_text,
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    read_safe_text_file,
    redact_data,
    redact_public_ips,
)


def cli_config(argv, description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--dry-run', action='store_true', help='Write local reports without sending email.')
    parser.add_argument('--no-network', action='store_true', help='Disable public web requests. Email still requires --send-email.')
    parser.add_argument('--skip-tests', action='store_true')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--send-email', action='store_true', help='Opt in to Gmail delivery.')
    parser.add_argument('--workspace-root', type=Path)
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args(argv)
    root = args.workspace_root or os.environ.get('DAILY_AUTOMATIONS_WORKSPACE') or os.environ.get('DAILY_AUTOMATIONS_WORKSPACE_ROOT')
    if root is not None:
        if (
            has_control_chars(str(root))
            or is_symlink_or_reparse(Path(root))
            or has_symlink_or_reparse_ancestor(Path(root))
        ):
            raise ValueError('Unsafe or malformed workspace root path')
    config = AppConfig.from_workspace(Path(root) if root else None)
    data = os.environ.get('DAILY_AUTOMATIONS_DATA_DIR')
    if data:
        if (
            has_control_chars(str(data))
            or is_symlink_or_reparse(Path(data))
            or has_symlink_or_reparse_ancestor(Path(data))
        ):
            raise ValueError('Unsafe or malformed data directory path')
        config.data_dir = Path(data).resolve()
        config.db_path = config.data_dir / 'daily_automations.sqlite'
    output = args.output_dir or os.environ.get('DAILY_AUTOMATIONS_OUTPUT_DIR')
    if output:
        if (
            has_control_chars(str(output))
            or is_symlink_or_reparse(Path(output))
            or has_symlink_or_reparse_ancestor(Path(output))
        ):
            raise ValueError('Unsafe or malformed output directory path')
        config.output_dir = Path(output).resolve()
        config.hub_html_path = config.output_dir / 'daily_hub.html'
    config.ensure_dirs()
    return args, config


def read_snapshot(path):
    try:
        text = read_safe_text_file(
            path, max_bytes=4 * 1024 * 1024, encoding='utf-8', label='snapshot'
        )
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _safe_stdout_print(text, fallback_ascii=None):
    if hasattr(sys.stdout, 'reconfigure'):
        try:
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except (OSError, ValueError):
            pass
    try:
        print(text)
    except UnicodeEncodeError:
        if fallback_ascii is not None:
            print(fallback_ascii)
        else:
            enc = getattr(sys.stdout, 'encoding', None) or 'ascii'
            print(text.encode(enc, errors='replace').decode(enc, errors='replace'))


def write_reports(name, payload, config, args):
    payload = redact_data(payload)
    # Reports are sanitized before any disk write or delivery.
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    snapshot = atomic_write_text(config.output_dir / (name + '_latest.json'), text, encoding='utf-8')
    other = 'r2' if name == 'r1' else 'r1'
    previous = read_snapshot(config.output_dir / (other + '_latest.json'))
    r1, r2 = (payload, previous) if name == 'r1' else (previous, payload)
    render_mobile_hub(r1, r2, config.hub_html_path, config.gmail_user)
    safe_md_json = text.replace("```", "'''")
    brief = '# ' + ('Opportunity Radar' if name == 'r1' else 'Technical Mastery') + '\n\n```json\n' + safe_md_json + '\n```\n'
    atomic_write_text(config.output_dir / (name + '_brief.md'), brief, encoding='utf-8')
    if name == 'r1':
        from daily_automations.r1_radar.matcher import export_top_tech_markdown

        export_top_tech_markdown(payload.get('leads', []), config.output_dir / 'r1_top_tech.md')
    delivery = {'status': 'not_requested', 'sent': False}
    if args.send_email:
        hub_html = read_safe_text_file(
            config.hub_html_path, max_bytes=4 * 1024 * 1024, encoding='utf-8', label='hub HTML'
        )
        delivery = send_gmail_digest(config, '[Daily] ' + name.upper(), hub_html, text,
                                     dry_run=args.dry_run)
    payload['delivery'] = delivery
    if delivery.get('status') == 'error':
        payload['status'] = 'degraded'
    payload = redact_data(payload)
    atomic_write_text(snapshot, json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    if args.json:
        _safe_stdout_print(
            json.dumps(payload, ensure_ascii=False),
            fallback_ascii=json.dumps(payload, ensure_ascii=True),
        )
    else:
        _safe_stdout_print(name.upper() + ': ' + payload['status'] + ' — ' + redact_public_ips(str(config.hub_html_path)))
    return payload
