from __future__ import annotations

import email
import email.header
import email.policy
import http.server
import json
import os
import shlex
import shutil
import smtplib
import socketserver
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class MockHTTPState:
    inject_public_ip: bool = False
    inject_xss: bool = False
    empty_listings: bool = False
    empty_nvd: bool = False
    ollama_status: int = 200
    mostaql_status: int = 200
    wuzzuf_status: int = 200
    nvd_status: int = 200
    slow_seconds: float = 3.0
    poison_ip_v4: str = "8.8.8.8"
    poison_ip_v6: str = "2606:4700:4700::1111"
    poison_url: str = "https://alice:SuperSecret99@93.184.216.34/api"
    request_log: List[Dict[str, Any]] = field(default_factory=list)


class MockHTTPServer:
    """Loopback ThreadingHTTPServer bound strictly to 127.0.0.1:0."""

    def __init__(self) -> None:
        self.state = MockHTTPState()
        self._server: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("MockHTTPServer is not running")
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "MockHTTPServer":
        state = self.state
        stop_event = self._stop_event
        stop_event.clear()

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, content_type: str, body: str) -> None:
                try:
                    data = body.encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", f"{content_type}; charset=utf-8")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError, OSError):
                    self.close_connection = True
                    return

            def _record(self, method: str, body_text: str = "") -> None:
                state.request_log.append(
                    {
                        "method": method,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body_text,
                    }
                )

            def do_GET(self) -> None:
                self._record("GET")
                path = self.path.split("?", 1)[0]

                if path.startswith("/slow"):
                    if stop_event.wait(timeout=state.slow_seconds):
                        return
                    self._send(200, "text/plain", "slow ok")
                    return

                if path.startswith("/malformed"):
                    self._send(200, "text/html", "<html><body><table><tr class='project-row'><td>broken")
                    return

                if path == "/error500":
                    self._send(500, "text/plain", "Internal Server Error")
                    return

                if path == "/error429":
                    self._send(429, "text/plain", "Too Many Requests")
                    return

                if path.startswith("/mostaql"):
                    if state.mostaql_status != 200:
                        self._send(state.mostaql_status, "text/plain", f"HTTP {state.mostaql_status}")
                        return
                    if state.empty_listings:
                        self._send(200, "text/html", "<html><body><table></table></body></html>")
                        return
                    extra = ""
                    if state.inject_public_ip:
                        extra += f" server {state.poison_ip_v4} and [{state.poison_ip_v6}]:443 via {state.poison_url}"
                    xss = "<script>alert(1)</script> " if state.inject_xss else ""
                    html_doc = f"""<!doctype html>
<html lang="ar">
<body>
<table class="projects-table">
  <tr class="project-row">
    <td><h2><a href="https://mostaql.com/project/101-python-scraper">{xss}سكرايبنج بايثون وتخزين SQLite{extra}</a></h2>
        <p class="project-details">مطلوب مبرمج بايثون لبناء أداة جمع بيانات وتقارير يومية.</p></td>
    <td class="budget">$250 - $500</td>
  </tr>
  <tr class="project-row">
    <td><h2><a href="https://mostaql.com/project/102-network-audit">أداة فحص شبكات وبايثون CLI</a></h2>
        <p class="project-details">فحص منافذ وتقارير أمنية باستخدام Python.</p></td>
    <td class="budget">$100 - $250</td>
  </tr>
  <tr class="project-row">
    <td><h2><a href="https://mostaql.com/project/103-logo-design">تصميم شعار وهوية بصرية</a></h2>
        <p class="project-details">تصميم جرافيك فقط باستخدام Illustrator.</p></td>
    <td class="budget">$50 - $100</td>
  </tr>
</table>
</body>
</html>"""
                    self._send(200, "text/html", html_doc)
                    return

                if path.startswith("/wuzzuf"):
                    if state.wuzzuf_status != 200:
                        self._send(state.wuzzuf_status, "text/plain", f"HTTP {state.wuzzuf_status}")
                        return
                    if state.empty_listings:
                        self._send(200, "text/html", "<html><body><div class='jobs-list'></div></body></html>")
                        return
                    extra = f" endpoint {state.poison_ip_v4}:8443" if state.inject_public_ip else ""
                    html_doc = f"""<!doctype html>
<html lang="en">
<body>
<div class="jobs-list">
  <article class="job-card" data-job-id="wuzzuf_201">
    <h2><a href="https://wuzzuf.net/jobs/p/201-python-automation-engineer">Python Automation &amp; Security Engineer{extra}</a></h2>
    <div class="company">Cairo Tech Solutions</div>
    <div class="skills">Python, FastAPI, Automation, Network, Security</div>
  </article>
  <article class="job-card" data-job-id="wuzzuf_202">
    <h2><a href="https://wuzzuf.net/jobs/p/202-it-support-specialist">IT Technical Support Specialist</a></h2>
    <div class="company">Delta Systems</div>
    <div class="skills">Windows, Networking, Help Desk, Troubleshooting</div>
  </article>
</div>
</body>
</html>"""
                    self._send(200, "text/html", html_doc)
                    return

                if path.startswith("/nvd"):
                    if state.nvd_status != 200:
                        self._send(state.nvd_status, "text/plain", f"HTTP {state.nvd_status}")
                        return
                    if state.empty_nvd:
                        self._send(200, "application/json", json.dumps({"vulnerabilities": []}))
                        return
                    extra = f" affected {state.poison_ip_v4}" if state.inject_public_ip else ""
                    payload = {
                        "resultsPerPage": 1,
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2026-0001",
                                    "descriptions": [
                                        {
                                            "lang": "en",
                                            "value": f"Sample Python HTTP parser vulnerability{extra}.",
                                        }
                                    ],
                                    "metrics": {
                                        "cvssMetricV31": [
                                            {"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
                                        ]
                                    },
                                }
                            }
                        ],
                    }
                    self._send(200, "application/json", json.dumps(payload))
                    return

                if path.startswith("/ollama/api/tags"):
                    if state.ollama_status != 200:
                        self._send(state.ollama_status, "application/json", json.dumps({"error": "down"}))
                        return
                    self._send(
                        200,
                        "application/json",
                        json.dumps({"models": [{"name": "qwen2.5:3b", "size": 1024}]}),
                    )
                    return

                self._send(404, "text/plain", "Not Found")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body_text = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
                self._record("POST", body_text)
                path = self.path.split("?", 1)[0]

                if path.startswith("/slow"):
                    if stop_event.wait(timeout=state.slow_seconds):
                        return
                    self._send(200, "application/json", json.dumps({"response": "slow"}))
                    return

                if path.startswith("/ollama/api/generate"):
                    if state.ollama_status != 200:
                        self._send(state.ollama_status, "application/json", json.dumps({"error": "ollama error"}))
                        return
                    extra = f" relay {state.poison_ip_v4}" if state.inject_public_ip else ""
                    self._send(
                        200,
                        "application/json",
                        json.dumps(
                            {
                                "model": "qwen2.5:3b",
                                "response": f"Tailored automated pitch and kata summary{extra}.",
                                "done": True,
                            }
                        ),
                    )
                    return

                self._send(404, "text/plain", "Not Found")

        class _DaemonHTTPServer(http.server.ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = _DaemonHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockHTTPServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _decode_subject(raw_subject: Optional[str]) -> str:
    if not raw_subject:
        return ""
    parts = email.header.decode_header(raw_subject)
    chunks: List[str] = []
    for data, charset in parts:
        if isinstance(data, bytes):
            chunks.append(data.decode(charset or "utf-8", errors="replace"))
        else:
            chunks.append(str(data))
    return "".join(chunks)


def _extract_mime_parts(raw_bytes: bytes) -> Dict[str, Any]:
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    text_part = ""
    html_part = ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == "text/plain" and not text_part:
                text_part = part.get_content()
            elif ctype == "text/html" and not html_part:
                html_part = part.get_content()
    else:
        ctype = msg.get_content_type()
        content = msg.get_content()
        if ctype == "text/html":
            html_part = str(content)
        else:
            text_part = str(content)
    return {
        "subject": _decode_subject(msg.get("Subject")),
        "from": str(msg.get("From", "")),
        "to": str(msg.get("To", "")),
        "text_part": str(text_part),
        "html_part": str(html_part),
        "raw": raw_bytes.decode("utf-8", errors="replace"),
    }


class MockSMTPServer:
    """Loopback SMTP capture server + smtplib.SMTP_SSL monkeypatch adapter."""

    def __init__(self) -> None:
        self.sent_messages: List[Dict[str, Any]] = []
        self.simulate_auth_error: bool = False
        self.connect_attempts: int = 0
        self._server: Optional[socketserver.ThreadingTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("MockSMTPServer is not running")
        return int(self._server.server_address[1])

    def start(self) -> "MockSMTPServer":
        parent = self

        class _SMTPHandler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                self.wfile.write(b"220 localhost MockSMTP ESMTP\r\n")
                self.wfile.flush()
                mail_from = ""
                rcpt_to: List[str] = []
                while True:
                    line_bytes = self.rfile.readline()
                    if not line_bytes:
                        break
                    line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                    upper = line.upper()
                    if upper.startswith("EHLO") or upper.startswith("HELO"):
                        self.wfile.write(b"250-localhost\r\n250 AUTH PLAIN LOGIN\r\n")
                    elif upper.startswith("AUTH"):
                        if parent.simulate_auth_error:
                            self.wfile.write(b"535 5.7.8 Username and Password not accepted\r\n")
                        else:
                            self.wfile.write(b"235 2.7.0 Authentication successful\r\n")
                    elif upper.startswith("MAIL FROM:"):
                        mail_from = line.split(":", 1)[1].strip(" <>")
                        self.wfile.write(b"250 2.1.0 OK\r\n")
                    elif upper.startswith("RCPT TO:"):
                        rcpt_to.append(line.split(":", 1)[1].strip(" <>"))
                        self.wfile.write(b"250 2.1.5 OK\r\n")
                    elif upper == "DATA":
                        self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        self.wfile.flush()
                        data_lines: List[bytes] = []
                        while True:
                            dline = self.rfile.readline()
                            if not dline or dline in (b".\r\n", b".\n"):
                                break
                            if dline.startswith(b".."):
                                dline = dline[1:]
                            data_lines.append(dline)
                        raw_bytes = b"".join(data_lines)
                        parsed = _extract_mime_parts(raw_bytes)
                        parsed["from_addr"] = mail_from
                        parsed["to_addrs"] = list(rcpt_to)
                        parent.sent_messages.append(parsed)
                        self.wfile.write(b"250 2.0.0 OK queued\r\n")
                    elif upper == "QUIT":
                        self.wfile.write(b"221 2.0.0 Bye\r\n")
                        self.wfile.flush()
                        break
                    else:
                        self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()

        class _ReusableTCPServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = _ReusableTCPServer(("127.0.0.1", 0), _SMTPHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockSMTPServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def patch_smtplib(self, monkeypatch: Any) -> None:
        parent = self

        class _CaptureSMTP:
            def __init__(self, host: str = "", port: int = 0, *args: Any, **kwargs: Any) -> None:
                parent.connect_attempts += 1
                self.host = host
                self.port = port

            def __enter__(self) -> "_CaptureSMTP":
                return self

            def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
                return None

            def ehlo(self, *args: Any, **kwargs: Any) -> Tuple[int, bytes]:
                return (250, b"localhost")

            def starttls(self, *args: Any, **kwargs: Any) -> Tuple[int, bytes]:
                return (220, b"Ready")

            def login(self, user: str, password: str) -> Tuple[int, bytes]:
                if parent.simulate_auth_error:
                    raise smtplib.SMTPAuthenticationError(
                        535, b"5.7.8 Username and Password not accepted"
                    )
                return (235, b"2.7.0 Accepted")

            def send_message(
                self,
                msg: Any,
                from_addr: Optional[str] = None,
                to_addrs: Optional[Any] = None,
            ) -> Dict[str, Any]:
                raw_bytes = msg.as_bytes() if hasattr(msg, "as_bytes") else str(msg).encode("utf-8")
                parsed = _extract_mime_parts(raw_bytes)
                parsed["from_addr"] = from_addr or parsed["from"]
                if isinstance(to_addrs, str):
                    parsed["to_addrs"] = [to_addrs]
                elif to_addrs is not None:
                    parsed["to_addrs"] = list(to_addrs)
                else:
                    parsed["to_addrs"] = [parsed["to"]] if parsed["to"] else []
                parent.sent_messages.append(parsed)
                return {}

            def sendmail(self, from_addr: str, to_addrs: Any, msg: Any) -> Dict[str, Any]:
                raw_bytes = msg if isinstance(msg, bytes) else str(msg).encode("utf-8")
                parsed = _extract_mime_parts(raw_bytes)
                parsed["from_addr"] = from_addr
                parsed["to_addrs"] = [to_addrs] if isinstance(to_addrs, str) else list(to_addrs)
                parent.sent_messages.append(parsed)
                return {}

            def quit(self) -> Tuple[int, bytes]:
                return (221, b"Bye")

        monkeypatch.setattr(smtplib, "SMTP_SSL", _CaptureSMTP)
        monkeypatch.setattr(smtplib, "SMTP", _CaptureSMTP)


class MockIMAPServer:
    """In-memory scoped IMAP4_SSL mock enforcing SUBJECT '[DAILY-ACTION]' isolation."""

    def __init__(self) -> None:
        self.commands: List[Tuple[str, str]] = []
        self.fetched_uids: List[str] = []
        self.modified_uids: List[str] = []
        self.empty_action_mode: bool = False
        self.malformed_action_mode: bool = False
        self.messages: Dict[str, Dict[str, str]] = {
            "1": {
                "subject": "[DAILY-ACTION] APPLIED mostaql_101",
                "body": "APPLIED mostaql_101",
                "from": "e2e.tester@example.com",
            },
            "2": {
                "subject": "[DAILY-ACTION] DRILL_DONE kata_01",
                "body": "DRILL_DONE kata_01",
                "from": "e2e.tester@example.com",
            },
            "10": {
                "subject": "Bank Statement Alert",
                "body": "Private bank alert balance 99999",
                "from": "alerts@bank.example",
            },
            "11": {
                "subject": "Private Newsletter",
                "body": "Personal private message",
                "from": "news@private.example",
            },
        }

    def build_client(self) -> Any:
        parent = self

        class _Client:
            def __init__(self, host: str = "", port: int = 993, *args: Any, **kwargs: Any) -> None:
                self.host = host
                self.port = port

            def __enter__(self) -> "_Client":
                return self

            def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
                return None

            def login(self, user: str, password: str) -> Tuple[str, List[bytes]]:
                parent.commands.append(("LOGIN", user))
                return ("OK", [b"Logged in"])

            def select(self, mailbox: str = "INBOX", readonly: bool = False) -> Tuple[str, List[bytes]]:
                parent.commands.append(("SELECT", mailbox))
                return ("OK", [str(len(parent.messages)).encode("ascii")])

            def search(self, charset: Optional[str], *criteria: str) -> Tuple[str, List[bytes]]:
                joined = " ".join(str(c) for c in criteria)
                parent.commands.append(("SEARCH", joined))
                if "[DAILY-ACTION]" not in joined:
                    raise AssertionError(
                        f"Unscoped IMAP SEARCH forbidden! Criteria must include '[DAILY-ACTION]', got: {joined!r}"
                    )
                if parent.empty_action_mode:
                    return ("OK", [b""])
                matched = [
                    uid
                    for uid, item in parent.messages.items()
                    if "[DAILY-ACTION]" in item["subject"]
                ]
                return ("OK", [" ".join(matched).encode("ascii")])

            def fetch(self, msg_num: Any, message_parts: str) -> Tuple[str, List[Any]]:
                uid = msg_num.decode("ascii") if isinstance(msg_num, bytes) else str(msg_num)
                parent.commands.append(("FETCH", f"{uid} {message_parts}"))
                parent.fetched_uids.append(uid)
                item = parent.messages.get(uid)
                if item is None:
                    return ("OK", [])
                body = "???INVALID_GARBAGE_ACTION???" if parent.malformed_action_mode else item["body"]
                subj = "[DAILY-ACTION] ???CORRUPT???" if parent.malformed_action_mode else item["subject"]
                raw = (
                    f"From: {item['from']}\r\n"
                    f"Subject: {subj}\r\n"
                    f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                    f"{body}\r\n"
                ).encode("utf-8")
                return ("OK", [(f"{uid} (RFC822 {{{len(raw)}}}".encode("ascii"), raw)])

            def store(self, msg_num: Any, command: str, flags: str) -> Tuple[str, List[bytes]]:
                uid = msg_num.decode("ascii") if isinstance(msg_num, bytes) else str(msg_num)
                parent.commands.append(("STORE", f"{uid} {command} {flags}"))
                parent.modified_uids.append(uid)
                return ("OK", [b""])

            def uid(self, command: str, *args: str) -> Tuple[str, List[Any]]:
                cmd_upper = command.upper()
                if cmd_upper == "SEARCH":
                    return self.search(*args)
                if cmd_upper == "FETCH":
                    return self.fetch(args[0], " ".join(args[1:]))
                if cmd_upper == "STORE":
                    return self.store(args[0], args[1], " ".join(args[2:]))
                return ("OK", [])

            def logout(self) -> Tuple[str, List[bytes]]:
                parent.commands.append(("LOGOUT", ""))
                return ("BYE", [b"Logged out"])

        return _Client

    def patch_imaplib(self, monkeypatch: Any) -> None:
        import imaplib

        monkeypatch.setattr(imaplib, "IMAP4_SSL", self.build_client())
        monkeypatch.setattr(imaplib, "IMAP4", self.build_client())


class MockSchtasksShim:
    """Temporary schtasks.cmd + Python shim logging all invocations without touching Windows Task Scheduler."""

    def __init__(self, shim_dir: Path) -> None:
        self.shim_dir = Path(shim_dir)
        self.shim_dir.mkdir(parents=True, exist_ok=True)
        self.calls_file = self.shim_dir / "schtasks_calls.json"
        self.tasks_file = self.shim_dir / "schtasks_state.json"
        self.config_file = self.shim_dir / "schtasks_config.json"
        self._write_state({"calls": [], "tasks": {}, "access_denied": False})
        self._install_shim()

    def _write_state(self, data: Dict[str, Any]) -> None:
        self.calls_file.write_text(json.dumps(data.get("calls", []), indent=2), encoding="utf-8")
        self.tasks_file.write_text(json.dumps(data.get("tasks", {}), indent=2), encoding="utf-8")
        self.config_file.write_text(
            json.dumps({"access_denied": bool(data.get("access_denied", False))}),
            encoding="utf-8",
        )

    def set_access_denied(self, denied: bool) -> None:
        self.config_file.write_text(json.dumps({"access_denied": denied}), encoding="utf-8")

    def get_calls(self) -> List[List[str]]:
        if not self.calls_file.exists():
            return []
        return json.loads(self.calls_file.read_text(encoding="utf-8"))

    def get_tasks(self) -> Dict[str, Any]:
        if not self.tasks_file.exists():
            return {}
        return json.loads(self.tasks_file.read_text(encoding="utf-8"))

    def _install_shim(self) -> None:
        self._shim_py = self.shim_dir / "schtasks_shim.py"
        shim_py = self._shim_py
        shim_py.write_text(
            '''from __future__ import annotations
import json
import sys
from pathlib import Path

shim_dir = Path(__file__).resolve().parent
calls_path = shim_dir / "schtasks_calls.json"
tasks_path = shim_dir / "schtasks_state.json"
cfg_path = shim_dir / "schtasks_config.json"

args = sys.argv[1:]
calls = json.loads(calls_path.read_text(encoding="utf-8")) if calls_path.exists() else []
tasks = json.loads(tasks_path.read_text(encoding="utf-8")) if tasks_path.exists() else {}
cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
calls.append(args)
calls_path.write_text(json.dumps(calls, indent=2), encoding="utf-8")

if cfg.get("access_denied"):
    sys.stderr.write("ERROR: Access is denied.\\n")
    raise SystemExit(1)

upper_args = [a.upper() for a in args]
def _get_arg(flag: str) -> str:
    for idx, val in enumerate(upper_args):
        if val == flag and idx + 1 < len(args):
            return args[idx + 1]
    return ""

tn = _get_arg("/TN")
if "/CREATE" in upper_args:
    tasks[tn] = {"st": _get_arg("/ST"), "sc": _get_arg("/SC"), "tr": _get_arg("/TR")}
    tasks_path.write_text(json.dumps(tasks, indent=2), encoding="utf-8")
    print(f"SUCCESS: The scheduled task \\"{tn}\\" has successfully been created.")
    raise SystemExit(0)

if "/DELETE" in upper_args:
    if tn not in tasks:
        sys.stderr.write("ERROR: The system cannot find the file specified.\\n")
        raise SystemExit(1)
    del tasks[tn]
    tasks_path.write_text(json.dumps(tasks, indent=2), encoding="utf-8")
    print(f"SUCCESS: The scheduled task \\"{tn}\\" was successfully deleted.")
    raise SystemExit(0)

if "/QUERY" in upper_args:
    if tn and tn not in tasks:
        sys.stderr.write("ERROR: The system cannot find the file specified.\\n")
        raise SystemExit(1)
    print('"TaskName","Next Run Time","Status"')
    for name, meta in tasks.items():
        if not tn or name == tn:
            print(f'"{name}","{meta.get("st", "N/A")}","Ready"')
    raise SystemExit(0)

raise SystemExit(0)
''',
            encoding="utf-8",
        )
        shim_cmd = self.shim_dir / "schtasks.cmd"
        shim_cmd.write_text(
            f'@echo off\r\n"{os.path.abspath(sys.executable)}" "{shim_py}" %*\r\n',
            encoding="utf-8",
        )

    def patch_path(self, monkeypatch: Any) -> None:
        old_path = os.environ.get("PATH", "")
        monkeypatch.setenv("PATH", f"{self.shim_dir}{os.pathsep}{old_path}")

        orig_which = shutil.which
        shim_cmd = str(self.shim_dir / "schtasks.cmd")
        shim_py = str(self._shim_py)

        def _fake_which(cmd: Any, *args: Any, **kwargs: Any) -> Optional[str]:
            base = os.path.basename(str(cmd)).lower()
            if base in ("schtasks", "schtasks.exe", "schtasks.cmd"):
                return shim_cmd
            return orig_which(cmd, *args, **kwargs)

        monkeypatch.setattr(shutil, "which", _fake_which)

        orig_run = subprocess.run

        def _rewrite_cmd(cmd: Any) -> Optional[List[str]]:
            if isinstance(cmd, (list, tuple)) and cmd:
                base = os.path.basename(str(cmd[0])).lower()
                if base in ("schtasks", "schtasks.exe", "schtasks.cmd"):
                    return [sys.executable, shim_py, *[str(a) for a in cmd[1:]]]
                return None
            if isinstance(cmd, str):
                tokens = shlex.split(cmd.strip(), posix=False)
                if tokens:
                    head = tokens[0].strip('"').strip("'")
                    base = os.path.basename(head).lower()
                    if base in ("schtasks", "schtasks.exe", "schtasks.cmd"):
                        rest = [t.strip('"') if (t.startswith('"') and t.endswith('"')) else t for t in tokens[1:]]
                        return [sys.executable, shim_py, *rest]
            return None

        def _fake_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            rewritten = _rewrite_cmd(cmd)
            if rewritten is not None:
                kw = dict(kwargs)
                kw.pop("shell", None)
                return orig_run(rewritten, *args, **kw)
            return orig_run(cmd, *args, **kwargs)

        monkeypatch.setattr(subprocess, "run", _fake_run)
