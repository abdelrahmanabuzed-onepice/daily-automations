"""Centralized configuration, workspace paths, schedules, and Ollama probe."""

from __future__ import annotations

import os
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

from daily_automations.core.env_loader import load_env

R1_TASK_NAME = "DailyAuto_R1_OpportunityRadar"
R1_SCHEDULE_TIME = "09:00"
R2_TASK_NAME = "DailyAuto_R2_SkillAndRepoPulse"
R2_SCHEDULE_TIME = "20:30"
DEFAULT_OLLAMA_ENDPOINT = "http://127.0.0.1:11434"


def _parse_bool(value: str, default: bool = False) -> bool:
    if not value:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def probe_ollama(endpoint: str = DEFAULT_OLLAMA_ENDPOINT, timeout: float = 0.8) -> bool:
    """Non-blocking probe of local Ollama server; returns False gracefully when offline."""
    if not endpoint:
        return False
    url = f"{endpoint.rstrip('/')}/api/tags"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            return 200 <= int(status) < 300
    except (OSError, urllib.error.URLError, ValueError, TimeoutError):
        return False


def win_no_window_kwargs() -> Dict[str, Any]:
    """Return Windows CREATE_NO_WINDOW creationflags so background tasks never flash CMD."""
    if os.name == "nt":
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if create_no_window:
            return {"creationflags": create_no_window}
    return {}


@dataclass
class AppConfig:
    """Resolved paths, credentials, schedules, and optional LLM configuration."""

    workspace_root: Path
    package_root: Path
    data_dir: Path
    output_dir: Path
    db_path: Path
    hub_html_path: Path
    env_path: Path
    sidecar_path: Path
    gmail_user: str = ""
    gmail_app_pass: str = field(default="", repr=False)
    gmail_smtp_port: int = 465
    use_ollama: bool = False
    ollama_endpoint: str = DEFAULT_OLLAMA_ENDPOINT
    ollama_model: str = "qwen2.5"
    r1_task_name: str = R1_TASK_NAME
    r1_schedule_time: str = R1_SCHEDULE_TIME
    r2_task_name: str = R2_TASK_NAME
    r2_schedule_time: str = R2_SCHEDULE_TIME

    def __repr__(self) -> str:
        masked_pass = "***" if self.gmail_app_pass else ""
        return (
            f"AppConfig(workspace_root={self.workspace_root!r}, "
            f"package_root={self.package_root!r}, "
            f"db_path={self.db_path!r}, "
            f"hub_html_path={self.hub_html_path!r}, "
            f"gmail_user={self.gmail_user!r}, "
            f"gmail_app_pass={masked_pass!r}, "
            f"use_ollama={self.use_ollama!r}, "
            f"ollama_endpoint={self.ollama_endpoint!r}, "
            f"r1_schedule_time={self.r1_schedule_time!r}, "
            f"r2_schedule_time={self.r2_schedule_time!r})"
        )

    def ensure_dirs(self) -> None:
        """Create runtime data and output directories if missing."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def is_ollama_available(self, timeout: float = 0.8) -> bool:
        """Check whether Ollama is enabled and responding within timeout."""
        if not self.use_ollama:
            return False
        return probe_ollama(self.ollama_endpoint, timeout=timeout)

    @classmethod
    def from_workspace(
        cls,
        workspace_root: Optional[Path] = None,
        *,
        load_dotenv: bool = True,
    ) -> AppConfig:
        """Construct AppConfig resolved against workspace_root."""
        if workspace_root is None:
            package_root = Path(__file__).resolve().parents[3]
            resolved_ws = package_root.parent
        else:
            resolved_ws = Path(workspace_root).resolve()
            hyphen_root = resolved_ws / "daily-automations"
            underscore_root = resolved_ws / "daily_automations"
            package_root = (
                hyphen_root
                if hyphen_root.is_dir() and not underscore_root.is_dir()
                else underscore_root
            )
        data_dir = package_root / "data"
        output_dir = package_root / "output"
        db_path = data_dir / "daily_automations.sqlite"
        hub_html_path = output_dir / "daily_hub.html"

        ws_env = resolved_ws / ".env"
        pkg_env = package_root / ".env"
        env_path = ws_env if ws_env.is_file() or not pkg_env.is_file() else pkg_env

        env_values = {}
        if load_dotenv and env_path.is_file():
            env_values = load_env(env_path, override=False)

        def _get(key: str, default: str = "") -> str:
            return os.environ.get(key) or env_values.get(key, default)

        sidecar_path = (
            Path.home()
            / ".gemini"
            / "config"
            / "sidecars"
            / "daily-career-project-progress"
            / "sidecar.json"
        )

        ollama_model = (
            _get("OLLAMA_SYNTHESIZER")
            or _get("OLLAMA_MODEL_1")
            or "qwen2.5"
        )

        return cls(
            workspace_root=resolved_ws,
            package_root=package_root,
            data_dir=data_dir,
            output_dir=output_dir,
            db_path=db_path,
            hub_html_path=hub_html_path,
            env_path=env_path,
            sidecar_path=sidecar_path,
            gmail_user=_get("GMAIL_USER"),
            gmail_app_pass=_get("GMAIL_APP_PASS"),
            gmail_smtp_port=int(_get("GMAIL_SMTP_PORT", "465")),
            use_ollama=_parse_bool(_get("USE_OLLAMA"), default=False),
            ollama_endpoint=_get("OLLAMA_HOST", DEFAULT_OLLAMA_ENDPOINT),
            ollama_model=ollama_model,
        )
