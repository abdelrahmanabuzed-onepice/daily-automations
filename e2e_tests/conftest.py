from __future__ import annotations

import importlib
import inspect
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set

import pytest

_THIS_DIR = Path(__file__).resolve().parent
_PACKAGE_ROOT = _THIS_DIR.parent
if str(_PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_ROOT))

from e2e_tests.harness_helpers import cli_runner, sha256_file
from e2e_tests.mock_servers import (
    MockHTTPServer,
    MockIMAPServer,
    MockSMTPServer,
    MockSchtasksShim,
)

REAL_WORKSPACE_ROOT = Path(r"C:\Users\nuns\.gemini\antigravity\scratch")
REAL_DAILY_AUTOMATIONS_ROOT = REAL_WORKSPACE_ROOT / "daily_automations"
REAL_DAILY_AUTOMATIONS_SRC = REAL_DAILY_AUTOMATIONS_ROOT / "src"
REAL_SIDECAR_PATH = Path(
    r"C:\Users\nuns\.gemini\config\sidecars\daily-career-project-progress\sidecar.json"
)
REAL_SCAN_PROJECTS_PATH = REAL_WORKSPACE_ROOT / "scan_projects.py"
REAL_ROADMAP_PATH = REAL_WORKSPACE_ROOT / "career_roadmap.md"
REAL_PROGRESS_LOG_PATH = REAL_WORKSPACE_ROOT / "daily_progress_log.md"
REAL_ENV_PATH = REAL_WORKSPACE_ROOT / ".env"

EXPECTED_SIDECAR_SHA256 = (
    "C720AA4F0FC103D4FA176FB8C8777E84B5349F4763C061D7E5C5BFD9888C3547"
)
EXPECTED_SCAN_PROJECTS_SHA256 = (
    "DB12487350BD2999191A7D06D66FE79E3EDF74407057DC79D59A7146355D8757"
)

ROOT_REPOS = (
    "100-python-automation-arsenal",
    "bughunter-ai",
    "everyday-dev-tools",
    "github-profile",
    "network-intel-suite",
    "windows-forensics-toolkit",
)

MODULAR_REPOS = (
    "blue-team-defense-toolkit",
    "data-pipeline-automation",
    "developer-velocity-suite",
    "local-ai-prompt-toolkit",
    "network-protocol-auditor",
    "pdf-document-utilities",
    "recon-osint-arsenal",
    "reverse-engineering-triage",
    "sysadmin-telemetry-toolkit",
    "web-scraping-lead-intel",
)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--run-live",
        action="store_true",
        default=False,
        help="Opt-in to live network checks (default runs strictly isolated loopback mocks).",
    )


def _snapshot_protected_files() -> Dict[Path, Optional[str]]:
    targets = (
        REAL_SIDECAR_PATH,
        REAL_SCAN_PROJECTS_PATH,
        REAL_ROADMAP_PATH,
        REAL_PROGRESS_LOG_PATH,
        REAL_ENV_PATH,
    )
    snap: Dict[Path, Optional[str]] = {}
    for p in targets:
        snap[p] = sha256_file(p) if p.exists() else None
    return snap


def _snapshot_runtime_dirs() -> Dict[Path, str]:
    snap: Dict[Path, str] = {}
    for dir_name in ("data", "output"):
        d = REAL_DAILY_AUTOMATIONS_ROOT / dir_name
        if d.is_dir():
            for child in sorted(d.rglob("*")):
                if child.is_file():
                    snap[child] = sha256_file(child)
    return snap


def verify_sidecar_and_assets_integrity(
    baseline: Optional[Dict[Path, Optional[str]]] = None,
    runtime_dir_baseline: Optional[Dict[Path, str]] = None,
) -> Dict[str, Any]:
    if REAL_SIDECAR_PATH.exists():
        actual_sidecar = sha256_file(REAL_SIDECAR_PATH)
        if actual_sidecar != EXPECTED_SIDECAR_SHA256:
            raise AssertionError(
                f"17:00 sidecar.json modified! Expected {EXPECTED_SIDECAR_SHA256}, got {actual_sidecar}"
            )
        sidecar_text = REAL_SIDECAR_PATH.read_text(encoding="utf-8")
        if "CRON_TZ=Africa/Cairo 0 17 * * *" not in sidecar_text:
            raise AssertionError("17:00 sidecar.json missing expected 'CRON_TZ=Africa/Cairo 0 17 * * *'")

    if REAL_SCAN_PROJECTS_PATH.exists():
        actual_scan = sha256_file(REAL_SCAN_PROJECTS_PATH)
        if actual_scan != EXPECTED_SCAN_PROJECTS_SHA256:
            raise AssertionError(
                f"scan_projects.py modified! Expected {EXPECTED_SCAN_PROJECTS_SHA256}, got {actual_scan}"
            )

    if baseline is not None:
        for path, old_hash in baseline.items():
            new_hash = sha256_file(path) if path.exists() else None
            if new_hash != old_hash:
                raise AssertionError(
                    f"Protected file changed during E2E run: {path} ({old_hash} -> {new_hash})"
                )

    if runtime_dir_baseline is not None:
        current_runtime = _snapshot_runtime_dirs()
        if current_runtime != runtime_dir_baseline:
            added = sorted(str(p) for p in set(current_runtime) - set(runtime_dir_baseline))
            removed = sorted(str(p) for p in set(runtime_dir_baseline) - set(current_runtime))
            changed = sorted(
                str(p)
                for p in set(current_runtime) & set(runtime_dir_baseline)
                if current_runtime[p] != runtime_dir_baseline[p]
            )
            raise AssertionError(
                f"Production data/output leaked during E2E run: added={added}, removed={removed}, changed={changed}"
            )

    return {
        "sidecar_exists": REAL_SIDECAR_PATH.exists(),
        "sidecar_sha256": EXPECTED_SIDECAR_SHA256 if REAL_SIDECAR_PATH.exists() else None,
        "scan_projects_sha256": EXPECTED_SCAN_PROJECTS_SHA256 if REAL_SCAN_PROJECTS_PATH.exists() else None,
    }


@pytest.fixture(scope="session", autouse=True)
def sidecar_guard() -> Dict[str, Any]:
    baseline = _snapshot_protected_files()
    runtime_baseline = _snapshot_runtime_dirs()
    info = verify_sidecar_and_assets_integrity(baseline, runtime_baseline)
    yield info
    verify_sidecar_and_assets_integrity(baseline, runtime_baseline)


@pytest.fixture
def verify_sidecar_integrity() -> Callable[[], Dict[str, Any]]:
    baseline = _snapshot_protected_files()
    runtime_baseline = _snapshot_runtime_dirs()
    return lambda: verify_sidecar_and_assets_integrity(baseline, runtime_baseline)


def _git_init_repo(repo_dir: Path, *, commit: bool = True, dirty: bool = False) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "E2E Tester"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "e2e@example.com"], cwd=str(repo_dir), check=True, capture_output=True)
    if commit:
        readme = repo_dir / "README.md"
        if not readme.exists():
            readme.write_text(
                f"# {repo_dir.name}\n\nPortfolio: https://github.com/abdelrahmanabuzed-onepice/{repo_dir.name}\n",
                encoding="utf-8",
            )
        subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo_dir), check=True, capture_output=True)
    if dirty:
        (repo_dir / "UNTRACKED_DIRTY.txt").write_text("dirty state", encoding="utf-8")


@pytest.fixture(scope="session")
def _repo_template_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    tmpl = tmp_path_factory.mktemp("git_repos_template")
    for idx, name in enumerate(ROOT_REPOS):
        rdir = tmpl / name
        rdir.mkdir(parents=True, exist_ok=True)
        if name == "github-profile":
            (rdir / "README.md").write_text(
                "# Abdelrahman Abuzed\nhttps://mostaql.com/u/abouzed_dev\n",
                encoding="utf-8",
            )
        elif name == "100-python-automation-arsenal":
            (rdir / "arsenal.py").write_text("# 100 tools registry\n", encoding="utf-8")
        _git_init_repo(rdir, commit=True, dirty=(idx == 1))

    repos_dir = tmpl / "repos"
    repos_dir.mkdir(parents=True, exist_ok=True)
    for idx, name in enumerate(MODULAR_REPOS):
        pkg_name = name.replace("-", "_")
        rdir = repos_dir / name
        src_pkg = rdir / "src" / pkg_name
        tests_dir = rdir / "tests"
        src_pkg.mkdir(parents=True, exist_ok=True)
        tests_dir.mkdir(parents=True, exist_ok=True)
        (rdir / "pyproject.toml").write_text(
            f'[project]\nname = "{name}"\nversion = "0.1.0"\nrequires-python = ">=3.9"\n',
            encoding="utf-8",
        )
        (src_pkg / "__init__.py").write_text(f'__all__ = ["ping"]\ndef ping() -> str:\n    return "{pkg_name}"\n', encoding="utf-8")
        (tests_dir / "test_smoke.py").write_text(
            f"from {pkg_name} import ping\ndef test_ping():\n    assert ping() == '{pkg_name}'\n",
            encoding="utf-8",
        )
        _git_init_repo(rdir, commit=True, dirty=False)
    return tmpl


@dataclass
class WorkspaceFixture:
    root: Path
    env_path: Path
    data_dir: Path
    output_dir: Path
    db_path: Path
    roadmap_path: Path
    playbook_path: Path
    templates_path: Path
    progress_log_path: Path
    repos_dir: Path
    test_e2e_suite_path: Path


@pytest.fixture
def isolated_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    _repo_template_root: Path,
) -> WorkspaceFixture:
    ws = tmp_path / "scratch_ws"
    shutil.copytree(_repo_template_root, ws)

    data_dir = ws / "daily_automations" / "data"
    output_dir = ws / "daily_automations" / "output"
    data_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    env_path = ws / ".env"
    env_path.write_text(
        "# E2E synthetic credentials\n"
        "GMAIL_USER=e2e.tester@example.com\n"
        'GMAIL_APP_PASS="abcd-efgh-ijkl-mnop"\n'
        "USE_OLLAMA=false\n"
        "OLLAMA_MODEL_1=qwen2.5:3b\n"
        "OPENAI_API_KEY=sk-test-fake-0000\n",
        encoding="utf-8",
    )

    roadmap_path = ws / "career_roadmap.md"
    roadmap_path.write_text(
        "# Career Roadmap\n"
        "## Pillars\n"
        "- Systems Programming: Build rproxy and mini-eventloop in Rust/C\n"
        "- Distributed Systems: Implement raft-kv consensus log\n"
        "- Performance Engineering: Profile latency and SQLite WAL throughput\n"
        "- Advanced Networking: Socket telemetry and net-sentry-ebpf\n",
        encoding="utf-8",
    )

    playbook_path = ws / "interview_and_exam_playbook.md"
    playbook_path.write_text(
        "# Interview and Exam Playbook\n"
        "## Python Automation & Scripting\n"
        "❓ السيناريو: Write a resilient scraper with SQLite WAL deduplication.\n"
        "## IT Technical Support / Help Desk\n"
        "❓ السؤال: Diagnose DNS/TCP connectivity without leaking public IPs.\n",
        encoding="utf-8",
    )

    templates_path = ws / "job_application_templates.md"
    templates_path.write_text(
        "# Job Application Templates\n"
        "## 📧 النموذج 1: التقديم لوظيفة Python Automation Engineer\n"
        "```text\n"
        "مرحباً، أنا مطور بايثون وأتمتة ولدي خبرة في سكرايبنج البيانات وبناء أدوات CLI.\n"
        "Portfolio: https://github.com/abdelrahmanabuzed-onepice/bughunter-ai\n"
        "Mostaql: https://mostaql.com/u/abouzed_dev\n"
        "```\n",
        encoding="utf-8",
    )

    progress_log_path = ws / "daily_progress_log.md"
    progress_log_path.write_text(
        "# Daily Progress Log\n## 2026-11-25\n1. الجديد في المشاريع اليوم\n- Completed test suite.\n",
        encoding="utf-8",
    )

    test_e2e_suite_path = ws / "test_e2e_suite.py"
    test_e2e_suite_path.write_text(
        '''from __future__ import annotations
import argparse
import json
from pathlib import Path

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tier", default="1")
    parser.add_argument("--json-output", default=None)
    args, _ = parser.parse_known_args()
    summary = {"passed": 5, "failed": 0, "skipped": 0, "status": "ALL TESTS PASSED"}
    if args.json_output:
        Path(args.json_output).write_text(json.dumps(summary), encoding="utf-8")
    print("Passed: 5, Failed: 0, Skipped: 0")
    print("Status: ALL TESTS PASSED")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
''',
        encoding="utf-8",
    )

    run_live = bool(request.config.getoption("--run-live"))
    if not run_live:
        for k in (
            "GMAIL_USER",
            "GMAIL_APP_PASS",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "DEEPSEEK_API_KEY",
            "GEMINI_API_KEY",
            "USE_OLLAMA",
            "OLLAMA_HOST",
            "OLLAMA_SYNTHESIZER",
            "OLLAMA_MODEL_1",
        ):
            monkeypatch.delenv(k, raising=False)

    monkeypatch.setenv("DAILY_AUTOMATIONS_WORKSPACE", str(ws))
    monkeypatch.setenv("DAILY_AUTOMATIONS_ENV", str(env_path))
    monkeypatch.setenv("DAILY_AUTOMATIONS_DATA_DIR", str(data_dir))
    monkeypatch.setenv("DAILY_AUTOMATIONS_OUTPUT_DIR", str(output_dir))

    # Guard in-process AppConfig.from_workspace(None) against falling back to production root
    src_dir = _resolve_target_src_dir()
    if (src_dir / "daily_automations" / "core" / "config.py").is_file():
        _isolate_src_on_sys_path(src_dir, monkeypatch)
        cfg_mod = importlib.import_module("daily_automations.core.config")
        app_cfg_cls = getattr(cfg_mod, "AppConfig", None)
        if app_cfg_cls is not None:
            raw_from_ws = inspect.getattr_static(app_cfg_cls, "from_workspace", None)
            if isinstance(raw_from_ws, classmethod):
                orig_from_ws = raw_from_ws.__func__

                @classmethod
                def _isolated_from_workspace(
                    cls: Any,
                    workspace_root: Optional[Path] = None,
                    *args: Any,
                    **kwargs: Any,
                ) -> Any:
                    target_ws = ws if workspace_root is None else workspace_root
                    return orig_from_ws(cls, target_ws, *args, **kwargs)

                monkeypatch.setattr(app_cfg_cls, "from_workspace", _isolated_from_workspace)
            elif isinstance(raw_from_ws, staticmethod):
                orig_from_ws_static = raw_from_ws.__func__

                @staticmethod
                def _isolated_from_workspace_static(
                    workspace_root: Optional[Path] = None,
                    *args: Any,
                    **kwargs: Any,
                ) -> Any:
                    target_ws = ws if workspace_root is None else workspace_root
                    return orig_from_ws_static(target_ws, *args, **kwargs)

                monkeypatch.setattr(app_cfg_cls, "from_workspace", _isolated_from_workspace_static)
            elif callable(getattr(app_cfg_cls, "from_workspace", None)):
                orig_from_ws_fn = getattr(app_cfg_cls, "from_workspace")

                def _isolated_from_workspace_fn(
                    workspace_root: Optional[Path] = None,
                    *args: Any,
                    **kwargs: Any,
                ) -> Any:
                    target_ws = ws if workspace_root is None else workspace_root
                    return orig_from_ws_fn(target_ws, *args, **kwargs)

                monkeypatch.setattr(app_cfg_cls, "from_workspace", _isolated_from_workspace_fn)

    return WorkspaceFixture(
        root=ws,
        env_path=env_path,
        data_dir=data_dir,
        output_dir=output_dir,
        db_path=data_dir / "daily_automations.sqlite",
        roadmap_path=roadmap_path,
        playbook_path=playbook_path,
        templates_path=templates_path,
        progress_log_path=progress_log_path,
        repos_dir=ws / "repos",
        test_e2e_suite_path=test_e2e_suite_path,
    )


@pytest.fixture
def mock_http() -> MockHTTPServer:
    with MockHTTPServer() as srv:
        yield srv


@pytest.fixture
def mock_smtp(monkeypatch: pytest.MonkeyPatch) -> MockSMTPServer:
    srv = MockSMTPServer()
    srv.patch_smtplib(monkeypatch)
    return srv


@pytest.fixture
def mock_imap(monkeypatch: pytest.MonkeyPatch) -> MockIMAPServer:
    srv = MockIMAPServer()
    srv.patch_imaplib(monkeypatch)
    return srv


@pytest.fixture
def mock_schtasks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> MockSchtasksShim:
    shim = MockSchtasksShim(tmp_path / "schtasks_shim")
    shim.patch_path(monkeypatch)
    return shim


def _resolve_target_src_dir() -> Path:
    env_src = os.environ.get("DAILY_AUTOMATIONS_SRC", "").strip()
    if env_src:
        return Path(env_src).resolve()
    py_path = os.environ.get("PYTHONPATH", "")
    for entry in py_path.split(os.pathsep):
        entry_clean = entry.strip()
        if not entry_clean:
            continue
        cand = Path(entry_clean)
        if (cand / "daily_automations").is_dir():
            return cand.resolve()
    return REAL_DAILY_AUTOMATIONS_SRC


def _isolate_src_on_sys_path(src_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src_str = str(src_dir)
    real_resolved = REAL_DAILY_AUTOMATIONS_SRC.resolve()
    if src_dir.resolve() != real_resolved:
        def _is_not_real_src(entry: str) -> bool:
            try:
                resolved: Optional[Path] = Path(entry or ".").resolve()
            except OSError:
                resolved = None
            return resolved != real_resolved

        filtered_sys_path = [p for p in sys.path if _is_not_real_src(p)]
        if filtered_sys_path != sys.path:
            monkeypatch.setattr(sys, "path", filtered_sys_path)
        try:
            first_resolved = Path(sys.path[0] or ".").resolve() if sys.path else None
        except OSError:
            first_resolved = None
        if first_resolved != src_dir.resolve():
            monkeypatch.syspath_prepend(src_str)
    elif src_str not in sys.path:
        monkeypatch.syspath_prepend(src_str)


class TargetLoader:
    """Lazy opaque-box loader for daily_automations modules & CLIs."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._monkeypatch = monkeypatch
        self.src_dir = _resolve_target_src_dir()
        if (self.src_dir.parent / "scripts").is_dir():
            self.package_root = self.src_dir.parent
        else:
            self.package_root = REAL_DAILY_AUTOMATIONS_ROOT

    def ensure_src_on_path(self) -> Path:
        if not self.src_dir.exists() or not (self.src_dir / "daily_automations").exists():
            pytest.fail(
                f"Target package missing: expected {self.src_dir / 'daily_automations'} "
                "(M1-M3 implementation not yet present)."
            )
        _isolate_src_on_sys_path(self.src_dir, self._monkeypatch)
        return self.src_dir

    def import_module(self, dotted_name: str) -> Any:
        self.ensure_src_on_path()
        try:
            return importlib.import_module(dotted_name)
        except Exception as exc:
            pytest.fail(f"Failed to import {dotted_name}: {exc}")

    def run_cli(
        self,
        module_name: str,
        args: Sequence[str],
        *,
        env_overrides: Optional[Dict[str, str]] = None,
        cwd: Optional[Path] = None,
        timeout: int = 45,
    ) -> subprocess.CompletedProcess:
        src_dir = self.ensure_src_on_path()
        return cli_runner(
            module_name,
            args,
            env_overrides=env_overrides,
            cwd=cwd,
            pythonpath=src_dir,
            timeout=timeout,
        )

    def make_app_config(self, ws_root: Path) -> Any:
        cfg_mod = self.import_module("daily_automations.core.config")
        app_cfg_cls = getattr(cfg_mod, "AppConfig", None)
        if app_cfg_cls is None or not hasattr(app_cfg_cls, "from_workspace"):
            pytest.fail("daily_automations.core.config.AppConfig.from_workspace missing")
        return app_cfg_cls.from_workspace(ws_root)

    def resolve_callable(
        self,
        module_name: str,
        candidate_names: Sequence[str],
    ) -> Callable[..., Any]:
        mod = self.import_module(module_name)
        for name in candidate_names:
            fn = getattr(mod, name, None)
            if callable(fn):
                return fn
        pytest.fail(
            f"Module {module_name} does not expose any expected callable from {list(candidate_names)}"
        )

    def call_with_supported_kwargs(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        accepts_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
        has_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)

        bound_positional: Set[str] = set()
        if not has_var_pos:
            pos_params = [
                p.name
                for p in params
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            bound_positional = set(pos_params[: len(args)])
        else:
            pos_idx = 0
            for p in params:
                if p.kind == inspect.Parameter.VAR_POSITIONAL:
                    break
                if pos_idx < len(args) and p.kind in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                ):
                    bound_positional.add(p.name)
                    pos_idx += 1

        if accepts_varkw:
            filtered = {k: v for k, v in kwargs.items() if k not in bound_positional}
        else:
            valid_kw_names = {
                p.name
                for p in params
                if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
            }
            filtered = {
                k: v
                for k, v in kwargs.items()
                if k in valid_kw_names and k not in bound_positional
            }
        return fn(*args, **filtered)


@pytest.fixture
def target_loader(monkeypatch: pytest.MonkeyPatch) -> TargetLoader:
    return TargetLoader(monkeypatch)
