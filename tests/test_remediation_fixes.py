from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from daily_automations.core.config import AppConfig
from daily_automations.core.pipeline import write_reports
from daily_automations.core.scheduler import (
    ScheduledTaskSpec,
    build_task_run_command,
    verify_1700_sidecar_intact,
)


def test_app_config_anchors_to_hyphenated_clone_without_rogue_sibling(tmp_path: Path):
    import daily_automations.core.config as config_mod

    expected_pkg_root = Path(config_mod.__file__).resolve().parents[3]
    cfg = AppConfig.from_workspace(load_dotenv=False)
    assert cfg.package_root == expected_pkg_root
    if expected_pkg_root.name == "daily-automations":
        assert not (cfg.workspace_root / "daily_automations").exists()

    ws = tmp_path / "ws"
    (ws / "daily-automations").mkdir(parents=True)
    cfg_hyphen = AppConfig.from_workspace(ws, load_dotenv=False)
    assert cfg_hyphen.package_root == (ws / "daily-automations").resolve()
    assert not (ws / "daily_automations").exists()


def test_scheduler_rejects_cmd_metacharacters_and_redacts_user_paths(tmp_path: Path):
    spec = ScheduledTaskSpec(
        task_name="TestTask",
        schedule_time="09:00",
        module="daily_automations.r1_radar.runner",
        args=("--dry-run",),
        description="Test",
    )
    with pytest.raises(ValueError, match="Unsafe characters"):
        build_task_run_command(spec, python_exe="python.exe & calc.exe", package_root=tmp_path)
    with pytest.raises(ValueError, match="Unsafe characters"):
        build_task_run_command(spec, python_exe="python.exe", package_root=Path(str(tmp_path) + '|evil'))

    fake_home_sidecar = Path(r"C:\Users\alice_secret\sidecar.json")
    fake_ws = Path(r"C:\Users\alice_secret\ws")
    report = verify_1700_sidecar_intact(sidecar_path=fake_home_sidecar, workspace_root=fake_ws)
    assert report["intact"] is False
    assert "alice_secret" not in report["sidecar_path"]
    assert "[REDACTED-USER]" in report["sidecar_path"]


def test_pipeline_write_reports_escapes_fences_and_redacts_cli_path(tmp_path: Path, capsys):
    fake_out = tmp_path / "output"
    fake_data = tmp_path / "data"
    fake_out.mkdir(parents=True)
    fake_data.mkdir(parents=True)

    cfg = AppConfig.from_workspace(tmp_path, load_dotenv=False)
    cfg.data_dir = fake_data
    cfg.output_dir = fake_out
    cfg.db_path = fake_data / "daily.sqlite"
    cfg.hub_html_path = fake_out / "daily_hub.html"

    args = argparse.Namespace(send_email=False, dry_run=True, json=False)
    payload = {"status": "ok", "note": "Injection ```bash\necho pwned\n```", "leads": []}
    res = write_reports("r1", payload, cfg, args)
    assert res["status"] == "ok"

    brief = (fake_out / "r1_brief.md").read_text(encoding="utf-8")
    assert "```bash" not in brief
    assert "'''bash" in brief

    stdout = capsys.readouterr().out
    if "\\Users\\" in str(tmp_path) and Path.home().name.lower() not in ("public", "default"):
        assert f"\\Users\\{Path.home().name}" not in stdout
        assert "[REDACTED-USER]" in stdout


def test_conftest_has_no_hardcoded_local_user_paths():
    conftest_path = Path(__file__).resolve().parents[1] / "e2e_tests" / "conftest.py"
    self_test_path = Path(__file__).resolve().parents[1] / "e2e_tests" / "self_test.py"
    home_user = Path.home().name
    if home_user and home_user.lower() not in ("runner", "runneradmin", "user"):
        for p in (conftest_path, self_test_path):
            txt = p.read_text(encoding="utf-8")
            assert f"Users\\{home_user}" not in txt
            assert f"Users/{home_user}" not in txt
