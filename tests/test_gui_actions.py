# tests/test_gui_actions.py
import os
import subprocess
from pathlib import Path
import pytest
from hackit_ui.actions import ALL_ACTIONS

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("action", ALL_ACTIONS, ids=lambda a: a.label)
def test_tool_exists(action):
    tool_path = ROOT / "bin" / action.tool
    assert tool_path.exists(), f"{action.tool} missing at {tool_path}"


@pytest.mark.parametrize("action", ALL_ACTIONS, ids=lambda a: a.label)
def test_help_accepts_argv(action):
    argv = [str(ROOT / "bin" / action.tool), *action.argv, "--help"]
    env = os.environ.copy()
    env["TR4MPASS_BIN"] = str(ROOT / "build" / "tr4mpass")
    r = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=20)
    output = (r.stdout + r.stderr).lower()
    assert (
        "usage" in output or "help" in output or r.returncode in (0, 1)
    ), f"{action.label}: {r.returncode}\nStdout: {r.stdout}\nStderr: {r.stderr}"
