"""
hackit_ui.jobs -- Headless runner, monitor, action definitions, and settings logic.
Fully testable without an active Tk / X11 display.
"""

from __future__ import annotations
from dataclasses import dataclass
import json, os, queue, re, subprocess, sys, tempfile, threading, time
from pathlib import Path

TOOLKIT_ROOT = Path(__file__).resolve().parent.parent.parent

# Centralized binary paths
BIN = TOOLKIT_ROOT / "bin"
HACKIT       = BIN / "hackit"
PROFILE      = BIN / "hackit-profile"
TICKET       = BIN / "hackit-ticket"
MDM_BIN      = BIN / "hackit-mdm"
TURDUS_BIN   = BIN / "hackit-turdus"
LIVE_BIN     = BIN / "hackit-live"
MONITOR_BIN  = BIN / "hackit-monitor"
APP_BIN      = BIN / "hackit-app"

REQUIRED_BINARIES = {
    name: BIN / name for name in (
        "hackit", "hackit-profile", "hackit-ticket", "hackit-mdm", "hackit-turdus",
        "hackit-live", "hackit-monitor", "hackit-app", "hackit-forensics",
        "hackit-timeline", "hackit-report", "hackit-explorer", "hackit-diff",
        "hackit-search", "hackit-logs", "hackit-carve", "hackit-mvt",
        "hackit-keychain", "hackit-findmy", "hackit-dopamine", "hackit-serotonin",
        "hackit-trollstore"
    )
}

IS_ROOT = os.geteuid() == 0
SUDO = ["sudo", "-n"]

_config_base = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
if not _config_base.is_absolute():
    _config_base = Path.home() / ".config"
UI_SETTINGS = _config_base / "hackit" / "ui.json"


def load_ui_settings() -> dict:
    try:
        data = json.loads(UI_SETTINGS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    valid = {}
    for key, low, high in (("width", 1020, 5000), ("height", 650, 3000),
                           ("text_size", 8, 18)):
        value = data.get(key)
        if type(value) is int and low <= value <= high:
            valid[key] = value
    for key in ("follow_log", "wrap_log"):
        if type(data.get(key)) is bool:
            valid[key] = data[key]
    ratio = data.get("pane_ratio")
    if type(ratio) in (int, float) and 0.3 <= ratio <= 0.85:
        valid["pane_ratio"] = ratio
    return valid


def save_ui_settings(data: dict) -> bool:
    try:
        UI_SETTINGS.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=UI_SETTINGS.parent,
                                         prefix=".ui-", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, indent=2)
            stream.write("\n")
        temporary.replace(UI_SETTINGS)
        return True
    except OSError:
        return False
    finally:
        if 'temporary' in locals() and temporary.exists():
            try: temporary.unlink(missing_ok=True)
            except OSError: pass


from hackit_ui.actions import Action


class HeadlessCmdRunner:
    """Core process worker managing process lifecycle and output queue."""

    def __init__(self, on_output=None, app=None):
        self.on_output = on_output
        self.app = app
        self.proc = None
        self.q = queue.Queue()
        self.on_done = None

    def run(self, cmd, sudo=False, on_done=None):
        if self.proc and self.proc.poll() is None:
            return False

        if self.app and hasattr(self.app, "_busy"):
            self.app._busy(True)

        def _wrap_done(rc):
            if self.app and hasattr(self.app, "_busy"):
                self.app._busy(False)
            if on_done:
                on_done(rc)

        self.on_done = _wrap_done
        argv = [str(part) for part in cmd]
        if sudo and not IS_ROOT:
            argv = SUDO + argv
        self.q.put((f"$ {' '.join(argv)}\n", "cmd"))
        try:
            self.proc = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, cwd=str(TOOLKIT_ROOT), start_new_session=True)
        except FileNotFoundError as e:
            self.q.put((f"[!] {e}\n", "err"))
            if self.app and hasattr(self.app, "_busy"):
                self.app._busy(False)
            return False

        threading.Thread(target=self._pump, daemon=True).start()
        return True

    def _pump(self):
        proc = self.proc
        if proc is None or not proc.stdout:
            return
        for line in proc.stdout:
            self.q.put((line, None))
        rc = proc.wait()
        self.q.put((f"[exit rc={rc}]\n\n", "ok" if rc == 0 else "err"))
        if self.on_done:
            self.on_done(rc)

    def kill(self):
        if self.proc and self.proc.poll() is None:
            try:
                import signal
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                self.proc.terminate()
            self.q.put(("[!] Terminated\n", "err"))


class HeadlessDeviceMonitor:
    def __init__(self, callback, on_error):
        self.callback = callback
        self.on_error = on_error
        self.stop = False
        self._paused = False
        self._wake = threading.Event()
        self.json_flag = self._probe_flag()
        threading.Thread(target=self._loop, daemon=True).start()

    def _probe_flag(self):
        for flag in ("--json-only", "--json"):
            try:
                r = subprocess.run([str(PROFILE), flag], capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    return flag
            except Exception:
                pass
        return "--json"

    def pause(self):
        self._paused = True

    def resume(self):
        self._paused = False
        self._wake.set()

    def refresh(self):
        self._wake.set()

    def close(self):
        self.stop = True
        self._wake.set()

    def _loop(self):
        while not self.stop:
            self._wake.clear()
            if not self._paused:
                try:
                    r = subprocess.run([str(PROFILE), self.json_flag],
                                       capture_output=True, text=True, timeout=15)
                    if r.returncode != 0:
                        raise ValueError(f"Device check exited with code {r.returncode}.")
                    data = json.loads(r.stdout)
                    if not isinstance(data, dict) or not isinstance(data.get("mode"), str):
                        raise ValueError("Device check returned an invalid profile.")
                    for field in ("device", "info", "activation", "jailbreak"):
                        if not isinstance(data.get(field, {}), dict):
                            raise ValueError(f"Device check returned invalid {field} data.")
                    if not self.stop and not self._paused:
                        self.callback(data)
                except subprocess.TimeoutExpired:
                    if not self.stop and not self._paused:
                        self.on_error("Device check timed out. Check the USB connection.")
                except (OSError, ValueError) as exc:
                    if not self.stop and not self._paused:
                        self.on_error(str(exc))
            self._wake.wait(5)
